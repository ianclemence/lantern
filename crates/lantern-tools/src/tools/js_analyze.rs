

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::time::Instant;

const MAX_BODY: u64 = 32 * 1024 * 1024;
const DEFAULT_BODY: u64 = 16 * 1024 * 1024;
const MAX_LIST: usize = 500;
const API_HINTS: &[&str] = &[
    "/api",
    "/graphql",
    "/rest",
    "/swagger",
    "/openapi",
    "/v1",
    "/v2",
    "/v3",
    "/oauth",
    "/saml",
    "/auth",
    "/login",
    "/admin",
    "/.well-known",
];

pub struct JsAnalyze;

impl Tool for JsAnalyze {
    fn name(&self) -> &'static str {
        "js_analyze"
    }

    fn description(&self) -> &'static str {
        "Fetch one in-scope JavaScript bundle or source map and map endpoints, \
         API calls, source-map files, and credential-shaped strings. Read-only."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "JavaScript or .map URL, must be in scope"},
                "max_body": {"type": "integer", "description": "body cap in bytes, default 16 MiB, max 32 MiB"},
                "follow_source_map": {"type": "boolean", "description": "fetch a same-scope source map, default true"},
                "reconstruct_sources": {"type": "boolean", "description": "write sourcesContent files to artifacts, default true"}
            },
            "required": ["url"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let url = super::http_probe::normalize_target(&super::str_field(&input, "url")?);
            let parsed = reqwest::Url::parse(&url)
                .map_err(|e| anyhow::anyhow!("invalid URL `{url}`: {e}"))?;
            let host = parsed.host_str().unwrap_or("");
            ctx.check_scope(host)?;
            let max_body = super::opt_u64(&input, "max_body", DEFAULT_BODY).min(MAX_BODY) as usize;
            let follow_map = input
                .get("follow_source_map")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let reconstruct = input
                .get("reconstruct_sources")
                .and_then(Value::as_bool)
                .unwrap_or(true);

            let started = Instant::now();
            let response = match ctx.client().get(&url).send().await {
                Ok(r) => r,
                Err(e) => return Ok(ToolOutput::failed(format!("fetch {url} failed: {e}"))),
            };
            let status = response.status();
            let final_url = response.url().to_string();
            let headers = response.headers().clone();
            let content_type = headers
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let (body, truncated) = crate::fetch::read_capped_text(response, max_body).await;
            let traffic_id = ctx
                .capture_http(
                    "js_analyze",
                    "GET",
                    &url,
                    json!({}),
                    "",
                    i64::from(status.as_u16()),
                    super::headers_json(&headers),
                    &body,
                    &content_type,
                    truncated,
                )
                .ok()
                .flatten();

            let mut artifacts: Vec<String> = Vec::new();
            let bundle_path = ctx
                .write_artifact("bundle_full.txt", body.as_bytes())
                .ok()
                .map(|p| p.display().to_string());
            if let Some(path) = &bundle_path {
                artifacts.push(path.clone());
            }
            let _ = ctx.evidence_vault().register_secrets_from(&body);
            let mut endpoints = BTreeSet::new();
            let mut api_candidates = BTreeSet::new();
            for pattern in regexes() {
                for cap in pattern.captures_iter(&body) {
                    let raw = cap
                        .get(1)
                        .map(|m| m.as_str())
                        .unwrap_or(cap.get(0).unwrap().as_str());
                    let cleaned = raw
                        .trim()
                        .trim_end_matches([',', ';', ')', ']', '}', '\\'])
                        .to_string();
                    if cleaned.starts_with("http") {
                        if let Ok(u) = reqwest::Url::parse(&cleaned) {
                            if u.host_str().is_some() {
                                let key = u.to_string();
                                if API_HINTS
                                    .iter()
                                    .any(|h| key.to_ascii_lowercase().contains(h))
                                {
                                    api_candidates.insert(key.clone());
                                }
                                endpoints.insert(key);
                            }
                        }
                    } else if cleaned.starts_with('/') && cleaned.len() > 1 {
                        if API_HINTS
                            .iter()
                            .any(|h| cleaned.to_ascii_lowercase().contains(h))
                        {
                            api_candidates.insert(cleaned.clone());
                        }
                        endpoints.insert(cleaned);
                    }
                }
            }

            let source_map = source_map_url(&body).and_then(|hint| parsed.join(&hint).ok());
            let mut source_files = BTreeSet::new();
            let mut reconstructed_sources: Vec<Value> = Vec::new();
            let mut map_body_all = String::new();
            if let Some(map_url) = source_map.clone() {
                if follow_map && ctx.check_scope(map_url.host_str().unwrap_or("")).is_ok() {
                    let host = map_url.host_str().unwrap_or("").to_string();
                    if let Ok(resp) = ctx.client_for_host(&host).get(map_url.clone()).send().await {
                        let map_status = resp.status();
                        let map_headers = resp.headers().clone();
                        let (map_body, map_truncated) =
                            crate::fetch::read_capped_text(resp, max_body).await;
                        let _ = ctx.capture_http(
                            "js_analyze",
                            "GET",
                            map_url.as_str(),
                            json!({}),
                            "",
                            i64::from(map_status.as_u16()),
                            super::headers_json(&map_headers),
                            &map_body,
                            "application/json",
                            map_truncated,
                        );
                        let _ = ctx.evidence_vault().register_secrets_from(&map_body);
                        if let Ok(path) = ctx.write_artifact("sourcemap_full.json", map_body.as_bytes()) {
                            artifacts.push(path.display().to_string());
                        }
                        source_files.extend(source_map_sources(&map_body));
                        if reconstruct {
                            reconstructed_sources = reconstruct_source_files(ctx, &map_body);
                        }
                        map_body_all = map_body;
                    }
                }
            }
            if parsed.path().ends_with(".map") {
                source_files.extend(source_map_sources(&body));
                if reconstruct {
                    reconstructed_sources = reconstruct_source_files(ctx, &body);
                }
                map_body_all = body.clone();
            }
            let combined = format!("{body}\n{map_body_all}");
            let services = extract_services(&combined);
            let grpc_methods = extract_grpc_methods(&combined);
            let proto_fields = extract_proto_fields(&combined);
            let query_params = extract_query_params(&combined);
            let required_headers = extract_headers(&combined);
            let registered_secret_names = ctx.evidence_vault().list_secret_names();

            let secrets: Vec<Value> = crate::tools::secret_scan::scan_text(&body)
                .into_iter()
                .take(MAX_LIST)
                .map(|f| {
                    json!({
                        "kind": f.kind,
                        "masked": f.masked,
                        "length": f.length,
                        "offset": f.offset,
                    })
                })
                .collect();

            let summary = format!(
                "analyzed {url}: {} endpoint(s), {} API candidate(s), {} source file(s), \
                 {} gRPC method(s), {} secret-shaped match(es) in {} ms",
                endpoints.len(),
                api_candidates.len(),
                source_files.len(),
                grpc_methods.len(),
                secrets.len(),
                started.elapsed().as_millis()
            );
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "url": url,
                    "final_url": final_url,
                    "status": status.as_u16(),
                    "content_type": content_type,
                    "bytes": body.len(),
                    "truncated": truncated,
                    "endpoints": endpoints.into_iter().take(MAX_LIST).collect::<Vec<_>>(),
                    "api_candidates": api_candidates.into_iter().take(MAX_LIST).collect::<Vec<_>>(),
                    "source_map": source_map.map(|u| u.to_string()),
                    "source_files": source_files.into_iter().take(MAX_LIST).collect::<Vec<_>>(),
                    "reconstructed_sources": reconstructed_sources,
                    "services": services,
                    "grpc_methods": grpc_methods,
                    "proto_fields": proto_fields,
                    "query_params": query_params,
                    "required_headers": required_headers,
                    "secret_names": registered_secret_names,
                    "secrets": secrets,
                    "artifacts": artifacts,
                    "traffic_id": traffic_id,
                }),
            ))
        })
    }
}

fn regexes() -> &'static [Regex] {
    static CELL: OnceLock<Vec<Regex>> = OnceLock::new();
    CELL.get_or_init(|| {
        [
            r#"https?://[^\s"'<>\\]+"#,
            r#"["'](/[A-Za-z0-9_./?&=#%:{}~+\-]{2,})["']"#,
            r#"(?:fetch|axios\.(?:get|post|put|patch|delete))\(\s*["']([^"']+)"#,
        ]
        .iter()
        .map(|p| Regex::new(p).expect("static JavaScript regex is valid"))
        .collect()
    })
}

fn source_map_url(body: &str) -> Option<String> {
    body.lines()
        .rev()
        .find_map(|line| line.split("sourceMappingURL=").nth(1))
        .map(|s| s.trim().trim_end_matches("*/").trim().to_string())
        .filter(|s| !s.is_empty())
}

fn set_from_regex(text: &str, patterns: &[&str], limit: usize) -> Vec<String> {
    let mut out = BTreeSet::new();
    for pat in patterns {
        if let Ok(re) = Regex::new(pat) {
            for cap in re.captures_iter(text) {
                let value = cap
                    .get(1)
                    .or_else(|| cap.get(0))
                    .map(|m| m.as_str().trim().to_string())
                    .unwrap_or_default();
                if !value.is_empty() && value.len() <= 240 {
                    out.insert(value);
                }
                if out.len() >= limit {
                    break;
                }
            }
        }
        if out.len() >= limit {
            break;
        }
    }
    out.into_iter().collect()
}

fn extract_services(text: &str) -> Vec<String> {
    set_from_regex(
        text,
        &[
            r#"["']([A-Za-z0-9_]+\.[A-Za-z0-9_]+(?:Service|Api))["']"#,
            r#"\/([A-Za-z0-9_.]+\.[A-Za-z0-9_]+)\/[A-Za-z0-9_]+"#,
            r#"(?:service|class)\s+([A-Za-z0-9_]+Service)\b"#,
        ],
        120,
    )
}

fn extract_grpc_methods(text: &str) -> Vec<String> {
    set_from_regex(
        text,
        &[
            r#"(?:\/|["'])([A-Za-z0-9_.]+\.[A-Za-z0-9_]+\/[A-Za-z0-9_]+)(?:["'/\\s])"#,
            r#"grpc(?:-web)?[^\n]{0,80}?["']([A-Za-z0-9_]+\.[A-Za-z0-9_]+\/[A-Za-z0-9_]+)["']"#,
        ],
        200,
    )
}

fn extract_proto_fields(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let re = Regex::new(r#"(?i)\b([a-z_][a-z0-9_]{1,40})\b[^\n]{0,30}?(?:field_?number|fieldNumber|number|tag)\s*[:=]\s*(\d{1,5})"#)
        .or_else(|_| Regex::new(r#"(\d{1,5})"#));
    if let Ok(re) = re {
        for cap in re.captures_iter(text).take(200) {
            if let Some(num) = cap.get(2).or_else(|| cap.get(1)) {
                let name = cap.get(1).map(|m| m.as_str().to_string());
                out.push(json!({"name": name, "number": num.as_str().parse::<u64>().ok()}));
            }
        }
    }
    out
}

fn extract_query_params(text: &str) -> Vec<String> {
    set_from_regex(text, &[r#"[?&]([A-Za-z0-9_.-]{2,40})="#], 250)
}

fn extract_headers(text: &str) -> Vec<String> {
    let mut out: BTreeSet<String> = set_from_regex(
        text,
        &[
            r#"(?i)["'](authorization|x-api-key|api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|x-requested-with|x-device-id|x-client-version|x-app-version|accept-language|content-type)["']"#,
            r#"(?i)["'](x-[a-z0-9-]{3,40})["']\s*:"#,
        ],
        100,
    )
    .into_iter()
    .map(|s| s.to_ascii_lowercase())
    .collect();
    out.extend([
        "authorization".to_string(),
        "content-type".to_string(),
        "accept".to_string(),
    ]);
    out.into_iter().take(100).collect()
}

fn reconstruct_source_files(ctx: &ToolCtx, map_body: &str) -> Vec<Value> {
    let Ok(value) = serde_json::from_str::<Value>(map_body) else {
        return Vec::new();
    };
    let sources = value
        .get("sources")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let contents = value
        .get("sourcesContent")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::new();
    for (idx, source) in sources.iter().enumerate() {
        let name = source.as_str().unwrap_or("");
        let content = contents
            .get(idx)
            .and_then(Value::as_str)
            .unwrap_or("");
        let safe: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
            .collect();
        let file = format!("sources/{:03}_{}", idx, safe.trim_start_matches('_'));
        let path = ctx
            .write_artifact(&file, content.as_bytes())
            .ok()
            .map(|p| p.display().to_string());
        out.push(json!({
            "source": name,
            "bytes": content.len(),
            "path": path,
        }));
        if out.len() >= MAX_LIST {
            break;
        }
    }
    out
}

fn source_map_sources(body: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    value
        .get("sources")
        .and_then(Value::as_array)
        .map(|sources| {
            sources
                .iter()
                .filter_map(Value::as_str)
                .take(MAX_LIST)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::test_ctx;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn extracts_endpoints_source_maps_and_masked_secrets() {
        let js = r#"
            const users = "/api/v1/users";
            fetch("/api/v1/login", {method: "POST"});
            const key = "AKIAABCDEFGHIJKLMNOP";
            //# sourceMappingURL=app.js.map
        "#;
        let map = r#"{"version":3,"sources":["src/app.ts","src/auth.ts"],"mappings":""}"#;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = request.split_whitespace().nth(1).unwrap_or("/");
                let (body, content_type) = if path.ends_with(".map") {
                    (map.to_string(), "application/json")
                } else {
                    (js.to_string(), "application/javascript")
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(response.as_bytes()).await.unwrap();
                let _ = sock.shutdown().await;
            }
        });
        let out = JsAnalyze
            .execute(
                json!({"url": format!("http://{addr}/app.js"), "follow_source_map": true}),
                &test_ctx(),
            )
            .await
            .unwrap();
        server.await.unwrap();
        let endpoints = out.data["endpoints"].as_array().unwrap();
        assert!(endpoints
            .iter()
            .any(|e| e.as_str().unwrap().contains("/api/v1/users")));
        assert!(endpoints
            .iter()
            .any(|e| e.as_str().unwrap().contains("/api/v1/login")));
        assert!(out.data["source_map"]
            .as_str()
            .unwrap()
            .ends_with("app.js.map"));
        let sources = out.data["source_files"].as_array().unwrap();
        assert!(sources
            .iter()
            .any(|s| s.as_str().unwrap().ends_with("src/auth.ts")));
        let secrets = out.data["secrets"].as_array().unwrap();
        assert_eq!(secrets.len(), 1);
        assert!(!secrets[0]["masked"]
            .as_str()
            .unwrap()
            .contains("ABCDEFGHIJKLMNOP"));
        assert!(out.data["traffic_id"].as_i64().is_some());
    }
}
