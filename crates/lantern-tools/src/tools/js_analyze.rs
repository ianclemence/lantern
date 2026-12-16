//! Analyze one JavaScript bundle or source map for routes, API calls, source
//! maps, and credential-shaped strings.
//!
//! The analyzer is read-only and bounded. It captures the fetched artifact as
//! evidence, so a finding can cite the exact bundle revision.

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::time::Instant;

const MAX_BODY: u64 = 4 * 1024 * 1024;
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
                "max_body": {"type": "integer", "description": "body cap in bytes, default 1 MiB, max 4 MiB"},
                "follow_source_map": {"type": "boolean", "description": "fetch a same-scope source map, default true"}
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
            let max_body = super::opt_u64(&input, "max_body", 1024 * 1024).min(MAX_BODY) as usize;
            // Default OFF: following `sourceMappingURL` doubles every JS
            // fetch into a second request that, on most production
            // targets, 404s slowly. The map URL is still reported in the
            // output; follow it only when hunting exposed sources.
            let follow_map = input
                .get("follow_source_map")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let started = Instant::now();
            let response = match ctx.http.get(&url).send().await {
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
            if let Some(map_url) = source_map.clone() {
                if follow_map && ctx.check_scope(map_url.host_str().unwrap_or("")).is_ok() {
                    if let Ok(resp) = ctx.http.get(map_url.clone()).send().await {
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
                        source_files.extend(source_map_sources(&map_body));
                    }
                }
            }
            // A .map fetched directly is both the input and the source list.
            if parsed.path().ends_with(".map") {
                source_files.extend(source_map_sources(&body));
            }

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
                 {} secret-shaped match(es) in {} ms",
                endpoints.len(),
                api_candidates.len(),
                source_files.len(),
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
                    "secrets": secrets,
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
