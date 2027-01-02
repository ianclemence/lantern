

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::{json, Value};
use std::time::Instant;

const MAX_BODY: u64 = 1024 * 1024;
const MAX_TIMEOUT_MS: u64 = 30_000;

pub struct HttpRequest;

impl Tool for HttpRequest {
    fn name(&self) -> &'static str {
        "http_request"
    }

    fn description(&self) -> &'static str {
        "Send one scoped HTTP request with a custom method, headers, body, and \
         redirect policy; capture the exchange. State-changing methods require \
         --offensive."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "absolute URL or bare host, in scope"},
                "method": {
                    "type": "string",
                    "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                    "description": "HTTP method, default GET"
                },
                "headers": {
                    "type": "object",
                    "description": "extra headers (Host, Authorization, Cookie, Content-Type)",
                    "additionalProperties": {"type": "string"}
                },
                "body": {"type": "string", "description": "request body"},
                "content_type": {"type": "string", "description": "Content-Type; inferred for JSON"},
                "follow_redirects": {"type": "boolean", "description": "follow up to 5 redirects, default false"},
                "max_body": {"type": "integer", "description": "response cap in bytes, default 64 KiB"},
                "timeout_ms": {"type": "integer", "description": "timeout in ms, default 20000"},
                "auto_variants": {"type": "boolean", "description": "on a Cloudflare/WAF block, retry body variants (gzip, JSON escaping, content type, key order), default true"}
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
            let raw = super::str_field(&input, "url")?;
            let url = super::http_probe::normalize_target(&ctx.substitute_secrets(&raw));
            let method = super::opt_str_field(&input, "method")
                .map(|m| m.to_ascii_uppercase())
                .unwrap_or_else(|| "GET".into());
            if !matches!(
                method.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
            ) {
                anyhow::bail!("unsupported HTTP method `{method}`");
            }
            if !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") && !ctx.offensive {
                anyhow::bail!(
                    "method `{method}` can change state; re-run with --offensive to allow it"
                );
            }
            let authority = url
                .split("://")
                .nth(1)
                .unwrap_or(&url)
                .split('/')
                .next()
                .unwrap_or(&url)
                .to_string();
            ctx.check_scope(&authority)?;

            let explicit_headers: Vec<(String, String)> = input
                .get("headers")
                .and_then(Value::as_object)
                .map(|object| {
                    object
                        .iter()
                        .filter_map(|(k, v)| {
                            v.as_str().map(|s| (k.clone(), ctx.substitute_secrets(s)))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let initial_body = ctx.substitute_secrets(
                input.get("body").and_then(Value::as_str).unwrap_or(""),
            );
            let mut body_bytes = initial_body.as_bytes().to_vec();
            let mut content_type = super::opt_str_field(&input, "content_type")
                .unwrap_or_else(|| infer_content_type(&initial_body));
            let follow = input
                .get("follow_redirects")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_body = super::opt_u64(&input, "max_body", 64 * 1024).min(MAX_BODY) as usize;
            let timeout_ms =
                super::opt_u64(&input, "timeout_ms", 20_000).clamp(1_000, MAX_TIMEOUT_MS);
            let auto_variants = input
                .get("auto_variants")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let client = ctx.client_for_host(&authority);
            let started = Instant::now();
            let mut variants_tried: Vec<String> = Vec::new();
            let mut variant_used: Option<String> = None;
            let mut attempts: Vec<Value> = Vec::new();
            let mut extra_headers: Vec<(String, String)> = Vec::new();
            loop {
                let mut request = client
                    .request(reqwest::Method::from_bytes(method.as_bytes())?, &url)
                    .timeout(std::time::Duration::from_millis(timeout_ms))
                    .header("Accept", "text/html,application/json;q=0.9,*/*;q=0.8");
                let mut has_content_type = false;
                let mut combined_headers = explicit_headers.clone();
                combined_headers.extend(extra_headers.clone());
                for (name, value) in &combined_headers {
                    if name.eq_ignore_ascii_case("host") {
                        ctx.check_scope(value)?;
                    }
                    if name.eq_ignore_ascii_case("content-type") {
                        has_content_type = true;
                    }
                    let parsed_name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                        .map_err(|e| anyhow::anyhow!("invalid header name `{name}`: {e}"))?;
                    let parsed_value = reqwest::header::HeaderValue::from_str(value)
                        .map_err(|e| anyhow::anyhow!("invalid value for header `{name}`: {e}"))?;
                    request = request.header(parsed_name, parsed_value);
                }
                if !body_bytes.is_empty() {
                    if !has_content_type {
                        request = request.header(reqwest::header::CONTENT_TYPE, content_type.clone());
                    }
                    request = request.body(body_bytes.clone());
                }
                let request = request.build()?;
                let request_headers = super::headers_json(request.headers());
                let send = match ctx.send_http(request, follow).await {
                    Ok(s) => s,
                    Err(e) => return Ok(ToolOutput::failed(format!("request to {url} failed: {e}"))),
                };
                let tls_verified = send.tls_verified;
                let tls_error = send.tls_error;
                let response = send.response;
                let status = response.status();
                let code = status.as_u16();
                let final_url = response.url().to_string();
                let headers = response.headers().clone();
                let response_type = headers
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
                    .unwrap_or_default();
                let mut body_text = String::new();
                let mut body_truncated = false;
                if method != "HEAD"
                    && status != reqwest::StatusCode::NO_CONTENT
                    && status != reqwest::StatusCode::NOT_MODIFIED
                {
                    let (text, truncated) =
                        crate::fetch::read_capped_text(response, max_body).await;
                    body_text = text;
                    body_truncated = truncated;
                }
                let response_headers = super::headers_json(&headers);
                let reading = lantern_core::ops::classify_response_with_headers(
                    Some(code),
                    Some(&response_headers),
                    &body_text,
                    None,
                );
                let blocked = lantern_core::variants::detect_body_filter(
                    Some(code),
                    &response_headers,
                    &body_text,
                ) || reading.blockers.contains(&lantern_core::ops::BlockerKind::WafBlock);
                attempts.push(json!({
                    "variant": variant_used,
                    "status": code,
                    "blocked": blocked,
                    "bytes": body_text.len(),
                }));
                let can_variant = auto_variants
                    && blocked
                    && !body_bytes.is_empty()
                    && variants_tried.len() < 8;
                if can_variant {
                    let candidates = lantern_core::variants::body_variants(&initial_body, &content_type);
                    if let Some(next) =
                        lantern_core::variants::pick_variant(&candidates, &variants_tried)
                    {
                        variants_tried.push(next.name.clone());
                        variant_used = Some(next.name.clone());
                        content_type = next.content_type.clone();
                        extra_headers = next.headers.clone();
                        body_bytes = next.body.clone();
                        continue;
                    }
                }
                if let Some(err) = &tls_error {
                    ctx.event(
                        "warn",
                        "tls",
                        &format!(
                            "{url}: strict TLS verification failed ({err}); retried with the diagnostic client, response is unverified"
                        ),
                        Some(json!({"url": url, "tls_verified": false})),
                    );
                    let _ = ctx.capture_protocol(
                        "http_request",
                        &url,
                        "strict TLS request",
                        &format!("TLS verification failed: {err}"),
                    );
                }
                let title = body_text
                    .split("<title>")
                    .nth(1)
                    .and_then(|s| s.split("</title>").next())
                    .map(|s| s.trim().chars().take(120).collect::<String>())
                    .unwrap_or_default();
                let set_cookies: Vec<String> = headers
                    .get_all(reqwest::header::SET_COOKIE)
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(str::to_string))
                    .collect();
                let location = headers
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let redirected = final_url.trim_end_matches('/') != url.trim_end_matches('/');
                let request_body_capture = if variant_used.as_deref() == Some("gzip") {
                    body_bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
                } else {
                    String::from_utf8_lossy(&body_bytes).to_string()
                };
                let traffic_id = ctx
                    .capture_http(
                        "http_request",
                        &method,
                        &url,
                        request_headers.clone(),
                        &request_body_capture,
                        i64::from(code),
                        response_headers.clone(),
                        &body_text,
                        &response_type,
                        body_truncated,
                    )
                    .ok()
                    .flatten();
                let elapsed = started.elapsed().as_millis() as u64;
                let summary = format!(
                    "{method} {url} -> {code} in {elapsed} ms ({} byte(s){}){}",
                    body_text.len(),
                    if body_truncated { ", truncated" } else { "" },
                    variant_used
                        .as_deref()
                        .map(|v| format!(", variant {v}"))
                        .unwrap_or_default()
                );
                return Ok(ToolOutput::ok(
                    summary,
                    json!({
                        "url": url,
                        "final_url": final_url,
                        "redirected": redirected,
                        "method": method,
                        "status": code,
                        "reason": status.canonical_reason(),
                        "location": location,
                        "request_headers": request_headers,
                        "response_headers": response_headers,
                        "set_cookie": set_cookies,
                        "content_type": response_type,
                        "body": body_text,
                        "body_bytes": body_text.len(),
                        "body_truncated": body_truncated,
                        "title": title,
                        "canary_verdict": ctx.canary_verdict(Some(&body_text)),
                        "duration_ms": elapsed,
                        "tls_verified": tls_verified,
                        "tls_error": tls_error,
                        "variant_used": variant_used,
                        "variants_tried": variants_tried,
                        "attempts": attempts,
                        "traffic_id": traffic_id,
                    }),
                ));
            }
        })
    }
}

fn infer_content_type(body: &str) -> String {
    let trimmed = body.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        "application/json".into()
    } else {
        "application/x-www-form-urlencoded".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::test_ctx;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn serve_once(response: &'static str) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            sock.write_all(response.as_bytes()).await.unwrap();
            let _ = sock.shutdown().await;
            request
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn sends_a_custom_method_headers_and_body_and_captures_evidence() {
        let response = "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 11\r\nSet-Cookie: sid=abc; HttpOnly\r\n\r\n{\"ok\":true}";
        let (base, server) = serve_once(response).await;
        let out = HttpRequest
            .execute(
                json!({
                    "url": format!("{base}/login"),
                    "method": "POST",
                    "headers": {"X-Test": "yes", "Cookie": "a=b"},
                    "body": "user=alice&pass=secret",
                    "content_type": "application/x-www-form-urlencoded"
                }),
                &test_ctx(),
            )
            .await
            .unwrap();
        let request = server.await.unwrap();
        assert!(request.starts_with("POST /login"), "{request}");
        assert!(
            request.to_ascii_lowercase().contains("x-test: yes"),
            "{request}"
        );
        assert!(request.contains("user=alice"), "{request}");
        assert_eq!(out.data["status"], 201);
        assert_eq!(out.data["body"], "{\"ok\":true}");
        assert!(out.data["traffic_id"].as_i64().is_some());
        assert!(out.data["set_cookie"][0]
            .as_str()
            .unwrap()
            .contains("sid=abc"));
    }

    #[tokio::test]
    async fn cloudflare_body_filter_retries_with_gzip_variant() {
        use std::sync::{Arc, Mutex};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_server = seen.clone();
        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else { break; };
                let mut buf = vec![0u8; 16384];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                seen_server.lock().unwrap().push(request.to_ascii_lowercase());
                let gzipped = request.to_ascii_lowercase().contains("content-encoding: gzip");
                let response = if gzipped {
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                } else {
                    "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\nCF-Ray: 8abc123\r\nContent-Type: text/html\r\nContent-Length: 28\r\nConnection: close\r\n\r\n<html>Attention Required</html>"
                };
                let _ = sock.write_all(response.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        let out = HttpRequest
            .execute(
                json!({
                    "url": format!("http://{addr}/login"),
                    "method": "POST",
                    "body": "{\"email\":\"user@example.com\"}",
                    "content_type": "application/json"
                }),
                &test_ctx(),
            )
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(out.data["status"], 200, "{out:?}");
        assert_eq!(out.data["variant_used"], "gzip");
        assert!(out.data["variants_tried"].as_array().unwrap().iter().any(|v| v == "gzip"));
        assert!(out.data["variants_tried"].as_array().unwrap().iter().any(|v| v == "alt_content_type"));
        assert!(out.data["attempts"].as_array().unwrap().len() >= 3);
        assert!(seen.lock().unwrap().iter().any(|r| r.contains("content-encoding: gzip")));
    }

    #[tokio::test]
    async fn refuses_an_out_of_scope_target_and_a_cross_scope_host_header() {
        let ctx = test_ctx();
        let err = HttpRequest
            .execute(json!({"url": "https://example.org/"}), &ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("outside"), "{err}");

        let err = HttpRequest
            .execute(
                json!({
                    "url": "http://127.0.0.1/",
                    "headers": {"Host": "evil.example.org"}
                }),
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("outside"), "{err}");
    }
}
