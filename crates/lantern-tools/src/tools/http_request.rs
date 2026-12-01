//! One scoped HTTP request with operator-controlled method, headers, cookies,
//! body, and redirect policy.
//!
//! `http_probe` is deliberately a read-only GET/HEAD reconnaissance tool. Auth,
//! OAuth, SAML, session, and framework validation need POST/PUT/PATCH/DELETE,
//! custom headers, and a body. This tool is the general request primitive; it
//! records every exchange exactly like `http_probe` so a finding can cite it.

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
                "timeout_ms": {"type": "integer", "description": "timeout in ms, default 20000"}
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
            let url = super::http_probe::normalize_target(&raw);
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
                .unwrap_or(&url);
            ctx.check_scope(authority)?;

            let headers = input.get("headers").and_then(Value::as_object);
            let body = input
                .get("body")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let explicit_type = super::opt_str_field(&input, "content_type");
            let content_type = explicit_type.unwrap_or_else(|| infer_content_type(&body));
            let follow = input
                .get("follow_redirects")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_body = super::opt_u64(&input, "max_body", 64 * 1024).min(MAX_BODY) as usize;
            let timeout_ms =
                super::opt_u64(&input, "timeout_ms", 20_000).clamp(1_000, MAX_TIMEOUT_MS);

            let client = if follow {
                &ctx.http
            } else {
                &ctx.http_no_redirect
            };
            let mut request = client
                .request(reqwest::Method::from_bytes(method.as_bytes())?, &url)
                .timeout(std::time::Duration::from_millis(timeout_ms))
                .header("Accept", "text/html,application/json;q=0.9,*/*;q=0.8");
            let mut has_content_type = false;
            if let Some(object) = headers {
                for (name, value) in object {
                    let Some(value) = value.as_str() else {
                        anyhow::bail!("header `{name}` must be a string");
                    };
                    // A vhost probe can put an out-of-scope name in Host even
                    // when the URL authority is in scope. Both are checked.
                    if name.eq_ignore_ascii_case("host") {
                        ctx.check_scope(value)?;
                    }
                    if name.eq_ignore_ascii_case("content-type") {
                        has_content_type = true;
                    }
                    let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                        .map_err(|e| anyhow::anyhow!("invalid header name `{name}`: {e}"))?;
                    let value = reqwest::header::HeaderValue::from_str(value)
                        .map_err(|e| anyhow::anyhow!("invalid value for header `{name}`: {e}"))?;
                    request = request.header(name, value);
                }
            }
            if !body.is_empty() {
                if !has_content_type {
                    request = request.header(reqwest::header::CONTENT_TYPE, content_type.clone());
                }
                request = request.body(body.clone());
            }

            let started = Instant::now();
            let request = request.build()?;
            let request_headers = super::headers_json(request.headers());
            let response = match ctx.send_http(request, follow).await {
                Ok(s) => s,
                Err(e) => return Ok(ToolOutput::failed(format!("request to {url} failed: {e}"))),
            };
            let tls_verified = response.tls_verified;
            let tls_error = response.tls_error;
            let response = response.response;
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

            let status = response.status();
            let code = status.as_u16();
            let final_url = response.url().to_string();
            let redirected = final_url.trim_end_matches('/') != url.trim_end_matches('/');
            let response_headers = super::headers_json(response.headers());
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let set_cookies: Vec<String> = response
                .headers()
                .get_all(reqwest::header::SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok().map(str::to_string))
                .collect();
            let response_type = response
                .headers()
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
                let (text, truncated) = crate::fetch::read_capped_text(response, max_body).await;
                body_text = text;
                body_truncated = truncated;
            }
            let title = body_text
                .split("<title>")
                .nth(1)
                .and_then(|s| s.split("</title>").next())
                .map(|s| s.trim().chars().take(120).collect::<String>())
                .unwrap_or_default();

            let traffic_id = ctx
                .capture_http(
                    "http_request",
                    &method,
                    &url,
                    request_headers.clone(),
                    &body,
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
                if tls_verified {
                    String::new()
                } else {
                    ", TLS CHAIN UNVERIFIED (diagnostic retry)".to_string()
                }
            );
            Ok(ToolOutput::ok(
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
                    "traffic_id": traffic_id,
                }),
            ))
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
