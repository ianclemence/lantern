use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use lantern_core::protocol::{
    base64url_encode, decode_grpc_web, decode_protobuf_typed, encode_message, grpc_web_frame,
    jwt_inspect, pkce_challenge, random_pkce_verifier, ProtoValue,
};
use serde_json::{json, Map, Value};

fn proto_values(items: &[Value]) -> Vec<(u64, ProtoValue)> {
    let mut out = Vec::new();
    for item in items {
        let number = item.get("number").and_then(Value::as_u64).unwrap_or(0);
        if number == 0 {
            continue;
        }
        let value = match item.get("type").and_then(Value::as_str).unwrap_or("string") {
            "varint" | "uint64" | "int64" | "bool" => {
                let v = item
                    .get("value")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_bool().map(|b| if b { 1 } else { 0 }))
                            .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                    })
                    .unwrap_or(0);
                ProtoValue::Varint(v)
            }
            "bytes" => {
                let bytes = item
                    .get("base64")
                    .and_then(Value::as_str)
                    .map(crate::tools::browser_cdp::base64_decode)
                    .or_else(|| {
                        item.get("value")
                            .and_then(Value::as_str)
                            .map(|s| s.as_bytes().to_vec())
                    })
                    .unwrap_or_default();
                ProtoValue::Bytes(bytes)
            }
            "message" | "object" => {
                let nested = item
                    .get("fields")
                    .and_then(Value::as_array)
                    .map(|a| proto_values(a))
                    .unwrap_or_default();
                ProtoValue::Message(nested)
            }
            _ => ProtoValue::String(
                item.get("value")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
        };
        out.push((number, value));
    }
    out
}

pub struct GrpcWebCall;

impl Tool for GrpcWebCall {
    fn name(&self) -> &'static str {
        "grpc_web_call"
    }

    fn description(&self) -> &'static str {
        "Make a unary gRPC-web call: encode protobuf fields or a base64 payload into a \
         gRPC-web frame, send it with the gRPC-web headers, decode response frames/trailers \
         and protobuf fields using an optional minimal JSON schema."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "full https://host/package.Service/Method URL"},
                "body_base64": {"type": "string", "description": "raw protobuf payload in base64"},
                "fields": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "protobuf fields: [{number,type,value|base64|fields}]"
                },
                "schema": {"type": "object", "description": "minimal response schema: {fields:{name:{number,type,fields?}}}"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "bearer": {"type": "string"},
                "text_mode": {"type": "boolean", "description": "use grpc-web-text base64 framing, default false"},
                "timeout_ms": {"type": "integer", "description": "default 20000"}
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
            let url = ctx.substitute_secrets(&super::str_field(&input, "url")?);
            ctx.check_scope(&url)?;
            let payload = if let Some(b64) = input.get("body_base64").and_then(Value::as_str) {
                crate::tools::browser_cdp::base64_decode(b64)
            } else if let Some(items) = input.get("fields").and_then(Value::as_array) {
                encode_message(&proto_values(items))
            } else {
                Vec::new()
            };
            let framed = grpc_web_frame(&payload, false);
            let text_mode = input.get("text_mode").and_then(Value::as_bool).unwrap_or(false);
            let wire_body = if text_mode {
                crate::tools::browser_cdp::base64_encode(&framed).into_bytes()
            } else {
                framed
            };
            let timeout = super::opt_u64(&input, "timeout_ms", 20_000).clamp(1_000, 60_000);
            let authority = url
                .split("://")
                .nth(1)
                .unwrap_or(&url)
                .split('/')
                .next()
                .unwrap_or(&url);
            let client = ctx.client_for_host(authority);
            let mut request = client
                .post(&url)
                .timeout(std::time::Duration::from_millis(timeout))
                .header(
                    "content-type",
                    if text_mode {
                        "application/grpc-web-text"
                    } else {
                        "application/grpc-web+proto"
                    },
                )
                .header("x-grpc-web", "1")
                .header("x-user-agent", "grpc-web-rust/1.0")
                .header("accept", "application/grpc-web+proto");
            if let Some(bearer) = input.get("bearer").and_then(Value::as_str) {
                request = request.header(
                    "authorization",
                    format!("Bearer {}", ctx.substitute_secrets(bearer)),
                );
            }
            if let Some(headers) = input.get("headers").and_then(Value::as_object) {
                for (name, value) in headers {
                    if let Some(value) = value.as_str() {
                        request = request.header(name, ctx.substitute_secrets(value));
                    }
                }
            }
            let request = request.body(wire_body.clone()).build()?;
            let sent = ctx.send_http(request, true).await?;
            let status = sent.response.status().as_u16();
            let headers = sent.response.headers().clone();
            let bytes = sent.response.bytes().await.unwrap_or_default().to_vec();
            let wire = if text_mode {
                String::from_utf8_lossy(&bytes)
                    .split_whitespace()
                    .next()
                    .map(crate::tools::browser_cdp::base64_decode)
                    .unwrap_or_else(|| bytes.clone())
            } else {
                bytes.clone()
            };
            let reply = decode_grpc_web(&wire);
            let schema = input.get("schema");
            let decoded = if let Some(frame) = reply.frames.first() {
                if let Some(schema) = schema {
                    decode_protobuf_typed(frame, schema)
                } else {
                    json!(lantern_core::protocol::decode_protobuf(frame))
                }
            } else {
                json!(null)
            };
            let request_id = ctx.capture_http(
                "grpc_web_call",
                "GRPC",
                &url,
                serde_json::json!({"_lantern": {"content_type": if text_mode { "application/grpc-web-text" } else { "application/grpc-web+proto" }}}),
                &crate::tools::browser_cdp::base64_encode(&wire_body),
                i64::from(status),
                super::headers_json(&headers),
                &crate::tools::browser_cdp::base64_encode(&bytes),
                "application/grpc-web",
                false,
            ).ok().flatten();
            let summary = format!(
                "grpc-web {url} -> HTTP {status}, grpc-status {}, {} frame(s)",
                reply.grpc_status.map(|n| n.to_string()).unwrap_or_else(|| "none".into()),
                reply.frames.len()
            );
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "url": url,
                    "status": status,
                    "grpc_status": reply.grpc_status,
                    "grpc_message": reply.grpc_message,
                    "trailers": reply.trailers,
                    "frames": reply.frames.iter().map(|f| crate::tools::browser_cdp::base64_encode(f)).collect::<Vec<_>>(),
                    "decoded": decoded,
                    "response_bytes": bytes.len(),
                    "headers": super::headers_json(&headers),
                    "traffic_id": request_id,
                }),
            ))
        })
    }
}

pub struct OidcHelper;

impl Tool for OidcHelper {
    fn name(&self) -> &'static str {
        "oidc_helper"
    }

    fn description(&self) -> &'static str {
        "OIDC/Auth0/Cognito helper: generate PKCE verifier/challenge, build an authorize URL, \
         exchange an authorization code at a token endpoint, inspect JWTs, or fetch an \
         OIDC discovery document."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["pkce", "authorize_url", "token_exchange", "jwt_inspect", "discover"],
                    "description": "default pkce"
                },
                "authorize_endpoint": {"type": "string"},
                "token_endpoint": {"type": "string"},
                "issuer": {"type": "string"},
                "client_id": {"type": "string"},
                "client_secret": {"type": "string"},
                "redirect_uri": {"type": "string"},
                "scope": {"type": "string", "description": "default openid profile email offline_access"},
                "state": {"type": "string"},
                "code": {"type": "string"},
                "code_verifier": {"type": "string"},
                "token": {"type": "string"},
                "domain": {"type": "string", "description": "Auth0/Cognito domain for URL construction"},
                "extra_params": {"type": "object", "additionalProperties": {"type": "string"}}
            }
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let action = input
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("pkce");
            match action {
                "pkce" => {
                    let verifier = super::opt_str_field(&input, "code_verifier")
                        .unwrap_or_else(random_pkce_verifier);
                    let challenge = pkce_challenge(&verifier);
                    Ok(ToolOutput::ok(
                        "PKCE pair generated".to_string(),
                        json!({"code_verifier": verifier, "code_challenge": challenge, "method": "S256"}),
                    ))
                }
                "jwt_inspect" => {
                    let token = super::str_field(&input, "token")?;
                    let inspected = jwt_inspect(&token);
                    Ok(ToolOutput::ok(
                        format!(
                            "jwt alg={} expired={}",
                            inspected["alg"].as_str().unwrap_or("unknown"),
                            inspected["expired"].as_bool().map(|b| b.to_string()).unwrap_or_else(|| "unknown".into())
                        ),
                        inspected,
                    ))
                }
                "authorize_url" => {
                    let endpoint = super::opt_str_field(&input, "authorize_endpoint")
                        .or_else(|| {
                            input.get("domain").and_then(Value::as_str).map(|d| {
                                format!("https://{}/authorize", d.trim_end_matches('/'))
                            })
                        })
                        .ok_or_else(|| anyhow::anyhow!("authorize_url needs authorize_endpoint or domain"))?;
                    let client_id = super::str_field(&input, "client_id")?;
                    let redirect_uri = super::opt_str_field(&input, "redirect_uri")
                        .unwrap_or_else(|| "http://localhost:3000/callback".into());
                    let verifier = super::opt_str_field(&input, "code_verifier")
                        .unwrap_or_else(random_pkce_verifier);
                    let challenge = pkce_challenge(&verifier);
                    let state = super::opt_str_field(&input, "state")
                        .unwrap_or_else(|| base64url_encode(format!("st-{}", std::process::id()).as_bytes()));
                    let scope = super::opt_str_field(&input, "scope")
                        .unwrap_or_else(|| "openid profile email offline_access".into());
                    let mut url = reqwest::Url::parse(&endpoint)?;
                    {
                        let mut q = url.query_pairs_mut();
                        q.append_pair("response_type", "code")
                            .append_pair("client_id", &client_id)
                            .append_pair("redirect_uri", &redirect_uri)
                            .append_pair("scope", &scope)
                            .append_pair("state", &state)
                            .append_pair("code_challenge", &challenge)
                            .append_pair("code_challenge_method", "S256");
                        if let Some(domain) = input.get("domain").and_then(Value::as_str) {
                            if domain.contains("cognito") {
                                q.append_pair("identity_provider", "COGNITO");
                            }
                        }
                        if let Some(extra) = input.get("extra_params").and_then(Value::as_object) {
                            for (k, v) in extra {
                                if let Some(v) = v.as_str() {
                                    q.append_pair(k, v);
                                }
                            }
                        }
                    }
                    Ok(ToolOutput::ok(
                        "authorize URL built".to_string(),
                        json!({
                            "url": url.to_string(),
                            "code_verifier": verifier,
                            "code_challenge": challenge,
                            "state": state,
                        }),
                    ))
                }
                "token_exchange" => {
                    let endpoint = super::str_field(&input, "token_endpoint")?;
                    let code = super::str_field(&input, "code")?;
                    let client_id = super::str_field(&input, "client_id")?;
                    let verifier = input.get("code_verifier").and_then(Value::as_str).unwrap_or("");
                    let redirect_uri = input.get("redirect_uri").and_then(Value::as_str).unwrap_or("");
                    let mut form: Vec<(&str, String)> = vec![
                        ("grant_type", "authorization_code".to_string()),
                        ("code", code),
                        ("client_id", client_id),
                    ];
                    if !verifier.is_empty() {
                        form.push(("code_verifier", verifier.to_string()));
                    }
                    if !redirect_uri.is_empty() {
                        form.push(("redirect_uri", redirect_uri.to_string()));
                    }
                    if let Some(secret) = input.get("client_secret").and_then(Value::as_str) {
                        form.push(("client_secret", ctx.substitute_secrets(secret)));
                    }
                    ctx.check_scope(&endpoint)?;
                    let authority = endpoint
                        .split("://")
                        .nth(1)
                        .unwrap_or(&endpoint)
                        .split('/')
                        .next()
                        .unwrap_or(&endpoint);
                    let request = ctx
                        .client_for_host(authority)
                        .post(&endpoint)
                        .header("accept", "application/json")
                        .form(&form)
                        .build()?;
                    let sent = ctx.send_http(request, true).await?;
                    let status = sent.response.status().as_u16();
                    let headers = sent.response.headers().clone();
                    let text = sent.response.text().await.unwrap_or_default();
                    let parsed = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({"raw": text}));
                    let traffic_id = ctx.capture_http(
                        "oidc_helper",
                        "POST",
                        &endpoint,
                        serde_json::json!({"grant_type": "authorization_code"}),
                        &serde_json::to_string(&form).unwrap_or_default(),
                        i64::from(status),
                        super::headers_json(&headers),
                        &text,
                        "application/json",
                        false,
                    ).ok().flatten();
                    let access_token = parsed.get("access_token").and_then(Value::as_str);
                    let access_jwt = access_token.map(jwt_inspect);
                    Ok(ToolOutput::ok(
                        format!("token exchange HTTP {status}"),
                        json!({
                            "status": status,
                            "token_response": parsed,
                            "access_jwt": access_jwt,
                            "traffic_id": traffic_id,
                        }),
                    ))
                }
                "discover" => {
                    let issuer = super::opt_str_field(&input, "issuer")
                        .or_else(|| super::opt_str_field(&input, "domain").map(|d| format!("https://{d}")))
                        .ok_or_else(|| anyhow::anyhow!("discover needs issuer or domain"))?;
                    let url = if issuer.ends_with("openid-configuration") {
                        issuer
                    } else {
                        format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'))
                    };
                    ctx.check_scope(&url)?;
                    let authority = url
                        .split("://")
                        .nth(1)
                        .unwrap_or(&url)
                        .split('/')
                        .next()
                        .unwrap_or(&url);
                    let request = ctx.client_for_host(authority).get(&url).build()?;
                    let sent = ctx.send_http(request, true).await?;
                    let status = sent.response.status().as_u16();
                    let headers = sent.response.headers().clone();
                    let text = sent.response.text().await.unwrap_or_default();
                    let parsed = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({"raw": text}));
                    let traffic_id = ctx.capture_http(
                        "oidc_helper",
                        "GET",
                        &url,
                        serde_json::json!({}),
                        "",
                        i64::from(status),
                        super::headers_json(&headers),
                        &text,
                        "application/json",
                        false,
                    ).ok().flatten();
                    Ok(ToolOutput::ok(
                        format!("oidc discovery HTTP {status}"),
                        json!({"url": url, "status": status, "document": parsed, "traffic_id": traffic_id}),
                    ))
                }
                other => anyhow::bail!(
                    "unknown oidc_helper action `{other}`; use pkce, authorize_url, token_exchange, jwt_inspect or discover"
                ),
            }
        })
    }
}

pub struct LeakLookup;

impl Tool for LeakLookup {
    fn name(&self) -> &'static str {
        "leak_lookup"
    }

    fn description(&self) -> &'static str {
        "Search public code for leaked credentials or domain strings. Uses GitHub code search \
         when GITHUB_TOKEN or a token argument is configured, otherwise falls back to grep.app."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "search query, e.g. domain name or key fragment"},
                "token": {"type": "string", "description": "GitHub token, defaults to GITHUB_TOKEN/GH_TOKEN env"},
                "limit": {"type": "integer", "description": "default 10"},
                "provider": {"type": "string", "enum": ["auto", "github", "grepapp"], "description": "default auto"}
            },
            "required": ["query"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let query = super::str_field(&input, "query")?;
            let limit = super::opt_u64(&input, "limit", 10).clamp(1, 50) as usize;
            let token = super::opt_str_field(&input, "token")
                .or_else(|| std::env::var("GITHUB_TOKEN").ok())
                .or_else(|| std::env::var("GH_TOKEN").ok())
                .filter(|s| !s.trim().is_empty());
            let provider = input
                .get("provider")
                .and_then(Value::as_str)
                .unwrap_or("auto");
            let use_github = provider == "github" || (provider == "auto" && token.is_some());
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .user_agent("lantern-leak-lookup")
                .build()?;
            let (url, source) = if use_github {
                let q = query.replace(' ', "+");
                (
                    format!(
                        "https://api.github.com/search/code?q={}&per_page={}",
                        urlencode(&q),
                        limit
                    ),
                    "github",
                )
            } else {
                (
                    format!("https://grep.app/api/search?q={}", urlencode(&query)),
                    "grepapp",
                )
            };
            let mut request = client.get(&url).header("accept", "application/json");
            if use_github {
                if let Some(token) = &token {
                    request = request
                        .header("authorization", format!("Bearer {token}"))
                        .header("x-github-api-version", "2022-11-28");
                }
            }
            let sent = request.send().await?;
            let status = sent.status().as_u16();
            let headers = super::headers_json(sent.headers());
            let text = sent.text().await.unwrap_or_default();
            let parsed = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({"raw": text}));
            let hits: Vec<Value> = if source == "github" {
                parsed
                    .get("items")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .take(limit)
                            .map(|i| {
                                json!({
                                    "name": i.get("name"),
                                    "path": i.get("path"),
                                    "repository": i.pointer("/repository/full_name"),
                                    "url": i.get("html_url"),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                parsed
                    .pointer("/hits/hits")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .take(limit)
                            .map(|i| {
                                json!({
                                    "repository": i.pointer("/repo/raw"),
                                    "path": i.get("path"),
                                    "branch": i.get("branch"),
                                    "snippet": i.pointer("/content/snippet"),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let traffic_id = ctx.capture_http(
                "leak_lookup",
                "GET",
                &url,
                if use_github && token.is_some() {
                    serde_json::json!({"authorization": "Bearer <token>"})
                } else {
                    serde_json::json!({})
                },
                "",
                i64::from(status),
                headers,
                &text,
                "application/json",
                false,
            ).ok().flatten();
            Ok(ToolOutput::ok(
                format!("leak_lookup {source} HTTP {status}: {} hit(s)", hits.len()),
                json!({
                    "query": query,
                    "provider": source,
                    "status": status,
                    "hits": hits,
                    "raw": parsed,
                    "traffic_id": traffic_id,
                }),
            ))
        })
    }
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn map_to_headers(map: &Map<String, Value>) -> Vec<(String, String)> {
    map.iter()
        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
        .collect()
}
