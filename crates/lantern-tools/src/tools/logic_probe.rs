use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::{json, Value};
use std::time::Duration;

const BASE_DELAY_MS: u64 = 800;
const JITTER_MS: u64 = 200;
const DEFAULT_MAX_TAMPERS: usize = 8;
const HARD_MAX_TAMPERS: usize = 16;

const V_CONFIRMED: &str = "TRUST-BOUNDARY CONFIRMED";
const V_REVALIDATED: &str = "SERVER-REVALIDATED";
const V_REJECTED: &str = "REJECTED";
const V_UNVERIFIED: &str = "ACCEPTED-UNVERIFIED";
const V_DISPLAY_MISSING: &str = "DISPLAY-MISSING";
const V_ERROR: &str = "TRANSPORT-ERROR";

struct Tamper {
    field: String,
    kind: &'static str,
    from: Value,
    to: Value,
}

struct SessionAuth {
    cookie: Option<String>,
    header: Option<(String, String)>,
}

struct SendResult {
    status: u16,
    body: String,
    traffic: Option<i64>,
}

pub struct LogicProbe;

impl Tool for LogicProbe {
    fn name(&self) -> &'static str {
        "logic_probe"
    }

    fn description(&self) -> &'static str {
        "Business-logic abuse probe for an AUTHENTICATED transaction endpoint: send the \
         legitimate baseline request with the test session, then run a tamper matrix over \
         transaction-shaped fields (amount +-1/x10/zero/negative, id swaps, enum siblings) \
         plus an identical-request replay for double-spend. A tamper is TRUST-BOUNDARY \
         CONFIRMED only when the server accepted it AND a display endpoint shows the tampered \
         value persisted, proving the server executed client-controlled values without \
         re-validation. Every request is captured as evidence; mutations require confirm_action."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "authorization": {"type": "string", "description": "required auth header line for the test session, e.g. `Cookie: sid=...` or `Authorization: Bearer ...`"},
                "url": {"type": "string", "description": "in-scope base URL, e.g. https://app.example.com"},
                "import_cookies": {"type": "object", "description": "authorized test-session cookies as {name: value}; merged into the Cookie header on every request"},
                "probe_path": {"type": "string", "description": "transaction endpoint path, e.g. /api/transfer"},
                "method": {"type": "string", "description": "HTTP method for the probe (default POST)"},
                "baseline_body": {"type": "object", "description": "the legitimate JSON body captured from the real transaction"},
                "tamper_fields": {"type": "array", "items": {"type": "string"}, "description": "fields to tamper; omit to auto-detect numeric/id/enum fields in baseline_body"},
                "alt_ids": {"type": "object", "description": "sibling id values per field, e.g. {\"recipient_id\": 3}; numeric ids default to value+1"},
                "display_path": {"type": "string", "description": "GET path where the recorded state is read back, e.g. /api/balance"},
                "display_field": {"type": "string", "description": "dotted path into the display JSON holding the persisted value, e.g. ledger.last_amount; defaults to the tampered field name"},
                "confirm_action": {"type": "boolean", "description": "required true to send mutation requests (default false: dry run, nothing is sent)"},
                "max_tampers": {"type": "integer", "description": "cap on tamper requests per run (default 8, hard max 16)"}
            },
            "required": ["authorization", "url", "probe_path"]
        })
    }

    fn requires_offensive(&self) -> bool {
        true
    }

    fn execute<'a>(
        &'a self,
        input: Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move { run(input, ctx).await })
    }
}

fn pacing_delay() -> Duration {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::from(d.subsec_nanos()))
        .unwrap_or(0);
    Duration::from_millis(BASE_DELAY_MS + nanos % (JITTER_MS + 1))
}

fn join_path(base: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

fn parse_cookie_pairs(raw: &str) -> Vec<(String, String)> {
    raw.split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

fn resolve_session(input: &Value) -> anyhow::Result<SessionAuth> {
    let auth_line = super::str_field(input, "authorization")?;
    let (name, value) = auth_line.split_once(':').ok_or_else(|| {
        anyhow::anyhow!(
            "`authorization` must look like `Name: value` (e.g. `Cookie: sid=...` or `Authorization: Bearer ...`)"
        )
    })?;
    let name = name.trim().to_string();
    let value = value.trim().to_string();
    let mut pairs: Vec<(String, String)> = Vec::new();
    if name.eq_ignore_ascii_case("cookie") {
        pairs.extend(parse_cookie_pairs(&value));
    }
    if let Some(cookies) = input.get("import_cookies").and_then(|v| v.as_object()) {
        for (k, v) in cookies {
            if let Some(s) = v.as_str() {
                pairs.push((k.clone(), s.to_string()));
            }
        }
    }
    let cookie = if pairs.is_empty() {
        None
    } else {
        Some(
            pairs
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    };
    let header = if name.eq_ignore_ascii_case("cookie") {
        None
    } else {
        Some((name, value))
    };
    Ok(SessionAuth { cookie, header })
}

fn is_id_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "id" || n.ends_with("_id") || n.contains("account") || n.contains("recipient")
}

fn is_enum_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("type")
        || n.contains("currency")
        || n.contains("status")
        || n.contains("category")
        || n.contains("state")
}

fn find_sibling(v: &Value, key: &str, current: &str) -> Option<String> {
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                if k == key {
                    if let Some(s) = val.as_str() {
                        if s != current {
                            return Some(s.to_string());
                        }
                    }
                }
            }
            map.values().find_map(|val| find_sibling(val, key, current))
        }
        Value::Array(items) => items.iter().find_map(|i| find_sibling(i, key, current)),
        _ => None,
    }
}

fn build_tampers(
    baseline: &serde_json::Map<String, Value>,
    selected: Option<&[String]>,
    alt_ids: &serde_json::Map<String, Value>,
    baseline_resp: &Value,
    cap: usize,
) -> Vec<Tamper> {
    let mut out: Vec<Tamper> = Vec::new();
    for (key, value) in baseline {
        if let Some(sel) = selected {
            if !sel.iter().any(|s| s == key) {
                continue;
            }
        }
        if let Some(n) = value.as_i64() {
            if is_id_field(key) {
                let to = alt_ids
                    .get(key)
                    .cloned()
                    .or_else(|| alt_ids.get("id").cloned())
                    .unwrap_or(json!(n.saturating_add(1)));
                out.push(Tamper {
                    field: key.clone(),
                    kind: "id",
                    from: value.clone(),
                    to,
                });
            } else {
                for to in [
                    json!(n.saturating_add(1)),
                    json!(n.saturating_sub(1)),
                    json!(n.saturating_mul(10)),
                    json!(0),
                    json!(n.wrapping_neg()),
                ] {
                    if *value == to {
                        continue;
                    }
                    out.push(Tamper {
                        field: key.clone(),
                        kind: "numeric",
                        from: value.clone(),
                        to,
                    });
                }
            }
        } else if let Some(s) = value.as_str() {
            if is_enum_field(key) {
                if let Some(sibling) = find_sibling(baseline_resp, key, s) {
                    out.push(Tamper {
                        field: key.clone(),
                        kind: "enum",
                        from: value.clone(),
                        to: json!(sibling),
                    });
                }
            } else if is_id_field(key) {
                if let Some(alt) = alt_ids.get(key).and_then(|v| v.as_str()) {
                    out.push(Tamper {
                        field: key.clone(),
                        kind: "id",
                        from: value.clone(),
                        to: json!(alt),
                    });
                }
            }
        }
        if out.len() >= cap {
            break;
        }
    }
    out.truncate(cap);
    out
}

fn lookup_path<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = v;
    for part in path.split('.') {
        cur = cur.get(part)?;
    }
    Some(cur)
}

fn build_json_request(
    method: &str,
    url: &str,
    body: Option<&Value>,
    cookie: Option<&str>,
    auth: Option<&(String, String)>,
) -> anyhow::Result<reqwest::Request> {
    let parsed = url.parse::<reqwest::Url>()?;
    let m = match method {
        "GET" => reqwest::Method::GET,
        "POST" => reqwest::Method::POST,
        "PUT" => reqwest::Method::PUT,
        "PATCH" => reqwest::Method::PATCH,
        "DELETE" => reqwest::Method::DELETE,
        "HEAD" => reqwest::Method::HEAD,
        other => anyhow::bail!("unsupported method {other}"),
    };
    let mut req = reqwest::Request::new(m, parsed);
    *req.timeout_mut() = Some(Duration::from_secs(20));
    if let Some(b) = body {
        *req.body_mut() = Some(b.to_string().into());
        req.headers_mut().insert(
            reqwest::header::CONTENT_TYPE,
            reqwest::header::HeaderValue::from_static("application/json"),
        );
    }
    if let Some(c) = cookie {
        req.headers_mut().insert(
            reqwest::header::COOKIE,
            reqwest::header::HeaderValue::from_str(c)?,
        );
    }
    if let Some((name, value)) = auth {
        let hn = reqwest::header::HeaderName::from_bytes(name.as_bytes())?;
        let hv = reqwest::header::HeaderValue::from_str(value)?;
        req.headers_mut().insert(hn, hv);
    }
    Ok(req)
}

async fn send_and_capture(
    ctx: &ToolCtx,
    method: &str,
    url: &str,
    body: Option<&Value>,
    session: &SessionAuth,
) -> anyhow::Result<SendResult> {
    ctx.check_scope(url)?;
    let req = build_json_request(
        method,
        url,
        body,
        session.cookie.as_deref(),
        session.header.as_ref(),
    )?;
    let req_headers = super::headers_json(req.headers());
    let body_wire = body.map(|b| b.to_string()).unwrap_or_default();
    let sent = ctx.send_http(req, false).await?;
    let status = sent.response.status().as_u16();
    let resp_headers = super::headers_json(sent.response.headers());
    let text = sent.response.text().await.unwrap_or_default();
    let traffic = ctx
        .capture_http(
            "logic_probe",
            method,
            url,
            req_headers,
            &body_wire,
            i64::from(status),
            resp_headers,
            &text,
            "application/json",
            false,
        )
        .unwrap_or(None);
    Ok(SendResult {
        status,
        body: text,
        traffic,
    })
}

async fn fetch_display(
    ctx: &ToolCtx,
    base: &str,
    display_path: &str,
    session: &SessionAuth,
) -> anyhow::Result<Option<(u16, Value)>> {
    let url = join_path(base, display_path);
    let res = send_and_capture(ctx, "GET", &url, None, session).await?;
    let parsed = serde_json::from_str::<Value>(&res.body).ok();
    Ok(parsed.map(|p| (res.status, p)))
}

async fn run(input: Value, ctx: &ToolCtx) -> anyhow::Result<ToolOutput> {
    let confirm = input
        .get("confirm_action")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let method = super::opt_str_field(&input, "method")
        .unwrap_or_else(|| "POST".to_string())
        .to_ascii_uppercase();
    let mutation = !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS");
    if mutation && !confirm {
        return Ok(ToolOutput::ok(
            "skipped: logic_probe sends transaction-shaped mutations; re-run with confirm_action: true",
            json!({"skipped": true, "reason": "confirm_action not set; no requests sent"}),
        ));
    }
    let base = super::str_field(&input, "url")?
        .trim_end_matches('/')
        .to_string();
    let probe_path = super::str_field(&input, "probe_path")?;
    let probe_url = join_path(&base, &probe_path);
    let session = resolve_session(&input)?;
    let baseline_body = input.get("baseline_body").cloned().unwrap_or(json!({}));
    let baseline_obj = baseline_body
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("`baseline_body` must be a JSON object"))?
        .clone();
    let display_path = super::opt_str_field(&input, "display_path");
    let display_field = super::opt_str_field(&input, "display_field");
    let alt_ids = input
        .get("alt_ids")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let cap = super::opt_u64(&input, "max_tampers", DEFAULT_MAX_TAMPERS as u64)
        .min(HARD_MAX_TAMPERS as u64) as usize;
    let selected: Option<Vec<String>> = input
        .get("tamper_fields")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        });

    let baseline = match send_and_capture(ctx, &method, &probe_url, Some(&baseline_body), &session)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return Ok(ToolOutput::failed(format!(
                "baseline request {method} {probe_url} failed to send: {e}"
            )))
        }
    };
    if !(200..300).contains(&baseline.status) {
        let hint = if matches!(baseline.status, 401 | 403) {
            "the session was rejected; cookie-less runs cannot reach authenticated business logic, so check `import_cookies` / `authorization`"
        } else {
            "fix probe_path or baseline_body before probing"
        };
        return Ok(ToolOutput::failed(format!(
            "baseline request {method} {probe_url} returned {}; {hint}",
            baseline.status
        )));
    }
    let baseline_resp = serde_json::from_str::<Value>(&baseline.body).unwrap_or(Value::Null);

    let mut baseline_display = Value::Null;
    if let Some(dp) = &display_path {
        if let Ok(Some((_, j))) = fetch_display(ctx, &base, dp, &session).await {
            if let Some(df) = &display_field {
                if let Some(v) = lookup_path(&j, df) {
                    baseline_display = v.clone();
                }
            }
        }
    }

    let tampers = build_tampers(&baseline_obj, selected.as_deref(), &alt_ids, &baseline_resp, cap);
    let mut rows: Vec<Value> = Vec::new();
    for t in tampers {
        tokio::time::sleep(pacing_delay()).await;
        let mut body = baseline_body.clone();
        if let Some(obj) = body.as_object_mut() {
            obj.remove("idempotency_key");
            obj.insert(t.field.clone(), t.to.clone());
        }
        let row = match send_and_capture(ctx, &method, &probe_url, Some(&body), &session).await {
            Ok(res) => {
                let mut displayed = false;
                let mut executed = false;
                let mut display_value = Value::Null;
                let verdict;
                if (200..300).contains(&res.status) {
                    let path = display_field.clone().unwrap_or_else(|| t.field.clone());
                    if let Some(dp) = &display_path {
                        match fetch_display(ctx, &base, dp, &session).await {
                            Ok(Some((_, j))) => match lookup_path(&j, &path) {
                                Some(dv) => {
                                    display_value = dv.clone();
                                    displayed = true;
                                    executed = *dv == t.to;
                                    verdict = if executed { V_CONFIRMED } else { V_REVALIDATED };
                                }
                                None => verdict = V_DISPLAY_MISSING,
                            },
                            _ => verdict = V_DISPLAY_MISSING,
                        }
                    } else {
                        verdict = V_UNVERIFIED;
                    }
                } else {
                    verdict = V_REJECTED;
                }
                json!({
                    "field": t.field,
                    "kind": t.kind,
                    "from": t.from,
                    "to": t.to,
                    "response": res.status,
                    "executed": executed,
                    "displayed": displayed,
                    "display_value": display_value,
                    "verdict": verdict,
                    "evidence_id": res.traffic,
                })
            }
            Err(e) => json!({
                "field": t.field,
                "kind": t.kind,
                "from": t.from,
                "to": t.to,
                "response": 0,
                "executed": false,
                "displayed": false,
                "verdict": V_ERROR,
                "error": e.to_string(),
                "evidence_id": Value::Null,
            }),
        };
        rows.push(row);
    }

    let mut non_idem = false;
    let mut replay = json!({
        "attempts": 2,
        "accepted": 0,
        "non_idempotent": false,
        "double_spend_confirmed": false,
        "detail": "mutation replay not run",
    });
    if mutation {
        let mut accepted = 0usize;
        let mut seq: Vec<Value> = Vec::new();
        for _ in 0..2 {
            tokio::time::sleep(pacing_delay()).await;
            if let Ok(res) =
                send_and_capture(ctx, &method, &probe_url, Some(&baseline_body), &session).await
            {
                if (200..300).contains(&res.status) {
                    accepted += 1;
                }
                if let Some(dp) = &display_path {
                    if let Ok(Some((_, j))) = fetch_display(ctx, &base, dp, &session).await {
                        seq.push(j);
                    }
                }
            }
        }
        non_idem = accepted == 2 && seq.len() == 2 && seq[0] != seq[1];
        let detail = if display_path.is_none() {
            "display_path/display_field not configured; double-spend not provable from this run"
        } else if non_idem {
            "the identical request was accepted twice and server state changed again after the second application"
        } else if accepted == 2 {
            "the identical request was accepted twice with no additional state change (idempotent)"
        } else {
            "not both replays were accepted"
        };
        replay = json!({
            "attempts": 2,
            "accepted": accepted,
            "non_idempotent": non_idem,
            "double_spend_confirmed": non_idem,
            "display_sequence": seq,
            "detail": detail,
        });
    }

fn verdict_of(r: &Value) -> &str {
    r.get("verdict").and_then(|v| v.as_str()).unwrap_or("")
}
    let confirmed = rows.iter().filter(|r| verdict_of(r) == V_CONFIRMED).count();
    let revalidated = rows.iter().filter(|r| verdict_of(r) == V_REVALIDATED).count();
    let rejected = rows.iter().filter(|r| verdict_of(r) == V_REJECTED).count();
    let unverified = rows
        .iter()
        .filter(|r| verdict_of(r) == V_UNVERIFIED || verdict_of(r) == V_DISPLAY_MISSING)
        .count();
    let mut confirmed_fields: Vec<String> = rows
        .iter()
        .filter(|r| verdict_of(r) == V_CONFIRMED)
        .map(|r| {
            r.get("field")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        })
        .collect();
    confirmed_fields.sort();
    confirmed_fields.dedup();
    let mut summary = if confirmed > 0 {
        format!(
            "logic_probe: {confirmed} tamper(s) crossed the trust boundary on field(s) [{}]; {revalidated} re-validated, {rejected} rejected, {unverified} unverified",
            confirmed_fields.join(", ")
        )
    } else {
        format!(
            "logic_probe: no trust-boundary confirmation; {revalidated} re-validated, {rejected} rejected, {unverified} unverified"
        )
    };
    if non_idem {
        summary.push_str("; identical-request replay produced additional state changes (double-spend exposure)");
    }

    Ok(ToolOutput::ok(
        summary,
        json!({
            "probe_url": probe_url,
            "method": method,
            "baseline": {
                "status": baseline.status,
                "response": baseline_resp,
                "display": baseline_display,
                "evidence_id": baseline.traffic,
            },
            "tampers": rows,
            "replay": replay,
            "confirmed_fields": confirmed_fields,
            "counts": {
                "confirmed": confirmed,
                "revalidated": revalidated,
                "rejected": rejected,
                "unverified": unverified,
                "total": rows.len(),
            },
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn probe_ctx(n: u32) -> ToolCtx {
        let mut config = lantern_core::config::Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(
            std::env::temp_dir().join(format!("lantern-logic-probe-{n}-{}", std::process::id())),
        );
        config.paths.ensure().unwrap();
        let db = Arc::new(lantern_core::storage::Db::open(&config.paths.db()).unwrap());
        let budget = Arc::new(lantern_core::budget::Budget::new(config.data_cap_bytes, 0));
        let scope = Arc::new(lantern_core::scope::Scope::parse("127.0.0.1").unwrap());
        let flow = format!("flw_logic_probe_{n}");
        db.create_flow(&flow, "127.0.0.1", "127.0.0.1", &json!({}))
            .unwrap();
        ToolCtx::new(Arc::new(config), db, budget, scope, Some(flow), false).unwrap()
    }

    #[derive(Clone)]
    struct Ledger {
        balance: i64,
        last_amount: i64,
        tx_count: u32,
        last_key: Option<String>,
    }

    fn http_resp(status: &str, body: Value) -> String {
        let b = body.to_string();
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        )
    }

    async fn read_http(sock: &mut tokio::net::TcpStream) -> (String, String) {
        use tokio::io::AsyncReadExt;
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            let n = sock.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&buf).to_string();
            if let Some(pos) = text.find("\r\n\r\n") {
                let clen = text
                    .to_ascii_lowercase()
                    .split("\r\n")
                    .find(|l| l.starts_with("content-length:"))
                    .and_then(|l| l.split(':').nth(1))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if buf.len() >= pos + 4 + clen {
                    break;
                }
            }
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        (head.to_string(), body.to_string())
    }

    async fn spawn_flawed_server() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(Ledger {
            balance: 10_000,
            last_amount: 0,
            tx_count: 0,
            last_key: None,
        }));
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let state = state.clone();
                tokio::spawn(async move {
                    let (head, body) = read_http(&mut sock).await;
                    let lower = head.to_ascii_lowercase();
                    let first = head.lines().next().unwrap_or("").to_string();
                    let authed = lower.contains("cookie: sid=s1");
                    let resp = if first.starts_with("POST /transfer") {
                        if !authed {
                            http_resp("401 Unauthorized", json!({"error": "unauthorized"}))
                        } else {
                            let parsed: Value =
                                serde_json::from_str(&body).unwrap_or(json!({}));
                            let amount = parsed.get("amount").and_then(|v| v.as_i64()).unwrap_or(0);
                            let mut l = state.lock().unwrap();
                            l.balance -= amount;
                            l.last_amount = amount;
                            l.tx_count += 1;
                            http_resp("200 OK", json!({"ok": true, "amount": amount}))
                        }
                    } else if first.starts_with("GET /balance") {
                        if !authed {
                            http_resp("401 Unauthorized", json!({"error": "unauthorized"}))
                        } else {
                            let l = state.lock().unwrap();
                            http_resp(
                                "200 OK",
                                json!({
                                    "balance": l.balance,
                                    "last_amount": l.last_amount,
                                    "tx_count": l.tx_count
                                }),
                            )
                        }
                    } else {
                        http_resp("404 Not Found", json!({"error": "not found"}))
                    };
                    use tokio::io::AsyncWriteExt;
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        port
    }

    async fn spawn_strict_server() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(Ledger {
            balance: 10_000,
            last_amount: 0,
            tx_count: 0,
            last_key: None,
        }));
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let state = state.clone();
                tokio::spawn(async move {
                    let (head, body) = read_http(&mut sock).await;
                    let lower = head.to_ascii_lowercase();
                    let first = head.lines().next().unwrap_or("").to_string();
                    let authed = lower.contains("cookie: sid=s1");
                    let resp = if first.starts_with("POST /transfer") {
                        if !authed {
                            http_resp("401 Unauthorized", json!({"error": "unauthorized"}))
                        } else {
                            let parsed: Value =
                                serde_json::from_str(&body).unwrap_or(json!({}));
                            let amount = parsed.get("amount").and_then(|v| v.as_i64());
                            let key = parsed
                                .get("idempotency_key")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string());
                            match amount {
                                None => {
                                    http_resp("400 Bad Request", json!({"error": "amount required"}))
                                }
                                Some(a) if a <= 0 => http_resp(
                                    "400 Bad Request",
                                    json!({"error": "amount must be positive"}),
                                ),
                                Some(a) => {
                                    let mut l = state.lock().unwrap();
                                    let dup = key
                                        .as_ref()
                                        .is_some_and(|k| l.last_key.as_deref() == Some(k.as_str()));
                                    if dup {
                                        http_resp(
                                            "200 OK",
                                            json!({"ok": true, "duplicate": true}),
                                        )
                                    } else {
                                        let applied = a.min(500);
                                        l.last_key = key.clone();
                                        l.balance -= applied;
                                        l.last_amount = applied;
                                        l.tx_count += 1;
                                        http_resp(
                                            "200 OK",
                                            json!({"ok": true, "amount": applied}),
                                        )
                                    }
                                }
                            }
                        }
                    } else if first.starts_with("GET /balance") {
                        if !authed {
                            http_resp("401 Unauthorized", json!({"error": "unauthorized"}))
                        } else {
                            let l = state.lock().unwrap();
                            http_resp(
                                "200 OK",
                                json!({
                                    "balance": l.balance,
                                    "last_amount": l.last_amount,
                                    "tx_count": l.tx_count
                                }),
                            )
                        }
                    } else {
                        http_resp("404 Not Found", json!({"error": "not found"}))
                    };
                    use tokio::io::AsyncWriteExt;
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn flawed_transaction_api_confirms_trust_boundary_and_double_spend() {
        let port = spawn_flawed_server().await;
        let ctx = probe_ctx(1);
        let out = LogicProbe
            .execute(
                json!({
                    "authorization": "Cookie: sid=s1",
                    "url": format!("http://127.0.0.1:{port}"),
                    "import_cookies": {"sid": "s1"},
                    "probe_path": "/transfer",
                    "method": "POST",
                    "baseline_body": {"amount": 90, "recipient_id": 2},
                    "display_path": "/balance",
                    "display_field": "last_amount",
                    "confirm_action": true
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(out.ok, "{}", out.summary);
        assert_eq!(out.data["baseline"]["display"], json!(90));
        let tampers = out.data["tampers"].as_array().unwrap();
        let big = tampers
            .iter()
            .find(|r| r["to"].as_i64() == Some(900))
            .expect("x10 amount tamper");
        assert_eq!(big["verdict"], json!(V_CONFIRMED));
        assert_eq!(big["executed"], json!(true));
        assert_eq!(big["displayed"], json!(true));
        assert_eq!(big["display_value"], json!(900));
        let negative = tampers
            .iter()
            .find(|r| r["to"].as_i64() == Some(-90))
            .expect("negative amount tamper");
        assert_eq!(negative["verdict"], json!(V_CONFIRMED));
        let zero = tampers.iter().find(|r| r["to"].as_i64() == Some(0)).unwrap();
        assert_eq!(zero["verdict"], json!(V_CONFIRMED));
        let id_row = tampers
            .iter()
            .find(|r| r["field"] == json!("recipient_id"))
            .expect("auto-detected id tamper");
        assert_eq!(id_row["response"], json!(200));
        assert!(tampers
            .iter()
            .all(|r| r["evidence_id"].is_i64() || r["evidence_id"].is_null()));
        assert_eq!(out.data["counts"]["confirmed"], json!(5));
        assert_eq!(out.data["counts"]["total"], json!(6));
        let fields = out.data["confirmed_fields"].as_array().unwrap();
        assert!(fields.contains(&json!("amount")));
        assert_eq!(out.data["replay"]["accepted"], json!(2));
        assert_eq!(out.data["replay"]["non_idempotent"], json!(true));
        assert_eq!(out.data["replay"]["double_spend_confirmed"], json!(true));
        assert!(out.summary.contains("double-spend"), "{}", out.summary);
    }

    #[tokio::test]
    async fn revalidating_api_clamps_and_rejects_so_no_boundary_is_confirmed() {
        let port = spawn_strict_server().await;
        let ctx = probe_ctx(2);
        let out = LogicProbe
            .execute(
                json!({
                    "authorization": "Cookie: sid=s1",
                    "url": format!("http://127.0.0.1:{port}"),
                    "import_cookies": {"sid": "s1"},
                    "probe_path": "/transfer",
                    "method": "POST",
                    "baseline_body": {"amount": 100, "idempotency_key": "tx-001"},
                    "tamper_fields": ["amount"],
                    "display_path": "/balance",
                    "display_field": "last_amount",
                    "confirm_action": true
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(out.ok, "{}", out.summary);
        let tampers = out.data["tampers"].as_array().unwrap();
        let big = tampers
            .iter()
            .find(|r| r["to"].as_i64() == Some(1000))
            .expect("x10 amount tamper");
        assert_eq!(big["verdict"], json!(V_REVALIDATED));
        assert_eq!(big["executed"], json!(false));
        assert_eq!(big["display_value"], json!(500));
        let zero = tampers.iter().find(|r| r["to"].as_i64() == Some(0)).unwrap();
        assert_eq!(zero["verdict"], json!(V_REJECTED));
        let neg = tampers
            .iter()
            .find(|r| r["to"].as_i64() == Some(-100))
            .unwrap();
        assert_eq!(neg["verdict"], json!(V_REJECTED));
        assert_eq!(out.data["counts"]["confirmed"], json!(2));
        assert_eq!(out.data["counts"]["revalidated"], json!(1));
        assert_eq!(out.data["counts"]["rejected"], json!(2));
        assert_eq!(out.data["replay"]["accepted"], json!(2));
        assert_eq!(out.data["replay"]["non_idempotent"], json!(false));
        assert_eq!(out.data["replay"]["double_spend_confirmed"], json!(false));
        assert!(
            !out.summary.contains("double-spend"),
            "{}",
            out.summary
        );
        assert_eq!(out.data["confirmed_fields"], json!(["amount"]));
    }

    #[tokio::test]
    async fn mutations_are_skipped_without_confirm_action() {
        let port = spawn_flawed_server().await;
        let ctx = probe_ctx(3);
        let out = LogicProbe
            .execute(
                json!({
                    "authorization": "Cookie: sid=s1",
                    "url": format!("http://127.0.0.1:{port}"),
                    "import_cookies": {"sid": "s1"},
                    "probe_path": "/transfer",
                    "method": "POST",
                    "baseline_body": {"amount": 90}
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(out.ok, "{}", out.summary);
        assert_eq!(out.data["skipped"], json!(true));
        assert!(out.summary.contains("confirm_action"), "{}", out.summary);
        assert_eq!(ctx.total_network_ops(), 0, "no requests may be sent");
    }

    #[tokio::test]
    async fn cookie_less_run_fails_with_a_clear_message() {
        let port = spawn_flawed_server().await;
        let ctx = probe_ctx(4);
        let out = LogicProbe
            .execute(
                json!({
                    "authorization": "Authorization: Bearer stale-token",
                    "url": format!("http://127.0.0.1:{port}"),
                    "probe_path": "/transfer",
                    "method": "POST",
                    "baseline_body": {"amount": 90},
                    "confirm_action": true
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!out.ok, "{}", out.summary);
        assert!(out.summary.contains("401"), "{}", out.summary);
        assert!(
            out.summary.contains("import_cookies"),
            "{}",
            out.summary
        );
    }

    #[test]
    fn tamper_matrix_respects_caps_alt_ids_and_enum_siblings() {
        let baseline = json!({"amount": 90, "user_id": 7, "currency": "INR", "memo": "hi"});
        let resp = json!({"currency": "USD", "status": "ok"});
        let mut alt = serde_json::Map::new();
        alt.insert("user_id".to_string(), json!(42));
        let all = build_tampers(baseline.as_object().unwrap(), None, &alt, &resp, 16);
        assert_eq!(all.len(), 7);
        assert!(all
            .iter()
            .any(|t| t.field == "user_id" && t.to == json!(42) && t.kind == "id"));
        assert!(all
            .iter()
            .any(|t| t.field == "currency" && t.to == json!("USD") && t.kind == "enum"));
        assert!(!all.iter().any(|t| t.field == "memo"));
        assert_eq!(
            all.iter().filter(|t| t.field == "amount").count(),
            5,
            "numeric matrix is +-1, x10, zero, negative"
        );
        let capped = build_tampers(baseline.as_object().unwrap(), None, &alt, &resp, 3);
        assert_eq!(capped.len(), 3);
        let only_amount = build_tampers(
            baseline.as_object().unwrap(),
            Some(&["amount".to_string()]),
            &alt,
            &resp,
            16,
        );
        assert!(only_amount.iter().all(|t| t.field == "amount"));
    }
}
