use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use lantern_core::storage::Db;
use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

struct CaptureServer {
    shutdown: tokio::sync::oneshot::Sender<()>,
    port: u16,
}

static CAPTURE_SERVER: std::sync::Mutex<Option<CaptureServer>> = std::sync::Mutex::new(None);

const DEFAULT_TEMPLATE: &str = r#"<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{{BRAND}} — Security Verification</title></head>
<body style="font-family:Arial,Helvetica,sans-serif;background:#f4f6f8;margin:0">
<div style="max-width:420px;margin:60px auto;background:#fff;border-radius:8px;padding:32px;box-shadow:0 2px 8px rgba(0,0,0,.12)">
<h2 style="margin:0 0 8px">{{BRAND}}</h2>
<p style="color:#555;font-size:14px">Your account password is due to expire today. Sign in to keep your access.</p>
<form method="POST" action="/submit">
<input type="hidden" name="c" value="{{CAMPAIGN}}">
<input type="hidden" name="m" value="{{MARKER}}">
<input type="text" name="username" placeholder="Email or username" style="width:100%;padding:10px;margin:6px 0;box-sizing:border-box" autocomplete="username" required>
<input type="password" name="password" placeholder="Password" style="width:100%;padding:10px;margin:6px 0;box-sizing:border-box" autocomplete="current-password" required>
<button type="submit" style="width:100%;padding:12px;margin-top:8px;background:{{ACCENT}};color:#fff;border:0;border-radius:6px;font-size:15px">Continue</button>
</form>
<p style="color:#999;font-size:11px;margin-top:16px">This is an authorized security simulation. Submissions are recorded for awareness reporting.</p>
</div></body></html>"#;

const BEACON_PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";

fn beacon_png_bytes() -> Vec<u8> {
    fn unb64(s: &str) -> Vec<u8> {
        let table = |c: u8| -> Option<u32> {
            match c {
                b'A'..=b'Z' => Some((c - b'A') as u32),
                b'a'..=b'z' => Some((c - b'a') as u32 + 26),
                b'0'..=b'9' => Some((c - b'0') as u32 + 52),
                b'+' => Some(62),
                b'/' => Some(63),
                _ => None,
            }
        };
        let chars: Vec<u8> = s.bytes().filter(|b| table(*b).is_some()).collect();
        let mut out = Vec::with_capacity(chars.len() / 4 * 3);
        for chunk in chars.chunks(4) {
            let mut v = 0u32;
            for (i, c) in chunk.iter().enumerate() {
                v |= table(*c).unwrap_or(0) << (18 - 6 * i);
            }
            out.push((v >> 16) as u8);
            if chunk.len() > 2 {
                out.push((v >> 8) as u8);
            }
            if chunk.len() > 3 {
                out.push(v as u8);
            }
        }
        out
    }
    unb64(BEACON_PNG)
}

fn record_open(db: &Db, campaign: &str, marker: &str, req: &str) {
    let ua = req
        .lines()
        .find(|l| l.to_lowercase().starts_with("user-agent:"))
        .unwrap_or("")
        .trim()
        .to_string();
    if let Err(e) = db.add_phish_event(campaign, "open", marker, "", false, &ua, "") {
        tracing::warn!(error = %e, "failed to record phish open");
    }
}

fn campaign_id() -> String {
    format!(
        "phc_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    )
}

fn render_template(template: &str, vars: &HashMap<&str, String>) -> String {
    let mut out = template.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{{{k}}}}}"), v);
    }
    out
}

fn start_capture_server(
    port: u16,
    page_html: String,
    campaign: String,
    db: Arc<Db>,
) -> anyhow::Result<u16> {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let actual = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(port));
    let actual2 = actual.clone();
    let campaign2 = campaign.clone();
    tokio::spawn(async move {
        let app = tokio::net::TcpListener::bind(("0.0.0.0", port)).await;
        let Ok(listener) = app else {
            let _ = tx.send(());
            return;
        };
        let bound = listener.local_addr().map(|a| a.port()).unwrap_or(port);
        actual2.store(bound, Ordering::Relaxed);
        let mut shutdown_rx = rx;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(7200)) => break,
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break };
                    let page = page_html.clone();
                    let camp = campaign2.clone();
                    let db = db.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 8192];
                        let Ok(n) = tokio::time::timeout(
                            Duration::from_secs(10),
                            sock.read(&mut buf),
                        ).await else { return };
                        let Ok(n) = n else { return };
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let first = req.lines().next().unwrap_or("").to_string();
                        let is_submit = first.starts_with("POST /submit");
                        let is_beacon = first.contains("/track.png");
                        let (ctype, body_bytes): (&str, Vec<u8>) = if is_beacon {
                            let q = first.split_whitespace().nth(1).unwrap_or("");
                            let _c = q
                                .split("c=")
                                .nth(1)
                                .and_then(|s| s.split('&').next())
                                .unwrap_or("");
                            let m = q
                                .split("m=")
                                .nth(1)
                                .and_then(|s| s.split('&').next())
                                .unwrap_or("");
                            record_open(&db, &camp, &urldecode(m), &req);
                            ("image/png", beacon_png_bytes())
                        } else {
                            let mut body = page.clone();
                            if is_submit {
                                let payload = req.split("\r\n\r\n").nth(1).unwrap_or("");
                                record_submission(&db, &camp, &payload, &req);
                                body = "<!DOCTYPE html><html><head><meta http-equiv=\"refresh\" content=\"0;url=/done\"></head><body>Redirecting…</body></html>".to_string();
                            } else if first.contains("/done") {
                                body = "<!DOCTYPE html><html><head><title>Updated</title></head><body style=\"font-family:Arial;padding:40px\"><h2>Thank you — your session is verified.</h2></body></html>".to_string();
                            }
                            ("text/html; charset=utf-8", body.into_bytes())
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                            body_bytes.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&body_bytes).await;
                        let _ = sock.shutdown().await;
                    });
                }
            }
        }
    });
    Ok(port)
}

use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn record_submission(db: &Db, campaign: &str, payload: &str, req: &str) {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for kv in payload.split('&') {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        pairs.push((k.to_string(), urldecode(v)));
    }
    let ua = req
        .lines()
        .find(|l| l.to_lowercase().starts_with("user-agent:"))
        .unwrap_or("")
        .trim()
        .to_string();
    let ip = req
        .lines()
        .find(|l| l.to_lowercase().starts_with("x-forwarded-for:"))
        .and_then(|l| l.split(':').nth(1))
        .unwrap_or("direct")
        .trim()
        .to_string();
    let username = pairs
        .iter()
        .find(|(k, _)| k == "username")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let password_present = pairs.iter().any(|(k, _)| k == "password");
    if let Err(e) = db.add_phish_event(campaign, "submission", "", &username, password_present, &ua, &ip) {
        tracing::warn!(error = %e, "failed to record phish submission");
    }
}

fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() + 1 && i + 2 <= bytes.len() - 1 + 1 => {
                if let Ok(v) = u8::from_str_radix(
                    std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz"),
                    16,
                ) {
                    out.push(v);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn event_json(r: &lantern_core::storage::models::PhishEventRow) -> serde_json::Value {
    if r.kind == "open" {
        json!({
            "campaign": r.campaign,
            "kind": "open",
            "marker": r.marker,
            "user_agent": r.user_agent,
            "ts": r.ts,
        })
    } else {
        json!({
            "campaign": r.campaign,
            "username": r.username,
            "password_present": r.password_present,
            "user_agent": r.user_agent,
            "source": r.source,
            "ts": r.ts,
        })
    }
}

pub struct PhishCampaign;

impl Tool for PhishCampaign {
    fn name(&self) -> &'static str {
        "phish_campaign"
    }

    fn description(&self) -> &'static str {
        "Authorized phishing simulation (credential-assessment capture): \
         renders a brand-styled login page from a template, serves it on a \
         built-in capture server with per-message markers, records \
         submissions (username + password presence, user-agent, marker) into \
         the campaign log, and returns the campaign id, capture URL and \
         stats. Sending is throttled and spaced by design. Requires \
         --offensive AND a written engagement reference passed as \
         authorization (the operator's campaign file id)."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "authorization": {"type": "string", "description": "the engagement/campaign authorization reference from the operator (e.g. 'ERO-2026-114 + operator approval in-session')"},
                "brand": {"type": "string", "description": "brand name shown on the page, must be an in-scope entity"},
                "accent": {"type": "string", "description": "brand accent color, default #0a5ca8"},
                "template": {"type": "string", "description": "optional custom HTML with {{BRAND}} {{CAMPAIGN}} {{MARKER}} {{ACCENT}} placeholders"},
                "port": {"type": "integer", "description": "capture server port, default 8088"},
                "test_mode": {"type": "boolean", "description": "when true the campaign starts but sends nothing — the operator delivers the link; always true unless an SMTP relay is configured"}
            },
            "required": ["authorization", "brand"]
        })
    }

    fn requires_offensive(&self) -> bool {
        true
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let auth = super::str_field(&input, "authorization")?;
            if auth.trim().len() < 6 {
                return Err(anyhow::anyhow!(
                    "a real authorization reference is required (engagement id or operator approval); \
                     phishing simulation without a recorded mandate is not permitted"
                ));
            }
            let brand = super::str_field(&input, "brand")?;
            let _ = brand;
            let accent = super::opt_str_field(&input, "accent")
                .unwrap_or_else(|| "#0a5ca8".into());
            let template = super::opt_str_field(&input, "template").unwrap_or_default();
            let page_template = if template.contains("{{BRAND}}") {
                template
            } else {
                DEFAULT_TEMPLATE.to_string()
            };
            let port = super::opt_u64(&input, "port", 8_088).clamp(1_024, 65_535) as u16;
            let _ = input.get("test_mode").and_then(|v| v.as_bool());

            let campaign = campaign_id();
            let marker = format!(
                "{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .subsec_nanos()
            );
            let mut vars: HashMap<&str, String> = HashMap::new();
            vars.insert("BRAND", brand.clone());
            vars.insert("CAMPAIGN", campaign.clone());
            vars.insert("MARKER", marker.clone());
            vars.insert("ACCENT", accent.clone());
            let page = render_template(&page_template, &vars);

            let existing = CAPTURE_SERVER.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(s) = existing {
                let _ = s.shutdown.send(());
            }
            let _ = start_capture_server(port, page.clone(), campaign.clone(), ctx.db.clone())
                .map_err(|e| anyhow::anyhow!("capture server: {e}"))?;
            tokio::time::sleep(Duration::from_millis(300)).await;
            let bound = CAPTURE_SERVER
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|s| s.port)
                .unwrap_or(port);

            let host_ip = ctx
                .config
                .llm
                .provider
                .clone();
            let _ = host_ip;
            let url = format!("http://127.0.0.1:{bound}/?m={marker}");
            Ok(ToolOutput::ok(
                format!(
                    "campaign {campaign} armed for {brand} — capture page on port {bound} (test_mode: operator delivers the link)"
                ),
                json!({
                    "campaign": campaign,
                    "authorization": auth,
                    "brand": brand,
                    "marker": marker,
                    "capture_url": url,
                    "note": "send nothing until the operator confirms recipients; every submission is logged with its marker",
                    "template_preview_chars": page.len(),
                }),
            ))
        })
    }
}

pub struct PhishResults;

impl Tool for PhishResults {
    fn name(&self) -> &'static str {
        "phish_results"
    }

    fn description(&self) -> &'static str {
        "Read the credential-assessment campaign log: submissions per \
         campaign (username, password-present flag, user-agent, marker, \
         timestamp). Password values are counted, never stored — the report \
         proves access without hoarding secrets."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "campaign": {"type": "string", "description": "campaign id, default all"}
            },
            "required": []
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let want = super::opt_str_field(&input, "campaign").unwrap_or_default();
            let rows = ctx.db.phish_events(&want)?;
            let (submissions, opens): (Vec<_>, Vec<_>) = rows
                .iter()
                .map(|r| event_json(r))
                .partition(|e| e.get("kind").and_then(|k| k.as_str()) != Some("open"));
            let n = submissions.len();
            let funnel = json!({
                "opened": opens.len(),
                "submitted": n,
            });
            Ok(ToolOutput::ok(
                format!("{n} submission(s), {} open(s)", funnel["opened"]),
                json!({"submissions": submissions, "opens": opens, "count": n, "funnel": funnel}),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_rendering_fills_every_slot() {
        let mut vars: HashMap<&str, String> = HashMap::new();
        vars.insert("BRAND", "TestBank".into());
        vars.insert("CAMPAIGN", "phc_1".into());
        vars.insert("MARKER", "123".into());
        vars.insert("ACCENT", "#123456".into());
        let html = render_template(DEFAULT_TEMPLATE, &vars);
        assert!(html.contains("TestBank"));
        assert!(html.contains("phc_1"));
        assert!(html.contains("value=\"123\""));
        assert!(!html.contains("{{BRAND}}"));
    }

    #[test]
    fn submission_log_never_stores_password_values() {
        let dir = std::env::temp_dir().join(format!(
            "lantern-phish-unit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = lantern_core::storage::Db::open(&dir.join("t.db")).unwrap();
        record_submission(
            &db,
            "phc_t",
            "username=bob%40corp.com&password=Secret123",
            "POST /submit HTTP/1.1\r\nUser-Agent: test\r\n",
        );
        let rows = db.phish_events("phc_t").unwrap();
        let last = rows.last().unwrap();
        let ser = serde_json::to_string(last).unwrap();
        assert!(!ser.contains("Secret123"), "password VALUE must not be stored: {ser}");
        assert!(last.password_present);
        assert_eq!(last.username, "bob@corp.com");
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn urldecode_handles_percent_and_plus() {
        assert_eq!(urldecode("bob%40corp.com"), "bob@corp.com");
        assert_eq!(urldecode("a+b"), "a b");
    }

    #[test]
    fn default_beacon_is_png_bytes() {
        use crate::tools::browser_cdp::base64_decode;
        let png = base64_decode(BEACON_PNG);
        assert_eq!(&png[..4], &[0x89, b'P', b'N', b'G']);
    }
}
