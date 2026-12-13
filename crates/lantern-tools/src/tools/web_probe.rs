//! Deterministic web proofs that need more than one request.
//!
//! Two checks the single-request tools cannot do honestly:
//!
//! - `sqli_probe` compares a baseline against quote, boolean, time, and canary
//!   payloads with control requests. A generic 500 is recorded as a symptom,
//!   never as injection.
//! - `idor_probe` uses two supplied sessions and a canary. The victim session
//!   must return the marker first (proving the object exists and contains it);
//!   only then does the attacker session returning the same marker prove
//!   object-level access. No real user record is read.

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use regex::Regex;
use serde_json::json;
use std::time::{Duration, Instant};

/// Replace per-request anti-CSRF values so two otherwise identical bodies can
/// be compared. Structural text is preserved.
pub fn normalize_tokens(text: &str) -> String {
    let re = Regex::new(
        r#"(?i)(csrf[-_]?token|_token|authenticity_token|nonce|token)([^A-Za-z0-9]{1,6})([A-Za-z0-9+/=_\-]{8,})"#,
    )
    .expect("static regex");
    let out = re.replace_all(text, "$1$2<token>").to_string();
    // Laravel puts `_token` in a hidden input with a quoted value; the regex
    // above handles it, but a second pass covers `value="..." name="_token"`.
    let re2 =
        Regex::new(r#"(?i)(value=)(["'])[A-Za-z0-9+/=_\-]{16,}(["'])"#).expect("static regex");
    re2.replace_all(&out, "$1$2<token>$3").to_string()
}

fn inject(url: &str, param: &str, value: &str) -> String {
    if url.contains("{inject}") {
        return url.replace("{inject}", &urlencode(value));
    }
    if url.contains("{value}") {
        return url.replace("{value}", &urlencode(value));
    }
    let sep = if url.contains('?') { '&' } else { '?' };
    format!("{url}{sep}{param}={}", urlencode(value))
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

struct Fetched {
    status: u16,
    body: String,
    content_type: String,
    elapsed_ms: u64,
    traffic_id: Option<i64>,
}

async fn fetch(
    ctx: &ToolCtx,
    url: &str,
    source: &str,
    cookie: Option<&str>,
    extra_header: Option<&str>,
    timeout_ms: u64,
) -> anyhow::Result<Fetched> {
    let started = Instant::now();
    let mut request = ctx
        .http_no_redirect
        .get(url)
        .timeout(Duration::from_millis(timeout_ms))
        .header("Accept", "text/html,application/json;q=0.9,*/*;q=0.8");
    if let Some(c) = cookie {
        request = request.header("Cookie", c);
    }
    if let Some(h) = extra_header {
        if let Some((name, value)) = h.split_once(':') {
            request = request.header(name.trim(), value.trim());
        }
    }
    let request = request.build()?;
    let headers = crate::tools::headers_json(request.headers());
    let send = ctx.send_http(request, false).await?;
    let tls_verified = send.tls_verified;
    let tls_error = send.tls_error;
    let response = send.response;
    let status = response.status().as_u16();
    let resp_headers = crate::tools::headers_json(response.headers());
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let (body, truncated) = crate::fetch::read_capped_text(response, 128 * 1024).await;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let traffic_id = ctx
        .capture_http(
            source,
            "GET",
            url,
            headers,
            "",
            i64::from(status),
            resp_headers,
            &body,
            &content_type,
            truncated,
        )
        .ok()
        .flatten();
    let _ = (tls_verified, tls_error);
    Ok(Fetched {
        status,
        body,
        content_type,
        elapsed_ms,
        traffic_id,
    })
}

pub struct SqliProbe;

impl Tool for SqliProbe {
    fn name(&self) -> &'static str {
        "sqli_probe"
    }

    fn description(&self) -> &'static str {
        "Differential SQL-injection check with controls: baseline, quote, boolean \
         true/false, time delay, and an optional canary payload. Reports injection \
         only when a control-based difference appears. Never extracts data."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "absolute URL; use {inject} as the injection point or pass param"},
                "param": {"type": "string", "description": "query parameter name, default value"},
                "value": {"type": "string", "description": "baseline value, default 1"},
                "sleep_seconds": {"type": "integer", "description": "time payload delay, default 2, max 5"},
                "timeout_ms": {"type": "integer", "description": "per-request timeout, default 15000"}
            },
            "required": ["url"]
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
            let url = super::str_field(&input, "url")?;
            let authority = url
                .split("://")
                .nth(1)
                .unwrap_or(&url)
                .split('/')
                .next()
                .unwrap_or(&url);
            ctx.check_scope(authority)?;
            let param = super::opt_str_field(&input, "param").unwrap_or_else(|| "value".into());
            let value = super::opt_str_field(&input, "value").unwrap_or_else(|| "1".into());
            let sleep_s = super::opt_u64(&input, "sleep_seconds", 2).clamp(1, 5);
            let timeout_ms = super::opt_u64(&input, "timeout_ms", 15_000).clamp(2_000, 40_000);

            let baseline_url = inject(&url, &param, &value);
            let control_a = fetch(ctx, &baseline_url, "sqli_probe", None, None, timeout_ms).await?;
            let control_b = fetch(ctx, &baseline_url, "sqli_probe", None, None, timeout_ms).await?;
            let baseline_norm = normalize_tokens(&control_a.body);

            let quote_url = inject(&url, &param, &format!("{value}'"));
            let quote = fetch(ctx, &quote_url, "sqli_probe", None, None, timeout_ms).await?;

            let true_url = inject(&url, &param, &format!("{value} AND 1=1"));
            let false_url = inject(&url, &param, &format!("{value} AND 1=2"));
            let true_r = fetch(ctx, &true_url, "sqli_probe", None, None, timeout_ms).await?;
            let false_r = fetch(ctx, &false_url, "sqli_probe", None, None, timeout_ms).await?;
            let boolean_diff = true_r.status == false_r.status
                && normalize_tokens(&true_r.body) != normalize_tokens(&false_r.body);

            let time_url = inject(&url, &param, &format!("{value}' AND SLEEP({sleep_s})-- -"));
            let timed = fetch(ctx, &time_url, "sqli_probe", None, None, timeout_ms).await?;
            let time_delay = timed.elapsed_ms > control_a.elapsed_ms + sleep_s * 800;

            let mut canary_url = None;
            let mut canary_present = false;
            let mut canary_verdict = json!("not_configured");
            if let Some(canary) = ctx.canary() {
                let payload = format!("{value}' UNION SELECT '{}'-- -", canary.marker);
                let u = inject(&url, &param, &payload);
                let r = fetch(ctx, &u, "sqli_probe", None, None, timeout_ms).await?;
                canary_present = canary.contains(&r.body);
                canary_verdict = json!(if canary_present { "present" } else { "absent" });
                canary_url = Some(u);
            }

            let injected = boolean_diff || time_delay || canary_present;
            let statuses_differ = control_a.status != quote.status;
            let summary = format!(
                "SQLi {baseline_url}: injectable={injected} (boolean_diff={boolean_diff}, time_delay={time_delay}, canary={canary_present}), quote_status={}",
                quote.status
            );
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "url": url,
                    "baseline_url": baseline_url,
                    "injectable": injected,
                    "boolean_diff": boolean_diff,
                    "time_delay": time_delay,
                    "canary_present": canary_present,
                    "canary_verdict": canary_verdict,
                    "canary_url": canary_url,
                    "quote_error_symptom": quote.status >= 500,
                    "quote_status": quote.status,
                    "quote_status_differs_from_control": statuses_differ,
                    "controls": {
                        "baseline_status": [control_a.status, control_b.status],
                        "baseline_stable": baseline_norm == normalize_tokens(&control_b.body),
                        "true_status": true_r.status,
                        "false_status": false_r.status,
                        "baseline_ms": control_a.elapsed_ms,
                        "time_payload_ms": timed.elapsed_ms,
                    },
                    "traffic_ids": [control_a.traffic_id, control_b.traffic_id, quote.traffic_id, true_r.traffic_id, false_r.traffic_id, timed.traffic_id],
                    "data_extracted": false,
                }),
            ))
        })
    }
}

pub struct IdorProbe;

impl Tool for IdorProbe {
    fn name(&self) -> &'static str {
        "idor_probe"
    }

    fn description(&self) -> &'static str {
        "Two-session IDOR/BOLA proof. The victim session must return the canary \
         first; then the attacker session requests the same object. The marker in \
         the attacker response proves access. Requires a configured canary."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "victim object URL, must be in scope"},
                "victim_cookie": {"type": "string", "description": "session cookie/token for the object owner"},
                "attacker_cookie": {"type": "string", "description": "session cookie/token for the other test identity"},
                "victim_header": {"type": "string", "description": "optional extra header, e.g. 'Authorization: Bearer ...'"},
                "attacker_header": {"type": "string", "description": "optional extra header for the attacker session"},
                "timeout_ms": {"type": "integer", "description": "default 15000"}
            },
            "required": ["url", "victim_cookie", "attacker_cookie"]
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
            let url = super::str_field(&input, "url")?;
            let authority = url
                .split("://")
                .nth(1)
                .unwrap_or(&url)
                .split('/')
                .next()
                .unwrap_or(&url);
            ctx.check_scope(authority)?;
            let canary = ctx.canary().ok_or_else(|| {
                anyhow::anyhow!(
                    "idor_probe needs a canary: pass --canary <MARKER> so access is proven without reading a real record"
                )
            })?;
            let victim = super::str_field(&input, "victim_cookie")?;
            let attacker = super::str_field(&input, "attacker_cookie")?;
            let timeout_ms = super::opt_u64(&input, "timeout_ms", 15_000).clamp(2_000, 40_000);

            let victim_header = super::opt_str_field(&input, "victim_header");
            let attacker_header = super::opt_str_field(&input, "attacker_header");
            let victim_r = fetch(
                ctx,
                &url,
                "idor_probe",
                Some(&victim),
                victim_header.as_deref(),
                timeout_ms,
            )
            .await?;
            let victim_has = canary.contains(&victim_r.body);
            if !victim_has {
                return Ok(ToolOutput::ok(
                    format!(
                        "IDOR {url}: victim session did not return the canary (status {}), so the object/ownership precondition is not established; attacker check not run",
                        victim_r.status
                    ),
                    json!({
                        "url": url,
                        "proven": false,
                        "reason": "victim_canary_absent",
                        "victim_status": victim_r.status,
                        "victim_traffic_id": victim_r.traffic_id,
                        "attacker_traffic_id": null,
                        "data_extracted": false,
                    }),
                ));
            }
            let attacker_r = fetch(
                ctx,
                &url,
                "idor_probe",
                Some(&attacker),
                attacker_header.as_deref(),
                timeout_ms,
            )
            .await?;
            let attacker_has = canary.contains(&attacker_r.body);
            let summary = format!(
                "IDOR {url}: proven={attacker_has} — victim returned canary, attacker status {} {}",
                attacker_r.status,
                if attacker_has {
                    "also returned it"
                } else {
                    "did not"
                }
            );
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "url": url,
                    "proven": attacker_has,
                    "victim_canary_present": victim_has,
                    "attacker_canary_present": attacker_has,
                    "victim_status": victim_r.status,
                    "attacker_status": attacker_r.status,
                    "victim_traffic_id": victim_r.traffic_id,
                    "attacker_traffic_id": attacker_r.traffic_id,
                    "data_extracted": false,
                }),
            ))
        })
    }
}

/// A marked payload whose marker is URL-safe, so the server can echo the
/// decoded value back and the tool still recognizes it after injection.
const XSS_MARKER: &str = "LANTERN9f3a";

fn looks_like_html(content_type: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    ct.is_empty()
        || ct.contains("text/html")
        || ct.contains("application/xhtml")
        || ct.contains("javascript")
        || ct.contains("text/plain")
}

/// The pure verdict for a reflected-XSS probe: the marker is in the body, the
/// raw tag survives, nothing escaped it, and the response is a document type a
/// browser would execute.
pub fn xss_verdict(baseline: &str, probe: &str, content_type: &str) -> (bool, bool, bool) {
    let body = probe.to_ascii_lowercase();
    let reflected = probe.contains(XSS_MARKER);
    let escaped = body.contains("&lt;svg")
        || body.contains("&lt;script")
        || body.contains("&lt;img")
        || body.contains("&amp;lt;");
    let raw_tag = body.contains("<svg") || body.contains("<script") || body.contains("<img");
    let executable = reflected && raw_tag && !escaped && looks_like_html(content_type);
    let _ = baseline;
    (reflected, escaped, executable)
}

pub struct XssProbe;

impl Tool for XssProbe {
    fn name(&self) -> &'static str {
        "xss_probe"
    }

    fn description(&self) -> &'static str {
        "Reflected-XSS differential check: send a marked payload and a baseline, \
         then report `executable` only when the marker and an unescaped tag appear \
         in an HTML/JS response. A reflection that is HTML-escaped is not XSS."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "absolute URL; use {inject} as the injection point or pass param"},
                "param": {"type": "string", "description": "query parameter name, default value"},
                "value": {"type": "string", "description": "baseline value, default 1"},
                "timeout_ms": {"type": "integer", "description": "per-request timeout, default 15000"}
            },
            "required": ["url"]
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
            let url = super::str_field(&input, "url")?;
            let authority = url
                .split("://")
                .nth(1)
                .unwrap_or(&url)
                .split('/')
                .next()
                .unwrap_or(&url);
            ctx.check_scope(authority)?;
            let param = super::opt_str_field(&input, "param").unwrap_or_else(|| "value".into());
            let value = super::opt_str_field(&input, "value").unwrap_or_else(|| "1".into());
            let timeout_ms = super::opt_u64(&input, "timeout_ms", 15_000).clamp(2_000, 40_000);

            let baseline_url = inject(&url, &param, &value);
            let baseline = fetch(ctx, &baseline_url, "xss_probe", None, None, timeout_ms).await?;
            let payload = format!("\"><svg/onload=alert('{XSS_MARKER}')>");
            let probe_url = inject(&url, &param, &payload);
            let probe = fetch(ctx, &probe_url, "xss_probe", None, None, timeout_ms).await?;

            let (reflected, escaped, executable) =
                xss_verdict(&baseline.body, &probe.body, &probe.content_type);
            let summary = format!(
                "XSS {probe_url}: executable={executable} (reflected={reflected}, escaped={escaped}, content_type={})",
                probe.content_type
            );
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "url": url,
                    "baseline_url": baseline_url,
                    "probe_url": probe_url,
                    "payload": payload,
                    "reflected": reflected,
                    "html_escaped": escaped,
                    "executable": executable,
                    "content_type": probe.content_type,
                    "baseline_status": baseline.status,
                    "probe_status": probe.status,
                    "baseline_traffic_id": baseline.traffic_id,
                    "probe_traffic_id": probe.traffic_id,
                    "data_extracted": false,
                }),
            ))
        })
    }
}

/// Template payloads and the arithmetic result that proves evaluation.
const SSTI_PAYLOADS: &[(&str, &str)] = &[
    ("{{7*7}}", "jinja/twig"),
    ("${7*7}", "freemarker/jsp"),
    ("#{7*7}", "ruby/spring"),
    ("<%= 7*7 %>", "erb/ejs"),
];

/// A template engine evaluated the payload when the expected result appears and
/// the raw payload does not (evaluation replaced it).
pub fn ssti_evaluated(baseline: &str, probe: &str, payload: &str) -> bool {
    baseline.contains("49") == false && probe.contains("49") && !probe.contains(payload)
}

pub struct SstiProbe;

impl Tool for SstiProbe {
    fn name(&self) -> &'static str {
        "ssti_probe"
    }

    fn description(&self) -> &'static str {
        "Server-side template-injection check: inject `{{7*7}}`, `${7*7}`, `#{7*7}`, \
         and `<%= 7*7 %>`, and report `evaluated` only when the response contains \
         the computed `49` and not the literal payload."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "absolute URL; use {inject} as the injection point or pass param"},
                "param": {"type": "string", "description": "query parameter name, default value"},
                "value": {"type": "string", "description": "baseline value, default 1"},
                "timeout_ms": {"type": "integer", "description": "per-request timeout, default 15000"}
            },
            "required": ["url"]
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
            let url = super::str_field(&input, "url")?;
            let authority = url
                .split("://")
                .nth(1)
                .unwrap_or(&url)
                .split('/')
                .next()
                .unwrap_or(&url);
            ctx.check_scope(authority)?;
            let param = super::opt_str_field(&input, "param").unwrap_or_else(|| "value".into());
            let value = super::opt_str_field(&input, "value").unwrap_or_else(|| "1".into());
            let timeout_ms = super::opt_u64(&input, "timeout_ms", 15_000).clamp(2_000, 40_000);

            let baseline_url = inject(&url, &param, &value);
            let baseline = fetch(ctx, &baseline_url, "ssti_probe", None, None, timeout_ms).await?;

            let mut matched: Option<String> = None;
            let mut engine: Option<&str> = None;
            let mut evidence: Vec<serde_json::Value> = Vec::new();
            for (payload, name) in SSTI_PAYLOADS {
                let probe_url = inject(&url, &param, payload);
                let probe = fetch(ctx, &probe_url, "ssti_probe", None, None, timeout_ms).await?;
                let evaluated = ssti_evaluated(&baseline.body, &probe.body, payload);
                if evaluated && matched.is_none() {
                    matched = Some((*payload).to_string());
                    engine = Some(*name);
                }
                evidence.push(json!({
                    "payload": payload,
                    "engine_hint": name,
                    "evaluated": evaluated,
                    "status": probe.status,
                    "traffic_id": probe.traffic_id,
                }));
            }
            let evaluated = matched.is_some();
            let summary = format!(
                "SSTI {url}: evaluated={evaluated}{}",
                match (engine, &matched) {
                    (Some(e), Some(p)) => format!(" ({e}, payload `{p}`)"),
                    _ => String::new(),
                }
            );
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "url": url,
                    "baseline_url": baseline_url,
                    "evaluated": evaluated,
                    "matched_payload": matched,
                    "engine_hint": engine,
                    "probes": evidence,
                    "data_extracted": false,
                }),
            ))
        })
    }
}

pub struct AuthCompare;

impl Tool for AuthCompare {
    fn name(&self) -> &'static str {
        "auth_compare"
    }

    fn description(&self) -> &'static str {
        "Two-request auth-bypass comparator: send an authorized request and the \
         same request with the test credentials, then report `bypass` only when \
         the test response returns the protected content (a canary, or a body \
         identical to the authorized response)."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "absolute URL of one protected resource"},
                "authorized_header": {"type": "string", "description": "header for the known-good session, e.g. 'Authorization: Bearer ...' or 'Cookie: a=b'"},
                "test_header": {"type": "string", "description": "optional header for the test session; omit to test unauthenticated access"},
                "canary": {"type": "string", "description": "marker only the protected response contains; defaults to the flow canary"},
                "timeout_ms": {"type": "integer", "description": "per-request timeout, default 15000"}
            },
            "required": ["url", "authorized_header"]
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
            let url = super::str_field(&input, "url")?;
            let authority = url
                .split("://")
                .nth(1)
                .unwrap_or(&url)
                .split('/')
                .next()
                .unwrap_or(&url);
            ctx.check_scope(authority)?;
            let authorized_header = super::str_field(&input, "authorized_header")?;
            let test_header = super::opt_str_field(&input, "test_header");
            let timeout_ms = super::opt_u64(&input, "timeout_ms", 15_000).clamp(2_000, 40_000);
            let canary = super::opt_str_field(&input, "canary")
                .or_else(|| ctx.canary().map(|c| c.marker.clone()));

            let authorized = fetch(
                ctx,
                &url,
                "auth_compare",
                None,
                Some(&authorized_header),
                timeout_ms,
            )
            .await?;
            let test = fetch(
                ctx,
                &url,
                "auth_compare",
                None,
                test_header.as_deref(),
                timeout_ms,
            )
            .await?;

            let (bypass, reason) = if authorized.status >= 400 {
                (
                    false,
                    "authorized baseline failed; cannot attribute a difference",
                )
            } else if let Some(marker) = &canary {
                let a = authorized.body.contains(marker.as_str());
                let t = test.body.contains(marker.as_str());
                if !a {
                    (false, "authorized response did not contain the canary")
                } else if t {
                    (true, "test session returned the protected canary")
                } else {
                    (false, "test session did not return the canary")
                }
            } else if authorized.body.is_empty() {
                (false, "authorized body is empty; nothing to compare")
            } else if test.status < 400
                && normalize_tokens(&authorized.body) == normalize_tokens(&test.body)
            {
                (true, "test response body matches the authorized response")
            } else {
                (false, "test response differs from the authorized response")
            };
            let summary = format!(
                "auth_compare {url}: verdict={} — authorized {} / test {} ({reason})",
                if bypass { "bypass" } else { "denied" },
                authorized.status,
                test.status
            );
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "url": url,
                    "bypass": bypass,
                    "verdict": if bypass { "bypass" } else { "denied" },
                    "reason": reason,
                    "canary_configured": canary.is_some(),
                    "authorized_status": authorized.status,
                    "test_status": test.status,
                    "authorized_traffic_id": authorized.traffic_id,
                    "test_traffic_id": test.traffic_id,
                    "data_extracted": false,
                }),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn token_normalization_makes_csrf_only_differences_equal() {
        let a = r#"<input name="_token" value="abc123def456ghi789">"#;
        let b = r#"<input name="_token" value="zzz999yyy888xxx777">"#;
        assert_eq!(normalize_tokens(a), normalize_tokens(b));
        assert!(normalize_tokens(a).contains("name=\"_token\""));
    }

    #[test]
    fn injection_point_is_encoded() {
        assert_eq!(
            inject("https://h/p?value={inject}", "value", "1' AND 1=1"),
            "https://h/p?value=1%27+AND+1%3D1"
        );
        assert_eq!(inject("https://h/p", "value", "x"), "https://h/p?value=x");
        assert_eq!(
            inject("https://h/p?a=1", "value", "x"),
            "https://h/p?a=1&value=x"
        );
    }

    proptest! {
        #[test]
        fn normalization_is_idempotent(text in "\\PC{0,500}") {
            let once = normalize_tokens(&text);
            prop_assert_eq!(normalize_tokens(&once), once);
        }

        #[test]
        fn injected_value_never_loses_the_parameter(value in "[ -~]{0,40}") {
            let u = inject("https://h/p", "q", &value);
            prop_assert!(u.starts_with("https://h/p?q="));
        }
    }

    async fn serve<F>(mut respond: F) -> String
    where
        F: FnMut(&str) -> String + Send + 'static,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = respond(&request);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn sqli_probe_requires_a_control_difference() {
        let base = serve(|request| {
            if request.contains("1%3D2") || request.contains("1=2") {
                "different".to_string()
            } else {
                "same".to_string()
            }
        })
        .await;
        let out = SqliProbe
            .execute(
                json!({"url": format!("{base}/item"), "param": "value", "value": "53"}),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert!(out.ok, "{}", out.summary);
        assert_eq!(out.data["boolean_diff"], true, "{}", out.summary);
        assert_eq!(out.data["injectable"], true);
        assert_eq!(out.data["data_extracted"], false);
    }

    #[tokio::test]
    async fn sqli_probe_does_not_call_a_generic_error_injection() {
        let base = serve(|_| "same generic page".to_string()).await;
        let out = SqliProbe
            .execute(
                json!({"url": format!("{base}/item"), "param": "value", "value": "53"}),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["injectable"], false, "{}", out.summary);
        assert_eq!(out.data["boolean_diff"], false);
        assert_eq!(out.data["time_delay"], false);
    }

    #[tokio::test]
    async fn idor_probe_only_proves_access_with_a_canary() {
        let safe = serve(|request| {
            if request.to_ascii_lowercase().contains("cookie: victim") {
                "LANTERN-CANARY-7F3A".to_string()
            } else {
                "denied".to_string()
            }
        })
        .await;
        let ctx = super::super::test_ctx();
        ctx.set_canary(lantern_core::canary::Canary::new("LANTERN-CANARY-7F3A").unwrap());
        let out = IdorProbe
            .execute(
                json!({
                    "url": format!("{safe}/object/1"),
                    "victim_cookie": "victim=1",
                    "attacker_cookie": "attacker=1"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(out.data["proven"], false, "{}", out.summary);
        assert_eq!(out.data["victim_canary_present"], true);
        assert_eq!(out.data["attacker_canary_present"], false);
    }

    #[tokio::test]
    async fn idor_probe_proves_access_when_attacker_gets_the_canary() {
        let open = serve(|_| "LANTERN-CANARY-7F3A".to_string()).await;
        let ctx = super::super::test_ctx();
        ctx.set_canary(lantern_core::canary::Canary::new("LANTERN-CANARY-7F3A").unwrap());
        let out = IdorProbe
            .execute(
                json!({
                    "url": format!("{open}/object/1"),
                    "victim_cookie": "victim=1",
                    "attacker_cookie": "attacker=1"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(out.data["proven"], true, "{}", out.summary);
        assert_eq!(out.data["data_extracted"], false);
    }

    #[tokio::test]
    async fn idor_probe_refuses_without_a_canary() {
        let ctx = super::super::test_ctx();
        let err = IdorProbe
            .execute(
                json!({
                    "url": "http://127.0.0.1:1/object/1",
                    "victim_cookie": "victim=1",
                    "attacker_cookie": "attacker=1"
                }),
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("canary"), "{err}");
    }

    #[tokio::test]
    async fn xss_probe_requires_an_unescaped_reflection() {
        let base = serve(|request| {
            if request.contains(XSS_MARKER) {
                format!("<svg/onload=alert('{XSS_MARKER}')>")
            } else {
                "welcome".to_string()
            }
        })
        .await;
        let out = XssProbe
            .execute(
                json!({"url": format!("{base}/q"), "param": "q", "value": "hi"}),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["executable"], true, "{}", out.summary);
        assert_eq!(out.data["reflected"], true);
        assert_eq!(out.data["data_extracted"], false);
    }

    #[tokio::test]
    async fn xss_probe_rejects_an_escaped_reflection() {
        let base = serve(|request| {
            if request.contains(XSS_MARKER) {
                format!("&lt;svg/onload=alert('{XSS_MARKER}')&gt;")
            } else {
                "welcome".to_string()
            }
        })
        .await;
        let out = XssProbe
            .execute(
                json!({"url": format!("{base}/q"), "param": "q", "value": "hi"}),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["reflected"], true, "{}", out.summary);
        assert_eq!(out.data["html_escaped"], true);
        assert_eq!(out.data["executable"], false);
    }

    #[tokio::test]
    async fn ssti_probe_requires_the_computed_result() {
        let base = serve(|request| {
            if request.contains("7%2A7") || request.contains("7*7") {
                "49".to_string()
            } else {
                "welcome".to_string()
            }
        })
        .await;
        let out = SstiProbe
            .execute(
                json!({"url": format!("{base}/q"), "param": "q", "value": "hi"}),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["evaluated"], true, "{}", out.summary);
        assert_eq!(out.data["matched_payload"], "{{7*7}}");
        assert_eq!(out.data["data_extracted"], false);
    }

    #[tokio::test]
    async fn ssti_probe_rejects_a_literal_echo() {
        let base = serve(|_| "welcome".to_string()).await;
        let out = SstiProbe
            .execute(
                json!({"url": format!("{base}/q"), "param": "q", "value": "hi"}),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["evaluated"], false, "{}", out.summary);
    }

    #[tokio::test]
    async fn auth_compare_denies_when_the_test_session_is_rejected() {
        let base = serve(|request| {
            if request.to_ascii_lowercase().contains("x-auth: yes") {
                "LANTERN-CANARY-7F3A".to_string()
            } else {
                "denied".to_string()
            }
        })
        .await;
        let out = AuthCompare
            .execute(
                json!({
                    "url": format!("{base}/admin"),
                    "authorized_header": "X-Auth: yes",
                    "canary": "LANTERN-CANARY-7F3A"
                }),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["bypass"], false, "{}", out.summary);
        assert_eq!(out.data["verdict"], "denied");
        assert_eq!(out.data["data_extracted"], false);
    }

    #[tokio::test]
    async fn auth_compare_flags_a_bypass_when_the_canary_leaks() {
        let base = serve(|_| "LANTERN-CANARY-7F3A".to_string()).await;
        let out = AuthCompare
            .execute(
                json!({
                    "url": format!("{base}/admin"),
                    "authorized_header": "X-Auth: yes",
                    "canary": "LANTERN-CANARY-7F3A"
                }),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["bypass"], true, "{}", out.summary);
        assert_eq!(out.data["verdict"], "bypass");
    }
}
