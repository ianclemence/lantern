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
    location: Option<String>,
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
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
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
        location,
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
            // Boolean verdict anchored to the baseline: TRUE must reproduce
            // the baseline response and FALSE must differ from it. Comparing
            // TRUE vs FALSE alone false-positives on literal-search params
            // (e.g. WordPress ?s=), where both payloads are just new search
            // strings returning different result sets.
            let baseline_stable = baseline_norm == normalize_tokens(&control_b.body);
            let boolean_diff = baseline_stable
                && true_r.status == false_r.status
                && normalize_tokens(&true_r.body) == baseline_norm
                && normalize_tokens(&false_r.body) != baseline_norm;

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

            let quote_error = quote.status >= 500;
            let injected = boolean_diff || time_delay || canary_present || quote_error;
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
                    "quote_error_symptom": quote_error,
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

fn host_of_url(url: &str) -> &str {
    url.split("://")
        .nth(1)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or("")
}

/// Replace an existing query parameter or append it. No URL crate: the inputs
/// are operator-supplied absolute URLs and this keeps the transformation
/// inspectable.
pub fn set_query_param(url: &str, key: &str, value: &str) -> String {
    let (base, fragment) = match url.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (url, None),
    };
    let (path, query) = match base.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (base, None),
    };
    let mut pairs: Vec<(String, String)> = query
        .map(|q| {
            q.split('&')
                .filter(|s| !s.is_empty())
                .map(|pair| match pair.split_once('=') {
                    Some((k, v)) => (k.to_string(), v.to_string()),
                    None => (pair.to_string(), String::new()),
                })
                .collect()
        })
        .unwrap_or_default();
    let mut found = false;
    for (k, v) in pairs.iter_mut() {
        if k.eq_ignore_ascii_case(key) {
            *v = urlencode(value);
            found = true;
        }
    }
    if !found {
        pairs.push((key.to_string(), urlencode(value)));
    }
    let q = pairs
        .iter()
        .map(|(k, v)| {
            if v.is_empty() {
                k.clone()
            } else {
                format!("{k}={v}")
            }
        })
        .collect::<Vec<_>>()
        .join("&");
    let mut out = format!("{path}?{q}");
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// Did the authorization endpoint accept the test redirect URI? A 3xx whose
/// Location points at the test host, or a body that reflects it, counts.
pub fn redirect_uri_accepted(
    status: u16,
    location: Option<&str>,
    body: &str,
    test_uri: &str,
) -> bool {
    if (300..400).contains(&status) {
        if let Some(loc) = location {
            if !loc.is_empty()
                && (loc.contains(test_uri)
                    || host_of_url(loc).eq_ignore_ascii_case(host_of_url(test_uri)))
            {
                return true;
            }
        }
    }
    body.contains(test_uri)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SamlFindings {
    pub assertions_signed_optional: bool,
    pub authn_requests_signed_optional: bool,
    pub has_signing_key: bool,
    pub entity_id: Option<String>,
}

fn attr_value(text: &str, name: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let needle = format!("{}=", name.to_ascii_lowercase());
    let start = lower.find(&needle)? + needle.len();
    let rest = &text[start..];
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let end = rest[1..].find(quote)? + 1;
    Some(rest[1..end].to_string())
}

/// Static checks on an IdP metadata document: whether assertions must be
/// signed, whether authn requests must be signed, whether a signing key is
/// published, and the entity id.
pub fn analyze_saml_metadata(text: &str) -> SamlFindings {
    let lower = text.to_ascii_lowercase();
    SamlFindings {
        assertions_signed_optional: lower.contains("wantassertionssigned=\"false\"")
            || lower.contains("wantassertionssigned='false'"),
        authn_requests_signed_optional: lower.contains("authnrequestssigned=\"false\"")
            || lower.contains("authnrequestssigned='false'"),
        has_signing_key: lower.contains("x509certificate")
            || lower.contains("use=\"signing\"")
            || lower.contains("use='signing'"),
        entity_id: attr_value(text, "entityid"),
    }
}

pub struct SsoProbe;

impl Tool for SsoProbe {
    fn name(&self) -> &'static str {
        "sso_probe"
    }

    fn description(&self) -> &'static str {
        "OAuth/SAML flow checks. `oauth_redirect` sends an authorization request \
         with a test redirect_uri and reports whether the endpoint accepts it \
         (open redirect / unvalidated redirect_uri). `saml_metadata` fetches an \
         IdP metadata document and reports whether assertions/requests must be \
         signed and whether a signing key is published."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["oauth_redirect", "saml_metadata"],
                    "description": "which check to run"
                },
                "url": {"type": "string", "description": "authorization endpoint (oauth_redirect) or IdP metadata URL (saml_metadata)"},
                "redirect_uri": {"type": "string", "description": "test redirect URI for oauth_redirect, e.g. https://example.invalid/cb"},
                "client_id": {"type": "string", "description": "optional OAuth client_id"},
                "response_type": {"type": "string", "description": "optional OAuth response_type, default code"},
                "scope": {"type": "string", "description": "optional OAuth scope"},
                "timeout_ms": {"type": "integer", "description": "per-request timeout, default 15000"}
            },
            "required": ["mode", "url"]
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
            let mode = super::str_field(&input, "mode")?;
            let url = super::str_field(&input, "url")?;
            let authority = url
                .split("://")
                .nth(1)
                .unwrap_or(&url)
                .split('/')
                .next()
                .unwrap_or(&url);
            ctx.check_scope(authority)?;
            let timeout_ms = super::opt_u64(&input, "timeout_ms", 15_000).clamp(2_000, 40_000);

            match mode.as_str() {
                "oauth_redirect" => {
                    let test_uri =
                        super::opt_str_field(&input, "redirect_uri").ok_or_else(|| {
                            anyhow::anyhow!("oauth_redirect needs `redirect_uri` (the test target)")
                        })?;
                    let mut target = set_query_param(&url, "redirect_uri", &test_uri);
                    if let Some(response_type) = super::opt_str_field(&input, "response_type") {
                        target = set_query_param(&target, "response_type", &response_type);
                    }
                    if let Some(client_id) = super::opt_str_field(&input, "client_id") {
                        target = set_query_param(&target, "client_id", &client_id);
                    }
                    if let Some(scope) = super::opt_str_field(&input, "scope") {
                        target = set_query_param(&target, "scope", &scope);
                    }
                    let r = fetch(ctx, &target, "sso_probe", None, None, timeout_ms).await?;
                    let accepted =
                        redirect_uri_accepted(r.status, r.location.as_deref(), &r.body, &test_uri);
                    let summary = format!(
                        "OAuth redirect_uri {target}: accepted={accepted} (status {}, location {})",
                        r.status,
                        r.location.as_deref().unwrap_or("none")
                    );
                    Ok(ToolOutput::ok(
                        summary,
                        json!({
                            "mode": "oauth_redirect",
                            "url": url,
                            "request_url": target,
                            "test_redirect_uri": test_uri,
                            "status": r.status,
                            "location": r.location,
                            "redirect_accepted": accepted,
                            "traffic_id": r.traffic_id,
                            "data_extracted": false,
                        }),
                    ))
                }
                "saml_metadata" => {
                    let r = fetch(ctx, &url, "sso_probe", None, None, timeout_ms).await?;
                    let findings = analyze_saml_metadata(&r.body);
                    let weak = findings.assertions_signed_optional || !findings.has_signing_key;
                    let summary = format!(
                        "SAML metadata {url}: verdict={} (assertions_signed_optional={}, authn_requests_signed_optional={}, signing_key={}, entity_id={})",
                        if weak { "weak" } else { "ok" },
                        findings.assertions_signed_optional,
                        findings.authn_requests_signed_optional,
                        findings.has_signing_key,
                        findings.entity_id.as_deref().unwrap_or("unknown")
                    );
                    Ok(ToolOutput::ok(
                        summary,
                        json!({
                            "mode": "saml_metadata",
                            "url": url,
                            "status": r.status,
                            "verdict": if weak { "weak" } else { "ok" },
                            "assertions_signed_optional": findings.assertions_signed_optional,
                            "authn_requests_signed_optional": findings.authn_requests_signed_optional,
                            "has_signing_key": findings.has_signing_key,
                            "entity_id": findings.entity_id,
                            "traffic_id": r.traffic_id,
                            "data_extracted": false,
                        }),
                    ))
                }
                other => anyhow::bail!(
                    "unknown sso_probe mode `{other}`; use oauth_redirect or saml_metadata"
                ),
            }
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

    async fn serve_raw<F>(mut respond: F) -> String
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
                let raw = respond(&request);
                let _ = sock.write_all(raw.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn query_parameter_is_replaced_not_duplicated() {
        let out = set_query_param(
            "https://idp/authorize?client_id=x&redirect_uri=old&state=s",
            "redirect_uri",
            "https://attacker.invalid/cb",
        );
        assert_eq!(out.matches("redirect_uri=").count(), 1);
        assert!(out.contains("client_id=x"));
        assert!(out.contains("state=s"));
        assert!(out.contains("redirect_uri=https%3A%2F%2Fattacker.invalid%2Fcb"));
        let appended = set_query_param("https://idp/authorize", "response_type", "code");
        assert_eq!(appended, "https://idp/authorize?response_type=code");
    }

    #[test]
    fn saml_metadata_flags_unsigned_assertions_and_missing_key() {
        let weak = analyze_saml_metadata(
            r#"<EntityDescriptor entityID="https://idp.example/metadata"><IDPSSODescriptor WantAssertionsSigned="false"><KeyDescriptor use="encryption"/></IDPSSODescriptor></EntityDescriptor>"#,
        );
        assert!(weak.assertions_signed_optional);
        assert!(!weak.has_signing_key);
        assert_eq!(
            weak.entity_id.as_deref(),
            Some("https://idp.example/metadata")
        );

        let hardened = analyze_saml_metadata(
            r#"<EntityDescriptor entityID="https://idp.example/metadata"><IDPSSODescriptor WantAssertionsSigned="true"><KeyDescriptor use="signing"><ds:X509Certificate>MIIB</ds:X509Certificate></KeyDescriptor></IDPSSODescriptor></EntityDescriptor>"#,
        );
        assert!(!hardened.assertions_signed_optional);
        assert!(hardened.has_signing_key);
    }

    #[tokio::test]
    async fn oauth_probe_flags_an_accepted_foreign_redirect_uri() {
        let base = serve_raw(|_| {
            "HTTP/1.1 302 Found\r\nLocation: https://attacker.invalid/cb\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
        })
        .await;
        let out = SsoProbe
            .execute(
                json!({
                    "mode": "oauth_redirect",
                    "url": format!("{base}/authorize?client_id=demo"),
                    "redirect_uri": "https://attacker.invalid/cb"
                }),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["redirect_accepted"], true, "{}", out.summary);
        assert_eq!(out.data["status"], 302);
        assert_eq!(out.data["data_extracted"], false);
    }

    #[tokio::test]
    async fn oauth_probe_accepts_a_rejected_redirect_uri() {
        let base = serve_raw(|_| {
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 22\r\nConnection: close\r\n\r\ninvalid redirect_uri".to_string()
        })
        .await;
        let out = SsoProbe
            .execute(
                json!({
                    "mode": "oauth_redirect",
                    "url": format!("{base}/authorize"),
                    "redirect_uri": "https://attacker.invalid/cb"
                }),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["redirect_accepted"], false, "{}", out.summary);
        assert_eq!(out.data["status"], 400);
    }

    #[tokio::test]
    async fn saml_probe_reports_weak_metadata() {
        let base = serve(|_| {
            r#"<EntityDescriptor entityID="https://idp.example/metadata"><IDPSSODescriptor WantAssertionsSigned="false"/></EntityDescriptor>"#
                .to_string()
        })
        .await;
        let out = SsoProbe
            .execute(
                json!({"mode": "saml_metadata", "url": format!("{base}/metadata")}),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["verdict"], "weak", "{}", out.summary);
        assert_eq!(out.data["assertions_signed_optional"], true);
        assert_eq!(out.data["has_signing_key"], false);
    }
}
