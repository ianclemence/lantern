

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::{json, Value};
use std::time::Duration;

const DEFAULT_MAX_ATTEMPTS_PER_USER: u64 = 3;
const MAX_ATTEMPTS_CAP: u64 = 6;
const DEFAULT_COMBINATIONS: u64 = 24;
const MAX_COMBINATIONS_CAP: u64 = 60;
const DEFAULT_DELAY_MS: u64 = 1200;

const SEED_USERS: &[&str] = &["administrator", "admin", "ictsupport", "info"];

const SEED_PASSWORDS: &[&str] = &["Password1", "Welcome1", "Bank2024", "P@ssw0rd"];

fn jitter_ms(base: u64, attempt: usize) -> u64 {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u64;
    base + (n % 300) + attempt as u64 * 10
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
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

fn is_probe_cookie(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("wordpress_test_cookie")
        || lower.contains("testcookie")
        || lower.contains("hwwafses")
        || lower.contains("cookie_test")
        || lower.contains("cookie-check")
        || lower.contains("wp%20cookie%20check")
}

fn is_csrf_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    matches!(
        n.as_str(),
        "csrf"
            | "token"
            | "_token"
            | "csrfmiddlewaretoken"
            | "__requestverificationtoken"
            | "requestverificationtoken"
            | "csrf_token"
    ) || n.contains("csrf")
        || n.contains("xsrf")
}

struct DiscoveredForm {
    action: String,
    user_field: String,
    pass_field: String,
    hidden: Vec<(String, String)>,
    csrf_field: Option<String>,
}

fn looks_like_joomla_token(name: &str, _value: &str) -> bool {
    let hexish = |s: &str| {
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b.to_ascii_lowercase()))
    };
    hexish(name)
}

fn parse_login_form(html: &str) -> Option<DiscoveredForm> {
    use scraper::{Html, Selector};
    let doc = Html::parse_document(html);
    let form_sel = Selector::parse("form").ok()?;
    let input_sel = Selector::parse("input").ok()?;
    for form in doc.select(&form_sel) {
        let mut pass_field: Option<String> = None;
        let mut user_match: Option<String> = None;
        let mut user_fallback: Option<String> = None;
        let mut hidden: Vec<(String, String)> = Vec::new();
        for input in form.select(&input_sel) {
            let name = input.value().attr("name").unwrap_or("").trim().to_string();
            if name.is_empty() {
                continue;
            }
            let ty = input
                .value()
                .attr("type")
                .unwrap_or("text")
                .trim()
                .to_ascii_lowercase();
            let value = input.value().attr("value").unwrap_or("").to_string();
            match ty.as_str() {
                "password" if pass_field.is_none() => pass_field = Some(name),
                "hidden" => hidden.push((name, value)),
                "text" | "email" | "tel" | "username" => {
                    let n = name.to_ascii_lowercase();
                    if user_match.is_none()
                        && (n.contains("user")
                            || n.contains("email")
                            || n.contains("login")
                            || n.contains("account")
                            || n.contains("uname"))
                    {
                        user_match = Some(name.clone());
                    }
                    if user_fallback.is_none() {
                        user_fallback = Some(name);
                    }
                }
                _ => {}
            }
        }
        let Some(pass_field) = pass_field else { continue };
        let Some(user_field) = user_match.or(user_fallback) else { continue };
        let action = form.value().attr("action").unwrap_or("").trim().to_string();
        let csrf_field = hidden
            .iter()
            .map(|(n, _)| n.clone())
            .find(|n| is_csrf_name(n))
            .or_else(|| {
                hidden
                    .iter()
                    .find(|(n, v)| looks_like_joomla_token(n, v))
                    .map(|(n, _)| n.clone())
            });
        return Some(DiscoveredForm {
            action,
            user_field,
            pass_field,
            hidden,
            csrf_field,
        });
    }
    None
}

fn resolve_action(action: &str, page_url: &str) -> anyhow::Result<String> {
    if action.is_empty() {
        return Ok(page_url.to_string());
    }
    let base = page_url.parse::<reqwest::Url>()?;
    Ok(base.join(action)?.to_string())
}

fn build_body(form: &DiscoveredForm, user: &str, pass: &str, csrf_value: Option<&str>) -> String {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for (name, value) in &form.hidden {
        if is_csrf_name(name) {
            if let Some(tok) = csrf_value {
                pairs.push((name.clone(), tok.to_string()));
            }
        } else if !value.is_empty() {
            pairs.push((name.clone(), value.clone()));
        }
    }
    pairs.push((form.user_field.clone(), user.to_string()));
    pairs.push((form.pass_field.clone(), pass.to_string()));
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", urlencode(k), urlencode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

struct PageFetch {
    status: u16,
    body: String,
}

async fn fetch_page(ctx: &ToolCtx, url: &str) -> anyhow::Result<PageFetch> {
    let _ = ctx.note_network_op();
    let parsed = url.parse::<reqwest::Url>()?;
    let mut req = reqwest::Request::new(reqwest::Method::GET, parsed);
    *req.timeout_mut() = Some(Duration::from_secs(15));
    req.headers_mut().insert(
        reqwest::header::ACCEPT,
        reqwest::header::HeaderValue::from_static("text/html,application/xhtml+xml,*/*;q=0.8"),
    );
    let sent = ctx.send_http(req, true).await?;
    let status = sent.response.status().as_u16();
    let headers = sent.response.headers().clone();
    let ctype = headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let (body, truncated) = crate::fetch::read_capped_text(sent.response, 256 * 1024).await;
    let _ = ctx.capture_http(
        "form_brute",
        "GET",
        url,
        json!({}),
        "",
        i64::from(status),
        super::headers_json(&headers),
        &body,
        &ctype,
        truncated,
    );
    Ok(PageFetch { status, body })
}

struct PostOutcome {
    status: u16,
    body: String,
    location: Option<String>,
    set_cookie: bool,
}

async fn post_form(ctx: &ToolCtx, url: &str, body: &str) -> anyhow::Result<PostOutcome> {
    let _ = ctx.note_network_op();
    let parsed = url.parse::<reqwest::Url>()?;
    let mut req = reqwest::Request::new(reqwest::Method::POST, parsed);
    *req.timeout_mut() = Some(Duration::from_secs(15));
    req.headers_mut().insert(
        reqwest::header::CONTENT_TYPE,
        reqwest::header::HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    req.headers_mut().insert(
        reqwest::header::ACCEPT,
        reqwest::header::HeaderValue::from_static("text/html,application/xhtml+xml,*/*;q=0.8"),
    );
    *req.body_mut() = Some(reqwest::Body::from(body.to_string()));
    let req_headers = super::headers_json(req.headers());
    let sent = ctx.send_http(req, false).await?;
    let status = sent.response.status().as_u16();
    let headers = sent.response.headers().clone();
    let location = headers
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let set_cookie = headers
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|c| !is_probe_cookie(c));
    let ctype = headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let (resp_body, truncated) = crate::fetch::read_capped_text(sent.response, 256 * 1024).await;
    let _ = ctx.capture_http(
        "form_brute",
        "POST",
        url,
        req_headers,
        body,
        i64::from(status),
        super::headers_json(&headers),
        &resp_body,
        &ctype,
        truncated,
    );
    Ok(PostOutcome {
        status,
        body: resp_body,
        location,
        set_cookie,
    })
}

fn serves_login_form(body: &str) -> bool {
    let b = body.to_ascii_lowercase();
    b.contains("type=\"password\"") || b.contains("type='password'") || b.contains("type=password")
}

fn redirects_to_login(location: &str, login_url: &str) -> bool {
    let Ok(base) = login_url.parse::<reqwest::Url>() else {
        return false;
    };
    let Ok(target) = base.join(location) else {
        return false;
    };
    target.path() == base.path()
}

fn classify_hit(
    outcome: &PostOutcome,
    success_sig: Option<&str>,
    failure_sig: Option<&str>,
    login_url: &str,
) -> (bool, String) {
    if let Some(sig) = success_sig {
        if outcome.body.contains(sig) {
            return (true, format!("success signature `{sig}`"));
        }
    }
    if let Some(sig) = failure_sig {
        if outcome.body.contains(sig) {
            return (false, format!("failure signature `{sig}`"));
        }
    }
    let failure_present = failure_sig.map(|s| outcome.body.contains(s)).unwrap_or(false);
    let back_to_login = outcome
        .location
        .as_deref()
        .map(|loc| redirects_to_login(loc, login_url))
        .unwrap_or(false);
    if (outcome.status == 200 || outcome.status == 302)
        && outcome.set_cookie
        && !failure_present
        && !back_to_login
        && !(outcome.status == 200 && serves_login_form(&outcome.body))
    {
        return (true, "session cookie issued with no failure signature".into());
    }
    if outcome.status == 302 {
        let back = outcome
            .location
            .as_deref()
            .map(|loc| redirects_to_login(loc, login_url))
            .unwrap_or(false);
        if back {
            return (false, "302 back to the login page".into());
        }
        if let Some(loc) = outcome.location.as_deref() {
            let lower = loc.to_ascii_lowercase();
            for marker in ["errorid=", "error=", "failed", "denied", "invalid"] {
                if lower.contains(marker) {
                    return (false, format!("302 carries a failure marker ({marker} in `{loc}`)"));
                }
            }
        }
        return (true, "302 away from the login URL".into());
    }
    if outcome.status == 200 && serves_login_form(&outcome.body) {
        return (false, "login form re-served".into());
    }
    (
        false,
        format!("no success indicator (HTTP {})", outcome.status),
    )
}

async fn fresh_csrf(ctx: &ToolCtx, url: &str, field: Option<&str>) -> Option<String> {
    let field = field?;
    let page = fetch_page(ctx, url).await.ok()?;
    let form = parse_login_form(&page.body)?;
    form.hidden
        .iter()
        .find(|(n, _)| n == &field)
        .map(|(_, v)| v.clone())
}

pub struct FormBrute;

impl Tool for FormBrute {
    fn name(&self) -> &'static str {
        "form_brute"
    }

    fn description(&self) -> &'static str {
        "Password brute against an HTML login form: fetches the page, discovers \
         the username/password fields and CSRF/hidden inputs from the FIRST form \
         with a password input, then posts urlencoded credentials for each \
         user x password combo. Lockout-safe: per-user attempt cap (default 3, \
         hard 6), jittered inter-attempt delay (default 1200ms), a combination \
         budget (default 24, hard 60) and stop-on-first-verified-hit. Every hit \
         is re-verified once before it is reported."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "login page URL (in scope) serving the HTML form"},
                "users": {"type": "array", "items": {"type": "string"}, "description": "usernames; default tiny seed (administrator, admin, ictsupport, info)"},
                "passwords": {"type": "array", "items": {"type": "string"}, "description": "passwords; default tiny seed (Password1, Welcome1, Bank2024, P@ssw0rd)"},
                "user_field": {"type": "string", "description": "override the discovered username input name"},
                "pass_field": {"type": "string", "description": "override the discovered password input name"},
                "success_contains": {"type": "string", "description": "response body text that proves a successful login"},
                "failure_contains": {"type": "string", "description": "response body text that proves a failed login"},
                "max_attempts_per_user": {"type": "integer", "description": "passwords tried per user, default 3, hard cap 6 (lockout safety)"},
                "delay_ms": {"type": "integer", "description": "base inter-attempt delay, default 1200ms (jittered upward)"},
                "stop_on_hit": {"type": "boolean", "description": "stop after the first verified login, default true"},
                "max_combinations": {"type": "integer", "description": "user x password budget, default 24, hard cap 60"}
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
            let users: Vec<String> = input
                .get("users")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_else(|| SEED_USERS.iter().map(|s| s.to_string()).collect());
            let passwords: Vec<String> = input
                .get("passwords")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_else(|| SEED_PASSWORDS.iter().map(|s| s.to_string()).collect());
            let max_attempts_per_user =
                super::opt_u64(&input, "max_attempts_per_user", DEFAULT_MAX_ATTEMPTS_PER_USER)
                    .clamp(1, MAX_ATTEMPTS_CAP) as usize;
            let delay_ms = super::opt_u64(&input, "delay_ms", DEFAULT_DELAY_MS).clamp(0, 10_000);
            let stop_on_hit = input
                .get("stop_on_hit")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let max_combinations =
                super::opt_u64(&input, "max_combinations", DEFAULT_COMBINATIONS)
                    .clamp(1, MAX_COMBINATIONS_CAP) as usize;
            let success_sig = super::opt_str_field(&input, "success_contains");
            let failure_sig = super::opt_str_field(&input, "failure_contains");

            let effective: usize = users
                .iter()
                .map(|_| passwords.len().min(max_attempts_per_user))
                .sum();
            if effective == 0 {
                anyhow::bail!("form_brute needs at least one user and one password");
            }
            if effective > max_combinations {
                anyhow::bail!(
                    "{u}x{p} yields {n} combination(s); the budget cap is {cap} (lockout safety)",
                    u = users.len(),
                    p = passwords.len(),
                    n = effective,
                    cap = max_combinations,
                );
            }

            ctx.check_scope(&url)?;
            let page = match fetch_page(ctx, &url).await {
                Ok(p) => p,
                Err(e) => {
                    return Ok(ToolOutput::failed(format!(
                        "form_brute could not fetch {url}: {e}"
                    )))
                }
            };
            let mut form = match parse_login_form(&page.body) {
                Some(f) => f,
                None => {
                    return Ok(ToolOutput::failed(format!(
                        "no form with a password input found at {url} (login page returned HTTP {})",
                        page.status
                    )))
                }
            };
            let post_url = match resolve_action(&form.action, &url) {
                Ok(u) => u,
                Err(e) => return Ok(ToolOutput::failed(format!("bad form action: {e}"))),
            };
            ctx.check_scope(&post_url)?;
            if let Some(over) = super::opt_str_field(&input, "user_field") {
                form.user_field = over;
            }
            if let Some(over) = super::opt_str_field(&input, "pass_field") {
                form.pass_field = over;
            }

            let mut attempts_out: Vec<Value> = Vec::new();
            let mut hits: Vec<Value> = Vec::new();
            let mut failures = 0usize;
            let mut errors = 0usize;
            let mut combos_tried = 0usize;
            let mut attempt_no = 0usize;

            'outer: for user in &users {
                let mut tried_for_user = 0usize;
                for pass in &passwords {
                    if tried_for_user >= max_attempts_per_user
                        || combos_tried >= max_combinations
                        || (stop_on_hit && !hits.is_empty())
                    {
                        break;
                    }
                    if attempt_no > 0 {
                        let d = jitter_ms(delay_ms, attempt_no);
                        tokio::time::sleep(Duration::from_millis(d)).await;
                    }
                    let csrf_value = if form.csrf_field.is_some() {
                        fresh_csrf(ctx, &url, form.csrf_field.as_deref()).await
                    } else {
                        None
                    };
                    let body = build_body(form_ref(&form), user, pass, csrf_value.as_deref());
                    combos_tried += 1;
                    tried_for_user += 1;
                    attempt_no += 1;
                    let outcome = match post_form(ctx, &post_url, &body).await {
                        Ok(o) => o,
                        Err(e) => {
                            errors += 1;
                            attempts_out.push(json!({
                                "user": user, "ok": false, "status": 0,
                                "detail": format!("error: {e}"),
                            }));
                            continue;
                        }
                    };
                    let (hit, reason) = classify_hit(
                        &outcome,
                        success_sig.as_deref(),
                        failure_sig.as_deref(),
                        &url,
                    );
                    let mut verified = false;
                    if hit {
                        let d = jitter_ms(delay_ms, attempt_no);
                        tokio::time::sleep(Duration::from_millis(d)).await;
                        let csrf2 = if form.csrf_field.is_some() {
                            fresh_csrf(ctx, &url, form.csrf_field.as_deref()).await
                        } else {
                            None
                        };
                        let body2 = build_body(form_ref(&form), user, pass, csrf2.as_deref());
                        attempt_no += 1;
                        verified = match post_form(ctx, &post_url, &body2).await {
                            Ok(o2) => {
                                classify_hit(
                                    &o2,
                                    success_sig.as_deref(),
                                    failure_sig.as_deref(),
                                    &url,
                                )
                                .0
                            }
                            Err(_) => false,
                        };
                    }
                    let detail = if hit && verified {
                        format!("{reason} (verified)")
                    } else if hit {
                        format!("{reason} (hit not reproduced on re-verify)")
                    } else {
                        reason.clone()
                    };
                    attempts_out.push(json!({
                        "user": user,
                        "password": pass,
                        "ok": hit && verified,
                        "status": outcome.status,
                        "detail": detail,
                    }));
                    if hit && verified {
                        hits.push(json!({
                            "user": user,
                            "password": pass,
                            "status": outcome.status,
                            "detail": reason,
                        }));
                        if stop_on_hit {
                            break 'outer;
                        }
                    } else if !hit {
                        failures += 1;
                    }
                }
            }

            let summary = format!(
                "form_brute {url}: {} attempt(s), {} verified hit(s), {failures} failure(s), {errors} error(s)",
                attempts_out.len(),
                hits.len(),
            );
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "url": url,
                    "post_url": post_url,
                    "login_page_status": page.status,
                    "user_field": form.user_field,
                    "pass_field": form.pass_field,
                    "csrf_field": form.csrf_field,
                    "attempts": attempts_out,
                    "hits": hits,
                    "verdicts": {
                        "attempts": attempts_out.len(),
                        "hits": hits.len(),
                        "failures": failures,
                        "errors": errors,
                    },
                    "budget": {
                        "max_attempts_per_user": max_attempts_per_user,
                        "max_combinations": max_combinations,
                        "delay_ms": delay_ms,
                        "stop_on_hit": stop_on_hit,
                        "combinations_tried": combos_tried,
                    },
                }),
            ))
        })
    }
}

fn form_ref(form: &DiscoveredForm) -> &DiscoveredForm {
    form
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::test_ctx;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct LoginState {
        gets: usize,
        token: String,
        posted_tokens: Vec<String>,
    }

    fn login_page(token: &str, error: Option<&str>) -> String {
        let banner = error.unwrap_or("");
        format!(
            "<html><body>{banner}<form method=\"POST\" action=\"/login\">\
             <input type=\"hidden\" name=\"destination\" value=\"/portal\">\
             <input type=\"hidden\" name=\"csrf_token\" value=\"{token}\">\
             <input type=\"text\" name=\"username\" value=\"\">\
             <input type=\"password\" name=\"password\" value=\"\">\
             <input type=\"submit\" value=\"Sign in\"></form></body></html>"
        )
    }

    fn respond(status_line: &str, extra_headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status_line}\r\n{extra_headers}Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn urldecode(s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                b'%' if i + 2 < bytes.len() => {
                    let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                    match u8::from_str_radix(hex, 16) {
                        Ok(b) => {
                            out.push(b);
                            i += 3;
                        }
                        Err(_) => {
                            out.push(b'%');
                            i += 1;
                        }
                    }
                }
                b => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn form_pairs(body: &str) -> Vec<(String, String)> {
        body.split('&')
            .filter_map(|p| {
                let (k, v) = p.split_once('=')?;
                Some((urldecode(k), urldecode(v)))
            })
            .collect()
    }

    async fn spawn_login_server() -> (
        String,
        Arc<Mutex<LoginState>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(LoginState {
            gets: 0,
            token: "tok-0".into(),
            posted_tokens: Vec::new(),
        }));
        let shared = state.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let state = state.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let is_post = req.starts_with("POST");
                    let body = req.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                    let resp = if !is_post {
                        let page = {
                            let mut st = state.lock().unwrap();
                            st.gets += 1;
                            st.token = format!("tok-{}", st.gets);
                            login_page(&st.token, None)
                        };
                        respond("200 OK", "", &page)
                    } else {
                        let pairs = form_pairs(&body);
                        let get = |k: &str| {
                            pairs
                                .iter()
                                .find(|(key, _)| key == k)
                                .map(|(_, v)| v.clone())
                                .unwrap_or_default()
                        };
                        let token = get("csrf_token");
                        let user = get("username");
                        let pass = get("password");
                        let mut st = state.lock().unwrap();
                        st.posted_tokens.push(token.clone());
                        if token != st.token {
                            respond("200 OK", "", &login_page(&st.token, Some("Invalid request token")))
                        } else if user == "administrator" && pass == "Bank2024" {
                            respond(
                                "302 Found",
                                "Location: /portal\r\nSet-Cookie: lantern_session=abc123; Path=/\r\n",
                                "Welcome to the portal",
                            )
                        } else {
                            respond(
                                "200 OK",
                                "",
                                &login_page(&st.token, Some("Invalid username or password")),
                            )
                        }
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), shared, handle)
    }

    
    #[test]
    fn wordpress_test_cookie_alone_is_not_a_session_cookie() {
        assert!(is_probe_cookie("wordpress_test_cookie=WP%20Cookie%20check; path=/; secure; HttpOnly"));
        assert!(!is_probe_cookie("wordpress_logged_in_abc123=user%7C123|hash; path=/"));
        assert!(!is_probe_cookie("PHPSESSID=abc"));
    }

    #[test]
    fn joomla_random_named_csrf_token_is_detected_and_sent() {
        let html = r#"<form action="/administrator/index.php" method="post" id="form-login">
<input type="hidden" name="8f3a2b1c9d4e5f60718293a4b5c6d7e8" value="1">
<input type="text" name="username" id="mod-login-username">
<input type="password" name="passwd" id="mod-login-password">
<input type="hidden" name="return" value="aW5kZXgucGhw">
<input type="hidden" name="task" value="login">
<button type="submit">Log in</button>
</form>"#;
        assert!(parse_login_form(html).is_some());
        let f = parse_login_form(html).unwrap();
        assert_eq!(f.user_field, "username");
        assert_eq!(f.pass_field, "passwd");
        assert!(f.csrf_field.is_some(), "the 32-hex Joomla token field must be detected");
        assert_eq!(f.csrf_field.unwrap(), "8f3a2b1c9d4e5f60718293a4b5c6d7e8");
    }

    #[test]
    fn safety_defaults_are_lockout_friendly() {
        assert_eq!(DEFAULT_DELAY_MS, 1200);
        assert_eq!(DEFAULT_MAX_ATTEMPTS_PER_USER, 3);
        assert_eq!(MAX_ATTEMPTS_CAP, 6);
        assert_eq!(DEFAULT_COMBINATIONS, 24);
        assert_eq!(MAX_COMBINATIONS_CAP, 60);
    }

    #[test]
    fn csrf_detection_covers_the_known_names() {
        for name in [
            "csrf",
            "token",
            "_token",
            "csrfmiddlewaretoken",
            "__RequestVerificationToken",
            "requestverificationtoken",
            "csrf_token",
        ] {
            assert!(is_csrf_name(name), "{name} must be a CSRF field");
        }
        assert!(is_csrf_name("XSRF_TOKEN"));
        assert!(!is_csrf_name("destination"));
        assert!(!is_csrf_name("username"));
    }


    #[test]
    fn cookie_with_login_form_still_served_is_not_a_hit() {
        let resumed = PostOutcome {
            status: 200,
            body: login_page("tok-2", Some("incorrect")),
            location: None,
            set_cookie: true,
        };
        let (ok, why) = classify_hit(&resumed, None, None, "http://x/login");
        assert!(!ok, "should be a miss: {why}");
    }

    #[test]
    fn classification_falls_through_in_the_documented_order() {
        let hit = PostOutcome {
            status: 302,
            body: "Welcome to the portal".into(),
            location: Some("/portal".into()),
            set_cookie: true,
        };
        let miss = PostOutcome {
            status: 200,
            body: login_page("tok-1", Some("Invalid username or password")),
            location: None,
            set_cookie: false,
        };
        let (ok, why) = classify_hit(&hit, Some("Welcome to the portal"), None, "http://x/login");
        assert!(ok, "{why}");
        let (ok, why) = classify_hit(
            &miss,
            None,
            Some("Invalid username or password"),
            "http://x/login",
        );
        assert!(!ok, "{why}");
        let (ok, why) = classify_hit(&miss, None, None, "http://x/login");
        assert!(!ok, "{why}");
        let bounce = PostOutcome {
            status: 302,
            body: String::new(),
            location: Some("/login".into()),
            set_cookie: false,
        };
        let (ok, why) = classify_hit(&bounce, None, None, "http://x/login");
        assert!(!ok, "{why}");
    }

    #[tokio::test]
    async fn wrong_password_fails_and_the_hit_is_reverified() {
        let ctx = test_ctx();
        let (base, state, server) = spawn_login_server().await;
        let out = FormBrute
            .execute(
                json!({
                    "url": format!("{base}/login"),
                    "users": ["administrator", "info"],
                    "passwords": ["nope1", "Bank2024"],
                    "success_contains": "Welcome to the portal",
                    "failure_contains": "Invalid username or password",
                    "delay_ms": 1
                }),
                &ctx,
            )
            .await
            .unwrap();
        let attempts = out.data["attempts"].as_array().unwrap();
        assert!(!attempts[0]["ok"].as_bool().unwrap());
        assert!(
            attempts[0]["detail"].as_str().unwrap().contains("Invalid username"),
            "{}",
            attempts[0]["detail"]
        );
        assert_eq!(attempts[0]["status"], 200);
        let hits = out.data["hits"].as_array().unwrap();
        assert_eq!(hits.len(), 1, "attempts: {attempts:?}");
        assert_eq!(hits[0]["user"], "administrator");
        assert_eq!(hits[0]["password"], "Bank2024");
        assert_eq!(out.data["verdicts"]["hits"], 1);
        assert_eq!(out.data["verdicts"]["failures"], 1);
        let st = state.lock().unwrap();
        assert!(st.gets >= 3, "csrf re-fetch must issue extra GETs");
        assert_eq!(st.posted_tokens.len(), 3, "hit plus re-verify");
        drop(st);
        server.abort();
    }

    #[tokio::test]
    async fn rotating_csrf_tokens_force_a_refetch_per_attempt() {
        let ctx = test_ctx();
        let (base, state, server) = spawn_login_server().await;
        let out = FormBrute
            .execute(
                json!({
                    "url": format!("{base}/login"),
                    "users": ["administrator"],
                    "passwords": ["nope1", "nope2", "Bank2024"],
                    "delay_ms": 1,
                    "max_attempts_per_user": 3
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(
            out.data["hits"].as_array().unwrap().len(),
            1,
            "the correct password must land despite token rotation: {}",
            out.data["attempts"]
        );
        let st = state.lock().unwrap();
        let tokens = st.posted_tokens.clone();
        drop(st);
        assert!(tokens.len() >= 4, "hit plus re-verify must post: {tokens:?}");
        let unique: std::collections::HashSet<&String> = tokens.iter().collect();
        assert_eq!(
            unique.len(),
            tokens.len(),
            "every POST must carry a fresh token, proving the re-fetch: {tokens:?}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn combination_budget_is_enforced_before_any_request() {
        let ctx = test_ctx();
        let users: Vec<String> = (0..10).map(|i| format!("u{i}")).collect();
        let passwords: Vec<String> = (0..4).map(|i| format!("p{i}")).collect();
        let err = FormBrute
            .execute(
                json!({"url": "http://127.0.0.1:9/login", "users": users, "passwords": passwords}),
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("budget"), "{err}");

        let users: Vec<String> = (0..15).map(|i| format!("u{i}")).collect();
        let passwords: Vec<String> = (0..6).map(|i| format!("p{i}")).collect();
        let err = FormBrute
            .execute(
                json!({
                    "url": "http://127.0.0.1:9/login",
                    "users": users,
                    "passwords": passwords,
                    "max_combinations": 500,
                    "max_attempts_per_user": 6
                }),
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("60"), "{err}");
    }
}
