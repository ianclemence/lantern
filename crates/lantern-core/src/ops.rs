use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Discover,
    Identity,
    Money,
    Withdraw,
    Verify,
    Blocked,
    Done,
}

impl Stage {
    pub const ALL: [Stage; 7] = [
        Stage::Discover,
        Stage::Identity,
        Stage::Money,
        Stage::Withdraw,
        Stage::Verify,
        Stage::Blocked,
        Stage::Done,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Discover => "discover",
            Stage::Identity => "identity",
            Stage::Money => "money",
            Stage::Withdraw => "withdraw",
            Stage::Verify => "verify",
            Stage::Blocked => "blocked",
            Stage::Done => "done",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let want = raw.trim().to_ascii_lowercase();
        Self::ALL.into_iter().find(|stage| stage.as_str() == want)
    }
}

impl Default for Stage {
    fn default() -> Self {
        Stage::Discover
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockerKind {
    ProxyBlock,
    GeoBlock,
    Captcha,
    StaleToken,
    StaleEpoch,
    PendingActivation,
    RateLimit,
    MissingKey,
    Kyc,
    WrongChain,
    ZeroBalance,
    MethodHidden,
    AuthRequired,
    AccountRequired,
    EmptyResult,
    ServerError,
    HumanOnly,
    WafBlock,
    CfChallenge,
    Turnstile,
    AppVersion,
    InviteOnly,
    SessionExpired,
    GrpcError,
    PrivateIp,
}

impl BlockerKind {
    pub const ALL: [BlockerKind; 25] = [
        BlockerKind::ProxyBlock,
        BlockerKind::GeoBlock,
        BlockerKind::Captcha,
        BlockerKind::StaleToken,
        BlockerKind::StaleEpoch,
        BlockerKind::PendingActivation,
        BlockerKind::RateLimit,
        BlockerKind::MissingKey,
        BlockerKind::Kyc,
        BlockerKind::WrongChain,
        BlockerKind::ZeroBalance,
        BlockerKind::MethodHidden,
        BlockerKind::AuthRequired,
        BlockerKind::AccountRequired,
        BlockerKind::EmptyResult,
        BlockerKind::ServerError,
        BlockerKind::HumanOnly,
        BlockerKind::WafBlock,
        BlockerKind::CfChallenge,
        BlockerKind::Turnstile,
        BlockerKind::AppVersion,
        BlockerKind::InviteOnly,
        BlockerKind::SessionExpired,
        BlockerKind::GrpcError,
        BlockerKind::PrivateIp,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            BlockerKind::ProxyBlock => "proxy_block",
            BlockerKind::GeoBlock => "geo_block",
            BlockerKind::Captcha => "captcha",
            BlockerKind::StaleToken => "stale_token",
            BlockerKind::StaleEpoch => "stale_epoch",
            BlockerKind::PendingActivation => "pending_activation",
            BlockerKind::RateLimit => "rate_limit",
            BlockerKind::MissingKey => "missing_key",
            BlockerKind::Kyc => "kyc",
            BlockerKind::WrongChain => "wrong_chain",
            BlockerKind::ZeroBalance => "zero_balance",
            BlockerKind::MethodHidden => "method_hidden",
            BlockerKind::AuthRequired => "auth_required",
            BlockerKind::AccountRequired => "account_required",
            BlockerKind::EmptyResult => "empty_result",
            BlockerKind::ServerError => "server_error",
            BlockerKind::HumanOnly => "human_only",
            BlockerKind::WafBlock => "waf_block",
            BlockerKind::CfChallenge => "cf_challenge",
            BlockerKind::Turnstile => "turnstile",
            BlockerKind::AppVersion => "app_version",
            BlockerKind::InviteOnly => "invite_only",
            BlockerKind::SessionExpired => "session_expired",
            BlockerKind::GrpcError => "grpc_error",
            BlockerKind::PrivateIp => "private_ip",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let want = raw.trim().to_ascii_lowercase().replace('-', "_");
        Self::ALL.into_iter().find(|blocker| blocker.as_str() == want)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    DataPresent,
    Success,
    Captcha,
    OtpRequired,
    PinRequired,
    AuthRequired,
    StaleToken,
    AccountRequired,
    PendingActivation,
    StaleEpoch,
    GeoBlock,
    ProxyBlock,
    RateLimit,
    MissingKey,
    Kyc,
    WrongChain,
    ZeroBalance,
    MethodHidden,
    EmptyResult,
    NotFound,
    ServerError,
    WafBlock,
    CfChallenge,
    Turnstile,
    AppVersion,
    InviteOnly,
    SessionExpired,
    GrpcError,
    PrivateIp,
}

impl Signal {
    pub fn as_str(self) -> &'static str {
        match self {
            Signal::DataPresent => "data_present",
            Signal::Success => "success",
            Signal::Captcha => "captcha",
            Signal::OtpRequired => "otp_required",
            Signal::PinRequired => "pin_required",
            Signal::AuthRequired => "auth_required",
            Signal::StaleToken => "stale_token",
            Signal::AccountRequired => "account_required",
            Signal::PendingActivation => "pending_activation",
            Signal::StaleEpoch => "stale_epoch",
            Signal::GeoBlock => "geo_block",
            Signal::ProxyBlock => "proxy_block",
            Signal::RateLimit => "rate_limit",
            Signal::MissingKey => "missing_key",
            Signal::Kyc => "kyc",
            Signal::WrongChain => "wrong_chain",
            Signal::ZeroBalance => "zero_balance",
            Signal::MethodHidden => "method_hidden",
            Signal::EmptyResult => "empty_result",
            Signal::NotFound => "not_found",
            Signal::ServerError => "server_error",
            Signal::WafBlock => "waf_block",
            Signal::CfChallenge => "cf_challenge",
            Signal::Turnstile => "turnstile",
            Signal::AppVersion => "app_version",
            Signal::InviteOnly => "invite_only",
            Signal::SessionExpired => "session_expired",
            Signal::GrpcError => "grpc_error",
            Signal::PrivateIp => "private_ip",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseReading {
    pub signals: Vec<Signal>,
    pub blockers: Vec<BlockerKind>,
    pub summary: String,
}

fn header_value(headers: Option<&Value>, name: &str) -> Option<String> {
    let map = headers?.as_object()?;
    let lower = name.to_ascii_lowercase();
    map.iter().find_map(|(key, value)| {
        if key.to_ascii_lowercase() != lower {
            return None;
        }
        match value {
            Value::String(s) => Some(s.clone()),
            Value::Array(items) => Some(
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            other => Some(other.to_string()),
        }
    })
}

fn all_header_text(headers: Option<&Value>) -> String {
    let Some(map) = headers.and_then(Value::as_object) else {
        return String::new();
    };
    map.iter()
        .map(|(k, v)| format!("{k}: {}", v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn extract_html_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let after = &body[start..];
    let open_end = after.find('>')? + 1;
    let rest = &after[open_end..];
    let lower_rest = rest.to_ascii_lowercase();
    let close = lower_rest.find("</title>")?;
    let title = rest[..close].trim();
    if title.is_empty() {
        None
    } else {
        Some(title.chars().take(160).collect())
    }
}

pub fn extract_grpc_web(body: &str) -> (Option<String>, Option<String>) {
    let mut status = None;
    let mut message = None;
    for line in body.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("grpc-status") {
            let rest = &line[pos + "grpc-status".len()..];
            let rest = rest.trim_start_matches([':', '=', ' ', '\t']);
            let value: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '-')
                .collect();
            if !value.is_empty() {
                status = Some(value);
            }
        }
        if let Some(pos) = lower.find("grpc-message") {
            let rest = &line[pos + "grpc-message".len()..];
            let rest = rest.trim_start_matches([':', '=', ' ', '\t']);
            let value = rest
                .trim()
                .trim_matches(['"', '\''])
                .chars()
                .take_while(|c| *c != '\r' && *c != '\n')
                .collect::<String>();
            if !value.is_empty() {
                message = Some(value);
            }
        }
    }
    if status.is_none() {
        if let Some(pos) = body.find("\x00") {
            let tail = String::from_utf8_lossy(&body.as_bytes()[pos..]).to_string();
            for (key, slot) in [("grpc-status", &mut status), ("grpc-message", &mut message)] {
                if let Some(found) = tail.find(key) {
                    let rest = &tail[found + key.len()..];
                    let rest = rest.trim_start_matches([':', '=', ' ', '\t', '\x00']);
                    let value: String = rest
                        .chars()
                        .take_while(|c| !c.is_control() && *c != '\r' && *c != '\n')
                        .take(160)
                        .collect();
                    if !value.is_empty() {
                        *slot = Some(value.trim_matches('"').to_string());
                    }
                }
            }
        }
    }
    (status, message)
}

fn json_error_codes(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        fn walk(v: &Value, out: &mut Vec<String>) {
            match v {
                Value::Object(map) => {
                    for (k, val) in map {
                        let lk = k.to_ascii_lowercase();
                        if matches!(
                            lk.as_str(),
                            "code" | "errorcode" | "error_code" | "err" | "error" | "reason"
                                | "status" | "grpc_status"
                        ) {
                            match val {
                                Value::String(s) => out.push(s.to_ascii_lowercase()),
                                Value::Number(n) => out.push(n.to_string()),
                                _ => {}
                            }
                        }
                        walk(val, out);
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        walk(item, out);
                    }
                }
                _ => {}
            }
        }
        walk(&value, &mut out);
    }
    for key in ["errorCode", "error_code", "\"code\"", "error=", "error:"] {
        let lower = body.to_ascii_lowercase();
        let needle = key.to_ascii_lowercase();
        let mut offset = 0usize;
        while let Some(pos) = lower[offset..].find(&needle) {
            let rest = &body[offset + pos + key.len()..];
            let trimmed = rest.trim_start_matches([' ', '\t', ':', '=']);
            let value: String = trimmed
                .trim_start_matches('"')
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                .collect();
            if !value.is_empty() {
                out.push(value.to_ascii_lowercase());
            }
            offset += pos + key.len();
            if offset >= lower.len() {
                break;
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn has_private_ip(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_digit() || bytes[i] == b'.')
            {
                i += 1;
            }
            let token = &text[start..i];
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() == 4 {
                if let (Ok(a), Ok(b)) = (parts[0].parse::<u8>(), parts[1].parse::<u8>()) {
                    let ok = parts.iter().all(|p| !p.is_empty() && p.len() <= 3);
                    if ok && (a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)) {
                        return true;
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    false
}

pub fn classify_response(status: Option<u16>, body: &str, error: Option<&str>) -> ResponseReading {
    classify_response_with_headers(status, None, body, error)
}

pub fn classify_response_with_headers(
    status: Option<u16>,
    headers: Option<&Value>,
    body: &str,
    error: Option<&str>,
) -> ResponseReading {
    let lower = body.to_ascii_lowercase();
    let err = error.unwrap_or("").to_ascii_lowercase();
    let header_text = all_header_text(headers);
    let header_lower = header_text.to_ascii_lowercase();
    let title = extract_html_title(body).unwrap_or_default();
    let title_lower = title.to_ascii_lowercase();
    let grpc_status = header_value(headers, "grpc-status");
    let grpc_message = header_value(headers, "grpc-message");
    let cf_mitigated = header_value(headers, "cf-mitigated").unwrap_or_default();
    let server = header_value(headers, "server").unwrap_or_default();
    let cf_ray = header_value(headers, "cf-ray");
    let likely_code = lower.len() < 512 * 1024
        && (lower.contains("\"code\"")
            || lower.contains("errorcode")
            || lower.contains("error_code")
            || lower.contains("grpc")
            || lower.contains("\"error\"")
            || lower.contains("error-codes"));
    let codes = if likely_code {
        json_error_codes(body)
    } else {
        Vec::new()
    };
    let code_text = codes.join(" ");
    let mut all = String::with_capacity(
        lower.len() + err.len() + header_lower.len() + title_lower.len() + code_text.len() + 8,
    );
    all.push_str(&lower);
    all.push(' ');
    all.push_str(&err);
    all.push(' ');
    all.push_str(&header_lower);
    all.push(' ');
    all.push_str(&title_lower);
    all.push(' ');
    all.push_str(&code_text);
    let mut signals: Vec<Signal> = Vec::new();
    let mut add = |signal: Signal| {
        if !signals.contains(&signal) {
            signals.push(signal);
        }
    };

    if status == Some(429)
        || all.contains("too many requests")
        || all.contains("rate limit")
        || all.contains("rate_limit")
        || all.contains("1015")
        || all.contains("error 1015")
    {
        add(Signal::RateLimit);
    }
    if cf_ray.is_some()
        || server.to_ascii_lowercase().contains("cloudflare")
        || cf_mitigated.to_ascii_lowercase().contains("challenge")
        || all.contains("cf-chl")
        || all.contains("challenge-platform")
        || all.contains("just a moment")
        || all.contains("checking your browser")
        || all.contains("attention required! | cloudflare")
        || all.contains("cf-browser-verification")
        || all.contains("__cf_chl")
    {
        let challenge = cf_mitigated.to_ascii_lowercase().contains("challenge")
            || all.contains("just a moment")
            || all.contains("checking your browser")
            || all.contains("cf-chl")
            || all.contains("challenge-platform")
            || all.contains("__cf_chl");
        if challenge {
            add(Signal::CfChallenge);
        } else if status == Some(403)
            || status == Some(429)
            || all.contains("access denied")
            || all.contains("request blocked")
            || all.contains("cloudflare")
            || all.contains("1020")
        {
            add(Signal::WafBlock);
        }
    }
    if all.contains("turnstilevalidationerror")
        || all.contains("turnstile")
        || all.contains("cf-turnstile")
        || all.contains("600010")
        || all.contains("challenge error")
    {
        add(Signal::Turnstile);
    }
    if all.contains("captcha")
        || lower.contains("\"error_code\":113")
        || lower.contains("\"error_code\": 113")
        || title_lower.contains("captcha")
        || all.contains("x-hd")
    {
        add(Signal::Captcha);
    }
    if all.contains("key_pending_activation")
        || all.contains("pending activation")
        || all.contains("pending_activation")
        || all.contains("activation required")
    {
        add(Signal::PendingActivation);
    }
    if all.contains("stale_epoch")
        || all.contains("stale epoch")
        || all.contains("epoch expired")
    {
        add(Signal::StaleEpoch);
    }
    if err.contains("proxy") || err.contains("socks") || err.contains("tunnel")
        || err.contains("via proxy") || err.contains("dns error")
        || err.contains("connect tunnel") || err.contains("timed out")
    {
        add(Signal::ProxyBlock);
    }
    if all.contains("not available in your country")
        || all.contains("not available in your region")
        || all.contains("geo blocked")
        || all.contains("geo-blocked")
        || all.contains("geoblocked")
        || all.contains("country not supported")
        || all.contains("region not supported")
        || all.contains("ip not allowed")
        || (all.contains("geo") && has_any(&all, &["block", "restrict", "denied"]))
    {
        add(Signal::GeoBlock);
    }
    if all.contains("otp")
        || all.contains("verification code")
        || all.contains("sms code")
        || all.contains("code sent")
        || all.contains("two-factor")
    {
        if !all.contains("captcha") {
            add(Signal::OtpRequired);
        }
    }
    if all.contains("incorrect pin")
        || all.contains("pin required")
        || all.contains("enter pin")
        || all.contains("transaction pin")
    {
        add(Signal::PinRequired);
    }
    if all.contains("token expired")
        || all.contains("jwt expired")
        || all.contains("expired token")
        || all.contains("session expired")
        || all.contains("invalid token")
        || all.contains("invalid-session")
        || all.contains("invalid_session")
        || all.contains("session_expired")
        || all.contains("session invalid")
    {
        add(Signal::StaleToken);
    }
    if all.contains("invalid-session")
        || all.contains("invalid_session")
        || all.contains("session_expired")
        || all.contains("session expired")
        || all.contains("session invalid")
        || all.contains("session does not exist")
    {
        add(Signal::SessionExpired);
    }
    if status == Some(401)
        || all.contains("unauthorized")
        || all.contains("login required")
        || all.contains("not logged in")
        || all.contains("authentication required")
        || all.contains("authorization required")
    {
        add(Signal::AuthRequired);
    }
    if all.contains("create an account")
        || all.contains("account required")
        || all.contains("sign up required")
        || all.contains("register first")
    {
        add(Signal::AccountRequired);
    }
    if all.contains("invite only")
        || all.contains("invite-only")
        || all.contains("invite_only")
        || all.contains("invitation required")
        || all.contains("invite required")
        || all.contains("beta invite")
        || all.contains("private beta")
        || all.contains("allowlist")
    {
        add(Signal::InviteOnly);
    }
    if all.contains("needs-newer-app")
        || all.contains("needs newer app")
        || all.contains("update required")
        || all.contains("minimum app version")
        || all.contains("min_app_version")
        || all.contains("app version")
        || all.contains("unsupported version")
        || all.contains("upgrade your app")
    {
        add(Signal::AppVersion);
    }
    if all.contains("missing api key")
        || all.contains("api key missing")
        || all.contains("invalid api key")
        || all.contains("missing key")
        || all.contains("no api key")
    {
        add(Signal::MissingKey);
    }
    if all.contains("kyc")
        || all.contains("verify your identity")
        || all.contains("identity verification")
        || all.contains("document verification")
        || all.contains("complete verification")
    {
        add(Signal::Kyc);
    }
    if all.contains("wrong network")
        || all.contains("wrong chain")
        || all.contains("unsupported network")
        || all.contains("network mismatch")
        || all.contains("non-bep20")
        || all.contains("erc20 only")
    {
        add(Signal::WrongChain);
    }
    if all.contains("insufficient balance")
        || all.contains("balance is 0")
        || all.contains("balance: 0")
        || all.contains("balance 0")
        || all.contains("zero balance")
        || all.contains("not enough balance")
        || all.contains("no funds")
    {
        add(Signal::ZeroBalance);
    }
    if all.contains("method not available")
        || all.contains("not available for your")
        || all.contains("no withdrawal")
        || all.contains("withdraw unavailable")
        || all.contains("deposit unavailable")
        || all.contains("payment method unavailable")
    {
        add(Signal::MethodHidden);
    }
    let (body_grpc_status, body_grpc_message) = extract_grpc_web(body);
    let grpc_bad = grpc_status
        .as_deref()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .is_some_and(|n| n != 0)
        || body_grpc_status
            .as_deref()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .is_some_and(|n| n != 0)
        || grpc_message.is_some()
        || body_grpc_message.is_some()
        || all.contains("grpc-status")
        || all.contains("grpc-message")
        || all.contains("grpc_status");
    if grpc_bad {
        add(Signal::GrpcError);
    }
    if all.contains("private_ip")
        || all.contains("private ip")
        || all.contains("internal_ip")
        || all.contains("internal ip")
        || all.contains("local_ip")
        || (all.contains("private") && has_private_ip(&all))
        || (all.contains("internal") && has_private_ip(&all))
        || (all.contains("10.") && all.contains("leak"))
    {
        add(Signal::PrivateIp);
    }

    let trimmed = body.trim();
    if matches!(trimmed, "" | "{}" | "[]" | "null") && error.is_none() && status != Some(429) {
        add(Signal::EmptyResult);
    }
    if status == Some(404) || all.contains("not found") || all.contains("no such endpoint") {
        add(Signal::NotFound);
    }
    if status.is_some_and(|code| code >= 500)
        || err.contains("connection refused")
        || err.contains("timed out")
    {
        add(Signal::ServerError);
    }
    if status.is_some_and(|code| (200..300).contains(&code))
        && !matches!(trimmed, "" | "{}" | "[]" | "null")
        && !all.contains("needs-newer-app")
        && !all.contains("turnstilevalidationerror")
    {
        add(Signal::DataPresent);
        add(Signal::Success);
    }

    let blockers = signals.iter().filter_map(blocker_for).collect::<Vec<_>>();
    let summary = if signals.is_empty() {
        "unclassified response".to_string()
    } else {
        signals
            .iter()
            .map(|signal| signal.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    ResponseReading {
        signals,
        blockers,
        summary,
    }
}

fn blocker_for(signal: &Signal) -> Option<BlockerKind> {
    Some(match signal {
        Signal::ProxyBlock => BlockerKind::ProxyBlock,
        Signal::GeoBlock => BlockerKind::GeoBlock,
        Signal::Captcha => BlockerKind::Captcha,
        Signal::StaleToken => BlockerKind::StaleToken,
        Signal::StaleEpoch => BlockerKind::StaleEpoch,
        Signal::PendingActivation => BlockerKind::PendingActivation,
        Signal::RateLimit => BlockerKind::RateLimit,
        Signal::MissingKey => BlockerKind::MissingKey,
        Signal::Kyc => BlockerKind::Kyc,
        Signal::WrongChain => BlockerKind::WrongChain,
        Signal::ZeroBalance => BlockerKind::ZeroBalance,
        Signal::MethodHidden => BlockerKind::MethodHidden,
        Signal::AuthRequired => BlockerKind::AuthRequired,
        Signal::AccountRequired => BlockerKind::AccountRequired,
        Signal::EmptyResult => BlockerKind::EmptyResult,
        Signal::ServerError => BlockerKind::ServerError,
        Signal::WafBlock => BlockerKind::WafBlock,
        Signal::CfChallenge => BlockerKind::CfChallenge,
        Signal::Turnstile => BlockerKind::Turnstile,
        Signal::AppVersion => BlockerKind::AppVersion,
        Signal::InviteOnly => BlockerKind::InviteOnly,
        Signal::SessionExpired => BlockerKind::SessionExpired,
        Signal::GrpcError => BlockerKind::GrpcError,
        Signal::PrivateIp => BlockerKind::PrivateIp,
        Signal::DataPresent
        | Signal::Success
        | Signal::OtpRequired
        | Signal::PinRequired
        | Signal::NotFound => return None,
    })
}

fn has_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    PivotDataPlane,
    LoadClientBundle,
    CreateAccount,
    Login,
    RefreshIdentity,
    RotateEgress,
    SolveCaptcha,
    ExtractOtp,
    ActivateAccount,
    WaitOrRotate,
    ProbeResetBypass,
    TestIdor,
    InspectCashier,
    CheckBalance,
    FundAccount,
    CheckKyc,
    AttemptWithdraw,
    VerifyTransaction,
    FixChain,
    SwitchGeoOrAccount,
    ChangeEndpoint,
    RecordBlocker,
    EscalateToInfrastructure,
    UseRequestVariant,
    RenderBrowser,
    FixAppVersion,
    AcceptInvite,
    RefreshSession,
    CallGrpc,
    PivotPrivateIp,
    Stop,
}

impl ActionKind {
    pub const ALL: [ActionKind; 31] = [
        ActionKind::PivotDataPlane,
        ActionKind::LoadClientBundle,
        ActionKind::CreateAccount,
        ActionKind::Login,
        ActionKind::RefreshIdentity,
        ActionKind::RotateEgress,
        ActionKind::SolveCaptcha,
        ActionKind::ExtractOtp,
        ActionKind::ActivateAccount,
        ActionKind::WaitOrRotate,
        ActionKind::ProbeResetBypass,
        ActionKind::TestIdor,
        ActionKind::InspectCashier,
        ActionKind::CheckBalance,
        ActionKind::FundAccount,
        ActionKind::CheckKyc,
        ActionKind::AttemptWithdraw,
        ActionKind::VerifyTransaction,
        ActionKind::FixChain,
        ActionKind::SwitchGeoOrAccount,
        ActionKind::ChangeEndpoint,
        ActionKind::RecordBlocker,
        ActionKind::EscalateToInfrastructure,
        ActionKind::UseRequestVariant,
        ActionKind::RenderBrowser,
        ActionKind::FixAppVersion,
        ActionKind::AcceptInvite,
        ActionKind::RefreshSession,
        ActionKind::CallGrpc,
        ActionKind::PivotPrivateIp,
        ActionKind::Stop,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ActionKind::PivotDataPlane => "pivot_data_plane",
            ActionKind::LoadClientBundle => "load_client_bundle",
            ActionKind::CreateAccount => "create_account",
            ActionKind::Login => "login",
            ActionKind::RefreshIdentity => "refresh_identity",
            ActionKind::RotateEgress => "rotate_egress",
            ActionKind::SolveCaptcha => "solve_captcha",
            ActionKind::ExtractOtp => "extract_otp",
            ActionKind::ActivateAccount => "activate_account",
            ActionKind::WaitOrRotate => "wait_or_rotate",
            ActionKind::ProbeResetBypass => "probe_reset_bypass",
            ActionKind::TestIdor => "test_idor",
            ActionKind::InspectCashier => "inspect_cashier",
            ActionKind::CheckBalance => "check_balance",
            ActionKind::FundAccount => "fund_account",
            ActionKind::CheckKyc => "check_kyc",
            ActionKind::AttemptWithdraw => "attempt_withdraw",
            ActionKind::VerifyTransaction => "verify_transaction",
            ActionKind::FixChain => "fix_chain",
            ActionKind::SwitchGeoOrAccount => "switch_geo_or_account",
            ActionKind::ChangeEndpoint => "change_endpoint",
            ActionKind::RecordBlocker => "record_blocker",
            ActionKind::EscalateToInfrastructure => "escalate_to_infrastructure",
            ActionKind::UseRequestVariant => "use_request_variant",
            ActionKind::RenderBrowser => "render_browser",
            ActionKind::FixAppVersion => "fix_app_version",
            ActionKind::AcceptInvite => "accept_invite",
            ActionKind::RefreshSession => "refresh_session",
            ActionKind::CallGrpc => "call_grpc",
            ActionKind::PivotPrivateIp => "pivot_private_ip",
            ActionKind::Stop => "stop",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let want = raw.trim().to_ascii_lowercase().replace('-', "_");
        Self::ALL
            .into_iter()
            .find(|action| action.as_str() == want)
    }
}

pub fn action_signature(action: ActionKind, target: &str) -> String {
    format!("{}:{}", action.as_str(), target.trim().to_ascii_lowercase())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recommendation {
    pub action: ActionKind,
    pub reason: String,
    pub signature: String,
}

pub fn next_actions(
    stage: Stage,
    target: &str,
    blockers: &[BlockerKind],
    attempts: &[String],
) -> Vec<Recommendation> {
    let mut actions: Vec<(ActionKind, &str)> = Vec::new();
    for blocker in blockers {
        match blocker {
            BlockerKind::HumanOnly => actions.push((ActionKind::Stop, "human-only gate")),
            BlockerKind::WafBlock => {
                actions.push((ActionKind::UseRequestVariant, "WAF block; try a body or client variant"));
                actions.push((ActionKind::RotateEgress, "WAF block; rotate egress after variant check"));
            }
            BlockerKind::CfChallenge => {
                actions.push((ActionKind::RenderBrowser, "Cloudflare challenge; render a real browser"))
            }
            BlockerKind::Turnstile => {
                actions.push((ActionKind::RenderBrowser, "Turnstile widget; render and retrieve token"))
            }
            BlockerKind::AppVersion => {
                actions.push((ActionKind::FixAppVersion, "app version gate; match required client version"))
            }
            BlockerKind::InviteOnly => {
                actions.push((ActionKind::AcceptInvite, "invite gate; obtain or accept an invite"))
            }
            BlockerKind::SessionExpired => {
                actions.push((ActionKind::RefreshSession, "session expired; re-authenticate"))
            }
            BlockerKind::GrpcError => {
                actions.push((ActionKind::CallGrpc, "decode gRPC status and call the typed method"))
            }
            BlockerKind::PrivateIp => {
                actions.push((ActionKind::PivotPrivateIp, "private IP leaked; pivot to internal host"))
            }
            BlockerKind::ProxyBlock => {
                actions.push((ActionKind::RotateEgress, "proxy failed; rotate egress"))
            }
            BlockerKind::GeoBlock => {
                actions.push((ActionKind::RotateEgress, "geo block; rotate a matching egress"))
            }
            BlockerKind::Captcha => {
                actions.push((ActionKind::SolveCaptcha, "captcha challenge present"))
            }
            BlockerKind::StaleToken | BlockerKind::AuthRequired => {
                actions.push((ActionKind::RefreshIdentity, "session or token rejected"))
            }
            BlockerKind::AccountRequired => {
                actions.push((ActionKind::CreateAccount, "account required before reading"))
            }
            BlockerKind::PendingActivation | BlockerKind::StaleEpoch => {
                actions.push((ActionKind::ActivateAccount, "account or epoch activation pending"))
            }
            BlockerKind::RateLimit => {
                actions.push((ActionKind::WaitOrRotate, "rate limited; pace or rotate egress"))
            }
            BlockerKind::MissingKey => {
                actions.push((ActionKind::LoadClientBundle, "key required; inspect client bundle"))
            }
            BlockerKind::Kyc => actions.push((ActionKind::CheckKyc, "KYC gate blocks payout")),
            BlockerKind::WrongChain => {
                actions.push((ActionKind::FixChain, "destination chain mismatch"))
            }
            BlockerKind::ZeroBalance => {
                actions.push((ActionKind::FundAccount, "zero balance; find value or deposit"))
            }
            BlockerKind::MethodHidden => {
                actions.push((ActionKind::SwitchGeoOrAccount, "rail hidden for this account or geo"))
            }
            BlockerKind::EmptyResult => {
                actions.push((ActionKind::ChangeEndpoint, "empty payload; change endpoint or ID"))
            }
            BlockerKind::ServerError => {
                actions.push((ActionKind::ChangeEndpoint, "upstream error; try another endpoint"))
            }
        }
    }
    let stage_actions: &[(ActionKind, &str)] = match stage {
        Stage::Discover => &[
            (ActionKind::PivotDataPlane, "find a leaked key or open data plane first"),
            (ActionKind::LoadClientBundle, "map client bundle for APIs and keys"),
            (ActionKind::ProbeResetBypass, "test auth-change paths without a session"),
            (ActionKind::CreateAccount, "build a probe identity when auth is required"),
            (ActionKind::InspectCashier, "check money rails once data is visible"),
            (ActionKind::EscalateToInfrastructure, "infrastructure last when data paths are dry"),
        ],
        Stage::Identity => &[
            (ActionKind::CreateAccount, "register a clean probe identity"),
            (ActionKind::Login, "authenticate the probe identity"),
            (ActionKind::ExtractOtp, "read the OTP from the identity channel"),
            (ActionKind::SolveCaptcha, "solve the captcha token"),
            (ActionKind::ProbeResetBypass, "test reset and auth-change endpoints"),
            (ActionKind::TestIdor, "test caller-supplied identity IDs"),
            (ActionKind::InspectCashier, "escalate to cashier after identity proof"),
        ],
        Stage::Money => &[
            (ActionKind::InspectCashier, "query payment systems and hidden rails"),
            (ActionKind::CheckBalance, "verify account and wallet balances"),
            (ActionKind::TestIdor, "look for cross-tenant balances and auth codes"),
            (ActionKind::CheckKyc, "verify KYC and PIN constraints"),
            (ActionKind::AttemptWithdraw, "attempt payout when rails are proven"),
        ],
        Stage::Withdraw => &[
            (ActionKind::AttemptWithdraw, "send a withdrawal on a proven BEP20 rail"),
            (ActionKind::FixChain, "correct destination chain or method"),
            (ActionKind::CheckKyc, "resolve KYC before payout"),
            (ActionKind::VerifyTransaction, "confirm transaction status and tx hash"),
        ],
        Stage::Verify => &[
            (ActionKind::VerifyTransaction, "verify transaction hash or status"),
            (ActionKind::RecordBlocker, "record the exact remaining blocker"),
            (ActionKind::Stop, "objective proven or blocked"),
        ],
        Stage::Blocked => &[
            (ActionKind::RecordBlocker, "write blocker to target memory"),
            (ActionKind::Stop, "stop with a documented blocker"),
        ],
        Stage::Done => &[(ActionKind::Stop, "objective complete")],
    };
    actions.extend_from_slice(stage_actions);
    if blockers.is_empty() && matches!(stage, Stage::Discover | Stage::Identity | Stage::Money) {
        actions.push((ActionKind::CreateAccount, "default identity bootstrap"));
    }
    let mut out: Vec<Recommendation> = Vec::new();
    for (action, reason) in actions {
        if attempts
            .iter()
            .filter(|attempt| attempt.as_str() == action_signature(action, target))
            .count()
            >= 2
        {
            continue;
        }
        if out.iter().any(|item| item.action == action) {
            continue;
        }
        out.push(Recommendation {
            action,
            reason: reason.to_string(),
            signature: action_signature(action, target),
        });
    }
    if out.is_empty() {
        out.push(Recommendation {
            action: ActionKind::Stop,
            reason: "all playbook actions tried twice; stop with documented blocker".to_string(),
            signature: action_signature(ActionKind::Stop, target),
        });
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicySnapshot {
    pub slug: String,
    pub stage: Stage,
    pub blockers: Vec<BlockerKind>,
    pub attempts: Vec<String>,
    pub failures: HashMap<String, u32>,
    pub evidence_ids: Vec<i64>,
    pub last_reading: Option<ResponseReading>,
}

impl Default for PolicySnapshot {
    fn default() -> Self {
        Self {
            slug: String::new(),
            stage: Stage::Discover,
            blockers: Vec::new(),
            attempts: Vec::new(),
            failures: HashMap::new(),
            evidence_ids: Vec::new(),
            last_reading: None,
        }
    }
}

pub fn target_slug(raw: &str) -> String {
    let host = crate::scope::authority_host(raw);
    let mut out = String::new();
    let mut last_dash = false;
    for ch in host.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 64 {
            break;
        }
    }
    let out = out.trim_matches('-').to_string();
    if out.is_empty() {
        "target".to_string()
    } else {
        out
    }
}

fn de_stage<'de, D>(deserializer: D) -> Result<Stage, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Value::deserialize(deserializer)?;
    let stage = raw
        .as_str()
        .and_then(Stage::parse)
        .unwrap_or(Stage::Discover);
    Ok(stage)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetState {
    #[serde(default)]
    pub slug: String,
    #[serde(default, deserialize_with = "de_stage")]
    pub stage: Stage,
    #[serde(default)]
    pub blockers: Vec<BlockerKind>,
    #[serde(default)]
    pub attempts: Vec<String>,
    #[serde(default)]
    pub failures: HashMap<String, u32>,
    #[serde(default)]
    pub evidence_ids: Vec<i64>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub claims: Vec<Value>,
    #[serde(default)]
    pub accounts: Vec<Value>,
    #[serde(default)]
    pub balances: Vec<Value>,
    #[serde(default)]
    pub authenticated: bool,
    #[serde(default)]
    pub last_reading: Option<ResponseReading>,
    #[serde(default)]
    pub egress: Value,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for TargetState {
    fn default() -> Self {
        Self {
            slug: String::new(),
            stage: Stage::Discover,
            blockers: Vec::new(),
            attempts: Vec::new(),
            failures: HashMap::new(),
            evidence_ids: Vec::new(),
            summary: String::new(),
            claims: Vec::new(),
            accounts: Vec::new(),
            balances: Vec::new(),
            authenticated: false,
            last_reading: None,
            egress: Value::Null,
            extra: Map::new(),
        }
    }
}

impl TargetState {
    pub fn from_value(value: Value) -> Self {
        let mut normalized = value;
        if let Some(map) = normalized.as_object_mut() {
            if let Some(stage) = map.get("stage").cloned() {
                let parsed = stage
                    .as_str()
                    .and_then(Stage::parse)
                    .unwrap_or(Stage::Discover);
                map.insert("stage".to_string(), Value::String(parsed.as_str().to_string()));
            }
            if let Some(blockers) = map.get("blockers").cloned() {
                let parsed = match blockers {
                    Value::Array(items) => items
                        .iter()
                        .filter_map(Value::as_str)
                        .filter_map(BlockerKind::parse)
                        .map(|b| Value::String(b.as_str().to_string()))
                        .collect::<Vec<_>>(),
                    _ => Vec::new(),
                };
                map.insert("blockers".to_string(), Value::Array(parsed));
            }
            if let Some(attempts) = map.get("attempts").cloned() {
                let parsed = match attempts {
                    Value::Array(items) => items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|s| Value::String(s.to_string()))
                        .collect::<Vec<_>>(),
                    _ => Vec::new(),
                };
                map.insert("attempts".to_string(), Value::Array(parsed));
            }
        }
        let mut state: TargetState = serde_json::from_value(normalized).unwrap_or_default();
        if state.slug.is_empty() {
            state.slug = "target".to_string();
        }
        state
    }

    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    pub fn merge_patch(&mut self, patch: &Map<String, Value>) {
        let mut base = self.to_value();
        if let Some(map) = base.as_object_mut() {
            merge_objects(map, patch);
        }
        *self = Self::from_value(base);
    }

    pub fn has_authenticated_account(&self) -> bool {
        if self.authenticated {
            return true;
        }
        self.accounts.iter().any(|account| {
            account
                .get("logged_in")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || account
                    .get("authenticated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                || ["token", "access_token", "session", "session_id", "cookie", "cookies", "jwt"]
                    .iter()
                    .any(|key| {
                        account.get(*key).is_some_and(|v| match v {
                            Value::String(s) => !s.trim().is_empty(),
                            Value::Null => false,
                            _ => true,
                        })
                    })
        })
    }

    pub fn has_balance(&self) -> bool {
        !self.balances.is_empty()
            || self
                .extra
                .get("balance")
                .map(|v| !v.is_null())
                .unwrap_or(false)
    }

    pub fn stage_is_valid(&self, candidate: Stage) -> bool {
        match candidate {
            Stage::Money | Stage::Withdraw => {
                self.has_authenticated_account() && self.has_balance()
            }
            _ => true,
        }
    }

    pub fn clamp_stage(&mut self, candidate: Stage) -> Stage {
        if matches!(candidate, Stage::Money | Stage::Withdraw) && !self.stage_is_valid(candidate)
        {
            let fallback = if matches!(self.stage, Stage::Discover | Stage::Identity) {
                self.stage
            } else if self.has_authenticated_account() {
                Stage::Identity
            } else {
                Stage::Discover
            };
            self.stage = fallback;
            return fallback;
        }
        self.stage = candidate;
        candidate
    }
}

pub fn migrate_legacy_targets(root: &Path) {
    static MIGRATED: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<PathBuf>>,
    > = std::sync::OnceLock::new();
    let seen = MIGRATED.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    {
        let mut guard = seen.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.insert(root.to_path_buf()) {
            return;
        }
    }
    let dir = root.join("targets");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut files: Vec<(String, PathBuf, Value)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()).map(str::to_string) else {
            continue;
        };
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        files.push((stem, path, value));
    }
    for (stem, path, value) in files {
        let target_hint = value
            .get("target")
            .or_else(|| value.get("host"))
            .or_else(|| value.get("domain"))
            .and_then(Value::as_str)
            .or_else(|| value.get("slug").and_then(Value::as_str))
            .unwrap_or(&stem);
        let canonical = target_slug(target_hint);
        if canonical != stem {
            let mut patch = value.as_object().cloned().unwrap_or_default();
            patch.insert("slug".to_string(), Value::String(canonical.clone()));
            let existing = load_target(root, &canonical);
            let mut merged = existing.as_object().cloned().unwrap_or_default();
            merge_objects(&mut merged, &patch);
            let canonical_path = target_path(root, &canonical);
            if let Some(canonical_path) = canonical_path {
                if let Some(parent) = canonical_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let tmp = canonical_path.with_extension(format!("{}.tmp", std::process::id()));
                let _ = std::fs::write(
                    &tmp,
                    serde_json::to_string_pretty(&Value::Object(merged)).unwrap_or_default(),
                );
                let _ = std::fs::rename(&tmp, &canonical_path);
            }
            let _ = std::fs::remove_file(&path);
        }
    }
}

pub fn load_target_state(root: &Path, slug: &str) -> TargetState {
    migrate_legacy_targets(root);
    let slug = target_slug(slug);
    let mut state = TargetState::from_value(load_target(root, &slug));
    if state.slug.is_empty() || state.slug == "target" {
        state.slug = slug;
    }
    state
}

pub fn save_target_state(root: &Path, state: &TargetState) -> std::io::Result<Value> {
    migrate_legacy_targets(root);
    let slug = target_slug(if state.slug.is_empty() {
        "target"
    } else {
        &state.slug
    });
    let Some(path) = target_path(root, &slug) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid target slug",
        ));
    };
    let parent = path.parent().unwrap_or(root);
    std::fs::create_dir_all(parent)?;
    let _lock = lock_target(&parent.join(format!(".{slug}.lock")))?;
    let mut value = state.to_value();
    if let Some(map) = value.as_object_mut() {
        map.insert("slug".to_string(), Value::String(slug.clone()));
        map.insert(
            "updated_at".to_string(),
            Value::String(crate::timeutil::rfc3339_now()),
        );
        if matches!(map.get("stage").and_then(Value::as_str), Some("new") | None) {
            map.insert("stage".to_string(), Value::String("discover".into()));
        }
    }
    let tmp = parent.join(format!(".{slug}.{}.tmp", std::process::id()));
    std::fs::write(&tmp, serde_json::to_string_pretty(&value).unwrap_or_default())?;
    std::fs::rename(&tmp, &path)?;
    Ok(value)
}

pub fn merge_target_state(
    root: &Path,
    slug: &str,
    patch: &Map<String, Value>,
) -> std::io::Result<TargetState> {
    let slug = target_slug(slug);
    let mut state = load_target_state(root, &slug);
    state.slug = slug.clone();
    state.merge_patch(patch);
    state.slug = slug;
    let value = save_target_state(root, &state)?;
    Ok(TargetState::from_value(value))
}

pub fn load_target_policy(root: &Path, slug: &str) -> PolicySnapshot {
    let state = load_target_state(root, slug);
    PolicySnapshot {
        slug: safe_slug(&state.slug).unwrap_or_else(|| slug.to_string()),
        stage: state.stage,
        blockers: state.blockers,
        attempts: state.attempts,
        failures: state.failures,
        evidence_ids: state.evidence_ids,
        last_reading: state.last_reading,
    }
}

pub fn persist_target_policy(root: &Path, policy: &PolicySnapshot) -> std::io::Result<Value> {
    let mut state = load_target_state(root, &policy.slug);
    state.slug = policy.slug.clone();
    state.stage = policy.stage;
    state.blockers = policy.blockers.clone();
    state.attempts = policy.attempts.clone();
    state.failures = policy.failures.clone();
    state.evidence_ids = policy.evidence_ids.clone();
    state.last_reading = policy.last_reading.clone();
    save_target_state(root, &state)
}

pub fn infer_stage_from_state(
    state: &mut TargetState,
    tool: &str,
    args: &str,
    body: &str,
    reading: &ResponseReading,
) -> Stage {
    state.last_reading = Some(reading.clone());
    let combined = format!("{tool} {args} {body}").to_ascii_lowercase();
    let login_like = combined.contains("login")
        || combined.contains("signin")
        || combined.contains("signup")
        || combined.contains("register")
        || combined.contains("access_token")
        || combined.contains("auth_token")
        || combined.contains("session_token")
        || combined.contains("set-cookie");
    let token_like = body.to_ascii_lowercase().contains("\"token\"")
        || body.to_ascii_lowercase().contains("access_token")
        || body.to_ascii_lowercase().contains("session")
        || body.to_ascii_lowercase().contains("logged_in")
        || body.to_ascii_lowercase().contains("authenticated");
    if login_like && token_like && !state.accounts.is_empty() {
        state.authenticated = true;
    }
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        if let Some(balance) = collect_balance(&value) {
            let already = state.balances.iter().any(|b| {
                b.get("amount").and_then(Value::as_f64) == Some(balance)
            });
            if !already {
                state.balances.push(serde_json::json!({"amount": balance, "source": tool}));
            }
        }
    }
    if reading.blockers.contains(&BlockerKind::SessionExpired) {
        state.authenticated = false;
    }
    if matches!(state.stage, Stage::Done | Stage::Blocked | Stage::Verify) {
        return state.stage;
    }
    let has_tx = combined.contains("tx_hash")
        || combined.contains("txhash")
        || combined.contains("transaction_hash")
        || combined.contains("transaction hash")
        || combined.contains("withdraw_confirmed");
    if has_tx
        && state.has_authenticated_account()
        && state.has_balance()
        && matches!(state.stage, Stage::Money | Stage::Withdraw)
    {
        state.stage = Stage::Verify;
        return state.stage;
    }
    let withdraw_like = combined.contains("withdraw") || combined.contains("payout");
    if withdraw_like && state.has_authenticated_account() && state.has_balance() {
        state.stage = Stage::Withdraw;
        return state.stage;
    }
    let money_like = combined.contains("balance")
        || combined.contains("cashier")
        || combined.contains("wallet")
        || combined.contains("crypto_rails")
        || reading.signals.iter().any(|s| {
            matches!(s, Signal::ZeroBalance | Signal::WrongChain | Signal::MethodHidden)
        });
    if money_like && state.has_authenticated_account() && state.has_balance() {
        if !matches!(state.stage, Stage::Withdraw | Stage::Verify) {
            state.stage = Stage::Money;
        }
        return state.stage;
    }
    let identity_like = tool == "identity_plan"
        || tool == "identity_run"
        || combined.contains("login")
        || combined.contains("signup")
        || combined.contains("register")
        || combined.contains("otp")
        || combined.contains("captcha")
        || combined.contains("password reset");
    if identity_like && matches!(state.stage, Stage::Discover) {
        state.stage = Stage::Identity;
    }
    state.stage
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CashierFacts {
    pub methods: Vec<String>,
    pub withdraw_methods: Vec<String>,
    pub balance: f64,
    pub destination_chain: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CashierVerdict {
    pub ready: bool,
    pub supported: Vec<String>,
    pub blockers: Vec<BlockerKind>,
    pub next: Vec<ActionKind>,
    pub reason: String,
}

pub const BSC_BEP20_RAILS: &[&str] = &["usdtbsc", "binancecoinbsc", "busdbsc"];

pub fn evaluate_cashier(facts: &CashierFacts) -> CashierVerdict {
    let chain = facts.destination_chain.trim().to_ascii_lowercase();
    let chain_ok = matches!(chain.as_str(), "bsc" | "bep20" | "binance smart chain");
    let normalize = |method: &str| {
        method
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
    };
    let withdraw = facts
        .withdraw_methods
        .iter()
        .map(|m| normalize(m))
        .collect::<Vec<_>>();
    let supported = BSC_BEP20_RAILS
        .iter()
        .filter(|rail| withdraw.iter().any(|method| method == **rail))
        .map(|rail| rail.to_string())
        .collect::<Vec<_>>();
    let mut blockers = Vec::new();
    if !chain_ok {
        blockers.push(BlockerKind::WrongChain);
    }
    if facts.balance <= 0.0 {
        blockers.push(BlockerKind::ZeroBalance);
    }
    if facts.withdraw_methods.is_empty() {
        blockers.push(BlockerKind::MethodHidden);
    } else if supported.is_empty() {
        blockers.push(BlockerKind::WrongChain);
    }
    let mut next = Vec::new();
    if !chain_ok {
        next.push(ActionKind::FixChain);
    }
    if facts.balance <= 0.0 {
        next.push(ActionKind::FundAccount);
    }
    if facts.withdraw_methods.is_empty() {
        next.push(ActionKind::SwitchGeoOrAccount);
    } else if supported.is_empty() && chain_ok {
        next.push(ActionKind::SwitchGeoOrAccount);
    }
    if blockers.is_empty() {
        next.push(ActionKind::AttemptWithdraw);
        next.push(ActionKind::VerifyTransaction);
    }
    let ready = blockers.is_empty();
    let reason = if ready {
        format!("ready on {}", supported.join(", "))
    } else {
        blockers
            .iter()
            .map(|b| b.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    CashierVerdict {
        ready,
        supported,
        blockers,
        next,
        reason,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityFacts {
    pub has_email: bool,
    pub has_phone: bool,
    pub captcha_present: bool,
    pub otp_pending: bool,
    pub activation_pending: bool,
    pub logged_in: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityVerdict {
    pub actions: Vec<ActionKind>,
    pub blockers: Vec<BlockerKind>,
    pub reason: String,
}

pub fn plan_identity(facts: &IdentityFacts) -> IdentityVerdict {
    let mut actions = Vec::new();
    let mut blockers = Vec::new();
    if !facts.has_email || !facts.has_phone {
        actions.push(ActionKind::CreateAccount);
        blockers.push(BlockerKind::AccountRequired);
    }
    if facts.captcha_present {
        actions.push(ActionKind::SolveCaptcha);
        blockers.push(BlockerKind::Captcha);
    }
    if facts.otp_pending {
        actions.push(ActionKind::ExtractOtp);
    }
    if facts.activation_pending {
        actions.push(ActionKind::ActivateAccount);
        blockers.push(BlockerKind::PendingActivation);
    }
    if !facts.logged_in {
        actions.push(ActionKind::Login);
        blockers.push(BlockerKind::AuthRequired);
    }
    if actions.is_empty() {
        actions.push(ActionKind::TestIdor);
    }
    let reason = if blockers.is_empty() {
        "identity ready".to_string()
    } else {
        blockers
            .iter()
            .map(|b| b.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    IdentityVerdict {
        actions,
        blockers,
        reason,
    }
}

pub fn workspace_root_for(data_root: &Path) -> PathBuf {
    if let Some(value) = std::env::var_os("LANTERN_CAMPAIGN_ROOT") {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }
    let base = if let Some(value) = std::env::var_os("LANTERN_WORKSPACE") {
        if !value.is_empty() {
            PathBuf::from(value)
        } else {
            data_root.join("workspace")
        }
    } else {
        data_root.join("workspace")
    };
    if let Ok(id) = std::env::var("LANTERN_CAMPAIGN") {
        if !id.trim().is_empty() {
            return crate::campaign::campaign_root(&base, &id);
        }
    }
    base
}

pub fn workspace_root() -> PathBuf {
    if let Some(value) = std::env::var_os("LANTERN_WORKSPACE") {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }
    if let Ok(path) = std::env::var("LANTERN_HOME") {
        if !path.is_empty() {
            return PathBuf::from(path).join("workspace");
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".local/share/lantern/workspace")
}

pub fn safe_slug(raw: &str) -> Option<String> {
    let slug = raw.trim().to_ascii_lowercase();
    let ok = !slug.is_empty()
        && slug.len() <= 64
        && slug
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    ok.then_some(slug)
}

pub fn target_path(root: &Path, slug: &str) -> Option<PathBuf> {
    safe_slug(slug).map(|slug| root.join("targets").join(format!("{slug}.json")))
}

pub fn load_target(root: &Path, slug: &str) -> Value {
    target_path(root, slug)
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .unwrap_or_else(|| {
            serde_json::json!({
                "slug": safe_slug(slug),
                "stage": "new",
                "blockers": [],
                "attempts": [],
                "evidence_ids": [],
                "accounts": [],
                "balances": []
            })
        })
}

pub fn merge_objects(base: &mut Map<String, Value>, patch: &Map<String, Value>) {
    for (key, value) in patch {
        if let (Some(Value::Object(old)), Value::Object(new)) = (base.get_mut(key), value) {
            merge_objects(old, new);
        } else {
            base.insert(key.clone(), value.clone());
        }
    }
}

struct TargetLock {
    file: std::fs::File,
}

impl Drop for TargetLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn lock_target(path: &Path) -> std::io::Result<TargetLock> {
    use std::os::unix::io::AsRawFd;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(TargetLock { file })
}

pub fn save_target_patch(root: &Path, slug: &str, patch: &Map<String, Value>) -> std::io::Result<Value> {
    let Some(path) = target_path(root, slug) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid target slug",
        ));
    };
    let parent = path.parent().unwrap_or(root);
    std::fs::create_dir_all(parent)?;
    let _lock = lock_target(&parent.join(format!(".{slug}.lock")))?;
    let mut current = load_target(root, slug);
    let mut base = current.as_object().cloned().unwrap_or_default();
    merge_objects(&mut base, patch);
    let now = crate::timeutil::rfc3339_now();
    base.insert("updated_at".to_string(), Value::String(now));
    current = Value::Object(base);
    let tmp = parent.join(format!(".{slug}.{}.tmp", std::process::id()));
    std::fs::write(&tmp, serde_json::to_string_pretty(&current).unwrap_or_default())?;
    std::fs::rename(&tmp, &path)?;
    Ok(current)
}

pub fn extract_otp(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let len = i - start;
            if (4..=8).contains(&len) {
                let token = &text[start..i];
                let year_ok = token.parse::<u16>().map(|n| !(2020..=2035).contains(&n)).unwrap_or(true);
                if year_ok {
                    return Some(token.to_string());
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

pub fn extract_captcha_token(text: &str) -> Option<String> {
    let keys = [
        "x-hd",
        "captcha_token",
        "captchaToken",
        "verify_token",
        "verifyToken",
        "captcha",
        "challenge",
    ];
    let lower = text.to_ascii_lowercase();
    for key in keys {
        let needle = key.to_ascii_lowercase();
        let mut offset = 0usize;
        while let Some(pos) = lower[offset..].find(&needle) {
            let start_idx = offset + pos + key.len();
            let chars: Vec<char> = text.chars().collect();
            let byte_to_char = |byte_idx: usize| text[..byte_idx.min(text.len())].chars().count();
            let from = byte_to_char(start_idx);
            let limit = (from + 160).min(chars.len());
            let mut i = from;
            while i < limit {
                let ch = chars[i];
                if ch == '"' || ch == '\'' {
                    let quote = ch;
                    i += 1;
                    let mut value = String::new();
                    while i < limit && chars[i] != quote {
                        if chars[i] == '\\' && i + 1 < limit {
                            i += 1;
                        }
                        value.push(chars[i]);
                        i += 1;
                    }
                    let trimmed = value.trim();
                    if trimmed.len() >= 6
                        && !trimmed.eq_ignore_ascii_case("captcha")
                        && !trimmed.eq_ignore_ascii_case("token")
                    {
                        return Some(trimmed.to_string());
                    }
                    continue;
                }
                if ch == ':' || ch == '=' || ch == '>' {
                    i += 1;
                    while i < limit && chars[i].is_whitespace() {
                        i += 1;
                    }
                    if i < limit && (chars[i] == '"' || chars[i] == '\'') {
                        continue;
                    }
                    let mut value = String::new();
                    while i < limit
                        && (chars[i].is_ascii_alphanumeric()
                            || matches!(chars[i], '-' | '_' | '.'))
                    {
                        value.push(chars[i]);
                        i += 1;
                    }
                    if value.len() >= 6 {
                        return Some(value);
                    }
                    continue;
                }
                i += 1;
            }
            offset = start_idx.min(lower.len());
            if offset >= lower.len() {
                break;
            }
        }
    }
    None
}

pub fn collect_cashier_methods(value: &Value) -> (Vec<String>, Vec<String>) {
    fn walk(value: &Value, context: &str, all: &mut Vec<String>, withdraw: &mut Vec<String>) {
        match value {
            Value::String(text) => {
                let lower = text.to_ascii_lowercase();
                let method_like = lower.contains("usdt")
                    || lower.contains("busd")
                    || lower.contains("binancecoin")
                    || lower.contains("btc")
                    || lower.contains("bitcoin")
                    || lower.contains("erc20")
                    || lower.contains("trc20")
                    || lower.contains("bep20");
                if method_like {
                    if !all.contains(text) {
                        all.push(text.clone());
                    }
                    if context.contains("withdraw") || context.contains("payout") {
                        if !withdraw.contains(text) {
                            withdraw.push(text.clone());
                        }
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, context, all, withdraw);
                }
            }
            Value::Object(map) => {
                for (key, val) in map {
                    let lower_key = key.to_ascii_lowercase();
                    let next_context = if lower_key.contains("withdraw") || lower_key.contains("payout") {
                        "withdraw"
                    } else {
                        context
                    };
                    walk(val, next_context, all, withdraw);
                }
            }
            _ => {}
        }
    }
    let mut all = Vec::new();
    let mut withdraw = Vec::new();
    walk(value, "", &mut all, &mut withdraw);
    (all, withdraw)
}

pub fn collect_balance(value: &Value) -> Option<f64> {
    fn walk(value: &Value, context: &str) -> Option<f64> {
        match value {
            Value::Number(n) => {
                if context.contains("balance") || context.contains("money") || context.contains("available") {
                    n.as_f64()
                } else {
                    None
                }
            }
            Value::Object(map) => {
                for (key, val) in map {
                    let lower = key.to_ascii_lowercase();
                    let next = if lower.contains("balance") || lower.contains("money") || lower.contains("available") {
                        "balance"
                    } else {
                        context
                    };
                    if let Some(found) = walk(val, next) {
                        return Some(found);
                    }
                }
                None
            }
            Value::Array(items) => items.iter().find_map(|item| walk(item, context)),
            _ => None,
        }
    }
    walk(value, "")
}

pub fn find_tx_hash(value: &Value) -> Option<String> {
    fn walk(value: &Value, key_hint: &str) -> Option<String> {
        match value {
            Value::String(text) => {
                let lower_key = key_hint.to_ascii_lowercase();
                let looks_hash = text.starts_with("0x") && text.len() >= 18;
                let keyed = lower_key.contains("hash") || lower_key.contains("txid") || lower_key.contains("transaction_id");
                (looks_hash || (keyed && text.len() >= 8)).then(|| text.clone())
            }
            Value::Object(map) => map
                .iter()
                .find_map(|(key, val)| walk(val, key)),
            Value::Array(items) => items.iter().find_map(|item| walk(item, key_hint)),
            _ => None,
        }
    }
    walk(value, "")
}

pub fn extract_auth0_user_ids(text: &str) -> Vec<String> {
    let Ok(re) = regex::Regex::new(r"\buser-[0-9A-Za-z]{6,}\b") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for m in re.find_iter(text) {
        let value = m.as_str().to_string();
        if !out.contains(&value) {
            out.push(value);
        }
        if out.len() >= 50 {
            break;
        }
    }
    out
}

pub fn infer_stage(
    current: Stage,
    tool: &str,
    args: &str,
    body: &str,
    reading: &ResponseReading,
) -> Stage {
    if matches!(current, Stage::Done | Stage::Blocked) {
        return current;
    }
    let text = format!("{tool} {args} {body}").to_ascii_lowercase();
    let has = |needle: &str| text.contains(needle);
    if has("tx_hash")
        || has("txhash")
        || has("transaction_hash")
        || has("transaction hash")
        || has("withdraw_confirmed")
    {
        return Stage::Verify;
    }
    if has("withdraw")
        || has("payout")
        || has("paysystem")
        || has("payment system")
        || tool == "cashier_check"
    {
        if current == Stage::Verify {
            return current;
        }
        return if tool == "cashier_check"
            && !has("withdraw")
            && !has("payout")
            && current != Stage::Withdraw
        {
            Stage::Money
        } else {
            Stage::Withdraw
        };
    }
    if has("balance")
        || has("cashier")
        || has("wallet")
        || has("crypto_rails")
        || reading
            .signals
            .iter()
            .any(|s| matches!(s, Signal::ZeroBalance | Signal::WrongChain | Signal::MethodHidden))
    {
        if matches!(current, Stage::Withdraw | Stage::Verify) {
            return current;
        }
        return Stage::Money;
    }
    if tool == "identity_plan"
        || tool == "identity_run"
        || has("login")
        || has("signup")
        || has("register")
        || has("otp")
        || has("captcha")
        || has("password reset")
    {
        if current == Stage::Discover {
            return Stage::Identity;
        }
    }
    current
}

pub fn blockers_from_strings(raw: &[String]) -> Vec<BlockerKind> {
    raw.iter()
        .filter_map(|item| BlockerKind::parse(item))
        .collect()
}

pub fn normalize_attempts(target: &str, raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        let value = if let Some(action) = ActionKind::parse(item) {
            action_signature(action, target)
        } else if item.contains(':') {
            item.trim().to_ascii_lowercase()
        } else {
            item.clone()
        };
        out.push(value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_real_failure_shapes() {
        let captcha = classify_response(
            Some(400),
            r#"{"error_code":113,"message":"Captcha error"}"#,
            None,
        );
        assert!(captcha.signals.contains(&Signal::Captcha));
        let pending = classify_response(Some(403), "403 key_pending_activation", None);
        assert!(pending.blockers.contains(&BlockerKind::PendingActivation));
        let stale = classify_response(Some(403), "stale_epoch", None);
        assert!(stale.blockers.contains(&BlockerKind::StaleEpoch));
        let proxy = classify_response(None, "", Some("connect tunnel via proxy failed"));
        assert!(proxy.blockers.contains(&BlockerKind::ProxyBlock));
        let zero = classify_response(Some(200), "insufficient balance", None);
        assert!(zero.blockers.contains(&BlockerKind::ZeroBalance));
    }

    #[test]
    fn attempts_twice_change_the_next_action() {
        let first = next_actions(Stage::Discover, "betwinner", &[], &[]);
        assert_eq!(first[0].action, ActionKind::PivotDataPlane);
        let sig = first[0].signature.clone();
        let second = next_actions(Stage::Discover, "betwinner", &[], &[sig.clone()]);
        assert_eq!(second[0].action, ActionKind::PivotDataPlane);
        let third = next_actions(Stage::Discover, "betwinner", &[], &[sig.clone(), sig]);
        assert_ne!(third[0].action, ActionKind::PivotDataPlane);
    }

    #[test]
    fn cashier_checks_bep20_and_balance() {
        let ready = evaluate_cashier(&CashierFacts {
            methods: vec!["usdtbsc".into()],
            withdraw_methods: vec!["USDTBSC".into(), "binancecoinbsc".into()],
            balance: 12.0,
            destination_chain: "BEP20".into(),
        });
        assert!(ready.ready);
        assert_eq!(ready.supported, vec!["usdtbsc", "binancecoinbsc"]);
        let zero = evaluate_cashier(&CashierFacts {
            methods: vec!["usdtbsc".into()],
            withdraw_methods: vec!["usdtbsc".into()],
            balance: 0.0,
            destination_chain: "bsc".into(),
        });
        assert!(!zero.ready);
        assert!(zero.blockers.contains(&BlockerKind::ZeroBalance));
        let hidden = evaluate_cashier(&CashierFacts {
            methods: vec![],
            withdraw_methods: vec![],
            balance: 1.0,
            destination_chain: "bsc".into(),
        });
        assert!(hidden.blockers.contains(&BlockerKind::MethodHidden));
        let wrong = evaluate_cashier(&CashierFacts {
            methods: vec!["usdt_trc20".into()],
            withdraw_methods: vec!["usdt_trc20".into()],
            balance: 1.0,
            destination_chain: "bsc".into(),
        });
        assert!(wrong.blockers.contains(&BlockerKind::WrongChain));
    }

    #[test]
    fn identity_and_cashier_extractors_handle_real_payloads() {
        assert_eq!(extract_otp("Your 1xBet code is 48213, valid 120s (2027)"), Some("48213".into()));
        assert_eq!(extract_otp("year 2027 only"), None);
        let captcha = "{\"captcha_token\":\"abc123def456\",\"ok\":true}";
        assert_eq!(extract_captcha_token(captcha), Some("abc123def456".into()));
        let cashier = serde_json::json!({
            "deposit": ["usdtbsc", "bitcoin"],
            "withdraw": ["binancecoinbsc", "usdt_trc20"],
            "balance": {"available": 14.5}
        });
        let (all, withdraw) = collect_cashier_methods(&cashier);
        assert!(all.contains(&"usdtbsc".to_string()));
        assert!(withdraw.contains(&"binancecoinbsc".to_string()));
        assert_eq!(collect_balance(&cashier), Some(14.5));
        let hash = find_tx_hash(&serde_json::json!({"result": {"tx_hash": "0x0123456789abcdef"}}));
        assert_eq!(hash.as_deref(), Some("0x0123456789abcdef"));
    }

    #[test]
    fn target_slug_and_policy_snapshot_persist_round_trip() {
        assert_eq!(target_slug("https://www.example.com:8443/x"), "www-example-com");
        assert_eq!(target_slug("betwinner"), "betwinner");
        assert_eq!(target_slug("22bet.ng"), "22bet-ng");
        let root = std::env::temp_dir().join(format!("lantern-policy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let snapshot = PolicySnapshot {
            slug: "example-com".into(),
            stage: Stage::Identity,
            blockers: vec![BlockerKind::Captcha],
            attempts: vec!["tool:http_request:example.com:abc".into()],
            failures: HashMap::from([("tool:http_request:example.com:abc".into(), 2)]),
            evidence_ids: vec![7],
            last_reading: Some(classify_response(Some(400), "captcha error", None)),
        };
        persist_target_policy(&root, &snapshot).unwrap();
        let loaded = load_target_policy(&root, "example-com");
        assert_eq!(loaded.stage, Stage::Identity);
        assert_eq!(loaded.blockers, vec![BlockerKind::Captcha]);
        assert_eq!(loaded.failures.values().next().copied(), Some(2));
        assert_eq!(loaded.evidence_ids, vec![7]);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn stage_progression_follows_responses() {
        let login = classify_response(Some(200), "login ok captcha", None);
        assert_eq!(
            infer_stage(Stage::Discover, "http_request", "/login", "login ok", &login),
            Stage::Identity
        );
        let balance = classify_response(Some(200), "{\"balance\":0}", None);
        assert_eq!(
            infer_stage(Stage::Identity, "http_request", "/cashier", "{\"balance\":0}", &balance),
            Stage::Money
        );
        let withdraw = classify_response(Some(200), "withdraw queued", None);
        assert_eq!(
            infer_stage(Stage::Money, "http_request", "/withdraw", "withdraw queued", &withdraw),
            Stage::Withdraw
        );
        let receipt = classify_response(Some(200), "tx_hash 0xabc", None);
        assert_eq!(
            infer_stage(Stage::Withdraw, "http_request", "/status", "tx_hash 0xabc", &receipt),
            Stage::Verify
        );
    }

    #[test]
    fn concurrent_target_patches_preserve_every_key() {
        let root = std::env::temp_dir().join(format!("lantern-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::thread::scope(|scope| {
            for i in 0..8 {
                let root = &root;
                scope.spawn(move || {
                    let patch = Map::from_iter([(format!("k{i}"), Value::from(i))]);
                    save_target_patch(root, "race", &patch).unwrap();
                });
            }
        });
        let value = load_target(&root, "race");
        for i in 0..8 {
            assert_eq!(value.get(format!("k{i}")), Some(&Value::from(i)));
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn identity_plan_covers_captcha_otp_and_activation() {
        let verdict = plan_identity(&IdentityFacts {
            has_email: true,
            has_phone: false,
            captcha_present: true,
            otp_pending: true,
            activation_pending: true,
            logged_in: false,
        });
        assert!(verdict.actions.contains(&ActionKind::SolveCaptcha));
        assert!(verdict.actions.contains(&ActionKind::ExtractOtp));
        assert!(verdict.actions.contains(&ActionKind::ActivateAccount));
        assert!(verdict.actions.contains(&ActionKind::Login));
    }
}
