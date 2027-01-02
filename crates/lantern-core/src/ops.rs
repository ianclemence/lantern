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
}

impl BlockerKind {
    pub const ALL: [BlockerKind; 17] = [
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
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let want = raw.trim().to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|blocker| blocker.as_str() == want)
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
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseReading {
    pub signals: Vec<Signal>,
    pub blockers: Vec<BlockerKind>,
    pub summary: String,
}

pub fn classify_response(status: Option<u16>, body: &str, error: Option<&str>) -> ResponseReading {
    let lower = body.to_ascii_lowercase();
    let err = error.unwrap_or("").to_ascii_lowercase();
    let both = format!("{lower} {err}");
    let mut signals: Vec<Signal> = Vec::new();
    let mut add = |signal: Signal| {
        if !signals.contains(&signal) {
            signals.push(signal);
        }
    };

    if status == Some(429) || has_any(&both, &["rate limit", "too many requests", "429"]) {
        add(Signal::RateLimit);
    }
    if has_any(&both, &["captcha", "x-hd", "\"error_code\":113", "\"error_code\": 113"])
    {
        add(Signal::Captcha);
    }
    if has_any(
        &both,
        &[
            "key_pending_activation",
            "pending activation",
            "pending_activation",
            "activation required",
        ],
    ) {
        add(Signal::PendingActivation);
    }
    if has_any(&both, &["stale_epoch", "stale epoch", "epoch expired"]) {
        add(Signal::StaleEpoch);
    }
    if has_any(
        &err,
        &["proxy", "socks", "tunnel", "via proxy", "dns error", "connect tunnel"],
    ) {
        add(Signal::ProxyBlock);
    }
    if has_any(
        &both,
        &[
            "not available in your country",
            "not available in your region",
            "geo blocked",
            "geo-blocked",
            "geoblocked",
            "country not supported",
            "region not supported",
            "ip not allowed",
        ],
    ) || (both.contains("geo") && has_any(&both, &["block", "restrict", "denied"]))
    {
        add(Signal::GeoBlock);
    }
    if has_any(&both, &["otp", "verification code", "sms code", "code sent", "two-factor"])
        && !both.contains("captcha")
    {
        add(Signal::OtpRequired);
    }
    if has_any(&both, &["incorrect pin", "pin required", "enter pin", "transaction pin"]) {
        add(Signal::PinRequired);
    }
    if has_any(
        &both,
        &["token expired", "jwt expired", "expired token", "session expired", "invalid token"],
    ) {
        add(Signal::StaleToken);
    }
    if status == Some(401)
        || has_any(
            &both,
            &[
                "unauthorized",
                "login required",
                "not logged in",
                "authentication required",
                "authorization required",
            ],
        )
    {
        add(Signal::AuthRequired);
    }
    if has_any(
        &both,
        &["create an account", "account required", "sign up required", "register first"],
    ) {
        add(Signal::AccountRequired);
    }
    if has_any(
        &both,
        &["missing api key", "api key missing", "invalid api key", "missing key", "no api key"],
    ) {
        add(Signal::MissingKey);
    }
    if has_any(
        &both,
        &[
            "kyc",
            "verify your identity",
            "identity verification",
            "document verification",
            "complete verification",
        ],
    ) {
        add(Signal::Kyc);
    }
    if has_any(
        &both,
        &[
            "wrong network",
            "wrong chain",
            "unsupported network",
            "network mismatch",
            "non-bep20",
            "erc20 only",
        ],
    ) {
        add(Signal::WrongChain);
    }
    if has_any(
        &both,
        &[
            "insufficient balance",
            "balance is 0",
            "balance: 0",
            "balance 0",
            "zero balance",
            "not enough balance",
            "no funds",
        ],
    ) {
        add(Signal::ZeroBalance);
    }
    if has_any(
        &both,
        &[
            "method not available",
            "not available for your",
            "no withdrawal",
            "withdraw unavailable",
            "deposit unavailable",
            "payment method unavailable",
        ],
    ) {
        add(Signal::MethodHidden);
    }

    let trimmed = body.trim();
    if matches!(trimmed, "" | "{}" | "[]" | "null") && error.is_none() {
        add(Signal::EmptyResult);
    }
    if status == Some(404) || has_any(&lower, &["not found", "no such endpoint"]) {
        add(Signal::NotFound);
    }
    if status.is_some_and(|code| code >= 500) || has_any(&err, &["connection refused", "timed out"]) {
        add(Signal::ServerError);
    }
    if status.is_some_and(|code| (200..300).contains(&code))
        && !matches!(trimmed, "" | "{}" | "[]" | "null")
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
    Stop,
}

impl ActionKind {
    pub const ALL: [ActionKind; 24] = [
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
            ActionKind::Stop => "stop",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let want = raw.trim().to_ascii_lowercase();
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

pub fn load_target_policy(root: &Path, slug: &str) -> PolicySnapshot {
    let value = load_target(root, slug);
    let stage = value
        .get("stage")
        .and_then(Value::as_str)
        .and_then(Stage::parse)
        .unwrap_or(Stage::Discover);
    let string_list = |key: &str| -> Vec<String> {
        value
            .get(key)
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let blockers = blockers_from_strings(&string_list("blockers"));
    let attempts = string_list("attempts");
    let failures = value
        .get("failures")
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(key, val)| val.as_u64().map(|n| (key.clone(), n as u32)))
                .collect()
        })
        .unwrap_or_default();
    let evidence_ids = value
        .get("evidence_ids")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_i64).collect())
        .unwrap_or_default();
    let last_reading = value
        .get("last_reading")
        .and_then(|v| serde_json::from_value::<ResponseReading>(v.clone()).ok());
    PolicySnapshot {
        slug: safe_slug(slug).unwrap_or_else(|| slug.to_string()),
        stage,
        blockers,
        attempts,
        failures,
        evidence_ids,
        last_reading,
    }
}

pub fn persist_target_policy(root: &Path, policy: &PolicySnapshot) -> std::io::Result<Value> {
    let value = serde_json::to_value(policy).unwrap_or(Value::Null);
    let patch = value.as_object().cloned().unwrap_or_default();
    save_target_patch(root, &policy.slug, &patch)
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
    if let Some(value) = std::env::var_os("LANTERN_WORKSPACE") {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }
    data_root.join("workspace")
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
