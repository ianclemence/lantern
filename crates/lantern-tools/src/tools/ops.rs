use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use lantern_core::ops::{
    action_signature, blockers_from_strings, classify_response, classify_response_with_headers,
    collect_balance, collect_cashier_methods, evaluate_cashier, extract_captcha_token,
    extract_otp, find_tx_hash, load_target, load_target_state, merge_target_state, next_actions,
    normalize_attempts, plan_identity, save_target_patch, target_slug, ActionKind, BlockerKind,
    CashierFacts, IdentityFacts, Stage, TargetState,
};
use serde_json::{json, Map, Value};
use std::hash::{Hash, Hasher};

fn blocker_names(blockers: &[BlockerKind]) -> Vec<&'static str> {
    blockers.iter().map(|b| b.as_str()).collect()
}

fn action_names(actions: &[ActionKind]) -> Vec<&'static str> {
    actions.iter().map(|a| a.as_str()).collect()
}

fn parse_blockers(input: &Value) -> Vec<BlockerKind> {
    let raw: Vec<String> = input
        .get("blockers")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    blockers_from_strings(&raw)
}

fn parse_attempts(input: &Value) -> Vec<String> {
    input
        .get("attempted")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

pub struct OpsClassify;
pub struct OpsNext;
pub struct OpsState;
pub struct CashierCheck;
pub struct IdentityPlan;
pub struct Egress;

async fn http_call(
    ctx: &ToolCtx,
    method: &str,
    url: &str,
    headers: Option<&Map<String, Value>>,
    bearer: Option<&str>,
    body: Option<&str>,
) -> anyhow::Result<(u16, Value, String)> {
    let client = ctx.client();
    let method = reqwest::Method::from_bytes(method.to_ascii_uppercase().as_bytes())
        .map_err(|e| anyhow::anyhow!("bad HTTP method: {e}"))?;
    let url = ctx.substitute_secrets(url);
    let mut request = client.request(method, &url);
    if let Some(token) = bearer {
        request = request.header(
            "Authorization",
            format!("Bearer {}", ctx.substitute_secrets(token)),
        );
    }
    if let Some(headers) = headers {
        for (name, value) in headers {
            if let Some(value) = value.as_str() {
                request = request.header(name.as_str(), ctx.substitute_secrets(value));
            }
        }
    }
    if let Some(body) = body {
        request = request
            .header("Content-Type", "application/json")
            .body(ctx.substitute_secrets(body));
    }
    let request = request.build()?;
    let sent = ctx.send_http(request, true).await?;
    let status = sent.response.status().as_u16();
    let text = sent.response.text().await.unwrap_or_default();
    let json = serde_json::from_str::<Value>(&text)
        .unwrap_or_else(|_| Value::String(text.clone()));
    Ok((status, json, text))
}

fn headers_map(input: &Value) -> Option<&Map<String, Value>> {
    input.get("headers").and_then(Value::as_object)
}

fn string_list(input: &Value, key: &str) -> Vec<String> {
    input
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn stored_token(ctx: &ToolCtx, target: &str) -> Option<String> {
    let slug = target_slug(target);
    let value = load_target(&ctx.workspace_root(), &slug);
    value
        .get("accounts")
        .and_then(Value::as_array)
        .and_then(|items| {
            items.iter().rev().find_map(|item| {
                item.get("token")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
        })
}

fn stored_account(ctx: &ToolCtx, target: &str) -> Option<Value> {
    let slug = target_slug(target);
    let value = load_target(&ctx.workspace_root(), &slug);
    value
        .get("accounts")
        .and_then(Value::as_array)
        .and_then(|items| {
            items.iter().rev().find_map(|item| {
                let is_mail = item
                    .get("kind")
                    .and_then(Value::as_str)
                    .map(|k| k == "email")
                    .unwrap_or(false)
                    || item.get("email").is_some();
                is_mail.then(|| item.clone())
            })
        })
}

fn mail_provider_from_account(account: Option<&Value>, input: &Value) -> String {
    if let Some(provider) = input.get("provider").and_then(Value::as_str) {
        let p = provider.trim().to_ascii_lowercase();
        if !p.is_empty() && p != "auto" {
            return p;
        }
    }
    if input.get("sid_token").is_some() {
        return "guerrillamail".to_string();
    }
    if let Some(account) = account {
        if let Some(provider) = account.get("provider").and_then(Value::as_str) {
            return provider.to_ascii_lowercase();
        }
        if let Some(email) = account.get("email").and_then(Value::as_str) {
            if is_guerrilla_email(email) {
                return "guerrillamail".to_string();
            }
        }
    }
    "mailtm".to_string()
}

fn is_guerrilla_email(email: &str) -> bool {
    let lower = email.to_ascii_lowercase();
    lower.ends_with("@guerrillamailblock.com")
        || lower.ends_with("@guerrillamail.com")
        || lower.ends_with("@sharklasers.com")
        || lower.ends_with("@guerrillamail.info")
        || lower.ends_with("@grr.la")
        || lower.ends_with("@pokemail.net")
        || lower.ends_with("@spam4.me")
}

fn store_account(ctx: &ToolCtx, target: &str, account: Value) -> anyhow::Result<()> {
    let root = ctx.workspace_root();
    let slug = target_slug(target);
    let current = load_target(&root, &slug);
    let mut accounts = current
        .get("accounts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    accounts.push(account);
    let mut patch = Map::new();
    patch.insert("accounts".to_string(), Value::Array(accounts));
    patch.insert("stage".to_string(), Value::String("identity".into()));
    save_target_patch(&root, &slug, &patch)
        .map_err(|e| anyhow::anyhow!("saving account to target memory: {e}"))?;
    Ok(())
}

impl Tool for OpsClassify {
    fn name(&self) -> &'static str {
        "ops_classify"
    }

    fn description(&self) -> &'static str {
        "Interpret an HTTP status, body and error into operator signals and blockers \
         (captcha, geo, pending activation, stale epoch, auth, zero balance, wrong chain, \
         hidden rail, rate limit, proxy failure). Use before choosing the next move."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "status": {"type": "integer", "description": "HTTP status when available"},
                "body": {"type": "string", "description": "response body or error text"},
                "error": {"type": "string", "description": "transport error when no response arrived"},
                "headers": {"type": "object", "description": "response headers as a JSON object"}
            }
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        _ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let status = input
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok());
            let body = input.get("body").and_then(Value::as_str).unwrap_or("");
            let error = input.get("error").and_then(Value::as_str);
            let headers = input.get("headers");
            let reading = classify_response_with_headers(status, headers, body, error);
            let summary = format!(
                "operator reading: {}",
                if reading.blockers.is_empty() {
                    reading.summary.clone()
                } else {
                    format!(
                        "{} | blockers: {}",
                        reading.summary,
                        blocker_names(&reading.blockers).join(", ")
                    )
                }
            );
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "signals": reading.signals.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
                    "blockers": blocker_names(&reading.blockers),
                    "summary": reading.summary,
                }),
            ))
        })
    }
}

impl Tool for OpsNext {
    fn name(&self) -> &'static str {
        "ops_next"
    }

    fn description(&self) -> &'static str {
        "Pick the next operator action from the ranked ladder using stage, blockers, attempted \
         signatures and optional response fields. Reads target memory when `target` is set. \
         Never repeat a failed action twice without changing the move."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "target slug; reads workspace target memory"},
                "stage": {"type": "string", "description": "discover, identity, money, withdraw, verify, blocked or done"},
                "blockers": {"type": "array", "items": {"type": "string"}},
                "attempted": {"type": "array", "items": {"type": "string"}},
                "status": {"type": "integer"},
                "body": {"type": "string"},
                "error": {"type": "string"},
                "headers": {"type": "object", "description": "response headers"},
                "limit": {"type": "integer", "description": "max recommendations, default 5"}
            }
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let target = target_slug(
                input
                    .get("target")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("target"),
            );
            let state = if input.get("target").and_then(Value::as_str).is_some() {
                load_target(&ctx.workspace_root(), &target)
            } else {
                json!({})
            };
            let stage = input
                .get("stage")
                .and_then(Value::as_str)
                .and_then(Stage::parse)
                .or_else(|| {
                    state
                        .get("stage")
                        .and_then(Value::as_str)
                        .and_then(Stage::parse)
                })
                .unwrap_or(Stage::Discover);
            let mut blockers = parse_blockers(&input);
            if let Some(items) = state.get("blockers").and_then(Value::as_array) {
                let state_blockers: Vec<String> = items
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                for blocker in blockers_from_strings(&state_blockers) {
                    if !blockers.contains(&blocker) {
                        blockers.push(blocker);
                    }
                }
            }
            let mut attempts = parse_attempts(&input);
            if let Some(items) = state.get("attempts").and_then(Value::as_array) {
                attempts.extend(
                    items
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string)),
                );
            }
            let status = input
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok());
            let body = input.get("body").and_then(Value::as_str).unwrap_or("");
            let error = input.get("error").and_then(Value::as_str);
            let headers = input.get("headers");
            if status.is_some() || !body.is_empty() || error.is_some() || headers.is_some() {
                let reading = classify_response_with_headers(status, headers, body, error);
                for blocker in reading.blockers {
                    if !blockers.contains(&blocker) {
                        blockers.push(blocker);
                    }
                }
            }
            let normalized = normalize_attempts(&target, &attempts);
            let limit = super::opt_u64(&input, "limit", 5).clamp(1, 12) as usize;
            let mut recommendations = next_actions(stage, &target, &blockers, &normalized);
            recommendations.truncate(limit);
            let next = recommendations
                .iter()
                .map(|rec| {
                    json!({
                        "action": rec.action.as_str(),
                        "signature": rec.signature,
                        "reason": rec.reason,
                    })
                })
                .collect::<Vec<_>>();
            let summary = format!(
                "next for {target} at {}: {}",
                stage.as_str(),
                recommendations
                    .iter()
                    .map(|r| r.action.as_str())
                    .collect::<Vec<_>>()
                    .join(" > ")
            );
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "target": target,
                    "stage": stage.as_str(),
                    "blockers": blocker_names(&blockers),
                    "attempted": normalized,
                    "next": next,
                }),
            ))
        })
    }
}

impl Tool for OpsState {
    fn name(&self) -> &'static str {
        "ops_state"
    }

    fn description(&self) -> &'static str {
        "Read or merge typed persistent target memory: stage, blockers, attempts, accounts, \
         balances, summary, claims, authenticated flag, evidence ids and arbitrary extras. \
         Actions: get/read, set/merge. Action defaults to get; target defaults to the active flow. \
         Use after every useful result."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["get", "read", "set", "merge"],
                    "description": "default get; read is an alias for get; merge is an alias for set"
                },
                "target": {"type": "string", "description": "target slug or host; defaults to active flow"},
                "stage": {"type": "string"},
                "blockers": {"type": "array", "items": {"type": "string"}},
                "attempts": {"type": "array", "items": {"type": "string"}},
                "summary": {"type": "string"},
                "claims": {"type": "array", "items": {}},
                "evidence_ids": {"type": "array", "items": {"type": "integer"}},
                "accounts": {"type": "array", "items": {}},
                "balances": {"type": "array", "items": {}},
                "authenticated": {"type": "boolean"},
                "last_reading": {"type": "object"},
                "egress": {"type": "object"},
                "patch": {"type": "object", "description": "arbitrary target memory fields to merge"}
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
                .unwrap_or("get")
                .trim()
                .to_ascii_lowercase();
            let action = match action.as_str() {
                "get" | "read" | "load" | "show" => "get",
                "merge" | "set" | "write" | "update" => "set",
                "" => "get",
                other => anyhow::bail!(
                    "unknown ops_state action `{other}`; use get, read, set or merge"
                ),
            };
            let target_raw = input
                .get("target")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| ctx.active_target())
                .unwrap_or_else(|| "target".to_string());
            let target = target_slug(&target_raw);
            let root = ctx.workspace_root();
            lantern_core::ops::migrate_legacy_targets(&root);
            let mut patch = input
                .get("patch")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_else(Map::new);
            for key in [
                "summary",
                "claims",
                "evidence_ids",
                "blockers",
                "attempts",
                "accounts",
                "balances",
                "authenticated",
                "last_reading",
                "egress",
                "stage",
            ] {
                if let Some(value) = input.get(key) {
                    patch.insert(key.to_string(), value.clone());
                }
            }
            if let Some(stage) = patch.get("stage").and_then(Value::as_str) {
                let parsed = Stage::parse(stage)
                    .ok_or_else(|| anyhow::anyhow!("unknown stage `{stage}`"))?;
                patch.insert("stage".to_string(), json!(parsed.as_str()));
            }
            let value = match action {
                "get" => load_target_state(&root, &target).to_value(),
                "set" => {
                    let mut state = load_target_state(&root, &target);
                    let previous_stage = state.stage;
                    state.slug = target.clone();
                    let requested_stage = patch
                        .get("stage")
                        .and_then(Value::as_str)
                        .and_then(Stage::parse);
                    state.merge_patch(&patch);
                    if state.slug.is_empty() {
                        state.slug = target.clone();
                    }
                    if let Some(stage) = requested_stage {
                        if matches!(stage, Stage::Money | Stage::Withdraw)
                            && !state.stage_is_valid(stage)
                        {
                            state.stage = previous_stage;
                            let mut note = state
                                .summary
                                .clone();
                            if !note.contains("requires authenticated account and balance") {
                                if !note.is_empty() {
                                    note.push_str("; ");
                                }
                                note.push_str("stage held at identity: money/withdraw requires authenticated account and balance");
                                state.summary = note;
                            }
                        } else {
                            state.stage = stage;
                        }
                    }
                    let saved = lantern_core::ops::save_target_state(&root, &state)
                        .map_err(|e| anyhow::anyhow!("saving target state: {e}"))?;
                    saved
                }
                _ => unreachable!(),
            };
            let stage = value
                .get("stage")
                .and_then(Value::as_str)
                .unwrap_or("discover");
            let blockers = value
                .get("blockers")
                .and_then(Value::as_array)
                .map(|items| items.len())
                .unwrap_or(0);
            Ok(ToolOutput::ok(
                format!("target {target} stage={stage} blockers={blockers}"),
                json!({"target": target, "state": value}),
            ))
        })
    }
}

impl Tool for CashierCheck {
    fn name(&self) -> &'static str {
        "cashier_check"
    }

    fn description(&self) -> &'static str {
        "Check or drive a cashier: action=check validates supplied rails/balance/chain,          query reads a cashier endpoint and detects methods/balance, withdraw sends a BEP20          payout request, verify_tx confirms a BSC transaction receipt via JSON-RPC."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["check", "query", "withdraw", "verify_tx"], "description": "default check"},
                "methods": {"type": "array", "items": {"type": "string"}},
                "withdraw_methods": {"type": "array", "items": {"type": "string"}},
                "balance": {"type": "number"},
                "destination_chain": {"type": "string", "description": "bsc, bep20 or binance smart chain"},
                "url": {"type": "string", "description": "cashier endpoint for query or withdraw"},
                "method": {"type": "string", "description": "HTTP method for query/withdraw"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "bearer": {"type": "string"},
                "body": {"type": "string", "description": "JSON request body for withdraw"},
                "tx_hash": {"type": "string", "description": "transaction hash for verify_tx"},
                "rpc_url": {"type": "string", "description": "BSC JSON-RPC endpoint"}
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
                .unwrap_or("check");
            let destination = input
                .get("destination_chain")
                .and_then(Value::as_str)
                .unwrap_or("bep20")
                .to_string();
            let bearer = input.get("bearer").and_then(Value::as_str);
            if action == "query" {
                let url = super::str_field(&input, "url")?;
                ctx.check_scope(&url)?;
                let method = input
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("GET");
                let body = input.get("body").and_then(Value::as_str);
                let (status, json, text) =
                    http_call(ctx, method, &url, headers_map(&input), bearer, body).await?;
                let (all, detected_withdraw) = collect_cashier_methods(&json);
                let mut withdraw = string_list(&input, "withdraw_methods");
                if withdraw.is_empty() {
                    withdraw = detected_withdraw;
                }
                let balance = input
                    .get("balance")
                    .and_then(Value::as_f64)
                    .or_else(|| collect_balance(&json))
                    .unwrap_or(0.0);
                let facts = CashierFacts {
                    methods: all.clone(),
                    withdraw_methods: withdraw.clone(),
                    balance,
                    destination_chain: destination,
                };
                let verdict = evaluate_cashier(&facts);
                return Ok(ToolOutput::ok(
                    format!(
                        "cashier query HTTP {status}: {}",
                        if verdict.ready {
                            format!("ready on {}", verdict.supported.join(", "))
                        } else {
                            verdict.reason.clone()
                        }
                    ),
                    json!({
                        "status": status,
                        "methods": all,
                        "withdraw_methods": withdraw,
                        "balance": balance,
                        "ready": verdict.ready,
                        "supported": verdict.supported,
                        "blockers": blocker_names(&verdict.blockers),
                        "next": action_names(&verdict.next),
                        "reason": verdict.reason,
                        "body": lantern_core::text_clip(&text, 400),
                    }),
                ));
            }
            if action == "withdraw" {
                if !ctx.offensive {
                    anyhow::bail!("withdraw changes state; re-run with --offensive");
                }
                let url = super::str_field(&input, "url")?;
                ctx.check_scope(&url)?;
                let method = input
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("POST");
                let body = input.get("body").and_then(Value::as_str);
                let (status, json, text) =
                    http_call(ctx, method, &url, headers_map(&input), bearer, body).await?;
                let tx_hash = find_tx_hash(&json);
                let reading = classify_response(Some(status), &text, None);
                let accepted = (200..300).contains(&status);
                return Ok(ToolOutput::ok(
                    format!(
                        "withdraw HTTP {status}: {}",
                        tx_hash
                            .as_deref()
                            .map(|h| format!("tx {h}"))
                            .unwrap_or_else(|| if accepted { "accepted (no tx hash in body)".into() } else { reading.summary.clone() })
                    ),
                    json!({
                        "status": status,
                        "accepted": accepted,
                        "tx_hash": tx_hash,
                        "blockers": blocker_names(&reading.blockers),
                        "signals": reading.signals.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
                        "body": lantern_core::text_clip(&text, 400),
                    }),
                ));
            }
            if action == "verify_tx" {
                let tx_hash = super::str_field(&input, "tx_hash")?;
                let rpc = input
                    .get("rpc_url")
                    .and_then(Value::as_str)
                    .unwrap_or("https://bsc-dataseed.binance.org");
                let payload = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "eth_getTransactionReceipt",
                    "params": [tx_hash],
                })
                .to_string();
                let (status, json, _) =
                    http_call(ctx, "POST", rpc, None, None, Some(&payload)).await?;
                let receipt = json.get("result").cloned().unwrap_or(Value::Null);
                let verified = receipt
                    .get("status")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("0x1"));
                return Ok(ToolOutput::ok(
                    format!(
                        "tx {tx_hash}: {} (rpc HTTP {status})",
                        if verified { "confirmed" } else { "not confirmed" }
                    ),
                    json!({
                        "tx_hash": tx_hash,
                        "verified": verified,
                        "receipt": receipt,
                        "rpc_status": status,
                    }),
                ));
            }
            let facts = CashierFacts {
                methods: string_list(&input, "methods"),
                withdraw_methods: string_list(&input, "withdraw_methods"),
                balance: input.get("balance").and_then(Value::as_f64).unwrap_or(0.0),
                destination_chain: destination,
            };
            let verdict = evaluate_cashier(&facts);
            let summary = if verdict.ready {
                format!("cashier ready: {}", verdict.reason)
            } else {
                format!("cashier blocked: {}", verdict.reason)
            };
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "ready": verdict.ready,
                    "supported": verdict.supported,
                    "blockers": blocker_names(&verdict.blockers),
                    "next": action_names(&verdict.next),
                    "reason": verdict.reason,
                }),
            ))
        })
    }
}

impl Tool for IdentityPlan {
    fn name(&self) -> &'static str {
        "identity_plan"
    }

    fn description(&self) -> &'static str {
        "Plan or drive an identity: action=next chooses create/captcha/OTP/activate/login;          provision_email creates a disposable mailbox (mail.tm, mail.gw, or GuerrillaMail) and          stores credentials in target memory; fetch_otp/wait_otp polls the mailbox and extracts          the OTP; captcha_token extracts a page/JSON verify token."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["next", "provision_email", "fetch_otp", "wait_otp", "captcha_token"], "description": "default next"},
                "has_email": {"type": "boolean"},
                "has_phone": {"type": "boolean"},
                "captcha_present": {"type": "boolean"},
                "otp_pending": {"type": "boolean"},
                "activation_pending": {"type": "boolean"},
                "logged_in": {"type": "boolean"},
                "target": {"type": "string", "description": "target slug for storing or recalling the account"},
                "provider": {"type": "string", "enum": ["auto", "mailtm", "mailgw", "guerrillamail"], "description": "mailbox provider, default auto"},
                "base_url": {"type": "string", "description": "mailbox API base (mail.tm/mail.gw); defaults to auto provider selection"},
                "token": {"type": "string", "description": "mailbox bearer token or GuerrillaMail sid_token for fetch_otp"},
                "sid_token": {"type": "string", "description": "GuerrillaMail sid_token (alias for token)"},
                "email": {"type": "string", "description": "mailbox email address when fetching without stored target"},
                "wait_ms": {"type": "integer", "description": "poll up to this many milliseconds for an OTP"},
                "poll_ms": {"type": "integer", "description": "poll interval, default 1500"},
                "text": {"type": "string", "description": "page or JSON text for captcha_token"},
                "url": {"type": "string", "description": "page URL to fetch for captcha_token"}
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
                .unwrap_or("next");
            if action == "next" {
                let flag = |key: &str| input.get(key).and_then(Value::as_bool).unwrap_or(false);
                let facts = IdentityFacts {
                    has_email: flag("has_email"),
                    has_phone: flag("has_phone"),
                    captcha_present: flag("captcha_present"),
                    otp_pending: flag("otp_pending"),
                    activation_pending: flag("activation_pending"),
                    logged_in: flag("logged_in"),
                };
                let verdict = plan_identity(&facts);
                return Ok(ToolOutput::ok(
                    format!(
                        "identity next: {}",
                        action_names(&verdict.actions).join(" > ")
                    ),
                    json!({
                        "actions": action_names(&verdict.actions),
                        "blockers": blocker_names(&verdict.blockers),
                        "reason": verdict.reason,
                    }),
                ));
            }
            let target_opt = input
                .get("target")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| ctx.active_target());
            let requested_provider = input
                .get("provider")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty() && s != "auto");
            let explicit_base = input
                .get("base_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.trim_end_matches('/').to_string());
            if action == "provision_email" {
                let provider = if let Some(provider) = requested_provider.clone() {
                    provider
                } else if explicit_base.is_some() {
                    "mailtm".to_string()
                } else {
                    "auto".to_string()
                };
                if provider == "guerrillamail" || provider == "guerrilla" {
                    let gm_base = explicit_base
                        .clone()
                        .unwrap_or_else(|| "https://api.guerrillamail.com/ajax.php".to_string());
                    let gm_url = format!("{gm_base}?f=get_email_address");
                    let (status, body, _) = http_call(
                        ctx,
                        "GET",
                        &gm_url,
                        None,
                        None,
                        None,
                    )
                    .await?;
                    if !(200..300).contains(&status) {
                        anyhow::bail!("GuerrillaMail provisioning returned HTTP {status}: {body}");
                    }
                    let email = body
                        .get("email_addr")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow::anyhow!("GuerrillaMail returned no email_addr"))?
                        .to_string();
                    let sid = body
                        .get("sid_token")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow::anyhow!("GuerrillaMail returned no sid_token"))?
                        .to_string();
                    let mut stored = false;
                    if let Some(target) = &target_opt {
                        let record = json!({
                            "kind": "email",
                            "provider": "guerrillamail",
                            "base_url": gm_base,
                            "email": email,
                            "password": sid,
                            "token": sid,
                            "sid_token": sid,
                            "account_id": body.get("email_timestamp").cloned().unwrap_or(Value::Null),
                            "created_at": lantern_core::timeutil::rfc3339_now(),
                        });
                        store_account(ctx, target, record)?;
                        stored = true;
                    }
                    return Ok(ToolOutput::ok(
                        format!("provisioned GuerrillaMail mailbox {email}"),
                        json!({
                            "provider": "guerrillamail",
                            "email": email,
                            "password": sid,
                            "token": sid,
                            "sid_token": sid,
                            "stored": stored,
                            "raw": body,
                        }),
                    ));
                }
                let candidate_bases: Vec<String> = if let Some(base) = explicit_base.clone() {
                    vec![base]
                } else if provider == "mailgw" {
                    vec!["https://api.mail.gw".to_string()]
                } else {
                    vec![
                        "https://api.mail.tm".to_string(),
                        "https://api.mail.gw".to_string(),
                    ]
                };
                let mut last_error = String::new();
                for base in candidate_bases {
                    let (status, domains, _) =
                        match http_call(ctx, "GET", &format!("{base}/domains"), None, None, None).await {
                            Ok(v) => v,
                            Err(e) => {
                                last_error = format!("{base}: {e:#}");
                                continue;
                            }
                        };
                    if !(200..300).contains(&status) {
                        last_error = format!("{base}/domains HTTP {status}");
                        continue;
                    }
                    let Some(domain) = domains
                        .get("hydra:member")
                        .and_then(Value::as_array)
                        .or_else(|| domains.as_array())
                        .and_then(|items| {
                            items.iter().find_map(|item| {
                                item.get("domain")
                                    .or_else(|| item.get("name"))
                                    .and_then(Value::as_str)
                                    .map(str::to_string)
                            })
                        })
                    else {
                        last_error = format!("{base} returned no mailbox domain");
                        continue;
                    };
                    let mut hasher = std::collections::hash_map::DefaultHasher::new();
                    std::thread::current().id().hash(&mut hasher);
                    let seed = lantern_core::timeutil::now_ms() as u64
                        ^ (u64::from(std::process::id()) << 17)
                        ^ (hasher.finish() & 0xffff);
                    let provider_name = if base.contains("mail.gw") { "mail.gw" } else { "mail.tm" };
                    let email = format!("lnt{seed:x}@{domain}");
                    let password = format!("Lnt!{seed:x}aA");
                    let payload = json!({"address": email, "password": password}).to_string();
                    let (status, account, _) = http_call(
                        ctx,
                        "POST",
                        &format!("{base}/accounts"),
                        None,
                        None,
                        Some(&payload),
                    )
                    .await?;
                    if !(200..300).contains(&status) {
                        last_error = format!("{base}/accounts HTTP {status}: {account}");
                        continue;
                    }
                    let (status, token, _) = http_call(
                        ctx,
                        "POST",
                        &format!("{base}/token"),
                        None,
                        None,
                        Some(&payload),
                    )
                    .await?;
                    if !(200..300).contains(&status) {
                        last_error = format!("{base}/token HTTP {status}: {token}");
                        continue;
                    }
                    let token_value = token
                        .get("token")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow::anyhow!("mailbox token missing"))?
                        .to_string();
                    let account_id = account.get("id").and_then(Value::as_str).unwrap_or("");
                    let mut stored = false;
                    if let Some(target) = &target_opt {
                        let record = json!({
                            "kind": "email",
                            "provider": provider_name,
                            "base_url": base,
                            "email": email,
                            "password": password,
                            "token": token_value,
                            "account_id": account_id,
                            "created_at": lantern_core::timeutil::rfc3339_now(),
                        });
                        store_account(ctx, target, record)?;
                        stored = true;
                    }
                    return Ok(ToolOutput::ok(
                        format!("provisioned {provider_name} mailbox {email}"),
                        json!({
                            "provider": provider_name,
                            "base_url": base,
                            "email": email,
                            "password": password,
                            "token": token_value,
                            "account_id": account_id,
                            "stored": stored,
                        }),
                    ));
                }
                if provider == "auto" {
                    let (status, body, _) = http_call(
                        ctx,
                        "GET",
                        "https://api.guerrillamail.com/ajax.php?f=get_email_address",
                        None,
                        None,
                        None,
                    )
                    .await?;
                    if (200..300).contains(&status) {
                        if let (Some(email), Some(sid)) = (
                            body.get("email_addr").and_then(Value::as_str),
                            body.get("sid_token").and_then(Value::as_str),
                        ) {
                            let mut stored = false;
                            if let Some(target) = &target_opt {
                                let record = json!({
                                    "kind": "email",
                                    "provider": "guerrillamail",
                                    "base_url": "https://api.guerrillamail.com/ajax.php",
                                    "email": email,
                                    "password": sid,
                                    "token": sid,
                                    "sid_token": sid,
                                    "created_at": lantern_core::timeutil::rfc3339_now(),
                                });
                                store_account(ctx, target, record)?;
                                stored = true;
                            }
                            return Ok(ToolOutput::ok(
                                format!("provisioned GuerrillaMail mailbox {email}"),
                                json!({
                                    "provider": "guerrillamail",
                                    "email": email,
                                    "password": sid,
                                    "token": sid,
                                    "sid_token": sid,
                                    "stored": stored,
                                    "raw": body,
                                }),
                            ));
                        }
                    }
                }
                anyhow::bail!(
                    "mailbox provisioning failed: {}",
                    if last_error.is_empty() {
                        "no provider available".to_string()
                    } else {
                        last_error
                    }
                );
            }
            if action == "fetch_otp" || action == "wait_otp" {
                let stored = target_opt
                    .as_deref()
                    .and_then(|t| stored_account(ctx, t));
                let provider = mail_provider_from_account(stored.as_ref(), &input);
                let wait_ms = super::opt_u64(
                    &input,
                    "wait_ms",
                    if action == "wait_otp" { 30_000 } else { 0 },
                )
                .min(120_000);
                let poll_ms = super::opt_u64(&input, "poll_ms", 1_500).clamp(100, 10_000);
                let deadline = std::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
                if provider == "guerrillamail" || provider == "guerrilla" {
                    let gm_base = explicit_base
                        .clone()
                        .or_else(|| {
                            stored.as_ref().and_then(|a| {
                                a.get("base_url")
                                    .and_then(Value::as_str)
                                    .map(str::to_string)
                            })
                        })
                        .unwrap_or_else(|| "https://api.guerrillamail.com/ajax.php".to_string());
                    let sid = input
                        .get("sid_token")
                        .or_else(|| input.get("token"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .or_else(|| {
                            stored.as_ref().and_then(|a| {
                                a.get("sid_token")
                                    .or_else(|| a.get("token"))
                                    .and_then(Value::as_str)
                                    .map(str::to_string)
                            })
                        })
                        .ok_or_else(|| anyhow::anyhow!("GuerrillaMail fetch_otp needs sid_token/token or stored account"))?;
                    loop {
                        let inbox_url = format!(
                            "{gm_base}?f=check_email&seq=0&sid_token={sid}"
                        );
                        let (status, inbox, _) = http_call(ctx, "GET", &inbox_url, None, None, None).await?;
                        if !(200..300).contains(&status) {
                            anyhow::bail!("GuerrillaMail inbox returned HTTP {status}: {inbox}");
                        }
                        let list = inbox
                            .get("list")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let candidate = list.iter().find(|m| {
                            let subject = m
                                .get("mail_subject")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            !subject.eq_ignore_ascii_case("Welcome to Guerrilla Mail")
                                && !subject.is_empty()
                        });
                        if let Some(mail) = candidate {
                            let id = mail
                                .get("mail_id")
                                .map(|v| match v {
                                    Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                })
                                .unwrap_or_default();
                            if !id.is_empty() {
                                let fetch_url = format!(
                                    "{gm_base}?f=fetch_email&email_id={id}&sid_token={sid}"
                                );
                                let (status, message, _) =
                                    http_call(ctx, "GET", &fetch_url, None, None, None).await?;
                                let subject = message
                                    .get("mail_subject")
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                let body_text = message
                                    .get("mail_body")
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                let excerpt = message
                                    .get("mail_excerpt")
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                let combined = format!("{subject}\n{body_text}\n{excerpt}");
                                let otp = extract_otp(&combined);
                                if otp.is_some() || std::time::Instant::now() >= deadline {
                                    return Ok(ToolOutput::ok(
                                        format!(
                                            "GuerrillaMail message HTTP {status}: otp {}",
                                            otp.as_deref().unwrap_or("not found")
                                        ),
                                        json!({
                                            "provider": "guerrillamail",
                                            "messages": list.len(),
                                            "mail_id": id,
                                            "subject": subject,
                                            "otp": otp,
                                            "preview": lantern_core::text_clip(&combined, 160),
                                        }),
                                    ));
                                }
                            }
                        }
                        if std::time::Instant::now() >= deadline {
                            return Ok(ToolOutput::ok(
                                "GuerrillaMail has no OTP message yet",
                                json!({
                                    "provider": "guerrillamail",
                                    "messages": list.len(),
                                    "otp": null,
                                    "subject": candidate.and_then(|m| m.get("mail_subject")).cloned(),
                                }),
                            ));
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(poll_ms)).await;
                    }
                }
                let target = target_opt.as_deref();
                let base = explicit_base
                    .clone()
                    .or_else(|| {
                        stored
                            .as_ref()
                            .and_then(|a| a.get("base_url").and_then(Value::as_str).map(str::to_string))
                    })
                    .unwrap_or_else(|| "https://api.mail.tm".to_string());
                let token = input
                    .get("token")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| stored.as_ref().and_then(|a| a.get("token").and_then(Value::as_str).map(str::to_string)))
                    .or_else(|| target.and_then(|t| stored_token(ctx, t)))
                    .ok_or_else(|| anyhow::anyhow!("fetch_otp needs a mailbox token or stored target account"))?;
                loop {
                    let (status, messages, _) = http_call(
                        ctx,
                        "GET",
                        &format!("{base}/messages"),
                        None,
                        Some(&token),
                        None,
                    )
                    .await?;
                    if !(200..300).contains(&status) {
                        anyhow::bail!("mailbox messages returned HTTP {status}: {messages}");
                    }
                    let list = messages
                        .get("hydra:member")
                        .and_then(Value::as_array)
                        .or_else(|| messages.as_array())
                        .cloned()
                        .unwrap_or_default();
                    if let Some(first) = list.first() {
                        let id = first.get("id").and_then(Value::as_str).unwrap_or("");
                        let (status, message, _) = http_call(
                            ctx,
                            "GET",
                            &format!("{base}/messages/{id}"),
                            None,
                            Some(&token),
                            None,
                        )
                        .await?;
                        let subject = message.get("subject").and_then(Value::as_str).unwrap_or("");
                        let body_text = message
                            .get("text")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let html = message
                            .get("html")
                            .and_then(Value::as_array)
                            .map(|items| {
                                items
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            })
                            .unwrap_or_default();
                        let combined = format!("{subject}\n{body_text}\n{html}");
                        let otp = extract_otp(&combined);
                        if otp.is_some() || std::time::Instant::now() >= deadline {
                            return Ok(ToolOutput::ok(
                                format!(
                                    "mailbox message HTTP {status}: otp {}",
                                    otp.as_deref().unwrap_or("not found")
                                ),
                                json!({
                                    "provider": provider,
                                    "messages": list.len(),
                                    "subject": subject,
                                    "otp": otp,
                                    "preview": lantern_core::text_clip(&combined, 160),
                                }),
                            ));
                        }
                    }
                    if std::time::Instant::now() >= deadline {
                        return Ok(ToolOutput::ok(
                            "mailbox has no OTP message yet",
                            json!({"provider": provider, "messages": list.len(), "otp": null}),
                        ));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(poll_ms)).await;
                }
            }
            if action == "captcha_token" {
                let text = if let Some(text) = input.get("text").and_then(Value::as_str) {
                    text.to_string()
                } else if let Some(url) = input.get("url").and_then(Value::as_str) {
                    let (_, _, body) = http_call(ctx, "GET", url, None, None, None).await?;
                    body
                } else {
                    anyhow::bail!("captcha_token needs text or url");
                };
                let token = extract_captcha_token(&text);
                return Ok(ToolOutput::ok(
                    format!(
                        "captcha token: {}",
                        token.as_deref().unwrap_or("not found")
                    ),
                    json!({"token": token}),
                ));
            }
            anyhow::bail!(
                "unknown identity action `{action}`; use next, provision_email, fetch_otp or captcha_token"
            )
        })
    }
}

impl Tool for Egress {
    fn name(&self) -> &'static str {
        "egress"
    }

    fn description(&self) -> &'static str {
        "Manage host-sticky egress: direct, Tor, or named proxies. Actions: status, set, \
         rotate (per-host rotation), clear, test, profile (host -> proxy/direct), newnym \
         (Tor control-port circuit rotation), health (proxy health scores), require \
         (fail-closed proxy-required mode)."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["status", "set", "rotate", "clear", "test", "profile", "newnym", "health", "require"],
                    "description": "default status"
                },
                "proxies": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "proxy URLs such as socks5h://127.0.0.1:9050 or http://host:port"
                },
                "host": {"type": "string", "description": "host for sticky profile/rotation/status, defaults to active target"},
                "proxy": {"type": "string", "description": "per-host proxy URL, or 'direct'"},
                "required": {"type": "boolean", "description": "for action=require, fail closed when no proxy is available"},
                "url": {"type": "string", "description": "URL to probe for action=test"}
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
                .unwrap_or("status");
            let host = super::opt_str_field(&input, "host").or_else(|| {
                ctx.active_target()
                    .map(|t| lantern_core::scope::authority_host(&t))
                    .filter(|h| !h.is_empty())
            });
            let current = match action {
                "set" => {
                    let proxies = input
                        .get("proxies")
                        .and_then(Value::as_array)
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    ctx.set_proxy_pool(proxies)
                }
                "rotate" => match host.as_deref() {
                    Some(h) => ctx.rotate_host_proxy(h).or_else(|| ctx.rotate_proxy()),
                    None => ctx.rotate_proxy(),
                },
                "clear" => {
                    ctx.clear_proxy_pool();
                    None
                }
                "profile" => {
                    let h = host
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("egress profile needs host or active target"))?;
                    let proxy = super::opt_str_field(&input, "proxy");
                    ctx.set_host_egress(&h, proxy.as_deref())
                }
                "newnym" => {
                    let message = ctx
                        .tor_newnym()
                        .map_err(|e| anyhow::anyhow!("Tor NEWNYM failed: {e}"))?;
                    return Ok(ToolOutput::ok(
                        message,
                        json!({"action": action, "proxy": ctx.current_proxy(), "pool": ctx.proxy_pool()}),
                    ));
                }
                "health" => {
                    let health = ctx.egress_health();
                    return Ok(ToolOutput::ok(
                        format!("egress health: {} proxy health record(s)", health.len()),
                        json!({"health": health, "pool": ctx.proxy_pool()}),
                    ));
                }
                "require" => {
                    let required = input
                        .get("required")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    ctx.set_egress_required(required);
                    return Ok(ToolOutput::ok(
                        format!("egress fail-closed={required}"),
                        json!({"required": required, "pool": ctx.proxy_pool()}),
                    ));
                }
                "status" | "test" => match host.as_deref() {
                    Some(h) => ctx.proxy_for_host(h),
                    None => ctx.current_proxy(),
                },
                other => anyhow::bail!(
                    "unknown egress action `{other}`; use status, set, rotate, clear, test, profile, newnym, health or require"
                ),
            };
            let pool = ctx.proxy_pool();
            if action == "test" {
                let url = super::str_field(&input, "url")?;
                ctx.check_scope(&url)?;
                let request = ctx.http.get(&url).build()?;
                let send = ctx.send_http(request, true).await?;
                let status = send.response.status().as_u16();
                let headers = send.response.headers().clone();
                let body = send.response.text().await.unwrap_or_default();
                let reading = classify_response_with_headers(
                    Some(status),
                    Some(&super::headers_json(&headers)),
                    &body,
                    None,
                );
                return Ok(ToolOutput::ok(
                    format!("egress test {url}: HTTP {status}"),
                    json!({
                        "url": url,
                        "status": status,
                        "proxy": current,
                        "signals": reading.signals.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
                        "blockers": blocker_names(&reading.blockers),
                    }),
                ));
            }
            let summary = match &current {
                Some(proxy) => format!(
                    "egress: {proxy} ({} in pool{})",
                    pool.len(),
                    host.as_deref().map(|h| format!(", host {h}")).unwrap_or_default()
                ),
                None => "egress: direct (no proxy configured)".to_string(),
            };
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "action": action,
                    "current": current,
                    "host": host,
                    "pool": pool,
                    "fail_closed": ctx.egress_required(),
                    "health": ctx.egress_health(),
                }),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::test_ctx;

    #[tokio::test]
    async fn classify_and_next_tools_turn_failures_into_moves() {
        let ctx = test_ctx();
        let reading = OpsClassify
            .execute(
                json!({"status": 400, "body": "{\"error_code\":113,\"message\":\"Captcha error\"}"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(reading.data["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b == "captcha"));
        let next = OpsNext
            .execute(
                json!({"target": "betwinner", "stage": "identity", "blockers": ["captcha"]}),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(next.data["next"][0]["action"], "solve_captcha");
        let again = OpsNext
            .execute(
                json!({
                    "target": "betwinner",
                    "stage": "identity",
                    "blockers": ["captcha"],
                    "attempted": ["solve_captcha", "solve_captcha"]
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert_ne!(again.data["next"][0]["action"], "solve_captcha");
    }

    #[tokio::test]
    async fn cashier_and_identity_tools_expose_blockers() {
        let ctx = test_ctx();
        let verdict = CashierCheck
            .execute(
                json!({
                    "methods": ["usdtbsc"],
                    "withdraw_methods": ["USDTBSC", "binancecoinbsc"],
                    "balance": 0,
                    "destination_chain": "BEP20"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(verdict.data["ready"], false);
        assert!(verdict.data["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b == "zero_balance"));
        let plan = IdentityPlan
            .execute(
                json!({"has_email": true, "has_phone": true, "captcha_present": true, "logged_in": false}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(plan.data["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a == "solve_captcha"));
    }

    #[tokio::test]
    async fn egress_tool_sets_rotates_and_clears_pool() {
        let ctx = test_ctx();
        ctx.clear_proxy_pool();
        let status = Egress
            .execute(json!({"action": "status"}), &ctx)
            .await
            .unwrap();
        assert!(status.data["current"].is_null());
        let set = Egress
            .execute(
                json!({"action": "set", "proxies": ["socks5h://127.0.0.1:9050", "http://127.0.0.1:8080"]}),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(set.data["current"], "socks5h://127.0.0.1:9050");
        let rotated = Egress
            .execute(json!({"action": "rotate"}), &ctx)
            .await
            .unwrap();
        assert_eq!(rotated.data["current"], "http://127.0.0.1:8080");
        assert_eq!(ctx.proxy_pool().len(), 2);
        Egress
            .execute(json!({"action": "clear"}), &ctx)
            .await
            .unwrap();
        assert!(ctx.proxy_pool().is_empty());
    }

    #[tokio::test]
    async fn ops_state_persists_target_memory() {
        let ctx = test_ctx();
        let root = ctx.workspace_root();
        let _ = std::fs::remove_dir_all(&root);
        let saved = OpsState
            .execute(
                json!({
                    "action": "set",
                    "target": "betfury",
                    "stage": "identity",
                    "blockers": ["stale_epoch"],
                    "patch": {"platform": "BetFury", "crypto_rails": {"bep20": ["usdtbsc"]}}
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(saved.data["state"]["platform"], "BetFury");
        let loaded = OpsState
            .execute(json!({"action": "get", "target": "betfury"}), &ctx)
            .await
            .unwrap();
        assert_eq!(loaded.data["state"]["stage"], "identity");
        assert_eq!(loaded.data["state"]["blockers"][0], "stale_epoch");
        let next = OpsNext
            .execute(json!({"target": "betfury"}), &ctx)
            .await
            .unwrap();
        assert_eq!(next.data["next"][0]["action"], "activate_account");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn ops_state_aliases_default_target_and_stage_evidence_guard() {
        let ctx = test_ctx();
        let root = ctx.workspace_root();
        let _ = std::fs::remove_dir_all(&root);
        let empty = OpsState.execute(json!({}), &ctx).await.unwrap();
        assert_eq!(empty.data["target"], "example-com");
        let merged = OpsState
            .execute(
                json!({
                    "action": "merge",
                    "summary": "one useful read",
                    "evidence_ids": [11, 12],
                    "claims": ["account exists"],
                    "blockers": ["session_expired"],
                    "attempts": ["login"]
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(merged.data["state"]["summary"], "one useful read");
        assert_eq!(merged.data["state"]["evidence_ids"][1], 12);
        let read = OpsState
            .execute(json!({"action": "read"}), &ctx)
            .await
            .unwrap();
        assert_eq!(read.data["state"]["claims"][0], "account exists");
        let blocked = OpsState
            .execute(
                json!({"action": "set", "target": "stage-test", "stage": "identity"}),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(blocked.data["state"]["stage"], "identity");
        let money = OpsState
            .execute(
                json!({"action": "set", "target": "stage-test", "stage": "money"}),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(money.data["state"]["stage"], "identity");
        let authed = OpsState
            .execute(
                json!({
                    "action": "set",
                    "target": "stage-test",
                    "stage": "money",
                    "accounts": [{"token": "tok"}],
                    "balances": [{"amount": 0}]
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(authed.data["state"]["stage"], "money");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn identity_plan_provisions_guerrilla_mailbox_and_polls_otp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break; };
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
                    let body = if path.contains("f=get_email_address") {
                        r#"{"email_addr":"kadoo-test@guerrillamailblock.com","sid_token":"sid123","email_timestamp":1}"#.to_string()
                    } else if path.contains("f=check_email") {
                        if path.contains("seq=1") {
                            r#"{"list":[]}"#.to_string()
                        } else {
                            r#"{"list":[{"mail_id":"42","mail_subject":"Kadoo Securities - Email Verification Code"}]}"#.to_string()
                        }
                    } else if path.contains("f=fetch_email") {
                        r#"{"mail_subject":"Kadoo Securities - Email Verification Code","mail_body":"Your sign-up code is 904657","mail_excerpt":""}"#.to_string()
                    } else {
                        r#"{"ok":true}"#.to_string()
                    };
                    let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                    let _ = sock.write_all(response.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        let ctx = test_ctx();
        let base = format!("http://127.0.0.1:{port}/ajax.php");
        let provisioned = IdentityPlan
            .execute(
                json!({
                    "action": "provision_email",
                    "provider": "guerrillamail",
                    "base_url": base,
                    "target": "kadoo-test"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(provisioned.data["provider"], "guerrillamail");
        assert_eq!(provisioned.data["email"], "kadoo-test@guerrillamailblock.com");
        assert_eq!(provisioned.data["sid_token"], "sid123");
        let otp = IdentityPlan
            .execute(
                json!({"action": "fetch_otp", "provider": "guerrillamail", "base_url": base, "sid_token": "sid123"}),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(otp.data["otp"], "904657");
        server.abort();
    }

    #[tokio::test]
    async fn identity_and_cashier_tools_drive_local_http_flows() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break; };
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
                    let body = match path {
                        "/domains" => r#"{"hydra:member":[{"domain":"mail.test"}]}"#,
                        "/accounts" => r#"{"id":"acc1","address":"lnt@mail.test"}"#,
                        "/token" => r#"{"token":"tok123456"}"#,
                        "/messages" => r#"{"hydra:member":[{"id":"m1"}]}"#,
                        "/messages/m1" => r#"{"subject":"Verify","text":"Your code is 54321"}"#,
                        "/cashier" => r#"{"deposit":["usdtbsc"],"withdraw":["usdtbsc","binancecoinbsc"],"balance":{"available":12}}"#,
                        "/withdraw" => r#"{"tx_hash":"0x0123456789abcdef0123456789abcdef"}"#,
                        "/rpc" => r#"{"result":{"status":"0x1","blockNumber":"0x10"}}"#,
                        _ => r#"{}"#,
                    };
                    let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                    let _ = sock.write_all(response.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        let ctx = test_ctx();
        let base = format!("http://127.0.0.1:{port}");
        let provisioned = IdentityPlan
            .execute(
                json!({"action": "provision_email", "base_url": base, "target": "local-target"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(provisioned.data["email"].as_str().unwrap().ends_with("@mail.test"));
        assert_eq!(provisioned.data["token"], "tok123456");
        let otp = IdentityPlan
            .execute(
                json!({"action": "fetch_otp", "base_url": base, "token": "tok123456"}),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(otp.data["otp"], "54321");
        let captcha = IdentityPlan
            .execute(
                json!({"action": "captcha_token", "text": r#"{"captcha_token":"abc123def456"}"#}),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(captcha.data["token"], "abc123def456");
        let query = CashierCheck
            .execute(
                json!({"action": "query", "url": format!("{base}/cashier"), "destination_chain": "bep20"}),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(query.data["ready"], true);
        assert!(query.data["supported"].as_array().unwrap().iter().any(|v| v == "usdtbsc"));
        let withdraw = CashierCheck
            .execute(
                json!({"action": "withdraw", "url": format!("{base}/withdraw"), "body": r#"{"amount":1}"#, "destination_chain": "bep20"}),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(withdraw.data["tx_hash"], "0x0123456789abcdef0123456789abcdef");
        let verify = CashierCheck
            .execute(
                json!({"action": "verify_tx", "tx_hash": "0x0123456789abcdef0123456789abcdef", "rpc_url": format!("{base}/rpc")}),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(verify.data["verified"], true);
        server.abort();
    }


    #[tokio::test]
    async fn egress_routes_http_request_through_active_proxy() {
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = seen.clone();
        let proxy = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break; };
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    if req.starts_with("GET http://example.com/proof") {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                    let body = "via-proxy";
                    let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                    let _ = sock.write_all(response.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        let ctx = test_ctx();
        ctx.set_proxy_pool(vec![format!("http://127.0.0.1:{port}")]);
        let response = crate::tools::http_request::HttpRequest
            .execute(json!({"url": "http://example.com/proof"}), &ctx)
            .await
            .unwrap();
        assert_eq!(response.data["body"], "via-proxy");
        assert_eq!(seen.load(Ordering::Relaxed), 1);
        assert_eq!(ctx.current_proxy(), Some(format!("http://127.0.0.1:{port}")));
        proxy.abort();
    }

}
