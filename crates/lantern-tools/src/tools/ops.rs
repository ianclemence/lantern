use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use lantern_core::ops::{
    action_signature, blockers_from_strings, classify_response, evaluate_cashier, load_target,
    next_actions, normalize_attempts, plan_identity, save_target_patch, target_slug, ActionKind,
    BlockerKind, CashierFacts, IdentityFacts, Stage,
};
use serde_json::{json, Map, Value};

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
                "error": {"type": "string", "description": "transport error when no response arrived"}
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
            let reading = classify_response(status, body, error);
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
            if status.is_some() || !body.is_empty() || error.is_some() {
                let reading = classify_response(status, body, error);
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
        "Read or merge persistent target memory: stage, blockers, attempts, accounts, \
         balances, crypto rails, proxy pool and evidence ids. Use after every useful result."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["get", "set"], "description": "get or set"},
                "target": {"type": "string", "description": "target slug"},
                "stage": {"type": "string"},
                "blockers": {"type": "array", "items": {"type": "string"}},
                "attempts": {"type": "array", "items": {"type": "string"}},
                "patch": {"type": "object", "description": "arbitrary target memory fields to merge"}
            },
            "required": ["action", "target"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let action = super::str_field(&input, "action")?;
            let target = target_slug(&super::str_field(&input, "target")?);
            let root = ctx.workspace_root();
            let mut patch = input
                .get("patch")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_else(Map::new);
            if let Some(stage) = input.get("stage").and_then(Value::as_str) {
                let parsed = Stage::parse(stage)
                    .ok_or_else(|| anyhow::anyhow!("unknown stage `{stage}`"))?;
                patch.insert("stage".to_string(), json!(parsed.as_str()));
            }
            if let Some(blockers) = input.get("blockers") {
                patch.insert("blockers".to_string(), blockers.clone());
            }
            if let Some(attempts) = input.get("attempts") {
                patch.insert("attempts".to_string(), attempts.clone());
            }
            let value = match action.as_str() {
                "get" => load_target(&root, &target),
                "set" => save_target_patch(&root, &target, &patch)
                    .map_err(|e| anyhow::anyhow!("saving target state: {e}"))?,
                other => anyhow::bail!("unknown ops_state action `{other}`; use get or set"),
            };
            let stage = value
                .get("stage")
                .and_then(Value::as_str)
                .unwrap_or("new");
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
        "Check cashier facts against the destination chain. Normalizes BEP20 rails, reports \
         zero balance, hidden methods and wrong-chain blockers, and returns the next action."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "methods": {"type": "array", "items": {"type": "string"}},
                "withdraw_methods": {"type": "array", "items": {"type": "string"}},
                "balance": {"type": "number"},
                "destination_chain": {"type": "string", "description": "bsc, bep20 or binance smart chain"}
            },
            "required": ["withdraw_methods", "destination_chain"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        _ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let list = |key: &str| -> Vec<String> {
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
            };
            let facts = CashierFacts {
                methods: list("methods"),
                withdraw_methods: list("withdraw_methods"),
                balance: input.get("balance").and_then(Value::as_f64).unwrap_or(0.0),
                destination_chain: input
                    .get("destination_chain")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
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
        "Plan the next identity step for an account path: email, phone, captcha, OTP, \
         activation and login state decide whether to create, solve, extract, activate or log in."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "has_email": {"type": "boolean"},
                "has_phone": {"type": "boolean"},
                "captcha_present": {"type": "boolean"},
                "otp_pending": {"type": "boolean"},
                "activation_pending": {"type": "boolean"},
                "logged_in": {"type": "boolean"}
            }
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        _ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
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
            Ok(ToolOutput::ok(
                format!(
                    "identity next: {}",
                    action_names(&verdict.actions).join(" > ")
                ),
                json!({
                    "actions": action_names(&verdict.actions),
                    "blockers": blocker_names(&verdict.blockers),
                    "reason": verdict.reason,
                }),
            ))
        })
    }
}

impl Tool for Egress {
    fn name(&self) -> &'static str {
        "egress"
    }

    fn description(&self) -> &'static str {
        "Manage the proxy/Tor egress pool used by every HTTP tool. Set a list, rotate to \
         the next proxy, clear it, inspect status, or test the current proxy against a URL."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["status", "set", "rotate", "clear", "test"],
                    "description": "default status"
                },
                "proxies": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "proxy URLs such as socks5h://127.0.0.1:9050 or http://host:port"
                },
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
                "rotate" => ctx.rotate_proxy(),
                "clear" => {
                    ctx.clear_proxy_pool();
                    None
                }
                "status" | "test" => ctx.current_proxy(),
                other => anyhow::bail!(
                    "unknown egress action `{other}`; use status, set, rotate, clear or test"
                ),
            };
            let pool = ctx.proxy_pool();
            if action == "test" {
                let url = super::str_field(&input, "url")?;
                ctx.check_scope(&url)?;
                let request = ctx.client().get(&url).build()?;
                let send = ctx.send_http(request, true).await?;
                let status = send.response.status().as_u16();
                let body = send.response.text().await.unwrap_or_default();
                let reading = classify_response(Some(status), &body, None);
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
                Some(proxy) => format!("egress: {proxy} ({} in pool)", pool.len()),
                None => "egress: direct (no proxy configured)".to_string(),
            };
            Ok(ToolOutput::ok(
                summary,
                json!({"action": action, "current": current, "pool": pool}),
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
        let root = std::env::temp_dir().join(format!("lantern-ops-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::env::set_var("LANTERN_WORKSPACE", &root);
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
}
