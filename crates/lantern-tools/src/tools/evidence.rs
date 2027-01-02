use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::{json, Value};

pub struct EvidenceBody;

impl Tool for EvidenceBody {
    fn name(&self) -> &'static str {
        "evidence_body"
    }

    fn description(&self) -> &'static str {
        "Retrieve the full raw request or response body from the content-addressed evidence \
         vault for a captured traffic row, or fetch a blob by hash. Reports and logs use a \
         redacted projection; use this for exact raw evidence."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "traffic_id": {"type": "integer", "description": "captured traffic row id"},
                "evidence_id": {"type": "integer", "description": "alias for traffic_id"},
                "hash": {"type": "string", "description": "content-addressed raw blob hash"},
                "part": {"type": "string", "enum": ["request", "response", "both"], "description": "default response"},
                "redact": {"type": "boolean", "description": "return the redacted projection instead of raw, default false"},
                "max_chars": {"type": "integer", "description": "optional response cap, default 200000"}
            }
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let vault = ctx.evidence_vault();
            let redact = input.get("redact").and_then(Value::as_bool).unwrap_or(false);
            let max_chars = super::opt_u64(&input, "max_chars", 200_000).max(100) as usize;
            let clip = |text: String| -> String {
                if text.chars().count() <= max_chars {
                    text
                } else {
                    text.chars().take(max_chars).collect::<String>()
                }
            };
            if let Some(hash) = input.get("hash").and_then(Value::as_str) {
                let bytes = vault
                    .get_raw(hash)
                    .map_err(|e| anyhow::anyhow!("raw blob `{hash}`: {e}"))?;
                let mut text = String::from_utf8_lossy(&bytes).to_string();
                if redact {
                    text = lantern_core::canary::redact_secrets(&text);
                }
                let clipped = clip(text);
                return Ok(ToolOutput::ok(
                    format!("raw blob {hash}: {} byte(s)", bytes.len()),
                    json!({
                        "hash": hash,
                        "vault_path": vault.raw_path(hash).display().to_string(),
                        "bytes": bytes.len(),
                        "redacted": redact,
                        "body": clipped,
                    }),
                ));
            }
            let id = input
                .get("traffic_id")
                .or_else(|| input.get("evidence_id"))
                .and_then(Value::as_i64)
                .ok_or_else(|| anyhow::anyhow!("evidence_body needs traffic_id, evidence_id or hash"))?;
            let row = ctx
                .db
                .traffic(id)?
                .ok_or_else(|| anyhow::anyhow!("no traffic row with id {id}"))?;
            let part = input
                .get("part")
                .and_then(Value::as_str)
                .unwrap_or("response")
                .to_ascii_lowercase();
            let fetch = |hash: &str, fallback: &str, redact_it: bool| -> (String, Option<String>) {
                match vault.get_raw(hash) {
                    Ok(bytes) => {
                        let mut text = String::from_utf8_lossy(&bytes).to_string();
                        if redact_it {
                            text = lantern_core::canary::redact_secrets(&text);
                        }
                        (text, Some(vault.raw_path(hash).display().to_string()))
                    }
                    Err(_) => {
                        let text = if redact_it {
                            lantern_core::canary::redact_secrets(fallback)
                        } else {
                            fallback.to_string()
                        };
                        (text, None)
                    }
                }
            };
            let (req, req_path) = fetch(&row.request_hash, &row.request_body, redact);
            let (resp, resp_path) = fetch(&row.response_hash, &row.response_body, redact);
            let (body, hash, path) = match part.as_str() {
                "request" => (clip(req), row.request_hash.clone(), req_path),
                "both" => (
                    clip(format!("{req}\n{resp}")),
                    row.response_hash.clone(),
                    resp_path.or(req_path),
                ),
                _ => (clip(resp), row.response_hash.clone(), resp_path),
            };
            Ok(ToolOutput::ok(
                format!("traffic {id} {} body ({} byte(s))", part, body.len()),
                json!({
                    "traffic_id": id,
                    "url": row.url,
                    "part": part,
                    "hash": hash,
                    "vault_path": path,
                    "request_hash": row.request_hash,
                    "response_hash": row.response_hash,
                    "request_bytes": row.request_bytes,
                    "response_bytes": row.response_bytes,
                    "redacted": redact,
                    "body": body,
                }),
            ))
        })
    }
}

pub struct CampaignTool;

impl Tool for CampaignTool {
    fn name(&self) -> &'static str {
        "campaign"
    }

    fn description(&self) -> &'static str {
        "Inspect, initialize or reset the campaign workspace boundary. One campaign root \
         holds target state, evidence, artifacts, reports and the manifest; reset clears \
         old targets/evidence/reports so prior flows cannot bleed into a new campaign."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["status", "manifest", "init", "reset", "note_target"], "description": "default status"},
                "id": {"type": "string", "description": "campaign id for init/reset, default from LANTERN_CAMPAIGN or default"},
                "target": {"type": "string", "description": "target for note_target"}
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
            let root = ctx.campaign_root();
            let default_id = std::env::var("LANTERN_CAMPAIGN").unwrap_or_else(|_| {
                root.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("default")
                    .to_string()
            });
            let id = input
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&default_id);
            match action {
                "status" | "manifest" => {
                    let manifest = lantern_core::campaign::ensure_manifest(&root, id)
                        .map_err(|e| anyhow::anyhow!("campaign manifest: {e}"))?;
                    Ok(ToolOutput::ok(
                        format!(
                            "campaign {} at {} ({} target(s))",
                            manifest.id,
                            root.display(),
                            manifest.targets.len()
                        ),
                        json!({
                            "root": root.display().to_string(),
                            "manifest": manifest,
                            "targets_dir": root.join("targets").display().to_string(),
                            "evidence_dir": root.join("evidence").display().to_string(),
                            "reports_dir": root.join("reports").display().to_string(),
                        }),
                    ))
                }
                "init" => {
                    let manifest = lantern_core::campaign::ensure_manifest(&root, id)
                        .map_err(|e| anyhow::anyhow!("campaign init: {e}"))?;
                    Ok(ToolOutput::ok(
                        format!("campaign {} initialized", manifest.id),
                        json!({"root": root.display().to_string(), "manifest": manifest}),
                    ))
                }
                "reset" => {
                    let manifest = lantern_core::campaign::reset_campaign(&root, id)
                        .map_err(|e| anyhow::anyhow!("campaign reset: {e}"))?;
                    Ok(ToolOutput::ok(
                        format!("campaign {} reset", manifest.id),
                        json!({"root": root.display().to_string(), "manifest": manifest}),
                    ))
                }
                "note_target" => {
                    let target = super::str_field(&input, "target")?;
                    let manifest = lantern_core::campaign::note_target(&root, &target)
                        .map_err(|e| anyhow::anyhow!("campaign note_target: {e}"))?;
                    Ok(ToolOutput::ok(
                        format!("campaign {} knows target {target}", manifest.id),
                        json!({"manifest": manifest}),
                    ))
                }
                other => anyhow::bail!(
                    "unknown campaign action `{other}`; use status, manifest, init, reset or note_target"
                ),
            }
        })
    }
}

pub struct ProfileDetect;

impl Tool for ProfileDetect {
    fn name(&self) -> &'static str {
        "profile_detect"
    }

    fn description(&self) -> &'static str {
        "Detect generic target profiles (Cloudflare challenge, Turnstile, WordPress, gRPC-web, \
         Cognito, Auth0/OIDC, PHP/Apache/nginx, Laravel, Next.js, GraphQL) from headers, body \
         or URL. Profiles are detectors, not target-specific code."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "headers": {"type": "object"},
                "body": {"type": "string"},
                "url": {"type": "string"}
            }
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        _ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let headers = input.get("headers");
            let body = input.get("body").and_then(Value::as_str).unwrap_or("");
            let url = input.get("url").and_then(Value::as_str).unwrap_or("");
            let profile = lantern_core::profiles::detect_profiles(headers, body, url);
            let names = profile.names();
            Ok(ToolOutput::ok(
                if names.is_empty() {
                    "no known profile detected".to_string()
                } else {
                    format!("profiles: {}", names.join(", "))
                },
                json!({"profiles": names, "detail": profile}),
            ))
        })
    }
}

pub struct InvariantCheck;

impl Tool for InvariantCheck {
    fn name(&self) -> &'static str {
        "invariant_check"
    }

    fn description(&self) -> &'static str {
        "Check formal Lantern invariants: stage never advances without evidence, every \
         blocker maps to an action, every secret has raw and redacted artifacts, proxy-required \
         traffic records its proxy, and a 429 reduces rate or rotates egress."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "target slug; defaults to active target"},
                "proxy_required": {"type": "boolean", "description": "check proxy metadata on a traffic-like headers object"},
                "headers": {"type": "object", "description": "request headers with _lantern metadata"},
                "status": {"type": "integer"},
                "rate_before": {"type": "number"},
                "rate_after": {"type": "number"},
                "rotated": {"type": "boolean"}
            }
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let root = ctx.campaign_root();
            let target = input
                .get("target")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| ctx.active_target())
                .unwrap_or_else(|| "target".into());
            let state = lantern_core::ops::load_target_state(&root, &target);
            let mut violations = lantern_core::invariants::check_ops_state(&state);
            violations.extend(lantern_core::invariants::check_secret_projection(&root));
            if input.get("proxy_required").and_then(Value::as_bool).unwrap_or(false) {
                let headers = input.get("headers").cloned().unwrap_or_else(|| json!({}));
                violations.extend(lantern_core::invariants::check_egress_row(true, &headers));
            }
            if let (Some(status), Some(before), Some(after)) = (
                input.get("status").and_then(Value::as_u64).map(|v| v as u16),
                input.get("rate_before").and_then(Value::as_f64),
                input.get("rate_after").and_then(Value::as_f64),
            ) {
                let rotated = input.get("rotated").and_then(Value::as_bool).unwrap_or(false);
                violations.extend(lantern_core::invariants::check_rate_limit_invariant(
                    status, before, after, rotated,
                ));
            }
            let ok = violations.is_empty();
            Ok(ToolOutput::new(
                if ok {
                    "all checked invariants hold".to_string()
                } else {
                    format!("{} invariant violation(s)", violations.len())
                },
                json!({
                    "ok": ok,
                    "violations": violations.iter().map(|v| json!({"rule": v.rule, "detail": v.detail})).collect::<Vec<_>>(),
                }),
                ok,
            ))
        })
    }
}
