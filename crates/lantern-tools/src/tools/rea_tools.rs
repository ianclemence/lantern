

use crate::ctx::ToolCtx;
use crate::exec::{self, ExecRequest};
use crate::registry::{Tool, ToolOutput};
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

const NPM_PACKAGE: &str = "rea-agents@latest";
const ANALYZE_JS: &str = "analyze-javascript-application";
const ANALYZE_NATIVE: &str = "analyze";
const INSPECT_APK: &str = "inspect-android-package";
const WEB_RUNTIME: &str = "web-runtime";
const WEB_CAPTURE: &str = "inspect-web-network-capture";
const INSTALL_HINT: &str = "REA not installed; install with `npx rea-agents setup`, then ensure `npx` and `node` are on LANTERN_ALLOWLIST and in the restricted PATH";
const ALLOWLIST_HINT: &str = "add `npx` (and `node`) to LANTERN_ALLOWLIST and the restricted PATH to enable REA";

const CLI_INVENTORY: &[(&str, &str)] = &[
    ("analyze", "native binary analysis via Ghidra/Kuna/built-in readers (--provider to pick)"),
    ("inspect", "provider-less offline inspection of an artifact"),
    ("decompile", "decompile a function or range via the bound provider"),
    ("function", "function dossier: pseudocode, value flow, references"),
    ("xrefs", "cross-references to or from an address or name"),
    ("analyze-javascript-application", "ASAR/JS app graph: nodes, edges, IPC channels, routes, unknowns"),
    ("inspect-android-package", "APK manifest, components, permissions, class/resource counts (JADX)"),
    ("apk-signature", "APK v1/v2/v3 signer certificates and fingerprints"),
    ("web-runtime", "live web session analysis over CDP"),
    ("web-network-capture", "HAR/SAZ/mitmproxy/qlog capture inspection"),
    ("doctor", "readiness check for providers and auxiliary engines"),
    ("providers", "list installed analysis providers (--json)"),
    ("capabilities", "provider capability matrix (--json)"),
    ("evidence-export", "export the session evidence bundle"),
    ("evidence-import", "import a previously exported evidence bundle"),
    ("batch", "run ordered commands in one shared session"),
];
const INVENTORY_NOTE: &str = "inventory from the Lantern integration study of REA (morluto/rea, MIT, npm `rea-agents`, CLI binary `rea`), ~65 command modules as studied; rea-agents@latest may add or rename commands - verify on the host with action=doctor and `providers --json`";

static SEQ: AtomicU32 = AtomicU32::new(0);

struct Extracted {
    evidence_id: Option<String>,
    operation: Option<String>,
    confidence: Option<String>,
    authority: Option<String>,
    provider: Option<String>,
    limitations: Vec<String>,
    result_summary: Option<String>,
    error_code: Option<String>,
    error_message: Option<String>,
    remediation: Option<String>,
}

fn extract_evidence(stdout: &str) -> Option<Extracted> {
    let v = parse_json(stdout)?;
    let record = find_record(&v);
    let error = v.get("error");
    Some(Extracted {
        evidence_id: str_at(record, "evidence_id").or_else(|| str_at(&v, "evidence_id")),
        operation: str_at(record, "operation"),
        confidence: str_at(record, "confidence"),
        authority: str_at(record, "authority"),
        provider: record.get("provider").and_then(|p| str_at(p, "id")),
        limitations: strings_at(record, "limitations"),
        result_summary: record
            .get("normalized_result")
            .and_then(|r| str_at(r, "summary")),
        error_code: error.and_then(|e| str_at(e, "code")),
        error_message: error.and_then(|e| str_at(e, "message")),
        remediation: error.and_then(remediation_of),
    })
}

fn parse_json(text: &str) -> Option<serde_json::Value> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
        return Some(v);
    }
    let start = t.find('{')?;
    let end = t.rfind('}')?;
    if end < start {
        return None;
    }
    serde_json::from_str(&t[start..=end]).ok()
}

fn find_record<'a>(v: &'a serde_json::Value) -> &'a serde_json::Value {
    if str_at(v, "evidence_id").is_some() {
        return v;
    }
    for key in ["evidence", "record", "result"] {
        if let Some(r) = v.get(key) {
            if str_at(r, "evidence_id").is_some() {
                return r;
            }
        }
    }
    let mut containers: Vec<&serde_json::Value> = vec![v];
    if let Some(b) = v.get("evidence_bundle") {
        containers.push(b);
    }
    for container in containers {
        if let Some(recs) = container.get("records").and_then(|r| r.as_array()) {
            if let Some(first) = recs.first() {
                if str_at(first, "evidence_id").is_some() {
                    return first;
                }
            }
        }
    }
    v
}

fn str_at(v: &serde_json::Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| x.as_str()).map(|s| s.to_string())
}

fn strings_at(v: &serde_json::Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn remediation_of(error: &serde_json::Value) -> Option<String> {
    error
        .get("remediation")
        .and_then(|r| {
            r.get("action")
                .and_then(|a| a.as_str())
                .map(|s| s.to_string())
                .or_else(|| r.as_str().map(|s| s.to_string()))
        })
        .or_else(|| error.get("action").and_then(|a| a.as_str()).map(|s| s.to_string()))
}

fn confine_target(path: &str, ctx: &ToolCtx) -> anyhow::Result<PathBuf> {
    if path.len() > 1_024 || path.contains('\n') || path.contains('\0') {
        anyhow::bail!("target path is too long or contains control characters");
    }
    let p = PathBuf::from(path);
    if p.is_file() {
        crate::ctx::require_input_file(&p)?;
    } else if !p.is_dir() {
        anyhow::bail!("target {} does not exist", p.display());
    }
    if !p.starts_with(&ctx.config.tools_dir) && !p.starts_with(&ctx.config.paths.root) {
        anyhow::bail!("target must live under the tools dir or the data root: {path}");
    }
    Ok(p)
}

fn url_host(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = match authority.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => authority,
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

fn provider_id_checked(input: &serde_json::Value) -> anyhow::Result<Option<String>> {
    let Some(p) = super::opt_str_field(input, "provider_id") else {
        return Ok(None);
    };
    if !p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        anyhow::bail!("provider_id must be a bare engine id (letters, digits, dash, underscore): {p}");
    }
    Ok(Some(p))
}

pub struct ReaAnalyze;

impl ReaAnalyze {
    fn list_output(&self) -> ToolOutput {
        let commands: Vec<serde_json::Value> = CLI_INVENTORY
            .iter()
            .map(|(name, what)| json!({"command": name, "what": what}))
            .collect();
        ToolOutput::ok(
            format!(
                "REA CLI inventory ({} commands) from the study of morluto/rea (MIT, npm \
                 `rea-agents`): {}",
                CLI_INVENTORY.len(),
                CLI_INVENTORY.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", ")
            ),
            json!({
                "commands": commands,
                "version_note": INVENTORY_NOTE,
            }),
        )
    }
}

impl Tool for ReaAnalyze {
    fn name(&self) -> &'static str {
        "rea_analyze"
    }

    fn description(&self) -> &'static str {
        "Reverse-engineer anything through REA (morluto/rea, MIT) via \
         `npx -y rea-agents@latest <command> --json`, sandboxed and audited like \
         every exec. action=js: analyze a JavaScript/Electron app bundle (ASAR or \
         extracted tree) for modules, edges, IPC channels, routes and integrity \
         contradictions. action=binary: native binary static analysis with the \
         bound provider (Ghidra/Kuna) or REA's built-in ELF/PE/Mach-O readers; \
         optional provider_id. action=android: inspect an APK (manifest, \
         components, permissions, class counts). action=web: live session \
         analysis of an in-scope URL, or inspection of a HAR/SAZ capture file. \
         action=doctor: REA readiness check. action=list: offline CLI inventory. \
         The full JSON Evidence (content-addressed ev_ id, confidence, authority, \
         limitations) is stored as an artifact and summarized here. File targets \
         must live under the tools dir or the data root. REA is not installed by \
         Lantern: `npx` and `node` must be on LANTERN_ALLOWLIST and in the \
         restricted PATH; when they are missing the tool returns a structured \
         install hint (`npx rea-agents setup`) instead of a raw error."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["js", "binary", "android", "web", "doctor", "list"],
                    "description": "js: analyze a JS/Electron app bundle; binary: native static analysis; android: APK package inspection; web: URL or capture-file session analysis; doctor: readiness check; list: offline command inventory"
                },
                "path": {
                    "type": "string",
                    "description": "target file (or extracted app tree for js) under the tools dir or the data root; web capture files go in `capture` instead"
                },
                "url": {
                    "type": "string",
                    "description": "for action=web: in-scope http(s) URL to inspect at runtime"
                },
                "capture": {
                    "type": "string",
                    "description": "for action=web: HAR/SAZ/mitmproxy capture file under the tools dir or the data root"
                },
                "provider_id": {
                    "type": "string",
                    "description": "for action=binary: engine id such as ghidra or kuna (REA never installs engines)"
                }
            },
            "required": ["action"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let action = super::str_field(&input, "action")?;
            let mut argv: Vec<String> = vec!["-y".into(), NPM_PACKAGE.into()];
            let mut target_desc = String::new();
            match action.as_str() {
                "list" => return Ok(self.list_output()),
                "doctor" => {
                    argv.push("doctor".into());
                    argv.push("--json".into());
                    target_desc.push_str("readiness check");
                }
                "js" | "binary" | "android" => {
                    let path = super::str_field(&input, "path")?;
                    let confined = confine_target(&path, ctx)?;
                    let cmd = match action.as_str() {
                        "js" => ANALYZE_JS,
                        "binary" => ANALYZE_NATIVE,
                        _ => INSPECT_APK,
                    };
                    argv.push(cmd.into());
                    argv.push(confined.display().to_string());
                    if action.as_str() == "binary" {
                        if let Some(p) = provider_id_checked(&input)? {
                            argv.push("--provider".into());
                            argv.push(p);
                        }
                    }
                    argv.push("--json".into());
                    target_desc = confined.display().to_string();
                }
                "web" => {
                    if let Some(url) = super::opt_str_field(&input, "url") {
                        if !(url.starts_with("http://") || url.starts_with("https://")) {
                            anyhow::bail!("action=web url must be http(s): {url}");
                        }
                        let host = url_host(&url)
                            .ok_or_else(|| anyhow::anyhow!("action=web url has no host: {url}"))?;
                        ctx.check_scope(&host)?;
                        argv.push(WEB_RUNTIME.into());
                        argv.push(url);
                        argv.push("--json".into());
                        target_desc = host;
                    } else if let Some(cap) = super::opt_str_field(&input, "capture") {
                        let confined = confine_target(&cap, ctx)?;
                        argv.push(WEB_CAPTURE.into());
                        argv.push(confined.display().to_string());
                        argv.push("--json".into());
                        target_desc = confined.display().to_string();
                    } else {
                        anyhow::bail!("action=web needs `url` or `capture`");
                    }
                }
                other => anyhow::bail!(
                    "unknown action `{other}`; use js, binary, android, web, doctor or list"
                ),
            }

            let cmd_name = argv.get(2).cloned().unwrap_or_else(|| "rea".into());
            let outcome = match exec::run(
                ExecRequest {
                    tool: self.name(),
                    binary: "npx",
                    args: &argv,
                    timeout: Duration::from_secs(ctx.config.task_timeout_secs.clamp(60, 1_800)),
                    max_output_bytes: ctx.config.max_output_bytes,
                    offensive: false,
                    resolved_ips: &[],
                },
                ctx,
            )
            .await
            {
                Ok(o) => o,
                Err(e) => {
                    let msg = e.to_string();
                    let hint = if msg.contains("not on the allowlist") {
                        ALLOWLIST_HINT
                    } else {
                        INSTALL_HINT
                    };
                    return Ok(ToolOutput::new(
                        format!("REA not available for `{cmd_name}` ({target_desc}): {msg}. Next step: {hint}"),
                        json!({
                            "action": action,
                            "ok": false,
                            "install_hint": hint,
                            "error": msg,
                        }),
                        false,
                    ));
                }
            };

            let artifact = if outcome.stdout.trim().is_empty() {
                None
            } else {
                ctx.write_artifact(
                    &format!(
                        "rea-{}-{}-{}.json",
                        action,
                        lantern_core::timeutil::now(),
                        SEQ.fetch_add(1, Ordering::Relaxed)
                    ),
                    outcome.stdout.as_bytes(),
                )
                .ok()
            };

            let extracted = extract_evidence(&outcome.stdout);
            let mut data = json!({
                "action": action,
                "command": format!("npx -y {NPM_PACKAGE} {}", argv[2..].join(" ")),
                "target": target_desc,
                "exit_code": outcome.exit_code,
                "timed_out": outcome.timed_out,
                "duration_ms": outcome.duration_ms,
                "output": lantern_core::text_clip(&outcome.stdout, 2_000),
            });
            if !outcome.stderr.trim().is_empty() {
                data["stderr"] = json!(lantern_core::text_clip(&outcome.stderr, 1_000));
            }
            if let Some(a) = &artifact {
                data["artifact_path"] = json!(a.display().to_string());
            }
            if let Some(e) = &extracted {
                data["evidence_id"] = json!(e.evidence_id);
                data["operation"] = json!(e.operation);
                data["confidence"] = json!(e.confidence);
                data["authority"] = json!(e.authority);
                data["provider"] = json!(e.provider);
                data["limitations"] = json!(e.limitations);
            }

            if let Some(e) = &extracted {
                if e.error_code.is_some() {
                    let mut summary = format!(
                        "rea {cmd_name} failed: {}",
                        e.error_code.as_deref().unwrap_or("unknown error")
                    );
                    if let Some(m) = &e.error_message {
                        summary.push_str(&format!(" ({m})"));
                    }
                    if let Some(r) = &e.remediation {
                        summary.push_str(&format!("; REA remediation: {r}"));
                    }
                    return Ok(ToolOutput::new(summary, data, false));
                }
            }
            if !outcome.success() {
                let mut summary = if outcome.timed_out {
                    format!("rea {cmd_name} timed out after {} ms", outcome.duration_ms)
                } else {
                    format!("rea {cmd_name} exited {:?}", outcome.exit_code)
                };
                let err_head = lantern_core::text_clip(&outcome.stderr, 400);
                if !err_head.trim().is_empty() {
                    summary.push_str(&format!("; stderr: {err_head}"));
                }
                if artifact.is_some() {
                    summary.push_str("; raw output kept as artifact");
                }
                return Ok(ToolOutput::new(summary, data, false));
            }

            let mut summary = match extracted.as_ref().and_then(|e| e.evidence_id.as_deref()) {
                Some(id) => format!("rea {cmd_name}: Evidence {id}"),
                None => format!("rea {cmd_name}: completed without an Evidence id"),
            };
            if let Some(e) = &extracted {
                if let Some(c) = &e.confidence {
                    summary.push_str(&format!(", confidence {c}"));
                }
                if let Some(a) = &e.authority {
                    summary.push_str(&format!(", authority {a}"));
                }
                if !e.limitations.is_empty() {
                    summary.push_str(&format!(", {} limitation(s)", e.limitations.len()));
                }
                if let Some(s) = &e.result_summary {
                    summary.push_str(&format!("; {s}"));
                }
            }
            if let Some(a) = &artifact {
                summary.push_str(&format!("; full JSON Evidence: {}", a.display()));
            }
            Ok(ToolOutput::ok(summary, data))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::test_ctx;
    use std::sync::Arc;

    const FAKE_EVIDENCE: &str = r#"{
        "evidence_id": "ev_9f2c4d5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70",
        "evidence_format": {"revision": 1},
        "subject": {"kind": "file", "name": "app.asar"},
        "provider": {"id": "builtin", "name": "REA", "version": "0.1.0"},
        "operation": "analyze_javascript_application",
        "confidence": "observed",
        "authority": "shipped-artifact",
        "limitations": ["node_modules not traversed", "no runtime observation"],
        "normalized_result": {"summary": "12 modules, 3 IPC channels, 1 route"}
    }"#;

    #[test]
    fn evidence_json_surfaces_id_confidence_and_limitations() {
        let e = extract_evidence(FAKE_EVIDENCE).expect("fabricated Evidence parses");
        assert_eq!(
            e.evidence_id.as_deref(),
            Some("ev_9f2c4d5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70")
        );
        assert_eq!(e.confidence.as_deref(), Some("observed"));
        assert_eq!(e.authority.as_deref(), Some("shipped-artifact"));
        assert_eq!(e.operation.as_deref(), Some("analyze_javascript_application"));
        assert_eq!(e.provider.as_deref(), Some("builtin"));
        assert_eq!(e.limitations.len(), 2);
        assert!(e.limitations.iter().any(|l| l.contains("node_modules")));
        assert_eq!(
            e.result_summary.as_deref(),
            Some("12 modules, 3 IPC channels, 1 route")
        );
        assert!(e.error_code.is_none());
    }

    #[test]
    fn rea_error_objects_surface_code_and_remediation() {
        let e = extract_evidence(
            r#"{"error":{"code":"capability_unavailable","message":"ambiguous provider",
                 "remediation":{"action":"re-run with an explicit --provider"}}}"#,
        )
        .expect("error object parses");
        assert_eq!(e.error_code.as_deref(), Some("capability_unavailable"));
        assert_eq!(e.error_message.as_deref(), Some("ambiguous provider"));
        assert_eq!(
            e.remediation.as_deref(),
            Some("re-run with an explicit --provider")
        );
    }

    #[tokio::test]
    async fn missing_npx_degrades_to_a_structured_install_hint() {
        let mut ctx = test_ctx();
        let empty_bin = ctx.config.paths.root.join("empty-bin");
        std::fs::create_dir_all(&empty_bin).unwrap();
        ctx.config = Arc::new({
            let mut c = (*ctx.config).clone();
            c.restricted_path = empty_bin.display().to_string();
            if !c.allowlist.iter().any(|a| a == "npx") {
                c.allowlist.push("npx".into());
            }
            c
        });
        let out = ReaAnalyze
            .execute(json!({"action": "doctor"}), &ctx)
            .await
            .expect("graceful degradation, not a raw error");
        assert!(!out.ok);
        assert!(out.summary.contains("REA not installed"), "got: {}", out.summary);
        assert!(
            out.summary.contains("npx rea-agents setup"),
            "got: {}",
            out.summary
        );
        assert_eq!(out.data["install_hint"], json!(INSTALL_HINT));
        assert_eq!(out.data["ok"], json!(false));
        assert!(out.artifacts.is_empty());
    }

    #[tokio::test]
    async fn file_targets_outside_the_tools_dir_or_data_root_are_refused() {
        let mut ctx = test_ctx();
        ctx.config = Arc::new({
            let mut c = (*ctx.config).clone();
            if !c.allowlist.iter().any(|a| a == "npx") {
                c.allowlist.push("npx".into());
            }
            c
        });
        let err = ReaAnalyze
            .execute(json!({"action": "binary", "path": "/etc/passwd"}), &ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("tools dir or the data root"), "got: {err}");

        let missing = ctx.config.paths.root.join("no-such-target.bin");
        let err = ReaAnalyze
            .execute(
                json!({"action": "binary", "path": missing.display().to_string()}),
                &ctx,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not exist"), "got: {err}");
    }

    #[tokio::test]
    async fn list_action_works_offline_without_npx() {
        let ctx = test_ctx();
        let out = ReaAnalyze
            .execute(json!({"action": "list"}), &ctx)
            .await
            .expect("list");
        assert!(out.ok);
        let cmds = out.data["commands"].as_array().expect("commands array");
        assert!(cmds.len() >= 10, "inventory must be substantial");
        assert!(out.summary.contains(ANALYZE_JS));
        assert!(out.summary.contains("doctor"));
        assert!(
            out.data["version_note"].as_str().unwrap().contains("rea-agents"),
            "version note present"
        );
    }

    #[test]
    fn url_host_extracts_scopeable_hosts() {
        assert_eq!(url_host("https://example.com/a?b=c").as_deref(), Some("example.com"));
        assert_eq!(url_host("http://user@host.example:8443/").as_deref(), Some("host.example"));
        assert_eq!(url_host("https://").is_none(), true);
    }
}
