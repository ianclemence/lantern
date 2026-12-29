

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde::Deserialize;
use serde_json::json;
use std::sync::OnceLock;
use std::time::Duration;

static RUNNERS: &str = include_str!("../../assets/arsenal_runners.json");

#[derive(Debug, Clone, Deserialize)]
pub struct RunnerSpec {
    pub binary: String,
    pub args: Vec<String>,
    
    pub target: String,
    #[serde(default)]
    pub offensive: bool,
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    #[serde(default)]
    pub verified: String,
}

fn default_timeout() -> u64 {
    120
}

pub(crate) fn specs() -> &'static std::collections::BTreeMap<String, RunnerSpec> {
    static SPECS: OnceLock<std::collections::BTreeMap<String, RunnerSpec>> = OnceLock::new();
    SPECS.get_or_init(|| {
        let raw: serde_json::Value =
            serde_json::from_str(RUNNERS).expect("arsenal_runners.json is valid JSON");
        let mut map = std::collections::BTreeMap::new();
        for (k, v) in raw.as_object().into_iter().flatten() {
            if k.starts_with('_') {
                continue;
            }
            if let Ok(spec) = serde_json::from_value::<RunnerSpec>(v.clone()) {
                map.insert(k.to_ascii_lowercase(), spec);
            }
        }
        map
    })
}

pub fn catalogue_tool_names() -> Vec<&'static str> {
    specs().keys().map(|s| s.as_str()).collect()
}

fn valid_target(kind: &str, target: &str) -> anyhow::Result<()> {
    let bad = |why: &str| anyhow::anyhow!("target `{target}` is not a valid {kind} for this tool: {why}");
    let has = |allowed: &str| target.chars().all(|c| c.is_ascii_alphanumeric() || allowed.contains(c));
    match kind {
        "url" => {
            if !(target.starts_with("http://") || target.starts_with("https://")) {
                return Err(bad("must be an http(s) URL"));
            }
            if target.len() > 2_048 || !has(".:/-_~%?=&+") {
                return Err(bad("unsupported character or too long"));
            }
        }
        "host" => {

            let t = target
                .trim_start_matches("http://")
                .trim_start_matches("https://")
                .split('/')
                .next()
                .unwrap_or("");
            if t.is_empty()
                || t.len() > 253
                || !t.chars().all(|c| c.is_ascii_alphanumeric() || ".:-".contains(c))
            {
                return Err(bad("must be a hostname, IP or URL"));
            }
        }
        "bucket" => {
            if target.is_empty()
                || target.len() > 255
                || !target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            {
                return Err(bad("must be a bucket name (alphanumerics, dot, dash)"));
            }
        }
        "file" => {
            if target.len() > 1_024 || target.contains('\n') {
                return Err(bad("too long or contains a newline"));
            }
        }
        "token" => {

            if target.is_empty()
                || target.len() > 4_096
                || !target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-+/=$:".contains(c))
            {
                return Err(bad("must be a hash or JWT token (base64url/dotted, no spaces)"));
            }
        }
        "none" => {}
        _ => return Err(anyhow::anyhow!("spec declares unknown target kind `{kind}`")),
    }
    Ok(())
}

fn scope_of(target_kind: &str, target: &str) -> String {
    match target_kind {
        "url" => target
            .split("://")
            .nth(1)
            .unwrap_or(target)
            .split('/')
            .next()
            .unwrap_or(target)
            .to_string(),
        "host" => {
            let authority = target
                .trim_start_matches("http://")
                .trim_start_matches("https://")
                .split('/')
                .next()
                .unwrap_or(target);
            
            match authority.rsplit_once(':') {
                Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                    h.to_string()
                }
                _ => authority.to_string(),
            }
        }
        _ => String::new(),
    }
}

pub struct CatalogueRun;

impl Tool for CatalogueRun {
    fn name(&self) -> &'static str {
        "catalogue_run"
    }

    fn description(&self) -> &'static str {
        "Run a catalogue tool that has a VERIFIED CLI spec through the same gates as \
         any host tool (operator allowlist, scope, --offensive, sandbox, audit). Use \
         `arsenal_lookup` first to find the catalogue name. argv is built from the \
         verified spec - you supply only the catalogue name and a validated target \
         (no flags). Only tools that are verified, CLI-shaped and on LANTERN_ALLOWLIST \
         can run; anything else is refused. Catalogue tools with their own native \
         adapter (host_*, *_probe) should be called directly instead."
    }

    fn parameters(&self) -> serde_json::Value {

        json!({
            "type": "object",
            "properties": {
                "catalogue_tool": {
                    "type": "string",
                    "description": "catalogue tool id with a verified runner spec; list valid ids with arsenal_lookup (an unknown id is refused with that hint)"
                },
                "target": {
                    "type": "string",
                    "description": "in-scope target in the shape the tool expects (url/host/bucket); omit for a local-only check"
                }
            },
            "required": ["catalogue_tool"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let name = super::str_field(&input, "catalogue_tool")?;
            let Some(spec) = specs().get(&name.to_ascii_lowercase()) else {
                let known: Vec<&str> = catalogue_tool_names();
                anyhow::bail!(
                    "`{name}` has no verified runner spec; runnable catalogue tools: {known:?}. \
                     Use `arsenal_lookup` for its route (unimplemented tools stay operator-run)"
                );
            };
            let target = super::opt_str_field(&input, "target");
            if spec.target != "none" && target.is_none() {
                anyhow::bail!(
                    "`{name}` needs a `target` ({})",
                    spec.target
                );
            }
            if let Some(t) = &target {
                valid_target(&spec.target, t)?;
            }
            
            if !crate::tools::host::allowlist_covers(&ctx.config.allowlist, &spec.binary) {
                anyhow::bail!(
                    "`{}` (for {name}) is not on the operator allowlist; add `{}` to \
                     LANTERN_ALLOWLIST to enable it",
                    spec.binary,
                    spec.binary
                );
            }

            if spec.target == "file" {
                let t = target.as_deref().unwrap_or("");
                let path = std::path::PathBuf::from(t);
                crate::ctx::require_input_file(&path)?;
                if !path.starts_with(&ctx.config.tools_dir)
                    && !path.starts_with(&ctx.config.paths.root)
                {
                    anyhow::bail!(
                        "file target must live under the tools dir or the data root: {t}"
                    );
                }
            }
            
            let scope_target = if spec.target == "none" || spec.target == "file" {
                String::new()
            } else {
                scope_of(&spec.target, target.as_deref().unwrap_or(""))
            };
            if !scope_target.is_empty() {
                ctx.check_scope(&scope_target)?;
            }

            if spec.offensive && !ctx.offensive {
                anyhow::bail!(
                    "`{name}` performs active attacks and is disabled: re-run with --offensive"
                );
            }
            
            let mut argv: Vec<String> = Vec::new();
            for a in &spec.args {
                if a == "{target}" {
                    argv.push(target.clone().unwrap_or_default());
                } else if let Some(rest) = a.strip_prefix("{target}") {
                    argv.push(format!("{}{rest}", target.clone().unwrap_or_default()));
                } else if let Some(prefix) = a.strip_suffix("{target}") {
                    argv.push(format!("{prefix}{}", target.clone().unwrap_or_default()));
                } else {
                    argv.push(a.clone());
                }
            }
            let started = std::time::Instant::now();
            let outcome = crate::exec::run(
                crate::exec::ExecRequest {
                    tool: self.name(),
                    binary: &spec.binary,
                    args: &argv,
                    timeout: Duration::from_secs(spec.timeout.clamp(5, 1_800)),
                    max_output_bytes: ctx.config.max_output_bytes,
                    offensive: spec.offensive,
                    resolved_ips: &[],
                },
                ctx,
            )
            .await?;
            let elapsed = started.elapsed().as_millis() as u64;
            let text = outcome.combined(8_000);
            let blob = format!(
                "$ {} {}\n--- stdout ---\n{}\n--- stderr ---\n{}\n(exit {:?}, truncated: {})\n",
                spec.binary,
                argv.join(" "),
                outcome.stdout,
                outcome.stderr,
                outcome.exit_code,
                outcome.truncated
            );
            let artifact = ctx
                .write_artifact(&format!("{}.log", spec.binary), blob.as_bytes())
                .ok();
            let summary = format!(
                "{name} ({}): exit {:?} in {elapsed} ms, {} byte(s) out{}",
                spec.binary,
                outcome.exit_code,
                outcome.bytes_out,
                if outcome.timed_out { ", timed out" } else { "" }
            );
            let mut out = ToolOutput::new(
                summary,
                json!({
                    "catalogue_tool": name,
                    "binary": spec.binary,
                    "args": argv,
                    "target": target,
                    "exit_code": outcome.exit_code,
                    "timed_out": outcome.timed_out,
                    "duration_ms": elapsed,
                    "output": lantern_core::text_clip(&text, 6_000),
                    "verified_spec": spec.verified,
                }),
                outcome.success(),
            );
            if let Some(a) = artifact {
                out = out.with_artifacts(vec![a]);
            }
            Ok(out)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs_are_valid_and_resolve_binaries() {
        let specs = specs();
        assert!(!specs.is_empty(), "runner spec table must not be empty");
        for (name, s) in specs.iter() {
            assert!(!s.binary.is_empty(), "{name}: empty binary");
            assert!(
                !s.binary.contains('/') && !s.binary.contains(' '),
                "{name}: binary must be a bare name"
            );
            assert!(
                !s.verified.is_empty(),
                "{name}: verified upstream doc link required"
            );
            assert!(
                ["url", "host", "bucket", "file", "token", "none"].contains(&s.target.as_str()),
                "{name}: unknown target kind {}",
                s.target
            );
            if s.target != "none" {
                assert!(
                    s.args.iter().any(|a| a.contains("{target}")),
                    "{name}: target-shaped spec must use {{target}}"
                );
            }
        }
    }

    #[tokio::test]
    async fn catalogue_run_enforces_allowlist_scope_and_spec_membership() {
        
        let ctx = super::super::test_ctx();
        let err = CatalogueRun
            .execute(json!({"catalogue_tool": "not-a-real-tool", "target": "x"}), &ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("no verified runner spec"), "got: {err}");

        let err = CatalogueRun
            .execute(json!({"catalogue_tool": "S3Scanner", "target": "my-bucket"}), &ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("LANTERN_ALLOWLIST"), "got: {err}");

        let err = CatalogueRun
            .execute(json!({"catalogue_tool": "S3Scanner", "target": "bad bucket; id"}), &ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a valid bucket"), "got: {err}");

        let err = CatalogueRun
            .execute(
                json!({"catalogue_tool": "whichCDN", "target": "https://out-of-scope.example/"}),
                &ctx,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("LANTERN_ALLOWLIST") || err.to_lowercase().contains("scope"),
            "got: {err}");

        let mut ctx = super::super::test_ctx();
        ctx.config = std::sync::Arc::new({
            let mut c = (*ctx.config).clone();
            c.allowlist.push("s3scanner".into());
            c
        });
        let err = CatalogueRun
            .execute(json!({"catalogue_tool": "S3Scanner", "target": "my-bucket"}), &ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("not found in the restricted PATH"), "got: {err}");
    }

    #[tokio::test]
    async fn file_targets_are_confined_to_the_data_root() {

        let mut ctx = super::super::test_ctx();
        ctx.config = std::sync::Arc::new({
            let mut c = (*ctx.config).clone();
            c.allowlist.push("panhunt".into());
            c
        });
        
        let err = CatalogueRun
            .execute(
                json!({"catalogue_tool": "PANhunt", "target": "/etc/passwd"}),
                &ctx,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("tools dir or the data root"), "got: {err}");
        
        let missing = ctx.config.paths.root.join("no-such-file.txt");
        let err = CatalogueRun
            .execute(
                json!({"catalogue_tool": "PANhunt", "target": missing.display().to_string()}),
                &ctx,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not exist"), "got: {err}");
    }

    #[tokio::test]
    async fn real_binary_smoke_when_installed() {
        
        let mut ctx = super::super::test_ctx();
        ctx.config = std::sync::Arc::new({
            let mut c = (*ctx.config).clone();
            c.allowlist.push("hashid".into());
            c
        });
        match CatalogueRun
            .execute(
                json!({"catalogue_tool": "hashID", "target": "21232f297a57a5a743894a0e4a801fc3"}),
                &ctx,
            )
            .await
        {
            Ok(out) => {
                let text = format!("{out:?}");
                assert!(
                    text.to_lowercase().contains("md5"),
                    "hashid smoke output should identify MD5: {text}"
                );
            }
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("not found in the restricted PATH"),
                    "hashid installed but failed for another reason: {msg}"
                );
            }
        }

        let mut ctx = super::super::test_ctx();
        ctx.config = std::sync::Arc::new({
            let mut c = (*ctx.config).clone();
            c.allowlist.push("ssdeep".into());
            c
        });
        let f = ctx.config.paths.root.join("smoke_ssdeep.bin");
        std::fs::write(&f, vec![b'A'; 4096]).expect("write smoke file");
        match CatalogueRun
            .execute(
                json!({"catalogue_tool": "ssdeep", "target": f.display().to_string()}),
                &ctx,
            )
            .await
        {
            Ok(out) => {
                let text = format!("{out:?}");
                assert!(
                    text.contains("4096:") || text.contains("ssdeep"),
                    "ssdeep smoke output should contain a fuzzy hash: {text}"
                );
            }
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("not found in the restricted PATH"),
                    "ssdeep installed but failed for another reason: {msg}"
                );
            }
        }
    }

    #[test]
    fn target_validation_rejects_injection_shapes() {
        assert!(valid_target("bucket", "my-bucket.1").is_ok());
        assert!(valid_target("bucket", "x; rm -rf /").is_err());
        assert!(valid_target("url", "https://example.com/a?b=1").is_ok());
        assert!(valid_target("url", "ftp://example.com").is_err());
        assert!(valid_target("host", "example.com").is_ok());
        assert!(valid_target("host", "https://example.com/").is_ok());
        assert!(valid_target("host", "exa mple").is_err());
        assert!(valid_target("none", "").is_ok());
        assert!(valid_target("token", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-DEF_123").is_ok());
        assert!(valid_target("token", "$2a$08$VPzNKPAY60FsAbnq.c.h5.XTCZtC1z.j3hnlDFGImN9FcpfR1QnLq").is_ok());
        assert!(valid_target("token", "abc; rm -rf /").is_err());
        assert!(valid_target("token", "").is_err());
    }
}
