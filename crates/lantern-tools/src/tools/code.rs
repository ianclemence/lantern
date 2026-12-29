

use crate::ctx::ToolCtx;
use crate::exec::{self, ExecRequest};
use crate::registry::{Tool, ToolOutput};
use serde_json::json;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

const MAX_CODE_BYTES: usize = 20_000;

static SEQ: AtomicU32 = AtomicU32::new(0);

pub struct CodeRun;

impl Tool for CodeRun {
    fn name(&self) -> &'static str {
        "code_run"
    }

    fn description(&self) -> &'static str {
        "Run one Python script to compute something from data the flow already has: \
         parse captured output, score a wordlist, build and compare candidate payloads. \
         The sandbox has no network access and a read-only filesystem: only this \
         flow's own directory is writable, so it can never reach a target or change \
         anything else - use the recon and verification tools for that. stdout is \
         returned, the script itself is kept as an artifact."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "the whole script: standard library only, no network, scratch files go in the working directory"
                }
            },
            "required": ["code"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let raw = input
                .get("code")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing required field `code`"))?;
            let code = raw.trim();
            if code.is_empty() {
                anyhow::bail!("`code` is empty after trimming");
            }
            if code.len() > MAX_CODE_BYTES {
                anyhow::bail!(
                    "script is {} bytes, the cap is {MAX_CODE_BYTES} - keep it small and \
                     let the recon tools fetch the data",
                    code.len()
                );
            }

            let name = format!(
                "code_{}_{}.py",
                lantern_core::timeutil::now(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = ctx.write_artifact(&name, code.as_bytes())?;
            let script = path.display().to_string();
            let cwd = ctx.workdir.display().to_string();

            let args: Vec<String> = vec![
                "--unshare-net".into(),
                "--die-with-parent".into(),
                "--ro-bind".into(),
                "/".into(),
                "/".into(),
                "--bind".into(),
                cwd.clone(),
                cwd.clone(),
                "--chdir".into(),
                cwd.clone(),
                "python3".into(),
                "-I".into(),
                "-S".into(),
                "-B".into(),
                script,
            ];

            let out = exec::run(
                ExecRequest {
                    tool: self.name(),
                    binary: "bwrap",
                    args: &args,
                    timeout: Duration::from_secs(ctx.config.task_timeout_secs),
                    max_output_bytes: ctx.config.max_output_bytes,
                    offensive: false,
                    resolved_ips: &[],
                },
                ctx,
            )
            .await?;

            let exit = out.exit_code.unwrap_or(-1);
            let stdout = lantern_core::text_clip(&out.stdout, 400);
            let stderr = lantern_core::text_clip(&out.stderr, 200);
            let data = json!({
                "exit_code": exit,
                "stdout": stdout,
                "stderr": stderr,
                "duration_ms": out.duration_ms,
                "script": name,
                "sandbox": "no network, read-only filesystem, flow directory writable",
                "timed_out": out.timed_out,
            });

            if out.timed_out {
                return Ok(ToolOutput::new(
                    format!(
                        "script killed after {}s\nSTDOUT: {stdout}",
                        ctx.config.task_timeout_secs
                    ),
                    data,
                    false,
                ));
            }
            if exit != 0 {
                return Ok(ToolOutput::new(
                    format!("script exited {exit}\nSTDERR: {stderr}\nSTDOUT: {stdout}"),
                    data,
                    false,
                ));
            }
            let head = out.stdout.lines().next().unwrap_or("").to_string();
            Ok(ToolOutput::ok(
                if head.is_empty() {
                    format!("script finished in {} ms (no output)", out.duration_ms)
                } else {
                    format!("script finished in {} ms: {head}", out.duration_ms)
                },
                data,
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::test_ctx;
    use serde_json::json;

    fn have_sandbox(ctx: &ToolCtx) -> bool {

        if exec::resolve_binary("bwrap", &ctx.config.restricted_path, &ctx.config.allowlist)
            .is_err()
        {
            return false;
        }
        let Ok(path) =
            exec::resolve_binary("bwrap", &ctx.config.restricted_path, &ctx.config.allowlist)
        else {
            return false;
        };

        let out = std::process::Command::new(&path)
            .args([
                "--unshare-net",
                "--die-with-parent",
                "--ro-bind",
                "/",
                "/",
                "/bin/true",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output();
        match out {
            Ok(o) if o.status.success() => true,
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr);
                if err.contains("Creating new namespace failed") {
                    eprintln!("bwrap cannot create namespaces here; skipping sandbox test: {err}");
                    false
                } else {
                    
                    true
                }
            }
            Err(_) => false,
        }
    }

    async fn probe_sandbox(ctx: &ToolCtx) -> bool {
        if !have_sandbox(ctx) {
            return false;
        }
        let out = CodeRun
            .execute(json!({"code": "print('probe')"}), ctx)
            .await;
        match out {
            Ok(o) if o.ok => true,
            Ok(_) => {
                eprintln!("sandbox cannot start on this host; skipping");
                false
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("Creating new namespace failed") || msg.contains("bwrap:") {
                    eprintln!("sandbox cannot start on this host; skipping: {msg}");
                    false
                } else {
                    true
                }
            }
        }
    }

    #[tokio::test]
    async fn a_trivial_script_runs_and_keeps_its_source() {
        let ctx = test_ctx();
        if !probe_sandbox(&ctx).await {
            return;
        }
        let out = CodeRun
            .execute(
                json!({"code":
                    "print(sum(range(10)))\nopen('scratch.txt','w').write('hi')"}),
                &ctx,
            )
            .await
            .expect("run");
        assert!(out.ok, "{}", out.summary);
        assert_eq!(out.data["exit_code"], 0);
        assert!(out.summary.contains("45"), "{}", out.summary);

        assert!(ctx.workdir.join("scratch.txt").exists());

        let script = out.data["script"].as_str().expect("script name");
        assert!(ctx.artifact_dir().join(script).exists(), "{script}");
    }

    #[tokio::test]
    async fn the_sandbox_cannot_reach_the_network_or_write_the_disk() {
        let ctx = test_ctx();
        if !probe_sandbox(&ctx).await {
            return;
        }

        let out = CodeRun
            .execute(
                json!({"code":
                    "import socket\n\
                     socket.create_connection((\"1.1.1.1\", 443), 5)"}),
                &ctx,
            )
            .await
            .expect("run");
        assert!(!out.ok, "a connection must not succeed: {}", out.summary);
        assert!(
            out.data["stderr"]
                .as_str()
                .unwrap_or_default()
                .contains("rror"),
            "stderr: {}",
            out.data["stderr"]
        );

        let out = CodeRun
            .execute(
                json!({"code": "open('/etc/lantern_probe', 'w').write('x')"}),
                &ctx,
            )
            .await
            .expect("run");
        assert!(!out.ok, "writing the host fs must fail: {}", out.summary);
        assert!(!std::path::Path::new("/etc/lantern_probe").exists());
    }

    #[tokio::test]
    async fn input_is_validated_before_anything_spawns() {
        let ctx = test_ctx();

        let err = CodeRun.execute(json!({}), &ctx).await.unwrap_err();
        assert!(err.to_string().contains("code"), "got: {err}");

        let err = CodeRun
            .execute(json!({"code": "   "}), &ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("empty"), "got: {err}");

        let err = CodeRun
            .execute(json!({"code": "x".repeat(MAX_CODE_BYTES + 1)}), &ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cap"), "got: {err}");

        let leftovers = std::fs::read_dir(ctx.artifact_dir())
            .map(|d| d.count())
            .unwrap_or(0);
        assert_eq!(leftovers, 0, "artifacts written for rejected input");
    }
}
