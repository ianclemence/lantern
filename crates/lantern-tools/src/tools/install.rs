

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::json;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub struct InstallSpec {
    
    pub binary: &'static str,
    
    pub what: &'static str,
    pub how: InstallHow,
}

#[derive(Debug, Clone, Copy)]
pub enum InstallHow {
    
    Apt(&'static str),
    
    Pip(&'static str),
    
    GithubRelease {
        repo: &'static str,
        asset: &'static str,
        member: &'static str,
    },
}

pub fn specs() -> &'static [InstallSpec] {
    &[
        InstallSpec { binary: "wafw00f", what: "pip: wafw00f (fingerprints WAFs)", how: InstallHow::Pip("wafw00f") },
        InstallSpec { binary: "sslscan", what: "apt: sslscan (TLS configuration scan)", how: InstallHow::Apt("sslscan") },
        InstallSpec { binary: "dnsrecon", what: "apt: dnsrecon (DNS enumeration)", how: InstallHow::Apt("dnsrecon") },
        InstallSpec { binary: "wfuzz", what: "apt: wfuzz (web fuzzing)", how: InstallHow::Apt("wfuzz") },
        InstallSpec { binary: "dirsearch", what: "apt: dirsearch (web path discovery)", how: InstallHow::Apt("dirsearch") },
        InstallSpec { binary: "yara", what: "apt: yara (offline YARA scanning)", how: InstallHow::Apt("yara") },
        InstallSpec { binary: "bulk_extractor", what: "apt: bulk-extractor (disk image extraction)", how: InstallHow::Apt("bulk-extractor") },
        InstallSpec { binary: "subfinder", what: "github release: subfinder (passive subdomain enumeration)", how: InstallHow::GithubRelease { repo: "projectdiscovery/subfinder", asset: "linux", member: "subfinder" } },
        InstallSpec { binary: "gitleaks", what: "github release: gitleaks (offline secret scan)", how: InstallHow::GithubRelease { repo: "gitleaks/gitleaks", asset: "linux", member: "gitleaks" } },
        InstallSpec { binary: "trufflehog", what: "github release: trufflehog (offline secret scan)", how: InstallHow::GithubRelease { repo: "trufflesecurity/trufflehog", asset: "linux", member: "trufflehog" } },
        InstallSpec { binary: "knockpy", what: "pip: knock-subdomains (subdomain enumeration)", how: InstallHow::Pip("knock-subdomains") },
        InstallSpec { binary: "waybackpack", what: "pip: waybackpack (Wayback Machine listing)", how: InstallHow::Pip("waybackpack") },
        InstallSpec { binary: "vol", what: "pip: volatility3 (offline memory analysis)", how: InstallHow::Pip("volatility3") },
        InstallSpec { binary: "ssh-audit", what: "pip: ssh-audit (SSH configuration audit)", how: InstallHow::Pip("ssh-audit") },
        InstallSpec { binary: "dnstwist", what: "pip: dnstwist (domain lookalike lookup)", how: InstallHow::Pip("dnstwist") },
        InstallSpec { binary: "smbmap", what: "pip: smbmap (SMB share enumeration)", how: InstallHow::Pip("smbmap") },

        InstallSpec { binary: "hashid", what: "pip: hashid (offline hash-type identification)", how: InstallHow::Pip("hashid") },
        InstallSpec { binary: "xortool", what: "pip: xortool (offline XOR key analysis)", how: InstallHow::Pip("xortool") },
        InstallSpec { binary: "ssdeep", what: "apt: ssdeep (offline fuzzy hashing)", how: InstallHow::Apt("ssdeep") },
        InstallSpec { binary: "tcpflow", what: "apt: tcpflow (offline pcap flow extraction)", how: InstallHow::Apt("tcpflow") },
    ]
}

pub fn spec_for(binary: &str) -> Option<&'static InstallSpec> {
    specs().iter().find(|s| s.binary == binary)
}

fn proposal_id(flow_id: Option<&str>, binary: &str) -> String {
    let flow = flow_id.unwrap_or("adhoc");
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in flow.bytes().chain(b"/".iter().copied()).chain(binary.bytes()) {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{flow}-{binary}-{hash:016x}")
}

pub struct ToolInstall;

impl Tool for ToolInstall {
    fn name(&self) -> &'static str {
        "tool_install"
    }

    fn description(&self) -> &'static str {
        "Propose and (after operator confirmation) install one missing allowlisted host tool \
         in this flow, then verify it is usable. Two-phase: `action` defaults to `propose` \
         (returns a proposal_id and the exact plan; installs nothing); call again with \
         `action: \"install\"` and that proposal_id. Requires --interactive; without an \
         explicit yes from the operator nothing is installed. Only the binaries in the \
         closed enum are installable, and only if the operator allowlisted them. Never use \
         for a tool that is already installed or not in the enum; report the gap instead."
    }

    fn parameters(&self) -> serde_json::Value {
        let names: Vec<&str> = specs().iter().map(|s| s.binary).collect();
        json!({
            "type": "object",
            "properties": {
                "binary": {"type": "string", "enum": names, "description": "exact allowlisted binary name to install"},
                "action": {"type": "string", "enum": ["propose", "install"], "description": "propose (default): show the plan and get a proposal_id. install: run the plan after operator confirmation."},
                "proposal_id": {"type": "string", "description": "required for action=install, copied from the propose result"}
            },
            "required": ["binary"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let binary = super::str_field(&input, "binary")?;
            let Some(spec) = spec_for(&binary) else {
                let known: Vec<&str> = specs().iter().map(|s| s.binary).collect();
                anyhow::bail!(
                    "binary `{binary}` is not in the closed tool_install enum; \
                     installable: {known:?}. For anything else report the gap as a limitation \
                     or ask the operator to run `lantern setup` after allowlisting it"
                );
            };
            let action = super::opt_str_field(&input, "action").unwrap_or_else(|| "propose".into());
            if action != "propose" && action != "install" {
                anyhow::bail!("action must be `propose` or `install` (got `{action}`)");
            }

            if !ctx.config.allowlist.iter().any(|a| a == &binary) {
                anyhow::bail!(
                    "`{binary}` is not on the operator allowlist; add it to LANTERN_ALLOWLIST \
                     and re-run - enabling a tool is the operator's decision, not the model's"
                );
            }

            if !ctx.interactive {
                anyhow::bail!(
                    "tool installation requires operator confirmation: re-run with \
                     --interactive (or install ahead of time with `lantern setup`)"
                );
            }

            if crate::exec::resolve_binary(&binary, &ctx.config.restricted_path, &ctx.config.allowlist).is_ok() {
                return Ok(ToolOutput::ok(
                    format!("{binary} is already installed and resolvable - nothing to install"),
                    json!({"binary": binary, "already_installed": true}),
                ));
            }

            let pid = proposal_id(ctx.flow_id.as_deref(), &binary);
            if action == "propose" {
                let plan = describe(spec);
                return Ok(ToolOutput::ok(
                    format!(
                        "proposal for {binary}: {plan}. Nothing was installed. \
                         To proceed, ask the operator to confirm, then call tool_install \
                         with action=install and proposal_id={pid}"
                    ),
                    json!({
                        "binary": binary,
                        "proposal_id": pid,
                        "plan": plan,
                        "stage": "proposed",
                        "installed": false,
                    }),
                ));
            }

            let given = super::opt_str_field(&input, "proposal_id")
                .ok_or_else(|| anyhow::anyhow!(
                    "action=install requires proposal_id (from the propose call): {pid}"
                ))?;
            if given != pid {
                anyhow::bail!(
                    "proposal_id `{given}` does not match this flow/binary (`{pid}`); \
                     call action=propose again for `{binary}`"
                );
            }

            let plan = describe(spec);
            let question = format!(
                "Install `{binary}` now? Plan: {plan}. This widens what Lantern can run on \
                 this host. Reply yes or no."
            );
            let answer = ask_yes_no(ctx, &question).await?;
            if !answer {
                return Ok(ToolOutput::new(
                    format!("operator declined installation of {binary} - nothing installed"),
                    json!({"binary": binary, "stage": "declined", "installed": false}),
                    false,
                ));
            }

            ctx.provisioning
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let result = install(spec, ctx).await;
            ctx.provisioning
                .store(false, std::sync::atomic::Ordering::SeqCst);
            let installed = crate::exec::resolve_binary(
                &binary,
                &ctx.config.restricted_path,
                &ctx.config.allowlist,
            )
            .is_ok();

            match result {
                Ok(()) if installed => {
                    ctx.note_installed(&binary);
                    Ok(ToolOutput::ok(
                        format!("{binary} installed and verified on the restricted PATH"),
                        json!({
                            "binary": binary,
                            "stage": "installed",
                            "installed": true,
                            "verified": true,
                        }),
                    ))
                }
                Ok(()) => Ok(ToolOutput::failed(format!(
                    "{binary}: install step finished but the binary still does not resolve \
                     on the restricted PATH - check the installer output in the trace"
                ))),
                Err(e) => Ok(ToolOutput::failed(format!(
                    "{binary}: install failed: {e:#} - nothing was changed for the agent; \
                     record the limitation or continue without it"
                ))),
            }
        })
    }
}

fn describe(spec: &InstallSpec) -> &'static str {
    match spec.how {
        InstallHow::Apt(pkg) => match pkg {
            "wafw00f" => "pip3 install --user wafw00f",
            "sslscan" => "sudo -n apt-get install -y --no-install-recommends sslscan",
            "dnsrecon" => "sudo -n apt-get install -y --no-install-recommends dnsrecon",
            "wfuzz" => "sudo -n apt-get install -y --no-install-recommends wfuzz",
            "dirsearch" => "sudo -n apt-get install -y --no-install-recommends dirsearch",
            "yara" => "sudo -n apt-get install -y --no-install-recommends yara",
            "bulk-extractor" => "sudo -n apt-get install -y --no-install-recommends bulk-extractor",
            _ => "sudo -n apt-get install -y --no-install-recommends <package>",
        },
        InstallHow::Pip(pkg) => match pkg {
            "wafw00f" => "pip3 install --user wafw00f",
            "knock-subdomains" => "pip3 install --user knock-subdomains",
            "waybackpack" => "pip3 install --user waybackpack",
            "volatility3" => "pip3 install --user volatility3",
            _ => "pip3 install --user <package>",
        },
        InstallHow::GithubRelease { repo, .. } => match repo {
            "projectdiscovery/subfinder" => "download subfinder release zip from GitHub into the tools bin",
            "gitleaks/gitleaks" => "download gitleaks release zip from GitHub into the tools bin",
            "trufflesecurity/trufflehog" => "download trufflehog release zip from GitHub into the tools bin",
            _ => "download release asset from GitHub",
        },
    }
}

async fn ask_yes_no(ctx: &ToolCtx, question: &str) -> anyhow::Result<bool> {
    if !ctx.interactive {
        anyhow::bail!("operator prompts are disabled; re-run with --interactive");
    }
    if let Some(answer) = std::env::var("LANTERN_OPERATOR_ANSWER")
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
    {
        return Ok(matches!(answer.as_str(), "yes" | "y" | "ok" | "install"));
    }
    println!("\n? {question}");
    println!("  yes) install it\n  no) skip installation");
    let waited = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::task::spawn_blocking(|| {
            let mut line = String::new();
            match std::io::stdin().read_line(&mut line) {
                Ok(_) => line.trim().to_ascii_lowercase(),
                Err(_) => String::new(),
            }
        }),
    )
    .await;
    let answer = match waited {
        Ok(Ok(line)) => line,
        _ => String::new(),
    };
    Ok(matches!(answer.as_str(), "yes" | "y" | "ok" | "install"))
}

async fn run(argv_binary: &str, args: &[String], timeout: Duration, ctx: &ToolCtx) -> anyhow::Result<crate::exec::ExecOutcome> {
    let out = crate::exec::run(
        crate::exec::ExecRequest {
            tool: "tool_install",
            binary: argv_binary,
            args,
            timeout,
            max_output_bytes: ctx.config.max_output_bytes,
            offensive: false,
            resolved_ips: &[],
        },
        ctx,
    )
    .await?;
    if !out.success() {
        anyhow::bail!(
            "{argv_binary} failed (exit {:?}): {}",
            out.exit_code,
            out.combined(1_200)
        );
    }
    Ok(out)
}

async fn install(spec: &InstallSpec, ctx: &ToolCtx) -> anyhow::Result<()> {
    match spec.how {
        InstallHow::Apt(pkg) => {

            run(
                "sudo",
                &[
                    "-n".into(),
                    "apt-get".into(),
                    "install".into(),
                    "-y".into(),
                    "--no-install-recommends".into(),
                    "-o".into(),
                    "Dpkg::Options::=--force-confold".into(),
                    pkg.into(),
                ],
                Duration::from_secs(900),
                ctx,
            )
            .await
            .map(|_| ())
        }
        InstallHow::Pip(pkg) => {
            run(
                "pip3",
                &["install".into(), "--user".into(), "--quiet".into(), pkg.into()],
                Duration::from_secs(600),
                ctx,
            )
            .await
            .map(|_| ())
        }
        InstallHow::GithubRelease { repo, asset, member } => {
            install_github_release(repo, asset, member, ctx).await
        }
    }
}

async fn install_github_release(
    repo: &str,
    asset: &str,
    member: &str,
    ctx: &ToolCtx,
) -> anyhow::Result<()> {
    let arch = std::env::consts::ARCH;
    let want_arch = match arch {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        _ => anyhow::bail!("no release build for architecture `{arch}`"),
    };
    let api = format!("https://api.github.com/repos/{repo}/releases/latest");
    let meta: serde_json::Value =
        serde_json::from_slice(&crate::fetch::get(&api, 4 * 1024 * 1024).await?)
            .map_err(|e| anyhow::anyhow!("parsing release metadata for {repo}: {e}"))?;
    let url = meta
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|assets| {
            assets.iter().find_map(|a| {
                let name = a.get("name").and_then(|v| v.as_str())?;
                if name.contains(asset) && name.contains(want_arch) && name.ends_with(".zip") {
                    a.get("browser_download_url").and_then(|v| v.as_str()).map(str::to_string)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| anyhow::anyhow!("no Linux {want_arch} zip asset in {repo} latest release"))?;
    let zip_bytes = crate::fetch::get(&url, 256 * 1024 * 1024).await?;
    let dest = ctx.config.tools_dir.join("bin").join(member);
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    extract_zip_member(&zip_bytes, member, &dest)?;
    Ok(())
}

fn extract_zip_member(zip_bytes: &[u8], member: &str, dest: &PathBuf) -> anyhow::Result<()> {
    use std::io::Read;
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes))
        .map_err(|e| anyhow::anyhow!("opening release archive: {e}"))?;
    let mut file = archive
        .by_name(member)
        .map_err(|_| anyhow::anyhow!("archive member `{member}` not found"))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    drop(file);
    std::fs::write(dest, &buf)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_closed_enum_is_complete_and_unique() {
        let names: Vec<&str> = specs().iter().map(|s| s.binary).collect();
        let mut sorted = names.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(names.len(), sorted.len(), "duplicate install spec");
        for required in ["wafw00f", "sslscan", "dnsrecon", "wfuzz", "subfinder", "yara", "gitleaks", "trufflehog", "knockpy", "waybackpack", "vol"] {
            assert!(names.contains(&required), "missing install spec for {required}");
        }
        
        assert!(spec_for("rm").is_none());
        assert!(spec_for("/bin/sh").is_none());
    }

    #[test]
    fn proposal_id_is_stable_per_flow_and_binary() {
        let a = proposal_id(Some("flw_1"), "yara");
        assert_eq!(a, proposal_id(Some("flw_1"), "yara"));
        assert_ne!(a, proposal_id(Some("flw_2"), "yara"));
        assert_ne!(a, proposal_id(Some("flw_1"), "wfuzz"));
    }
}
