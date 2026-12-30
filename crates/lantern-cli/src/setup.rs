use anyhow::{Context as _, bail};
use lantern_core::budget::{Budget, dir_size};
use lantern_core::config::Config;
use lantern_core::scope::Scope;
use lantern_core::storage::Db;
use lantern_tools::ctx::ToolCtx;
use lantern_tools::exec::{self, ExecRequest};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const PACKAGES: &[(&str, &str)] = &[
    ("nmap", "nmap"),
    ("sqlmap", "sqlmap"),
    ("nikto", "nikto"),
    ("hydra", "hydra"),
    ("tcpdump", "tcpdump"),
    ("bwrap", "bubblewrap"),
    ("gobuster", "gobuster"),
    ("amass", "amass"),
];

const BUILD_PACKAGES: &[&str] = &["build-essential", "libssl-dev", "zlib1g-dev", "git"];

const PROVISION_TOOLS: &[&str] = &[
    "git",
    "gcc",
    "make",
    "configure",
    "sudo",
    "apt-get",
    "gpg",
    "dpkg",
    "pip3",
];

const AD_TOOL_BINS: &[&str] = &[
    "GetUserSPNs.py",
    "GetNPUsers.py",
    "crackmapexec",
    "bloodhound-python",
];
const AD_PIP_PACKAGES: &[&str] = &["impacket", "crackmapexec", "bloodhound"];

const K8S_TOOL_BINS: &[&str] = &["kube-hunter"];
const K8S_PIP_PACKAGES: &[&str] = &["kube-hunter"];

const PROFILE_PACKAGES: &[(&str, &str)] = &[
    ("sslscan", "sslscan"),
    ("dnsrecon", "dnsrecon"),
    ("wfuzz", "wfuzz"),
    ("dirsearch", "dirsearch"),
    ("yara", "yara"),
    ("bulk_extractor", "bulk-extractor"),
    ("ssdeep", "ssdeep"),
    ("tcpflow", "tcpflow"),
];

const PROFILE_PIP_PACKAGES: &[(&str, &str)] = &[
    ("wafw00f", "wafw00f"),
    ("knockpy", "knock-subdomains"),
    ("waybackpack", "waybackpack"),
    ("vol", "volatility3"),
    ("ssh-audit", "ssh-audit"),
    ("dnstwist", "dnstwist"),
    ("smbmap", "smbmap"),
    ("hashid", "hashid"),
    ("xortool", "xortool"),
];
const PROFILE_MANUAL_HINTS: &[(&str, &str)] = &[
    (
        "subfinder",
        "install the release binary from \
         https://github.com/projectdiscovery/subfinder/releases into the tools dir, \
         or `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest`",
    ),
    (
        "gitleaks",
        "install the release binary from          https://github.com/gitleaks/gitleaks/releases into the tools dir",
    ),
    (
        "commix",
        "clone https://github.com/commixproject/commix and put its commix.py          entry point on PATH as `commix` (all deps bundled upstream)",
    ),
    (
        "trufflehog",
        "install the release binary from          https://github.com/trufflesecurity/trufflehog/releases into the tools dir",
    ),
    (
        "git-dumper.sh",
        "clone https://github.com/internetwache/GitTools and put git-dumper.sh          on PATH (needs bash, curl, git)",
    ),
    (
        "photon",
        "clone https://github.com/s0md3v/Photon, `pip install -r requirements.txt`          in it, and put photon.py on PATH as `photon`",
    ),
    (
        "GitHack.py",
        "clone https://github.com/lijiejie/GitHack and put GitHack.py on PATH          (it is invoked directly by path/name under the restricted PATH)",
    ),
    (
        "dcode",
        "clone https://github.com/UltimateHackers/Decodify, run `make install`          in it (puts dcode on PATH)",
    ),
    (
        "truehunter.py",
        "clone https://github.com/adoreste/truehunter, `pip3 install -r requirements.txt`          in it, and put truehunter.py on PATH",
    ),
    (
        "metame",
        "install radare2 then `r2pm -i metame` (puts metame on PATH via r2pm -r)",
    ),
    (
        "untwister",
        "clone https://github.com/altf4/untwister and build it (python setup.py build;          put the untwister entry point on PATH)",
    ),
    (
        "jadx",
        "install the release zip from https://github.com/skylot/jadx/releases          (needs Java 11+) and put its bin/jadx script on PATH",
    ),
    (
        "tplmap",
        "clone https://github.com/epinna/tplmap and put tplmap.py on PATH as `tplmap`",
    ),
    (
        "rip-git.pl",
        "clone https://github.com/kost/dvcs-ripper and put rip-git.pl/rip-svn.pl/rip-hg.pl/rip-bzr.pl on PATH (needs perl + LWP/IO::Socket::SSL)",
    ),
    (
        "svn-extractor",
        "download svn_extractor.py from https://github.com/anantshri/svn-extractor and put it on PATH as `svn-extractor`",
    ),
    (
        "checksec",
        "clone https://github.com/slimm609/checksec.sh and put checksec on PATH as `checksec`",
    ),
    (
        "habu",
        "install with `pip3 install --upgrade git+https://github.com/fportantier/habu.git` (the catalogue URL portantier/habu redirects here)",
    ),
    (
        "drupwn",
        "clone https://github.com/immunIT/drupwn, `pip3 install -r requirements.txt`, and put the drupwn entry point on PATH",
    ),
    (
        "droopescan",
        "install with `pip3 install --user droopescan` (provides the `droopescan` command)",
    ),
    (
        "patator",
        "clone https://github.com/lanjelot/patator and put patator.py on PATH as `patator`",
    ),
    (
        "parameth",
        "clone https://github.com/mak-/parameth, run `pip install -r requirements.txt` in it, and put parameth.py on PATH as `parameth`",
    ),
];

const JOHN_REPO: &str = "https://github.com/openwall/john.git";
const TEMPLATES_REPO: &str = "https://github.com/projectdiscovery/nuclei-templates.git";
const TESTSSL_REPO: &str = "https://github.com/drwetter/testssl.sh.git";
const MSF_KEY_URL: &str = "https://apt.metasploit.com/metasploit-framework.gpg.key";
const MSF_RING: &str = "/usr/share/keyrings/metasploit-framework.gpg";
const MSF_SOURCES_PATH: &str = "/etc/apt/sources.list.d/metasploit-framework.sources";

pub(crate) fn ok(msg: &str) {
    println!("  [ok]      {msg}");
}
pub(crate) fn installing(msg: &str) {
    println!("  [install] {msg}");
}
pub(crate) fn skipped(msg: &str) {
    println!("  [skip]    {msg}");
}
pub(crate) fn warn(msg: &str) {
    println!("  [warn]    {msg}");
}

pub async fn run(config: Config) -> anyhow::Result<()> {
    let tools_dir = config.tools_dir.clone();
    let user_allowlist = config.allowlist.clone();
    let templates = config.nuclei_templates.clone();

    std::fs::create_dir_all(tools_dir.join("bin")).ok();
    std::fs::create_dir_all(tools_dir.join("share")).ok();

    let sudo = have_sudo();
    let apt = has_bin("apt-get");

    println!("lantern setup\n");
    println!("  tools dir : {}", tools_dir.display());
    println!(
        "  sudo      : {}",
        if sudo {
            "available (system packages can be installed)"
        } else {
            "not usable - system packages will be reported, not installed"
        }
    );
    println!("  templates : {}", templates.display());
    if config.offline {
        println!("  mode      : offline - network steps are skipped");
    }
    println!();

    let wizard = crate::wizard::run(&config).await?;

    let mut config = config;
    config.child_cpu_secs = 1800;
    config.child_as_bytes = 4 << 30;
    config.max_output_bytes = 64 << 20;
    for extra in PROVISION_TOOLS {
        if !config.allowlist.iter().any(|a| a == extra) {
            config.allowlist.push((*extra).to_string());
        }
    }

    let mut path = config.restricted_path.clone();
    for dir in [
        tools_dir.join("bin"),
        tools_dir.join("john"),
        tools_dir.join(".build/john/src"),
    ] {
        path.push(':');
        path.push_str(&dir.display().to_string());
    }
    config.restricted_path = path;

    let db = Db::open(&config.paths.db())?;
    let budget = Budget::new(config.data_cap_bytes, dir_size(&config.paths.root));
    let scope = Scope::parse("0.0.0.0/0, ::0/0")?;
    let mut ctx = ToolCtx::new(
        Arc::new(config.clone()),
        Arc::new(db),
        Arc::new(budget),
        Arc::new(scope),
        None,
        true,
    )?;

    let wanted: Vec<(&str, &str)> = PACKAGES
        .iter()
        .filter(|(bin, _)| resolve(&config, bin).is_err())
        .copied()
        .collect();
    if wanted.is_empty() {
        ok("system packages: all present");
    } else if !apt {
        for (bin, pkg) in &wanted {
            warn(&format!(
                "{bin}: not found and no apt-get here - install `{pkg}` with your package manager"
            ));
        }
    } else if !sudo {
        for (bin, pkg) in &wanted {
            warn(&format!(
                "{bin}: missing and sudo is not usable - install `{pkg}`"
            ));
        }
    } else {
        let pkgs: Vec<String> = wanted.iter().map(|(_, p)| (*p).to_string()).collect();
        installing(&format!("apt-get install {}", pkgs.join(" ")));
        apt_install(&mut ctx, &pkgs).await?;
    }

    {
        let wanted: Vec<(&str, &str)> = PROFILE_PACKAGES
            .iter()
            .filter(|(bin, _)| {
                config.allowlist.iter().any(|a| a == bin) && resolve(&config, bin).is_err()
            })
            .copied()
            .collect();
        if !wanted.is_empty() {
            if apt && sudo && !config.offline {
                let pkgs: Vec<String> = wanted.iter().map(|(_, p)| (*p).to_string()).collect();
                installing(&format!(
                    "apt-get install {} (opt-in profile tools)",
                    pkgs.join(" ")
                ));

                if let Err(e) = apt_install(&mut ctx, &pkgs).await {
                    warn(&format!("opt-in profile packages failed: {e}"));
                }
            } else {
                for (bin, pkg) in &wanted {
                    warn(&format!(
                        "{bin}: opt-in profile tool missing - install `{pkg}` \
                         (apt-get / no sudo / offline handled above)"
                    ));
                }
            }
        }

        let pip_wanted: Vec<(&str, &str)> = PROFILE_PIP_PACKAGES
            .iter()
            .filter(|(bin, _)| {
                config.allowlist.iter().any(|a| a == bin) && resolve(&config, bin).is_err()
            })
            .copied()
            .collect();
        if !pip_wanted.is_empty() {
            if config.offline {
                skipped(&format!(
                    "profile pip tools: offline mode, not installed ({})",
                    pip_wanted
                        .iter()
                        .map(|(b, _)| *b)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            } else if resolve(&config, "pip3").is_err() {
                warn(&format!(
                    "profile pip tools: pip3 unavailable - install manually: {}",
                    pip_wanted
                        .iter()
                        .map(|(_, p)| *p)
                        .collect::<Vec<_>>()
                        .join(" ")
                ));
            } else {
                let pkgs: Vec<String> = pip_wanted.iter().map(|(_, p)| (*p).to_string()).collect();
                installing(&format!(
                    "profile pip tools (pip3 install --user {})",
                    pkgs.join(" ")
                ));
                let mut args = vec![
                    "install".to_string(),
                    "--user".to_string(),
                    "--quiet".to_string(),
                ];
                args.extend(pkgs.iter().cloned());
                match run_cmd(
                    &mut ctx,
                    "setup",
                    "pip3",
                    &args,
                    Duration::from_secs(600),
                    None,
                )
                .await
                {
                    Ok(_) => {
                        for (bin, _) in &pip_wanted {
                            if resolve(&config, bin).is_ok() {
                                ok(&format!("{bin} installed"));
                            } else {
                                warn(&format!(
                                    "{bin}: still missing after pip install \
                                     (check ~/.local/bin is in the restricted PATH)"
                                ));
                            }
                        }
                    }
                    Err(e) => warn(&format!("profile pip install failed: {e}")),
                }
            }
        }
        for (bin, hint) in PROFILE_MANUAL_HINTS {
            if config.allowlist.iter().any(|a| a == bin) && resolve(&config, bin).is_err() {
                skipped(&format!(
                    "{bin}: opt-in profile tool not installed - {hint}"
                ));
            }
        }
    }

    let need_john = resolve(&config, "john").is_err() || !is_john_jumbo(&mut ctx, &config).await;

    let need_templates = !templates.join("http/cves").is_dir();
    if need_john || need_templates {
        let missing_build: Vec<&str> = BUILD_PACKAGES
            .iter()
            .copied()
            .filter(|p| build_package_missing(*p))
            .collect();
        if !missing_build.is_empty() {
            if apt && sudo {
                installing(&format!(
                    "apt-get install {} (build toolchain)",
                    missing_build.join(" ")
                ));
                apt_install(
                    &mut ctx,
                    &missing_build
                        .iter()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>(),
                )
                .await?;
            } else {
                for p in &missing_build {
                    warn(&format!(
                        "`{p}` is missing and cannot be installed automatically"
                    ));
                }
            }
        }
    }

    if need_john {
        if config.offline {
            skipped("john: offline mode, not built");
        } else {
            installing("john (jumbo, built from source into the tools dir)");
            build_john(&mut ctx, &config).await?;
            ok("john");
        }
    } else {
        ok("john (jumbo formats available)");
    }

    if resolve(&config, "nuclei").is_ok() {
        ok("nuclei");
    } else if config.offline {
        skipped("nuclei: offline mode, not downloaded");
    } else {
        installing("nuclei (release binary into the tools dir)");
        install_nuclei(&tools_dir).await?;
        ok("nuclei");
    }

    if !need_templates {
        ok(&format!("templates: {}", templates.display()));
    } else if config.offline {
        skipped("nuclei templates: offline mode, not cloned");
    } else if resolve(&config, "git").is_err() {
        warn("git is unavailable - cannot fetch the nuclei template set");
    } else {
        installing("nuclei templates (cves subset, sparse clone)");
        clone_templates(&mut ctx, &templates).await?;
        ok(&format!(
            "templates: {} yaml file(s)",
            count_yaml(&templates)
        ));
    }

    if resolve(&config, "testssl.sh").is_ok() {
        ok("testssl.sh");
    } else if config.offline {
        skipped("testssl.sh: offline mode, not cloned");
    } else if resolve(&config, "git").is_err() {
        warn("git is unavailable - cannot fetch testssl.sh");
    } else {
        installing("testssl.sh (shallow clone into the tools dir)");
        let dest = tools_dir.join("testssl.sh");
        install_testssl(&mut ctx, &dest).await?;
        ok("testssl.sh");
    }

    if resolve(&config, "msfconsole").is_ok() {
        ok("msfconsole");
    } else if config.offline {
        skipped("msfconsole: offline mode, not installed");
    } else {
        installing("metasploit-framework (signing key, signed repository, ~754 MB)");
        install_metasploit(&mut ctx, &config, sudo, apt).await?;
    }

    let ad_missing: Vec<&str> = AD_TOOL_BINS
        .iter()
        .copied()
        .filter(|b| resolve(&config, b).is_err())
        .collect();
    if ad_missing.is_empty() {
        ok("AD tooling (impacket, crackmapexec, bloodhound-python)");
    } else if config.offline {
        skipped(&format!(
            "AD tooling: offline mode, not installed ({})",
            ad_missing.join(", ")
        ));
    } else if resolve(&config, "pip3").is_err() {
        warn(&format!(
            "AD tooling: pip3 unavailable - install manually with pip: {}",
            AD_PIP_PACKAGES.join(" ")
        ));
    } else {
        installing(&format!(
            "AD tooling (pip3 install --user {})",
            AD_PIP_PACKAGES.join(" ")
        ));
        let mut args = vec![
            "install".to_string(),
            "--user".to_string(),
            "--quiet".to_string(),
        ];
        args.extend(AD_PIP_PACKAGES.iter().map(|s| s.to_string()));
        match run_cmd(
            &mut ctx,
            "setup",
            "pip3",
            &args,
            Duration::from_secs(600),
            None,
        )
        .await
        {
            Ok(_) => {
                let still_missing: Vec<&str> = AD_TOOL_BINS
                    .iter()
                    .copied()
                    .filter(|b| resolve(&config, b).is_err())
                    .collect();
                if still_missing.is_empty() {
                    ok("AD tooling installed");
                } else {
                    warn(&format!(
                        "AD tooling: still missing after pip install: {}",
                        still_missing.join(", ")
                    ));
                }
            }
            Err(e) => warn(&format!("AD tooling: pip install failed: {e:#}")),
        }
    }

    let k8s_missing: Vec<&str> = K8S_TOOL_BINS
        .iter()
        .copied()
        .filter(|b| resolve(&config, b).is_err())
        .collect();
    if k8s_missing.is_empty() {
        ok("kube-hunter");
    } else if config.offline {
        skipped("kube-hunter: offline mode, not installed");
    } else if resolve(&config, "pip3").is_err() {
        warn(&format!(
            "kube-hunter: pip3 unavailable - install manually: pip install {}",
            K8S_PIP_PACKAGES.join(" ")
        ));
    } else {
        installing(&format!(
            "kube-hunter (pip3 install --user {})",
            K8S_PIP_PACKAGES.join(" ")
        ));
        let mut args = vec![
            "install".to_string(),
            "--user".to_string(),
            "--quiet".to_string(),
        ];
        args.extend(K8S_PIP_PACKAGES.iter().map(|s| s.to_string()));
        match run_cmd(
            &mut ctx,
            "setup",
            "pip3",
            &args,
            Duration::from_secs(600),
            None,
        )
        .await
        {
            Ok(_) if resolve(&config, "kube-hunter").is_ok() => ok("kube-hunter installed"),
            Ok(_) => warn("kube-hunter: still missing after pip install"),
            Err(e) => warn(&format!("kube-hunter: pip install failed: {e:#}")),
        }
    }

    println!("\n  result:");
    let mut missing = Vec::new();
    for bin in &user_allowlist {
        match resolve(&config, bin) {
            Ok(p) => println!("    {bin:<11} ok       {}", p.display()),
            Err(_) => {
                println!("    {bin:<11} MISSING");
                missing.push(bin.clone());
            }
        }
    }

    if let Some(out) = &wizard {
        println!(
            "\n  model     : {} / {} @ {}{}",
            out.provider,
            out.model,
            out.base_url,
            if out.key_saved {
                " - key saved (mode 0600)"
            } else {
                ""
            }
        );
    }

    if missing.is_empty() {
        println!("\n  every allowlisted tool is ready - run `lantern doctor` to verify.");
    } else {
        println!(
            "\n  still missing: {} - see the warnings above, then re-run `lantern setup`.",
            missing.join(", ")
        );
    }

    println!();
    install_on_path();
    Ok(())
}

fn install_on_path() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(name) = exe.file_name() else {
        return;
    };
    let Ok(home) = std::env::var("HOME") else {
        return;
    };
    if home.is_empty() {
        return;
    }
    let bin = PathBuf::from(home).join(".local/bin");
    let link = bin.join(name);

    if link == exe {
        report(&bin, &link);
        return;
    }

    if let Ok(md) = std::fs::symlink_metadata(&link) {
        if !md.file_type().is_symlink() {
            warn(&format!(
                "{} exists and is not a link to this build - leaving it alone; \
                 remove it and re-run `lantern setup` to install {}",
                link.display(),
                exe.display()
            ));
            return;
        }
    }

    match install_link(&bin, &link, &exe) {
        Ok(()) => report(&bin, &link),
        Err(e) => warn(&format!("could not install {}: {e:#}", link.display())),
    }
}

fn report(bin: &Path, link: &Path) {
    if path_searches(std::env::var_os("PATH").as_deref(), bin) {
        ok(&format!("on PATH: {}", link.display()));
    } else {
        warn(&format!(
            "{} is linked but not searched yet - add it once to ~/.bashrc: \
             export PATH=\"$HOME/.local/bin:$PATH\"",
            bin.display()
        ));
    }
}

fn install_link(bin: &Path, link: &Path, exe: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(bin).with_context(|| format!("creating {}", bin.display()))?;
    let name = link.file_name().unwrap_or(link.as_os_str());
    let tmp = bin.join(format!(".{}.new", name.to_string_lossy()));
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(exe, &tmp).with_context(|| format!("linking {}", link.display()))?;
    std::fs::rename(&tmp, link).with_context(|| format!("installing {}", link.display()))?;
    Ok(())
}

fn path_searches(path: Option<&std::ffi::OsStr>, dir: &Path) -> bool {
    let Some(path) = path else {
        return false;
    };
    let target = dir.to_string_lossy().trim_end_matches('/').to_string();
    std::env::split_paths(path).any(|d| d.to_string_lossy().trim_end_matches('/') == target)
}

fn resolve(config: &Config, bin: &str) -> anyhow::Result<PathBuf> {
    exec::resolve_binary(bin, &config.restricted_path, &config.allowlist)
}

fn have_sudo() -> bool {
    std::process::Command::new("sudo")
        .args(["-n", "true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn has_bin(name: &str) -> bool {
    ["/usr/local/bin", "/usr/bin", "/bin"]
        .iter()
        .any(|d| Path::new(d).join(name).is_file())
}

fn build_package_missing(pkg: &str) -> bool {
    match pkg {
        "git" | "gcc" | "make" => !has_bin(pkg),
        "libssl-dev" => !Path::new("/usr/include/openssl/ssl.h").exists(),
        "zlib1g-dev" => !Path::new("/usr/include/zlib.h").exists(),
        _ => false,
    }
}

async fn run_cmd(
    ctx: &mut ToolCtx,
    tool: &str,
    binary: &str,
    args: &[String],
    timeout: Duration,
    cwd: Option<PathBuf>,
) -> anyhow::Result<exec::ExecOutcome> {
    let out = run_raw(ctx, tool, binary, args, timeout, cwd).await?;
    if !out.success() {
        bail!(
            "{binary} failed (exit {:?}, timed out: {}): {}",
            out.exit_code,
            out.timed_out,
            out.combined(1_500)
        );
    }
    Ok(out)
}

async fn run_raw(
    ctx: &mut ToolCtx,
    tool: &str,
    binary: &str,
    args: &[String],
    timeout: Duration,
    cwd: Option<PathBuf>,
) -> anyhow::Result<exec::ExecOutcome> {
    if let Some(dir) = cwd {
        ctx.workdir = dir;
    }
    let out = exec::run(
        ExecRequest {
            tool,
            binary,
            args,
            timeout,
            max_output_bytes: ctx.config.max_output_bytes,
            offensive: false,
            resolved_ips: &[],
        },
        ctx,
    )
    .await?;
    tracing::debug!(binary, exit = ?out.exit_code, "setup command");
    Ok(out)
}

async fn apt_install(ctx: &mut ToolCtx, pkgs: &[String]) -> anyhow::Result<()> {
    let mut args = vec![
        "-n".into(),
        "apt-get".into(),
        "install".into(),
        "-y".into(),
        "--no-install-recommends".into(),
        "-o".into(),
        "Dpkg::Options::=--force-confold".into(),
    ];
    args.extend(pkgs.iter().cloned());

    run_cmd(
        ctx,
        "setup",
        "sudo",
        &args,
        Duration::from_secs(1_800),
        None,
    )
    .await?;
    Ok(())
}

async fn is_john_jumbo(ctx: &mut ToolCtx, config: &Config) -> bool {
    if resolve(config, "john").is_err() {
        return false;
    }
    let args = vec!["--list=formats".to_string()];
    match run_raw(ctx, "setup", "john", &args, Duration::from_secs(30), None).await {
        Ok(out) => out.success() && out.stdout.matches(',').count() > 100,
        Err(_) => false,
    }
}

async fn build_john(ctx: &mut ToolCtx, config: &Config) -> anyhow::Result<()> {
    if resolve(config, "git").is_err() || resolve(config, "make").is_err() {
        bail!("git/make are unavailable: install the build toolchain first");
    }
    let build = config.tools_dir.join(".build/john");
    if build.exists() {
        std::fs::remove_dir_all(&build).ok();
    }
    let build_parent = config.tools_dir.join(".build");
    std::fs::create_dir_all(&build_parent)?;

    run_cmd(
        ctx,
        "setup",
        "git",
        &[
            "clone".into(),
            "--depth".into(),
            "1".into(),
            JOHN_REPO.into(),
            build.display().to_string(),
        ],
        Duration::from_secs(600),
        None,
    )
    .await?;

    let src = build.join("src");
    let configure = src.join("configure");
    run_cmd(
        ctx,
        "setup",
        "configure",
        &["--disable-native-tests".into()],
        Duration::from_secs(600),
        Some(src.clone()),
    )
    .await
    .with_context(|| format!("running {}", configure.display()))?;

    let jobs = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    run_cmd(
        ctx,
        "setup",
        "make",
        &["-s".into(), format!("-j{jobs}")],
        Duration::from_secs(1_800),
        Some(src),
    )
    .await?;

    let run_dir = build.join("run");
    let target = config.tools_dir.join("john");
    if !run_dir.join("john").is_file() {
        bail!(
            "build finished but {} is missing",
            run_dir.join("john").display()
        );
    }
    if target.exists() {
        std::fs::remove_dir_all(&target).ok();
    }
    std::fs::rename(&run_dir, &target)
        .with_context(|| format!("moving build output to {}", target.display()))?;

    std::fs::remove_dir_all(&build).ok();
    Ok(())
}

async fn install_nuclei(tools_dir: &Path) -> anyhow::Result<()> {
    let arch = zip_arch(std::env::consts::ARCH).with_context(|| {
        format!(
            "no nuclei release build for architecture `{}`",
            std::env::consts::ARCH
        )
    })?;
    let releases =
        fetch("https://api.github.com/repos/projectdiscovery/nuclei/releases/latest").await?;
    let meta: serde_json::Value =
        serde_json::from_slice(&releases).context("parsing the release metadata")?;
    let tag = meta
        .get("tag_name")
        .and_then(|v| v.as_str())
        .context("release metadata has no tag_name")?
        .to_string();
    let version = tag.trim_start_matches('v');
    let url = format!(
        "https://github.com/projectdiscovery/nuclei/releases/download/{tag}/nuclei_{version}_linux_{arch}.zip"
    );
    tracing::info!(%url, "fetching nuclei");
    let zip = fetch(&url)
        .await
        .with_context(|| format!("downloading {url}"))?;

    let dest = tools_dir.join("bin/nuclei");
    extract_member(&zip, "nuclei", &dest)?;
    ok(&format!(
        "nuclei {} -> {} ({} bytes)",
        tag,
        dest.display(),
        std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0)
    ));
    Ok(())
}

async fn install_testssl(ctx: &mut ToolCtx, dest: &Path) -> anyhow::Result<()> {
    if dest.exists() {
        std::fs::remove_dir_all(dest).ok();
    }
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    run_cmd(
        ctx,
        "setup",
        "git",
        &[
            "clone".into(),
            "--depth".into(),
            "1".into(),
            TESTSSL_REPO.into(),
            dest.display().to_string(),
        ],
        Duration::from_secs(300),
        None,
    )
    .await?;
    let script = dest.join("testssl.sh");
    if !script.is_file() {
        bail!("testssl.sh clone did not produce {}", script.display());
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))?;

    let link = ctx.config.tools_dir.join("bin/testssl.sh");
    std::fs::create_dir_all(ctx.config.tools_dir.join("bin")).ok();
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&script, &link)
        .with_context(|| format!("linking {} -> {}", link.display(), script.display()))?;
    Ok(())
}

async fn clone_templates(ctx: &mut ToolCtx, templates: &Path) -> anyhow::Result<()> {
    if templates.exists()
        && templates
            .read_dir()
            .map(|mut d| d.next().is_some())
            .unwrap_or(true)
    {
        std::fs::remove_dir_all(templates).ok();
    }
    if let Some(parent) = templates.parent() {
        std::fs::create_dir_all(parent)?;
    }
    run_cmd(
        ctx,
        "setup",
        "git",
        &[
            "clone".into(),
            "--depth".into(),
            "1".into(),
            "--filter=blob:none".into(),
            "--sparse".into(),
            TEMPLATES_REPO.into(),
            templates.display().to_string(),
        ],
        Duration::from_secs(900),
        None,
    )
    .await?;
    run_cmd(
        ctx,
        "setup",
        "git",
        &[
            "-C".into(),
            templates.display().to_string(),
            "sparse-checkout".into(),
            "set".into(),
            "cves".into(),
            "http/cves".into(),
        ],
        Duration::from_secs(300),
        None,
    )
    .await?;
    Ok(())
}

async fn install_metasploit(
    ctx: &mut ToolCtx,
    config: &Config,
    sudo: bool,
    apt: bool,
) -> anyhow::Result<()> {
    if !sudo || !apt {
        warn("msfconsole: needs apt-get plus passwordless sudo - skipped");
        return Ok(());
    }
    if resolve(config, "gpg").is_err() || resolve(config, "dpkg").is_err() {
        warn("msfconsole: gpg/dpkg unavailable - skipped");
        return Ok(());
    }

    let build = config.tools_dir.join(".build");
    std::fs::create_dir_all(&build)?;
    let arch_out = run_cmd(
        ctx,
        "setup",
        "dpkg",
        &["--print-architecture".into()],
        Duration::from_secs(30),
        None,
    )
    .await?;
    let deb_arch = arch_out.stdout.trim().to_string();
    if !["amd64", "arm64", "armhf", "i386"].contains(&deb_arch.as_str()) {
        warn(&format!(
            "msfconsole: no packages published for `{deb_arch}` - skipped"
        ));
        return Ok(());
    }

    installing("metasploit-framework (signing key + repository)");
    let key = fetch(MSF_KEY_URL)
        .await
        .context("downloading the repository signing key")?;
    let key_file = build.join("metasploit-framework.key");
    std::fs::write(&key_file, &key)?;
    run_cmd(
        ctx,
        "setup",
        "sudo",
        &[
            "gpg".into(),
            "--dearmor".into(),
            "--yes".into(),
            "--output".into(),
            MSF_RING.into(),
            key_file.display().to_string(),
        ],
        Duration::from_secs(120),
        None,
    )
    .await?;

    let sources = build.join("metasploit-framework.sources");
    std::fs::write(&sources, msf_sources(&deb_arch))?;
    run_cmd(
        ctx,
        "setup",
        "sudo",
        &[
            "install".into(),
            "-m".into(),
            "644".into(),
            sources.display().to_string(),
            MSF_SOURCES_PATH.into(),
        ],
        Duration::from_secs(60),
        None,
    )
    .await?;

    installing("apt-get update (adding the metasploit repository)");
    run_cmd(
        ctx,
        "setup",
        "sudo",
        &["-n".into(), "apt-get".into(), "update".into()],
        Duration::from_secs(600),
        None,
    )
    .await?;
    installing("apt-get install metasploit-framework (~754 MB)");
    apt_install(ctx, &["metasploit-framework".into()]).await?;
    if resolve(config, "msfconsole").is_ok() {
        ok("msfconsole");
    } else {
        warn("msfconsole: package installed but not resolvable yet");
    }
    Ok(())
}

pub fn msf_sources(arch: &str) -> String {
    format!(
        "Types: deb\nURIs: https://apt.metasploit.com\nSuites: lucid\nComponents: main\n\
         Architectures: {arch}\nSigned-By: {MSF_RING}\n"
    )
}

pub fn zip_arch(rust_arch: &str) -> Option<&'static str> {
    match rust_arch {
        "aarch64" => Some("arm64"),
        "x86_64" => Some("amd64"),
        _ => None,
    }
}

async fn fetch(url: &str) -> anyhow::Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .connect_timeout(Duration::from_secs(20))
        .user_agent(concat!("lantern-setup/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let resp = client.get(url).send().await?.error_for_status()?;
    Ok(resp.bytes().await?.to_vec())
}

fn extract_member(zip_bytes: &[u8], member: &str, dest: &Path) -> anyhow::Result<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes))
        .context("opening the release archive")?;
    let mut file = archive
        .by_name(member)
        .with_context(|| format!("archive member `{member}` not found"))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .context("reading the archive member")?;
    drop(file);
    std::fs::write(dest, &buf).with_context(|| format!("writing {}", dest.display()))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn count_yaml(dir: &Path) -> usize {
    fn walk(p: &Path, n: &mut usize) {
        let Ok(rd) = std::fs::read_dir(p) else { return };
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() {
                walk(&path, n);
            } else if path.extension().is_some_and(|x| x == "yaml") {
                *n += 1;
            }
        }
    }
    let mut n = 0;
    walk(dir, &mut n);
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_tmp(prefix: &str) -> PathBuf {
        let thread = std::thread::current()
            .name()
            .unwrap_or("main")
            .replace("::", "_");
        std::env::temp_dir().join(format!("lantern-{prefix}-{}-{thread}", std::process::id()))
    }

    #[test]
    fn profile_tables_stay_in_sync_with_tool_install_specs() {
        let installable: std::collections::BTreeSet<&str> = lantern_tools::tools::install::specs()
            .iter()
            .map(|s| s.binary)
            .collect();
        for (bin, _) in PROFILE_PACKAGES.iter().chain(PROFILE_PIP_PACKAGES.iter()) {
            assert!(
                installable.contains(bin),
                "{bin}: provisionable by setup but missing from tool_install specs()"
            );
        }
    }

    #[test]
    fn setup_takes_no_optional_tool_switches() {
        use clap::Parser as _;

        assert!(crate::Cli::try_parse_from(["lantern", "setup"]).is_ok());
        for argv in [
            ["setup", "--with-metasploit"].as_slice(),
            ["setup", "--yes"].as_slice(),
        ] {
            let mut full = vec!["lantern"];
            full.extend_from_slice(argv);
            match crate::Cli::try_parse_from(full) {
                Ok(_) => panic!("{} was accepted - optional additions are back", argv[1]),
                Err(err) => assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument),
            }
        }
    }

    #[test]
    fn metasploit_sources_are_deb822_and_signed() {
        for arch in ["amd64", "arm64"] {
            let s = msf_sources(arch);
            assert!(s.starts_with("Types: deb\n"));
            assert!(s.contains("Suites: lucid\n"));
            assert!(s.contains(&format!("Architectures: {arch}\n")));
            assert!(s.contains(&format!("Signed-By: {MSF_RING}\n")));
            assert!(s.ends_with('\n'));
        }
    }

    #[test]
    fn release_arch_mapping() {
        assert_eq!(zip_arch("aarch64"), Some("arm64"));
        assert_eq!(zip_arch("x86_64"), Some("amd64"));
        assert_eq!(zip_arch("riscv64"), None);
    }

    #[test]
    fn package_map_covers_the_distribution_tools_only() {
        for (bin, pkg) in PACKAGES {
            assert!(!bin.is_empty() && !pkg.is_empty());
            assert!(!pkg.contains(' '), "one package per entry: {pkg}");
        }
        let bins: Vec<&str> = PACKAGES.iter().map(|(b, _)| *b).collect();
        for built in ["john", "nuclei", "msfconsole"] {
            assert!(
                !bins.contains(&built),
                "{built} is provisioned, not packaged"
            );
        }
    }

    #[test]
    fn build_deps_map_to_real_headers() {
        assert!(build_package_missing("git") == !has_bin("git"));
        assert!(!build_package_missing("something-unknown"));
    }

    #[test]
    fn zip_extraction_writes_an_executable() {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored)
                .unix_permissions(0o755);
            w.start_file("nuclei", opts).unwrap();
            use std::io::Write as _;
            w.write_all(b"#!/bin/sh\necho hi\n").unwrap();
            w.finish().unwrap();
        }
        let root = test_tmp("setup-zip");
        let _ = std::fs::remove_dir_all(&root);
        let dest = root.join("bin/nuclei");
        extract_member(&cursor.into_inner(), "nuclei", &dest).unwrap();
        assert!(dest.is_file());
        assert_eq!(std::fs::read(&dest).unwrap(), b"#!/bin/sh\necho hi\n");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(extract_member(b"not a zip", "nuclei", &root.join("x")).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn yaml_counter_walks_subdirectories() {
        let root = test_tmp("setup-yaml");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("cves/2024")).unwrap();
        std::fs::write(root.join("cves/a.yaml"), b"x").unwrap();
        std::fs::write(root.join("cves/2024/b.yaml"), b"x").unwrap();
        std::fs::write(root.join("cves/readme.md"), b"x").unwrap();
        assert_eq!(count_yaml(&root), 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn provisioning_never_widens_the_agent_allowlist_permanently() {
        let mut config = Config::load().unwrap();
        let before = config.allowlist.clone();
        for extra in PROVISION_TOOLS {
            if !config.allowlist.iter().any(|a| a == extra) {
                config.allowlist.push((*extra).to_string());
            }
        }
        assert!(config.allowlist.len() > before.len());
        assert!(config.allowlist.starts_with(&before));
        let fresh = Config::load().unwrap();
        assert_eq!(fresh.allowlist, before, "Config::load is unaffected");
    }

    #[test]
    fn the_binary_is_linked_once_and_repointed_on_a_rebuild() {
        let root = test_tmp("install-link");
        let _ = std::fs::remove_dir_all(&root);
        let bin = root.join(".local/bin");
        let link = bin.join("lantern");
        let build = root.join("lantern/target/release/lantern");
        std::fs::create_dir_all(build.parent().unwrap()).unwrap();
        std::fs::write(&build, b"elf").unwrap();

        install_link(&bin, &link, &build).expect("first install");
        assert_eq!(std::fs::read_link(&link).unwrap(), build);
        assert!(
            !bin.join(".lantern.new").exists(),
            "temporary name left behind"
        );

        let rebuild = root.join("elsewhere/lantern");
        std::fs::create_dir_all(rebuild.parent().unwrap()).unwrap();
        std::fs::write(&rebuild, b"elf-again").unwrap();
        install_link(&bin, &link, &rebuild).expect("reinstall");
        assert_eq!(std::fs::read_link(&link).unwrap(), rebuild);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_binary_directory_is_created_when_it_is_missing() {
        let root = test_tmp("install-dir");
        let _ = std::fs::remove_dir_all(&root);
        let bin = root.join("fresh/bin");
        let exe = root.join("build/lantern");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, b"elf").unwrap();

        install_link(&bin, &bin.join("lantern"), &exe).expect("install");
        assert!(bin.is_dir(), "the directory was created");
        assert!(std::fs::read_link(bin.join("lantern")).is_ok());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_path_check_asks_about_the_link_directory_not_the_build_directory() {
        let searched = std::ffi::OsStr::new("/usr/bin:/home/u/.local/bin");
        assert!(path_searches(
            Some(searched),
            Path::new("/home/u/.local/bin")
        ));
        assert!(!path_searches(
            Some(searched),
            Path::new("/home/u/lantern/target/release")
        ));
        assert!(!path_searches(None, Path::new("/home/u/.local/bin")));
        assert!(
            path_searches(
                Some(std::ffi::OsStr::new("/home/u/.local/bin/")),
                Path::new("/home/u/.local/bin")
            ),
            "a trailing slash names the same directory"
        );
    }
}
