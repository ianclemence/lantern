

use crate::ctx::ToolCtx;
use crate::exec::{self, ExecRequest};
use crate::registry::{HostToolEntry, Tool, ToolOutput};
use serde_json::json;
use std::time::Duration;

const NIKTO_MAXTIME_SECS: u64 = 240;

pub fn allowlist_covers(allowlist: &[String], logical: &str) -> bool {
    allowlist.iter().any(|a| a == logical)
        || (logical == "dvcs-ripper"
            && allowlist.iter().any(|a| {
                matches!(a.as_str(), "rip-git.pl" | "rip-svn.pl" | "rip-hg.pl" | "rip-bzr.pl")
            }))
}

pub fn host_tools() -> Vec<HostToolEntry> {
    vec![
        HostToolEntry {
            binary: "nmap",
            description: "Nmap TCP service scan of an in-scope host (connect scan, no root).",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "nikto",
            description: "Nikto web-server misconfiguration scan against an in-scope host.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "testssl.sh",
            description: "Deep TLS/SSL inspection of an in-scope host: protocol versions, \
                           cipher strength, known vulnerabilities (Heartbleed-class checks). \
                           Passive protocol negotiation, not exploitation.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "gobuster",
            description: "Faster, multi-threaded directory/file discovery against an \
                           in-scope URL than dir_bruteforce - same risk tier as nikto.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "tcpdump",
            description: "Capture N packets on an in-scope interface to a pcap artifact (needs CAP_NET_RAW).",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "sqlmap",
            description: "ACTIVE: sqlmap SQL-injection testing against an in-scope URL. Requires --offensive.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "hydra",
            description: "ACTIVE: hydra password spraying against an in-scope service. Requires --offensive.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "nuclei",
            description: "ACTIVE: nuclei CVE template scan of an in-scope URL (local template set). Requires --offensive.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "amass",
            description: "ACTIVE: amass subdomain enumeration against an in-scope domain - \
                           active DNS resolution and optional brute-forcing, generating real \
                           traffic against the target's and third parties' DNS infrastructure, \
                           unlike the passive subdomain_enum (crt.sh) tool. Requires --offensive.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "msfconsole",
            description: "ACTIVE: run one module (use/set/run|check) against an in-scope host. Requires --offensive.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "john",
            description: "ACTIVE: offline hash cracking with john (wordlist, optional rules). Requires --offensive.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "GetUserSPNs.py",
            description: "ACTIVE: Kerberoasting - dumps crackable TGS hashes for in-scope AD \
                           service accounts (Impacket). Requires --offensive.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "GetNPUsers.py",
            description: "ACTIVE: AS-REP Roasting - dumps crackable hashes for in-scope AD \
                           accounts without Kerberos pre-auth (Impacket). Requires --offensive.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "crackmapexec",
            description: "ACTIVE: SMB/WinRM/LDAP enumeration and credential check against an \
                           in-scope AD host - never runs code on the target. Requires --offensive.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "bloodhound-python",
            description: "ACTIVE: collects in-scope AD relationship data for BloodHound. \
                           Requires --offensive.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "kube-hunter",
            description: "ACTIVE: kube-hunter remote active probing of an in-scope Kubernetes \
                           cluster for known attack vectors. Requires --offensive.",
            offensive: true,
            default_args: vec![],
        },

        HostToolEntry {
            binary: "subfinder",
            description: "Passive subdomain enumeration of an in-scope domain (subfinder).",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "sslscan",
            description: "TLS/SSL configuration scan of an in-scope host (sslscan).",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "wafw00f",
            description: "WAF fingerprinting of an in-scope URL (wafw00f).",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "dnsrecon",
            description: "ACTIVE: dnsrecon DNS enumeration incl. zone-transfer attempt. Requires --offensive.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "wfuzz",
            description: "ACTIVE: wfuzz web fuzzing of an in-scope URL (FUZZ keyword). Requires --offensive.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "dirsearch",
            description: "Web path discovery against an in-scope URL (dirsearch), \
                           like host_gobuster with extension filtering. Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "wig",
            description: "WebApp fingerprinting of an in-scope URL (wig): CMS/platform \
                           detection from checksums. Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "yara",
            description: "Offline YARA scan of a local artifact file with operator-\
                           supplied rules (no target contact). Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "parameth",
            description: "GET/POST parameter discovery against an in-scope URL \
                           (parameth). Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "gitleaks",
            description: "Offline secret scan of a local dir/git repo under the \
                           data root (gitleaks, secrets redacted). Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "commix",
            description: "ACTIVE: commix command-injection testing of an in-scope \
                           URL (batch mode, no shell options exposed). \
                           Requires --offensive. Opt-in profile tool.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "jadx",
            description: "Offline APK/DEX decompilation with jadx into a \
                           workdir output folder. Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "bulk_extractor",
            description: "Offline bulk extraction from a local disk image \
                           (bulk_extractor) into a workdir output folder. \
                           Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "vol",
            description: "Offline Volatility 3 memory analysis (`vol -f image \
                           plugin`). Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "photon",
            description: "OSINT web crawling of an in-scope URL (photon). \
                           Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "GitHack.py",
            description: "Downloads an exposed .git directory from an in-scope \
                           URL and rebuilds the source tree (GitHack). \
                           Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "waybackpack",
            description: "Lists Wayback Machine snapshots of an in-scope URL \
                           (waybackpack --list). Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "trufflehog",
            description: "Offline secret scan of a local dir/repo with \
                           TruffleHog (filesystem, JSON, verification off). \
                           Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "knockpy",
            description: "ACTIVE: KnockPy subdomain enumeration (passive recon, \
                           optional bruteforce) of an in-scope domain. \
                           Requires --offensive. Opt-in profile tool.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "git-dumper.sh",
            description: "Downloads an exposed .git directory from an in-scope \
                           URL into a workdir folder (GitTools dumper). \
                           Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "ssh-audit",
            description: "SSH server algorithm/configuration audit of an in-scope \
                           host (ssh-audit -j, JSON; connection-rate/DHEat \
                           probes disabled). Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "dnstwist",
            description: "Domain-permutation (typosquat) lookup for an in-scope \
                           domain (dnstwist, JSON). Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "smbmap",
            description: "SMB share enumeration on an in-scope host (smbmap: \
                           shares, permissions, signing). Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "crowbar",
            description: "ACTIVE: crowbar credential brute-force against an \
                           in-scope host (rdp, sshkey or vnckey). Requires \
                           --offensive. Opt-in profile tool.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "tplmap",
            description: "ACTIVE: tplmap server-side template injection detection \
                           against an in-scope URL (detection only; no shell, \
                           upload or eval options exposed). Requires --offensive. \
                           Opt-in profile tool.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "patator",
            description: "ACTIVE: patator login brute-force against an in-scope \
                           host (ftp, ssh, smtp, imap, pop, ldap, smb, mysql, \
                           postgres, vnc, rdp). Requires --offensive. Opt-in \
                           profile tool.",
            offensive: true,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "droopescan",
            description: "CMS scan (drupal, wordpress, silverstripe, joomla, \
                           moodle) of an in-scope URL with droopescan (JSON). \
                           Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "drupwn",
            description: "Drupal enumeration of an in-scope host with drupwn \
                           (enum mode only: users, nodes, modules, files, \
                           themes; exploit mode not exposed). Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "habu",
            description: "Habu toolkit web checks on an in-scope host \
                           (http.headers, http.tech, http.options, vhosts, \
                           whois.domain). Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "checksec",
            description: "Offline binary-hardening check of a local ELF \
                           (checksec --file, JSON: RELRO, canary, NX, PIE). \
                           Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "dvcs-ripper",
            description: "Downloads an exposed VCS directory (git/svn/hg/bzr) \
                           from an in-scope URL and rebuilds it (dvcs-ripper: \
                           rip-git/rip-svn/rip-hg/rip-bzr). Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
        HostToolEntry {
            binary: "svn-extractor",
            description: "Extracts hidden .svn files from an in-scope URL \
                           (svn-extractor --url). Opt-in profile tool.",
            offensive: false,
            default_args: vec![],
        },
    ]
}

fn valid_ad_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn valid_ad_account(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s
            .chars()
            .any(|c| matches!(c, ';' | '|' | '`' | '$' | '\n' | '\r' | '\\' | '"' | '\''))
}

fn valid_dc_target(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
}

fn valid_secret(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(|c| c.is_control())
}

fn valid_ntlm_hash_pair(s: &str) -> bool {
    let is_hex32 = |p: &str| p.len() == 32 && p.chars().all(|c| c.is_ascii_hexdigit());
    match s.split_once(':') {
        Some((lm, nt)) => is_hex32(lm) && is_hex32(nt),
        None => is_hex32(s),
    }
}

fn authority_of(url: &str) -> String {
    let no_scheme = url.split("://").nth(1).unwrap_or(url);
    no_scheme
        .split('/')
        .next()
        .unwrap_or(no_scheme)
        .rsplit('@')
        .next()
        .unwrap_or(no_scheme)
        .to_string()
}

fn offline_binary(binary: &str) -> bool {
    matches!(
        binary,
        "yara" | "gitleaks" | "jadx" | "bulk_extractor" | "vol" | "trufflehog" | "checksec"
    )
}

fn is_bare_cidr(s: &str) -> bool {
    match s.split_once('/') {
        Some((addr, prefix)) => {
            !prefix.is_empty()
                && !prefix.contains('/')
                && prefix.chars().all(|c| c.is_ascii_digit())
                && addr.parse::<std::net::IpAddr>().is_ok()
        }
        None => false,
    }
}

fn scope_target_of(target: &str) -> String {
    if !target.contains("://") && is_bare_cidr(target) {
        return target.to_string();
    }
    let auth = authority_of(target);
    split_host_port(&auth).0
}

fn split_host_port(auth: &str) -> (String, Option<u16>) {
    if let Some(rest) = auth.strip_prefix('[') {
        
        let (h, p) = rest.split_once(']').unwrap_or((rest, ""));
        return (
            h.to_string(),
            p.strip_prefix(':').and_then(|x| x.parse().ok()),
        );
    }
    match auth.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) => {
            (h.to_string(), p.parse().ok())
        }
        _ => (auth.to_string(), None),
    }
}

pub struct HostTool {
    pub entry: HostToolEntry,
}

impl HostTool {
    fn build_args(&self, input: &serde_json::Value, ctx: &ToolCtx) -> anyhow::Result<Vec<String>> {
        match self.entry.binary {
            "nmap" => {
                let host = super::str_field(input, "host")?;
                let mut args = vec![
                    "-sT".into(),
                    "-Pn".into(),
                    "-T4".into(),
                    "--open".into(),
                    "-oN".into(),
                    "-".into(),
                ];
                if let Some(ports) = super::opt_str_field(input, "ports") {
                    if !ports
                        .chars()
                        .all(|c| c.is_ascii_digit() || c == ',' || c == '-' || c == ' ')
                    {
                        anyhow::bail!("invalid `ports` for nmap");
                    }
                    args.push("-p".into());
                    args.push(ports);
                } else {
                    args.push("--top-ports".into());
                    args.push("100".into());
                }
                args.push(host);
                Ok(args)
            }
            "nikto" => {
                let host = super::str_field(input, "host")?;

                let mut args = vec!["-h".into(), host, "-nointeractive".into()];
                if let Some(port) = input.get("port").and_then(|v| v.as_u64()) {
                    args.push("-port".into());
                    args.push(port.to_string());
                }

                args.push("-maxtime".into());
                args.push(NIKTO_MAXTIME_SECS.to_string());
                Ok(args)
            }
            "tcpdump" => {
                let iface = super::str_field(input, "iface")?;
                if !iface
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
                {
                    anyhow::bail!("invalid interface name");
                }
                if !std::path::Path::new("/sys/class/net").join(&iface).exists() {
                    anyhow::bail!("interface `{iface}` does not exist on this host");
                }
                let count = super::opt_u64(input, "packets", 200).clamp(1, 5_000);
                let mut args = vec![
                    "-i".into(),
                    iface,
                    "-c".into(),
                    count.to_string(),
                    "-w".into(),
                ];
                let out =
                    super::opt_str_field(input, "output").unwrap_or_else(|| "capture.pcap".into());
                let out = out.trim_matches(|c: char| c == '/' || c == '.').to_string();
                args.push(if out.is_empty() {
                    "capture.pcap".into()
                } else {
                    out
                });
                if let Some(f) = super::opt_str_field(input, "filter") {
                    if f.len() > 200
                        || !f
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || " .:<>=!&|()[]+-*/'".contains(c))
                    {
                        anyhow::bail!("invalid bpf filter");
                    }
                    args.push(f);
                }
                Ok(args)
            }
            "sqlmap" => {
                let url = super::str_field(input, "url")?;
                let mut args = vec![
                    "-u".into(),
                    url,
                    "--batch".into(),
                    "--random-agent".into(),
                    "--timeout".into(),
                    "15".into(),
                    "--retries".into(),
                    "1".into(),
                ];
                let level = super::opt_u64(input, "level", 1).clamp(1, 5);
                let risk = super::opt_u64(input, "risk", 1).clamp(1, 3);
                args.push("--level".into());
                args.push(level.to_string());
                args.push("--risk".into());
                args.push(risk.to_string());
                if let Some(data) = super::opt_str_field(input, "data") {
                    if data.len() > 2_000 {
                        anyhow::bail!("data too long");
                    }
                    args.push("--data".into());
                    args.push(data);
                }
                if let Some(cookie) = super::opt_str_field(input, "cookie") {
                    if cookie.len() > 2_000 {
                        anyhow::bail!("cookie too long");
                    }
                    args.push("--cookie".into());
                    args.push(cookie);
                }
                if let Some(t) = super::opt_str_field(input, "technique") {
                    if !t.chars().all(|c| c.is_ascii_uppercase() || c == ',') || t.len() > 16 {
                        anyhow::bail!("invalid technique list");
                    }
                    args.push("--technique".into());
                    args.push(t);
                }
                Ok(args)
            }
            "hydra" => {
                let host = super::str_field(input, "host")?;
                let service = super::str_field(input, "service")?;
                if !service
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '-' || c == '_')
                {
                    anyhow::bail!("invalid service name");
                }
                let mut args = vec![
                    host,
                    service,
                    "-t".into(),
                    "4".into(),
                    "-f".into(), 
                    "-V".into(),
                ];
                match (
                    super::opt_str_field(input, "username"),
                    super::opt_str_field(input, "userlist"),
                ) {
                    (Some(u), _) => {
                        if u.len() > 128 {
                            anyhow::bail!("username too long");
                        }
                        args.push("-l".into());
                        args.push(u);
                    }
                    (None, Some(list)) => {
                        let p = std::path::PathBuf::from(&list);
                        crate::ctx::require_input_file(&p)?;
                        args.push("-L".into());
                        args.push(list);
                    }
                    (None, None) => anyhow::bail!("provide `username` or `userlist`"),
                }
                let passlist = super::str_field(input, "passlist")?;
                let p = std::path::PathBuf::from(&passlist);
                crate::ctx::require_input_file(&p)?;
                args.push("-P".into());
                args.push(passlist);
                if let Some(port) = input.get("port").and_then(|v| v.as_u64()) {
                    args.push("-s".into());
                    args.push(port.to_string());
                }
                Ok(args)
            }
            "nuclei" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("nuclei needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }
                let mut args = vec![
                    "-t".into(),
                    ctx.config.nuclei_templates.display().to_string(),
                    "-u".into(),
                    url,
                    "-jsonl".into(),
                    "-silent".into(),
                    "-nc".into(),
                    
                    "-no-interactsh".into(),
                    "-timeout".into(),
                    "10".into(),
                    "-retries".into(),
                    "1".into(),
                ];
                if let Some(sev) = super::opt_str_field(input, "severity") {
                    if !["info", "low", "medium", "high", "critical"].contains(&sev.as_str()) {
                        anyhow::bail!("invalid severity filter");
                    }
                    args.push("-severity".into());
                    args.push(sev);
                }
                if let Some(tags) = super::opt_str_field(input, "tags") {
                    if tags.len() > 120
                        || !tags.chars().all(|c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || c == ',' || c == '-'
                        })
                    {
                        anyhow::bail!("invalid tags");
                    }
                    args.push("-tags".into());
                    args.push(tags);
                }
                Ok(args)
            }
            "msfconsole" => {
                let module = super::str_field(input, "module")?;
                if module.len() > 96
                    || !module
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "/_-".contains(c))
                {
                    anyhow::bail!("invalid module path");
                }
                let host = super::str_field(input, "host")?;
                if host.len() > 128
                    || !host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || ".-:/_".contains(c))
                {
                    anyhow::bail!("invalid host for msfconsole");
                }
                let action = super::opt_str_field(input, "action").unwrap_or_else(|| "run".into());
                if action != "run" && action != "check" {
                    anyhow::bail!("action must be `run` or `check`");
                }

                let mut script = format!("use {module}; ");
                if let Some(opts) = input.get("options").and_then(|v| v.as_object()) {
                    if opts.len() > 24 {
                        anyhow::bail!("too many options (max 24)");
                    }
                    for (k, v) in opts {
                        if k.len() > 32
                            || !k
                                .chars()
                                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                        {
                            anyhow::bail!("invalid option name `{k}`");
                        }
                        if k == "RHOSTS" || k == "RPORT" {
                            anyhow::bail!("set the target with `host`/`port`, not `{k}`");
                        }
                        let val = v
                            .as_str()
                            .ok_or_else(|| anyhow::anyhow!("option `{k}` must be a string"))?;
                        let banned = [';', '|', '`', '$', '\n', '\r', '"', '\'', '\\', '&'];
                        if val.len() > 200 || val.chars().any(|c| banned.contains(&c)) {
                            anyhow::bail!("option `{k}` contains a rejected character");
                        }
                        script.push_str(&format!("set {k} {val}; "));
                    }
                }
                script.push_str(&format!("set RHOSTS {host}; "));
                if let Some(port) = input.get("port").and_then(|v| v.as_u64()) {
                    if port == 0 || port > 65_535 {
                        anyhow::bail!("invalid port");
                    }
                    script.push_str(&format!("set RPORT {port}; "));
                }
                script.push_str(&format!("{action}; exit"));
                Ok(vec!["-q".into(), "-x".into(), script])
            }
            "testssl.sh" => {
                let host = super::str_field(input, "host")?;
                let target = if let Some(port) = input.get("port").and_then(|v| v.as_u64()) {
                    if port == 0 || port > 65_535 {
                        anyhow::bail!("invalid port");
                    }
                    format!("{host}:{port}")
                } else {
                    host
                };
                Ok(vec![
                    "--quiet".into(),
                    "--color".into(),
                    "0".into(),

                    "--warnings".into(),
                    "batch".into(),
                    target,
                ])
            }
            "gobuster" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("gobuster needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }
                let wordlist_path = match super::opt_str_field(input, "wordlist") {
                    Some(p) => {
                        let path = std::path::PathBuf::from(&p);
                        crate::ctx::require_input_file(&path)?;
                        if !path.starts_with(&ctx.config.tools_dir)
                            && !path.starts_with(&ctx.config.paths.root)
                        {
                            anyhow::bail!(
                                "wordlist must live under the tools dir or the data root"
                            );
                        }
                        path
                    }

                    None => ctx.write_artifact(
                        "gobuster-wordlist.txt",
                        crate::tools::wordlist::RAW.as_bytes(),
                    )?,
                };
                let threads = super::opt_u64(input, "threads", 20).clamp(1, 50);
                let mut args = vec![
                    "dir".into(),
                    "-u".into(),
                    url,
                    "-w".into(),
                    wordlist_path.display().to_string(),
                    "-q".into(),
                    "-k".into(), 
                    "-t".into(),
                    threads.to_string(),
                    "--timeout".into(),
                    "10s".into(),
                ];
                if let Some(ext) = super::opt_str_field(input, "extensions") {
                    if ext.len() > 64 || !ext.chars().all(|c| c.is_ascii_alphanumeric() || c == ',')
                    {
                        anyhow::bail!("invalid extensions list");
                    }
                    args.push("-x".into());
                    args.push(ext);
                }
                Ok(args)
            }
            "amass" => {
                let host = super::str_field(input, "host")?;
                if host.is_empty()
                    || host.len() > 253
                    || !host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                {
                    anyhow::bail!("invalid domain for amass");
                }
                let timeout_min = super::opt_u64(input, "timeout_minutes", 5).clamp(1, 30);
                let mut args = vec![
                    "enum".into(),
                    "-d".into(),
                    host,
                    "-timeout".into(),
                    timeout_min.to_string(),
                ];
                if input
                    .get("brute")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {

                    args.push("-brute".into());
                }
                Ok(args)
            }
            "subfinder" => {
                let host = super::str_field(input, "host")?;
                if host.is_empty()
                    || host.len() > 253
                    || !host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                {
                    anyhow::bail!("invalid domain for subfinder");
                }

                Ok(vec![
                    "-d".into(),
                    host,
                    "-silent".into(),
                    "-nc".into(),
                    "-duc".into(),
                    "-timeout".into(),
                    "30".into(),
                    "-max-time".into(),
                    "5".into(),
                ])
            }
            "sslscan" => {
                let host = super::str_field(input, "host")?;
                if host.is_empty()
                    || host.len() > 253
                    || !host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
                {
                    anyhow::bail!("invalid host for sslscan");
                }
                let target = if let Some(port) = input.get("port").and_then(|v| v.as_u64()) {
                    if port == 0 || port > 65_535 {
                        anyhow::bail!("invalid port");
                    }
                    format!("{host}:{port}")
                } else {
                    host
                };
                Ok(vec![target])
            }
            "wafw00f" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("wafw00f needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }
                Ok(vec![url])
            }
            "dnsrecon" => {
                let host = super::str_field(input, "host")?;
                if host.is_empty()
                    || host.len() > 253
                    || !host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                {
                    anyhow::bail!("invalid domain for dnsrecon");
                }
                Ok(vec!["-d".into(), host, "-t".into(), "std".into()])
            }
            "wfuzz" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("wfuzz needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }
                let url = if url.contains("FUZZ") {
                    url
                } else {
                    format!("{}/FUZZ", url.trim_end_matches('/'))
                };
                let wordlist_path = match super::opt_str_field(input, "wordlist") {
                    Some(p) => {
                        let path = std::path::PathBuf::from(&p);
                        crate::ctx::require_input_file(&path)?;
                        if !path.starts_with(&ctx.config.tools_dir)
                            && !path.starts_with(&ctx.config.paths.root)
                        {
                            anyhow::bail!(
                                "wordlist must live under the tools dir or the data root"
                            );
                        }
                        path
                    }
                    None => ctx.write_artifact(
                        "wfuzz-wordlist.txt",
                        crate::tools::wordlist::RAW.as_bytes(),
                    )?,
                };
                let threads = super::opt_u64(input, "threads", 20).clamp(1, 50);
                let args = vec![
                    "-c".into(),
                    "-z".into(),
                    format!("file,{}", wordlist_path.display()),
                    "-t".into(),
                    threads.to_string(),
                    "--hc".into(),
                    "404".into(),
                    "-u".into(),
                    url,
                ];
                Ok(args)
            }
            "dirsearch" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("dirsearch needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }
                let mut args = vec!["-u".into(), url];
                let ext = super::opt_str_field(input, "extensions")
                    .unwrap_or_else(|| "php,html,js".into());
                if ext.is_empty()
                    || ext.len() > 64
                    || !ext.chars().all(|c| c.is_ascii_alphanumeric() || c == ',')
                {
                    anyhow::bail!("invalid extensions list");
                }
                args.push("-e".into());
                args.push(ext);
                if let Some(w) = super::opt_str_field(input, "wordlist") {
                    let path = std::path::PathBuf::from(&w);
                    crate::ctx::require_input_file(&path)?;
                    if !path.starts_with(&ctx.config.tools_dir)
                        && !path.starts_with(&ctx.config.paths.root)
                    {
                        anyhow::bail!(
                            "wordlist must live under the tools dir or the data root"
                        );
                    }
                    args.push("-w".into());
                    args.push(w);
                }
                Ok(args)
            }
            "wig" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("wig needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }
                let threads = super::opt_u64(input, "threads", 10).clamp(1, 50);

                Ok(vec![
                    "-q".into(),
                    "-N".into(),
                    "-t".into(),
                    threads.to_string(),
                    url,
                ])
            }
            "yara" => {

                let rules_s = super::str_field(input, "rules")?;
                let rules = std::path::PathBuf::from(&rules_s);
                crate::ctx::require_input_file(&rules)?;
                if !rules.starts_with(&ctx.config.tools_dir)
                    && !rules.starts_with(&ctx.config.paths.root)
                {
                    anyhow::bail!("rules must live under the tools dir or the data root");
                }
                let target_s = super::str_field(input, "target")?;
                let target = std::path::PathBuf::from(&target_s);
                crate::ctx::require_input_file(&target)?;
                if !target.starts_with(&ctx.config.tools_dir)
                    && !target.starts_with(&ctx.config.paths.root)
                {
                    anyhow::bail!("target must live under the tools dir or the data root");
                }
                Ok(vec![rules_s, target_s])
            }
            "parameth" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("parameth needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }
                let threads = super::opt_u64(input, "threads", 10).clamp(1, 50);
                let mut args = vec![
                    "-u".into(),
                    url,
                    "-t".into(),
                    threads.to_string(),
                ];
                if let Some(params) = super::opt_str_field(input, "params") {
                    if params.is_empty()
                        || params.len() > 256
                        || !params
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == ',' || c == '_' || c == '-')
                    {
                        anyhow::bail!("invalid params list");
                    }
                    args.push("-p".into());
                    args.push(params);
                }
                Ok(args)
            }
            "gitleaks" => {

                let target_s = super::str_field(input, "target")?;
                let target = std::path::PathBuf::from(&target_s);
                if !target.exists() {
                    anyhow::bail!("gitleaks target does not exist: {target_s}");
                }
                if !target.starts_with(&ctx.config.tools_dir)
                    && !target.starts_with(&ctx.config.paths.root)
                {
                    anyhow::bail!(
                        "gitleaks target must live under the tools dir or the data root"
                    );
                }
                let mode = super::opt_str_field(input, "mode").unwrap_or_else(|| "dir".into());
                if mode != "dir" && mode != "git" {
                    anyhow::bail!("gitleaks mode must be `dir` or `git`");
                }

                Ok(vec![
                    mode,
                    "--no-banner".into(),
                    "--no-color".into(),
                    "--redact=100".into(),
                    "--exit-code=0".into(),
                    target_s,
                ])
            }
            "commix" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("commix needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }

                let mut args = vec!["--url".into(), url, "--batch".into()];
                if let Some(data) = super::opt_str_field(input, "data") {
                    if data.len() > 2_000 {
                        anyhow::bail!("data too long");
                    }
                    args.push("--data".into());
                    args.push(data);
                }
                if let Some(t) = super::opt_str_field(input, "technique") {
                    if ![
                        "results-based",
                        "boolean-based",
                        "time-based",
                        "file-based",
                    ]
                    .contains(&t.as_str())
                    {
                        anyhow::bail!("invalid commix technique");
                    }
                    args.push("--technique".into());
                    args.push(t);
                }
                Ok(args)
            }
            "jadx" | "bulk_extractor" | "vol" => {

                let target_s = super::str_field(input, "target")?;
                let target = std::path::PathBuf::from(&target_s);
                crate::ctx::require_input_file(&target)?;
                if !target.starts_with(&ctx.config.tools_dir)
                    && !target.starts_with(&ctx.config.paths.root)
                {
                    anyhow::bail!(
                        "target must live under the tools dir or the data root"
                    );
                }
                if self.entry.binary == "vol" {
                    let plugin = super::opt_str_field(input, "plugin")
                        .unwrap_or_else(|| "windows.info".into());
                    let parts: Vec<&str> = plugin.split('.').collect();
                    if parts.is_empty()
                        || parts.len() > 3
                        || parts.iter().any(|seg| {
                            seg.is_empty()
                                || !seg
                                    .chars()
                                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                        })
                    {
                        anyhow::bail!("invalid volatility plugin name");
                    }
                    return Ok(vec!["-f".into(), target_s, plugin]);
                }

                let default_out = match self.entry.binary {
                    "jadx" => "jadx-out",
                    _ => "bulk_extractor-out",
                };
                let out = super::opt_str_field(input, "output")
                    .unwrap_or_else(|| default_out.into());
                let out = out.trim_matches(|c: char| c == '/' || c == '.').to_string();
                if out.is_empty() || out.contains('/') || out.contains('\\') {
                    anyhow::bail!("invalid output folder name");
                }
                if self.entry.binary == "jadx" {
                    Ok(vec!["-d".into(), out, target_s])
                } else {
                    Ok(vec!["-o".into(), out, target_s])
                }
            }
            "photon" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("photon needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }
                let level = super::opt_u64(input, "level", 2).clamp(1, 5);
                let threads = super::opt_u64(input, "threads", 10).clamp(1, 50);

                Ok(vec![
                    "-u".into(),
                    url,
                    "-l".into(),
                    level.to_string(),
                    "-t".into(),
                    threads.to_string(),
                ])
            }
            "GitHack.py" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("GitHack needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }
                let url = if url.ends_with("/.git/") {
                    url
                } else if url.ends_with("/.git") {
                    format!("{url}/")
                } else {
                    format!("{}/.git/", url.trim_end_matches('/'))
                };
                Ok(vec![url])
            }
            "waybackpack" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("waybackpack needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }
                
                let mut args = vec![url, "--list".into()];
                for (field, flag) in [("from_date", "--from-date"), ("to_date", "--to-date")] {
                    if let Some(v) = super::opt_str_field(input, field) {
                        if v.is_empty()
                            || v.len() > 14
                            || !v.chars().all(|c| c.is_ascii_digit())
                        {
                            anyhow::bail!("invalid {field} (digits YYYYMMDDhhss only)");
                        }
                        args.push(flag.into());
                        args.push(v);
                    }
                }
                Ok(args)
            }
            "trufflehog" => {

                let target_s = super::str_field(input, "target")?;
                let target = std::path::PathBuf::from(&target_s);
                if !target.exists() {
                    anyhow::bail!("trufflehog target does not exist: {target_s}");
                }
                if !target.starts_with(&ctx.config.tools_dir)
                    && !target.starts_with(&ctx.config.paths.root)
                {
                    anyhow::bail!(
                        "trufflehog target must live under the tools dir or the data root"
                    );
                }
                Ok(vec![
                    "filesystem".into(),
                    target_s,
                    "--json".into(),
                    "--no-verification".into(),
                    "--no-update".into(),
                ])
            }
            "knockpy" => {
                let host = super::str_field(input, "host")?;
                if host.is_empty()
                    || host.len() > 253
                    || !host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                {
                    anyhow::bail!("invalid domain for knockpy");
                }
                let threads = super::opt_u64(input, "threads", 50).clamp(1, 250);
                let timeout = super::opt_u64(input, "timeout", 5).clamp(1, 30);
                let mut args = vec![
                    "-d".into(),
                    host,
                    "--recon".into(),
                    "--json".into(),
                    "--silent".into(),
                    "--threads".into(),
                    threads.to_string(),
                    "--timeout".into(),
                    timeout.to_string(),
                ];
                if input.get("bruteforce").and_then(|v| v.as_bool()).unwrap_or(false) {
                    args.push("--bruteforce".into());
                }
                Ok(args)
            }
            "git-dumper.sh" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("git-dumper needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }
                let url = if url.ends_with("/.git/") {
                    url
                } else if url.ends_with("/.git") {
                    format!("{url}/")
                } else {
                    format!("{}/.git/", url.trim_end_matches('/'))
                };
                let dest = super::opt_str_field(input, "dest")
                    .unwrap_or_else(|| "gitdump-out".into());
                let dest = dest.trim_matches(|c: char| c == '/' || c == '.').to_string();
                if dest.is_empty() || dest.contains('/') || dest.contains('\\') {
                    anyhow::bail!("invalid dest folder name");
                }
                Ok(vec![url, dest])
            }
            "ssh-audit" => {
                let host = super::str_field(input, "host")?;
                if host.is_empty()
                    || host.len() > 253
                    || !host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
                {
                    anyhow::bail!("invalid host for ssh-audit");
                }
                let mut args = vec!["-j".into(), "-n".into()];

                args.push("--skip-rate-test".into());
                if let Some(port) = input.get("port").and_then(|v| v.as_u64()) {
                    if port == 0 || port > 65_535 {
                        anyhow::bail!("invalid port");
                    }
                    args.push("-p".into());
                    args.push(port.to_string());
                }
                args.push(host);
                Ok(args)
            }
            "dnstwist" => {
                let host = super::str_field(input, "host")?;
                if host.is_empty()
                    || host.len() > 253
                    || !host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                    || host.starts_with('-')
                {
                    anyhow::bail!("invalid domain for dnstwist");
                }
                let mut args = vec!["--format".into(), "json".into()];
                if input
                    .get("registered")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    args.push("--registered".into());
                }
                args.push(host);
                Ok(args)
            }
            "smbmap" => {
                let host = super::str_field(input, "host")?;
                if host.is_empty()
                    || host.len() > 253
                    || !host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                {
                    anyhow::bail!("invalid host for smbmap");
                }

                let mut args = vec![
                    "-H".into(),
                    host,
                    "--no-banner".into(),
                    "--no-color".into(),
                    "--no-update".into(),
                ];
                if let Some(domain) = super::opt_str_field(input, "domain") {
                    if !valid_ad_domain(&domain) {
                        anyhow::bail!("invalid domain for smbmap");
                    }
                    args.push("-d".into());
                    args.push(domain);
                }
                if let Some(username) = super::opt_str_field(input, "username") {
                    if !valid_ad_account(&username) {
                        anyhow::bail!("invalid username for smbmap");
                    }
                    args.push("-u".into());
                    args.push(username);
                    if let Some(password) = super::opt_str_field(input, "password") {
                        if !valid_secret(&password) {
                            anyhow::bail!("invalid password for smbmap");
                        }
                        args.push("-p".into());
                        args.push(password);
                    } else {
                        args.push("--no-pass".into());
                    }
                }
                if input.get("signing").and_then(|v| v.as_bool()).unwrap_or(false) {
                    args.push("--signing".into());
                }
                Ok(args)
            }
            "crowbar" => {
                let host = super::str_field(input, "target")?;
                if host.is_empty()
                    || host.len() > 253
                    || !host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || ".-:/".contains(c))
                {
                    anyhow::bail!("invalid target for crowbar");
                }
                let plugin = super::str_field(input, "plugin")?;
                if !["rdp", "sshkey", "vnckey"].contains(&plugin.as_str()) {
                    anyhow::bail!("crowbar plugin must be rdp, sshkey or vnckey");
                }
                let mut args = vec!["-b".into(), plugin.clone(), "-s".into(), host];
                if let Some(username) = super::opt_str_field(input, "username") {
                    if !valid_ad_account(&username) {
                        anyhow::bail!("invalid username for crowbar");
                    }
                    args.push("-u".into());
                    args.push(username);
                }
                match (
                    super::opt_str_field(input, "password"),
                    super::opt_str_field(input, "passlist"),
                    super::opt_str_field(input, "keyfile"),
                ) {
                    (Some(password), _, _) => {
                        if !valid_secret(&password) {
                            anyhow::bail!("invalid password for crowbar");
                        }
                        args.push("-c".into());
                        args.push(password);
                    }
                    (None, Some(list), None) => {
                        crate::ctx::require_input_file(&std::path::PathBuf::from(&list))?;
                        args.push("-C".into());
                        args.push(list);
                    }
                    (None, None, Some(key)) => {
                        crate::ctx::require_input_file(&std::path::PathBuf::from(&key))?;
                        args.push("-k".into());
                        args.push(key);
                    }
                    _ => anyhow::bail!(
                        "crowbar needs `password`, `passlist`, or `keyfile` (exactly one)"
                    ),
                }
                if let Some(port) = input.get("port").and_then(|v| v.as_u64()) {
                    if port == 0 || port > 65_535 {
                        anyhow::bail!("invalid port");
                    }
                    args.push("-p".into());
                    args.push(port.to_string());
                }

                args.push("-q".into());
                Ok(args)
            }
            "tplmap" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("tplmap needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }

                Ok(vec!["-u".into(), url])
            }
            "patator" => {
                let module = super::str_field(input, "module")?;

                const MODULES: &[&str] = &[
                    "ftp_login", "ssh_login", "smtp_login", "imap_login", "pop_login",
                    "ldap_login", "smb_login", "mysql_login", "pgsql_login", "vnc_login",
                    "rdp_login", "telnet_login", "mssql_login",
                ];
                if !MODULES.contains(&module.as_str()) {
                    anyhow::bail!(
                        "patator module must be one of {MODULES:?}"
                    );
                }
                let host = super::str_field(input, "host")?;
                if host.is_empty()
                    || host.len() > 253
                    || !host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
                {
                    anyhow::bail!("invalid host for patator");
                }
                let mut args = vec![module.clone(), format!("host={host}")];
                if let Some(port) = input.get("port").and_then(|v| v.as_u64()) {
                    if port == 0 || port > 65_535 {
                        anyhow::bail!("invalid port");
                    }
                    args.push(format!("port={port}"));
                }
                if let Some(user) = super::opt_str_field(input, "username") {
                    if !valid_ad_account(&user) {
                        anyhow::bail!("invalid username for patator");
                    }
                    args.push(format!("user={user}"));
                }
                if let Some(pass) = super::opt_str_field(input, "password") {
                    if !valid_secret(&pass) {
                        anyhow::bail!("invalid password for patator");
                    }
                    args.push(format!("password={pass}"));
                }
                if let Some(list) = super::opt_str_field(input, "passlist") {
                    crate::ctx::require_input_file(&std::path::PathBuf::from(&list))?;
                    args.push("password=FILE0".into());
                    args.push(format!("0={list}"));
                }
                if !args.iter().any(|a| a.starts_with("password=")) {
                    anyhow::bail!("patator needs `password` or `passlist`");
                }
                
                let threads = super::opt_u64(input, "threads", 4).clamp(1, 16);
                args.push("--threads".into());
                args.push(threads.to_string());
                Ok(args)
            }
            "droopescan" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("droopescan needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }
                let cms = super::opt_str_field(input, "cms").unwrap_or_else(|| "drupal".into());
                if !["drupal", "wordpress", "silverstripe", "joomla", "moodle"].contains(&cms.as_str()) {
                    anyhow::bail!("cms must be drupal, wordpress, silverstripe, joomla or moodle");
                }
                let threads = super::opt_u64(input, "threads", 8).clamp(1, 32);
                Ok(vec![
                    "scan".into(),
                    cms,
                    "-u".into(),
                    url,
                    "--output".into(),
                    "json".into(),
                    "-t".into(),
                    threads.to_string(),
                ])
            }
            "drupwn" => {
                let target = super::str_field(input, "target")?;
                if target.len() > 253
                    || target.is_empty()
                    || !target
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c))
                {
                    anyhow::bail!("invalid target for drupwn");
                }
                let threads = super::opt_u64(input, "threads", 4).clamp(1, 20);

                let mut args = vec![
                    "--mode".into(),
                    "enum".into(),
                    "--target".into(),
                    target,
                    "--thread".into(),
                    threads.to_string(),
                    "--users".into(),
                    "--nodes".into(),
                    "--modules".into(),
                    "--dfiles".into(),
                    "--themes".into(),
                ];
                let _ = &mut args;
                Ok(args)
            }
            "habu" => {
                let check = super::str_field(input, "check")?;

                const CHECKS: &[&str] = &[
                    "http.headers",
                    "http.tech",
                    "http.options",
                    "vhosts",
                    "whois.domain",
                ];
                if !CHECKS.contains(&check.as_str()) {
                    anyhow::bail!("habu check must be one of {CHECKS:?}");
                }
                let target = super::str_field(input, "target")?;
                if target.is_empty()
                    || target.len() > 2_048
                    || !target
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || ".:/-_".contains(c))
                {
                    anyhow::bail!("invalid target for habu");
                }
                let args = vec![check.clone(), target];
                Ok(args)
            }
            "checksec" => {

                let target_s = super::str_field(input, "target")?;
                let target = std::path::PathBuf::from(&target_s);
                crate::ctx::require_input_file(&target)?;
                if !target.starts_with(&ctx.config.tools_dir)
                    && !target.starts_with(&ctx.config.paths.root)
                {
                    anyhow::bail!("target must live under the tools dir or the data root");
                }
                Ok(vec![
                    format!("--file={target_s}"),
                    "--output=json".into(),
                ])
            }
            "dvcs-ripper" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("dvcs-ripper needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }
                let vcs = super::opt_str_field(input, "vcs").unwrap_or_else(|| "git".into());
                let suffix = match vcs.as_str() {
                    "git" => "/.git/",
                    "svn" => "/.svn/",
                    "hg" => "/.hg/",
                    "bzr" => "/.bzr/",
                    other => anyhow::bail!(
                        "vcs must be git, svn, hg or bzr (got `{other}`)"
                    ),
                };
                let url = if url.ends_with(suffix) {
                    url
                } else {
                    format!("{}{}", url.trim_end_matches('/'), suffix)
                };

                let mut args = vec!["-u".into(), url];
                if input.get("insecure").and_then(|v| v.as_bool()).unwrap_or(false) {
                    args.push("-s".into());
                }
                Ok(args)
            }
            "svn-extractor" => {
                let url = super::str_field(input, "url")?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    anyhow::bail!("svn-extractor needs an http(s) url");
                }
                if url.len() > 2_048 {
                    anyhow::bail!("url too long");
                }
                let mut args = vec!["--url".into(), url];
                if input.get("userlist").and_then(|v| v.as_bool()).unwrap_or(false) {
                    args.push("--userlist".into());
                }
                if input.get("noextract").and_then(|v| v.as_bool()).unwrap_or(false) {
                    args.push("--noextract".into());
                }
                Ok(args)
            }
            "GetUserSPNs.py" => {
                let domain = super::str_field(input, "domain")?;
                if !valid_ad_domain(&domain) {
                    anyhow::bail!("invalid AD domain");
                }
                let username = super::str_field(input, "username")?;
                if !valid_ad_account(&username) {
                    anyhow::bail!("invalid username");
                }
                let dc_ip = super::str_field(input, "dc_ip")?;
                if !valid_dc_target(&dc_ip) {
                    anyhow::bail!("invalid dc_ip");
                }
                let mut args = Vec::new();
                match (
                    super::opt_str_field(input, "password"),
                    super::opt_str_field(input, "hashes"),
                ) {
                    (Some(p), _) => {
                        if !valid_secret(&p) {
                            anyhow::bail!("invalid password");
                        }
                        args.push(format!("{domain}/{username}:{p}"));
                    }
                    (None, Some(h)) => {
                        if !valid_ntlm_hash_pair(&h) {
                            anyhow::bail!("invalid `hashes` (expected LM:NT, 32 hex each)");
                        }
                        args.push(format!("{domain}/{username}"));
                        args.push("-hashes".into());
                        args.push(h);
                    }
                    (None, None) => anyhow::bail!("provide `password` or `hashes`"),
                }
                args.push("-dc-ip".into());
                args.push(dc_ip);
                args.push("-request".into());
                Ok(args)
            }
            "GetNPUsers.py" => {
                let domain = super::str_field(input, "domain")?;
                if !valid_ad_domain(&domain) {
                    anyhow::bail!("invalid AD domain");
                }
                let dc_ip = super::str_field(input, "dc_ip")?;
                if !valid_dc_target(&dc_ip) {
                    anyhow::bail!("invalid dc_ip");
                }
                let mut args = Vec::new();
                match (
                    super::opt_str_field(input, "username"),
                    super::opt_str_field(input, "usersfile"),
                ) {
                    (Some(u), _) => {
                        if !valid_ad_account(&u) {
                            anyhow::bail!("invalid username");
                        }
                        args.push(format!("{domain}/{u}"));
                    }
                    (None, Some(list)) => {
                        let p = std::path::PathBuf::from(&list);
                        crate::ctx::require_input_file(&p)?;
                        args.push(format!("{domain}/"));
                        args.push("-usersfile".into());
                        args.push(list);
                    }
                    (None, None) => anyhow::bail!("provide `username` or `usersfile`"),
                }
                args.push("-no-pass".into());
                args.push("-dc-ip".into());
                args.push(dc_ip);
                args.push("-format".into());
                args.push("hashcat".into());
                Ok(args)
            }
            "crackmapexec" => {
                let protocol = super::str_field(input, "protocol")?;
                if !["smb", "winrm", "ldap"].contains(&protocol.as_str()) {
                    anyhow::bail!("protocol must be smb, winrm, or ldap");
                }
                let target = super::str_field(input, "target")?;
                if !valid_dc_target(&target) && !is_bare_cidr(&target) {
                    anyhow::bail!("invalid target for crackmapexec");
                }
                let mut args = vec![protocol, target];
                if let Some(u) = super::opt_str_field(input, "username") {
                    if !valid_ad_account(&u) {
                        anyhow::bail!("invalid username");
                    }
                    args.push("-u".into());
                    args.push(u);
                }
                match (
                    super::opt_str_field(input, "password"),
                    super::opt_str_field(input, "hashes"),
                ) {
                    (Some(p), _) => {
                        if !valid_secret(&p) {
                            anyhow::bail!("invalid password");
                        }
                        args.push("-p".into());
                        args.push(p);
                    }
                    (None, Some(h)) => {
                        if !valid_ntlm_hash_pair(&h) {
                            anyhow::bail!("invalid `hashes` (expected LM:NT or a bare NT hash)");
                        }
                        args.push("-H".into());
                        args.push(h);
                    }
                    (None, None) => {}
                }
                if let Some(domain) = super::opt_str_field(input, "domain") {
                    if !valid_ad_domain(&domain) {
                        anyhow::bail!("invalid domain");
                    }
                    args.push("-d".into());
                    args.push(domain);
                }

                const ALLOWED_MODULES: &[&str] = &[
                    "--shares",
                    "--users",
                    "--groups",
                    "--sessions",
                    "--pass-pol",
                    "--loggedon-users",
                    "--local-groups",
                    "--disks",
                ];
                if let Some(m) = super::opt_str_field(input, "enum_flag") {
                    if !ALLOWED_MODULES.contains(&m.as_str()) {
                        anyhow::bail!(
                            "enum_flag must be one of {ALLOWED_MODULES:?} (no code-execution \
                             flags are ever accepted)"
                        );
                    }
                    args.push(m);
                }
                Ok(args)
            }
            "bloodhound-python" => {
                let domain = super::str_field(input, "domain")?;
                if !valid_ad_domain(&domain) {
                    anyhow::bail!("invalid AD domain");
                }
                let username = super::str_field(input, "username")?;
                if !valid_ad_account(&username) {
                    anyhow::bail!("invalid username");
                }
                let password = super::str_field(input, "password")?;
                if !valid_secret(&password) {
                    anyhow::bail!("invalid password");
                }
                let dc_ip = super::str_field(input, "dc_ip")?;
                if !valid_dc_target(&dc_ip) {
                    anyhow::bail!("invalid dc_ip");
                }
                let method = super::opt_str_field(input, "collection_method")
                    .unwrap_or_else(|| "DCOnly".into());
                const ALLOWED_METHODS: &[&str] = &[
                    "Default",
                    "DCOnly",
                    "All",
                    "Group",
                    "LocalAdmin",
                    "Session",
                    "Trusts",
                    "ACL",
                ];
                if !ALLOWED_METHODS.contains(&method.as_str()) {
                    anyhow::bail!("collection_method must be one of {ALLOWED_METHODS:?}");
                }
                Ok(vec![
                    "-d".into(),
                    domain,
                    "-u".into(),
                    username,
                    "-p".into(),
                    password,
                    "-ns".into(),
                    dc_ip.clone(),
                    "-dc".into(),
                    dc_ip,
                    "-c".into(),
                    method,
                    "--zip".into(),
                ])
            }
            "kube-hunter" => {
                let host = super::str_field(input, "host")?;
                if !valid_dc_target(&host) && !is_bare_cidr(&host) {
                    anyhow::bail!("invalid host for kube-hunter");
                }
                Ok(vec![
                    "--remote".into(),
                    host,
                    "--report".into(),
                    "json".into(),
                ])
            }
            other => anyhow::bail!("no argument builder for `{other}`"),
        }
    }

    fn john_plan(
        &self,
        input: &serde_json::Value,
        ctx: &ToolCtx,
        hashfile: &std::path::Path,
        max_run_secs: u64,
    ) -> anyhow::Result<(Vec<String>, Vec<String>)> {
        let pot = ctx.workdir.join("lantern.pot");
        let pot_arg = format!("--pot={}", pot.display());
        let mut crack = vec![pot_arg.clone()];
        let mut show = vec!["--show".to_string(), pot_arg];

        if let Some(fmt) = super::opt_str_field(input, "format") {
            if fmt.len() > 64
                || !fmt
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
            {
                anyhow::bail!("invalid john format name");
            }
            crack.push(format!("--format={fmt}"));
            show.push(format!("--format={fmt}"));
        }

        let wordlist = match super::opt_str_field(input, "wordlist") {
            Some(p) => {
                let path = std::path::PathBuf::from(&p);
                crate::ctx::require_input_file(&path)?;
                
                if !path.starts_with(&ctx.config.tools_dir)
                    && !path.starts_with(&ctx.config.paths.root)
                {
                    anyhow::bail!("wordlist must live under the tools dir or the data root");
                }
                path
            }
            None => {
                let d = ctx.config.tools_dir.join("john").join("password.lst");
                if !d.is_file() {
                    anyhow::bail!("no bundled wordlist: pass `wordlist` or run `lantern setup`");
                }
                d
            }
        };
        crack.push(format!("--wordlist={}", wordlist.display()));
        if input
            .get("rules")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            crack.push("--rules".into());
        }
        crack.push(format!("--max-run-time={max_run_secs}"));
        crack.push(hashfile.display().to_string());
        show.push(hashfile.display().to_string());
        Ok((crack, show))
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(match self.entry.binary {
            "nmap" => 180,
            "nikto" => 300,
            "sqlmap" => 600,
            "hydra" => 180,
            "tcpdump" => 60,
            "nuclei" => 600,
            "msfconsole" => 300,
            "john" => 360,
            "testssl.sh" => 300,
            "gobuster" => 300,

            "amass" => 1_920,
            "GetUserSPNs.py" => 120,
            "GetNPUsers.py" => 120,
            "crackmapexec" => 180,
            "bloodhound-python" => 600,
            "kube-hunter" => 300,
            "subfinder" => 360,
            "sslscan" => 300,
            "wafw00f" => 120,
            "dnsrecon" => 300,
            "wfuzz" => 300,
            "dirsearch" => 300,
            "wig" => 180,
            "yara" => 120,
            "parameth" => 300,
            "gitleaks" => 300,
            "commix" => 600,
            "jadx" => 600,
            "bulk_extractor" => 600,
            "vol" => 600,
            "photon" => 600,
            "GitHack.py" => 600,
            "waybackpack" => 300,
            "trufflehog" => 600,
            "knockpy" => 900,
            "git-dumper.sh" => 600,
            "ssh-audit" => 180,
            "dnstwist" => 300,
            "smbmap" => 180,
            "crowbar" => 600,
            "tplmap" => 300,
            "patator" => 600,
            "droopescan" => 600,
            "drupwn" => 600,
            "habu" => 120,
            "checksec" => 60,
            "dvcs-ripper" => 600,
            "svn-extractor" => 600,
            _ => 120,
        })
    }

    fn summarize(&self, out: &exec::ExecOutcome) -> String {
        let text = out.combined(12_000);
        let lines: Vec<&str> = text.lines().collect();
        match self.entry.binary {
            "nmap" => {
                let ports: Vec<&str> = lines
                    .iter()
                    .filter(|l| {
                        let t = l.trim();
                        t.starts_with(|c: char| c.is_ascii_digit())
                            && t.contains("/tcp")
                            && t.split_whitespace().count() >= 3
                    })
                    .copied()
                    .collect();
                if ports.is_empty() {
                    format!("nmap: no open ports reported (exit {:?})", out.exit_code)
                } else {
                    format!("nmap: {} open port(s): {}", ports.len(), ports.join(" | "))
                }
            }
            "sqlmap" => {
                let hits: Vec<&str> = lines
                    .iter()
                    .filter(|l| l.to_ascii_lowercase().contains("is vulnerable"))
                    .copied()
                    .collect();
                if hits.is_empty() {
                    "sqlmap: finished, no injectable parameter identified".into()
                } else {
                    format!("sqlmap: {} injectable parameter(s)", hits.len())
                }
            }
            "nikto" => {
                let osv: Vec<&str> = lines
                    .iter()
                    .filter(|l| l.starts_with("+ OSVDB"))
                    .copied()
                    .collect();
                let findings: Vec<&str> = lines
                    .iter()
                    .filter(|l| l.starts_with('+') && !l.starts_with("+ OSVDB") && l.len() > 12)
                    .copied()
                    .collect();
                format!(
                    "nikto: {} finding(s), {} known-vulnerability reference(s)",
                    findings.len(),
                    osv.len()
                )
            }
            "hydra" => {
                let found: Vec<&str> = lines
                    .iter()
                    .filter(|l| l.starts_with("[") && l.contains("password:"))
                    .copied()
                    .collect();
                if found.is_empty() {
                    "hydra: completed, no credential found".into()
                } else {
                    format!("hydra: {} credential(s) found", found.len())
                }
            }
            "tcpdump" => {
                format!(
                    "tcpdump: captured {} packet(s)",
                    out.stdout
                        .lines()
                        .filter(|l| l.starts_with(|c: char| c.is_ascii_digit()))
                        .count()
                )
            }
            "nuclei" => {
                let mut by_sev: Vec<(String, usize)> = Vec::new();
                let mut total = 0usize;
                for line in out.stdout.lines() {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                        if v.get("name").is_some() {
                            total += 1;
                            let sev = v
                                .pointer("/info/severity")
                                .and_then(|s| s.as_str())
                                .unwrap_or("unknown")
                                .to_string();
                            match by_sev.iter_mut().find(|(s, _)| *s == sev) {
                                Some((_, n)) => *n += 1,
                                None => by_sev.push((sev, 1)),
                            }
                        }
                    }
                }
                if total == 0 {
                    "nuclei: finished, no template matched".into()
                } else {
                    let detail: Vec<String> =
                        by_sev.iter().map(|(s, n)| format!("{s}: {n}")).collect();
                    format!("nuclei: {total} finding(s) ({})", detail.join(", "))
                }
            }
            "msfconsole" => {
                let sessions = lines
                    .iter()
                    .filter(|l| l.to_ascii_lowercase().contains("session opened"))
                    .count();
                if sessions > 0 {
                    format!("msfconsole: {sessions} session(s) opened")
                } else if text.contains("Completed")
                    || text.to_ascii_lowercase().contains("checked")
                {
                    "msfconsole: module finished without a session".into()
                } else {
                    format!("msfconsole: exit {:?}", out.exit_code)
                }
            }
            "john" => {
                let cracked = john_cracked(&text);
                if cracked == 0 {
                    "john: finished, nothing cracked".into()
                } else {
                    format!("john: {cracked} hash(es) cracked")
                }
            }
            "testssl.sh" => {
                let vulnerable: Vec<&str> = lines
                    .iter()
                    .filter(|l| l.contains("VULNERABLE"))
                    .copied()
                    .collect();
                if vulnerable.is_empty() {
                    "testssl.sh: no VULNERABLE findings reported".into()
                } else {
                    format!(
                        "testssl.sh: {} VULNERABLE finding(s): {}",
                        vulnerable.len(),
                        vulnerable
                            .iter()
                            .take(3)
                            .map(|l| l.trim())
                            .collect::<Vec<_>>()
                            .join(" | ")
                    )
                }
            }
            "gobuster" => {

                let found: Vec<&str> = lines
                    .iter()
                    .filter(|l| l.to_ascii_lowercase().contains("(status:"))
                    .copied()
                    .collect();
                if found.is_empty() {
                    "gobuster: no paths found".into()
                } else {
                    format!("gobuster: {} path(s) found", found.len())
                }
            }
            "amass" => {
                
                let names: Vec<&str> = lines
                    .iter()
                    .filter(|l| {
                        l.contains('.') && !l.trim().is_empty() && !l.starts_with(['[', ' '])
                    })
                    .copied()
                    .collect();
                if names.is_empty() {
                    "amass: no additional names resolved".into()
                } else {
                    format!("amass: {} name(s) resolved", names.len())
                }
            }
            "GetUserSPNs.py" => {
                let hits = lines.iter().filter(|l| l.contains("$krb5tgs$")).count();
                if hits == 0 {
                    "GetUserSPNs.py: no roastable service accounts found".into()
                } else {
                    format!("GetUserSPNs.py: {hits} roastable service account hash(es)")
                }
            }
            "GetNPUsers.py" => {
                let hits = lines.iter().filter(|l| l.contains("$krb5asrep$")).count();
                if hits == 0 {
                    "GetNPUsers.py: no AS-REP roastable accounts found".into()
                } else {
                    format!("GetNPUsers.py: {hits} AS-REP roastable account hash(es)")
                }
            }
            "crackmapexec" => {
                let hits = lines.iter().filter(|l| l.contains("[+]")).count();
                format!(
                    "crackmapexec: {hits} successful check(s) (exit {:?})",
                    out.exit_code
                )
            }
            "bloodhound-python" => {
                if text.contains(".zip") || text.to_ascii_lowercase().contains("done") {
                    "bloodhound-python: collection finished".into()
                } else {
                    format!("bloodhound-python: exit {:?}", out.exit_code)
                }
            }
            "subfinder" => {
                let names: Vec<&str> = lines
                    .iter()
                    .filter(|l| {
                        let t = l.trim();
                        t.contains('.') && !t.contains(' ') && !t.is_empty()
                    })
                    .copied()
                    .collect();
                if names.is_empty() {
                    "subfinder: no subdomains reported".into()
                } else {
                    format!("subfinder: {} subdomain(s) reported", names.len())
                }
            }
            "sslscan" => {
                let accepted = lines
                    .iter()
                    .filter(|l| l.trim().starts_with("Accepted"))
                    .count();
                let rejected = lines
                    .iter()
                    .filter(|l| l.trim().starts_with("Rejected"))
                    .count();
                format!("sslscan: {accepted} accepted cipher(s), {rejected} rejected")
            }
            "wafw00f" => {
                let hits: Vec<&str> = lines
                    .iter()
                    .filter(|l| l.contains("is behind"))
                    .copied()
                    .collect();
                if hits.is_empty() {
                    "wafw00f: no WAF identified".into()
                } else {
                    format!("wafw00f: {}", hits.join(" | "))
                }
            }
            "wfuzz" => {
                let found: Vec<&str> = lines
                    .iter()
                    .filter(|l| l.contains("FUZZ") || l.contains("Total rows:"))
                    .copied()
                    .collect();
                let _ = found;
                let total = lines
                    .iter()
                    .find(|l| l.contains("Total rows:"))
                    .map(|l| l.trim().to_string())
                    .unwrap_or_else(|| "wfuzz: finished".into());
                total
            }
            "yara" => {
                let hits = lines.iter().filter(|l| !l.trim().is_empty()).count();
                if hits == 0 {
                    "yara: no rules matched".into()
                } else {
                    format!("yara: {hits} match line(s)")
                }
            }
            "gitleaks" => {
                let hits = text.matches("Finding:").count();
                if hits == 0 {
                    "gitleaks: no secrets found (secrets redacted)".into()
                } else {
                    format!("gitleaks: {hits} finding(s) (secrets redacted)")
                }
            }
            "commix" => {
                let hits = lines
                    .iter()
                    .filter(|l| {
                        let s = l.to_ascii_lowercase();
                        s.contains("vulnerable") || s.contains("injectable")
                    })
                    .count();
                if hits == 0 {
                    "commix: finished, no injection point identified".into()
                } else {
                    format!("commix: {hits} injection-related line(s)")
                }
            }
            "trufflehog" => {
                let hits = out
                    .stdout
                    .lines()
                    .filter(|l| l.trim_start().starts_with('{') && l.contains("DetectorName"))
                    .count();
                if hits == 0 {
                    "trufflehog: no secrets found".into()
                } else {
                    format!("trufflehog: {hits} finding(s) (JSON in artifact log)")
                }
            }
            "ssh-audit" => {
                let hits = text.matches("\"fail\"").count() + text.matches("\"warn\"").count();
                if hits == 0 {
                    "ssh-audit: no fail/warn-rated algorithms reported".into()
                } else {
                    format!("ssh-audit: {hits} fail/warn line(s) in JSON output")
                }
            }
            "dnstwist" => {
                let hits = out.stdout.matches("\"domain\"").count();
                if hits == 0 {
                    "dnstwist: no permutations returned".into()
                } else {
                    format!("dnstwist: {hits} permutation(s) in JSON")
                }
            }
            "smbmap" => {
                let shares = lines.iter().filter(|l| l.contains("READ") || l.contains("WRITE")).count();
                let signing = lines.iter().filter(|l| l.contains("signing")).count();
                format!("smbmap: {shares} share line(s), {signing} signing line(s)")
            }
            "crowbar" => {
                let hits = lines.iter().filter(|l| l.contains("SUCCESS")).count();
                if hits == 0 {
                    "crowbar: finished, no credential found".into()
                } else {
                    format!("crowbar: {hits} success(es) in output")
                }
            }
            "tplmap" => {
                let hits = lines
                    .iter()
                    .filter(|l| l.contains("injectable") || l.contains("injection point"))
                    .count();
                if hits == 0 {
                    "tplmap: finished, no injectable parameter identified".into()
                } else {
                    format!("tplmap: {hits} injection-related line(s)")
                }
            }
            "checksec" => {
                let relro = out.stdout.contains("relro");
                format!("checksec: json={relro}")
            }
            "dvcs-ripper" => {
                let hits = text.lines().filter(|l| l.to_ascii_lowercase().contains("download") || l.contains("Checkout")).count();
                format!("dvcs-ripper: {hits} download/checkout line(s)")
            }
            "svn-extractor" => {
                let hits = lines.iter().filter(|l| l.contains(".svn-base") || l.to_ascii_lowercase().contains("found")).count();
                format!("svn-extractor: {hits} extracted/found line(s)")
            }
            "habu" => {
                let n = lines.iter().filter(|l| !l.trim().is_empty()).count();
                format!("habu: {n} output line(s)")
            }
            "drupwn" => {
                let hits = lines.iter().filter(|l| l.to_ascii_lowercase().contains("drupal") && !l.trim().is_empty()).count();
                format!("drupwn: {hits} output line(s)")
            }
            "droopescan" => {
                let versions = out.stdout.matches("\"version\"").count();
                let plugins = out.stdout.matches("\"plugins\"").count();
                format!("droopescan: version block(s)={versions}, plugins block(s)={plugins} (JSON)")
            }
            "patator" => {
                let hits = lines.iter().filter(|l| l.contains("INFO -") && l.contains("|")).count();
                if hits == 0 {
                    "patator: finished, no successful login".into()
                } else {
                    format!("patator: {hits} result line(s) (check `mesg` column)")
                }
            }
            "kube-hunter" => {
                let hits = text.matches("\"vulnerability\"").count();
                if hits == 0 {
                    "kube-hunter: finished, no vulnerabilities reported".into()
                } else {
                    format!("kube-hunter: {hits} vulnerabilit(y/ies) reported")
                }
            }
            _ => {
                let first = lines.first().unwrap_or(&"").to_string();
                format!("{}: exit {:?} {}", self.entry.binary, out.exit_code, first)
            }
        }
    }

    async fn execute_john(
        &self,
        input: serde_json::Value,
        ctx: &ToolCtx,
    ) -> anyhow::Result<ToolOutput> {
        let hashes = super::str_field(&input, "hashes")?;
        let blob = validate_hashes(&hashes)?;
        let hash_path = ctx.write_artifact("john-hashes.txt", blob.as_bytes())?;
        let max_run = self.timeout().as_secs().saturating_sub(30).max(30);
        let (crack, show) = self.john_plan(&input, ctx, &hash_path, max_run)?;

        let started = std::time::Instant::now();
        let crack_out = exec::run(
            ExecRequest {
                tool: self.name(),
                binary: "john",
                args: &crack,
                timeout: self.timeout(),
                max_output_bytes: ctx.config.max_output_bytes,
                offensive: self.entry.offensive,
                resolved_ips: &[],
            },
            ctx,
        )
        .await?;

        let show_out = if crack_out.timed_out {
            None
        } else {
            Some(
                exec::run(
                    ExecRequest {
                        tool: self.name(),
                        binary: "john",
                        args: &show,
                        timeout: Duration::from_secs(30),
                        max_output_bytes: ctx.config.max_output_bytes,
                        offensive: self.entry.offensive,
                        resolved_ips: &[],
                    },
                    ctx,
                )
                .await?,
            )
        };

        let mut text = crack_out.combined(8_000);
        if let Some(s) = &show_out {
            text.push_str("\n--- john --show ---\n");
            text.push_str(&s.combined(4_000));
        }
        let cracked = john_cracked(&text);
        let total = blob.lines().filter(|l| !l.trim().is_empty()).count();
        let summary = if cracked == 0 {
            format!("john: finished, nothing cracked ({total} hash(es) supplied)")
        } else {
            format!("john: {cracked} of {total} hash(es) cracked")
        };

        let elapsed = started.elapsed().as_millis() as u64;
        let log = format!(
            "$ john {}\n$ john {}\n{}",
            crack.join(" "),
            show.join(" "),
            text
        );
        let log_artifact = ctx.write_artifact("john.log", log.as_bytes()).ok();

        let out_json = json!({
            "binary": "john",
            "args": crack,
            "exit_code": crack_out.exit_code,
            "timed_out": crack_out.timed_out,
            "duration_ms": elapsed,
            "cracked": cracked,
            "hashes": total,
            "output": lantern_core::text_clip(&text, 6_000),
        });
        let mut o = ToolOutput::new(
            format!(
                "{summary} (john exit {:?} in {elapsed} ms)",
                crack_out.exit_code
            ),
            out_json,
            crack_out.success(),
        );
        let mut artifacts = vec![hash_path];
        if let Some(a) = log_artifact {
            artifacts.push(a);
        }
        o = o.with_artifacts(artifacts);
        Ok(o)
    }
}

fn validate_hashes(raw: &str) -> anyhow::Result<String> {
    let mut out = String::new();
    let mut count = 0usize;
    for line in raw.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        count += 1;
        if count > 64 {
            anyhow::bail!("too many hashes (max 64 per call)");
        }
        if l.len() > 512 {
            anyhow::bail!("hash line too long (max 512 characters)");
        }
        if !l
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "$*/:+.,=@-".contains(c))
        {
            anyhow::bail!("hash line contains an unsupported character");
        }
        out.push_str(l);
        out.push('\n');
    }
    if count == 0 {
        anyhow::bail!("no hashes supplied");
    }
    Ok(out)
}

fn john_cracked(text: &str) -> usize {
    for line in text.lines() {
        if let Some(cracked_at) = line.find(" cracked") {
            let head = &line[..cracked_at];
            if let Some(hash_at) = head.rfind(" password hash") {
                if let Some(n) = head[..hash_at]
                    .trim_end()
                    .rsplit(' ')
                    .next()
                    .and_then(|t| t.parse::<usize>().ok())
                {
                    return n;
                }
            }
        }
    }
    0
}

pub fn host_tool_name(binary: &str) -> &'static str {
    
    match binary {
        "nmap" => "host_nmap",
        "nikto" => "host_nikto",
        "tcpdump" => "host_tcpdump",
        "sqlmap" => "host_sqlmap",
        "hydra" => "host_hydra",
        "nuclei" => "host_nuclei",
        "msfconsole" => "host_msfconsole",
        "john" => "host_john",
        "testssl.sh" => "host_testssl",
        "gobuster" => "host_gobuster",
        "amass" => "host_amass",
        "GetUserSPNs.py" => "host_getuserspns",
        "GetNPUsers.py" => "host_getnpusers",
        "crackmapexec" => "host_crackmapexec",
        "bloodhound-python" => "host_bloodhound",
        "kube-hunter" => "host_kubehunter",
        "subfinder" => "host_subfinder",
        "sslscan" => "host_sslscan",
        "wafw00f" => "host_wafw00f",
        "dnsrecon" => "host_dnsrecon",
        "wfuzz" => "host_wfuzz",
        "dirsearch" => "host_dirsearch",
        "wig" => "host_wig",
        "yara" => "host_yara",
        "parameth" => "host_parameth",
        "gitleaks" => "host_gitleaks",
        "commix" => "host_commix",
        "jadx" => "host_jadx",
        "bulk_extractor" => "host_bulk_extractor",
        "vol" => "host_vol",
        "photon" => "host_photon",
        "GitHack.py" => "host_githack",
        "waybackpack" => "host_waybackpack",
        "trufflehog" => "host_trufflehog",
        "knockpy" => "host_knockpy",
        "git-dumper.sh" => "host_gitdumper",
        "ssh-audit" => "host_sshaudit",
        "dnstwist" => "host_dnstwist",
        "smbmap" => "host_smbmap",
        "crowbar" => "host_crowbar",
        "tplmap" => "host_tplmap",
        "patator" => "host_patator",
        "droopescan" => "host_droopescan",
        "drupwn" => "host_drupwn",
        "habu" => "host_habu",
        "checksec" => "host_checksec",
        "dvcs-ripper" => "host_dvcsripper",
        "svn-extractor" => "host_svnextractor",
        _ => "host_unknown",
    }
}

pub fn host_tool_names() -> Vec<&'static str> {
    host_tools()
        .iter()
        .map(|h| host_tool_name(h.binary))
        .collect()
}

impl Tool for HostTool {
    fn name(&self) -> &'static str {
        host_tool_name(self.entry.binary)
    }

    fn description(&self) -> &'static str {
        self.entry.description
    }

    fn parameters(&self) -> serde_json::Value {
        match self.entry.binary {
            "nmap" => json!({
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "in-scope host or IP"},
                    "ports": {"type": "string", "description": "e.g. \"1-1024,3306\" (digits, commas, dashes only)"}
                },
                "required": ["host"]
            }),
            "nikto" => json!({
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "in-scope host or IP"},
                    "port": {"type": "integer", "description": "web port, default 80"}
                },
                "required": ["host"]
            }),
            "tcpdump" => json!({
                "type": "object",
                "properties": {
                    "iface": {"type": "string", "description": "interface, e.g. wlan0"},
                    "packets": {"type": "integer", "description": "packet count, default 200, max 5000"},
                    "output": {"type": "string", "description": "pcap filename inside the flow workdir"},
                    "filter": {"type": "string", "description": "optional bpf filter, e.g. \"port 80\""}
                },
                "required": ["iface"]
            }),
            "sqlmap" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "full in-scope URL, parameterised"},
                    "data": {"type": "string", "description": "optional POST body"},
                    "cookie": {"type": "string", "description": "optional cookie header"},
                    "level": {"type": "integer", "description": "1-5, default 1"},
                    "risk": {"type": "integer", "description": "1-3, default 1"},
                    "technique": {"type": "string", "description": "e.g. BEUST"}
                },
                "required": ["url"]
            }),
            "hydra" => json!({
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "in-scope host or IP"},
                    "service": {"type": "string", "description": "e.g. ssh, http-get, ftp"},
                    "port": {"type": "integer"},
                    "username": {"type": "string", "description": "single username"},
                    "userlist": {"type": "string", "description": "file with usernames, one per line"},
                    "passlist": {"type": "string", "description": "file with passwords, one per line"}
                },
                "required": ["host", "service", "passlist"]
            }),
            "nuclei" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope http(s) url"},
                    "severity": {"type": "string", "description": "info|low|medium|high|critical"},
                    "tags": {"type": "string", "description": "comma-separated template tags"}
                },
                "required": ["url"]
            }),
            "msfconsole" => json!({
                "type": "object",
                "properties": {
                    "module": {"type": "string", "description": "e.g. auxiliary/scanner/http/title"},
                    "host": {"type": "string", "description": "in-scope host, IP or CIDR (RHOSTS)"},
                    "port": {"type": "integer", "description": "RPORT"},
                    "action": {"type": "string", "description": "run (default) or check"},
                    "options": {
                        "type": "object",
                        "description": "datastore options, e.g. {\"TARGETURI\": \"/wp-login.php\"}"
                    }
                },
                "required": ["module", "host"]
            }),
            "john" => json!({
                "type": "object",
                "properties": {
                    "hashes": {"type": "string", "description": "one hash per line (max 64)"},
                    "format": {"type": "string", "description": "john format, e.g. raw-md5, NT, bcrypt"},
                    "wordlist": {"type": "string", "description": "wordlist path under the tools dir or data root"},
                    "rules": {"type": "boolean", "description": "apply word-mangling rules (slower)"}
                },
                "required": ["hashes"]
            }),
            "testssl.sh" => json!({
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "in-scope host or IP"},
                    "port": {"type": "integer", "description": "TLS port, default 443"}
                },
                "required": ["host"]
            }),
            "gobuster" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope http(s) url"},
                    "wordlist": {"type": "string", "description": "optional wordlist path under the tools dir or data root; defaults to the bundled list"},
                    "threads": {"type": "integer", "description": "1-50, default 20"},
                    "extensions": {"type": "string", "description": "comma-separated extensions, e.g. \"php,bak\""}
                },
                "required": ["url"]
            }),
            "amass" => json!({
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "in-scope domain"},
                    "timeout_minutes": {"type": "integer", "description": "1-30, default 5"},
                    "brute": {"type": "boolean", "description": "also active-brute-force subdomains (more traffic)"}
                },
                "required": ["host"]
            }),
            "GetUserSPNs.py" => json!({
                "type": "object",
                "properties": {
                    "domain": {"type": "string"},
                    "username": {"type": "string"},
                    "password": {"type": "string", "description": "or `hashes`"},
                    "hashes": {"type": "string", "description": "NTLM LM:NT"},
                    "dc_ip": {"type": "string", "description": "in-scope DC"}
                },
                "required": ["domain", "username", "dc_ip"]
            }),
            "GetNPUsers.py" => json!({
                "type": "object",
                "properties": {
                    "domain": {"type": "string"},
                    "username": {"type": "string"},
                    "usersfile": {"type": "string", "description": "one user per line"},
                    "dc_ip": {"type": "string", "description": "in-scope DC"}
                },
                "required": ["domain", "dc_ip"]
            }),
            "crackmapexec" => json!({
                "type": "object",
                "properties": {
                    "protocol": {"type": "string", "description": "smb|winrm|ldap"},
                    "target": {"type": "string", "description": "in-scope host/IP/CIDR"},
                    "username": {"type": "string"},
                    "password": {"type": "string"},
                    "hashes": {"type": "string", "description": "NTLM LM:NT or NT"},
                    "domain": {"type": "string"},
                    "enum_flag": {"type": "string", "description": "read-only only: --shares --users --groups --sessions --pass-pol --loggedon-users --local-groups --disks"}
                },
                "required": ["protocol", "target"]
            }),
            "bloodhound-python" => json!({
                "type": "object",
                "properties": {
                    "domain": {"type": "string"},
                    "username": {"type": "string"},
                    "password": {"type": "string"},
                    "dc_ip": {"type": "string", "description": "in-scope DC"},
                    "collection_method": {"type": "string", "description": "DCOnly|All|Group|Session|Trusts|ACL"}
                },
                "required": ["domain", "username", "password", "dc_ip"]
            }),
            "kube-hunter" => json!({
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "in-scope Kubernetes API/node host, IP, or CIDR"}
                },
                "required": ["host"]
            }),
            "subfinder" => json!({
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "in-scope domain"}
                },
                "required": ["host"]
            }),
            "sslscan" => json!({
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "in-scope host or IP"},
                    "port": {"type": "integer", "description": "TLS port, default 443"}
                },
                "required": ["host"]
            }),
            "wafw00f" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope http(s) url"}
                },
                "required": ["url"]
            }),
            "dnsrecon" => json!({
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "in-scope domain"}
                },
                "required": ["host"]
            }),
            "wfuzz" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope http(s) url; FUZZ keyword appended as /FUZZ if absent"},
                    "wordlist": {"type": "string", "description": "optional wordlist path under the tools dir or data root; defaults to the bundled list"},
                    "threads": {"type": "integer", "description": "1-50, default 20"}
                },
                "required": ["url"]
            }),
            "dirsearch" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope http(s) url"},
                    "extensions": {"type": "string", "description": "comma-separated, default php,html,js"},
                    "wordlist": {"type": "string", "description": "optional wordlist path under the tools dir or data root"}
                },
                "required": ["url"]
            }),
            "wig" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope http(s) url"},
                    "threads": {"type": "integer", "description": "1-50, default 10"}
                },
                "required": ["url"]
            }),
            "yara" => json!({
                "type": "object",
                "properties": {
                    "rules": {"type": "string", "description": "YARA rules file under the tools dir or data root"},
                    "target": {"type": "string", "description": "local file to scan, under the tools dir or data root (offline)"}
                },
                "required": ["rules", "target"]
            }),
            "parameth" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope http(s) url"},
                    "params": {"type": "string", "description": "optional comma-separated parameter names to probe for"},
                    "threads": {"type": "integer", "description": "1-50, default 10"}
                },
                "required": ["url"]
            }),
            "gitleaks" => json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "local dir/file/git repo under the tools dir or data root (offline)"},
                    "mode": {"type": "string", "description": "dir (default) or git"}
                },
                "required": ["target"]
            }),
            "commix" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope http(s) url with the parameter to test"},
                    "data": {"type": "string", "description": "optional POST body"},
                    "technique": {"type": "string", "description": "results-based|boolean-based|time-based|file-based"}
                },
                "required": ["url"]
            }),
            "jadx" | "bulk_extractor" => json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "local APK/DEX/jar (jadx) or disk image (bulk_extractor) under the tools dir or data root (offline)"},
                    "output": {"type": "string", "description": "output folder name inside the flow workdir (default jadx-out / bulk_extractor-out)"}
                },
                "required": ["target"]
            }),
            "vol" => json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "local memory image under the tools dir or data root (offline)"},
                    "plugin": {"type": "string", "description": "volatility plugin, e.g. windows.info (default), windows.pslist, linux.bash"}
                },
                "required": ["target"]
            }),
            "photon" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope http(s) url"},
                    "level": {"type": "integer", "description": "crawl levels 1-5, default 2"},
                    "threads": {"type": "integer", "description": "1-50, default 10"}
                },
                "required": ["url"]
            }),
            "GitHack.py" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope url; /.git/ appended if absent"}
                },
                "required": ["url"]
            }),
            "waybackpack" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope http(s) url (lists archive.org snapshots)"},
                    "from_date": {"type": "string", "description": "optional YYYYMMDDhhss digits"},
                    "to_date": {"type": "string", "description": "optional YYYYMMDDhhss digits"}
                },
                "required": ["url"]
            }),
            "trufflehog" => json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "local dir/file under the tools dir or data root (offline, JSON output, verification disabled)"}
                },
                "required": ["target"]
            }),
            "knockpy" => json!({
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "in-scope domain"},
                    "bruteforce": {"type": "boolean", "description": "also brute-force subdomains with the bundled wordlist (more traffic)"},
                    "threads": {"type": "integer", "description": "1-250, default 50"},
                    "timeout": {"type": "integer", "description": "per-step timeout secs 1-30, default 5"}
                },
                "required": ["host"]
            }),
            "git-dumper.sh" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope url; /.git/ appended if absent"},
                    "dest": {"type": "string", "description": "dest folder name in the flow workdir, default gitdump-out"}
                },
                "required": ["url"]
            }),
            "ssh-audit" => json!({
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "in-scope SSH host or IP"},
                    "port": {"type": "integer", "description": "SSH port, default 22"}
                },
                "required": ["host"]
            }),
            "dnstwist" => json!({
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "in-scope domain to generate lookalikes for"},
                    "registered": {"type": "boolean", "description": "only registered permutations (requires DNS lookups)"}
                },
                "required": ["host"]
            }),
            "smbmap" => json!({
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "in-scope SMB host or IP"},
                    "domain": {"type": "string", "description": "optional AD domain"},
                    "username": {"type": "string", "description": "optional username (null session if omitted)"},
                    "password": {"type": "string", "description": "optional password (with username)"},
                    "signing": {"type": "boolean", "description": "only check SMB signing status"}
                },
                "required": ["host"]
            }),
            "crowbar" => json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "in-scope host, IP or CIDR"},
                    "plugin": {"type": "string", "enum": ["rdp", "sshkey", "vnckey"], "description": "service to test"},
                    "username": {"type": "string", "description": "single username"},
                    "password": {"type": "string", "description": "single password (or passlist/keyfile)"},
                    "passlist": {"type": "string", "description": "password list file under tools dir or data root"},
                    "keyfile": {"type": "string", "description": "SSH/VNC key file under tools dir or data root"},
                    "port": {"type": "integer", "description": "service port, default per plugin"}
                },
                "required": ["target", "plugin"]
            }),
            "tplmap" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope http(s) URL with the parameter to test"}
                },
                "required": ["url"]
            }),
            "patator" => json!({
                "type": "object",
                "properties": {
                    "module": {"type": "string", "enum": ["ftp_login","ssh_login","smtp_login","imap_login","pop_login","ldap_login","smb_login","mysql_login","pgsql_login","vnc_login","rdp_login","telnet_login","mssql_login"], "description": "login module"},
                    "host": {"type": "string", "description": "in-scope host or IP"},
                    "port": {"type": "integer", "description": "optional service port"},
                    "username": {"type": "string", "description": "single username"},
                    "password": {"type": "string", "description": "single password (or passlist)"},
                    "passlist": {"type": "string", "description": "password list file under tools dir or data root"},
                    "threads": {"type": "integer", "description": "1-16, default 4"}
                },
                "required": ["module", "host"]
            }),
            "droopescan" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope http(s) url"},
                    "cms": {"type": "string", "enum": ["drupal", "wordpress", "silverstripe", "joomla", "moodle"], "description": "CMS plugin, default drupal"},
                    "threads": {"type": "integer", "description": "1-32, default 8"}
                },
                "required": ["url"]
            }),
            "drupwn" => json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "in-scope Drupal hostname"},
                    "threads": {"type": "integer", "description": "1-20, default 4"}
                },
                "required": ["target"]
            }),
            "habu" => json!({
                "type": "object",
                "properties": {
                    "check": {"type": "string", "enum": ["http.headers", "http.tech", "http.options", "vhosts", "whois.domain"], "description": "Habu subcommand"},
                    "target": {"type": "string", "description": "in-scope URL or hostname"}
                },
                "required": ["check", "target"]
            }),
            "checksec" => json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "local ELF/binary under the tools dir or data root (offline)"}
                },
                "required": ["target"]
            }),
            "dvcs-ripper" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope http(s) url; /.git/ (or vcs path) appended if absent"},
                    "vcs": {"type": "string", "enum": ["git", "svn", "hg", "bzr"], "description": "version control system, default git"},
                    "insecure": {"type": "boolean", "description": "skip TLS certificate verification (-s)"}
                },
                "required": ["url"]
            }),
            "svn-extractor" => json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "in-scope http(s) url with the exposed .svn directory"},
                    "userlist": {"type": "boolean", "description": "show usernames used for commits"},
                    "noextract": {"type": "boolean", "description": "show content without extracting files"}
                },
                "required": ["url"]
            }),
            _ => json!({"type": "object", "properties": {}}),
        }
    }

    fn requires_offensive(&self) -> bool {
        self.entry.offensive
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            
            if self.entry.binary == "john" {
                return self.execute_john(input, ctx).await;
            }

            let target = ["host", "url", "dc_ip", "target"]
                .iter()
                .find_map(|k| input.get(*k).and_then(|v| v.as_str()))
                .unwrap_or_default();
            if target.is_empty() && !offline_binary(&self.entry.binary) {
                anyhow::bail!("missing target for {}", self.entry.binary);
            }
            let has_scheme = target.contains("://");
            let scope_target = scope_target_of(target);
            if scope_target.is_empty() && !offline_binary(&self.entry.binary) {
                anyhow::bail!("missing target for {}", self.entry.binary);
            }
            if !offline_binary(&self.entry.binary) {
                ctx.check_scope(&scope_target)?;
                if has_scheme {
                    ctx.check_scope(&authority_of(target))?;
                }
            }

            let mut resolved_ips: Vec<String> = Vec::new();
            if !offline_binary(&self.entry.binary)
                && scope_target.parse::<std::net::IpAddr>().is_err()
                && !scope_target.contains('/')
            {
                match crate::tools::dns::resolve_addresses(&scope_target).await {
                    Ok(ips) => {
                        resolved_ips = ips.iter().map(|ip| ip.to_string()).collect();
                        let scope_has_networks = ctx
                            .scope
                            .entries()
                            .iter()
                            .any(|e| matches!(e, lantern_core::scope::ScopeEntry::Net { .. }));
                        if scope_has_networks && !ips.is_empty() {
                            let any_in_scope =
                                ips.iter().any(|ip| ctx.scope.allows(&ip.to_string()));
                            if !any_in_scope {
                                anyhow::bail!(
                                    "`{scope_target}` resolves to {} which --scope does not \
                                     cover; DNS may have changed since the scope was declared \
                                     — add the resolved address to --scope or re-check the \
                                     target before running {}",
                                    resolved_ips.join(", "),
                                    self.entry.binary
                                );
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            host = %scope_target,
                            error = %e,
                            "DNS resolution before execution failed; proceeding on the \
                             hostname-level scope check alone"
                        );
                    }
                }
            }

            if self.entry.binary == "nuclei" && !ctx.config.nuclei_templates.is_dir() {
                anyhow::bail!(
                    "nuclei template set not found at {} - run `lantern setup`",
                    ctx.config.nuclei_templates.display()
                );
            }

            let args = self.build_args(&input, ctx)?;

            let binary: &str = match self.entry.binary {
                "dvcs-ripper" => match super::opt_str_field(&input, "vcs").as_deref() {
                    None | Some("git") => "rip-git.pl",
                    Some("svn") => "rip-svn.pl",
                    Some("hg") => "rip-hg.pl",
                    Some("bzr") => "rip-bzr.pl",
                    Some(_) => unreachable!("build_args validated vcs"),
                },
                other => other,
            };

            let started = std::time::Instant::now();
            let outcome = exec::run(
                ExecRequest {
                    tool: self.name(),
                    binary,
                    args: &args,
                    timeout: self.timeout(),
                    max_output_bytes: ctx.config.max_output_bytes,
                    offensive: self.entry.offensive,
                    resolved_ips: &resolved_ips,
                },
                ctx,
            )
            .await?;

            let summary = self.summarize(&outcome);
            let elapsed = started.elapsed().as_millis() as u64;

            let blob = format!(
                "$ {} {}\n--- stdout ---\n{}\n--- stderr ---\n{}\n(exit {:?}, truncated: {})\n",
                self.entry.binary,
                args.join(" "),
                outcome.stdout,
                outcome.stderr,
                outcome.exit_code,
                outcome.truncated
            );
            let artifact = ctx
                .write_artifact(&format!("{}.log", self.entry.binary), blob.as_bytes())
                .ok();

            let out_json = json!({
                "binary": self.entry.binary,
                "args": args,
                "exit_code": outcome.exit_code,
                "timed_out": outcome.timed_out,
                "truncated": outcome.truncated,
                "bytes_out": outcome.bytes_out,
                "duration_ms": outcome.duration_ms,
                "output": lantern_core::text_clip(&outcome.combined(8_000), 6_000),
                "resolved_ips": resolved_ips,
            });

            let full = format!(
                "{summary} ({} exit {:?} in {elapsed} ms{})",
                self.entry.binary,
                outcome.exit_code,
                if outcome.timed_out { ", timed out" } else { "" }
            );
            let mut o = ToolOutput::new(full, out_json, outcome.success());
            if let Some(a) = artifact {
                o = o.with_artifacts(vec![a]);
            }
            Ok(o)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(binary: &str) -> HostToolEntry {
        host_tools()
            .into_iter()
            .find(|e| e.binary == binary)
            .unwrap()
    }

    #[test]
    fn offline_binaries_skip_the_target_preamble() {
        for b in [
            "yara",
            "gitleaks",
            "jadx",
            "bulk_extractor",
            "vol",
            "trufflehog",
            "checksec",
        ] {
            assert!(offline_binary(b), "{b}");
        }
        assert!(!offline_binary("nmap"));
        assert!(!offline_binary("nikto"));
    }

    #[test]
    fn nikto_scans_to_the_screen_and_stops_itself() {
        let ctx = super::super::test_ctx();
        let tool = HostTool {
            entry: entry("nikto"),
        };
        let args = tool
            .build_args(&json!({"host": "10.0.0.1", "port": 443}), &ctx)
            .unwrap();

        assert_eq!(args[0], "-h");
        assert!(args.windows(2).any(|w| w == ["-port", "443"]), "{args:?}");

        assert!(!args.contains(&"-Format".to_string()), "{args:?}");
        let at = args
            .iter()
            .position(|a| a == "-maxtime")
            .expect("nikto needs its own scan cap");
        assert_eq!(args[at + 1], NIKTO_MAXTIME_SECS.to_string());
    }

    #[test]
    fn active_tools_are_gated() {
        for b in [
            "sqlmap",
            "hydra",
            "nuclei",
            "msfconsole",
            "john",
            "amass",
            "GetUserSPNs.py",
            "GetNPUsers.py",
            "crackmapexec",
            "bloodhound-python",
            "kube-hunter",
            "dnsrecon",
            "wfuzz",
            "commix",
            "knockpy",
            "crowbar",
            "tplmap",
            "patator",
        ] {
            assert!(entry(b).offensive, "{b} must require --offensive");
        }
        for b in [
            "nmap",
            "nikto",
            "tcpdump",
            "testssl.sh",
            "gobuster",
            "subfinder",
            "sslscan",
            "wafw00f",
            "dirsearch",
            "wig",
            "yara",
            "parameth",
            "gitleaks",
            "jadx",
            "bulk_extractor",
            "vol",
            "photon",
            "GitHack.py",
            "waybackpack",
            "trufflehog",
            "git-dumper.sh",
            "ssh-audit",
            "dnstwist",
            "smbmap",
            "droopescan",
            "drupwn",
            "habu",
            "checksec",
            "dvcs-ripper",
            "svn-extractor",
        ] {
            assert!(!entry(b).offensive, "{b} must stay non-offensive");
        }
        assert_eq!(entry("nuclei").binary, "nuclei");
    }

    #[test]
    fn getuserspns_builds_a_single_domain_user_pass_argument() {
        let ctx = super::super::test_ctx();
        let t = HostTool {
            entry: entry("GetUserSPNs.py"),
        };
        let args = t
            .build_args(
                &json!({"domain": "corp.local", "username": "svc", "password": "s3cr3t", "dc_ip": "10.0.0.5"}),
                &ctx,
            )
            .unwrap();
        assert_eq!(args[0], "corp.local/svc:s3cr3t");
        assert!(args.windows(2).any(|w| w == ["-dc-ip", "10.0.0.5"]));
        assert!(args.contains(&"-request".to_string()));

        let args = t
            .build_args(
                &json!({"domain": "corp.local", "username": "svc",
                        "hashes": "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
                        "dc_ip": "10.0.0.5"}),
                &ctx,
            )
            .unwrap();
        assert!(args.contains(&"-hashes".to_string()));

        assert!(t
            .build_args(
                &json!({"domain": "corp.local; rm -rf /", "username": "svc",
                                "password": "x", "dc_ip": "10.0.0.5"}),
                &ctx
            )
            .is_err());
        assert!(
            t.build_args(
                &json!({"domain": "corp.local", "username": "svc", "dc_ip": "10.0.0.5"}),
                &ctx
            )
            .is_err(),
            "needs password or hashes"
        );
    }

    #[test]
    fn getnpusers_supports_single_user_or_a_usersfile() {
        let ctx = super::super::test_ctx();
        let t = HostTool {
            entry: entry("GetNPUsers.py"),
        };
        let args = t
            .build_args(
                &json!({"domain": "corp.local", "username": "jdoe", "dc_ip": "10.0.0.5"}),
                &ctx,
            )
            .unwrap();
        assert_eq!(args[0], "corp.local/jdoe");
        assert!(args.contains(&"-no-pass".to_string()));

        let args = t
            .build_args(
                &json!({"domain": "corp.local", "usersfile": "/etc/hostname", "dc_ip": "10.0.0.5"}),
                &ctx,
            )
            .unwrap();
        assert!(args.contains(&"-usersfile".to_string()));

        assert!(
            t.build_args(&json!({"domain": "corp.local", "dc_ip": "10.0.0.5"}), &ctx)
                .is_err(),
            "needs username or usersfile"
        );
        assert!(t
            .build_args(
                &json!({"domain": "corp.local", "usersfile": "/nonexistent-file", "dc_ip": "10.0.0.5"}),
                &ctx
            )
            .is_err());
    }

    #[test]
    fn crackmapexec_never_accepts_a_code_execution_flag() {
        let ctx = super::super::test_ctx();
        let t = HostTool {
            entry: entry("crackmapexec"),
        };
        let args = t
            .build_args(
                &json!({"protocol": "smb", "target": "10.0.0.5", "username": "u", "password": "p",
                        "enum_flag": "--shares"}),
                &ctx,
            )
            .unwrap();
        assert_eq!(args[0], "smb");
        assert!(args.contains(&"--shares".to_string()));

        for bad in ["-x", "-X", "--exec-method", "whoami"] {
            assert!(
                t.build_args(
                    &json!({"protocol": "smb", "target": "10.0.0.5", "enum_flag": bad}),
                    &ctx
                )
                .is_err(),
                "{bad} must be rejected"
            );
        }
        assert!(t
            .build_args(&json!({"protocol": "ftp", "target": "10.0.0.5"}), &ctx)
            .is_err());
    }

    #[test]
    fn bloodhound_python_requires_credentials_and_validates_collection_method() {
        let ctx = super::super::test_ctx();
        let t = HostTool {
            entry: entry("bloodhound-python"),
        };
        let args = t
            .build_args(
                &json!({"domain": "corp.local", "username": "u", "password": "p", "dc_ip": "10.0.0.5"}),
                &ctx,
            )
            .unwrap();
        assert!(args.contains(&"--zip".to_string()));
        assert!(args.contains(&"DCOnly".to_string()));

        assert!(t
            .build_args(
                &json!({"domain": "corp.local", "username": "u", "password": "p", "dc_ip": "10.0.0.5",
                        "collection_method": "Everything"}),
                &ctx
            )
            .is_err());
    }

    #[test]
    fn ntlm_hash_validation() {
        assert!(valid_ntlm_hash_pair(
            "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
        ));
        assert!(valid_ntlm_hash_pair("31d6cfe0d16ae931b73c59d7e0c089c0"));
        assert!(!valid_ntlm_hash_pair("not-a-hash"));
        assert!(!valid_ntlm_hash_pair(
            "31d6cfe0d16ae931b73c59d7e0c089c0:short"
        ));
    }

    #[test]
    fn testssl_builds_host_and_port() {
        let ctx = super::super::test_ctx();
        let t = HostTool {
            entry: entry("testssl.sh"),
        };
        let args = t.build_args(&json!({"host": "example.com"}), &ctx).unwrap();
        assert!(args.contains(&"--warnings".to_string()));
        assert!(args.last().unwrap() == "example.com");

        let args = t
            .build_args(&json!({"host": "example.com", "port": 8443}), &ctx)
            .unwrap();
        assert_eq!(args.last().unwrap(), "example.com:8443");

        assert!(t
            .build_args(&json!({"host": "example.com", "port": 70_000}), &ctx)
            .is_err());
    }

    #[test]
    fn gobuster_defaults_to_the_bundled_wordlist_and_validates_the_url() {
        let ctx = super::super::test_ctx();
        let g = HostTool {
            entry: entry("gobuster"),
        };
        let args = g
            .build_args(&json!({"url": "https://example.com"}), &ctx)
            .unwrap();
        assert_eq!(args[0], "dir");
        assert!(args.contains(&"-w".to_string()));
        let wl_idx = args.iter().position(|a| a == "-w").unwrap() + 1;
        assert!(
            args[wl_idx].ends_with("gobuster-wordlist.txt"),
            "{:?}",
            args[wl_idx]
        );
        assert!(
            std::path::Path::new(&args[wl_idx]).exists(),
            "wordlist must actually be written"
        );

        assert!(
            g.build_args(&json!({"url": "ftp://example.com"}), &ctx)
                .is_err(),
            "scheme"
        );
        assert!(g
            .build_args(
                &json!({"url": "https://example.com", "extensions": "php;rm -rf"}),
                &ctx
            )
            .is_err());

        let args = g
            .build_args(&json!({"url": "https://example.com", "threads": 999}), &ctx)
            .unwrap();
        let t_idx = args.iter().position(|a| a == "-t").unwrap() + 1;
        assert_eq!(args[t_idx], "50", "threads must clamp to the max");
    }

    #[test]
    fn amass_validates_domain_and_gates_brute_force_behind_an_explicit_flag() {
        let ctx = super::super::test_ctx();
        let a = HostTool {
            entry: entry("amass"),
        };
        let args = a.build_args(&json!({"host": "example.com"}), &ctx).unwrap();
        assert_eq!(args, vec!["enum", "-d", "example.com", "-timeout", "5"]);
        assert!(!args.contains(&"-brute".to_string()));

        let args = a
            .build_args(
                &json!({"host": "example.com", "brute": true, "timeout_minutes": 999}),
                &ctx,
            )
            .unwrap();
        assert!(args.contains(&"-brute".to_string()));
        let t_idx = args.iter().position(|a| a == "-timeout").unwrap() + 1;
        assert_eq!(args[t_idx], "30", "timeout_minutes must clamp to the max");

        assert!(a
            .build_args(&json!({"host": "example.com; rm -rf /"}), &ctx)
            .is_err());
    }

    #[test]
    fn profile_adapters_build_closed_argv() {
        let ctx = super::super::test_ctx();

        let s = HostTool {
            entry: entry("subfinder"),
        };
        let args = s.build_args(&json!({"host": "example.com"}), &ctx).unwrap();
        assert_eq!(args[0], "-d");
        assert!(args.contains(&"-silent".to_string()));
        assert!(args.contains(&"-duc".to_string()), "no update-check callback");
        assert!(s
            .build_args(&json!({"host": "example.com; rm -rf /"}), &ctx)
            .is_err());

        let ss = HostTool {
            entry: entry("sslscan"),
        };
        let args = ss.build_args(&json!({"host": "example.com", "port": 8443}), &ctx).unwrap();
        assert_eq!(args, vec!["example.com:8443"]);
        assert!(ss
            .build_args(&json!({"host": "example.com", "port": 70_000}), &ctx)
            .is_err());

        let w = HostTool {
            entry: entry("wafw00f"),
        };
        assert!(w
            .build_args(&json!({"url": "ftp://example.com"}), &ctx)
            .is_err());
        let args = w
            .build_args(&json!({"url": "https://example.com"}), &ctx)
            .unwrap();
        assert_eq!(args, vec!["https://example.com"]);

        let d = HostTool {
            entry: entry("dnsrecon"),
        };
        let args = d.build_args(&json!({"host": "example.com"}), &ctx).unwrap();
        assert_eq!(args, vec!["-d", "example.com", "-t", "std"]);
        assert!(d
            .build_args(&json!({"host": "example.com/$(id)"}), &ctx)
            .is_err());

        let f = HostTool {
            entry: entry("wfuzz"),
        };
        let args = f
            .build_args(&json!({"url": "https://example.com/api", "threads": 999}), &ctx)
            .unwrap();
        assert!(args.contains(&"-u".to_string()));
        assert!(
            args.iter().any(|a| a.ends_with("/FUZZ")),
            "FUZZ placeholder must be appended: {args:?}"
        );
        let t_idx = args.iter().position(|a| a == "-t").unwrap() + 1;
        assert_eq!(args[t_idx], "50", "threads must clamp to the max");
        let z_idx = args.iter().position(|a| a == "-z").unwrap() + 1;
        assert!(
            args[z_idx].starts_with("file,") && args[z_idx].ends_with("wfuzz-wordlist.txt"),
            "{:?}",
            args[z_idx]
        );
        assert!(
            std::path::Path::new(args[z_idx].trim_start_matches("file,")).exists(),
            "bundled wordlist must be written"
        );
    }

    #[test]
    fn batch2_adapters_build_closed_argv() {
        let ctx = super::super::test_ctx();

        let d = HostTool {
            entry: entry("dirsearch"),
        };
        let args = d
            .build_args(&json!({"url": "https://example.com", "extensions": "php,html"}), &ctx)
            .unwrap();
        assert_eq!(args, vec!["-u", "https://example.com", "-e", "php,html"]);
        assert!(d
            .build_args(&json!({"url": "https://example.com", "extensions": "php;rm"}), &ctx)
            .is_err());
        assert!(d.build_args(&json!({"url": "ftp://example.com"}), &ctx).is_err());

        let w = HostTool {
            entry: entry("wig"),
        };
        let args = w
            .build_args(&json!({"url": "https://example.com", "threads": 999}), &ctx)
            .unwrap();
        assert_eq!(args, vec!["-q", "-N", "-t", "50", "https://example.com"]);
        assert!(w.build_args(&json!({"url": "ftp://example.com"}), &ctx).is_err());

        let root = ctx.config.paths.root.clone();
        let rules = root.join("test-rules.yar");
        let target = root.join("test-target.bin");
        std::fs::write(&rules, "rule dummy { condition: true }").unwrap();
        std::fs::write(&target, b"dummy").unwrap();
        let y = HostTool {
            entry: entry("yara"),
        };
        let args = y
            .build_args(
                &json!({"rules": rules.display().to_string(), "target": target.display().to_string()}),
                &ctx,
            )
            .unwrap();
        assert_eq!(args.len(), 2);
        assert!(y
            .build_args(&json!({"rules": "/etc/passwd", "target": target.display().to_string()}), &ctx)
            .is_err(), "rules outside tools/data roots must be refused");
        assert!(y
            .build_args(&json!({"rules": rules.display().to_string(), "target": "/nonexistent-xyz.bin"}), &ctx)
            .is_err(), "missing target must be refused");
    }

    #[test]
    fn batch3_adapters_build_closed_argv() {
        let ctx = super::super::test_ctx();

        let p = HostTool {
            entry: entry("parameth"),
        };
        let args = p
            .build_args(&json!({"url": "https://example.com/?id=1", "threads": 999, "params": "debug,admin"}), &ctx)
            .unwrap();
        assert_eq!(args[0], "-u");
        assert!(args.contains(&"-p".to_string()));
        let t_idx = args.iter().position(|a| a == "-t").unwrap() + 1;
        assert_eq!(args[t_idx], "50");
        assert!(p
            .build_args(&json!({"url": "https://example.com", "params": "a b;rm"}), &ctx)
            .is_err());
        assert!(p.build_args(&json!({"url": "ftp://example.com"}), &ctx).is_err());

        let root = ctx.config.paths.root.clone();
        let repo = root.join("leaky-repo");
        std::fs::create_dir_all(&repo).unwrap();
        let g = HostTool {
            entry: entry("gitleaks"),
        };
        let args = g
            .build_args(&json!({"target": repo.display().to_string()}), &ctx)
            .unwrap();
        assert_eq!(args[0], "dir");
        assert!(args.contains(&"--redact=100".to_string()));
        assert!(args.contains(&"--exit-code=0".to_string()));
        assert_eq!(args.last().unwrap(), &repo.display().to_string());
        assert!(g
            .build_args(&json!({"target": repo.display().to_string(), "mode": "stdin"}), &ctx)
            .is_err(), "only dir/git modes are exposed");
        assert!(g
            .build_args(&json!({"target": "/etc"}), &ctx)
            .is_err(), "paths outside tools/data roots must be refused");

        let c = HostTool {
            entry: entry("commix"),
        };
        let args = c
            .build_args(&json!({"url": "https://example.com/?x=1", "technique": "boolean-based"}), &ctx)
            .unwrap();
        assert!(args.contains(&"--batch".to_string()));
        assert!(!args.iter().any(|a| a.contains("os-shell") || a == "--oob" || a == "--eval"),
            "shell/oob/eval options must never be reachable: {args:?}");
        assert!(c
            .build_args(&json!({"url": "https://example.com", "technique": "os-shell"}), &ctx)
            .is_err());
    }

    #[test]
    fn batch4_offline_adapters_build_closed_argv() {
        let ctx = super::super::test_ctx();
        let root = ctx.config.paths.root.clone();
        let apk = root.join("app.apk");
        let img = root.join("disk.img");
        std::fs::write(&apk, b"PK\x03\x04").unwrap();
        std::fs::write(&img, b"image-bytes").unwrap();

        let j = HostTool {
            entry: entry("jadx"),
        };
        let args = j
            .build_args(&json!({"target": apk.display().to_string(), "output": "../evil"}), &ctx)
            .unwrap();
        assert_eq!(args[0], "-d");
        assert_eq!(args[1], "evil", "output must be one sanitized folder name: {args:?}");
        assert!(!args[1].contains('/'));
        assert!(j
            .build_args(&json!({"target": "/etc/passwd"}), &ctx)
            .is_err(), "targets outside tools/data roots must be refused");
        let args = j
            .build_args(&json!({"target": apk.display().to_string()}), &ctx)
            .unwrap();
        assert_eq!(args[1], "jadx-out");

        let b = HostTool {
            entry: entry("bulk_extractor"),
        };
        let args = b
            .build_args(&json!({"target": img.display().to_string()}), &ctx)
            .unwrap();
        assert_eq!(args, vec!["-o", "bulk_extractor-out", &img.display().to_string()]);

        let v = HostTool {
            entry: entry("vol"),
        };
        let args = v.build_args(&json!({"target": img.display().to_string()}), &ctx).unwrap();
        assert_eq!(args, vec!["-f", &img.display().to_string(), "windows.info"]);
        let args = v
            .build_args(&json!({"target": img.display().to_string(), "plugin": "linux.bash"}), &ctx)
            .unwrap();
        assert_eq!(args[2], "linux.bash");
        assert!(v
            .build_args(&json!({"target": img.display().to_string(), "plugin": "windows.pslist; rm -rf /"}), &ctx)
            .is_err());
        assert!(v
            .build_args(&json!({"target": img.display().to_string(), "plugin": "Windows.Info"}), &ctx)
            .is_err(), "plugin segments are lowercase-only");
    }

    #[test]
    fn batch5_adapters_build_closed_argv() {
        let ctx = super::super::test_ctx();

        let p = HostTool {
            entry: entry("photon"),
        };
        let args = p
            .build_args(&json!({"url": "https://example.com", "level": 99, "threads": 999}), &ctx)
            .unwrap();
        assert_eq!(args, vec!["-u", "https://example.com", "-l", "5", "-t", "50"]);
        assert!(!args.iter().any(|a| a == "--update" || a == "--clone" || a == "--wayback"),
            "update/clone/wayback options must never be reachable: {args:?}");
        assert!(p.build_args(&json!({"url": "ftp://example.com"}), &ctx).is_err());

        let g = HostTool {
            entry: entry("GitHack.py"),
        };
        let args = g.build_args(&json!({"url": "https://example.com"}), &ctx).unwrap();
        assert_eq!(args, vec!["https://example.com/.git/"]);
        let args = g.build_args(&json!({"url": "https://example.com/.git"}), &ctx).unwrap();
        assert_eq!(args, vec!["https://example.com/.git/"]);
        let args = g.build_args(&json!({"url": "https://example.com/.git/"}), &ctx).unwrap();
        assert_eq!(args, vec!["https://example.com/.git/"]);

        let w = HostTool {
            entry: entry("waybackpack"),
        };
        let args = w
            .build_args(&json!({"url": "https://example.com/", "from_date": "201501", "to_date": "201604"}), &ctx)
            .unwrap();
        assert_eq!(
            args,
            vec!["https://example.com/", "--list", "--from-date", "201501", "--to-date", "201604"]
        );
        assert!(!args.iter().any(|a| a == "-d"), "list-only: download dir never exposed");
        assert!(w
            .build_args(&json!({"url": "https://example.com", "from_date": "2015-01-01"}), &ctx)
            .is_err());
    }

    #[test]
    fn batch6_adapters_build_closed_argv() {
        let ctx = super::super::test_ctx();
        let root = ctx.config.paths.root.clone();
        let repo = root.join("scan-me");
        std::fs::create_dir_all(&repo).unwrap();

        let t = HostTool {
            entry: entry("trufflehog"),
        };
        let args = t
            .build_args(&json!({"target": repo.display().to_string()}), &ctx)
            .unwrap();
        assert_eq!(args[0], "filesystem");
        assert!(args.contains(&"--no-verification".to_string()),
            "verification (logging in with found secrets) must stay off: {args:?}");
        assert!(args.contains(&"--no-update".to_string()));
        assert!(args.contains(&"--json".to_string()));
        assert!(t.build_args(&json!({"target": "/etc"}), &ctx).is_err());

        let k = HostTool {
            entry: entry("knockpy"),
        };
        let args = k.build_args(&json!({"host": "example.com"}), &ctx).unwrap();
        assert!(args.contains(&"--recon".to_string()));
        assert!(args.contains(&"--json".to_string()));
        assert!(!args.contains(&"--bruteforce".to_string()),
            "bruteforce must be opt-in per call");
        let args = k
            .build_args(&json!({"host": "example.com", "bruteforce": true, "threads": 9999, "timeout": 999}), &ctx)
            .unwrap();
        assert!(args.contains(&"--bruteforce".to_string()));
        let th_idx = args.iter().position(|a| a == "--threads").unwrap() + 1;
        assert_eq!(args[th_idx], "250");
        let to_idx = args.iter().position(|a| a == "--timeout").unwrap() + 1;
        assert_eq!(args[to_idx], "30");
        assert!(k.build_args(&json!({"host": "example.com;id"}), &ctx).is_err());

        let g = HostTool {
            entry: entry("git-dumper.sh"),
        };
        let args = g
            .build_args(&json!({"url": "https://example.com", "dest": "../evil"}), &ctx)
            .unwrap();
        assert_eq!(args[0], "https://example.com/.git/");
        assert_eq!(args[1], "evil");
        assert!(!args[1].contains('/'));
    }

    #[test]
    fn batch7_adapters_build_closed_argv() {
        let ctx = super::super::test_ctx();

        let s = HostTool {
            entry: entry("ssh-audit"),
        };
        let args = s.build_args(&json!({"host": "example.com", "port": 2222}), &ctx).unwrap();
        assert_eq!(args[0], "-j");
        assert!(args.contains(&"-n".to_string()));
        assert!(args.contains(&"--skip-rate-test".to_string()),
            "rate test / DHEat probes must stay off: {args:?}");
        assert!(!args.iter().any(|a| a.contains("dheat")), "{args:?}");
        let p = args.iter().position(|a| a == "-p").unwrap() + 1;
        assert_eq!(args[p], "2222");
        assert_eq!(args.last().unwrap(), "example.com");
        assert!(s.build_args(&json!({"host": "example.com; rm -rf /"}), &ctx).is_err());

        let d = HostTool {
            entry: entry("dnstwist"),
        };
        let args = d.build_args(&json!({"host": "example.com"}), &ctx).unwrap();
        assert_eq!(args, vec!["--format", "json", "example.com"]);
        assert!(!args.contains(&"--lsh".to_string()) && !args.contains(&"--phash".to_string()),
            "web-fetching phishing detection modes must not be exposed: {args:?}");
        let args = d
            .build_args(&json!({"host": "example.com", "registered": true}), &ctx)
            .unwrap();
        assert!(args.contains(&"--registered".to_string()));
        assert!(d.build_args(&json!({"host": "-x; id"}), &ctx).is_err());
    }

    #[test]
    fn batch8_adapters_build_closed_argv() {
        let ctx = super::super::test_ctx();

        let s = HostTool {
            entry: entry("smbmap"),
        };
        let args = s
            .build_args(&json!({"host": "10.0.0.5", "domain": "corp.local", "username": "svc", "password": "pw", "signing": true}), &ctx)
            .unwrap();
        assert_eq!(args[0], "-H");
        assert!(args.contains(&"--no-update".to_string()));
        assert!(args.contains(&"--signing".to_string()));
        assert!(args.contains(&"--no-banner".to_string()));
        for forbidden in ["-x", "--download", "--upload", "--delete", "-F"] {
            assert!(!args.iter().any(|a| a == forbidden), "smbmap `{forbidden}` must not be exposed: {args:?}");
        }
        
        let args = s
            .build_args(&json!({"host": "10.0.0.5", "username": "svc"}), &ctx)
            .unwrap();
        assert!(args.contains(&"--no-pass".to_string()));
        assert!(s.build_args(&json!({"host": "10.0.0.5; id"}), &ctx).is_err());

        let c = HostTool {
            entry: entry("crowbar"),
        };
        let args = c
            .build_args(&json!({"target": "10.0.0.0/24", "plugin": "rdp", "username": "admin", "password": "x"}), &ctx)
            .unwrap();
        assert_eq!(args[0], "-b");
        assert_eq!(args[1], "rdp");
        assert!(args.contains(&"-s".to_string()));
        assert!(args.contains(&"-c".to_string()));
        assert!(args.contains(&"-q".to_string()));
        assert!(c
            .build_args(&json!({"target": "10.0.0.0/24", "plugin": "openvpn", "password": "x"}), &ctx)
            .is_err(), "only rdp/sshkey/vnckey plugins");
        assert!(c
            .build_args(&json!({"target": "10.0.0.0/24", "plugin": "rdp"}), &ctx)
            .is_err(), "needs password, passlist or keyfile");
        assert!(c
            .build_args(&json!({"target": "10.0.0.0/24", "plugin": "rdp", "keyfile": "/nonexistent-key-xyz"}), &ctx)
            .is_err(), "keyfile must be an existing file");
    }

    #[test]
    fn batch10_adapters_build_closed_argv() {
        let ctx = super::super::test_ctx();

        let t = HostTool {
            entry: entry("tplmap"),
        };
        let args = t
            .build_args(&json!({"url": "https://example.com/page?name=John"}), &ctx)
            .unwrap();
        assert_eq!(args, vec!["-u", "https://example.com/page?name=John"]);
        for forbidden in ["--os-shell", "--os-cmd", "--bind-shell", "--reverse-shell", "--upload", "--download"] {
            assert!(!args.iter().any(|a| a == forbidden), "tplmap `{forbidden}` must not be exposed: {args:?}");
        }
        assert!(t.build_args(&json!({"url": "ftp://example.com"}), &ctx).is_err());

        let p = HostTool {
            entry: entry("patator"),
        };
        let args = p
            .build_args(&json!({"module": "ssh_login", "host": "10.0.0.5", "port": 2222, "username": "root", "password": "x"}), &ctx)
            .unwrap();
        assert_eq!(args[0], "ssh_login");
        assert!(args.contains(&"host=10.0.0.5".to_string()));
        assert!(args.contains(&"port=2222".to_string()));
        assert!(args.contains(&"user=root".to_string()));
        assert!(args.contains(&"password=x".to_string()));
        assert!(args.contains(&"--threads".to_string()));
        assert!(p
            .build_args(&json!({"module": "http_fuzz", "host": "10.0.0.5", "password": "x"}), &ctx)
            .is_err(), "only login modules are in the closed set");
        assert!(p
            .build_args(&json!({"module": "ssh_login", "host": "10.0.0.5", "username": "root"}), &ctx)
            .is_err(), "needs password or passlist");
        assert!(p
            .build_args(&json!({"module": "ssh_login", "host": "10.0.0.5", "password": "x", "passlist": "/nonexistent-list-xyz"}), &ctx)
            .is_err(), "passlist must be an existing file");
        let args = p
            .build_args(&json!({"module": "ftp_login", "host": "10.0.0.5", "password": "x", "threads": 999}), &ctx)
            .unwrap();
        let ti = args.iter().position(|a| a == "--threads").unwrap() + 1;
        assert_eq!(args[ti], "16");
    }

    #[test]
    fn batch11_droopescan_builds_closed_argv() {
        let ctx = super::super::test_ctx();
        let d = HostTool {
            entry: entry("droopescan"),
        };
        let args = d.build_args(&json!({"url": "https://example.com"}), &ctx).unwrap();
        assert_eq!(args, vec!["scan", "drupal", "-u", "https://example.com", "--output", "json", "-t", "8"]);
        let args = d
            .build_args(&json!({"url": "https://example.com", "cms": "wordpress", "threads": 999}), &ctx)
            .unwrap();
        assert_eq!(args[1], "wordpress");
        let ti = args.iter().position(|a| a == "-t").unwrap() + 1;
        assert_eq!(args[ti], "32");
        assert!(d.build_args(&json!({"url": "https://example.com", "cms": "nope"}), &ctx).is_err());
        assert!(d.build_args(&json!({"url": "ftp://example.com"}), &ctx).is_err());
    }

    #[test]
    fn batch12_drupwn_is_enum_only() {
        let ctx = super::super::test_ctx();
        let d = HostTool {
            entry: entry("drupwn"),
        };
        let args = d.build_args(&json!({"target": "drupal.example.com", "threads": 999}), &ctx).unwrap();
        assert!(args.contains(&"--mode".to_string()) && args.contains(&"enum".to_string()));
        assert!(args.contains(&"--target".to_string()));
        assert!(!args.iter().any(|a| a == "exploit" || a == "--update"),
            "exploit mode / self-update must never be exposed: {args:?}");
        assert!(args.contains(&"--users".to_string()) && args.contains(&"--modules".to_string()));
        let ti = args.iter().position(|a| a == "--thread").unwrap() + 1;
        assert_eq!(args[ti], "20");
        assert!(d.build_args(&json!({"target": "host; id"}), &ctx).is_err());
    }

    #[test]
    fn batch14_habu_is_closed_to_passive_web_checks() {
        let ctx = super::super::test_ctx();
        let h = HostTool {
            entry: entry("habu"),
        };
        let args = h
            .build_args(&json!({"check": "http.headers", "target": "https://example.com"}), &ctx)
            .unwrap();
        assert_eq!(args, vec!["http.headers", "https://example.com"]);
        let args = h
            .build_args(&json!({"check": "vhosts", "target": "example.com"}), &ctx)
            .unwrap();
        assert_eq!(args, vec!["vhosts", "example.com"]);
        for bad in ["arp.poison", "tcp.synflood", "land", "server.ftp", "dhcp.starvation"] {
            assert!(h
                .build_args(&json!({"check": bad, "target": "example.com"}), &ctx)
                .is_err(), "habu `{bad}` must not be reachable");
        }
        assert!(h
            .build_args(&json!({"check": "http.headers", "target": "example.com; id"}), &ctx)
            .is_err());
    }

    #[test]
    fn batch15_checksec_is_offline_and_path_confined() {
        let ctx = super::super::test_ctx();
        let c = HostTool {
            entry: entry("checksec"),
        };
        let root = ctx.config.paths.root.clone();
        let bin = root.join("sample-elf");
        std::fs::write(&bin, b"\x7fELF").unwrap();
        let args = c.build_args(&json!({"target": bin.display().to_string()}), &ctx).unwrap();
        assert_eq!(args.len(), 2);
        assert!(args[0].starts_with("--file=") && args[0].ends_with("sample-elf"), "{args:?}");
        assert_eq!(args[1], "--output=json");
        assert!(c.build_args(&json!({"target": "/bin/ls"}), &ctx).is_err(),
            "targets outside tools/data roots must be refused");
        assert!(c.build_args(&json!({"target": "/nonexistent-bin-xyz"}), &ctx).is_err());
    }

    #[test]
    fn batch16_dvcs_ripper_and_svn_extractor_build_closed_argv() {
        let ctx = super::super::test_ctx();
        let d = HostTool {
            entry: entry("dvcs-ripper"),
        };
        let args = d.build_args(&json!({"url": "https://example.com"}), &ctx).unwrap();
        assert_eq!(args, vec!["-u", "https://example.com/.git/"]);
        let args = d
            .build_args(&json!({"url": "https://example.com/.svn/", "vcs": "svn", "insecure": true}), &ctx)
            .unwrap();
        assert_eq!(args, vec!["-u", "https://example.com/.svn/", "-s"]);
        assert!(d.build_args(&json!({"url": "https://example.com", "vcs": "cvs"}), &ctx).is_err());
        assert!(d.build_args(&json!({"url": "ftp://example.com"}), &ctx).is_err());

        let s = HostTool {
            entry: entry("svn-extractor"),
        };
        let args = s.build_args(&json!({"url": "https://example.com/.svn"}), &ctx).unwrap();
        assert_eq!(args, vec!["--url", "https://example.com/.svn"]);
        let args = s
            .build_args(&json!({"url": "https://example.com", "userlist": true, "noextract": true}), &ctx)
            .unwrap();
        assert!(args.contains(&"--userlist".to_string()) && args.contains(&"--noextract".to_string()));
        assert!(s.build_args(&json!({"url": "ftp://example.com"}), &ctx).is_err());
    }

    #[test]
    fn argument_builders_never_emit_shell_metacharacters() {
        let ctx = super::super::test_ctx();
        let sqlmap = HostTool {
            entry: entry("sqlmap"),
        };
        let args = sqlmap
            .build_args(&json!({"url": "http://10.0.0.1/a?id=1", "level": 3}), &ctx)
            .unwrap();
        assert!(args.contains(&"--level".to_string()));
        assert!(args.contains(&"3".to_string()));
        assert!(args
            .iter()
            .all(|a| !a.contains(';') && !a.contains('|') && !a.contains('`')));

        let nmap = HostTool {
            entry: entry("nmap"),
        };
        let args = nmap
            .build_args(&json!({"host": "10.0.0.1", "ports": "1-100"}), &ctx)
            .unwrap();
        assert_eq!(args[0], "-sT");
        assert!(args.contains(&"1-100".to_string()));
        
        assert!(nmap
            .build_args(&json!({"host": "10.0.0.1", "ports": "-oN /etc/x"}), &ctx)
            .is_err());

        let hostile = nmap
            .build_args(&json!({"host": "10.0.0.1; rm -rf /"}), &ctx)
            .unwrap();
        assert_eq!(hostile.last().unwrap(), "10.0.0.1; rm -rf /");
    }

    #[test]
    fn tcpdump_iface_is_validated() {
        let ctx = super::super::test_ctx();
        let t = HostTool {
            entry: entry("tcpdump"),
        };
        assert!(t
            .build_args(&json!({"iface": "not; rm -rf /"}), &ctx)
            .is_err());
        assert!(t
            .build_args(&json!({"iface": "doesnotexist0"}), &ctx)
            .is_err());

        let ifaces = ["wlan0", "eth0", "lo"];
        let real = ifaces
            .iter()
            .find(|name| std::path::Path::new("/sys/class/net").join(name).exists());
        if let Some(name) = real {
            let args = t.build_args(&json!({"iface": *name}), &ctx).unwrap();
            assert!(args.iter().any(|a| a == name));
        } else {

            eprintln!("no known network interface on this host; skipping the accept case");
        }
    }

    #[test]
    fn cidr_targets_are_kept_intact_for_the_scope_check() {

        assert_eq!(scope_target_of("10.0.0.0/24"), "10.0.0.0/24");
        assert_eq!(scope_target_of("10.0.0.5"), "10.0.0.5");
        
        assert_eq!(scope_target_of("https://example.com/a/b"), "example.com");

        assert_eq!(scope_target_of("example.com/admin"), "example.com");
    }

    #[test]
    fn is_bare_cidr_rejects_non_cidr_shapes() {
        assert!(is_bare_cidr("10.0.0.0/24"));
        assert!(is_bare_cidr("::1/128"));
        assert!(!is_bare_cidr("example.com/admin"));
        assert!(!is_bare_cidr("10.0.0.0/24/x"));
        assert!(!is_bare_cidr("10.0.0.5"));
        assert!(!is_bare_cidr("not-an-ip/24"));
    }

    #[tokio::test]
    async fn msfconsole_cannot_widen_a_cidr_scope_via_the_base_address() {

        let mut ctx = super::super::test_ctx();
        ctx.scope = std::sync::Arc::new(lantern_core::scope::Scope::parse("10.0.0.0/24").unwrap());
        let m = HostTool {
            entry: entry("msfconsole"),
        };
        let err = m
            .execute(
                json!({"module": "auxiliary/scanner/http/title", "host": "10.0.0.0/8"}),
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().to_lowercase().contains("scope") || err.to_string().contains("out of"),
            "expected a scope rejection, got: {err}"
        );

        let ok_or_sandbox = m
            .execute(
                json!({"module": "auxiliary/scanner/http/title", "host": "10.0.0.0/24"}),
                &ctx,
            )
            .await;
        if let Err(e) = ok_or_sandbox {
            assert!(
                !e.to_string().to_lowercase().contains("scope"),
                "an in-scope /24 must not be rejected as out of scope: {e}"
            );
        }
    }

    #[test]
    fn authority_and_port_splitting() {
        assert_eq!(
            authority_of("https://user:pass@example.com:8443/x"),
            "example.com:8443"
        );
        assert_eq!(authority_of("http://192.168.0.1/"), "192.168.0.1");
        assert_eq!(
            split_host_port("example.com:8443"),
            ("example.com".into(), Some(8443))
        );
        assert_eq!(split_host_port("example.com"), ("example.com".into(), None));
        assert_eq!(split_host_port("[::1]:443"), ("::1".into(), Some(443)));
    }

    #[test]
    fn hydra_requires_input_files() {
        let ctx = super::super::test_ctx();
        let h = HostTool {
            entry: entry("hydra"),
        };
        assert!(
            h.build_args(
                &json!({"host": "10.0.0.1", "service": "ssh", "username": "root"}),
                &ctx
            )
            .is_err(),
            "missing passlist"
        );
        assert!(
            h.build_args(
                &json!({"host": "10.0.0.1", "service": "ssh", "username": "root",
                                "passlist": "/nonexistent-list"}),
                &ctx
            )
            .is_err(),
            "file must exist"
        );
        assert!(
            h.build_args(
                &json!({"host": "10.0.0.1", "service": "SSH;rm", "username": "root",
                                "passlist": "/etc/hostname"}),
                &ctx
            )
            .is_err(),
            "service charset"
        );
    }

    #[test]
    fn nuclei_args_are_fixed_flags_plus_validated_filters() {
        let ctx = super::super::test_ctx();
        let n = HostTool {
            entry: entry("nuclei"),
        };
        let args = n
            .build_args(
                &json!({"url": "https://example.org/login", "severity": "high"}),
                &ctx,
            )
            .unwrap();
        assert!(
            args.contains(&"-no-interactsh".to_string()),
            "no third-party callbacks"
        );
        assert!(args.contains(&"-jsonl".to_string()));
        assert!(args.contains(&"-severity".to_string()));
        assert!(args.contains(&"high".to_string()));
        
        assert!(args.iter().any(|a| a == "https://example.org/login"));

        assert!(
            n.build_args(&json!({"url": "ftp://x"}), &ctx).is_err(),
            "scheme"
        );
        assert!(
            n.build_args(
                &json!({"url": "https://example.org", "severity": "urgent"}),
                &ctx
            )
            .is_err(),
            "severity enum"
        );
        assert!(
            n.build_args(
                &json!({"url": "https://example.org", "tags": "cve, --headless"}),
                &ctx
            )
            .is_err(),
            "tag charset"
        );
    }

    #[test]
    fn msfconsole_script_is_one_argv_element_and_injection_is_rejected() {
        let ctx = super::super::test_ctx();
        let m = HostTool {
            entry: entry("msfconsole"),
        };
        let args = m
            .build_args(
                &json!({
                    "module": "auxiliary/scanner/http/title",
                    "host": "10.0.0.5",
                    "port": 8080,
                    "action": "check",
                    "options": {"TARGETURI": "/wp-login.php"}
                }),
                &ctx,
            )
            .unwrap();
        assert_eq!(
            args,
            vec![
            "-q".to_string(),
            "-x".to_string(),
            "use auxiliary/scanner/http/title; set TARGETURI /wp-login.php; set RHOSTS 10.0.0.5; \
             set RPORT 8080; check; exit"
                .to_string()
        ]
        );

        let err = m
            .build_args(
                &json!({"module": "auxiliary/scanner/http/title", "host": "10.0.0.5",
                        "options": {"TARGETURI": "/x; irb"}}),
                &ctx,
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("rejected character"), "{err}");
        
        assert!(m
            .build_args(
                &json!({"module": "auxiliary/x; run", "host": "10.0.0.5"}),
                &ctx
            )
            .is_err());
        assert!(m
            .build_args(
                &json!({"module": "auxiliary/scanner/http/title", "host": "10.0.0.5",
                                "action": "rm -rf"}),
                &ctx
            )
            .is_err());
        
        assert!(m
            .build_args(
                &json!({"module": "auxiliary/scanner/http/title", "host": "10.0.0.5",
                                "options": {"RHOSTS": "8.8.8.8"}}),
                &ctx
            )
            .is_err());
    }

    #[test]
    fn john_hashes_are_validated() {
        assert!(validate_hashes("").is_err());
        assert!(validate_hashes("\n  \n").is_err());
        assert_eq!(
            validate_hashes("5f4dcc3b5aa765d61d8327deb882cf99")
                .unwrap()
                .lines()
                .count(),
            1
        );
        assert!(
            validate_hashes("$2a$05$abc+/=,.*:123").is_ok(),
            "bcrypt charset"
        );
        assert!(
            validate_hashes("deadbeef\n; rm -rf /").is_err(),
            "shell metachar"
        );
        let many = (0..65)
            .map(|i| format!("hash{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(validate_hashes(&many).is_err(), "batch cap");
        assert!(validate_hashes(&"x".repeat(600)).is_err(), "line cap");
    }

    #[test]
    fn john_plan_uses_local_files_only() {
        let ctx = super::super::test_ctx();
        let j = HostTool {
            entry: entry("john"),
        };
        let hashfile = ctx
            .write_artifact("h.txt", b"5f4dcc3b5aa765d61d8327deb882cf99\n")
            .unwrap();
        let wl = ctx.workdir.join("wl.txt");
        std::fs::write(&wl, b"password\n123456\n").unwrap();

        let (crack, show) = j
            .john_plan(
                &json!({"hashes": "x", "wordlist": wl.display().to_string(), "rules": true,
                        "format": "raw-md5"}),
                &ctx,
                &hashfile,
                330,
            )
            .unwrap();
        assert!(crack.contains(&"--rules".to_string()));
        assert!(crack.contains(&"--format=raw-md5".to_string()));
        assert!(crack.contains(&"--max-run-time=330".to_string()));
        assert!(crack.iter().any(|a| a.starts_with("--pot=")));
        assert_eq!(show[0], "--show");
        assert!(show.iter().any(|a| a == &hashfile.display().to_string()));
        assert!(crack.iter().all(|a| !a.contains(';') && !a.contains('|')));

        assert!(j
            .john_plan(
                &json!({"hashes": "x", "wordlist": "/etc/shadow"}),
                &ctx,
                &hashfile,
                60
            )
            .is_err());
        
        assert!(j
            .john_plan(
                &json!({"hashes": "x", "wordlist": wl.display().to_string(),
                        "format": "raw-md5 --rules"}),
                &ctx,
                &hashfile,
                60
            )
            .is_err());
    }

    #[test]
    fn john_output_parsing_reads_the_cracked_count() {
        assert_eq!(john_cracked("1 password hash cracked, 0 left"), 1);
        assert_eq!(
            john_cracked("Loaded 2 password hashes\n3 password hashes cracked, 1 left"),
            3
        );
        assert_eq!(john_cracked("Session completed"), 0);
    }
}
