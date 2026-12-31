use lantern_core::budget::Budget;
use lantern_core::canary::Canary;
use lantern_core::config::Config;
use lantern_core::ids;
use lantern_core::scope::Scope;
use lantern_core::storage::Db;
use lantern_core::storage::models::FlowStatus;
use lantern_tools::ctx::ToolCtx;
use lantern_tools::registry::Registry;
use lantern_tools::registry::ToolOutput;
use serde_json::{Value, json};
use std::sync::Arc;

const CRYPTO_SECURITY_HEADERS: &[&str] = &[
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
];

pub struct Args {
    pub kind: String,
    pub target: String,
    pub port: Option<u16>,
    pub ports: Option<String>,
    pub scope: Option<String>,
    pub offensive: bool,
    pub send: Option<String>,
    pub path: Option<String>,
    pub user: Option<String>,
    pub database: Option<String>,
    pub relay: bool,
    pub implicit_tls: bool,
    pub mail_from: Option<String>,
    pub rcpt_to: Option<String>,
    pub canary: Option<String>,
    pub victim_cookie: Option<String>,
    pub attacker_cookie: Option<String>,
    pub finding_title: Option<String>,
    pub severity: Option<String>,
    pub impact: Option<String>,
    pub remediation: Option<String>,
    pub banner: Option<Vec<String>>,
    pub max_requests: u32,
}

fn authority(target: &str) -> String {
    let after = target.split("://").nth(1).unwrap_or(target);
    let host = after.split('/').next().unwrap_or(after);
    host.rsplit('@').next().unwrap_or(host).to_string()
}

fn host_only(target: &str) -> String {
    let a = authority(target);
    if let Some(rest) = a.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_string();
    }
    match a.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => a,
    }
}

fn tool_and_input(args: &Args) -> anyhow::Result<(&'static str, Value)> {
    let host = host_only(&args.target);
    let port = args.port;
    let kind = args.kind.to_ascii_lowercase();
    Ok(match kind.as_str() {
        "http" => (
            "http_probe",
            json!({
                "url": args.target,
                "path": args.path.clone().unwrap_or_else(|| "/".into()),
            }),
        ),
        "http-request" | "request" => (
            "http_request",
            json!({
                "url": args.target,
                "path": args.path.clone().unwrap_or_else(|| "/".into()),
            }),
        ),
        "tls" | "cert" => (
            "tls_inspect",
            json!({"host": host, "port": port.unwrap_or(443)}),
        ),
        "tls-versions" | "versions" => (
            "tls_versions",
            json!({"host": host, "port": port.unwrap_or(443)}),
        ),
        "tcp" | "banner" => (
            "tcp_banner",
            json!({
                "host": host,
                "port": port.unwrap_or(80),
                "send": args.send.clone().unwrap_or_default(),
            }),
        ),
        "mysql" => (
            "mysql_probe",
            json!({"host": host, "port": port.unwrap_or(3306)}),
        ),
        "redis" => (
            "redis_probe",
            json!({"host": host, "port": port.unwrap_or(6379)}),
        ),
        "ssh" => (
            "ssh_probe",
            json!({"host": host, "port": port.unwrap_or(22)}),
        ),
        "docker" => (
            "docker_probe",
            json!({"host": host, "port": port.unwrap_or(2375)}),
        ),
        "kubelet" => (
            "kubelet_probe",
            json!({"host": host, "port": port.unwrap_or(10250)}),
        ),
        "ldap" => (
            "ldap_probe",
            json!({"host": host, "port": port.unwrap_or(389)}),
        ),
        "rdp" => (
            "rdp_probe",
            json!({"host": host, "port": port.unwrap_or(3389)}),
        ),
        "postgres" | "postgresql" | "pg" => (
            "postgres_probe",
            json!({
                "host": host,
                "port": port.unwrap_or(5432),
                "user": args.user.clone().unwrap_or_else(|| "postgres".into()),
                "database": args.database.clone().unwrap_or_else(|| args.user.clone().unwrap_or_else(|| "postgres".into())),
            }),
        ),
        "smtp" => (
            "smtp_probe",
            json!({
                "host": host,
                "port": port.unwrap_or(25),
                "relay": args.relay,
                "implicit_tls": args.implicit_tls,
                "mail_from": args.mail_from,
                "rcpt_to": args.rcpt_to,
            }),
        ),
        "ports" | "portscan" | "port-scan" => (
            "port_scan",
            json!({
                "host": host,
                "ports": args.ports.clone().unwrap_or_else(|| "1-65535".into()),
                "timeout_ms": 400,
                "concurrency": 128,
            }),
        ),
        "subdomains" | "subdomain" => ("subdomain_enum", json!({"domain": host})),
        "sqli" | "sql-injection" => (
            "sqli_probe",
            json!({
                "url": args.target,
                "param": args.path.clone().unwrap_or_else(|| "value".into()),
            }),
        ),
        "idor" => (
            "idor_probe",
            json!({
                "url": args.target,
                "victim_cookie": args.victim_cookie.clone().unwrap_or_default(),
                "attacker_cookie": args.attacker_cookie.clone().unwrap_or_default(),
            }),
        ),
        "spoof" | "email-identity" | "dmarc" => ("spoof_audit", json!({"domain": host})),
        "cve" | "cves" => (
            "cve_match",
            json!({"text": args.banner.clone().unwrap_or_default()}),
        ),
        "dirb" | "dirs" | "dirbruteforce" => (
            "dir_bruteforce",
            json!({"url": args.target, "wordlist": "small"}),
        ),
        "form-brute" | "formbrute" => (
            "form_brute",
            json!({
                "url": args.target,
                "users": args.user.clone().map(|u| vec![u]).unwrap_or_default(),
            }),
        ),
        "exploit" | "exploits" | "exploit-run" => (
            "exploit_run",
            json!({
                "url": args.target,
                "host": host,
                "observations": args.banner.clone().unwrap_or_default(),
            }),
        ),
        other => anyhow::bail!(
            "unknown probe kind `{other}` (http, http-request, tls, tls-versions, crypto, tcp, ports, subdomains, sqli, idor, postgres, mysql, redis, ssh, docker, kubelet, ldap, rdp, smtp, spoof)"
        ),
    })
}

fn is_crypto_kind(kind: &str) -> bool {
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "crypto" | "crypto-audit" | "crypto-surface"
    )
}

async fn run_crypto(
    registry: &Registry,
    ctx: &ToolCtx,
    args: &Args,
) -> anyhow::Result<ToolOutput> {
    let host = host_only(&args.target);
    let port = args.port.unwrap_or(443);
    let sni = host.clone();
    let url = if args.target.contains("://") {
        args.target.clone()
    } else {
        format!("https://{host}:{port}/")
    };

    let versions = registry
        .execute(
            "tls_versions",
            json!({"host": host, "port": port, "servername": sni}),
            ctx,
        )
        .await;
    let inspect = registry
        .execute(
            "tls_inspect",
            json!({"host": host, "port": port, "servername": sni}),
            ctx,
        )
        .await;
    let http = registry
        .execute("http_request", json!({"url": url}), ctx)
        .await;

    let key_bits = {
        let host = host.clone();
        let sni = sni.clone();
        tokio::task::spawn_blocking(move || leaf_key_bits(&host, port, &sni))
            .await
            .unwrap_or(None)
            .map(u64::from)
    };

    let surface = crypto_surface(
        versions.as_ref().ok().map(|o| &o.data),
        inspect.as_ref().ok().map(|o| &o.data),
        http.as_ref().ok().map(|o| &o.data),
        key_bits,
    );
    let posture_status = surface["pqc_posture"]["status"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();
    let missing_headers = surface["http"]["missing_security_headers"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);
    let accepted_count = surface["tls"]["accepted_versions"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);

    let mut data = json!({
        "kind": "crypto",
        "target": args.target,
        "host": host,
        "port": port,
        "crypto_surface": surface,
    });
    let traffic_id = [
        versions.as_ref().ok().and_then(|o| o.data.get("traffic_id")),
        inspect.as_ref().ok().and_then(|o| o.data.get("traffic_id")),
        http.as_ref().ok().and_then(|o| o.data.get("traffic_id")),
    ]
    .into_iter()
    .flatten()
    .find_map(Value::as_i64);
    if let Some(id) = traffic_id {
        data["traffic_id"] = json!(id);
    }
    let summary = format!(
        "crypto surface {host}:{port}: {accepted_count} accepted TLS version(s), key_bits={}, pqc_posture={posture_status}, {missing_headers} missing security header(s)",
        key_bits.map(|b| b.to_string()).unwrap_or_else(|| "unknown".into()),
    );
    let all_failed = versions.is_err() && inspect.is_err() && http.is_err();
    Ok(ToolOutput::new(summary, data, !all_failed))
}

fn leaf_key_bits(host: &str, port: u16, sni: &str) -> Option<u32> {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    let mut builder = SslConnector::builder(SslMethod::tls()).ok()?;
    builder.set_verify(SslVerifyMode::NONE);
    let connector = builder.build();
    let tcp = std::net::TcpStream::connect((host, port)).ok()?;
    let _ = tcp.set_read_timeout(Some(std::time::Duration::from_secs(8)));
    let _ = tcp.set_write_timeout(Some(std::time::Duration::from_secs(8)));
    let stream = connector.connect(sni, tcp).ok()?;
    let cert = stream.ssl().peer_certificate()?;
    let key = cert.public_key().ok()?;
    Some(key.bits())
}

fn pqc_classify(signature_algorithm: &str, key_algorithm: &str, key_bits: Option<u64>) -> Value {
    let sig = signature_algorithm.to_ascii_lowercase();
    let key = key_algorithm.to_ascii_lowercase();
    let both = format!("{sig} {key}");
    let (family, status, detail);
    if both.contains("2.16.840.1.101.3.4.4")
        || both.contains("2.16.840.1.101.3.4.3.17")
        || both.contains("2.16.840.1.101.3.4.3.18")
        || both.contains("2.16.840.1.101.3.4.3.19")
        || both.contains("ml-dsa")
        || both.contains("ml_dsa")
        || both.contains("slh-dsa")
        || both.contains("ml-kem")
        || both.contains("ml_kem")
    {
        family = "post-quantum";
        status = "approved";
        detail = "ML-KEM, ML-DSA and SLH-DSA are approved by the crypto_audit policy table";
    } else if sig.contains("md5")
        || sig.contains("sha1")
        || sig.contains("1.2.840.113549.1.1.4")
        || sig.contains("1.2.840.113549.1.1.5")
    {
        family = "legacy-hash";
        status = "weak";
        detail = "MD5 and SHA-1 signatures are collision-prone";
    } else if both.contains("ed25519")
        || both.contains("ed448")
        || both.contains("1.3.101.112")
        || both.contains("1.3.101.113")
    {
        family = "eddsa";
        status = "disallowed-after-2027";
        detail = "Ed25519 and Ed448 new use is disallowed after 2027 by the crypto_audit policy table";
    } else if both.contains("1.2.840.10045") || both.contains("ecdsa") {
        family = "ecdsa";
        match key_bits {
            Some(256) => {
                status = "disallowed-after-2027";
                detail = "256-bit curves are P-256-class; new use is disallowed after 2027 by the crypto_audit policy table";
            }
            Some(_) => {
                status = "classical";
                detail = "larger curves remain approved for classical use; plan the post-quantum migration";
            }
            None => {
                status = "review";
                detail = "curve size not reported; check the crypto_audit policy table";
            }
        }
    } else if both.contains("1.2.840.10040") || (sig.contains("dsa") && !sig.contains("ecdsa")) {
        family = "dsa";
        status = "deprecated";
        detail = "DSA is deprecated by the crypto_audit policy table";
    } else if both.contains("1.2.840.10046")
        || both.contains("dhkeyagreement")
        || both.contains("elgamal")
    {
        family = "finite-field-dh";
        status = "deprecated";
        detail = "legacy finite-field Diffie-Hellman is deprecated by the crypto_audit policy table";
    } else if both.contains("1.2.840.113549") || both.contains("rsa") {
        family = "rsa";
        match key_bits {
            Some(b) if b < 2048 => {
                status = "weak";
                detail = "RSA key below 2048 bits";
            }
            Some(_) => {
                status = "classical";
                detail = "RSA at or above 2048 bits remains approved for classical use; plan the post-quantum migration";
            }
            None => {
                status = "review";
                detail = "RSA key size not reported; check the crypto_audit policy table";
            }
        }
    } else {
        family = "unknown";
        status = "review";
        detail = "algorithm not recognized by the deterministic subset; the crypto_audit policy table is authoritative";
    }
    json!({
        "family": family,
        "status": status,
        "detail": detail,
        "signature_algorithm": signature_algorithm,
        "key_algorithm": key_algorithm,
        "key_bits": key_bits,
    })
}

fn crypto_surface(
    versions: Option<&Value>,
    inspect: Option<&Value>,
    http: Option<&Value>,
    key_bits: Option<u64>,
) -> Value {
    let accepted: Vec<Value> = versions
        .and_then(|v| v.get("accepted"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let deprecated: Vec<Value> = versions
        .and_then(|v| v.get("deprecated_accepted"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let chain_broken = versions
        .and_then(|v| v.get("chain_broken"))
        .and_then(Value::as_bool);
    let mut cipher_suites: Vec<String> = Vec::new();
    for row in versions
        .and_then(|v| v.get("versions"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(cipher) = row.get("cipher").and_then(Value::as_str) {
            if !cipher.is_empty() && !cipher_suites.iter().any(|c| c == cipher) {
                cipher_suites.push(cipher.to_string());
            }
        }
    }
    let signature_algorithm = inspect
        .and_then(|v| v.get("signature_algorithm"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let key_algorithm = inspect
        .and_then(|v| v.get("key_algorithm"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let posture = pqc_classify(&signature_algorithm, &key_algorithm, key_bits);

    let response_headers = http
        .and_then(|v| v.get("response_headers"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut security_headers = serde_json::Map::new();
    let mut missing = Vec::new();
    for name in CRYPTO_SECURITY_HEADERS {
        match response_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
        {
            Some((_, v)) => {
                security_headers.insert((*name).to_string(), v.clone());
            }
            None => missing.push((*name).to_string()),
        }
    }

    json!({
        "authority": "crypto_audit policy table",
        "tls": {
            "accepted_versions": accepted,
            "deprecated_versions": deprecated,
            "chain_broken": chain_broken,
            "chain_verified": inspect.and_then(|v| v.get("chain_verified")).cloned().unwrap_or(Value::Null),
            "negotiated_version": inspect.and_then(|v| v.get("negotiated_version")).cloned().unwrap_or(Value::Null),
            "negotiated_cipher": inspect.and_then(|v| v.get("negotiated_cipher")).cloned().unwrap_or(Value::Null),
            "cipher_suites_observed": cipher_suites,
        },
        "certificate": {
            "signature_algorithm": signature_algorithm,
            "key_algorithm": key_algorithm,
            "key_bits": key_bits,
            "self_signed": inspect.and_then(|v| v.get("self_signed")).cloned().unwrap_or(Value::Null),
            "hostname_matches": inspect.and_then(|v| v.get("hostname_matches")).cloned().unwrap_or(Value::Null),
            "days_until_expiry": inspect.and_then(|v| v.get("days_until_expiry")).cloned().unwrap_or(Value::Null),
            "expired": inspect.and_then(|v| v.get("expired")).cloned().unwrap_or(Value::Null),
        },
        "pqc_posture": posture,
        "http": {
            "status": http.and_then(|v| v.get("status")).cloned().unwrap_or(Value::Null),
            "tls_verified": http.and_then(|v| v.get("tls_verified")).cloned().unwrap_or(Value::Null),
            "security_headers": Value::Object(security_headers),
            "missing_security_headers": missing,
        },
        "sources": {
            "tls_versions": versions.is_some(),
            "tls_inspect": inspect.is_some(),
            "http_request": http.is_some(),
        },
    })
}

pub async fn run(config: Config, args: Args) -> anyhow::Result<()> {
    let scope_spec = args
        .scope
        .clone()
        .unwrap_or_else(|| Scope::suggest_for_host(&args.target));
    for warning in Scope::warnings(&scope_spec) {
        eprintln!("scope warning: {warning}");
    }
    let scope = Arc::new(Scope::parse(&scope_spec)?);
    if !scope.allows(&authority(&args.target)) && !scope.allows(&host_only(&args.target)) {
        anyhow::bail!(
            "target {} is outside --scope {}",
            args.target,
            scope.render()
        );
    }

    let db = Arc::new(Db::open(&config.paths.db())?);
    let flow_id = ids::new_flow();
    let options = json!({
        "mode": "probe",
        "kind": args.kind,
        "offensive": args.offensive,
    });
    db.create_flow(&flow_id, &args.target, &scope.render(), &options)?;
    db.set_flow_status(&flow_id, FlowStatus::Running)?;

    let budget = Budget::new(config.data_cap_bytes, 0);
    let ctx = ToolCtx::new(
        Arc::new(config.clone()),
        db.clone(),
        Arc::new(budget),
        scope,
        Some(flow_id.clone()),
        args.offensive,
    )?;
    if let Some(marker) = &args.canary {
        ctx.set_canary(Canary::new(marker.clone())?);
    }
    ctx.set_total_request_budget(args.max_requests);
    ctx.event(
        "info",
        "probe",
        &format!("audited probe started: {} {}", args.kind, args.target),
        Some(json!({"kind": args.kind, "target": args.target})),
    );

    let registry = Registry::new(&config)?;
    let (tool, result) = if is_crypto_kind(&args.kind) {
        ("crypto", run_crypto(&registry, &ctx, &args).await)
    } else {
        let (tool, input) = tool_and_input(&args)?;
        (tool, registry.execute(tool, input, &ctx).await)
    };
    let outcome = match result {
        Ok(out) => {
            let traffic_id = out.data.get("traffic_id").and_then(Value::as_i64);
            let mut finding_id = None;
            if let Some(title) = &args.finding_title {
                if out.ok {
                    let Some(traffic_id) = traffic_id else {
                        anyhow::bail!(
                            "--finding-title needs captured traffic; this tool produced none"
                        );
                    };
                    let severity = lantern_agent::findings::severity_norm(
                        args.severity.as_deref().unwrap_or("info"),
                    );
                    let port = args.port.map(i64::from).or_else(|| {
                        out.data
                            .get("port")
                            .and_then(Value::as_u64)
                            .map(|p| p as i64)
                    });
                    let finding = lantern_core::storage::models::NewFinding {
                        title: title.clone(),
                        severity,
                        asset: args.target.clone(),
                        port,
                        proto: Some("tcp".into()),
                        description: args.impact.clone().unwrap_or_else(|| out.summary.clone()),
                        evidence: Some(format!(
                            "tool={tool}; traffic_id={traffic_id}; summary={}",
                            out.summary
                        )),
                        remediation: args.remediation.clone(),
                        confidence: Some(0.9),
                        judge: None,
                    };
                    let id = db.record_finding_with_evidence(
                        &flow_id,
                        &finding,
                        &[(traffic_id, "supports".into(), "probe evidence".into())],
                        &[],
                    )?;
                    finding_id = Some(id);
                }
            }
            println!("{}", serde_json::to_string_pretty(&out.data)?);
            println!(
                "\nflow: {}\ntool: {}\nok: {}\nsummary: {}\ntraffic_id: {}{}",
                flow_id,
                tool,
                out.ok,
                out.summary,
                traffic_id
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
                finding_id
                    .map(|id| format!("\nfinding_id: {id}"))
                    .unwrap_or_default(),
            );
            if out.ok { 0 } else { 2 }
        }
        Err(e) => {
            ctx.event("error", "probe", &format!("{tool}: {e}"), None);
            eprintln!("probe failed: {e}");
            1
        }
    };
    finish_probe_flow(&db, &flow_id, ctx.tool_call_count(), outcome == 0)?;
    if outcome != 0 {
        std::process::exit(outcome);
    }
    Ok(())
}

pub fn finish_probe_flow(
    db: &Db,
    flow_id: &str,
    tool_calls: usize,
    ok: bool,
) -> anyhow::Result<()> {
    db.set_flow_stats(flow_id, 0, tool_calls)?;
    db.set_flow_status(
        flow_id,
        if ok {
            FlowStatus::Completed
        } else {
            FlowStatus::Failed
        },
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(kind: &str, target: &str) -> Args {
        Args {
            kind: kind.into(),
            target: target.into(),
            port: None,
            ports: None,
            scope: None,
            offensive: false,
            send: None,
            path: None,
            user: None,
            database: None,
            relay: false,
            implicit_tls: false,
            banner: None,
            mail_from: None,
            rcpt_to: None,
            canary: None,
            victim_cookie: None,
            attacker_cookie: None,
            finding_title: None,
            severity: None,
            impact: None,
            remediation: None,
            max_requests: 0,
        }
    }

    #[test]
    fn derives_host_and_scope_from_urls_and_ports() {
        assert_eq!(host_only("https://www.example.com/x"), "www.example.com");
        assert_eq!(host_only("example.com:8443"), "example.com");
        assert_eq!(host_only("http://10.0.0.1:8001/"), "10.0.0.1");
        assert_eq!(host_only("http://[::1]:8001/"), "::1");
    }

    #[test]
    fn maps_each_kind_to_one_tool() {
        let cases = [
            ("http", "http_probe"),
            ("tls", "tls_inspect"),
            ("tls-versions", "tls_versions"),
            ("tcp", "tcp_banner"),
            ("ports", "port_scan"),
            ("subdomains", "subdomain_enum"),
            ("sqli", "sqli_probe"),
            ("idor", "idor_probe"),
            ("postgres", "postgres_probe"),
            ("mysql", "mysql_probe"),
            ("redis", "redis_probe"),
            ("ssh", "ssh_probe"),
            ("docker", "docker_probe"),
            ("kubelet", "kubelet_probe"),
            ("ldap", "ldap_probe"),
            ("rdp", "rdp_probe"),
            ("smtp", "smtp_probe"),
        ];
        for (kind, tool) in cases {
            let (got, _) = tool_and_input(&args(kind, "https://example.com/")).unwrap();
            assert_eq!(got, tool, "kind {kind}");
        }
    }

    #[test]
    fn probe_report_counts_the_tool_call() {
        let root =
            std::env::temp_dir().join(format!("lantern-probe-counter-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(root.clone());
        config.paths.set_published_reports(root.join("published"));
        config.paths.ensure().unwrap();
        let db = Db::open(&config.paths.db()).unwrap();
        db.create_flow(
            "flw_probe_counter",
            "example.com",
            "example.com",
            &json!({}),
        )
        .unwrap();
        finish_probe_flow(&db, "flw_probe_counter", 1, true).unwrap();
        let text = lantern_agent::report::build(&db, "flw_probe_counter").unwrap();
        assert!(text.contains("1 tool invocation(s)"), "{text}");
        assert!(!text.contains("0 tool invocation(s)"), "{text}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn unknown_kind_is_rejected() {
        assert!(tool_and_input(&args("nope", "example.com")).is_err());
    }

    #[test]
    fn crypto_kind_is_registered() {
        assert!(is_crypto_kind("crypto"));
        assert!(is_crypto_kind("crypto-audit"));
        assert!(is_crypto_kind("Crypto"));
        assert!(!is_crypto_kind("tls"));
        assert!(!is_crypto_kind("nope"));
    }

    #[test]
    fn pqc_classification_matches_the_policy_rows() {
        let rsa = pqc_classify("1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1", Some(2048));
        assert_eq!(rsa["status"], "classical", "{rsa}");
        let pqc = pqc_classify("2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.17", None);
        assert_eq!(pqc["status"], "approved", "{pqc}");
        let ed25519 = pqc_classify("1.3.101.112", "1.3.101.112", Some(256));
        assert_eq!(ed25519["status"], "disallowed-after-2027", "{ed25519}");
        let p256 = pqc_classify("1.2.840.10045.4.3.2", "1.2.840.10045.2.1", Some(256));
        assert_eq!(p256["status"], "disallowed-after-2027", "{p256}");
        let dsa = pqc_classify("1.2.840.10040.4.3", "1.2.840.10040.4.1", None);
        assert_eq!(dsa["status"], "deprecated", "{dsa}");
        let dh = pqc_classify("1.2.840.113549.1.1.11", "1.2.840.10046.2.1", None);
        assert_eq!(dh["status"], "deprecated", "{dh}");
        let sha1 = pqc_classify("1.2.840.113549.1.1.5", "1.2.840.113549.1.1.1", Some(2048));
        assert_eq!(sha1["status"], "weak", "{sha1}");
        let small_rsa = pqc_classify("1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1", Some(1024));
        assert_eq!(small_rsa["status"], "weak", "{small_rsa}");
    }

    #[test]
    fn crypto_surface_sections_compose_from_mock_tool_outputs() {
        let versions = json!({
            "accepted": ["tls1.2", "tls1.3"],
            "deprecated_accepted": ["tls1.0"],
            "chain_broken": false,
            "versions": [
                {"version": "tls1.2", "accepted": true, "cipher": "ECDHE-RSA-AES256-GCM-SHA384"},
                {"version": "tls1.3", "accepted": true, "cipher": "TLS_AES_256_GCM_SHA384"}
            ]
        });
        let inspect = json!({
            "signature_algorithm": "1.2.840.113549.1.1.11",
            "key_algorithm": "1.2.840.113549.1.1.1",
            "negotiated_version": "TLSv1.3",
            "negotiated_cipher": "TLS_AES_256_GCM_SHA384",
            "chain_verified": true,
            "self_signed": false,
            "hostname_matches": true,
            "days_until_expiry": 30,
            "expired": false
        });
        let http = json!({
            "status": 200,
            "tls_verified": true,
            "response_headers": {"strict-transport-security": "max-age=31536000"}
        });
        let surface = crypto_surface(Some(&versions), Some(&inspect), Some(&http), Some(2048));
        let accepted: Vec<&str> = surface["tls"]["accepted_versions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(accepted, vec!["tls1.2", "tls1.3"]);
        assert_eq!(
            surface["tls"]["deprecated_versions"][0],
            json!("tls1.0")
        );
        let ciphers: Vec<&str> = surface["tls"]["cipher_suites_observed"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(ciphers.contains(&"TLS_AES_256_GCM_SHA384"), "{ciphers:?}");
        assert_eq!(surface["certificate"]["key_bits"], json!(2048));
        assert_eq!(surface["pqc_posture"]["status"], json!("classical"));
        assert!(
            surface["http"]["security_headers"]
                .get("strict-transport-security")
                .is_some(),
            "{surface}"
        );
        let missing: Vec<&str> = surface["http"]["missing_security_headers"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(missing.contains(&"content-security-policy"), "{missing:?}");
        assert!(surface["sources"]["tls_versions"].as_bool().unwrap());
    }

    fn spawn_tls_mock() -> u16 {
        use openssl::asn1::Asn1Time;
        use openssl::bn::BigNum;
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::ssl::{SslAcceptor, SslMethod};
        use openssl::x509::{X509Builder, X509NameBuilder};
        use std::io::{Read, Write};

        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut cert = X509Builder::new().unwrap();
        cert.set_version(2).unwrap();
        let serial = openssl::asn1::Asn1Integer::from_bn(&BigNum::from_u32(7).unwrap()).unwrap();
        cert.set_serial_number(&serial).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "127.0.0.1").unwrap();
        let name = name.build();
        cert.set_issuer_name(&name).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_pubkey(&pkey).unwrap();
        let not_before = Asn1Time::days_from_now(0).unwrap();
        let not_after = Asn1Time::days_from_now(30).unwrap();
        cert.set_not_before(&not_before).unwrap();
        cert.set_not_after(&not_after).unwrap();
        cert.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = cert.build();

        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor.set_private_key(&pkey).unwrap();
        let acceptor = acceptor.build();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
                let Ok(mut tls) = acceptor.accept(stream) else {
                    continue;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match tls.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let response = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 2\r\nStrict-Transport-Security: max-age=31536000\r\nConnection: close\r\n\r\nok";
                let _ = tls.write_all(response.as_bytes());
                let _ = tls.shutdown();
            }
        });
        port
    }

    #[tokio::test]
    async fn crypto_probe_run_against_a_local_tls_mock() {
        let port = spawn_tls_mock();
        let root =
            std::env::temp_dir().join(format!("lantern-probe-crypto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(root.clone());
        config.paths.set_published_reports(root.join("published"));
        config.paths.ensure().unwrap();
        let db = Arc::new(Db::open(&config.paths.db()).unwrap());
        let flow_id = ids::new_flow();
        db.create_flow(&flow_id, "127.0.0.1", "127.0.0.1", &json!({}))
            .unwrap();
        let budget = Budget::new(config.data_cap_bytes, 0);
        let scope = Arc::new(Scope::parse("127.0.0.1").unwrap());
        let ctx = ToolCtx::new(
            Arc::new(config.clone()),
            db,
            Arc::new(budget),
            scope,
            Some(flow_id),
            false,
        )
        .unwrap();
        let registry = Registry::new(&config).unwrap();

        let mut a = args("crypto", &format!("https://127.0.0.1:{port}/"));
        a.port = Some(port);
        let out = run_crypto(&registry, &ctx, &a).await.unwrap();
        assert!(out.ok, "{}", out.summary);
        let surface = &out.data["crypto_surface"];
        let accepted: Vec<&str> = surface["tls"]["accepted_versions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            accepted.contains(&"tls1.2") || accepted.contains(&"tls1.3"),
            "{accepted:?}"
        );
        assert!(surface["tls"]["deprecated_versions"].as_array().unwrap().is_empty());
        assert_eq!(surface["certificate"]["key_bits"], json!(2048));
        assert_eq!(surface["pqc_posture"]["status"], json!("classical"));
        assert!(
            surface["http"]["security_headers"]
                .get("strict-transport-security")
                .is_some(),
            "{surface}"
        );
        let missing: Vec<&str> = surface["http"]["missing_security_headers"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(missing.contains(&"content-security-policy"), "{missing:?}");
        assert_eq!(surface["sources"]["tls_versions"], json!(true));
        assert_eq!(surface["sources"]["tls_inspect"], json!(true));
        assert_eq!(surface["sources"]["http_request"], json!(true));
        let _ = std::fs::remove_dir_all(root);
    }
}
