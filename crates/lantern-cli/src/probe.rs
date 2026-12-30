use lantern_core::budget::Budget;
use lantern_core::canary::Canary;
use lantern_core::config::Config;
use lantern_core::ids;
use lantern_core::scope::Scope;
use lantern_core::storage::Db;
use lantern_core::storage::models::FlowStatus;
use lantern_tools::ctx::ToolCtx;
use lantern_tools::registry::Registry;
use serde_json::{Value, json};
use std::sync::Arc;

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
            "unknown probe kind `{other}` (http, http-request, tls, tls-versions, tcp, ports, subdomains, sqli, idor, postgres, mysql, redis, ssh, docker, kubelet, ldap, rdp, smtp, spoof)"
        ),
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

    let (tool, input) = tool_and_input(&args)?;
    let registry = Registry::new(&config)?;
    let result = registry.execute(tool, input, &ctx).await;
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
}
