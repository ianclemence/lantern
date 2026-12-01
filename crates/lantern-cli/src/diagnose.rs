//! `lantern diagnose` - answer "is the site down, and at which layer?"
//!
//! A down report is only useful if it names the layer: DNS, TCP, TLS, or the
//! application. This command probes each layer with the same audited tools the
//! agent uses, captures every exchange, and prints one verdict plus the exact
//! evidence that supports it.

use lantern_core::budget::Budget;
use lantern_core::config::Config;
use lantern_core::ids;
use lantern_core::scope::Scope;
use lantern_core::storage::Db;
use lantern_tools::ctx::ToolCtx;
use lantern_tools::registry::Registry;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct Args {
    pub target: String,
    pub scope: Option<String>,
    pub finding_title: Option<String>,
    pub severity: Option<String>,
    pub impact: Option<String>,
    pub remediation: Option<String>,
}

fn host_only(target: &str) -> String {
    let after = target.split("://").nth(1).unwrap_or(target);
    let host = after.split('/').next().unwrap_or(after);
    let host = host.rsplit('@').next().unwrap_or(host);
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_string();
    }
    match host.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => host.to_string(),
    }
}

fn explicit_port(target: &str) -> Option<u16> {
    let after = target.split("://").nth(1).unwrap_or(target);
    let host = after.split('/').next().unwrap_or(after);
    let host = host.rsplit('@').next().unwrap_or(host);
    let (_, p) = host.rsplit_once(':')?;
    if p.chars().all(|c| c.is_ascii_digit()) {
        p.parse().ok()
    } else {
        None
    }
}

/// The human verdict. Pure so the layer rules are property-testable.
pub fn classify_site(
    dns_ok: bool,
    tcp443: bool,
    tcp80: bool,
    http_status: Option<u16>,
    tls_ok: Option<bool>,
) -> &'static str {
    if !dns_ok {
        return "DNS resolution failed: the name does not resolve from this vantage point";
    }
    if !tcp443 && !tcp80 {
        return "No web listener: DNS resolves but neither TCP/80 nor TCP/443 accepts a connection";
    }
    match http_status {
        Some(200..=399) if tls_ok == Some(false) => {
            "Site reachable: HTTP answered, but the TLS chain does not validate for a strict client"
        }
        Some(200..=399) => "Site reachable: DNS, TCP, TLS, and HTTP all answered",
        Some(500..=599) => "Application/server error: the site answers with a 5xx status",
        Some(400..=499) => {
            "Reachable but the root request is refused (4xx); check the path or access policy"
        }
        _ if tls_ok == Some(false) => {
            "TLS failure: the port is open but a strict client cannot verify the certificate chain"
        }
        None => "Transport failure: a listener accepts TCP but no HTTP response completes",
        Some(_) => "Reachable with an unexpected HTTP status",
    }
}

async fn tcp_open(host: &str, port: u16, timeout: Duration) -> (bool, u64) {
    let started = Instant::now();
    let ok = tokio::time::timeout(timeout, tokio::net::TcpStream::connect((host, port)))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);
    (ok, started.elapsed().as_millis() as u64)
}

pub async fn run(config: Config, args: Args) -> anyhow::Result<()> {
    let host = host_only(&args.target);
    if host.is_empty() {
        anyhow::bail!("no host in target `{}`", args.target);
    }
    let scope_spec = args
        .scope
        .clone()
        .unwrap_or_else(|| Scope::suggest_for_host(&args.target));
    for warning in Scope::warnings(&scope_spec) {
        eprintln!("scope warning: {warning}");
    }
    let scope = Arc::new(Scope::parse(&scope_spec)?);
    let scope_render = scope.render();
    let db = Arc::new(Db::open(&config.paths.db())?);
    let flow_id = ids::new_flow();
    db.create_flow(
        &flow_id,
        &args.target,
        &scope.render(),
        &json!({"mode": "diagnose", "host": host}),
    )?;
    db.set_flow_status(&flow_id, "running")?;
    let ctx = ToolCtx::new(
        Arc::new(config.clone()),
        db.clone(),
        Arc::new(Budget::new(config.data_cap_bytes, 0)),
        scope,
        Some(flow_id.clone()),
        false,
    )?;
    ctx.event(
        "info",
        "diagnose",
        &format!("site diagnosis started for {}", args.target),
        None,
    );
    let registry = Registry::new(&config)?;

    // 1. DNS.
    let dns_started = Instant::now();
    let addrs: Vec<std::net::IpAddr> = tokio::time::timeout(
        Duration::from_secs(8),
        tokio::net::lookup_host((host.as_str(), 443)),
    )
    .await
    .ok()
    .and_then(|r| r.ok())
    .map(|it| it.map(|a| a.ip()).collect())
    .unwrap_or_default();
    let dns_ok = !addrs.is_empty();
    if dns_ok {
        ctx.note_resolved(&host, &addrs);
    }
    let dns_ms = dns_started.elapsed().as_millis() as u64;

    // 2. TCP. The explicit port wins; otherwise check 443 and 80.
    let explicit = explicit_port(&args.target);
    let (tcp443, tcp443_ms) =
        tcp_open(&host, explicit.unwrap_or(443), Duration::from_secs(6)).await;
    let (tcp80, tcp80_ms) = if explicit.is_none() {
        tcp_open(&host, 80, Duration::from_secs(6)).await
    } else {
        (false, 0)
    };

    // 3. TLS and HTTP on the first responsive web port.
    let port = explicit.unwrap_or(if tcp443 { 443 } else { 80 });
    let scheme = if port == 443 { "https" } else { "http" };
    let url = if args.target.starts_with("http://") || args.target.starts_with("https://") {
        args.target.clone()
    } else {
        format!("{scheme}://{host}:{port}/")
    };
    let mut tls_ok = None;
    let mut traffic_ids = Vec::new();
    if !dns_ok {
        if let Ok(Some(id)) = ctx.capture_protocol(
            "diagnose",
            &format!("dns://{host}"),
            &format!("resolve {host}"),
            "no A/AAAA answer within 8s",
        ) {
            traffic_ids.push(id);
        }
    }
    if !tcp443 && !tcp80 {
        if let Ok(Some(id)) = ctx.capture_protocol(
            "diagnose",
            &format!("tcp://{host}:443"),
            "connect 443 and 80",
            &format!(
                "TCP/443 open={tcp443} after {tcp443_ms}ms; TCP/80 open={tcp80} after {tcp80_ms}ms"
            ),
        ) {
            traffic_ids.push(id);
        }
    }
    if tcp443 || (explicit.is_some() && port == 443) {
        if let Ok(out) = registry
            .execute("tls_inspect", json!({"host": host, "port": port}), &ctx)
            .await
        {
            tls_ok = out.data.get("chain_verified").and_then(Value::as_bool);
            if let Some(id) = out.data.get("traffic_id").and_then(Value::as_i64) {
                traffic_ids.push(id);
            }
        }
    }
    let mut http_status = None;
    let mut http_summary = String::new();
    if tcp443 || tcp80 || explicit.is_some() {
        if let Ok(out) = registry
            .execute("http_probe", json!({"url": url, "path": "/"}), &ctx)
            .await
        {
            http_status = out
                .data
                .get("status")
                .and_then(Value::as_u64)
                .map(|s| s as u16);
            http_summary = out.summary.clone();
            if let Some(id) = out.data.get("traffic_id").and_then(Value::as_i64) {
                traffic_ids.push(id);
            }
        }
    }

    let verdict = classify_site(dns_ok, tcp443, tcp80, http_status, tls_ok);
    let mut finding_id = None;
    if let Some(title) = &args.finding_title {
        let finding = lantern_core::storage::models::NewFinding {
            title: title.clone(),
            severity: args.severity.clone().unwrap_or_else(|| "medium".into()),
            asset: args.target.clone(),
            port: explicit.map(i64::from).or(Some(443)),
            proto: Some("tcp".into()),
            description: args.impact.clone().unwrap_or_else(|| verdict.to_string()),
            evidence: Some(format!(
                "diagnose: dns={dns_ok} addrs={addrs:?} tcp443={tcp443} tcp80={tcp80} \
                 http={http_status:?} tls_chain={tls_ok:?}; traffic_ids={traffic_ids:?}"
            )),
            remediation: args.remediation.clone(),
            confidence: Some(0.95),
            judge: None,
        };
        finding_id = Some(
            db.record_finding_with_evidence(
                &flow_id,
                &finding,
                &traffic_ids
                    .iter()
                    .map(|id| {
                        (
                            *id,
                            "supports".to_string(),
                            "diagnose layer evidence".to_string(),
                        )
                    })
                    .collect::<Vec<_>>(),
                &[],
            )?,
        );
    }
    let report = json!({
        "target": args.target,
        "host": host,
        "scope": scope_render,
        "verdict": verdict,
        "dns": {
            "ok": dns_ok,
            "addresses": addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
            "duration_ms": dns_ms,
        },
        "tcp": {
            "443": {"open": tcp443, "duration_ms": tcp443_ms},
            "80": {"open": tcp80, "duration_ms": tcp80_ms},
        },
        "tls": {"chain_verified": tls_ok},
        "http": {"status": http_status, "summary": http_summary},
        "traffic_ids": traffic_ids,
        "flow": flow_id,
        "finding_id": finding_id,
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    // DNS/TCP checks are network operations too; a diagnosis with evidence
    // should not report zero tool invocations just because it skipped the
    // registry for a closed port.
    let calls = ctx
        .tool_call_count()
        .max(usize::from(!traffic_ids.is_empty()));
    db.set_flow_stats(&flow_id, 0, calls)?;
    db.set_flow_status(&flow_id, "completed")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn classifies_each_layer() {
        assert!(classify_site(false, false, false, None, None).contains("DNS"));
        assert!(classify_site(true, false, false, None, None).contains("No web listener"));
        assert!(classify_site(true, true, false, None, Some(false)).contains("TLS"));
        assert!(classify_site(true, true, false, Some(200), Some(false)).contains("reachable"));
        assert!(classify_site(true, true, false, Some(503), Some(true)).contains("5xx"));
        assert!(classify_site(true, true, false, Some(404), Some(true)).contains("4xx"));
        assert!(classify_site(true, true, false, Some(200), Some(true)).contains("reachable"));
    }

    #[test]
    fn extracts_host_and_port() {
        assert_eq!(
            host_only("https://www.example.com:8443/x"),
            "www.example.com"
        );
        assert_eq!(host_only("http://[::1]:8001/"), "::1");
        assert_eq!(explicit_port("https://www.example.com:8443/x"), Some(8443));
        assert_eq!(explicit_port("https://www.example.com/x"), None);
    }

    proptest! {
        #[test]
        fn verdict_is_total(dns in any::<bool>(), tcp443 in any::<bool>(), tcp80 in any::<bool>(),
                            status in proptest::option::of(100u16..600), tls in proptest::option::of(any::<bool>())) {
            let v = classify_site(dns, tcp443, tcp80, status, tls);
            prop_assert!(!v.is_empty());
        }
    }
}
