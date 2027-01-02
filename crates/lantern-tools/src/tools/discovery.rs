use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use lantern_core::discovery::{
    candidate_names, group_by_ip, is_private_ip, normalize_name, private_ips_in_text, rank_ct_names,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const DEFAULT_PORTS: &[u16] = &[
    21, 22, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995, 3306, 3389, 5432, 6379, 8080,
    8443, 8888, 9200, 27017,
];

async fn socks5_connect(
    proxy: &str,
    target: &str,
    port: u16,
    timeout: std::time::Duration,
) -> anyhow::Result<TcpStream> {
    let body = proxy
        .trim()
        .trim_start_matches("socks5h://")
        .trim_start_matches("socks5://")
        .trim_start_matches("socks://");
    let proxy_addr = if body.contains(':') {
        body.to_string()
    } else {
        format!("{body}:9050")
    };
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(proxy_addr)).await??;
    stream.write_all(&[5, 1, 0]).await?;
    let mut hello = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut hello)).await??;
    if hello[0] != 5 || hello[1] != 0 {
        anyhow::bail!("socks5 greeting rejected");
    }
    let host_bytes = target.as_bytes();
    if host_bytes.len() > 255 {
        anyhow::bail!("host too long for socks5");
    }
    let mut req = vec![5, 1, 0, 3, host_bytes.len() as u8];
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;
    let mut head = [0u8; 4];
    tokio::time::timeout(timeout, stream.read_exact(&mut head)).await??;
    if head[1] != 0 {
        anyhow::bail!("socks5 connect failed rep={}", head[1]);
    }
    let addr_len = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            tokio::time::timeout(timeout, stream.read_exact(&mut l)).await??;
            l[0] as usize
        }
        _ => 0,
    };
    if addr_len > 0 {
        let mut skip = vec![0u8; addr_len + 2];
        tokio::time::timeout(timeout, stream.read_exact(&mut skip)).await??;
    }
    Ok(stream)
}

async fn port_open(
    ctx: &ToolCtx,
    host: &str,
    port: u16,
    timeout: std::time::Duration,
) -> bool {
    if let Some(proxy) = ctx.proxy_for_host(host) {
        if proxy.starts_with("socks") || !proxy.contains("://") {
            return socks5_connect(&proxy, host, port, timeout).await.is_ok();
        }
    }
    tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

async fn crt_names(ctx: &ToolCtx, domain: &str) -> Vec<String> {
    let url = format!(
        "https://crt.sh/?q=%25.{}&output=json",
        domain.replace(' ', "%20")
    );
    let Ok(resp) = ctx.client().get(&url).send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let text = resp.text().await.unwrap_or_default();
    let mut out = BTreeSet::new();
    if let Ok(items) = serde_json::from_str::<Value>(&text) {
        if let Some(items) = items.as_array() {
            for item in items {
                if let Some(names) = item.get("name_value").and_then(Value::as_str) {
                    for line in names.lines() {
                        let n = normalize_name(line);
                        if n == domain || n.ends_with(&format!(".{domain}")) {
                            out.insert(n);
                        }
                    }
                }
            }
        }
    } else {
        for line in text.lines() {
            if line.contains("name_value") {
                if let Some(after) = line.split("name_value").nth(1) {
                    if let Some(start) = after.find('"') {
                        if let Some(end) = after[start + 1..].find('"') {
                            let n = normalize_name(&after[start + 1..start + 1 + end]);
                            if n == domain || n.ends_with(&format!(".{domain}")) {
                                out.insert(n);
                            }
                        }
                    }
                }
            }
        }
    }
    out.into_iter().collect()
}

pub struct DiscoverySweep;

impl Tool for DiscoverySweep {
    fn name(&self) -> &'static str {
        "discovery_sweep"
    }

    fn description(&self) -> &'static str {
        "Deep discovery for one in-scope domain: certificate-transparency reconciliation, DNS \
         brute-force and permutation candidates, wildcard detection, CNAME/TXT inspection, \
         live-host resolution, reverse-IP grouping, private-IP leak detection, and optional \
         low-concurrency port sweeps across live hosts."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "apex or host in scope"},
                "existing": {"type": "array", "items": {"type": "string"}, "description": "known names to reconcile"},
                "ports": {"type": "string", "description": "comma list or ranges; omit to skip port sweep, 'top' for default"},
                "max_candidates": {"type": "integer", "description": "default 800"},
                "max_hosts": {"type": "integer", "description": "max live hosts for port sweep, default 80"},
                "port_timeout_ms": {"type": "integer", "description": "default 500"},
                "concurrency": {"type": "integer", "description": "default 48, max 256"}
            },
            "required": ["domain"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let domain = normalize_name(&super::str_field(&input, "domain")?);
            ctx.check_scope(&domain)?;
            let max_candidates =
                super::opt_u64(&input, "max_candidates", 800).clamp(50, 5000) as usize;
            let max_hosts = super::opt_u64(&input, "max_hosts", 80).clamp(1, 500) as usize;
            let timeout_ms =
                super::opt_u64(&input, "port_timeout_ms", 500).clamp(50, 5000);
            let concurrency =
                super::opt_u64(&input, "concurrency", 48).clamp(1, 256) as usize;
            let existing: Vec<String> = input
                .get("existing")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(normalize_name)
                        .collect()
                })
                .unwrap_or_default();
            let ct = crt_names(ctx, &domain).await;
            let mut candidates = candidate_names(&domain, &existing);
            for name in &ct {
                if !candidates.iter().any(|n| n == name) {
                    candidates.push(name.clone());
                }
            }
            candidates.retain(|n| n == &domain || n.ends_with(&format!(".{domain}")));
            candidates.sort();
            candidates.dedup();
            if candidates.len() > max_candidates {
                let mut keep: Vec<String> = ct.iter().cloned().collect();
                for c in &candidates {
                    if keep.len() >= max_candidates {
                        break;
                    }
                    if !keep.contains(c) {
                        keep.push(c.clone());
                    }
                }
                candidates = keep;
            }
            let probe_name = format!("lantern-wildcard-{}.{}", std::process::id(), domain);
            let mut all_candidates = candidates.clone();
            all_candidates.push(probe_name.clone());

            let semaphore = Arc::new(Semaphore::new(concurrency));
            let mut join = JoinSet::new();
            for candidate in all_candidates.clone() {
                let sem = semaphore.clone();
                join.spawn(async move {
                    let _permit = sem.acquire_owned().await.ok();
                    let ips = tokio::time::timeout(
                        std::time::Duration::from_millis(1800),
                        crate::tools::dns::resolve_addresses(&candidate),
                    )
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or_default();
                    (candidate, ips)
                });
            }
            let mut resolved: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
            while let Some(joined) = join.join_next().await {
                if let Ok((name, ips)) = joined {
                    if !ips.is_empty() {
                        resolved.insert(name, ips);
                    }
                }
            }
            let wildcard: Vec<IpAddr> = resolved
                .get(&probe_name)
                .cloned()
                .unwrap_or_default();
            resolved.remove(&probe_name);
            for (name, ips) in &resolved {
                ctx.note_resolved(name, ips);
            }
            let live_names: Vec<String> = resolved
                .iter()
                .filter(|(_, ips)| {
                    wildcard.is_empty()
                        || ips.iter().any(|ip| !wildcard.contains(ip))
                        || resolved.len() <= 1
                })
                .map(|(name, _)| name.clone())
                .collect();
            let mut private_leaks: Vec<Value> = Vec::new();
            for (name, ips) in &resolved {
                for ip in ips {
                    if is_private_ip(*ip) {
                        private_leaks.push(json!({
                            "host": name,
                            "ip": ip.to_string(),
                            "kind": "private_dns_resolution"
                        }));
                    }
                }
            }
            let resolver = crate::tools::dns::build_resolver()?;
            let mut txt_records = BTreeMap::new();
            let mut cname_records = BTreeMap::new();
            for name in live_names.iter().take(120) {
                if let Ok(Ok(records)) = tokio::time::timeout(
                    std::time::Duration::from_millis(1200),
                    resolver.txt_lookup(name.as_str()),
                )
                .await
                {
                    let values: Vec<String> = records.iter().map(|r| r.to_string()).collect();
                    if !values.is_empty() {
                        txt_records.insert(name.clone(), values.clone());
                        let joined = values.join(" ");
                        for leak in private_ips_in_text(&joined) {
                            private_leaks.push(json!({
                                "host": name,
                                "ip": leak,
                                "kind": "txt_record_leak"
                            }));
                        }
                    }
                }
                if let Ok(Ok(records)) = tokio::time::timeout(
                    std::time::Duration::from_millis(1200),
                    resolver.lookup(name.as_str(), hickory_resolver::proto::rr::RecordType::CNAME),
                )
                .await
                {
                    let values: Vec<String> = records.iter().map(|r| r.to_string()).collect();
                    if !values.is_empty() {
                        cname_records.insert(name.clone(), values);
                    }
                }
            }
            let entries: Vec<(String, Vec<IpAddr>)> = resolved
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let reverse_ip = group_by_ip(&entries);
            let ranked = rank_ct_names(
                &ct,
                &live_names,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
            );
            let mut port_results: BTreeMap<String, Vec<u16>> = BTreeMap::new();
            let ports_spec = super::opt_str_field(&input, "ports");
            if let Some(spec) = ports_spec {
                let ports = if spec == "top" {
                    DEFAULT_PORTS.to_vec()
                } else {
                    crate::tools::port_scan::parse_ports(Some(&spec), 4096)?
                };
                let report_limit = max_hosts.min(live_names.len());
                for host in live_names.iter().take(report_limit) {
                    let mut open = Vec::new();
                    for chunk in ports.chunks(32) {
                        let timeout = std::time::Duration::from_millis(timeout_ms);
                        let futures = chunk.iter().copied().map(|port| async move {
                            (port, port_open(ctx, host, port, timeout).await)
                        });
                        let results = futures::future::join_all(futures).await;
                        for (port, is_open) in results {
                            if is_open {
                                open.push(port);
                            }
                        }
                    }
                    open.sort_unstable();
                    if !open.is_empty() {
                        port_results.insert(host.clone(), open);
                    }
                }
            }
            let resolved_json: Vec<Value> = resolved
                .iter()
                .map(|(name, ips)| {
                    json!({
                        "host": name,
                        "ips": ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
                        "private_ip": ips.iter().any(|ip| is_private_ip(*ip)),
                        "cname": cname_records.get(name),
                        "txt": txt_records.get(name),
                        "ports": port_results.get(name),
                    })
                })
                .collect();
            let summary = format!(
                "discovery {domain}: {} CT name(s), {} candidate(s), {} live host(s), {} private-IP leak(s), {} port-scanned host(s)",
                ct.len(),
                candidates.len(),
                live_names.len(),
                private_leaks.len(),
                port_results.len()
            );
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "domain": domain,
                    "ct_names": ct,
                    "ranked_ct": ranked.into_iter().map(|(n, s)| json!({"host": n, "score": s})).collect::<Vec<_>>(),
                    "candidates_tested": candidates.len(),
                    "resolved": resolved_json,
                    "live_hosts": live_names,
                    "wildcard_ips": wildcard.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
                    "wildcard_detected": !wildcard.is_empty(),
                    "reverse_ip": reverse_ip,
                    "private_ip_leaks": private_leaks,
                    "ports": port_results,
                }),
            ))
        })
    }
}
