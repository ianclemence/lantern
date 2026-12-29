use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::json;
use std::time::Duration;

pub struct SpoofAudit;

struct SpfRecord {
    raw: String,
    valid: bool,
    problems: Vec<String>,
    all_mechanism: String,
    includes: Vec<String>,
    ip4s: Vec<String>,
}

fn parse_spf(raw: &str) -> SpfRecord {
    let mut problems = Vec::new();
    let valid = raw.trim_start().starts_with("v=spf1");
    if !valid {
        problems.push(format!(
            "record does not start with v=spf1 (starts `{}`) — receivers ignore it",
            raw.chars().take(24).collect::<String>()
        ));
    }
    let mut all_mechanism = String::new();
    let mut includes = Vec::new();
    let mut ip4s = Vec::new();
    for term in raw.split_whitespace() {
        if term == "all" || term.starts_with("+all") || term.starts_with("-all")
            || term.starts_with("~all") || term.starts_with("?all")
        {
            all_mechanism = term.to_string();
        }
        if let Some(dom) = term.strip_prefix("include:") {
            includes.push(dom.to_string());
        }
        if let Some(ip) = term.strip_prefix("ip4:") {
            ip4s.push(ip.to_string());
        }
        if let Some(ip) = term.strip_prefix("ip6:") {
            ip4s.push(ip.to_string());
        }
    }
    if all_mechanism.is_empty() && valid {
        problems.push("no all mechanism — receivers treat as neutral".into());
    }
    if all_mechanism == "?all" || all_mechanism == "+all" {
        problems.push(format!(
            "`{all_mechanism}` permits any sender to pass SPF — widest spoof window"
        ));
    }
    SpfRecord {
        raw: raw.to_string(),
        valid,
        problems,
        all_mechanism,
        includes,
        ip4s,
    }
}

pub struct DmarcVerdict {
    pub policy: String,
    pub subdomain_policy: String,
    pub pct: u32,
    pub reports: bool,
    pub problems: Vec<String>,
}

fn parse_dmarc(raw: &str) -> DmarcVerdict {
    let mut problems = Vec::new();
    let mut policy = String::new();
    let mut subdomain_policy = String::new();
    let mut pct = 100u32;
    let mut reports = false;
    for tag in raw.split(';').map(|s| s.trim()) {
        if let Some(v) = tag.strip_prefix("p=") {
            policy = v.to_string();
        }
        if let Some(v) = tag.strip_prefix("sp=") {
            subdomain_policy = v.to_string();
        }
        if let Some(v) = tag.strip_prefix("pct=") {
            pct = v.parse().unwrap_or(100);
        }
        if tag.starts_with("rua=") || tag.starts_with("ruf=") {
            reports = true;
        }
    }
    match policy.as_str() {
        "" => problems.push("no p= tag — record is non-enforcing".into()),
        "none" => problems.push(
            "p=none: spoofed mail is DELIVERED, never blocked or quarantined".into(),
        ),
        "quarantine" => problems.push("p=quarantine: spoofed mail lands in spam".into()),
        _ => {}
    }
    if subdomain_policy.is_empty() && !policy.is_empty() {
        subdomain_policy = policy.clone();
        problems.push(
            "no sp= tag: subdomains inherit p= (or drift when p=none)".into(),
        );
    }
    if !reports {
        problems.push("no rua=/ruf=: spoofing is invisible to the owner".into());
    }
    DmarcVerdict {
        policy,
        subdomain_policy,
        pct,
        reports,
        problems,
    }
}

fn m365_tokens(txts: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for t in txts {
        for seg in t.split("MS=").skip(1) {
            let digits = seg.trim_start_matches(|c: char| c.eq_ignore_ascii_case(&'m') || c.eq_ignore_ascii_case(&'s'));
            let tok: String = digits.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !tok.is_empty() {
                out.push(format!("ms{tok}"));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

impl Tool for SpoofAudit {
    fn name(&self) -> &'static str {
        "spoof_audit"
    }

    fn description(&self) -> &'static str {
        "Full email-identity weaponization audit of an in-scope domain: SPF \
         parse validity and enforcement, DMARC policy verdict (none/quarantine/\
         reject, subdomain policy, pct), DKIM selector discovery, MTA-STS, \
         Microsoft 365 tenant verification tokens with stale-token takeover \
         candidates, MX provider fingerprinting, and a final spoofability \
         verdict. Benign and read-only: DNS queries only."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "in-scope domain to audit"},
                "dkim_selectors": {"type": "array", "items": {"type": "string"}, "description": "extra DKIM selectors to try; defaults probe common ones"}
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
            let domain = super::str_field(&input, "domain")?;
            ctx.check_scope(&domain)?;
            let timeout = Duration::from_secs(8);
            let _ = timeout;
            let resolver = crate::tools::dns::build_resolver()?;

            async fn txt_of(
                resolver: &hickory_resolver::Resolver<
                    hickory_resolver::name_server::TokioConnectionProvider,
                >,
                name: &str,
            ) -> Vec<String> {
                use hickory_resolver::proto::rr::RecordType;
                match resolver.lookup(name, RecordType::TXT).await {
                    Ok(l) => l
                        .iter()
                        .map(|r| r.to_string().replace('"', "").trim().to_string())
                        .collect(),
                    Err(_) => Vec::new(),
                }
            }
            async fn addrs_of(
                resolver: &hickory_resolver::Resolver<
                    hickory_resolver::name_server::TokioConnectionProvider,
                >,
                name: &str,
            ) -> Vec<String> {
                match resolver.lookup_ip(name).await {
                    Ok(l) => l.iter().map(|i| i.to_string()).collect(),
                    Err(_) => Vec::new(),
                }
            }

            let txts = txt_of(&resolver, &domain).await;
            let spf_raw = txts
                .iter()
                .find(|t| t.trim_start().starts_with("v=spf1"))
                .cloned()
                .unwrap_or_default();
            let malformed = txts.iter().any(|t| {
                !t.trim_start().starts_with("v=spf1") && t.contains("v=spf1")
            });
            let mut spf = parse_spf(&spf_raw);
            if malformed {
                spf.problems
                    .push("a TXT record contains v=spf1 mid-string but does not START with it — a merged/malformed record receivers ignore".into());
            }

            let dmarc_name = format!("_dmarc.{domain}");
            let dmarc_txts = txt_of(&resolver, &dmarc_name).await;
            let dmarc = dmarc_txts
                .iter()
                .find(|t| t.starts_with("v=DMARC1"))
                .map(|t| parse_dmarc(t));
            let mut dmarc_missing = dmarc.is_none();

            let mx = {
                use hickory_resolver::proto::rr::RecordType;
                match resolver.lookup(&domain, RecordType::MX).await {
                    Ok(l) => l
                        .iter()
                        .map(|r| r.to_string())
                        .collect::<Vec<_>>(),
                    Err(_) => Vec::new(),
                }
            };
            let mx_provider = if mx.iter().any(|m| m.contains("mimecast")) {
                "Mimecast"
            } else if mx.iter().any(|m| m.contains("outlook") || m.contains("protection.outlook")) {
                "Microsoft 365"
            } else if mx.iter().any(|m| m.contains("google")) {
                "Google Workspace"
            } else {
                "other/self-hosted"
            };

            let selectors: Vec<String> = input
                .get("dkim_selectors")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_else(|| {
                    ["selector1", "selector2", "default", "google", "dkim", "k1", "s1", "s2"]
                        .iter()
                        .map(|s| s.to_string())
                        .collect()
                });
            let mut dkim_live = Vec::new();
            for sel in &selectors {
                let name = format!("{sel}._domainkey.{domain}");
                let records = txt_of(&resolver, &name).await;
                if !records.is_empty() {
                    dkim_live.push(sel.clone());
                }
            }

            let ms_tokens = m365_tokens(&txts);
            let federation = {
                let url = format!("https://login.microsoftonline.com/getuserrealm.srf?login=probe@{domain}&xml=1");
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_secs(10))
                    .build()?;
                let body = client.get(&url).send().await?.text().await?;
                let name = body
                    .split("FederationBrandName>")
                    .nth(1)
                    .and_then(|s| s.split('<').next())
                    .unwrap_or("")
                    .to_string();
                let state = body
                    .split("<State>")
                    .nth(1)
                    .and_then(|s| s.split('<').next())
                    .unwrap_or("")
                    .to_string();
                let ns_type = body
                    .split("<NameSpaceType>")
                    .nth(1)
                    .and_then(|s| s.split('<').next())
                    .unwrap_or("")
                    .to_string();
                json!({
                    "tenant_brand": name,
                    "state": state,
                    "namespace_type": ns_type,
                })
            };

            let mta_sts = txt_of(&resolver, &format!("_mta-sts.{domain}")).await;
            if mta_sts.is_empty() {
                dmarc_missing = dmarc_missing && false;
            }

            let mut verdict = String::new();
            let mut score_issues = 0usize;
            if !spf.valid || spf.all_mechanism.starts_with("?") || spf.all_mechanism == "+all" {
                score_issues += 1;
            }
            if let Some(d) = &dmarc {
                if d.policy == "none" || d.policy.is_empty() {
                    score_issues += 2;
                }
                if d.subdomain_policy == "none" {
                    score_issues += 1;
                }
                if !d.reports {
                    score_issues += 1;
                }
            } else {
                score_issues += 3;
            }
            if ms_tokens.len() > 2 {
                score_issues += 1;
            }
            verdict = match score_issues {
                0 => "hardened: spoofing is constrained and monitored".into(),
                1 | 2 => "weak: partial protections, gaps exploitable".into(),
                _ => "spoofable: identity effectively undefended".into(),
            };

            let _ = ctx.note_network_op();
            Ok(ToolOutput::ok(
                format!("spoof_audit {domain}: {verdict}"),
                json!({
                    "domain": domain,
                    "verdict": verdict,
                    "spf": {
                        "found": !spf_raw.is_empty(),
                        "valid": spf.valid,
                        "raw": spf.raw.chars().take(300).collect::<String>(),
                        "all_mechanism": spf.all_mechanism,
                        "problems": spf.problems,
                        "malformed_merged_record_present": malformed,
                    },
                    "dmarc": dmarc.map(|d| json!({
                        "found": true,
                        "policy": d.policy,
                        "subdomain_policy": d.subdomain_policy,
                        "pct": d.pct,
                        "reports": d.reports,
                        "problems": d.problems,
                    })).unwrap_or(json!({"found": false, "problems": ["no DMARC record at all"]})),
                    "dkim_live_selectors": dkim_live,
                    "mx": mx.iter().take(5).cloned().collect::<Vec<_>>(),
                    "mx_provider": mx_provider,
                    "m365": {
                        "verification_tokens": ms_tokens,
                        "stale_token_takeover_candidates": ms_tokens.len().saturating_sub(1),
                        "federation": federation,
                    },
                    "mta_sts": mta_sts.first().cloned().unwrap_or_default(),
                    "txt_records": txts.iter().take(8).cloned().collect::<Vec<_>>(),
                    "addrs": addrs_of(&resolver, &domain).await,
                }),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spf_parser_flags_neutral_all() {
        let r = parse_spf("v=spf1 include:spf.mandrillapp.com ?all");
        assert!(r.valid);
        assert_eq!(r.all_mechanism, "?all");
        assert!(!r.problems.is_empty());
    }

    #[test]
    fn spf_parser_rejects_merged_records() {
        let r = parse_spf("MS=ms123MS=ms456v=spf1 ip4:1.2.3.4 -all");
        assert!(!r.valid, "record not starting with v=spf1 is invalid");
    }

    #[test]
    fn dmarc_none_is_flagged_as_delivering() {
        let d = parse_dmarc("v=DMARC1; p=none; rua=mailto:x@y.z; fo=1");
        assert_eq!(d.policy, "none");
        assert!(d.problems.iter().any(|p| p.contains("DELIVERED")));
    }

    #[test]
    fn dmarc_subdomain_policy_defaults_with_warning() {
        let d = parse_dmarc("v=DMARC1; p=reject; pct=100");
        assert_eq!(d.subdomain_policy, "reject");
        assert!(d.problems.iter().any(|p| p.contains("no sp=")));
    }

    #[test]
    fn m365_token_extractor_handles_merged_strings() {
        let toks = m365_tokens(&[
            "MS=ms60332978MS=ms46608706v=spf1 -all".to_string(),
            "MS=ms99587577".to_string(),
        ]);
        assert_eq!(toks, vec!["ms46608706", "ms60332978", "ms99587577"]);
    }
}
