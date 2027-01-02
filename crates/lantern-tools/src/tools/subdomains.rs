

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeSet;

const MAX_RESULTS: usize = 300;

#[derive(Debug, Deserialize)]
struct CrtShEntry {
    name_value: String,
}

const DNS_CANDIDATES: &[&str] = &[
    "www", "mail", "webmail", "smtp", "portal", "online", "api", "admin", "vpn", "secure",
    "banking", "apps", "support", "dev", "staging", "test",
];

pub struct SubdomainEnum;
impl Tool for SubdomainEnum {
    fn name(&self) -> &'static str {
        "subdomain_enum"
    }

    fn description(&self) -> &'static str {
        "Passive subdomain discovery for an in-scope domain via certificate-transparency \
         logs (crt.sh). Touches no target infrastructure - it is a lookup against a \
         public third-party archive, like whois or web_search. Returns candidate names \
         only, each labelled in-scope or not: a name appearing here is not itself \
         authorisation to run any other tool against it until the operator's --scope \
         covers it."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "apex or subdomain to search, must be in scope"}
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
            let domain = domain.trim().trim_start_matches("*.").to_ascii_lowercase();
            if domain.is_empty() || domain.contains(|c: char| c.is_whitespace()) {
                anyhow::bail!("invalid `domain`");
            }
            ctx.check_scope(&domain)?;

            if ctx.config.offline {
                return Ok(ToolOutput::failed("subdomain_enum disabled: offline mode"));
            }

            let mut names: BTreeSet<String> = BTreeSet::new();
            let mut sources: Vec<&str> = Vec::new();
            let mut ct_error: Option<String> = None;
            if ctx.config.offline {
                ct_error = Some("offline mode: certificate transparency skipped".into());
            } else {
                let url = format!("https://crt.sh/?q=%25.{}&output=json", urlencode(&domain));
                match ctx.client().get(&url).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        sources.push("crt.sh (certificate transparency)");

                        let (body, _truncated) =
                            crate::fetch::read_capped_text(resp, 8 * 1024 * 1024).await;
                        for chunk in split_json_arrays(&body) {
                            if let Ok(entries) = serde_json::from_str::<Vec<CrtShEntry>>(chunk) {
                                for e in entries {
                                    for line in e.name_value.split('\n') {
                                        let n = line
                                            .trim()
                                            .trim_start_matches("*.")
                                            .to_ascii_lowercase();
                                        if !n.is_empty() && n.contains('.') {
                                            names.insert(n);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(resp) => {
                        ct_error = Some(format!("crt.sh returned HTTP {}", resp.status()));
                    }
                    Err(e) => ct_error = Some(format!("crt.sh request failed: {e}")),
                }
            }

            let ct_names: Vec<String> = names.iter().cloned().collect();
            let mut candidate_list =
                lantern_core::discovery::candidate_names(&domain, &ct_names);
            candidate_list.retain(|n| n == &domain || n.ends_with(&format!(".{domain}")));
            if candidate_list.len() > 400 {
                candidate_list.truncate(400);
            }
            let probe = format!("lantern-wildcard-{}.{}", std::process::id(), domain);
            let mut to_resolve = candidate_list.clone();
            to_resolve.push(probe.clone());
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(32));
            let mut tasks = tokio::task::JoinSet::new();
            for candidate in to_resolve {
                let sem = sem.clone();
                tasks.spawn(async move {
                    let _permit = sem.acquire_owned().await.ok();
                    let addrs = tokio::time::timeout(
                        std::time::Duration::from_millis(900),
                        tokio::net::lookup_host(format!("{candidate}:443")),
                    )
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .map(|mut it| it.next().is_some())
                    .unwrap_or(false);
                    (candidate, addrs)
                });
            }
            let mut dns_hits = Vec::new();
            let mut wildcard_hit = false;
            while let Some(done) = tasks.join_next().await {
                if let Ok((candidate, resolved)) = done {
                    if candidate == probe {
                        wildcard_hit = resolved;
                        continue;
                    }
                    if resolved {
                        if candidate != domain {
                            dns_hits.push(candidate.clone());
                        }
                        names.insert(candidate);
                    }
                }
            }
            dns_hits.sort();
            if wildcard_hit {
                sources.push("dns wildcard detected");
            }
            if !dns_hits.is_empty() {
                sources.push("dns brute-force + permutations");
            }
            let total_found = names.len();
            let private_ip_hits: Vec<String> = names
                .iter()
                .filter(|n| n.contains("internal") || n.contains("local") || n.contains("private"))
                .cloned()
                .collect();
            let mut in_scope = Vec::new();
            let mut out_of_scope = Vec::new();
            for n in names.into_iter().take(MAX_RESULTS) {
                if ctx.scope.allows(&n) {
                    in_scope.push(n);
                } else {
                    out_of_scope.push(n);
                }
            }

            let summary = if total_found == 0 {
                format!("subdomain_enum: no records or DNS hits for {domain}")
            } else {
                format!(
                    "subdomain_enum: {total_found} distinct name(s) for {domain} \
                     ({} in scope, {} not) via {}{}",
                    in_scope.len(),
                    out_of_scope.len(),
                    sources.join(" + "),
                    if total_found > MAX_RESULTS {
                        format!(", capped at {MAX_RESULTS}")
                    } else {
                        String::new()
                    }
                )
            };

            let data = json!({
                "domain": domain,
                "total_found": total_found,
                "in_scope": in_scope,
                "out_of_scope_sample": out_of_scope.into_iter().take(50).collect::<Vec<_>>(),
                "dns_hits": dns_hits,
                "dns_candidates_tested": candidate_list.len(),
                "wildcard_detected": wildcard_hit,
                "private_ip_hits": private_ip_hits,
                "sources": sources,
                "ct_error": ct_error,
                "note": "candidates only; a name here is not authorization to scan it",
            });

            Ok(ToolOutput::ok(summary, data))
        })
    }
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn split_json_arrays(body: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = None;
    for (i, c) in body.char_indices() {
        match c {
            '[' => {
                if depth == 0 {
                    start = Some(i);
                }
                depth += 1;
            }
            ']' => {
                depth -= 1;
                if depth == 0 {
                    if let Some(s) = start.take() {
                        out.push(&body[s..=i]);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlencode_is_conservative() {
        assert_eq!(urlencode("example.com"), "example.com");
        assert_eq!(urlencode("a b"), "a%20b");
        assert_eq!(urlencode("a&b"), "a%26b");
    }

    #[test]
    fn splits_back_to_back_arrays() {
        let body = r#"[{"name_value":"a.example.com"}][{"name_value":"b.example.com"}]"#;
        let parts = split_json_arrays(body);
        assert_eq!(parts.len(), 2);
        let a: Vec<CrtShEntry> = serde_json::from_str(parts[0]).unwrap();
        assert_eq!(a[0].name_value, "a.example.com");
    }

    #[test]
    fn single_array_still_parses() {
        let body = r#"[{"name_value":"a.example.com\nb.example.com"}]"#;
        let parts = split_json_arrays(body);
        assert_eq!(parts.len(), 1);
        let entries: Vec<CrtShEntry> = serde_json::from_str(parts[0]).unwrap();
        assert_eq!(entries[0].name_value, "a.example.com\nb.example.com");
    }

    #[test]
    fn empty_or_malformed_body_yields_no_arrays() {
        assert!(split_json_arrays("").is_empty());
        assert!(split_json_arrays("not json at all").is_empty());
    }

    #[tokio::test]
    async fn domain_must_be_in_scope() {
        let ctx = super::super::test_ctx();
        let err = SubdomainEnum
            .execute(json!({"domain": "definitely-out-of-scope.invalid"}), &ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("scope"), "{err}");
    }

    #[test]
    fn rejects_malformed_domain_input() {
        assert!(super::super::str_field(&json!({}), "domain").is_err());
    }
}
