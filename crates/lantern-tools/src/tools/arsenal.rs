

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde::Deserialize;
use serde_json::json;
use std::sync::OnceLock;

#[derive(Debug, Clone, Deserialize)]
pub struct ArsenalEntry {
    pub name: String,
    pub category: String,
    pub url: String,
    pub tier: String,
    pub route: String,
    #[serde(default)]
    pub lantern_tool: String,

    #[serde(default)]
    pub status: String,
}

static CATALOGUE: &str = include_str!("../../assets/arsenal_catalogue.json");

fn catalogue() -> &'static [ArsenalEntry] {
    static ENTRIES: OnceLock<Vec<ArsenalEntry>> = OnceLock::new();
    ENTRIES.get_or_init(|| {
        serde_json::from_str(CATALOGUE).expect("arsenal catalogue is valid JSON with 912 entries")
    })
}

pub fn filter_arsenal<'a>(
    entries: &'a [ArsenalEntry],
    query: Option<&str>,
    category: Option<&str>,
    tier: Option<&str>,
) -> Vec<&'a ArsenalEntry> {
    let q = query.map(|s| s.to_ascii_lowercase());
    let c = category.map(|s| s.to_ascii_lowercase());
    let t = tier.map(|s| s.to_ascii_lowercase());
    entries
        .iter()
        .filter(|e| {
            let name_url = format!("{} {}", e.name.to_ascii_lowercase(), e.url.to_ascii_lowercase());
            q.as_ref().is_none_or(|q| name_url.contains(q.as_str()))
        })
        .filter(|e| {
            c.as_ref()
                .is_none_or(|c| e.category.to_ascii_lowercase().contains(c.as_str()))
        })
        .filter(|e| {
            t.as_ref()
                .is_none_or(|t| e.tier.to_ascii_lowercase().starts_with(t.as_str()))
        })
        .collect()
}

pub fn next_step(e: &ArsenalEntry, restricted_path: &str) -> String {
    if e.status == "dead upstream" {
        return "dead upstream (repository 404): not runnable; do not call - record the \
                gap or use an alternative from the same category"
            .to_string();
    }
    if e.status == "unverified - operator-run" {
        return "unverified - operator-run: no verified CLI spec; do not invent a tool                 call; follow the category skill / operator procedure and import output"
            .to_string();
    }
    if e.lantern_tool == "catalogue_run" {
        let installed = crate::tools::catalogue_run::specs()
            .get(&e.name)
            .map(|s| crate::exec::binary_installed(&s.binary, restricted_path))
            .unwrap_or(false);
        let state = if installed {
            "binary installed on this host"
        } else {
            "binary NOT installed on this host; install via tool_install or route to the operator"
        };
        format!(
            "call `catalogue_run` with catalogue_tool=\"{}\" and the in-scope target \
             (verified spec; same scope/--offensive gates; {})",
            e.name,
            state
        )
    } else if !e.lantern_tool.is_empty() && !e.lantern_tool.contains('(') {
        format!(
            "call `{}` now (respect its scope/--offensive gates)",
            e.lantern_tool
        )
    } else if e.tier.contains("(implemented") {
        "implemented tool: call it directly through the registry".to_string()
    } else if e.tier.starts_with("T4") {
        "operator-run only: skill_load `arsenal-t4-operator-run`, run upstream \
         in an authorized lab, import output as evidence"
            .to_string()
    } else if e.tier.starts_with("T3") {
        "operator-run/library tool: follow its route (GUI/Windows/hardware/\
         library), import output as evidence"
            .to_string()
    } else if e.tier.starts_with("T2") {
        "native check not yet built: follow its route guidance; do not invent \
         a tool call"
            .to_string()
    } else {
        "adapter not yet built: load the category skill for the interim \
         operator procedure and import output; do not invent a tool call"
            .to_string()
    }
}

pub fn validate_tier(tier: Option<&str>) -> anyhow::Result<()> {
    match tier {
        None => Ok(()),
        Some(t) => {
            let lower = t.to_ascii_lowercase();
            if ["t0", "t1", "t2", "t3", "t4"].contains(&lower.as_str()) {
                Ok(())
            } else {
                anyhow::bail!(
                    "invalid tier `{t}`: use exactly one of T0 (already covered), \
                     T1 (host adapter), T2 (native), T3 (skill/operator-run), \
                     T4 (arsenal) - or omit tier to search all"
                )
            }
        }
    }
}

pub struct ArsenalLookup;

impl Tool for ArsenalLookup {
    fn name(&self) -> &'static str {
        "arsenal_lookup"
    }

    fn description(&self) -> &'static str {
        "Find the right tool for a capability in the built-in 912-tool arsenal \
         catalogue. Use when the tool you need is not already in your schema \
         list, or to check whether a named tool is implemented. Do NOT use \
         this to execute anything: call the returned lantern_tool instead, \
         and do not use it when that tool is already in your schemas (call it \
         directly). response_format=concise (default) returns name, tier and \
         next step only; detailed adds category, route and GitHub URL."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "substring of tool name or GitHub URL, e.g. \"subfinder\""},
                "category": {"type": "string", "description": "substring of a category name, e.g. \"Wireless\", \"Forensics\", \"Cloud\""},
                "tier": {"type": "string", "description": "exactly one of T0, T1, T2, T3, T4"},
                "status": {"type": "string", "description": "filter by honest status, e.g. \"implemented\", \"unverified\", \"operator-run\", \"covered\""},
                "response_format": {"type": "string", "enum": ["concise", "detailed"], "description": "concise (default): name, tier, next step only. detailed: adds category, route, URL."},
                "limit": {"type": "integer", "description": "max results, 1-100, default 25"},
                "offset": {"type": "integer", "description": "paging offset, default 0"}
            }
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        _ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let query = super::opt_str_field(&input, "query");
            let category = super::opt_str_field(&input, "category");
            let tier = super::opt_str_field(&input, "tier");
            validate_tier(tier.as_deref())?;
            let detailed = match super::opt_str_field(&input, "response_format")
                .as_deref()
            {
                None | Some("concise") => false,
                Some("detailed") => true,
                Some(other) => anyhow::bail!(
                    "invalid response_format `{other}`: use `concise` (name/tier/next step) \
                     or `detailed` (adds category, route, URL)"
                ),
            };
            let status = super::opt_str_field(&input, "status");
            let limit = super::opt_u64(&input, "limit", 25).clamp(1, 100) as usize;
            let offset = super::opt_u64(&input, "offset", 0) as usize;

            let all = catalogue();
            let mut matched = filter_arsenal(all, query.as_deref(), category.as_deref(), tier.as_deref());
            if let Some(s) = &status {
                let s = s.to_ascii_lowercase();
                matched.retain(|e| e.status.to_ascii_lowercase().contains(&s));
            }
            let total = matched.len();
            let mut all_status = std::collections::BTreeMap::<String, usize>::new();
            for e in all {
                *all_status.entry(e.status.clone()).or_default() += 1;
            }
            let mut category_counts = std::collections::BTreeMap::<String, usize>::new();
            let mut tier_counts = std::collections::BTreeMap::<String, usize>::new();
            for e in &matched {
                *category_counts.entry(e.category.clone()).or_default() += 1;
                let tier_key = e.tier.chars().take(2).collect::<String>();
                *tier_counts.entry(tier_key).or_default() += 1;
            }
            let page: Vec<&ArsenalEntry> = matched.into_iter().skip(offset).take(limit).collect();

            let mut summary = format!(
                "arsenal_lookup: {total} match(es) in the {}", all.len()
            );
            if total == 0 {
                summary.push_str(" (try a shorter query or a tier like T1)");
            } else {
                summary.push_str(&format!(
                    ", showing {}-{}:",
                    offset + 1,
                    offset + page.len()
                ));
                for e in &page {
                    if detailed {
                        summary.push_str(&format!(
                            "\n- {} [{}] ({}) route: {} {} next: {}",
                            e.name,
                            e.category,
                            e.tier,
                            e.route,
                            if e.lantern_tool.is_empty() {
                                String::new()
                            } else {
                                format!("lantern_tool={}", e.lantern_tool)
                            },
                            next_step(e, "")
                        ));
                    } else {
                        summary.push_str(&format!(
                            "\n- {} ({}) next: {}",
                            e.name,
                            e.tier,
                            next_step(e, "")
                        ));
                    }
                }
            }

            Ok(ToolOutput::ok(
                summary,
                json!({
                    "catalogue_size": all.len(),
                    "matches": total,
                    "offset": offset,
                    "returned": page.len(),
                    "category_counts": category_counts,
                    "tier_counts": tier_counts,
                    "status_counts": all_status,
                    "response_format": if detailed { "detailed" } else { "concise" },
                    "tools": page.iter().map(|e| {
                        if detailed {
                            json!({
                                "name": e.name,
                                "category": e.category,
                                "url": e.url,
                                "tier": e.tier,
                                "route": e.route,
                                "lantern_tool": e.lantern_tool,
                                "status": e.status,
                                "next_step": next_step(e, ""),
                            })
                        } else {
                            json!({
                                "name": e.name,
                                "tier": e.tier,
                                "status": e.status,
                                "lantern_tool": e.lantern_tool,
                                "next_step": next_step(e, ""),
                            })
                        }
                    }).collect::<Vec<_>>(),
                }),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_is_complete_and_deduplicated() {
        let all = catalogue();
        assert_eq!(all.len(), 912);
        let mut urls: Vec<String> = all.iter().map(|e| e.url.to_ascii_lowercase()).collect();
        urls.sort();
        urls.dedup();
        assert_eq!(urls.len(), 912, "catalogue URLs must be unique");
    }

    #[test]
    fn filters_match_the_published_category_counts() {
        let all = catalogue();
        let wireless = filter_arsenal(all, None, Some("Wireless"), None);
        assert_eq!(wireless.len(), 33);
        let web = filter_arsenal(all, None, Some("Web Application"), None);
        assert_eq!(web.len(), 106);
        let t4 = filter_arsenal(all, None, None, Some("T4"));
        assert_eq!(t4.len(), 58);
        let nikto = filter_arsenal(all, Some("nikto"), None, None);
        assert_eq!(nikto.len(), 1);
        assert_eq!(nikto[0].lantern_tool, "host_nikto");
        let subfinder = filter_arsenal(all, Some("subfinder"), None, None);
        assert_eq!(subfinder.len(), 1);
        assert_eq!(subfinder[0].lantern_tool, "host_subfinder");
        for (q, tool) in [
            ("dirsearch", "host_dirsearch"),
            ("wig", "host_wig"),
            ("yara", "host_yara"),
            ("parameth", "host_parameth"),
            ("gitleaks", "host_gitleaks"),
            ("commix", "host_commix"),
            ("jadx", "host_jadx"),
            ("bulk_extractor", "host_bulk_extractor"),
            ("volatility", "host_vol"),
            ("Photon", "host_photon"),
            ("githack", "host_githack"),
            ("waybackpack", "host_waybackpack"),
            ("truffleHog", "host_trufflehog"),
            ("knock", "host_knockpy"),
            ("GitTools", "host_gitdumper"),
            ("ssh-audit", "host_sshaudit"),
            ("dnstwist", "host_dnstwist"),
            ("smbmap", "host_smbmap"),
            ("crowbar", "host_crowbar"),
            ("tplmap", "host_tplmap"),
            ("patator", "host_patator"),
            ("droopescan", "host_droopescan"),
            ("drupwn", "host_drupwn"),
            ("XXEinjector", "xxe_probe"),
            ("habu", "host_habu"),
            ("checksec.sh", "host_checksec"),
            ("dvcs-ripper", "host_dvcsripper"),
            ("svn-extractor", "host_svnextractor"),
        ] {

            let hits: Vec<_> = filter_arsenal(all, Some(q), None, None)
                .into_iter()
                .filter(|e| e.name.eq_ignore_ascii_case(q))
                .collect();
            assert_eq!(hits.len(), 1, "{q}");
            assert_eq!(hits[0].lantern_tool, tool, "{q}");
            assert!(hits[0].tier.contains("(implemented)"), "{q} tier updated");
        }
    }

    #[test]
    fn status_classification_is_complete_and_honest() {
        
        let all = catalogue();
        let mut counts = std::collections::BTreeMap::<&str, usize>::new();
        for e in all {
            assert!(
                ["implemented", "covered by existing tool", "operator-run", "unverified - operator-run", "dead upstream"]
                    .contains(&e.status.as_str()),
                "{}: unexpected status `{}`",
                e.name,
                e.status
            );
            *counts.entry(e.status.as_str()).or_default() += 1;
        }
        assert_eq!(counts.values().sum::<usize>(), 912);
        
        for e in all.iter().filter(|e| e.status == "implemented") {
            assert!(!e.lantern_tool.is_empty(), "{}: implemented but no lantern_tool", e.name);
        }
        
        for e in all.iter().filter(|e| e.status == "unverified - operator-run") {
            assert!(e.lantern_tool.is_empty(), "{}: unverified but has a tool", e.name);
            assert!(next_step(e, "").contains("unverified - operator-run"), "{}", e.name);
        }
        
        for name in ["S3Scanner", "whichCDN", "linux-exploit-suggester"] {
            let e = all.iter().find(|e| e.name == name).unwrap();
            assert_eq!(e.status, "implemented", "{name}");
            assert_eq!(e.lantern_tool, "catalogue_run", "{name}");
            assert!(next_step(e, "").contains("catalogue_run"), "{name}");
        }
    }

    #[test]
    fn validate_tier_accepts_t0_to_t4_and_rejects_the_rest_actionably() {
        for ok in [None, Some("T0"), Some("t1"), Some("T4")] {
            assert!(validate_tier(ok).is_ok(), "{ok:?}");
        }
        for bad in ["T5", "all", "host", ""] {
            if bad.is_empty() {
                continue; 
            }
            let err = validate_tier(Some(bad)).unwrap_err().to_string();
            assert!(err.contains("invalid tier"), "{bad}: {err}");
            assert!(err.contains("T0"), "error must teach the valid set: {err}");
        }
    }

    #[test]
    fn next_step_routes_each_tier_correctly() {
        let all = catalogue();
        let by_name = |n: &str| {
            all.iter()
                .find(|e| e.name.eq_ignore_ascii_case(n))
                .unwrap_or_else(|| panic!("{n} in catalogue"))
        };
        
        assert!(next_step(by_name("nikto"), "").contains("host_nikto"));
        assert!(next_step(by_name("subfinder"), "").contains("host_subfinder"));
        
        let t4 = next_step(by_name("mimikatz"), "");
        assert!(t4.contains("arsenal-t4-operator-run"), "{t4}");
        assert!(t4.contains("operator-run only"), "{t4}");
        
        let t1 = all
            .iter()
            .find(|e| e.tier.starts_with("T1") && e.lantern_tool.is_empty())
            .expect("some T1 routes remain unimplemented");
        let step = next_step(t1, "");
        assert!(step.contains("do not invent"), "{step}");
    }

    #[test]
    fn catalogue_routes_report_whether_the_binary_exists_on_this_host() {
        let all = catalogue();
        let spec_routed: Vec<_> = all
            .iter()
            .filter(|e| e.lantern_tool == "catalogue_run")
            .collect();
        assert!(!spec_routed.is_empty());
        let with_installed_binary = spec_routed
            .iter()
            .any(|e| next_step(e, "$PATH").contains("binary installed on this host"))
            || spec_routed
                .iter()
                .any(|e| next_step(e, "/nonexistent").contains("NOT installed"));
        assert!(
            with_installed_binary,
            "next_step must distinguish installed from missing binaries"
        );
        for e in spec_routed.iter().take(20) {
            let step = next_step(e, "/nonexistent-path");
            assert!(
                step.contains("NOT installed"),
                "{}: {step}",
                e.name
            );
        }
    }
}
