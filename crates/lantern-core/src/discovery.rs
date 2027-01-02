use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub const COMMON_LABELS: &[&str] = &[
    "www", "api", "app", "portal", "online", "web", "mobile", "m", "admin", "login", "auth",
    "sso", "account", "accounts", "user", "users", "client", "clients", "customer", "customers",
    "trade", "trading", "onlinetrading", "stock", "stocks", "broker", "brokers", "invest",
    "investor", "investors", "market", "markets", "data", "reports", "report", "docs", "forms",
    "pdfs", "download", "downloads", "static", "assets", "cdn", "media", "files", "backup",
    "backups", "db", "database", "sql", "mysql", "postgres", "pgsql", "redis", "mongo", "mongodb",
    "mail", "webmail", "email", "smtp", "imap", "pop", "mx", "autodiscover", "cpanel", "whm",
    "webdisk", "cpcalendars", "cpcontacts", "webmail", "ns1", "ns2", "vpn", "remote", "git",
    "gitlab", "github", "jira", "confluence", "status", "monitor", "monitoring", "grafana",
    "kibana", "elastic", "docker", "registry", "ci", "dev", "test", "staging", "stage", "uat",
    "prod", "production", "demo", "sandbox", "beta", "old", "new", "legacy", "internal", "intranet",
    "hr", "careers", "jobs", "support", "help", "helpdesk", "ticket", "tickets", "crm", "erp",
    "payment", "payments", "pay", "checkout", "billing", "invoice", "invoices", "wallet",
    "wallets", "cashier", "fund", "funds", "timiza", "commodities", "webinar", "events",
    "blog", "news", "cms", "wordpress", "wp", "shop", "store", "dashboard", "panel", "control",
    "manage", "management", "ops", "monitor", "telemetry", "stats", "analytics", "search",
    "solomon", "zan", "zansec", "kadoo", "wasafi", "bet", "sports", "sportsbook", "casino",
];

pub const COMMON_SUFFIXES: &[&str] = &[
    "api", "app", "web", "admin", "portal", "dev", "test", "staging", "prod", "beta", "old", "new",
    "internal", "mail", "cdn", "static", "assets", "db", "database", "auth", "login", "sso",
    "mobile", "online", "trading", "reports", "docs", "forms", "careers", "support", "status",
    "monitoring", "backup", "files", "download", "downloads", "payments", "checkout", "crm",
    "dashboard", "panel", "vpn", "git", "sandbox", "uat", "hr", "market", "data",
];

pub fn normalize_name(name: &str) -> String {
    name.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase()
}

pub fn candidate_names(domain: &str, existing: &[String]) -> Vec<String> {
    let domain = normalize_name(domain);
    let mut names: BTreeSet<String> = BTreeSet::new();
    for name in existing {
        let n = normalize_name(name);
        if n == domain || n.ends_with(&format!(".{domain}")) {
            names.insert(n);
        }
    }
    for label in COMMON_LABELS {
        names.insert(format!("{label}.{domain}"));
    }
    let prefixes: Vec<String> = names
        .iter()
        .filter_map(|n| {
            if n == &domain {
                None
            } else {
                n.strip_suffix(&format!(".{domain}"))
                    .map(|s| s.replace('.', "-"))
            }
        })
        .collect();
    for label in &prefixes {
        for suffix in COMMON_SUFFIXES {
            names.insert(format!("{label}-{suffix}.{domain}"));
            names.insert(format!("{suffix}-{label}.{domain}"));
            names.insert(format!("{label}.{domain}"));
        }
    }
    for a in &prefixes {
        for b in &prefixes {
            if a != b {
                names.insert(format!("{a}-{b}.{domain}"));
            }
        }
    }
    for label in ["www", "api", "app", "portal", "admin", "mail", "webmail"] {
        for prefix in &prefixes {
            if prefix != label {
                names.insert(format!("{label}.{prefix}.{domain}"));
            }
        }
    }
    names.into_iter().collect()
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

pub fn private_ips_in_text(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        if token.matches('.').count() == 3 {
            if let Ok(ip) = token.parse::<IpAddr>() {
                if is_private_ip(ip) && !out.iter().any(|s| s == token) {
                    out.push(token.to_string());
                }
            }
        }
    }
    out
}

pub fn group_by_ip(entries: &[(String, Vec<IpAddr>)]) -> BTreeMap<String, Vec<String>> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, ips) in entries {
        for ip in ips {
            groups
                .entry(ip.to_string())
                .or_default()
                .push(name.clone());
        }
    }
    for names in groups.values_mut() {
        names.sort();
        names.dedup();
    }
    groups
}

pub fn wildcard_ips(entries: &[(String, Vec<IpAddr>)], domain: &str) -> Vec<IpAddr> {
    let probe = format!("lantern-wildcard-{}.{}", std::process::id(), domain);
    entries
        .iter()
        .find(|(name, _)| name == &probe)
        .map(|(_, ips)| ips.clone())
        .unwrap_or_default()
}

pub fn rank_ct_names(names: &[String], resolved: &[String], now_epoch: i64) -> Vec<(String, i64)> {
    let resolved_set: BTreeSet<&str> = resolved.iter().map(|s| s.as_str()).collect();
    let mut out: Vec<(String, i64)> = names
        .iter()
        .map(|name| {
            let mut score = 0i64;
            if resolved_set.contains(name.as_str()) {
                score += 100;
            }
            let lower = name.to_ascii_lowercase();
            for bonus in [
                "api", "app", "portal", "admin", "auth", "login", "www", "mail", "web", "trade",
                "online", "pay", "db", "staging", "dev",
            ] {
                if lower.contains(bonus) {
                    score += 5;
                }
            }
            if lower.contains("old") || lower.contains("legacy") || lower.contains("test") {
                score -= 5;
            }
            let _ = now_epoch;
            (name.clone(), score)
        })
        .collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_include_bruteforce_and_permutations() {
        let names = candidate_names("example.com", &["app.example.com".to_string()]);
        assert!(names.iter().any(|n| n == "api.example.com"));
        assert!(names.iter().any(|n| n == "app-dev.example.com"));
        assert!(names.iter().any(|n| n == "portal.app.example.com"));
        assert!(names.iter().any(|n| n == "www.example.com"));
    }

    #[test]
    fn detects_private_ip_and_groups_reverse_ip() {
        let ip: IpAddr = "10.30.3.37".parse().unwrap();
        assert!(is_private_ip(ip));
        assert_eq!(
            private_ips_in_text("host 10.30.3.37 and 8.8.8.8"),
            vec!["10.30.3.37".to_string()]
        );
        let groups = group_by_ip(&[
            ("a.example.com".into(), vec![ip]),
            ("b.example.com".into(), vec![ip]),
        ]);
        assert_eq!(groups["10.30.3.37"].len(), 2);
    }

    #[test]
    fn ranks_resolved_and_api_names_first() {
        let ranked = rank_ct_names(
            &["old.example.com".into(), "api.example.com".into(), "x.example.com".into()],
            &["x.example.com".into()],
            0,
        );
        assert_eq!(ranked[0].0, "x.example.com");
        assert!(ranked.iter().position(|(n, _)| n == "old.example.com").unwrap() > 0);
    }
}
