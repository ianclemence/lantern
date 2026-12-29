

pub const LIMITATION_MARKERS: &[&str] = &[
    "scope gate",
    "outside of declared scope",
    "out of scope",
    "could not",
    "cannot",
    "can't",
    "not testable",
    "not tested",
    "no conclusion",
    "not captured",
    "unable to",
    "blocked by",
    "not run",
    "not performed",
    "limitation",
    "inconclusive",
    "not possible",
    "no evidence",
];

pub const KEYWORD_CLASSES: &[(&str, &str)] = &[
    ("sql injection", "SQL injection"),
    ("sqli", "SQL injection"),
    ("remote code execution", "remote code execution"),
    ("rce", "remote code execution"),
    ("authentication bypass", "authentication bypass"),
    ("auth bypass", "authentication bypass"),
    ("auth-bypass", "authentication bypass"),
    ("idor", "IDOR / broken object-level authorization"),
    ("smtp", "SMTP STARTTLS and relay behavior"),
    ("postgres", "PostgreSQL exposure and authentication"),
    ("subdomain", "subdomain enumeration"),
    ("all ports", "full TCP 1-65535 port scan"),
    ("full port", "full TCP 1-65535 port scan"),
    ("tls", "TLS version and cipher negotiation"),
    ("django", "Django debug/configuration disclosure"),
];

pub const EVENT_LIMITATION_MARKERS: &[&str] = &[
    "error sending request",
    "timed out",
    "timeout",
    "connection refused",
    "connection reset",
    "connection closed",
    "could not resolve",
    "dns",
    "no route",
    "network is unreachable",
    "certificate",
    "tls",
    "handshake",
    "host seems down",
    "no protocols available",
    "resolver",
    "no dig",
    "no host",
    "smtp block",
    "isp smtp",
];

pub const EVENT_ENGINE_MARKERS: &[&str] = &[
    "not installed",
    "missing",
    "unknown tool",
    "provider",
    "api key",
    "panicked",
    "internal error",
    "exit code",
    "exit some(",
    "failed to run",
];

pub fn limitation_markers() -> &'static [&'static str] {
    LIMITATION_MARKERS
}

pub fn is_limitation(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    limitation_markers()
        .iter()
        .any(|marker| lower.contains(marker))
}

pub fn expected_target_failure(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    [
        "error sending request",
        "timed out",
        "connection refused",
        "connection reset",
        "no route to host",
        "failed to lookup",
        "dns error",
        "tls handshake",
        "unexpected eof",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub fn goal_class(goal: &str) -> &'static str {
    let g = goal.to_ascii_lowercase();
    let has = |terms: &[&str]| terms.iter().any(|t| g.contains(t));
    if has(&[
        "port",
        "ports",
        "tcp",
        "open port",
        "port scan",
        "listening",
        "service",
    ]) {
        "inventory"
    } else if has(&["tls", "certificate", "cipher", "protocol", "ssl", "https"]) {
        "tls"
    } else if has(&["header", "cookie", "hsts", "csp", "referrer", "permissions"]) {
        "headers"
    } else if has(&[
        "authentication",
        "authorization",
        "login",
        "idor",
        "oauth",
        "saml",
        "mfa",
        "bypass",
        "credential",
    ]) {
        "auth"
    } else if has(&[
        "file",
        "backup",
        "config",
        "env",
        ".git",
        "sensitive",
        "traversal",
    ]) {
        "files"
    } else if has(&["subdomain", "takeover", "dns", "cname", "zone transfer"]) {
        "dns"
    } else if has(&["inject", "sqli", "xss", "ssrf", "template", "deserial"]) {
        "injection"
    } else if has(&["version", "cve", "outdated", "patch"]) {
        "versions"
    } else if has(&["redirect", "catch-all", "location"]) {
        "redirect"
    } else {
        "all"
    }
}

pub fn positive_score(goal: &str, fact: &str) -> usize {
    let goal = goal.to_ascii_lowercase();
    let fact = fact.to_ascii_lowercase();
    let words = |text: &str| -> std::collections::HashSet<String> {
        text.split(|c: char| !c.is_alphanumeric())
            .filter(|word| word.len() >= 4)
            .map(str::to_string)
            .collect()
    };
    let overlap = words(&goal).intersection(&words(&fact)).count();
    let class = goal_class(&goal);

    if class == "all" && overlap < 2 {
        return 0;
    }
    let groups: &[(&str, &[&str], &[&str])] = &[
        (
            "tls",
            &["tls", "certificate", "cipher", "protocol", "https", "ssl"],
            &[
                "tls",
                "cert",
                "cipher",
                "protocol",
                "ssl",
                "sectigo",
                "handshake",
            ],
        ),
        (
            "headers",
            &[
                "header",
                "cookie",
                "hsts",
                "csp",
                "x-frame",
                "x-content",
                "referrer",
                "permissions",
                "samesite",
                "httponly",
            ],
            &[
                "header",
                "cookie",
                "hsts",
                "csp",
                "x-frame",
                "x-content",
                "referrer",
                "permissions",
                "samesite",
                "httponly",
                "secure",
            ],
        ),
        (
            "redirect",
            &[
                "redirect",
                "catch-all",
                "catchall",
                "location",
                "destination",
            ],
            &[
                "redirect",
                "catch-all",
                "catchall",
                "location",
                "final_url",
                "301",
                "302",
            ],
        ),
        (
            "dns",
            &["subdomain", "host", "attack surface", "asset", "surface"],
            &[
                "subdomain",
                "hostname",
                "host",
                "asset",
                "crt.sh",
                "certificate transparency",
                "dns",
            ],
        ),
        (
            "auth",
            &[
                "authentication",
                "authorization",
                "login",
                "credential",
                "password",
                "rate limit",
                "unauth",
                "oauth",
                "saml",
                "mfa",
                "idor",
                "bypass",
            ],
            &[
                "login",
                "authenticat",
                "authoriz",
                "unauth",
                "credential",
                "password",
                "rate limit",
                "401",
                "403",
                "session",
                "oauth",
                "saml",
                "mfa",
                "idor",
                "bypass",
                "cookie",
                "token",
            ],
        ),
        (
            "dns",
            &["dns", "dmarc", "dnssec", "spf", "cname", "nameserver"],
            &[
                "dns",
                "dmarc",
                "dnssec",
                "spf",
                "cname",
                "nameserver",
                "mx",
                "soa",
            ],
        ),
        (
            "files",
            &["file", "backup", "traversal", "sensitive", "config", "env"],
            &[
                "file",
                "backup",
                "traversal",
                "env",
                ".git",
                "config",
                "403",
                "404",
                "disclosure",
            ],
        ),
        (
            "inventory",
            &[
                "port",
                "ports",
                "tcp",
                "open",
                "scan",
                "service",
                "listening",
            ],
            &[
                "port",
                "scan",
                "tcp",
                "open",
                "closed",
                "filtered",
                "listening",
                "connect",
            ],
        ),
        (
            "injection",
            &["inject", "sqli", "xss", "ssrf", "template", "traversal"],
            &[
                "sql",
                "inject",
                "xss",
                "ssrf",
                "traversal",
                "template",
                "payload",
                "quote",
                "boolean",
                "canary",
            ],
        ),
        (
            "versions",
            &["version", "cve", "outdated", "patch"],
            &[
                "version", "cve", "outdated", "patch", "banner", "apache", "php",
            ],
        ),
    ];
    let mut best = 0usize;
    for (group_class, goal_terms, fact_terms) in groups {

        if class != "all" && *group_class != class {
            continue;
        }
        if goal_terms.iter().any(|term| goal.contains(term)) {
            let score = fact_terms
                .iter()
                .filter(|term| fact.contains(**term))
                .count();
            best = best.max(score);
        }
    }

    best.max(overlap)
}

pub fn proof_score(goal: &str, fact: &str) -> Option<usize> {
    if is_limitation(fact) {
        return None;
    }
    let score = positive_score(goal, fact);
    (score >= 2).then_some(score)
}

pub fn finding_class(title: &str, description: &str) -> Option<&'static str> {
    let text = format!("{title} {description}").to_ascii_lowercase();
    let has = |needle: &str| text.contains(needle);
    if has("x-content-type-options")
        || has("referrer-policy")
        || has("permissions-policy")
        || has("security headers")
    {
        Some("missing-security-headers")
    } else if (has("asp.net") || has("aspnet"))
        && (has("stack trace")
            || has("customerrors")
            || has("verbose")
            || has("error page")
            || has("framework version"))
    {
        Some("verbose-aspnet-error")
    } else if has("hsts") || has("strict-transport-security") {
        Some("missing-hsts")
    } else if has("dmarc") {
        Some("dmarc-policy")
    } else if has("django")
        && (has("debug") || has("traceback") || has("disallowedhost") || has("settings"))
    {
        Some("django-debug-disclosure")
    } else if (has("postgres") || has("postgresql") || has("5432"))
        && (has("expos") || has("reachable") || has("internet") || has("public") || has("auth"))
    {
        Some("public-database")
    } else if has("source map") || has(".map") {
        Some("exposed-source-map")
    } else if has("directory listing") || has("index of /") {
        Some("directory-listing")
    } else if (has("admin") || has("dashboard"))
        && (has("expos") || has("public") || has("unauthenticated"))
    {
        Some("exposed-admin")
    } else if (has("cookie") || has("samesite") || has("httponly"))
        && (has("samesite") || has("httponly") || has("missing"))
    {
        Some("insecure-cookie")
    } else if (has("certificate") || has("chain"))
        && (has("incomplete") || has("untrusted") || has("does not validate") || has("invalid"))
    {
        Some("tls-chain-invalid")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{classify_event, EventClass};
    use proptest::prelude::*;

    const NIDA_TLS_GOAL: &str =
        "Is TLS correctly configured with a valid certificate and strong protocol?";
    const SECTIGO_CERT_FACT: &str =
        "nida.go.tz:443 presents a valid Sectigo certificate that matches the hostname";
    const NIDA_SCOPE_FACT: &str = "Scope gate rejects all subdomains while the apex succeeds";
    const ACBBANK_PORT_GOAL: &str = "Which hosts exist and which ports/protocols are open on each?";
    const ACBBANK_PORT_FACT: &str =
        "TCP connect scan of host: only 25/tcp, 80/tcp and 443/tcp open; 3306 closed";
    const ACBBANK_TLS_FACT: &str =
        "TLS certificate on host:443 does not cover the apex; protocol TLSv1.2";
    const ACBBANK_HEADER_TITLE: &str = "Missing HTTP security headers";
    const ACBBANK_HEADER_DESC: &str =
        "Referrer-Policy and Permissions-Policy missing; X-Content-Type-Options missing";

    #[test]
    fn limitation_markers_table_covers_the_engagement_vocabulary() {
        assert_eq!(limitation_markers(), LIMITATION_MARKERS);
        assert!(limitation_markers().iter().all(|m| m.is_ascii()));
        for marker in limitation_markers() {
            assert!(is_limitation(marker), "{marker}");
        }
        assert!(is_limitation(NIDA_SCOPE_FACT), "{NIDA_SCOPE_FACT}");
        assert!(!is_limitation(SECTIGO_CERT_FACT), "{SECTIGO_CERT_FACT}");
    }

    #[test]
    fn expected_target_failure_table_covers_reachability_vocabulary() {
        for message in [
            "http_probe: request failed: error sending request for url",
            "tls_inspect: connect to host:443 timed out",
            "port_scan: connection refused",
        ] {
            assert!(expected_target_failure(message), "{message}");
        }
        assert!(!expected_target_failure("missing required field `host`"));
        assert!(!expected_target_failure("tool panicked"));
        for needle in [
            "no route to host",
            "failed to lookup",
            "dns error",
            "tls handshake",
            "unexpected eof",
        ] {
            assert!(expected_target_failure(needle), "{needle}");
        }
    }

    #[test]
    fn goal_class_separates_tls_auth_files_and_injection() {
        assert_eq!(goal_class("Which TLS versions are accepted?"), "tls");
        assert_eq!(goal_class("Can authentication be bypassed?"), "auth");
        assert_eq!(goal_class("Are .git/config or .env exposed?"), "files");
        assert_eq!(goal_class("Are there SQLi or XSS flaws?"), "injection");
        assert_eq!(goal_class("Which ports are open?"), "inventory");
        assert_eq!(goal_class(NIDA_TLS_GOAL), "tls");
        assert_eq!(goal_class(ACBBANK_PORT_GOAL), "inventory");
    }

    #[test]
    fn port_goal_is_not_proven_by_a_tls_fact() {
        assert_eq!(
            proof_score(ACBBANK_PORT_GOAL, ACBBANK_TLS_FACT),
            None,
            "a TLS fact cannot prove a port goal"
        );
        assert!(proof_score(ACBBANK_PORT_GOAL, ACBBANK_PORT_FACT).is_some());
    }

    #[test]
    fn positive_score_groups_recognize_engagement_facts() {
        assert!(positive_score(NIDA_TLS_GOAL, SECTIGO_CERT_FACT) >= 2);
        assert!(proof_score(NIDA_TLS_GOAL, SECTIGO_CERT_FACT).is_some());
        assert_eq!(proof_score(NIDA_TLS_GOAL, NIDA_SCOPE_FACT), None);
    }

    #[test]
    fn finding_titles_collapse_to_one_issue_class() {
        for (title, description) in [
            (
                "Missing HTTP security headers",
                "X-Content-Type-Options, Referrer-Policy",
            ),
            (
                "Missing security response headers",
                "missing X-Content-Type-Options and Permissions-Policy",
            ),
            (
                "services root response headers",
                "Referrer-Policy is absent",
            ),
        ] {
            assert_eq!(
                finding_class(title, description),
                Some("missing-security-headers"),
                "{title}"
            );
        }
        assert_eq!(
            finding_class(
                "Verbose ASP.NET error page",
                "customErrors mode Off with full stack trace"
            ),
            Some("verbose-aspnet-error")
        );
        assert_eq!(
            finding_class(
                "Django DEBUG=True technical error page",
                "DisallowedHost at / with settings and traceback"
            ),
            Some("django-debug-disclosure")
        );
        assert_eq!(
            finding_class(
                "PostgreSQL exposed to the internet",
                "port 5432 reachable, SCRAM auth"
            ),
            Some("public-database")
        );
        assert_eq!(
            finding_class(
                "TLS certificate chain incomplete",
                "issuer certificate not sent; chain does not validate"
            ),
            Some("tls-chain-invalid")
        );
        assert_eq!(
            finding_class(ACBBANK_HEADER_TITLE, ACBBANK_HEADER_DESC),
            Some("missing-security-headers")
        );
        assert_eq!(
            finding_class("Cookie missing SameSite", "session cookie"),
            Some("insecure-cookie")
        );
        assert_eq!(finding_class("An open port", "nothing else"), None);
    }

    #[test]
    fn keyword_classes_table_holds_the_directive_vocabulary() {
        assert_eq!(KEYWORD_CLASSES.len(), 15);
        assert!(KEYWORD_CLASSES.contains(&("sqli", "SQL injection")));
        assert!(KEYWORD_CLASSES.contains(&("smtp", "SMTP STARTTLS and relay behavior")));
        assert!(KEYWORD_CLASSES.contains(&("django", "Django debug/configuration disclosure")));
        for (needle, label) in KEYWORD_CLASSES {
            assert!(!label.is_empty(), "{needle}");
            assert!(!needle.is_empty(), "{label}");
        }
    }

    #[test]
    fn event_marker_tables_classify_every_entry() {
        for marker in EVENT_LIMITATION_MARKERS {
            assert_eq!(
                classify_event("warn", marker),
                Some(EventClass::Limitation),
                "{marker}"
            );
        }
        for marker in EVENT_ENGINE_MARKERS {
            assert_eq!(
                classify_event("error", marker),
                Some(EventClass::EngineWarning),
                "{marker}"
            );
        }
    }

    #[test]
    fn classifies_limitations_separately_from_engine_warnings() {
        assert_eq!(
            classify_event(
                "warn",
                "http_request: request to https://x/ failed: error sending request"
            ),
            Some(EventClass::Limitation)
        );
        assert_eq!(
            classify_event("warn", "connect to host:5432 timed out"),
            Some(EventClass::Limitation)
        );
        assert_eq!(
            classify_event(
                "warn",
                "testssl.sh aborted: no dig/host/drill/nslookup present"
            ),
            Some(EventClass::Limitation)
        );
        assert_eq!(
            classify_event("error", "provider api key missing"),
            Some(EventClass::EngineWarning)
        );
        assert_eq!(classify_event("info", "anything"), None);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn a_limitation_never_scores_as_proof(
            goal in ".{0,300}",
            fact in ".{0,300}",
        ) {
            if let Some(score) = proof_score(&goal, &fact) {
                prop_assert!(score >= 2, "accepted a weak fact: {score}");
                prop_assert!(!is_limitation(&fact), "accepted a limitation: {fact:?}");
            }
            if is_limitation(&fact) {
                prop_assert_eq!(proof_score(&goal, &fact), None);
            }
        }
    }
}
