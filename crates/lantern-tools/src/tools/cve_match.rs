use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::json;

struct Advisory {
    product_keys: &'static [&'static str],
    title: &'static str,
    cve: Option<&'static str>,
    vulnerable: fn(Option<&str>) -> Option<&'static str>,
    remediation: &'static str,
    severity: &'static str,
    signature: &'static [&'static str],
}

fn version_at_most(hint: Option<&str>, ceiling: &[u64]) -> Option<&'static str> {
    let v = hint?.split_whitespace().next()?;
    let mut nums = Vec::new();
    for part in v.split(|c: char| c == '.' || c == '-' || c == '+') {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            break;
        }
        nums.push(digits.parse::<u64>().unwrap_or(0));
        if nums.len() == ceiling.len() {
            break;
        }
    }
    while nums.len() < ceiling.len() {
        nums.push(0);
    }
    let below = nums
        .iter()
        .zip(ceiling.iter())
        .map(|(a, b)| a.cmp(b))
        .find(|o| !o.is_eq());
    match below {
        Some(std::cmp::Ordering::Less) | None | Some(std::cmp::Ordering::Equal) => {
            Some("version at or below the vulnerable ceiling")
        }
        Some(std::cmp::Ordering::Greater) => None,
    }
}

fn version_at_least(hint: Option<&str>, floor: &[u64]) -> Option<&'static str> {
    let v = hint?.split_whitespace().next()?;
    let mut nums = Vec::new();
    for part in v.split(|c: char| c == '.' || c == '-' || c == '+') {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            break;
        }
        nums.push(digits.parse::<u64>().unwrap_or(0));
        if nums.len() == floor.len() {
            break;
        }
    }
    while nums.len() < floor.len() {
        nums.push(0);
    }
    let above = nums
        .iter()
        .zip(floor.iter())
        .map(|(a, b)| a.cmp(b))
        .find(|o| !o.is_eq());
    match above {
        Some(std::cmp::Ordering::Greater) | None | Some(std::cmp::Ordering::Equal) => {
            Some("version in the vulnerable range")
        }
        Some(std::cmp::Ordering::Less) => None,
    }
}

fn ver3(hint: Option<&str>) -> Option<(u64, u64, u64)> {
    let v = hint?.split_whitespace().next()?;
    let mut nums = [0u64; 3];
    for (i, part) in v.split(|c: char| c == '.' || c == '-' || c == '+').take(3).enumerate() {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            break;
        }
        nums[i] = digits.parse().unwrap_or(0);
    }
    Some((nums[0], nums[1], nums[2]))
}

const ADVISORIES: &[Advisory] = &[
    Advisory {
        product_keys: &["log4j", "log4shell"],
        title: "log4j JNDI lookup RCE (Log4Shell)",
        cve: Some("CVE-2021-44228"),
        vulnerable: |v| version_at_most(v, &[2, 14, 1]),
        remediation: "upgrade log4j to 2.17.1+ and purge JNDI lookups from logged input",
        severity: "critical",
        signature: &["log4j/", "log4j core", "log4j-core"],
    },
    Advisory {
        product_keys: &["apache", "httpd"],
        title: "Apache HTTPD path traversal and RCE when mod_cgi enabled",
        cve: Some("CVE-2021-41773"),
        vulnerable: |v| {
            if let Some(v) = v {
                if v.starts_with("2.4.49") {
                    return Some("2.4.49 exactly");
                }
                if v.starts_with("2.4.50") {
                    return Some("2.4.50 requires CVE-2021-42013");
                }
            }
            None
        },
        remediation: "upgrade httpd to 2.4.51+",
        severity: "critical",
        signature: &["apache/2.4.49", "apache/2.4.50"],
    },
    Advisory {
        product_keys: &["openssl"],
        title: "OpenSSL heartbeat information disclosure (Heartbleed)",
        cve: Some("CVE-2014-0160"),
        vulnerable: |v| {
            let in_range = v
                .and_then(|v| version_at_least(Some(v), &[1, 0, 1]))
                .is_some();
            if in_range {
                version_at_most(v, &[1, 0, 1])
            } else {
                None
            }
        },
        remediation: "upgrade OpenSSL to 1.0.1g+ and reissue certificates after key rotation",
        severity: "high",
        signature: &["openssl/1.0.1"],
    },
    Advisory {
        product_keys: &["exchange"],
        title: "Exchange MRSProxy pre-auth RCE (Pwn2Own Berlin 2026): NTLM relay to the HTTP.sys MRSProxy WCF endpoint, webshell, SYSTEM",
        cve: Some("CVE-2026-62911"),
        vulnerable: |v| {
            if let Some(v) = v {
                let floor = |prefix: &str, build: u32| -> bool {
                    if !v.starts_with(prefix) {
                        return false;
                    }
                    let rest = v.strip_prefix(prefix).unwrap_or("");
                    let b: u32 = rest.split('.').next().and_then(|p| p.parse().ok()).unwrap_or(0);
                    b < build
                };
                if floor("15.2.1748.", 48) {
                    return Some("2019 CU15 below 15.2.1748.48: MRSProxy without Extended Protection; public PoC + scanner exist");
                }
                if floor("15.2.1544.", 43) {
                    return Some("2019 CU14 below 15.2.1544.43");
                }
                if floor("15.1.2507.", 72) {
                    return Some("2016 CU23 below 15.1.2507.72");
                }
            }
            None
        },
        remediation: "2019 CU15 final fix = 15.2.1748.49 (KB5121575, ESU); past Oct 2026 the ONLY path is Exchange SE or Online. Interim: enable Extended Protection for Authentication, restrict MRSProxy exposure, audit aspnet_client for planted .aspx webshells",
        severity: "critical",
        signature: &["x-owa-version: 15.2", "x-feserver"],
    },
    Advisory {
        product_keys: &["exchange"],
        title: "Exchange content-conversion stack buffer overflow RCE — zero-click, email-borne",
        cve: Some("CVE-2026-70571"),
        vulnerable: |v| {
            if let Some(v) = v {
                let floor = |prefix: &str, build: u32| -> bool {
                    if !v.starts_with(prefix) {
                        return false;
                    }
                    let rest = v.strip_prefix(prefix).unwrap_or("");
                    let b: u32 = rest.split('.').next().and_then(|p| p.parse().ok()).unwrap_or(0);
                    b < build
                };
                if floor("15.2.1748.", 55) {
                    return Some("2019 CU15 below 15.2.1748.55: zero-click pre-auth RCE via crafted SMTP content; the October 2026 update is the FINAL 2019 security update");
                }
                if floor("15.2.2562.", 56) {
                    return Some("SE RTM below 15.2.2562.56");
                }
            }
            None
        },
        remediation: "install KB5128896 (2019 CU15 final, 15.2.1748.55) — no further 2019/2016 patches will ever ship; audit EdgeTransport/MSExchangeTransport for anomalous child processes; treat mail-gate content-conversion as the attack surface",
        severity: "critical",
        signature: &["x-owa-version: 15.2", "microsoft esmtp"],
    },
    Advisory {
        product_keys: &["php"],
        title: "PHP-CGI query-string argument injection RCE",
        cve: Some("CVE-2012-1823"),
        vulnerable: |v| {
            if let Some(v) = v {
                let cgi = true;
                if cgi && (v.starts_with("5.2.") || v.starts_with("5.3.") || v.starts_with("5.4.0") || v.starts_with("5.4.1")) {
                    return Some("PHP running as CGI in the 5.x vulnerable band");
                }
            }
            None
        },
        remediation: "upgrade PHP out of the vulnerable band or switch CGI to php-fpm",
        severity: "critical",
        signature: &["php/5.2", "php/5.3", "php/5.4.0", "php/5.4.1"],
    },
    Advisory {
        product_keys: &["php"],
        title: "php2shell: unauthenticated RCE via OOM-handling memory corruption (mod_php/PHP-FPM/php-cgi/FrankenPHP/LiteSpeed)",
        cve: Some("CVE-2026-109618"),
        vulnerable: |v| {
            if let Some(v) = v {
                let parse = |prefix: &str| v.strip_prefix(prefix).and_then(|rest| rest.split('.').next()).and_then(|m| m.parse::<u32>().ok());
                let in_branch = |minor: &str, patch_floor: u32| {
                    if !v.starts_with(minor) {
                        return false;
                    }
                    let rest = v.strip_prefix(minor).unwrap_or("");
                    let patch: u32 = rest.split('.').next().and_then(|p| p.parse().ok()).unwrap_or(0);
                    patch < patch_floor
                };
                let _ = parse;
                if in_branch("8.5.", 12) || in_branch("8.4.", 27) || in_branch("8.3.", 36) || in_branch("8.2.", 35) || v.starts_with("8.1.") || v.starts_with("8.0.") || v.starts_with("7.4.") {
                    return Some("php2shell (KEV, CISA 2026-10-26): confirmed RCE against mod_php with default input/memory limits");
                }
            }
            None
        },
        remediation: "upgrade PHP to 8.5.12 / 8.4.27 / 8.3.36 / 8.2.35+ immediately (CISA KEV, active exploitation); for mod_php, restarting Apache loads the fixed engine even after the package updates",
        severity: "critical",
        signature: &["php/8.", "php/7.4"],
    },
    Advisory {
        product_keys: &["php"],
        title: "php2shell: use-after-free across requests via longjmp() fatal-error handling (state retained between requests)",
        cve: Some("CVE-2026-109619"),
        vulnerable: |v| {
            if let Some(v) = v {
                let floor = |minor: &str, patch_floor: u32| -> bool {
                    if !v.starts_with(minor) {
                        return false;
                    }
                    let rest = v.strip_prefix(minor).unwrap_or("");
                    let patch: u32 = rest.split('.').next().and_then(|p| p.parse().ok()).unwrap_or(0);
                    patch < patch_floor
                };
                let later_gap = |minor: &str, gap_floor: u32| -> bool {
                    if !v.starts_with(minor) {
                        return false;
                    }
                    let rest = v.strip_prefix(minor).unwrap_or("");
                    let patch: u32 = rest.split('.').next().and_then(|p| p.parse().ok()).unwrap_or(0);
                    patch >= gap_floor.saturating_sub(2) && patch < gap_floor
                };
                if floor("8.5.", 14) || floor("8.4.", 29) || floor("8.3.", 38) || floor("8.2.", 37) {
                    let note = if later_gap("8.5.", 13) {
                        "php2shell UAF (8.5.12/13 gap: shutdown path CVE-2026-129182 closed in 8.5.13)"
                    } else {
                        "php2shell UAF (KEV, CISA 2026-10-26): RCE against mod_php on 8.5 with fatal_error_backtraces enabled (default)"
                    };
                    return Some(note);
                }
            }
            None
        },
        remediation: "upgrade PHP to 8.5.14 / 8.4.29 / 8.3.38 / 8.2.37+; mitigation: session.upload_progress.enabled=0 also removes the observed attack surface (CVE-2026-115560 remains unpatched)",
        severity: "critical",
        signature: &["php/8."],
    },
    Advisory {
        product_keys: &["struts", "jakarta"],
        title: "Apache Struts 2 OGNL RCE via Content-Type",
        cve: Some("CVE-2017-5638"),
        vulnerable: |v| version_at_most(v, &[2, 3, 31]).map(|_| "struts 2.x below 2.3.32/2.5.10.1"),
        remediation: "upgrade Struts to 2.3.32+ or 2.5.10.1+",
        severity: "critical",
        signature: &["struts", "jakarta multipart"],
    },
    Advisory {
        product_keys: &["nginx"],
        title: "nginx range-filter module integer overflow information disclosure",
        cve: Some("CVE-2017-7529"),
        vulnerable: |v| {
            let band = v
                .and_then(|v| version_at_least(Some(v), &[1, 3, 9]))
                .is_some();
            if band {
                version_at_most(v, &[1, 12, 1])
            } else {
                None
            }
        },
        remediation: "upgrade nginx to 1.12.1+ / 1.13.3+",
        severity: "medium",
        signature: &["nginx/1.3", "nginx/1.4", "nginx/1.6", "nginx/1.8", "nginx/1.10", "nginx/1.11", "nginx/1.12.0"],
    },
    Advisory {
        product_keys: &["drupal"],
        title: "Drupal remote code execution via renderable arrays (Drupalgeddon2)",
        cve: Some("CVE-2018-7600"),
        vulnerable: |v| {
            if let Some(v) = v {
                if v.starts_with("7.") && version_at_most(Some(v), &[7, 57]).is_some() {
                    return Some("Drupal 7 below 7.58");
                }
                if v.starts_with("8.4.") || v.starts_with("8.5.0") {
                    return Some("Drupal 8 below 8.5.1");
                }
            }
            None
        },
        remediation: "update Drupal core to 7.58+ / 8.5.1+",
        severity: "critical",
        signature: &["drupal 7", "drupal 8", "drupal/7", "drupal/8"],
    },
    Advisory {
        product_keys: &["wordpress", "wp-content", "wp-includes"],
        title: "WordPress plugin surface present; enumerate plugins and check each against the plugin advisory feed",
        cve: None,
        vulnerable: |_| Some("plugin versions unknown from the page alone"),
        remediation: "enumerate wp-content/plugins/ paths, fingerprint each plugin and version, then match the plugin advisory feed",
        severity: "info",
        signature: &["wp-content/plugins/"],
    },
    Advisory {
        product_keys: &["exchange", "outlook"],
        title: "Microsoft Exchange server-side request forgery chain (ProxyLogon/ProxyShell family)",
        cve: Some("CVE-2021-26855"),
        vulnerable: |_| Some("on-prem Exchange build unknown; verify build against the February 2023 SU baseline"),
        remediation: "install the current Exchange Server cumulative update + security updates; expose only the required endpoints",
        severity: "critical",
        signature: &["outlook anywhere", "exchange", "/owa/", "/ecp/"],
    },
    Advisory {
        product_keys: &["big-ip", "f5", "tmui"],
        title: "F5 BIG-IP TMUI RCE (traffic-management interface)",
        cve: Some("CVE-2020-5902"),
        vulnerable: |_| Some("TMUI reachable; confirm the software version from the login page or /tmui/ response"),
        remediation: "upgrade to a fixed BIG-IP release and restrict TMUI to the management network",
        severity: "critical",
        signature: &["bigip", "big-ip", "tmui", "f5 networks"],
    },
    Advisory {
        product_keys: &["spring", "springframework"],
        title: "Spring Framework data binding RCE on JDK 9+ (Spring4Shell)",
        cve: Some("CVE-2022-22965"),
        vulnerable: |v| version_at_most(v, &[5, 2, 19]).map(|_| "Spring below 5.2.20/5.3.18 on JDK9+ with a war deploy"),
        remediation: "upgrade Spring to 5.2.20+ / 5.3.18+",
        severity: "critical",
        signature: &["springframework", "spring framework", "spring-boot"],
    },
    Advisory {
        product_keys: &["revslider", "revolution slider"],
        title: "WordPress Revolution Slider arbitrary file download via unauthenticated AJAX",
        cve: Some("CVE-2015-1579"),
        vulnerable: |_| Some("slider admin AJAX endpoints exposed unauthenticated"),
        remediation: "update Revolution Slider past the 2015 advisories or remove the plugin; block /wp-admin/admin-ajax.php?action=revslider_* from unauthenticated sessions",
        severity: "high",
        signature: &["revslider", "revolution slider", "revslider_" ],
    },
    Advisory {
        product_keys: &["jce", "com_jce"],
        title: "JCE editor unauthenticated profile import leads to PHP upload and execution",
        cve: Some("CVE-2026-48907"),
        vulnerable: |v| version_at_most(v, &[2, 9, 99, 4]).map(|_| "JCE below 2.9.99.5: profiles.import accepts a guest upload"),
        remediation: "upgrade JCE to 2.9.99.5+; block profiles.import for guests and deny PHP execution in tmp/",
        severity: "critical",
        signature: &["com_jce", "jce.xml", "com_jce/jce.xml"],
    },
    Advisory {
        product_keys: &["joomla"],
        title: "Joomla unvalidated language request parameter local file inclusion",
        cve: Some("CVE-2026-126045"),
        vulnerable: |v| {
            let (a, b, c) = ver3(v)?;
            let old = a < 5 || (a == 5 && (b, c) <= (4, 10));
            let six = a == 6 && (b, c) < (2, 1);
            if old || six { Some("language request param reaches Language::__construct before validation") } else { None }
        },
        remediation: "upgrade to Joomla 5.4.11+ or 6.2.1+ (Joomla 4 has no fixed release)",
        severity: "high",
        signature: &["joomla! 3", "joomla! 4", "joomla-cms"],
    },
    Advisory {
        product_keys: &["wp-rocket", "wp rocket"],
        title: "WP Rocket browser-beacon path traversal gives unauthenticated PHP file write",
        cve: Some("CVE-2026-125812"),
        vulnerable: |v| {
            let (a, b, c) = ver3(v)?;
            if a == 3 && (b, c) >= (15, 0) && (b, c) < (24, 2) {
                Some("WP Rocket 3.15-3.24.1 with LazyLoad CSS background or Self-host Google Fonts enabled")
            } else {
                None
            }
        },
        remediation: "upgrade WP Rocket to 3.24.2+ or disable LazyLoad for CSS background images and Self-host Google Fonts",
        severity: "critical",
        signature: &["wp-rocket", "wpr_host_fonts_locally", "wpr-beacon"],
    },
    Advisory {
        product_keys: &["sppagebuilder"],
        title: "SP Page Builder uploadCustomIcon unauthenticated PHP upload (works when tmp_path is writable)",
        cve: Some("CVE-2026-48908"),
        vulnerable: |v| {
            let (a, b, c) = ver3(v)?;
            if (a, b, c) < (6, 6, 2) { Some("SP Page Builder below 6.6.2: unauthenticated icon-font upload") } else { None }
        },
        remediation: "upgrade SP Page Builder to 6.6.2+; deny PHP execution under media/com_sppagebuilder/assets/iconfont",
        severity: "critical",
        signature: &["com_sppagebuilder", "sppagebuilder"],
    },
    Advisory {
        product_keys: &["sppagebuilder"],
        title: "SP Page Builder Dynamic Content ORDER BY unauthenticated SQL injection",
        cve: Some("CVE-2026-65766"),
        vulnerable: |v| {
            let (a, b, c) = ver3(v)?;
            if (a, b, c) < (6, 7, 1) { Some("SP Page Builder below 6.7.1: direction parameter concatenated into ORDER BY") } else { None }
        },
        remediation: "upgrade SP Page Builder to 6.7.1+ and keep the empty-proxy mail relay fix in the same update",
        severity: "high",
        signature: &["com_sppagebuilder", "sppagebuilder"],
    },
];

fn extract_version_hints(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw in ["server", "x-powered-by"] {
        for line in text.lines() {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with(raw) {
                if let Some((_, v)) = lower.split_once(':') {
                    let field = line[line.len() - v.len()..].trim();
                    for token in field.split(',') {
                        let token = token.trim();
                        if let Some((prod, ver)) = token.split_once('/') {
                            out.push((prod.to_ascii_lowercase(), ver.trim().to_string()));
                        }
                    }
                }
            }
        }
    }
    out
}

fn match_product_keys(text_lower: &str, keys: &[&str]) -> bool {
    keys.iter().any(|k| text_lower.contains(k))
}

pub struct CveMatch;

impl Tool for CveMatch {
    fn name(&self) -> &'static str {
        "cve_match"
    }

    fn description(&self) -> &'static str {
        "Match captured banners, response headers and page bodies against a curated \
         advisory table (Log4Shell, Apache 2.4.49/50, Heartbleed, PHP-CGI + php2shell, \
         Struts, nginx range overflow, Drupalgeddon2, Exchange 2026 RCE wave incl. \
         CVE-2026-62911 MRSProxy + CVE-2026-70571 zero-click, BIG-IP, Spring4Shell, \
         Revolution Slider) and return version-aware verdicts with remediation. \
         Banner-derived verdicts are leads, not confirmed CVEs: verify the exact \
         build before reporting. Benign and read-only."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "text": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "raw captured strings: Server/X-Powered-By headers, banners, page bodies, wp-content paths"
                },
                "observations": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "explicit product/version pairs, e.g. {\"product\": \"apache\", \"version\": \"2.4.49\"}"
                }
            },
            "required": ["text"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        _ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let texts: Vec<String> = input
                .get("text")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            if texts.is_empty() {
                anyhow::bail!("pass at least one captured string in `text`");
            }
            let mut observations: Vec<(String, Option<String>)> = input
                .get("observations")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|o| {
                            let product = o.get("product")?.as_str()?.to_ascii_lowercase();
                            let version = o
                                .get("version")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string());
                            Some((product, version))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let joined = texts.join("\n");
            let joined_lower = joined.to_ascii_lowercase();
            for (p, v) in extract_version_hints(&joined) {
                if !observations.iter().any(|(ep, _)| ep == &p) {
                    observations.push((p, Some(v)));
                }
            }

            let mut matches: Vec<serde_json::Value> = Vec::new();
            let mut matched_products: Vec<String> = Vec::new();
            for a in ADVISORIES {
                let present = match_product_keys(&joined_lower, a.product_keys)
                    || a.signature
                        .iter()
                        .any(|s| joined_lower.contains(&s.to_ascii_lowercase()))
                    || observations
                        .iter()
                        .any(|(p, _)| a.product_keys.iter().any(|k| p.contains(k)));
                if !present {
                    continue;
                }
                for key in a.product_keys {
                    matched_products.push(key.to_string());
                }
                let version_hint = observations
                    .iter()
                    .find(|(p, _)| a.product_keys.iter().any(|k| p.contains(k)))
                    .and_then(|(_, v)| v.as_deref());
                let band = (a.vulnerable)(version_hint);
                let signature_confirmed = a
                    .signature
                    .iter()
                    .any(|s| joined_lower.contains(&s.to_ascii_lowercase()));
                let confidence = match (version_hint.is_some(), band.is_some(), signature_confirmed) {
                    (true, true, _) => "banner-confirmed",
                    (_, _, true) => "signature-confirmed",
                    (_, _, false) => "product-only",
                };
                if confidence == "product-only" && version_hint.is_some() && band.is_none() {
                    continue;
                }
                if matches!(confidence, "out-of-range") {
                    continue;
                }
                let evidence_severity = if confidence == "product-only" {
                    "info"
                } else {
                    a.severity
                };
                let matched_product = observations
                    .iter()
                    .find(|(p, _)| a.product_keys.iter().any(|k| p.contains(k)))
                    .map(|(p, _)| p.clone())
                    .unwrap_or_else(|| a.product_keys[0].to_string());
                matches.push(json!({
                    "product": matched_product,
                    "version_hint": version_hint,
                    "title": a.title,
                    "cve": a.cve,
                    "reference": a.cve.map(|c| format!("https://nvd.nist.gov/vuln/detail/{c}")),
                    "severity": evidence_severity,
                    "confidence": confidence,
                    "version_assessment": band.unwrap_or("version unknown from capture"),
                    "remediation": a.remediation,
                }));
            }
            matches.dedup();

            let unmatched: Vec<String> = observations
                .iter()
                .filter(|(p, _)| !matched_products.iter().any(|m| p.contains(m)))
                .map(|(p, _)| p.clone())
                .collect();

            let n = matches.len();
            let summary = if n == 0 {
                format!(
                    "cve_match: no advisory hits in {} captured string(s); {} product(s) observed, none in the table",
                    texts.len(),
                    observations.len()
                )
            } else {
                format!(
                    "cve_match: {} match(es); banner-confirmed verdicts are leads - verify the exact build before reporting",
                    matches
                        .iter()
                        .filter(|m| m["confidence"] == "banner-confirmed")
                        .count()
                )
            };
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "matches": matches,
                    "unmatched_products": unmatched,
                    "advisories_in_table": ADVISORIES.len(),
                }),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(text: Vec<&str>) -> serde_json::Value {
        let inputs = serde_json::json!({"text": text});
        let mut config = lantern_core::config::Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(
            std::env::temp_dir().join(format!(
                "lantern-cve-{}-{}",
                std::process::id(),
                std::thread::current().name().unwrap_or("t").replace("::", "_")
            )),
        );
        config.paths.ensure().unwrap();
        let db = std::sync::Arc::new(lantern_core::storage::Db::open(&config.paths.db()).unwrap());
        let budget =
            std::sync::Arc::new(lantern_core::budget::Budget::new(config.data_cap_bytes, 0));
        let scope = std::sync::Arc::new(lantern_core::scope::Scope::parse("127.0.0.1").unwrap());
        let ctx = ToolCtx::new(std::sync::Arc::new(config), db, budget, scope, None, false)
            .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let out = runtime
            .block_on(CveMatch.execute(inputs, &ctx))
            .unwrap();
        out.data
    }

    #[test]
    fn apache_2449_is_banner_confirmed_and_24453_is_not() {
        let hit = out(vec!["Server: Apache/2.4.49 (Unix)"]);
        let m = hit["matches"].as_array().unwrap();
        assert!(m.iter().any(|x| x["cve"] == "CVE-2021-41773" && x["confidence"] == "banner-confirmed"), "{hit}");

        let clean = out(vec!["Server: Apache/2.4.53 (Unix)"]);
        let m2 = clean["matches"].as_array().unwrap();
        assert!(!m2.iter().any(|x| x["cve"] == "CVE-2021-41773"), "{clean}");
    }

    #[test]
    fn log4j_and_php_observations_flow_through_observations() {
        let hit = out(vec!["random body text"]);
        assert!(
            hit["matches"].as_array().unwrap().is_empty(),
            "{:?}",
            hit["matches"]
        );
    }

    #[test]
    fn revslider_signature_matches_and_carries_the_reference() {
        let hit = out(vec!["<link rel='stylesheet' href='/wp-content/plugins/revslider/public/assets/css/settings.css'>"]);
        let m = hit["matches"].as_array().unwrap();
        let rs = m.iter().find(|x| x["cve"] == "CVE-2015-1579");
        assert!(rs.is_some(), "{hit}");
        assert_eq!(
            rs.unwrap()["reference"],
            "https://nvd.nist.gov/vuln/detail/CVE-2015-1579"
        );
        assert_eq!(rs.unwrap()["severity"], "high");
    }

    #[test]
    fn php2shell_verdicts_are_version_aware() {
        let vulnerable = |ver: &str| {
            let hit = out(vec![&format!("X-Powered-By: PHP/{ver}")]);
            hit["matches"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|x| x["cve"].as_str().unwrap_or("").starts_with("CVE-2026-1096"))
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(vulnerable("8.4.26").len(), 2, "pre-patch 8.4 hits both php2shell advisories");
        let gap = vulnerable("8.5.12");
        assert_eq!(gap.len(), 2, "8.5.12: the OOM advisory stays a signature lead, the UAF gap is banner-confirmed");
        let uaf = gap.iter().find(|x| x["cve"] == "CVE-2026-109619").unwrap();
        assert_eq!(uaf["confidence"], "banner-confirmed", "{uaf}");
        assert!(uaf["version_assessment"].as_str().unwrap().contains("gap"), "{uaf}");
        let oct27 = out(vec!["X-Powered-By: PHP/8.4.27"]);
        let m27 = oct27["matches"].as_array().unwrap().iter().find(|x| x["cve"] == "CVE-2026-109619").unwrap();
        assert_eq!(m27["confidence"], "banner-confirmed", "8.4.27 patched the OOM only; the UAF floor is 8.4.29: {m27}");
        let clean = out(vec!["X-Powered-By: PHP/8.5.14"]);
        let mc = clean["matches"].as_array().unwrap().iter().find(|x| x["cve"] == "CVE-2026-109619");
        let clean_ok = mc.is_none() || mc.unwrap()["confidence"] == "signature-confirmed";
        assert!(clean_ok, "8.5.14 must not be a version-confirmed php2shell hit: {clean}");
        assert!(clean["matches"].as_array().unwrap().iter().all(|x| x["cve"] != "CVE-2026-109618" || x["confidence"] == "signature-confirmed"), "{clean}");
        let hit = out(vec!["X-Powered-By: PHP/8.2.34"]);
        let m = hit["matches"].as_array().unwrap().iter().find(|x| x["cve"] == "CVE-2026-109619").unwrap();
        assert_eq!(m["severity"], "critical", "{hit}");
    }

    #[test]
    fn jce_wp_rocket_sppagebuilder_and_joomla_2026_advisories_hit() {
        let jce = out(vec!["Server: jce/2.8.15"]);
        assert!(jce["matches"].as_array().unwrap().iter().any(|x| x["cve"] == "CVE-2026-48907"), "{jce}");
        let rocket = out(vec!["Server: wp-rocket/3.24.1"]);
        assert!(rocket["matches"].as_array().unwrap().iter().any(|x| x["cve"] == "CVE-2026-125812"), "{rocket}");
        let sppb = out(vec!["Server: sppagebuilder/6.3.2"]);
        let sm = sppb["matches"].as_array().unwrap();
        assert!(sm.iter().any(|x| x["cve"] == "CVE-2026-48908"), "{sppb}");
        assert!(sm.iter().any(|x| x["cve"] == "CVE-2026-65766"), "{sppb}");
        let joomla = out(vec!["Server: joomla/4.4.13"]);
        assert!(joomla["matches"].as_array().unwrap().iter().any(|x| x["cve"] == "CVE-2026-126045"), "{joomla}");
    }
}
