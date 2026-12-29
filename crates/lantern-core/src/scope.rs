

use crate::error::{CoreError, Result};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeEntry {
    
    Host(String),
    
    Net { ip: IpAddr, prefix: u8 },
}

#[derive(Debug, Clone, Default)]
pub struct Scope {
    entries: Vec<ScopeEntry>,
}

impl Scope {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn parse(spec: &str) -> Result<Self> {
        let mut scope = Self::new();
        for raw in spec
            .split([',', ' ', '\t', '\n'])
            .filter(|s| !s.trim().is_empty())
        {
            scope.add(raw)?;
        }
        if scope.entries.is_empty() {
            return Err(CoreError::Config("empty scope".into()));
        }
        Ok(scope)
    }

    pub fn add(&mut self, entry: &str) -> Result<()> {
        let entry = entry.trim();
        if entry.is_empty() {
            return Ok(());
        }
        if let Some((addr, prefix)) = entry.split_once('/') {
            let ip: IpAddr = addr
                .parse()
                .map_err(|_| CoreError::Config(format!("invalid address in scope: {entry}")))?;
            let prefix: u8 = prefix
                .parse()
                .map_err(|_| CoreError::Config(format!("invalid prefix in scope: {entry}")))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if prefix > max {
                return Err(CoreError::Config(format!(
                    "prefix /{prefix} out of range for {ip}"
                )));
            }
            self.entries.push(ScopeEntry::Net { ip, prefix });
            return Ok(());
        }
        if let Ok(ip) = entry.parse::<IpAddr>() {
            let prefix = if ip.is_ipv4() { 32 } else { 128 };
            self.entries.push(ScopeEntry::Net { ip, prefix });
            return Ok(());
        }

        let host = entry.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return Ok(());
        }
        self.entries.push(ScopeEntry::Host(host));
        Ok(())
    }

    pub fn entries(&self) -> &[ScopeEntry] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn allows(&self, target: &str) -> bool {
        let t = target.trim();
        if t.is_empty() {
            return false;
        }
        let lower = t.to_ascii_lowercase();
        let after_scheme = lower.split("://").nth(1).unwrap_or(&lower);

        if let Some((addr, prefix)) = after_scheme.split_once('/') {
            if !prefix.is_empty()
                && !prefix.contains('/')
                && prefix.chars().all(|c| c.is_ascii_digit())
            {
                if let (Ok(ip), Ok(prefix)) = (addr.parse::<IpAddr>(), prefix.parse::<u8>()) {
                    let max = if ip.is_ipv4() { 32 } else { 128 };
                    if prefix <= max {
                        return self.entries.iter().any(|e| match e {
                            ScopeEntry::Net {
                                ip: net,
                                prefix: net_prefix,
                            } => prefix >= *net_prefix && in_net(ip, *net, *net_prefix),
                            ScopeEntry::Host(_) => false,
                        });
                    }
                }
            }
        }

        let bare = authority_host(t);

        if let Ok(ip) = bare.parse::<IpAddr>() {
            for e in &self.entries {
                if let ScopeEntry::Net { ip: net, prefix } = e {
                    if in_net(ip, *net, *prefix) {
                        return true;
                    }
                }
            }
            return false;
        }

        for e in &self.entries {
            match e {
                ScopeEntry::Host(h) => {
                    if let Some(suffix) = h.strip_prefix("*.") {
                        if bare == suffix || bare.ends_with(&format!(".{suffix}")) {
                            return true;
                        }
                    } else if bare == *h {
                        return true;
                    }
                }
                ScopeEntry::Net { .. } => {}
            }
        }

        let labels: Vec<&str> = bare.split('.').collect();
        if labels.len() >= 2 {
            for drop in 1..labels.len().min(3) {
                let suffix = labels[drop..].join(".");
                let dropped = &labels[..drop];
                let metadata_shape = match dropped {
                    [one] => matches!(
                        *one,
                        "_dmarc" | "_domainkey" | "_mta-sts" | "_smtp-tlsrpt" | "_acme-challenge"
                    ),
                    [_selector, dk] => *dk == "_domainkey",
                    _ => false,
                };
                if !metadata_shape {
                    continue;
                }
                for e in &self.entries {
                    if let ScopeEntry::Host(h) = e {
                        if !h.starts_with("*.") && suffix == *h {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    pub fn require(&self, target: &str) -> Result<()> {
        if self.allows(target) {
            Ok(())
        } else {
            Err(CoreError::OutOfScope(target.to_string()))
        }
    }

    pub fn render(&self) -> String {
        self.entries
            .iter()
            .map(|e| match e {
                ScopeEntry::Host(h) => h.clone(),
                ScopeEntry::Net { ip, prefix } => format!("{ip}/{prefix}"),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn suggest_for_host(target: &str) -> String {
        let host = authority_host(target);
        if host.is_empty() {
            return target.to_string();
        }
        if host.parse::<IpAddr>().is_ok() {
            return host;
        }
        let apex = host.strip_prefix("www.").unwrap_or(&host);
        format!("{apex}, *.{apex}")
    }

    pub fn warnings(spec: &str) -> Vec<String> {
        let mut out = Vec::new();
        let entries: Vec<String> = spec
            .split([',', ' ', '\t', '\n'])
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        for e in &entries {
            if e.starts_with("*.www.") || e.starts_with("*.api.") {
                out.push(format!(
                    "`{e}` covers only names under that label; it does not cover the apex or sibling hosts. Use `{}, *.{0}` unless the narrower scope is intentional.",
                    e.trim_start_matches("*.")
                ));
            }
        }
        let mut seen = std::collections::HashSet::new();
        for e in &entries {
            if !seen.insert(e.clone()) {
                out.push(format!("`{e}` appears more than once in scope"));
            }
        }
        out
    }
}

pub fn authority(target: &str) -> String {
    let s = target.trim();
    let after_scheme = s.split("://").nth(1).unwrap_or(s);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    authority.rsplit('@').next().unwrap_or(authority).to_string()
}

pub fn authority_host(target: &str) -> String {
    let authority = authority(target);
    let host = strip_port(&authority);
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn strip_port(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match s.rsplit_once(':') {
        
        Some((host, port))
            if !host.contains(':')
                && !port.is_empty()
                && port.chars().all(|c| c.is_ascii_digit()) =>
        {
            host
        }
        _ => s,
    }
}

fn in_net(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if prefix == 0 {
                return true;
            }
            let bits = 32 - prefix;
            (u32::from(a) >> bits) == (u32::from(b) >> bits)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if prefix == 0 {
                return true;
            }
            let bits = 128 - prefix;
            (u128::from(a) >> bits) == (u128::from(b) >> bits)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_matching() {
        let s = Scope::parse("192.168.0.0/24, 10.0.0.5, *.example.com").unwrap();
        assert!(s.allows("192.168.0.107"));
        assert!(s.allows("192.168.0.1"));
        assert!(!s.allows("192.168.1.1"));
        assert!(s.allows("10.0.0.5"));
        assert!(!s.allows("10.0.0.6"));
        assert!(s.allows("example.com"));
        assert!(s.allows("api.example.com"));
        assert!(!s.allows("notexample.com"));
    }

    #[test]
    fn url_and_port_stripped() {
        let s = Scope::parse("127.0.0.1").unwrap();
        assert!(s.allows("https://127.0.0.1:8443/login"));
        assert!(s.allows("127.0.0.1:8080"));
    }

    #[test]
    fn v6_supported() {
        let s = Scope::parse("::1/128, fd00::/8").unwrap();
        assert!(s.allows("::1"));
        assert!(s.allows("fd00::abcd"));
        assert!(!s.allows("fe80::1"));
    }

    #[test]
    fn rejects_garbage() {
        assert!(Scope::parse("").is_err());
        assert!(Scope::parse("999.1.1.1/33").is_err());
        assert!(Scope::parse("not-an-ip/24").is_err());
    }

    #[test]
    fn require_errors_outside() {
        let s = Scope::parse("10.0.0.0/8").unwrap();
        assert!(s.require("8.8.8.8").is_err());
        assert!(s.require("10.1.2.3").is_ok());
    }

    #[test]
    fn cidr_target_must_be_a_subset_of_a_scope_entry() {
        let s = Scope::parse("10.0.0.0/24").unwrap();
        
        assert!(s.allows("10.0.0.0/24"));
        assert!(s.allows("10.0.0.0/25"));
        assert!(s.allows("10.0.0.128/25"));
        
        assert!(!s.allows("10.0.1.0/24"));
    }

    #[test]
    fn widening_cidr_is_rejected_even_when_base_address_matches() {

        let s = Scope::parse("10.0.0.0/24").unwrap();
        assert!(
            !s.allows("10.0.0.0/8"),
            "a supernet must never pass a narrower scope"
        );
        assert!(!s.allows("10.0.0.0/0"));
        assert!(!s.allows("0.0.0.0/0"));
    }

    #[test]
    fn cidr_target_outside_any_entry_is_rejected() {
        let s = Scope::parse("example.com, 192.168.1.5/32").unwrap();
        assert!(!s.allows("10.0.0.0/24"));
        
        assert!(!s.allows("192.168.1.0/24"));
    }

    #[test]
    fn authority_host_parses_hostnames_and_ip_literals() {
        assert_eq!(authority_host("::1"), "::1");
        assert_eq!(authority_host("fe80::1"), "fe80::1");
        assert_eq!(authority_host("[::1]:8080"), "::1");
        assert_eq!(authority_host("https://[2001:db8::1]:443/x"), "2001:db8::1");
        assert_eq!(
            authority_host("http://user:pass@Host.Example.com:8443/path"),
            "host.example.com"
        );
        assert_eq!(authority_host("example.com."), "example.com");
        assert_eq!(authority_host("EXAMPLE.COM"), "example.com");
        assert_eq!(authority_host("example.com:8080"), "example.com");
    }

    #[test]
    fn authority_strips_scheme_userinfo_and_path_but_keeps_the_port() {
        assert_eq!(
            authority("https://user:pass@Example.com:8443/p?q=1#f"),
            "Example.com:8443"
        );
    }

    #[test]
    fn suggested_scope_folds_www_and_includes_the_apex() {
        let s = Scope::suggest_for_host("https://www.nmbbank.co.tz/");
        assert_eq!(s, "nmbbank.co.tz, *.nmbbank.co.tz");
        assert!(!s.contains("www."));
        let parsed = Scope::parse(&s).unwrap();
        assert!(parsed.allows("nmbbank.co.tz"));
        assert!(parsed.allows("www.nmbbank.co.tz"));
        assert!(parsed.allows("online.nmbbank.co.tz"));
        assert_eq!(
            Scope::suggest_for_host("https://10.0.0.1:8443/x"),
            "10.0.0.1"
        );
    }

    #[test]
    fn warns_about_a_wildcard_that_cannot_cover_the_apex() {
        let warnings = Scope::warnings("*.www.nmbbank.co.tz");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("apex"));
        assert!(Scope::warnings("nmbbank.co.tz, *.nmbbank.co.tz").is_empty());
        let dup = Scope::warnings("example.com, example.com");
        assert!(dup.iter().any(|w| w.contains("more than once")));
    }

    #[test]
    fn suggested_scope_always_covers_its_target_and_never_keeps_www_wildcard() {
        use proptest::prelude::*;
        proptest!(|(label in "[a-z]{2,12}", tld in "[a-z]{2,6}", www in any::<bool>())| {
            let host = if www { format!("www.{label}.{tld}") } else { format!("{label}.{tld}") };
            let spec = Scope::suggest_for_host(&host);
            prop_assert!(!spec.contains("*.www."), "{}", spec);
            let parsed = Scope::parse(&spec).unwrap();
            prop_assert!(parsed.allows(&host), "host {} not covered by {}", host, spec);
            
            let apex = host.strip_prefix("www.").unwrap_or(&host);
            prop_assert!(parsed.allows(apex));
        });
    }

    #[test]
    fn dns_metadata_labels_stay_in_scope() {
        let s = Scope::parse("azaniabank.co.tz").unwrap();
        assert!(s.allows("_dmarc.azaniabank.co.tz"));
        assert!(s.allows("sel._domainkey.azaniabank.co.tz"));
        assert!(s.allows("_domainkey.azaniabank.co.tz"));
        assert!(s.allows("_mta-sts.azaniabank.co.tz"));
        assert!(s.allows("_smtp-tlsrpt.azaniabank.co.tz"));
        assert!(s.allows("_acme-challenge.azaniabank.co.tz"));
        assert!(s.allows("azaniabank.co.tz"));
        assert!(!s.allows("dmarc.azaniabank.co.tz"));
        assert!(!s.allows("evil.azaniabank.co.tz"));
        assert!(
            !s.allows("_foo.evil.azaniabank.co.tz"),
            "an underscore label must not smuggle an arbitrary subdomain past scope"
        );
        assert!(!s.allows("_x._y.azaniabank.co.tz"));
        assert!(!s.allows("sel._domainkey.evil.azaniabank.co.tz"));
    }
}
