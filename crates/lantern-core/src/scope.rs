//! Target scope enforcement.
//!
//! Every flow declares exactly what it is allowed to touch. Tools reject any
//! target that is not covered, so a hallucinated or injected hostname can never
//! be scanned.

use crate::error::{CoreError, Result};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeEntry {
    /// Exact host name (case-insensitive), or a `*.suffix` wildcard.
    Host(String),
    /// IP address or CIDR network.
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

    /// Parse a comma/whitespace separated scope specification.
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
        // A trailing dot is the DNS root label: `example.com.` and
        // `example.com` name the same host. Normalize once here so every
        // match is comparison of the same shape.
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

    /// Is `target` (an IP literal, a CIDR range, or a host name) inside this
    /// scope?
    ///
    /// A bare `ip/prefix` target — the shape a tool like `msfconsole` takes
    /// for `RHOSTS` — is checked as a *network subset*, not as a single
    /// address: the whole range it names must fall inside one declared scope
    /// entry (`target_prefix >= entry_prefix`, same network). Naively
    /// stripping the `/prefix` as if it were a URL path (as this function
    /// used to) would validate only the network's base address, so a scope of
    /// `10.0.0.0/24` would wrongly wave through a target of `10.0.0.0/8` —
    /// a scope bypass that scans far more than was declared. See
    /// `widening_cidr_is_rejected_even_when_base_address_matches` below.
    pub fn allows(&self, target: &str) -> bool {
        let t = target.trim();
        if t.is_empty() {
            return false;
        }
        let lower = t.to_ascii_lowercase();
        let after_scheme = lower.split("://").nth(1).unwrap_or(&lower);

        // Bare CIDR shape: no scheme beyond an optional `proto://`, and
        // exactly one `/` separating an address from an all-digit prefix (so
        // `example.com/path` and `10.0.0.1/24/x` both fall through to the
        // ordinary host/IP handling below instead).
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

        // Strip a URL-ish prefix so `https://host/path` still matches `host`.
        let bare = after_scheme.split('/').next().unwrap_or(after_scheme);
        let bare = bare.split('@').next_back().unwrap_or(bare);
        let bare = strip_port(bare).trim_end_matches('.');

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
                    } else if bare == h {
                        return true;
                    }
                }
                ScopeEntry::Net { .. } => {}
            }
        }
        false
    }

    /// Validate, returning a typed error suitable for surfacing to the model.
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

    /// A narrow, explicit scope for a target URL/host. `www.` is folded to the
    /// apex because `*.www.example.com` covers only names *under* www and
    /// silently leaves the apex and every sibling host out (NMB A7).
    pub fn suggest_for_host(target: &str) -> String {
        let after = target.split("://").nth(1).unwrap_or(target);
        let authority = after.split(['/', '?', '#']).next().unwrap_or(after);
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        let host = strip_port(authority)
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() {
            return target.to_string();
        }
        if host.parse::<IpAddr>().is_ok() {
            return host;
        }
        let apex = host.strip_prefix("www.").unwrap_or(&host);
        format!("{apex}, *.{apex}")
    }

    /// Scope-shape warnings for an explicit operator declaration. These are
    /// advisory: the declared scope is still the authority, but a wildcard
    /// that cannot cover what the operator meant should be visible before the
    /// run, not discovered in the report.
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

/// Remove a trailing `:port` without breaking IPv6 literals.
///
/// `host:443` and `10.0.0.1:8080` lose the port; `::1`, `fd00::1` and
/// `[::1]:443` keep their address intact.
fn strip_port(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match s.rsplit_once(':') {
        // A real port suffix: no further colons on the left, digits on the right.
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
        // Equal range and a narrower range both fall entirely inside /24.
        assert!(s.allows("10.0.0.0/24"));
        assert!(s.allows("10.0.0.0/25"));
        assert!(s.allows("10.0.0.128/25"));
        // A disjoint /24 next door is still out.
        assert!(!s.allows("10.0.1.0/24"));
    }

    #[test]
    fn widening_cidr_is_rejected_even_when_base_address_matches() {
        // Regression: the old implementation stripped `/prefix` the same way
        // it stripped a URL path, then checked only the bare base address
        // ("10.0.0.0") against scope entries. That base address legitimately
        // sits inside 10.0.0.0/24, so a target of 10.0.0.0/8 — a request to
        // touch roughly sixteen million addresses on a scope that authorised
        // 256 — was incorrectly accepted. It must now be rejected: the
        // target's own prefix has to be at least as narrow as the entry's.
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
        // A single host entry (a /32) does not widen to cover a /24 either.
        assert!(!s.allows("192.168.1.0/24"));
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
            // The apex is covered too, so a sibling/apex retest is not silently out of scope.
            let apex = host.strip_prefix("www.").unwrap_or(&host);
            prop_assert!(parsed.allows(apex));
        });
    }
}
