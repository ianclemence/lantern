

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretClass {
    KnownPrefix,
    Jwt,
    HighEntropy,
    NotSecret,
}

pub fn shannon_entropy(token: &str) -> f64 {
    if token.is_empty() {
        return 0.0;
    }
    let mut counts = std::collections::HashMap::new();
    for b in token.bytes() {
        *counts.entry(b).or_insert(0usize) += 1;
    }
    let len = token.len() as f64;
    counts
        .values()
        .map(|&n| {
            let p = n as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn has_class(token: &str, class: fn(u8) -> bool) -> bool {
    token.bytes().any(class)
}

pub fn classify_token(token: &str) -> SecretClass {
    let t = token.trim();
    if t.len() < 16 {
        return SecretClass::NotSecret;
    }
    if t.starts_with("ghp_")
        || t.starts_with("gho_")
        || t.starts_with("github_pat_")
        || t.starts_with("xoxb-")
        || t.starts_with("xoxp-")
        || t.starts_with("sk-")
        || t.starts_with("AKIA")
        || t.starts_with("AIza")
    {
        return SecretClass::KnownPrefix;
    }
    if t.starts_with("eyJ") && t.matches('.').count() == 2 {
        return SecretClass::Jwt;
    }
    let classes = [
        has_class(t, |b| b.is_ascii_lowercase()),
        has_class(t, |b| b.is_ascii_uppercase()),
        has_class(t, |b| b.is_ascii_digit()),
        has_class(t, |b| b.is_ascii_punctuation()),
    ]
    .into_iter()
    .filter(|v| *v)
    .count();
    if t.len() >= 20 && classes >= 3 && shannon_entropy(t) >= 3.5 {
        SecretClass::HighEntropy
    } else {
        SecretClass::NotSecret
    }
}

pub fn credential_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "token",
        "secret",
        "password",
        "passwd",
        "pass",
        "api_key",
        "apikey",
        "access_key",
        "secret_key",
        "auth",
        "authorization",
        "session",
        "sessionid",
        "cookie",
        "credential",
        "signature",
        "sig",
        "hash",
        "bearer",
        "jwt",
    ]
    .iter()
    .any(|needle| {
        k == *needle || k.ends_with(&format!("_{needle}")) || k.starts_with(&format!("{needle}_"))
    })
}

pub fn mask_if_secret(key: &str, value: &str) -> Option<String> {
    if !credential_key(key) {
        return None;
    }
    match classify_token(value) {
        SecretClass::KnownPrefix | SecretClass::Jwt | SecretClass::HighEntropy => {
            Some("<redacted>".to_string())
        }
        SecretClass::NotSecret => {
            if value.len() >= 8 && !value.starts_with('*') && !value.starts_with("<redacted>") {
                Some("<redacted>".to_string())
            } else {
                None
            }
        }
    }
}

pub const MIN_MARKER: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestAccount {
    pub label: String,
    pub role: Option<String>,
    pub tenant: Option<String>,
}

impl TestAccount {
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            role: None,
            tenant: None,
        }
    }

    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.role = Some(role.into());
        self
    }

    pub fn with_tenant(mut self, tenant: impl Into<String>) -> Self {
        self.tenant = Some(tenant.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryVerdict {
    
    NotConfigured,
    
    Present,
    
    Absent,
}

impl CanaryVerdict {
    pub fn is_proof(self) -> bool {
        matches!(self, Self::Present)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Canary {
    pub marker: String,
    pub accounts: Vec<TestAccount>,
    pub tenants: Vec<String>,
}

impl Canary {
    pub fn new(marker: impl Into<String>) -> anyhow::Result<Self> {
        let marker = marker.into();
        let trimmed = marker.trim();
        if trimmed.len() < MIN_MARKER {
            anyhow::bail!(
                "canary marker must be at least {MIN_MARKER} characters; got {}",
                trimmed.len()
            );
        }
        if trimmed.chars().any(char::is_whitespace) {
            anyhow::bail!("canary marker must not contain whitespace");
        }
        Ok(Self {
            marker: trimmed.to_string(),
            accounts: Vec::new(),
            tenants: Vec::new(),
        })
    }

    pub fn with_accounts(mut self, accounts: Vec<TestAccount>) -> Self {
        self.accounts = accounts;
        self
    }

    pub fn with_tenants(mut self, tenants: Vec<String>) -> Self {
        self.tenants = tenants;
        self
    }

    pub fn configured(&self) -> bool {
        !self.marker.is_empty()
    }

    pub fn contains(&self, text: &str) -> bool {
        self.configured() && text.contains(&self.marker)
    }

    pub fn verdict(&self, body: Option<&str>) -> CanaryVerdict {
        if !self.configured() {
            return CanaryVerdict::NotConfigured;
        }
        match body {
            Some(text) if text.contains(&self.marker) => CanaryVerdict::Present,
            Some(_) => CanaryVerdict::Absent,
            None => CanaryVerdict::NotConfigured,
        }
    }

    pub fn proof_line(&self, asset: &str, verdict: CanaryVerdict) -> String {
        match verdict {
            CanaryVerdict::Present => format!(
                "{asset}: canary {} was returned; object access is proven, no real record was read",
                self.marker
            ),
            CanaryVerdict::Absent => format!(
                "{asset}: response received without canary {}; access was not proven",
                self.marker
            ),
            CanaryVerdict::NotConfigured => {
                format!("{asset}: no canary configured; data access cannot be proven")
            }
        }
    }
}

fn redact_query_secrets(line: &str) -> String {
    const KEYS: &[&str] = &[
        "token",
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "auth",
        "authorization",
        "session",
        "sessionid",
        "key",
    ];
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if (bytes[i] == b'?' || bytes[i] == b'&') && i + 1 < bytes.len() {
            let start = i + 1;
            let mut eq = start;
            while eq < bytes.len()
                && bytes[eq] != b'='
                && bytes[eq] != b'&'
                && !bytes[eq].is_ascii_whitespace()
            {
                eq += 1;
            }
            if eq < bytes.len() && bytes[eq] == b'=' {
                let key = line[start..eq].to_ascii_lowercase();
                if KEYS
                    .iter()
                    .any(|k| key == *k || key.ends_with(&format!("_{k}")))
                {
                    out.push_str(&line[i..=eq]);
                    let mut end = eq + 1;
                    while end < bytes.len()
                        && bytes[end] != b'&'
                        && bytes[end] != b'#'
                        && !bytes[end].is_ascii_whitespace()
                        && bytes[end] != b'"'
                        && bytes[end] != b'\''
                    {
                        end += 1;
                    }
                    let value = &line[eq + 1..end];
                    if !value.is_empty()
                        && !value.starts_with('*')
                        && !value.starts_with("<redacted>")
                    {
                        out.push_str("<redacted>");
                    } else {
                        out.push_str(value);
                    }
                    i = end;
                    continue;
                }
            }
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_url_userinfo(line: &str) -> String {
    let Some(scheme) = line.find("://") else {
        return line.to_string();
    };
    let rest = &line[scheme + 3..];
    let Some(at) = rest.find('@') else {
        return line.to_string();
    };
    let userinfo = &rest[..at];
    let Some(colon) = userinfo.rfind(':') else {
        return line.to_string();
    };
    let pass = &userinfo[colon + 1..];
    if pass.is_empty() || pass.starts_with('*') || pass.starts_with("<redacted>") {
        return line.to_string();
    }
    format!(
        "{}{}:<redacted>@{}",
        &line[..scheme + 3],
        &userinfo[..colon],
        &rest[at + 1..]
    )
}

fn redact_prefixed_tokens(line: &str) -> String {
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "sk-",
        "AKIA",
        "AIza",
        "eyJ",
    ];
    let mut out = line.to_string();
    for prefix in PREFIXES {
        let mut search = 0;
        while let Some(pos) = out[search..].find(prefix) {
            let start = search + pos;
            let mut end = start + prefix.len();
            while end < out.len() {
                let c = out[end..].chars().next().unwrap();
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '=') {
                    end += c.len_utf8();
                } else {
                    break;
                }
            }
            let token = &out[start..end];
            if token.len() > prefix.len() + 8 {
                out.replace_range(start..end, "<redacted>");
                search = start + "<redacted>".len();
            } else {
                search = end;
            }
        }
    }
    out
}

fn redact_cookie_header(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    if !(lower.starts_with("cookie:") || lower.starts_with("set-cookie:")) {
        return line.to_string();
    }
    let (head, rest) = match line.split_once(':') {
        Some((h, r)) => (format!("{h}:"), r),
        None => return line.to_string(),
    };
    let attrs = [
        "path",
        "domain",
        "expires",
        "max-age",
        "samesite",
        "secure",
        "httponly",
        "priority",
        "partitioned",
    ];
    let parts: Vec<String> = rest
        .split(';')
        .map(|part| {
            let trimmed = part.trim();
            let Some((name, value)) = trimmed.split_once('=') else {
                return part.to_string();
            };
            if attrs.contains(&name.trim().to_ascii_lowercase().as_str()) {
                return part.to_string();
            }
            if value.starts_with('*') || value.starts_with("<redacted>") {
                return part.to_string();
            }
            format!(" {name}=<redacted>")
        })
        .collect();
    format!("{head}{}", parts.join(";"))
}

fn redact_credential_assignments(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            let mut ks = i;
            while ks > 0 && (bytes[ks - 1].is_ascii_alphanumeric() || bytes[ks - 1] == b'_') {
                ks -= 1;
            }
            let key = &line[ks..i];
            let mut ve = i + 1;
            while ve < bytes.len()
                && !bytes[ve].is_ascii_whitespace()
                && bytes[ve] != b','
                && bytes[ve] != b';'
            {
                ve += 1;
            }
            let value = line[i + 1..ve].trim_matches(['"', '\'']);
            if !key.is_empty()
                && credential_key(key)
                && classify_token(value) != SecretClass::NotSecret
            {
                out.push_str("=<redacted>");
                i = ve;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn redact_secrets(text: &str) -> String {
    let hay = text.to_ascii_lowercase();
    const SIGNALS: &[&str] = &[
        "password", "passwd", "secret", "api_key", "apikey", "token", "authorization:",
        "bearer ", "basic ", "http://", "https://", "set-cookie:", "cookie:", "ghp_", "gho_",
        "ghu_", "ghs_", "github_pat_", "akia", "asia", "aiza", "xox", "sk_live_", "pk_live_",
        "sg.", "npm_", "eyj", "private key", "session_material", "authorization=", "access_token",
    ];
    if !SIGNALS.iter().any(|s| hay.contains(s)) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        let mut redacted = line.to_string();

        for key in ["password", "passwd", "secret", "api_key", "apikey", "token"] {
            if let Some(pos) = lower.find(key) {

                let preceded_by_word = line[..pos]
                    .chars()
                    .last()
                    .map(|c| c.is_ascii_alphanumeric() || c == '_')
                    .unwrap_or(false);
                if preceded_by_word {
                    continue;
                }

                let after = &line[pos + key.len()..];
                let trimmed = after.trim_start();
                if let Some(rest) = trimmed.strip_prefix(['=', ':']) {
                    let rest = rest.trim_start();
                    if !rest.is_empty() && !rest.starts_with('*') && !rest.starts_with("<redacted>")
                    {
                        let value_start = line.len() - after.len() + (after.len() - trimmed.len());
                        let prefix = &line[..value_start];
                        let value = &line[value_start..];
                        
                        let keep_tail = value
                            .chars()
                            .rev()
                            .take_while(|c| matches!(c, '"' | '\'' | ',' | '}' | ']'))
                            .count();
                        let head_len = value.len().saturating_sub(keep_tail);
                        let head = &value[..head_len];
                        let tail = &value[head_len..];
                        let masked = if head.len() > 8 {
                            "********************"
                        } else {
                            "<redacted>"
                        };
                        redacted = format!("{prefix}{masked}{tail}");
                        break;
                    }
                }
            }
        }

        if lower.contains("authorization:") {
            if let Some(pos) = redacted.to_ascii_lowercase().find("bearer ") {
                let keep = pos + "bearer ".len();
                redacted = format!("{}<redacted>", &redacted[..keep]);
            } else if let Some(pos) = redacted.to_ascii_lowercase().find("basic ") {
                let keep = pos + "basic ".len();
                redacted = format!("{}<redacted>", &redacted[..keep]);
            }
        }

        redacted = redact_query_secrets(&redacted);
        redacted = redact_credential_assignments(&redacted);
        redacted = redact_url_userinfo(&redacted);
        redacted = redact_prefixed_tokens(&redacted);
        redacted = redact_cookie_header(&redacted);

        let lc = redacted.to_ascii_lowercase();
        if lc.contains("begin") && lc.contains("private key") {
            redacted = "-----BEGIN PRIVATE KEY----- <redacted>".to_string();
        }
        if lc.contains("end") && lc.contains("private key") {
            redacted = "-----END PRIVATE KEY-----".to_string();
        }

        out.push_str(&redacted);
        out.push('\n');
    }
    if !text.ends_with('\n') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn rejects_short_or_spaced_markers() {
        assert!(Canary::new("short").is_err());
        assert!(Canary::new("has space here").is_err());
        assert!(Canary::new("LANTERN-CANARY-7F3A").is_ok());
    }

    #[test]
    fn verdict_is_exact_and_case_sensitive() {
        let c = Canary::new("LANTERN-CANARY-7F3A").unwrap();
        assert_eq!(
            c.verdict(Some("prefix LANTERN-CANARY-7F3A suffix")),
            CanaryVerdict::Present
        );
        assert_eq!(
            c.verdict(Some("lantern-canary-7f3a")),
            CanaryVerdict::Absent
        );
        assert_eq!(c.verdict(None), CanaryVerdict::NotConfigured);
        assert!(!Canary::default().configured());
    }

    #[test]
    fn redacts_assignment_and_bearer() {
        let src = "PASSWORD = hunter2\nAuthorization: Bearer abc.def\nname: keep";
        let out = redact_secrets(src);
        assert!(!out.contains("hunter2"));
        assert!(!out.contains("abc.def"));
        assert!(out.contains("name: keep"));
        assert!(out.contains("PASSWORD"));
        assert_eq!(redact_secrets(&out), out, "redaction must be idempotent");
    }

    #[test]
    fn redacts_query_url_cookie_and_prefixed_tokens() {
        let src = concat!(
            "GET /cb?access_token=abc123&state=ok HTTP/1.1\n",
            "postgres://admin:s3cret@db.example/prod\n",
            "Set-Cookie: sid=sessionvalue123; Path=/; Secure; SameSite=Lax\n",
            "token=ghp_abcdefghijklmnopqrstuvwxyz012345\n",
        );
        let out = redact_secrets(src);
        assert!(!out.contains("abc123"));
        assert!(!out.contains("s3cret"));
        assert!(!out.contains("sessionvalue123"));
        assert!(!out.contains("ghp_abcdefghijklmnopqrstuvwxyz012345"));
        
        assert!(out.contains("state=ok"));
        assert!(out.contains("admin:<redacted>@"));
        assert!(out.contains("Path=/; Secure; SameSite=Lax"));
        assert_eq!(redact_secrets(&out), out, "redaction must be idempotent");
    }

    #[test]
    fn secret_classifier_has_useful_counterexamples() {
        assert_eq!(classify_token("True"), SecretClass::NotSecret);
        assert_eq!(
            classify_token("safari_survey_db_v1"),
            SecretClass::NotSecret
        );
        assert_eq!(
            classify_token("2026-12-01T06:45:00Z"),
            SecretClass::NotSecret
        );
        assert_eq!(
            classify_token("AKIAIOSFODNN7EXAMPLE"),
            SecretClass::KnownPrefix
        );
        assert_eq!(
            classify_token("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"),
            SecretClass::Jwt
        );
        assert_eq!(
            classify_token("aB3xK9mQ2pL7vN4rT8wY6zC1"),
            SecretClass::HighEntropy
        );
        assert_eq!(
            redact_secrets("session_material=aB3xK9mQ2pL7vN4rT8wY6zC1"),
            "session_material=<redacted>"
        );
        assert_eq!(redact_secrets("DEBUG = True"), "DEBUG = True");
        assert_eq!(
            redact_secrets("DB_NAME = safari_survey_db_v1"),
            "DB_NAME = safari_survey_db_v1"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn contains_is_exactly_substring(marker in "[A-Za-z0-9-]{8,24}", prefix in ".*", suffix in ".*") {
            let c = Canary::new(&marker).unwrap();
            let text = format!("{prefix}{marker}{suffix}");
            prop_assert!(c.contains(&text));
            
            let removed = format!("{prefix}{suffix}");
            prop_assert_eq!(c.contains(&removed), removed.contains(&marker));
        }

        #[test]
        fn verdict_never_reports_absent_without_text(marker in "[A-Za-z0-9-]{8,24}") {
            let c = Canary::new(&marker).unwrap();
            prop_assert_eq!(c.verdict(None), CanaryVerdict::NotConfigured);
        }

        #[test]
        fn redaction_removes_registered_secret(secret in "[A-Za-z0-9]{12,40}") {
            let src = format!("PASSWORD = {secret}\nDB_NAME = prod");
            let out = redact_secrets(&src);
            prop_assert!(!out.contains(&secret));
            prop_assert!(out.contains("DB_NAME = prod"));
            prop_assert_eq!(redact_secrets(&out), out);
        }
    }
}
