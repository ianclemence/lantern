use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretRecord {
    pub name: String,
    pub kind: String,
    pub value: String,
    pub redacted: String,
}

#[derive(Debug, Clone)]
pub struct EvidenceVault {
    root: PathBuf,
}

impl EvidenceVault {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.root.join("evidence").join("blobs")
    }

    pub fn secrets_path(&self) -> PathBuf {
        self.root.join("evidence").join("secrets.json")
    }

    pub fn redacted_secrets_path(&self) -> PathBuf {
        self.root.join("evidence").join("secrets.redacted.json")
    }

    pub fn put_raw(&self, bytes: &[u8]) -> io::Result<String> {
        let hash = hex::encode(Sha256::digest(bytes));
        let dir = self.blobs_dir();
        fs::create_dir_all(&dir)?;
        let path = dir.join(&hash);
        if !path.exists() {
            let tmp = dir.join(format!(".{hash}.{}.tmp", std::process::id()));
            fs::write(&tmp, bytes)?;
            fs::rename(&tmp, &path)?;
        }
        Ok(hash)
    }

    pub fn get_raw(&self, hash: &str) -> io::Result<Vec<u8>> {
        let clean: String = hash
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_ascii_lowercase();
        if clean.len() < 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid content hash",
            ));
        }
        fs::read(self.blobs_dir().join(clean))
    }

    pub fn raw_path(&self, hash: &str) -> PathBuf {
        self.blobs_dir().join(hash)
    }

    pub fn load_secret_values(&self) -> BTreeMap<String, String> {
        let Ok(text) = fs::read_to_string(self.secrets_path()) else {
            return BTreeMap::new();
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            return BTreeMap::new();
        };
        value
            .as_object()
            .map(|map| {
                map.iter()
                    .filter_map(|(k, v)| {
                        v.as_str()
                            .or_else(|| v.get("value").and_then(Value::as_str))
                            .map(|s| (k.clone(), s.to_string()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn load_secret_records(&self) -> Vec<SecretRecord> {
        let Ok(text) = fs::read_to_string(self.secrets_path()) else {
            return Vec::new();
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            return Vec::new();
        };
        let Some(map) = value.as_object() else {
            return Vec::new();
        };
        map.iter()
            .filter_map(|(name, item)| {
                let value = item
                    .get("value")
                    .and_then(Value::as_str)
                    .or_else(|| item.as_str())?;
                Some(SecretRecord {
                    name: name.clone(),
                    kind: item
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("secret")
                        .to_string(),
                    value: value.to_string(),
                    redacted: item
                        .get("redacted")
                        .and_then(Value::as_str)
                        .unwrap_or("<redacted>")
                        .to_string(),
                })
            })
            .collect()
    }

    pub fn register_secrets_from(&self, text: &str) -> io::Result<Vec<SecretRecord>> {
        self.register_secrets_batch([text])
    }

    pub fn register_secrets_batch<'a, I>(&self, texts: I) -> io::Result<Vec<SecretRecord>>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut found = Vec::new();
        for text in texts {
            for record in extract_secrets(text) {
                if !found.iter().any(|r: &SecretRecord| r.value == record.value && r.name == record.name) {
                    found.push(record);
                }
            }
        }
        if found.is_empty() {
            return Ok(found);
        }
        for record in &found {
            let _ = self.put_raw(record.value.as_bytes());
        }
        let mut existing = self.load_secret_value_map();
        let mut changed = false;
        for record in &found {
            let current = existing.get(&record.name).and_then(|v| {
                v.get("value")
                    .and_then(Value::as_str)
                    .or_else(|| v.as_str())
            });
            if current != Some(record.value.as_str()) {
                existing.insert(
                    record.name.clone(),
                    json!({
                        "kind": record.kind,
                        "value": record.value,
                        "redacted": record.redacted,
                    }),
                );
                changed = true;
            }
        }
        if changed {
            self.write_secret_maps(&existing)?;
        }
        Ok(found)
    }

    fn load_secret_value_map(&self) -> BTreeMap<String, Value> {
        let Ok(text) = fs::read_to_string(self.secrets_path()) else {
            return BTreeMap::new();
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            return BTreeMap::new();
        };
        value
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect::<BTreeMap<_, _>>()
            })
            .unwrap_or_default()
    }

    fn write_secret_maps(&self, existing: &BTreeMap<String, Value>) -> io::Result<()> {
        let dir = self.root.join("evidence");
        fs::create_dir_all(&dir)?;
        let mut raw = Map::new();
        let mut redacted = Map::new();
        for record in extract_secrets_from_secret_objects(existing) {
            raw.insert(
                record.name.clone(),
                json!({
                    "kind": record.kind,
                    "value": record.value,
                    "redacted": record.redacted,
                }),
            );
            redacted.insert(
                record.name.clone(),
                json!({
                    "kind": record.kind,
                    "redacted": record.redacted,
                }),
            );
        }
        self.atomic_write(&self.secrets_path(), &Value::Object(raw).to_string(), true)?;
        self.atomic_write(
            &self.redacted_secrets_path(),
            &serde_json::to_string_pretty(&Value::Object(redacted)).unwrap_or_default(),
            false,
        )
    }

    fn atomic_write(&self, path: &Path, text: &str, private: bool) -> io::Result<()> {
        let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
        fs::write(&tmp, text)?;
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        }
        let _ = private;
        fs::rename(tmp, path)
    }

    pub fn substitute(&self, text: &str) -> String {
        let values = self.load_secret_values();
        substitute_secrets(text, &values)
    }

    pub fn list_secret_names(&self) -> Vec<String> {
        self.load_secret_records()
            .into_iter()
            .map(|s| s.name)
            .collect()
    }
}

fn extract_secrets_from_secret_objects(
    existing: &BTreeMap<String, Value>,
) -> Vec<SecretRecord> {
    existing
        .iter()
        .filter_map(|(name, item)| {
            let value = item
                .get("value")
                .and_then(Value::as_str)
                .or_else(|| item.as_str())?;
            Some(SecretRecord {
                name: name.clone(),
                kind: item
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("secret")
                    .to_string(),
                value: value.to_string(),
                redacted: item
                    .get("redacted")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| mask_secret(value)),
            })
        })
        .collect()
}

pub fn mask_secret(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        return "<redacted>".to_string();
    }
    let head: String = chars.iter().take(3).collect();
    let tail: String = chars.iter().rev().take(2).collect::<Vec<_>>().into_iter().rev().collect();
    format!("{head}***{tail}")
}

fn secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    if !k.is_empty()
        && !k.contains("secret")
        && !k.contains("password")
        && !k.contains("passwd")
        && !k.contains("token")
        && !k.contains("api_key")
        && !k.contains("apikey")
        && !k.contains("hmac")
        && !k.contains("private")
        && !k.contains("credential")
        && !k.contains("sso")
        && !k.contains("auth")
        && !k.contains("key")
    {
        return false;
    }
    !matches!(
        k.as_str(),
        "key" | "keyword" | "keyboard" | "monkey" | "donkey" | "hockey" | "turkey"
            | "public_key_path" | "sort_key" | "primary_key" | "foreign_key"
    )
}

fn clean_name(raw: &str) -> String {
    let mut out = String::new();
    let mut last_us = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_us = false;
        } else if !last_us && !out.is_empty() {
            out.push('_');
            last_us = true;
        }
    }
    out.trim_matches('_').chars().take(80).collect()
}

fn looks_secret_value(value: &str) -> bool {
    let v = value.trim().trim_matches(['"', '\'', '`']);
    if v.len() < 4 || v.len() > 4096 {
        return false;
    }
    if v.eq_ignore_ascii_case("true")
        || v.eq_ignore_ascii_case("false")
        || v.eq_ignore_ascii_case("null")
        || v.starts_with("<redacted")
        || v.chars().all(|c| c == '*')
    {
        return false;
    }
    true
}

fn records_from_pair(key: &str, value: &str, kind: &str) -> Option<SecretRecord> {
    if !secret_key(key) || !looks_secret_value(value) {
        return None;
    }
    let name = clean_name(key);
    if name.is_empty() {
        return None;
    }
    let raw = value.trim().trim_matches(['"', '\'', '`']).to_string();
    if raw.len() < 4 {
        return None;
    }
    Some(SecretRecord {
        name,
        kind: kind.to_string(),
        value: raw.clone(),
        redacted: mask_secret(&raw),
    })
}

fn collect_json(value: &Value, prefix: &str, out: &mut Vec<SecretRecord>) {
    match value {
        Value::Object(map) => {
            for (key, val) in map {
                let full = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}_{key}")
                };
                match val {
                    Value::String(s) => {
                        if let Some(rec) = records_from_pair(&full, s, "json") {
                            out.push(rec);
                        } else if let Some(rec) = records_from_pair(key, s, "json") {
                            out.push(rec);
                        }
                    }
                    Value::Number(n) => {
                        if let Some(rec) =
                            records_from_pair(key, &n.to_string(), "json")
                        {
                            out.push(rec);
                        }
                    }
                    other => collect_json(other, &full, out),
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_json(item, prefix, out);
            }
        }
        _ => {}
    }
}

fn collect_env(text: &str, out: &mut Vec<SecretRecord>) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.starts_with("export ") {
            continue;
        }
        if let Some(rec) = records_from_pair(key.trim(), value, "dotenv") {
            out.push(rec);
        }
    }
}

fn collect_headers(text: &str, out: &mut Vec<SecretRecord>) {
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("authorization:") || lower.starts_with("proxy-authorization:") {
            let value = line.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
            if let Some((scheme, token)) = value.split_once(' ') {
                if looks_secret_value(token) {
                    let name = clean_name(&format!("authorization_{scheme}"));
                    let raw = token.trim().to_string();
                    out.push(SecretRecord {
                        name,
                        kind: format!("header:{}", scheme.to_ascii_lowercase()),
                        redacted: mask_secret(&raw),
                        value: raw,
                    });
                }
            }
        } else if lower.starts_with("x-api-key:")
            || lower.starts_with("x-auth-token:")
            || lower.starts_with("api-key:")
            || lower.starts_with("x-access-token:")
        {
            let key = line.split_once(':').map(|(k, _)| k.trim()).unwrap_or("api_key");
            let value = line.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
            if let Some(rec) = records_from_pair(key, value, "header") {
                out.push(rec);
            }
        }
    }
}

fn pattern_regexes() -> &'static [(&'static str, Regex)] {
    static CELL: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    CELL.get_or_init(|| {
        [
            ("jwt", r"\beyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{6,}\b"),
            ("github_token", r"\bgh[pousr]_[0-9A-Za-z]{30,}\b"),
            ("github_pat", r"\bgithub_pat_[0-9A-Za-z_]{20,}\b"),
            ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            ("google_api_key", r"\bAIza[0-9A-Za-z_\-]{30,}\b"),
            ("slack_token", r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b"),
            ("stripe_secret", r"\bsk_live_[0-9A-Za-z]{20,}\b"),
            ("sendgrid_key", r"\bSG\.[0-9A-Za-z_-]{20,}\.[0-9A-Za-z_-]{30,}\b"),
        ]
        .iter()
        .filter_map(|(kind, pat)| Regex::new(pat).ok().map(|re| (*kind, re)))
        .collect()
    })
}

fn assignment_regex() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|hmac[_-]?key|password)\b\s*[:=]\s*["']?([^"'\s,;}]{4,})"#,
        )
        .unwrap_or_else(|_| Regex::new("$^").unwrap())
    })
}

fn collect_patterns(text: &str, out: &mut Vec<SecretRecord>) {
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (kind, re) in pattern_regexes() {
        for (idx, m) in re.find_iter(text).enumerate() {
            let value = m.as_str().to_string();
            if !seen.insert(value.clone()) {
                continue;
            }
            let name = if idx == 0 && !out.iter().any(|r| r.name == *kind) {
                (*kind).to_string()
            } else {
                format!("{kind}_{}", idx + 1)
            };
            out.push(SecretRecord {
                name,
                kind: (*kind).to_string(),
                redacted: mask_secret(&value),
                value,
            });
        }
    }
    let re = assignment_regex();
    for cap in re.captures_iter(text) {
        if let (Some(key), Some(value)) = (cap.get(1), cap.get(2)) {
            if let Some(rec) = records_from_pair(key.as_str(), value.as_str(), "pattern") {
                if !out.iter().any(|r| r.value == rec.value && r.name == rec.name) {
                    out.push(rec);
                }
            }
        }
    }
}

pub fn extract_secrets(text: &str) -> Vec<SecretRecord> {
    let lower = text.to_ascii_lowercase();
    let indicators = [
        "password", "secret", "token", "api_key", "apikey", "authorization", "hmac", "key",
        "bearer", "ghp_", "github_pat_", "eyj", "akia", "asia", "aiza", "xox", "sk_live_",
        "sg.", "private key",
    ];
    if !indicators.iter().any(|needle| lower.contains(needle)) {
        return Vec::new();
    }
    let mut out = Vec::new();
    collect_env(text, &mut out);
    collect_headers(text, &mut out);
    collect_patterns(text, &mut out);
    for chunk in split_json_values(text) {
        if let Ok(value) = serde_json::from_str::<Value>(&chunk) {
            collect_json(&value, "", &mut out);
        }
    }
    dedup_records(out)
}

fn dedup_records(items: Vec<SecretRecord>) -> Vec<SecretRecord> {
    let mut out: Vec<SecretRecord> = Vec::new();
    for item in items {
        if item.value.trim().is_empty() {
            continue;
        }
        if let Some(existing) = out.iter().find(|r| r.value == item.value) {
            if existing.name == item.name {
                continue;
            }
        }
        if out.iter().any(|r| r.name == item.name && r.value != item.value) {
            let mut suffix = 2usize;
            loop {
                let candidate = format!("{}_{suffix}", item.name);
                if !out.iter().any(|r| r.name == candidate) {
                    let mut renamed = item.clone();
                    renamed.name = candidate;
                    out.push(renamed);
                    break;
                }
                suffix += 1;
            }
        } else if !out.iter().any(|r| r.name == item.name) {
            out.push(item);
        }
    }
    out
}

fn split_json_values(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return out;
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        out.push(trimmed.to_string());
        return out;
    }
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escape = false;
    let mut start = None;
    for (idx, ch) in text.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' | '[' => {
                if depth == 0 {
                    start = Some(idx);
                }
                depth += 1;
            }
            '}' | ']' => {
                depth -= 1;
                if depth == 0 {
                    if let Some(s) = start.take() {
                        out.push(text[s..=idx].to_string());
                    }
                }
            }
            _ => {}
        }
    }
    out
}

pub fn substitute_secrets(text: &str, secrets: &BTreeMap<String, String>) -> String {
    let mut out = text.to_string();
    for (name, value) in secrets {
        let needle = format!("${{secret:{name}}}");
        if out.contains(&needle) {
            out = out.replace(&needle, value);
        }
    }
    out
}

pub fn add_evidence_fields(
    data: &mut Value,
    request_hash: Option<&str>,
    response_hash: Option<&str>,
) {
    if let Some(map) = data.as_object_mut() {
        if let Some(hash) = request_hash {
            map.insert("request_vault_hash".to_string(), json!(hash));
        }
        if let Some(hash) = response_hash {
            map.insert("response_vault_hash".to_string(), json!(hash));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "lantern-evidence-{tag}-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("t").replace("::", "_")
        ));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn vault_round_trips_full_raw_bytes_by_hash() {
        let root = temp_root("vault");
        let vault = EvidenceVault::new(&root);
        let payload = "x".repeat(200_000);
        let hash = vault.put_raw(payload.as_bytes()).unwrap();
        assert_eq!(hash.len(), 64);
        let got = vault.get_raw(&hash).unwrap();
        assert_eq!(got.len(), payload.len());
        assert_eq!(&got[..], payload.as_bytes());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn extracts_env_json_header_and_token_secrets() {
        let src = concat!(
            "OPS_HMAC_KEY=super_secret_hmac_123\n",
            "SSO_PASSWORD=hunter2pass\n",
            "DEBUG=True\n",
            "Authorization: Bearer abcdefghijklmnop\n",
            "{\"api_key\":\"my_json_api_key_12345\",\"name\":\"keep\"}\n",
            "token ghp_abcdefghijklmnopqrstuvwxyz0123456789\n"
        );
        let found = extract_secrets(src);
        let names: Vec<&str> = found.iter().map(|r| r.name.as_str()).collect();
        assert!(names.contains(&"ops_hmac_key"));
        assert!(names.contains(&"sso_password"));
        assert!(names.iter().any(|n| n.starts_with("authorization")));
        assert!(names.iter().any(|n| n.contains("api_key")));
        assert!(names.contains(&"github_token"));
        assert!(!names.iter().any(|n| n.contains("debug")));
    }

    #[test]
    fn vault_registers_and_substitutes_without_exposing_values() {
        let root = temp_root("sub");
        let vault = EvidenceVault::new(&root);
        let src = "OPS_HMAC_KEY=super_secret_hmac_123\n";
        vault.register_secrets_from(src).unwrap();
        let names = vault.list_secret_names();
        assert!(names.contains(&"ops_hmac_key".to_string()));
        assert_eq!(
            vault.substitute("Bearer ${secret:ops_hmac_key}"),
            "Bearer super_secret_hmac_123"
        );
        let redacted = fs::read_to_string(vault.redacted_secrets_path()).unwrap();
        assert!(!redacted.contains("super_secret_hmac_123"));
        let raw = fs::read_to_string(vault.secrets_path()).unwrap();
        assert!(raw.contains("super_secret_hmac_123"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn mask_never_returns_full_secret() {
        let v = "abcdefghijklmnop";
        let m = mask_secret(v);
        assert_ne!(m, v);
        assert!(!m.contains(v));
    }
}
