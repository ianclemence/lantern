//! Live model discovery.
//!
//! A provider's own model list is the menu; the curated preset list is only
//! the offline fallback and the source of a sensible default. Discovery reads
//! metadata only (no prompt, no user data, no cost), is cached per provider
//! and keyed to the credential that fetched it, and never blocks a caller for
//! more than a few seconds.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DISCOVERY_TIMEOUT_SECS: u64 = 6;
pub const LIVE_TTL_SECS: i64 = 6 * 3600;
pub const FAIL_TTL_SECS: i64 = 5 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    OpenAi,
    Anthropic,
    Ollama,
}

/// One provider endpoint to ask.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub provider: String,
    pub base_url: String,
    pub api_key: String,
    pub kind: Kind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderModels {
    pub provider: String,
    pub models: Vec<String>,
    /// `live` when fetched from the provider, `catalog` when it is the
    /// built-in fallback.
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub fetched_at: i64,
}

impl ProviderModels {
    pub fn live(&self) -> bool {
        self.source == "live"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct Cache {
    #[serde(default)]
    entries: HashMap<String, Entry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    fingerprint: String,
    models: Vec<String>,
    source: String,
    error: Option<String>,
    fetched_at: i64,
    expires_at: i64,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// A stable fingerprint of the endpoint + credential, so changing either
/// re-discovers immediately. Not a secret: a plain FNV-1a over the pair.
fn fingerprint(ep: &Endpoint) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in ep
        .base_url
        .as_bytes()
        .iter()
        .chain(b"\n")
        .chain(ep.api_key.as_bytes())
    {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    format!("{hash:016x}")
}

fn auth(req: reqwest::RequestBuilder, ep: &Endpoint) -> reqwest::RequestBuilder {
    match ep.kind {
        Kind::OpenAi => req.bearer_auth(&ep.api_key),
        Kind::Anthropic => req
            .header("x-api-key", &ep.api_key)
            .header("anthropic-version", "2023-06-01"),
        Kind::Ollama => req,
    }
}

async fn fetch(ep: &Endpoint) -> Result<Vec<String>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(DISCOVERY_TIMEOUT_SECS))
        .connect_timeout(Duration::from_secs(4))
        .user_agent(concat!("lantern/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("building the discovery client")?;
    let base = ep.base_url.trim_end_matches('/');
    let (url, key) = match ep.kind {
        Kind::OpenAi => (format!("{base}/models"), "data"),
        Kind::Anthropic => {
            let url = if base.ends_with("/v1") {
                format!("{base}/models")
            } else {
                format!("{base}/v1/models")
            };
            (url, "data")
        }
        Kind::Ollama => {
            let root = base.strip_suffix("/v1").unwrap_or(base);
            (format!("{root}/api/tags"), "models")
        }
    };
    let resp = auth(client.get(&url), ep)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let snippet: String = text.chars().take(200).collect();
        anyhow::bail!("{status}: {snippet}");
    }
    let value: serde_json::Value =
        serde_json::from_str(&text).context("decoding the model list")?;
    let mut out = Vec::new();
    if let Some(items) = value.get(key).and_then(|v| v.as_array()) {
        for item in items {
            let id = item
                .get("id")
                .or_else(|| item.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if !id.is_empty() {
                out.push(id.to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Discover every endpoint, using the cache where it is fresh. `refresh`
/// ignores freshness (it still writes the cache).
pub async fn discover(eps: &[Endpoint], cache_path: &Path, refresh: bool) -> Vec<ProviderModels> {
    let mut cache: Cache = std::fs::read_to_string(cache_path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let mut out = Vec::new();
    for ep in eps {
        let fp = fingerprint(ep);
        if !refresh {
            if let Some(entry) = cache.entries.get(&ep.provider) {
                if entry.fingerprint == fp && entry.expires_at > now() {
                    out.push(ProviderModels {
                        provider: ep.provider.clone(),
                        models: entry.models.clone(),
                        source: entry.source.clone(),
                        error: entry.error.clone(),
                        fetched_at: entry.fetched_at,
                    });
                    continue;
                }
            }
        }
        let (models, source, error, ttl) = match fetch(ep).await {
            Ok(models) if !models.is_empty() => (models, "live".to_string(), None, LIVE_TTL_SECS),
            Ok(_) => (
                catalog(&ep.provider),
                "catalog".to_string(),
                Some("the provider returned an empty list".to_string()),
                FAIL_TTL_SECS,
            ),
            Err(e) => (
                catalog(&ep.provider),
                "catalog".to_string(),
                Some(format!("{e:#}")),
                FAIL_TTL_SECS,
            ),
        };
        let fetched = now();
        cache.entries.insert(
            ep.provider.clone(),
            Entry {
                fingerprint: fp,
                models: models.clone(),
                source: source.clone(),
                error: error.clone(),
                fetched_at: fetched,
                expires_at: fetched + ttl,
            },
        );
        out.push(ProviderModels {
            provider: ep.provider.clone(),
            models,
            source,
            error,
            fetched_at: fetched,
        });
    }
    if let Some(parent) = cache_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(body) = serde_json::to_string_pretty(&cache) {
        let _ = std::fs::write(cache_path, body);
    }
    out
}

/// The built-in fallback list: the curated preset catalog.
pub fn catalog(provider: &str) -> Vec<String> {
    lantern_core::providers::by_id(provider)
        .map(|p| p.models.iter().map(|m| m.to_string()).collect())
        .unwrap_or_default()
}

/// `provider:model` or a bare model name resolved against the current
/// provider.
pub fn parse_target(target: &str, current_provider: &str) -> (String, String) {
    let t = target.trim();
    if let Some((provider, model)) = t.split_once(':').or_else(|| t.split_once('/')) {
        if lantern_core::providers::by_id(provider).is_some() {
            return (provider.to_string(), model.to_string());
        }
    }
    (current_provider.to_string(), t.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_change_with_endpoint_or_key() {
        let a = Endpoint {
            provider: "p".into(),
            base_url: "https://a".into(),
            api_key: "k1".into(),
            kind: Kind::OpenAi,
        };
        let mut b = a.clone();
        b.api_key = "k2".into();
        assert_ne!(fingerprint(&a), fingerprint(&b));
        let mut c = a.clone();
        c.base_url = "https://b".into();
        assert_ne!(fingerprint(&a), fingerprint(&c));
    }

    #[test]
    fn targets_parse_with_or_without_a_provider() {
        assert_eq!(
            parse_target("deepseek:deepseek-flash", "openai"),
            ("deepseek".into(), "deepseek-flash".into())
        );
        assert_eq!(
            parse_target("claude-sonnet-5", "anthropic"),
            ("anthropic".into(), "claude-sonnet-5".into())
        );
        // A slash that is not a known provider is part of the model id.
        assert_eq!(
            parse_target("meta/llama-3.3", "nvidia"),
            ("nvidia".into(), "meta/llama-3.3".into())
        );
    }

    #[test]
    fn catalog_is_never_empty_for_a_known_provider() {
        assert!(!catalog("deepseek").is_empty());
        assert!(catalog("no-such-provider").is_empty());
    }
}
