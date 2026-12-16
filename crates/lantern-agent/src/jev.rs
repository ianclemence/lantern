//! Jev (TypeSafe System One) client — the swarm's decision member.
//!
//! Jev does not generate text. It answers typed questions about supplied
//! state with calibrated probabilities: `noul` (probability a statement is
//! true), `choice` (pick one option, with confidence + probabilities), and
//! `score` (rubric rating). Lantern uses it where a fast, structured
//! judgment beats asking the generation model to grade its own homework:
//!
//! * **Router** — classify the operator's directive into an engagement
//!   profile (only ever overriding a `General` heuristic result, and only
//!   at high confidence).
//! * **Findings judge** — after deterministic reproduce-twice verification,
//!   ask Jev whether the quoted evidence actually supports the finding; a
//!   clear no (p < 0.30) sends it to needs-review.
//!
//! Both uses are advisory layers *alongside* deterministic checks, never
//! instead of them: scope, the offensive gate, and reproduce-twice remain
//! code, and every Jev failure is swallowed to a no-op. The client is
//! inert unless an API key is present in the environment
//! (`TYPESAFE_API_KEY`, falling back to `JEV_API_KEY`); the key is read
//! from the environment only and never stored in the database, config
//! files, or traces.

use anyhow::{anyhow, Context};
use serde_json::{json, Value};
use std::time::Duration;

/// How much state one question may carry. Jev's binding limit is ~32k
/// tokens for state + the longest question; characters are the cheap
/// conservative proxy used everywhere else in this workspace.
const MAX_STATE_CHARS: usize = 8_000;

#[derive(Debug, Clone)]
pub struct JevConfig {
    api_key: String,
    base_url: String,
    model: String,
}

impl JevConfig {
    /// Build from the environment. `None` when no key is set — every
    /// caller treats that as "Jev is not on the team today".
    pub fn from_env() -> Option<Self> {
        let api_key = std::env::var("TYPESAFE_API_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                std::env::var("JEV_API_KEY")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            })?;
        let base_url = std::env::var("TYPESAFE_BASE_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "https://api.typesafe.ai".to_string());
        let model = std::env::var("JEV_MODEL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "jev-latest".to_string());
        Some(Self {
            api_key,
            base_url: base_url.trim_end_matches('/').to_string(),
            model,
        })
    }

    /// Whether a key is configured (never prints the key itself).
    pub fn configured() -> bool {
        Self::from_env().is_some()
    }
}

pub struct JevClient {
    client: reqwest::Client,
    cfg: JevConfig,
}

/// One `choice` answer: the pick, its confidence, and the full
/// probability distribution (thresholds are applied by callers in code).
#[derive(Debug, Clone)]
pub struct ChoiceAnswer {
    pub choice: String,
    pub confidence: f64,
    pub probabilities: std::collections::BTreeMap<String, f64>,
}

impl JevClient {
    pub fn from_env() -> Option<Self> {
        let cfg = JevConfig::from_env()?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("lantern/", env!("CARGO_PKG_VERSION")))
            .build()
            .ok()?;
        Some(Self { client, cfg })
    }

    pub fn with_config(cfg: JevConfig) -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("lantern/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building Jev http client")?;
        Ok(Self { client, cfg })
    }

    /// Ask one yes/no question about `state`; returns P(yes) in [0, 1].
    pub async fn noul(
        &self,
        state: &str,
        question: &str,
        criteria_true: Option<&str>,
        criteria_false: Option<&str>,
    ) -> anyhow::Result<f64> {
        let mut q = json!({"type": "noul", "instructions": question});
        if criteria_true.is_some() || criteria_false.is_some() {
            q["criteria"] = json!({
                "true": criteria_true,
                "false": criteria_false,
            });
        }
        let answers = self.ask(state, json!({"q": q})).await?;
        parse_noul(&answers, "q").ok_or_else(|| anyhow!("jev returned no noul answer"))
    }

    /// Ask one pick-one question; returns the choice with confidence.
    pub async fn choice(
        &self,
        state: &str,
        question: &str,
        criteria: &[(&str, &str)],
    ) -> anyhow::Result<ChoiceAnswer> {
        let map: serde_json::Map<String, Value> = criteria
            .iter()
            .map(|(k, v)| (k.to_string(), json!(v)))
            .collect();
        let answers = self
            .ask(
                state,
                json!({"q": {"type": "choice", "instructions": question, "criteria": map}}),
            )
            .await?;
        parse_choice(&answers, "q").ok_or_else(|| anyhow!("jev returned no choice answer"))
    }

    async fn ask(&self, state: &str, questions: Value) -> anyhow::Result<Value> {
        let state: String = state.chars().take(MAX_STATE_CHARS).collect();
        let url = format!("{}/v1/systemone", self.cfg.base_url);
        let resp = self
            .client
            .post(&url)
            .bearer_auth(&self.cfg.api_key)
            .json(&json!({
                "model": self.cfg.model,
                "state": state,
                "questions": questions,
            }))
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            // Never echo the key or the state back into logs unbounded.
            let snippet: String = text.chars().take(300).collect();
            anyhow::bail!("jev http {status}: {snippet}");
        }
        let v: Value = serde_json::from_str(&text).context("decoding Jev response")?;
        Ok(v.get("answers").cloned().unwrap_or(Value::Null))
    }
}

fn parse_noul(answers: &Value, name: &str) -> Option<f64> {
    let p = answers.get(name)?.get("noul")?.as_f64()?;
    Some(p.clamp(0.0, 1.0))
}

fn parse_choice(answers: &Value, name: &str) -> Option<ChoiceAnswer> {
    let a = answers.get(name)?;
    let choice = a.get("choice")?.as_str()?.to_string();
    let confidence = a.get("confidence").and_then(|c| c.as_f64()).unwrap_or(0.0);
    let mut probabilities = std::collections::BTreeMap::new();
    if let Some(map) = a.get("probabilities").and_then(|p| p.as_object()) {
        for (k, v) in map {
            if let Some(p) = v.as_f64() {
                probabilities.insert(k.clone(), p);
            }
        }
    }
    Some(ChoiceAnswer {
        choice,
        confidence,
        probabilities,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nulled_env_means_not_configured() {
        // Save/restore so a developer shell with a real key cannot make
        // this test (or neighbours reading the same vars) flaky.
        let saved: Vec<(&str, Option<String>)> = ["TYPESAFE_API_KEY", "JEV_API_KEY"]
            .iter()
            .map(|k| (*k, std::env::var(k).ok()))
            .collect();
        std::env::remove_var("TYPESAFE_API_KEY");
        std::env::remove_var("JEV_API_KEY");
        assert!(JevConfig::from_env().is_none());
        assert!(!JevConfig::configured());
        for (k, v) in saved {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }

    #[test]
    fn parses_noul_and_choice_answers() {
        let answers = json!({
            "supported": {"type": "noul", "noul": 0.91},
            "profile": {"type": "choice", "choice": "webapp", "confidence": 1.0,
                        "probabilities": {"webapp": 1.0, "network": 0.0}}
        });
        assert_eq!(parse_noul(&answers, "supported"), Some(0.91));
        assert_eq!(parse_noul(&answers, "missing"), None);
        let c = parse_choice(&answers, "profile").expect("choice parses");
        assert_eq!(c.choice, "webapp");
        assert_eq!(c.confidence, 1.0);
        assert_eq!(c.probabilities.get("webapp"), Some(&1.0));
    }

    #[test]
    fn noul_probability_is_clamped() {
        let answers = json!({"q": {"type": "noul", "noul": 1.7}});
        assert_eq!(parse_noul(&answers, "q"), Some(1.0));
    }
}
