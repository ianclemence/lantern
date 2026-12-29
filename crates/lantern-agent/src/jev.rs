

use anyhow::{anyhow, Context};
use serde_json::{json, Value};
use std::time::Duration;

const MAX_STATE_CHARS: usize = 8_000;

#[derive(Debug, Clone)]
pub struct JevConfig {
    api_key: String,
    base_url: String,
    model: String,
}

impl JevConfig {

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

    pub fn configured() -> bool {
        Self::from_env().is_some()
    }
}

pub struct JevClient {
    client: reqwest::Client,
    cfg: JevConfig,
}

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
