//! OpenAI-compatible chat client (DeepSeek is the default endpoint; any
//! compatible base URL works). Reads the key from memory only.

use crate::provider::{BoxFuture, ChatProvider, ChatReply, Effort, Message, Role, ToolCall, Usage};
use anyhow::{anyhow, bail, Context};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// How a provider spells reasoning controls. The normalized `Effort` is
/// translated into exactly the field that provider documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    /// OpenAI and most compatible endpoints: `reasoning_effort`.
    OpenAi,
    /// DeepSeek: `thinking: {type: enabled|disabled}` plus `reasoning_effort`.
    DeepSeek,
    /// OpenRouter: a single `reasoning: {effort}` object.
    OpenRouter,
    /// Alibaba/Qwen: `enable_thinking` plus `thinking_budget`.
    Qwen,
    /// Moonshot/Kimi and Zhipu/GLM: `thinking: {type: enabled|disabled}`.
    ThinkingToggle,
    /// Mistral publishes no reasoning-effort field.
    NoReasoning,
}

pub struct OpenAiCompat {
    client: reqwest::Client,
    base_url: String,
    model: std::sync::Mutex<String>,
    api_key: String,
    name: String,
    retries: u32,
    dialect: Dialect,
}

#[derive(Serialize)]
struct WireMessage<'a> {
    role: &'a str,
    content: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_call_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_calls: Vec<WireToolCall<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning_content: Option<&'a str>,
}

#[derive(Serialize)]
struct WireToolCall<'a> {
    id: &'a str,
    #[serde(rename = "type")]
    kind: &'a str,
    function: WireFunction<'a>,
}

#[derive(Serialize)]
struct WireFunction<'a> {
    name: &'a str,
    arguments: &'a str,
}

#[derive(Serialize)]
struct WireRequest<'a> {
    model: &'a str,
    messages: Vec<WireMessage<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tools: Vec<serde_json::Value>,
    max_tokens: u32,
    temperature: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_format: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning_effort: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    thinking: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enable_thinking: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    thinking_budget: Option<u32>,
    stream: bool,
}

#[derive(Deserialize)]
struct WireResponse {
    model: Option<String>,
    choices: Vec<WireChoice>,
    #[serde(default)]
    usage: Option<WireUsage>,
}

#[derive(Deserialize)]
struct WireChoice {
    finish_reason: Option<String>,
    message: WireAssistant,
}

#[derive(Deserialize)]
struct WireAssistant {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<WireCallOut>>,
    #[serde(default)]
    reasoning_content: Option<String>,
}

#[derive(Deserialize)]
struct WireCallOut {
    id: String,
    function: WireFunctionOut,
}

#[derive(Deserialize)]
struct WireFunctionOut {
    name: String,
    arguments: String,
}

#[derive(Deserialize)]
struct WireUsage {
    #[serde(default)]
    prompt_tokens: u64,
    #[serde(default)]
    completion_tokens: u64,
}

impl OpenAiCompat {
    pub fn new(
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: impl Into<String>,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        let base = base_url.into().trim_end_matches('/').to_string();
        let model = model.into();
        let name = format!("openai-compat:{base}");
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("lantern/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building http client")?;
        Ok(Self {
            client,
            base_url: base,
            model: std::sync::Mutex::new(model),
            api_key: api_key.into(),
            name,
            retries: 2,
            dialect: Dialect::OpenAi,
        })
    }

    pub fn with_dialect(mut self, dialect: Dialect) -> Self {
        self.dialect = dialect;
        self
    }

    pub fn with_model(self, model: impl Into<String>) -> Self {
        *self.model.lock().unwrap_or_else(|e| e.into_inner()) = model.into();
        self
    }

    fn model_name(&self) -> String {
        self.model.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Translate the normalized effort into the fields this provider expects.
    fn reasoning_fields(&self, effort: Option<Effort>) -> ReasoningFields {
        let mut out = ReasoningFields::default();
        let Some(effort) = effort else { return out };
        match self.dialect {
            Dialect::NoReasoning => {}
            Dialect::OpenAi => {
                out.reasoning_effort = Some(effort.openai());
            }
            Dialect::DeepSeek => {
                out.reasoning_effort = Some(effort.openai());
                out.thinking = Some(if effort == Effort::Off {
                    serde_json::json!({"type": "disabled"})
                } else {
                    serde_json::json!({"type": "enabled"})
                });
            }
            Dialect::OpenRouter => {
                out.reasoning = Some(serde_json::json!({"effort": effort.openai()}));
            }
            Dialect::Qwen => {
                out.enable_thinking = Some(effort != Effort::Off);
                if effort != Effort::Off {
                    out.thinking_budget = Some(effort.token_budget());
                }
            }
            Dialect::ThinkingToggle => {
                out.thinking = Some(if effort == Effort::Off {
                    serde_json::json!({"type": "disabled"})
                } else {
                    serde_json::json!({"type": "enabled"})
                });
            }
        }
        out
    }

    fn wire_messages(messages: &[Message]) -> Vec<WireMessage<'_>> {
        messages
            .iter()
            .map(|m| WireMessage {
                role: m.role.as_str(),
                content: &m.content,
                tool_call_id: m.tool_call_id.as_deref(),
                reasoning_content: m.reasoning_content.as_deref(),
                tool_calls: m
                    .tool_calls
                    .iter()
                    .map(|c| WireToolCall {
                        id: &c.id,
                        kind: "function",
                        function: WireFunction {
                            name: &c.name,
                            arguments: &c.arguments,
                        },
                    })
                    .collect(),
            })
            .collect()
    }

    async fn post(&self, body: &WireRequest<'_>) -> anyhow::Result<WireResponse> {
        let url = format!("{}/chat/completions", self.base_url);
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let resp = self
                .client
                .post(&url)
                .bearer_auth(&self.api_key)
                .json(body)
                .send()
                .await
                .with_context(|| format!("POST {url}"))?;

            let status = resp.status();
            let text = crate::fetch::read_capped_text(resp, 16 * 1024 * 1024).await;

            if status.is_success() {
                return serde_json::from_str(&text)
                    .with_context(|| format!("decoding chat completion from {}", self.base_url));
            }

            let retryable = status.as_u16() == 429
                || status.is_server_error()
                || status.as_u16() == 402 /* provider-specific quota blip */;
            if retryable && attempt <= self.retries {
                let delay = Duration::from_millis(400 * u64::from(attempt) * u64::from(attempt));
                tracing::warn!(
                    attempt,
                    status = %status,
                    delay_ms = delay.as_millis() as u64,
                    "llm request failed, retrying"
                );
                tokio::time::sleep(delay).await;
                continue;
            }

            // Never echo the key; the body may quote request metadata only.
            let snippet: String = text.chars().take(400).collect();
            bail!("llm http {status}: {snippet}");
        }
    }
}

#[derive(Default)]
struct ReasoningFields {
    reasoning_effort: Option<&'static str>,
    thinking: Option<serde_json::Value>,
    reasoning: Option<serde_json::Value>,
    enable_thinking: Option<bool>,
    thinking_budget: Option<u32>,
}

impl ChatProvider for OpenAiCompat {
    fn name(&self) -> &str {
        &self.name
    }

    fn set_model(&self, model: &str) {
        *self.model.lock().unwrap_or_else(|e| e.into_inner()) = model.to_string();
    }

    fn chat<'a>(
        &'a self,
        request: crate::provider::ChatRequest,
    ) -> BoxFuture<'a, anyhow::Result<ChatReply>> {
        Box::pin(async move {
            let tools: Vec<serde_json::Value> = request.tools.iter().map(|t| t.wire()).collect();
            let model = request.model.clone().unwrap_or_else(|| self.model_name());
            let reasoning = self.reasoning_fields(request.effort);
            let body = WireRequest {
                model: &model,
                messages: Self::wire_messages(&request.messages),
                tools,
                max_tokens: request.max_tokens,
                temperature: request.temperature,
                response_format: request
                    .json_mode
                    .then(|| serde_json::json!({"type": "json_object"})),
                reasoning_effort: reasoning.reasoning_effort,
                thinking: reasoning.thinking,
                reasoning: reasoning.reasoning,
                enable_thinking: reasoning.enable_thinking,
                thinking_budget: reasoning.thinking_budget,
                stream: false,
            };

            let resp: WireResponse = self.post(&body).await?;
            let Some(choice) = resp.choices.into_iter().next() else {
                return Err(anyhow!("llm returned no choices"));
            };

            let calls = choice
                .message
                .tool_calls
                .unwrap_or_default()
                .into_iter()
                .map(|c| ToolCall {
                    id: c.id,
                    name: c.function.name,
                    arguments: c.function.arguments,
                })
                .collect();

            let message = Message {
                role: Role::Assistant,
                content: choice.message.content.unwrap_or_default(),
                tool_call_id: None,
                tool_calls: calls,
                reasoning_content: choice.message.reasoning_content,
            };

            Ok(ChatReply {
                message,
                finish_reason: choice.finish_reason.unwrap_or_else(|| "stop".into()),
                usage: resp.usage.map(|u| Usage {
                    input_tokens: u.prompt_tokens,
                    output_tokens: u.completion_tokens,
                }),
                model: resp.model.unwrap_or(model),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_message_carries_tool_calls() {
        let msgs = vec![
            Message::system("s"),
            Message::assistant_with_calls(
                "calling",
                vec![ToolCall {
                    id: "c1".into(),
                    name: "dns".into(),
                    arguments: "{\"host\":\"x\"}".into(),
                }],
            ),
            Message::tool("c1", "93.184.216.34"),
        ];
        let wire = OpenAiCompat::wire_messages(&msgs);
        let json = serde_json::to_string(&wire).unwrap();
        assert!(json.contains("\"tool_calls\""));
        assert!(json.contains("tool_call_id"));
        assert!(json.contains("93.184.216.34"));
        assert!(!json.contains("null"));
    }

    #[test]
    fn reasoning_content_round_trips_on_the_wire() {
        let mut assistant = Message::assistant_with_calls(
            "calling",
            vec![ToolCall {
                id: "c1".into(),
                name: "dns".into(),
                arguments: "{}".into(),
            }],
        );
        assistant.reasoning_content = Some("thinking text".into());
        let messages = vec![assistant.clone()];
        let wire = OpenAiCompat::wire_messages(&messages);
        let json = serde_json::to_string(&wire).unwrap();
        assert!(
            json.contains("\"reasoning_content\":\"thinking text\""),
            "{json}"
        );
        let kept = Message::assistant_from(&assistant);
        assert_eq!(kept.reasoning_content.as_deref(), Some("thinking text"));
        assert_eq!(kept.tool_calls.len(), 1);
    }

    #[test]
    fn reasoning_controls_follow_each_dialect() {
        let client = |d| {
            OpenAiCompat::new("https://x.invalid", "m", "k", Duration::from_secs(1))
                .unwrap()
                .with_dialect(d)
        };
        let f = client(Dialect::DeepSeek).reasoning_fields(Some(Effort::High));
        assert_eq!(f.reasoning_effort, Some("high"));
        assert_eq!(f.thinking.unwrap()["type"], "enabled");

        let f = client(Dialect::OpenAi).reasoning_fields(Some(Effort::Off));
        assert_eq!(f.reasoning_effort, Some("none"));
        assert!(f.thinking.is_none());

        let f = client(Dialect::OpenRouter).reasoning_fields(Some(Effort::Low));
        assert_eq!(f.reasoning.unwrap()["effort"], "low");

        let f = client(Dialect::Qwen).reasoning_fields(Some(Effort::Max));
        assert_eq!(f.enable_thinking, Some(true));
        assert_eq!(f.thinking_budget, Some(31_999));

        let f = client(Dialect::NoReasoning).reasoning_fields(Some(Effort::High));
        assert!(f.reasoning_effort.is_none() && f.thinking.is_none());

        // No effort means "provider default" and must add nothing.
        let f = client(Dialect::DeepSeek).reasoning_fields(None);
        assert!(f.reasoning_effort.is_none() && f.thinking.is_none());
    }

    #[test]
    fn builds_without_network() {
        let c = OpenAiCompat::new(
            "https://example.invalid",
            "deepseek-flash",
            "key",
            Duration::from_secs(5),
        );
        assert!(c.is_ok());
        assert_eq!(c.unwrap().name, "openai-compat:https://example.invalid");
    }
}
