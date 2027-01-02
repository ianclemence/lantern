

use crate::provider::{
    BoxFuture, ChatProvider, ChatReply, Effort, Message, Role, StreamEvent, StreamSink,
    ToolCall, Usage,
};
use anyhow::{anyhow, bail, Context};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    
    OpenAi,
    
    DeepSeek,
    
    OpenRouter,
    
    Qwen,
    
    ThinkingToggle,
    
    NoReasoning,
}

impl Dialect {
    pub fn parse(name: &str) -> Option<Dialect> {
        match name {
            "openai" => Some(Dialect::OpenAi),
            "deepseek" => Some(Dialect::DeepSeek),
            "openrouter" => Some(Dialect::OpenRouter),
            "qwen" => Some(Dialect::Qwen),
            "thinking_toggle" => Some(Dialect::ThinkingToggle),
            "no_reasoning" => Some(Dialect::NoReasoning),
            _ => None,
        }
    }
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
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_options: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct WireResponse {
    model: Option<String>,
    #[serde(default)]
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

    fn cumulative_tool_args(&self) -> bool {
        matches!(self.dialect, Dialect::NoReasoning)
    }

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
                let parsed_value = serde_json::from_str::<serde_json::Value>(&text);
                let parse_result = match parsed_value {
                    Ok(value) => {
                        let has_choices = value
                            .get("choices")
                            .and_then(|c| c.as_array())
                            .map(|a| !a.is_empty())
                            .unwrap_or(false);
                        if !has_choices {
                            Err(anyhow!("llm returned no choices (missing field `choices`)"))
                        } else {
                            serde_json::from_value::<WireResponse>(value).map_err(|e| e.into())
                        }
                    }
                    Err(e) => Err(anyhow!("chat completion body undecodable: {e}")),
                };
                match parse_result {
                    Ok(parsed) => return Ok(parsed),
                    Err(e) => {
                        if attempt <= self.retries {
                            let delay =
                                Duration::from_millis(400 * u64::from(attempt) * u64::from(attempt));
                            tracing::warn!(
                                attempt,
                                delay_ms = delay.as_millis() as u64,
                                error = %e,
                                "chat completion response lacked usable choices/body, retrying"
                            );
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                        return Err(e).with_context(|| {
                            format!("decoding chat completion from {}", self.base_url)
                        });
                    }
                }
            }

            let retryable = status.as_u16() == 429
                || status.is_server_error()
                || status.as_u16() == 402 ;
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

            let snippet: String = text.chars().take(400).collect();
            bail!("llm http {status}: {snippet}");
        }
    }

    async fn post_stream<F: FnMut(&str)>(
        &self,
        body: &WireRequest<'_>,
        on_line: &mut F,
    ) -> anyhow::Result<()> {
        let url = format!("{}/chat/completions", self.base_url);
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let resp = match self
                .client
                .post(&url)
                .bearer_auth(&self.api_key)
                .json(body)
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    if attempt <= self.retries {
                        let delay =
                            Duration::from_millis(400 * u64::from(attempt) * u64::from(attempt));
                        tracing::warn!(
                            attempt,
                            delay_ms = delay.as_millis() as u64,
                            error = %e,
                            "llm stream connection failed before a response, retrying"
                        );
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Err(e).with_context(|| format!("POST {url}"));
                }
            };

            let status = resp.status();
            if status.is_success() {
                let mut lines_seen = 0usize;
                let mut counted = |line: &str| {
                    lines_seen += 1;
                    on_line(line);
                };
                match crate::fetch::read_sse_lines(resp, 16 * 1024 * 1024, &mut counted).await {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        if lines_seen == 0 && attempt <= self.retries {
                            let delay =
                                Duration::from_millis(400 * u64::from(attempt) * u64::from(attempt));
                            tracing::warn!(
                                attempt,
                                delay_ms = delay.as_millis() as u64,
                                error = %e,
                                "stream produced no usable lines before failing, retrying"
                            );
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                        return Err(e);
                    }
                }
            }

            let text = crate::fetch::read_capped_text(resp, 64 * 1024).await;
            let retryable =
                status.as_u16() == 429 || status.is_server_error() || status.as_u16() == 402;
            if retryable && attempt <= self.retries {
                let delay = Duration::from_millis(400 * u64::from(attempt) * u64::from(attempt));
                tracing::warn!(
                    attempt,
                    status = %status,
                    delay_ms = delay.as_millis() as u64,
                    "llm stream request failed, retrying"
                );
                tokio::time::sleep(delay).await;
                continue;
            }
            let snippet: String = text.chars().take(400).collect();
            bail!("llm http {status}: {snippet}");
        }
    }
}

#[derive(Default)]
struct StreamState {
    text: String,
    reasoning: String,
    calls: Vec<ToolCall>,

    cumulative: bool,
    finish_reason: Option<String>,
    usage: Option<Usage>,
    model: Option<String>,
}

fn apply_stream_chunk(state: &mut StreamState, payload: &str, sink: &StreamSink) {
    if payload == "[DONE]" {
        return;
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) else {
        return;
    };
    if let Some(m) = v.get("model").and_then(|m| m.as_str()) {
        state.model = Some(m.to_string());
    }
    if let Some(u) = v.get("usage").filter(|u| !u.is_null()) {
        state.usage = Some(Usage {
            input_tokens: u
                .get("prompt_tokens")
                .and_then(|n| n.as_u64())
                .unwrap_or_default(),
            output_tokens: u
                .get("completion_tokens")
                .and_then(|n| n.as_u64())
                .unwrap_or_default(),
        });
    }
    let Some(choice) = v
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|c| c.first())
    else {
        return;
    };
    if let Some(f) = choice.get("finish_reason").and_then(|f| f.as_str()) {
        state.finish_reason = Some(f.to_string());
    }
    let Some(delta) = choice.get("delta") else {
        return;
    };
    if let Some(t) = delta.get("content").and_then(|t| t.as_str()) {
        if !t.is_empty() {
            state.text.push_str(t);
            sink(StreamEvent::TextDelta(t.to_string()));
        }
    }
    if let Some(t) = delta.get("reasoning_content").and_then(|t| t.as_str()) {
        if !t.is_empty() {
            state.reasoning.push_str(t);
            sink(StreamEvent::ThinkingDelta(t.to_string()));
        }
    }
    if let Some(calls) = delta.get("tool_calls").and_then(|c| c.as_array()) {
        for call in calls {

            let frag_name = call
                .get("function")
                .and_then(|f| f.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or_default();
            let has_index = call.get("index").is_some();
            if !has_index
                && !frag_name.is_empty()
                && state
                    .calls
                    .last()
                    .map(|c| !c.name.is_empty() && c.name != frag_name)
                    .unwrap_or(false)
            {
                state.calls.push(ToolCall {
                    id: String::new(),
                    name: String::new(),
                    arguments: String::new(),
                });
            }
            let index = call
                .get("index")
                .and_then(|i| i.as_u64())
                .map(|i| i as usize)
                .unwrap_or_else(|| state.calls.len().saturating_sub(1));
            while state.calls.len() <= index {
                state.calls.push(ToolCall {
                    id: String::new(),
                    name: String::new(),
                    arguments: String::new(),
                });
            }
            let slot = &mut state.calls[index];
            if let Some(id) = call.get("id").and_then(|i| i.as_str()) {
                if !id.is_empty() {
                    slot.id = id.to_string();
                }
            }
            let frag = call
                .get("function")
                .map(|f| {
                    (
                        f.get("name").and_then(|n| n.as_str()).unwrap_or_default(),
                        f.get("arguments")
                            .and_then(|a| a.as_str())
                            .unwrap_or_default(),
                    )
                })
                .unwrap_or_default();
            if slot.name.is_empty() && !frag.0.is_empty() {
                slot.name = frag.0.to_string();
            } else if !frag.0.is_empty() && slot.name.len() < frag.0.len() {

                slot.name = frag.0.to_string();
            }

            let cumulative = state.cumulative;
            let args_delta: String = if frag.1.is_empty() {
                String::new()
            } else if slot.arguments.is_empty() {
                frag.1.to_string()
            } else if cumulative {
                if frag.1.starts_with(slot.arguments.as_str()) {
                    frag.1[slot.arguments.len()..].to_string()
                } else {
                    frag.1.to_string()
                }
            } else {
                frag.1.to_string()
            };
            if cumulative && frag.1.len() > slot.arguments.len()
                && frag.1.starts_with(slot.arguments.as_str())
            {
                slot.arguments = frag.1.to_string();
            } else if !args_delta.is_empty() {
                slot.arguments.push_str(&args_delta);
            }
            sink(StreamEvent::ToolCallDelta {
                index,
                id: slot.id.clone(),
                name: slot.name.clone(),
                args_fragment: args_delta,
            });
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
                stream_options: None,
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

    fn chat_stream<'a>(
        &'a self,
        request: crate::provider::ChatRequest,
        sink: StreamSink,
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
                stream: true,
                stream_options: Some(serde_json::json!({"include_usage": true})),
            };

            let mut state = StreamState {
                cumulative: self.cumulative_tool_args(),
                ..Default::default()
            };
            let mut on_line = |line: &str| {
                if let Some(payload) = line.strip_prefix("data:") {
                    apply_stream_chunk(&mut state, payload.trim(), &sink);
                }
            };
            self.post_stream(&body, &mut on_line).await?;

            let mut calls = state.calls;
            calls.retain(|c| !(c.id.is_empty() && c.name.is_empty() && c.arguments.is_empty()));
            let message = Message {
                role: Role::Assistant,
                content: state.text,
                tool_call_id: None,
                tool_calls: calls,
                reasoning_content: if state.reasoning.is_empty() {
                    None
                } else {
                    Some(state.reasoning)
                },
            };
            let has_calls = !message.tool_calls.is_empty();
            Ok(ChatReply {
                finish_reason: state.finish_reason.unwrap_or_else(|| {
                    if has_calls {
                        "tool_calls".to_string()
                    } else {
                        "stop".to_string()
                    }
                }),
                usage: state.usage,
                model: state.model.unwrap_or(model),
                message,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::ChatRequest;
    use proptest::prelude::*;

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

    #[tokio::test]
    async fn a_stream_that_resets_before_any_line_is_retried() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let server = tokio::spawn(async move {
            let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\ndata: n\n";
            let body_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sse.len(),
                sse
            );
            let mut first = true;
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 8192];
                let _ = sock.read(&mut buf).await;
                if first {
                    first = false;
                    drop(sock);
                } else {
                    let _ = sock.write_all(body_resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            }
        });

        let provider = OpenAiCompat::new(
            format!("http://127.0.0.1:{port}"),
            "test-model",
            "test-key",
            Duration::from_secs(10),
        )
        .unwrap();
        let seen: std::sync::Arc<std::sync::Mutex<Vec<StreamEvent>>> = Default::default();
        let sink: StreamSink = {
            let seen = seen.clone();
            std::sync::Arc::new(move |ev| seen.lock().unwrap().push(ev))
        };
        let reply = provider
            .chat_stream(ChatRequest::new(vec![Message::user("hi")]), sink)
            .await
            .expect("a reset before any SSE line must be retried, not fatal");
        server.abort();
        assert_eq!(reply.message.content, "hello", "{:?}", reply.message.content);
        assert!(reply.message.tool_calls.is_empty());
    }

    #[tokio::test]
    async fn missing_choices_and_undecodable_body_are_retried() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let server = tokio::spawn(async move {
            let bodies = [
                "{\"model\":\"m\",\"choices\":[]}",
                "not json",
                "{\"model\":\"m\",\"choices\":[{\"finish_reason\":\"stop\",\"message\":{\"content\":\"recovered\"}}]}",
            ];
            for body in bodies {
                let Ok((mut sock, _)) = listener.accept().await else { break; };
                let mut buf = [0u8; 8192];
                let _ = sock.read(&mut buf).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(response.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        let provider = OpenAiCompat::new(
            format!("http://127.0.0.1:{port}"),
            "m",
            "k",
            Duration::from_secs(10),
        )
        .unwrap();
        let reply = provider
            .chat(ChatRequest::new(vec![Message::user("hi")]))
            .await
            .expect("missing choices and undecodable body must be retried");
        server.abort();
        assert_eq!(reply.text(), "recovered");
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

        let f = client(Dialect::DeepSeek).reasoning_fields(None);
        assert!(f.reasoning_effort.is_none() && f.thinking.is_none());
    }

    #[test]
    fn cumulative_tool_args_resend_emits_only_new_tail() {

        use std::sync::Mutex;
        let seen: std::sync::Arc<Mutex<Vec<StreamEvent>>> = Default::default();
        let sink: StreamSink = {
            let seen = seen.clone();
            std::sync::Arc::new(move |ev| seen.lock().unwrap().push(ev))
        };
        let mut state = StreamState {
            cumulative: true,
            ..Default::default()
        };
        let full = r#"{"target":"127.0.0.1","port":80,"stealth":true}"#;
        
        let prefixes = [
            &full[..12],  
            &full[..24],  
            full,
        ];
        for p in prefixes {
            let quoted = serde_json::to_string(p).unwrap();
            let payload = format!(
                r#"{{"choices":[{{"delta":{{"tool_calls":[{{"index":0,"id":"c1","function":{{"name":"port_scan","arguments":{quoted}}}}}]}}}}]}}"#
            );
            apply_stream_chunk(&mut state, &payload, &sink);
        }
        assert_eq!(state.calls.len(), 1);
        assert_eq!(state.calls[0].arguments, full);

        let mut joined = String::new();
        for ev in seen.lock().unwrap().iter() {
            if let StreamEvent::ToolCallDelta { args_fragment, .. } = ev {
                joined.push_str(args_fragment);
            }
        }
        assert_eq!(joined, full);
    }

    #[test]
    fn stream_chunks_accumulate_text_reasoning_and_tool_args() {
        use std::sync::Mutex;
        let seen: std::sync::Arc<Mutex<Vec<StreamEvent>>> = Default::default();
        let sink: StreamSink = {
            let seen = seen.clone();
            std::sync::Arc::new(move |ev| seen.lock().unwrap().push(ev))
        };
        let mut state = StreamState::default();
        apply_stream_chunk(
            &mut state,
            r#"{"model":"m","choices":[{"delta":{"reasoning_content":"hmm "}}]}"#,
            &sink,
        );
        apply_stream_chunk(
            &mut state,
            r#"{"choices":[{"delta":{"content":"hel"}}]}"#,
            &sink,
        );
        apply_stream_chunk(
            &mut state,
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"dns_lookup","arguments":"{\"ho"}}]}}]}"#,
            &sink,
        );
        apply_stream_chunk(
            &mut state,
            r#"{"choices":[{"delta":{"content":"lo","tool_calls":[{"index":0,"function":{"arguments":"st\":\"x\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":7,"completion_tokens":5}}"#,
            &sink,
        );
        apply_stream_chunk(&mut state, "[DONE]", &sink);
        assert_eq!(state.text, "hello");
        assert_eq!(state.reasoning, "hmm ");
        assert_eq!(state.calls.len(), 1);
        assert_eq!(state.calls[0].name, "dns_lookup");
        assert_eq!(state.calls[0].arguments, "{\"host\":\"x\"}");
        assert_eq!(state.usage.unwrap().input_tokens, 7);
        let events = seen.lock().unwrap();
        assert_eq!(events[0], StreamEvent::ThinkingDelta("hmm ".into()));
        assert_eq!(events[1], StreamEvent::TextDelta("hel".into()));
        assert!(events
            .iter()
            .any(|e| matches!(e, StreamEvent::ToolCallDelta { name, .. } if name == "dns_lookup")));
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

    fn collecting_sink() -> (
        std::sync::Arc<std::sync::Mutex<Vec<StreamEvent>>>,
        StreamSink,
    ) {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink: StreamSink = {
            let seen = seen.clone();
            std::sync::Arc::new(move |ev| seen.lock().unwrap().push(ev))
        };
        (seen, sink)
    }

    fn garbage_without_open_brace() -> impl Strategy<Value = String> {

        prop::collection::vec(
            (0u32..0x300).prop_filter("not a brace", |&c| c != '{' as u32),
            0..40,
        )
        .prop_map(|cps| cps.into_iter().filter_map(char::from_u32).collect())
    }

    fn tool_payload(index: usize, frag: &str, first: bool) -> String {
        if first {
            serde_json::json!({"choices": [{"delta": {"tool_calls": [
                {"index": index, "id": format!("call{index}"),
                 "function": {"name": format!("fn{index}"), "arguments": frag}}
            ]}}]})
            .to_string()
        } else {
            serde_json::json!({"choices": [{"delta": {"tool_calls": [
                {"index": index, "function": {"arguments": frag}}
            ]}}]})
            .to_string()
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn openai_stream_payload_sequence_assembles_regardless_of_grouping(
            text_frags in prop::collection::vec("[a-zA-Z0-9é🚀 ]{0,5}", 0..8),
            reason_frags in prop::collection::vec("[a-zA-Z ]{0,5}", 0..8),
            tool0_frags in prop::collection::vec("[a-z0-9\":{} ]{0,6}", 0..8),
            tool1_frags in prop::collection::vec("[a-z0-9\":{} ]{0,6}", 0..8),
            choices in prop::collection::vec(0u8..4, 0..64),
        ) {
            let groups: Vec<Vec<String>> =
                vec![text_frags, reason_frags, tool0_frags, tool1_frags];
            let mut pos = [0usize; 4];
            let mut expected: [String; 4] = Default::default();
            let mut tool_started = [false; 2];
            let mut payloads: Vec<String> = Vec::new();
            let mut order: Vec<usize> = (0..4).filter(|&g| !groups[g].is_empty()).collect();
            for ch in &choices {
                order.push((ch % 4) as usize);
            }
            for g in order {
                if pos[g] >= groups[g].len() {
                    continue;
                }
                let frag = groups[g][pos[g]].clone();
                pos[g] += 1;
                expected[g].push_str(&frag);
                payloads.push(match g {
                    0 => serde_json::json!({"choices": [{"delta": {"content": frag}}]}).to_string(),
                    1 => serde_json::json!({"choices": [{"delta": {"reasoning_content": frag}}]}).to_string(),
                    _ => {
                        let idx = g - 2;
                        let first = !tool_started[idx];
                        tool_started[idx] = true;
                        tool_payload(idx, &frag, first)
                    }
                });
            }
            payloads.push(
                serde_json::json!({"choices": [{"delta": {}, "finish_reason": "tool_calls"}],
                    "usage": {"prompt_tokens": 11, "completion_tokens": 7}})
                .to_string(),
            );
            payloads.push("[DONE]".to_string());

            type Assembled = (
                String,
                String,
                Vec<(String, String, String)>,
                Option<(u64, u64)>,
                Option<String>,
            );
            let assemble = |parts: &[String]| -> Assembled {
                let (_seen, sink) = collecting_sink();
                let mut st = StreamState::default();
                for p in parts {
                    apply_stream_chunk(&mut st, p, &sink);
                }
                (
                    st.text,
                    st.reasoning,
                    st.calls
                        .iter()
                        .map(|c| (c.id.clone(), c.name.clone(), c.arguments.clone()))
                        .collect(),
                    st.usage.map(|u| (u.input_tokens, u.output_tokens)),
                    st.finish_reason,
                )
            };

            let (seen, sink) = collecting_sink();
            let mut state = StreamState::default();
            for p in &payloads {
                apply_stream_chunk(&mut state, p, &sink);
            }
            prop_assert_eq!(&state.text, &expected[0]);
            prop_assert_eq!(&state.reasoning, &expected[1]);
            let expected_len = if tool_started[1] {
                2
            } else if tool_started[0] {
                1
            } else {
                0
            };
            prop_assert_eq!(state.calls.len(), expected_len);
            for i in 0..2 {
                if tool_started[i] {
                    prop_assert_eq!(&state.calls[i].id, &format!("call{i}"));
                    prop_assert_eq!(&state.calls[i].name, &format!("fn{i}"));
                    prop_assert_eq!(&state.calls[i].arguments, &expected[2 + i]);
                } else if i < state.calls.len() {
                    prop_assert!(state.calls[i].name.is_empty() && state.calls[i].arguments.is_empty());
                }
            }
            let usage = state.usage.clone().unwrap();
            prop_assert_eq!(usage.input_tokens, 11);
            prop_assert_eq!(usage.output_tokens, 7);
            prop_assert_eq!(state.finish_reason.as_deref(), Some("tool_calls"));

            let events = seen.lock().unwrap();
            let concat = |pick: &dyn Fn(&StreamEvent) -> Option<String>| -> String {
                events.iter().filter_map(pick).collect()
            };
            prop_assert_eq!(
                concat(&|e| match e {
                    StreamEvent::TextDelta(t) => Some(t.clone()),
                    _ => None,
                }),
                expected[0].clone()
            );
            prop_assert_eq!(
                concat(&|e| match e {
                    StreamEvent::ThinkingDelta(t) => Some(t.clone()),
                    _ => None,
                }),
                expected[1].clone()
            );
            for i in 0..2 {
                let args: String = events
                    .iter()
                    .filter_map(|e| match e {
                        StreamEvent::ToolCallDelta { index, args_fragment, .. } if *index == i => {
                            Some(args_fragment.clone())
                        }
                        _ => None,
                    })
                    .collect();
                prop_assert_eq!(args, expected[2 + i].clone());
            }

            let mid = payloads.len() / 2;
            let whole = assemble(&payloads);
            let split = assemble(&[payloads[..mid].to_vec(), payloads[mid..].to_vec()].concat());
            prop_assert_eq!(split.0, whole.0);
            prop_assert_eq!(split.1, whole.1);
            prop_assert_eq!(split.2, whole.2);
            prop_assert_eq!(split.3, whole.3);
            prop_assert_eq!(split.4, whole.4);
        }

        #[test]
        fn openai_stream_garbage_payloads_never_panic_or_emit(
            garbage in prop::collection::vec(garbage_without_open_brace(), 0..24),
        ) {
            let (seen, sink) = collecting_sink();
            let mut state = StreamState::default();
            for g in &garbage {
                apply_stream_chunk(&mut state, g, &sink);
                apply_stream_chunk(&mut state, "[DONE]", &sink);
            }
            prop_assert!(state.text.is_empty());
            prop_assert!(state.reasoning.is_empty());
            prop_assert!(state.calls.is_empty());
            prop_assert!(seen.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn openai_stream_wrong_shapes_and_truncated_payloads_emit_nothing() {

        let payload = r#"{"choices":[{"delta":{"content":"hello"}}]}"#;
        for end in 0..payload.len() {
            let (seen, sink) = collecting_sink();
            let mut state = StreamState::default();
            apply_stream_chunk(&mut state, &payload[..end], &sink);
            assert!(state.text.is_empty(), "prefix {end} produced text");
            assert!(seen.lock().unwrap().is_empty(), "prefix {end} emitted");
        }
        for bad in [
            r#"{"choices":[{"delta":{"content":42}}]}"#,
            r#"{"choices":[{"delta":{"content":null,"reasoning_content":true}}]}"#,
            r#"{"choices":"nope"}"#,
            r#"{"choices":[{"delta":{"tool_calls":"nope"}}]}"#,
            "",
            "   ",
            "{",
            "data: hi",
            "[DONE",
        ] {
            let (seen, sink) = collecting_sink();
            let mut state = StreamState::default();
            apply_stream_chunk(&mut state, bad, &sink);
            assert!(state.text.is_empty(), "{bad}");
            assert!(state.reasoning.is_empty(), "{bad}");
            assert!(state.calls.is_empty(), "{bad}");
            assert!(seen.lock().unwrap().is_empty(), "{bad}");
        }
    }
}
