//! Anthropic Messages client.
//!
//! Same trait as `openai_compat`, different wire shape: system messages move to
//! a top-level `system` field, tool results become `tool_result` blocks inside a
//! user turn, tool calls come back as `tool_use` blocks whose `input` is a JSON
//! object rather than a string. Consecutive turns of the same role are merged
//! because the endpoint requires strict alternation.

use crate::provider::{
    BoxFuture, ChatProvider, ChatReply, Effort, Message, Role, StreamEvent, StreamSink, ToolCall,
    Usage,
};
use anyhow::{anyhow, bail, Context};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub struct Anthropic {
    client: reqwest::Client,
    base_url: String,
    model: std::sync::Mutex<String>,
    api_key: String,
    name: String,
    retries: u32,
}

#[derive(Serialize)]
struct WireRequest<'a> {
    model: &'a str,
    max_tokens: u32,
    temperature: f32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    system: Vec<serde_json::Value>,
    messages: Vec<WireTurn>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tools: Vec<serde_json::Value>,
    /// Adaptive thinking (`{"type":"adaptive"}`) or manual
    /// (`{"type":"enabled","budget_tokens":N}`), depending on the model.
    #[serde(skip_serializing_if = "Option::is_none")]
    thinking: Option<serde_json::Value>,
    /// Effort control for models that accept adaptive thinking.
    #[serde(skip_serializing_if = "Option::is_none")]
    output_config: Option<serde_json::Value>,
    stream: bool,
}

/// One role turn. `blocks` holds the content pieces that turn carries.
#[derive(Serialize)]
struct WireTurn {
    role: String,
    content: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct WireResponse {
    model: Option<String>,
    #[serde(default)]
    content: Vec<WireBlock>,
    stop_reason: Option<String>,
    #[serde(default)]
    usage: Option<WireUsage>,
}

#[derive(Deserialize)]
struct WireBlock {
    #[serde(rename = "type")]
    kind: String,
    text: Option<String>,
    id: Option<String>,
    name: Option<String>,
    input: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct WireUsage {
    #[serde(default)]
    input_tokens: Option<u64>,
    #[serde(default)]
    output_tokens: Option<u64>,
}

/// The argument blob a `tool_use` block expects as an object: parsed JSON when
/// it parses, otherwise the raw text kept under a key so nothing is lost.
fn input_object(raw: &str) -> serde_json::Value {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(serde_json::Value::Object(_)) => serde_json::from_str(raw).unwrap_or(json_empty()),
        Ok(serde_json::Value::Null) => json_empty(),
        Ok(other) => serde_json::json!({ "value": other }),
        Err(_) => serde_json::json!({ "_raw": raw }),
    }
}

fn json_empty() -> serde_json::Value {
    serde_json::json!({})
}

/// Build the request body. Pure so the shape is testable without a network.
/// Only the model name is borrowed; everything else is copied in.
fn build_body<'a>(
    model: &'a str,
    messages: &[Message],
    tools: &[crate::provider::ToolDef],
    max_tokens: u32,
    temperature: f32,
    json_mode: bool,
    effort: Option<Effort>,
) -> WireRequest<'a> {
    let mut system: Vec<String> = Vec::new();
    let mut turns: Vec<WireTurn> = Vec::new();

    // Consecutive turns of one role must arrive as a single turn here.
    let mut push = |role: &str, blocks: Vec<serde_json::Value>| {
        if blocks.is_empty() {
            return;
        }
        match turns.last_mut() {
            Some(last) if last.role == role => last.content.extend(blocks),
            _ => turns.push(WireTurn {
                role: role.to_string(),
                content: blocks,
            }),
        }
    };

    for m in messages {
        match m.role {
            Role::System => {
                if !m.content.trim().is_empty() {
                    system.push(m.content.clone());
                }
            }
            Role::User => push(
                "user",
                (!m.content.is_empty())
                    .then(|| serde_json::json!({ "type": "text", "text": m.content }))
                    .into_iter()
                    .collect(),
            ),
            Role::Tool => {
                let id = m.tool_call_id.clone().unwrap_or_default();
                push(
                    "user",
                    vec![serde_json::json!({
                        "type": "tool_result",
                        "tool_use_id": id,
                        "content": m.content,
                    })],
                );
            }
            Role::Assistant => {
                let mut blocks = Vec::new();
                if !m.content.is_empty() {
                    blocks.push(serde_json::json!({ "type": "text", "text": m.content }));
                }
                for c in &m.tool_calls {
                    blocks.push(serde_json::json!({
                        "type": "tool_use",
                        "id": c.id,
                        "name": c.name,
                        "input": input_object(&c.arguments),
                    }));
                }
                push("assistant", blocks);
            }
        }
    }

    // The endpoint opens on a user turn; a transcript that starts with an
    // assistant line gets a short one so the request is well formed.
    if turns.first().map(|t| t.role.as_str()) == Some("assistant") {
        turns.insert(
            0,
            WireTurn {
                role: "user".into(),
                content: vec![serde_json::json!({ "type": "text", "text": "Continue." })],
            },
        );
    }

    if json_mode {
        system.push(
            "Respond with a single JSON object and nothing else: no prose, no code fence."
                .to_string(),
        );
    }

    // Thinking configuration. Claude 4.5 and earlier take a manual token
    // budget; 4.6 and later (and the 5.x line) take adaptive thinking plus
    // `output_config.effort`. Sending the wrong shape is a 400, so the model
    // name selects the shape.
    let mut max_tokens = max_tokens;
    let mut thinking = None;
    let mut output_config = None;
    if let Some(effort) = effort {
        if effort != Effort::Off {
            let manual = model.contains("4-5") || model.contains("4.5");
            if manual {
                // budget_tokens must be at least 1024 and strictly below
                // max_tokens; grow the request rather than sending an
                // invalid body.
                let budget = effort.token_budget().max(1_024);
                if max_tokens <= budget {
                    max_tokens = budget + 1_024;
                }
                thinking = Some(serde_json::json!({
                    "type": "enabled",
                    "budget_tokens": budget,
                }));
            } else {
                thinking = Some(serde_json::json!({ "type": "adaptive" }));
                output_config = Some(serde_json::json!({ "effort": effort.openai() }));
            }
        }
    }

    // Prompt caching: the system blocks and the tool definitions are the
    // stable prefix resent on every step of a flow. Marking the last block
    // of each with ephemeral cache_control lets Anthropic bill the prefix
    // at cache rates instead of full input rates on every call.
    let mut system_blocks: Vec<serde_json::Value> = system
        .into_iter()
        .map(|text| serde_json::json!({"type": "text", "text": text}))
        .collect();
    if let Some(last) = system_blocks.last_mut() {
        last["cache_control"] = serde_json::json!({"type": "ephemeral"});
    }
    let mut tool_values: Vec<serde_json::Value> = tools.iter().map(|t| t.wire()).collect();
    if let Some(last) = tool_values.last_mut() {
        last["cache_control"] = serde_json::json!({"type": "ephemeral"});
    }
    WireRequest {
        model,
        max_tokens,
        temperature,
        system: system_blocks,
        messages: turns,
        tools: tool_values,
        thinking,
        output_config,
        stream: false,
    }
}

impl Anthropic {
    pub fn new(
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: impl Into<String>,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        let base = base_url.into().trim_end_matches('/').to_string();
        let model = model.into();
        let name = format!("anthropic:{base}");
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
        })
    }

    pub fn with_model(self, model: impl Into<String>) -> Self {
        *self.model.lock().unwrap_or_else(|e| e.into_inner()) = model.into();
        self
    }

    fn model_name(&self) -> String {
        self.model.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// `{base}/v1/messages`, tolerating a base that already ends in `/v1`.
    fn url(&self) -> String {
        if self.base_url.ends_with("/v1") {
            format!("{}/messages", self.base_url)
        } else {
            format!("{}/v1/messages", self.base_url)
        }
    }

    async fn post(&self, body: &WireRequest<'_>) -> anyhow::Result<WireResponse> {
        let url = self.url();
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let resp = self
                .client
                .post(&url)
                .header("x-api-key", &self.api_key)
                .header("anthropic-version", "2023-06-01")
                .json(body)
                .send()
                .await
                .with_context(|| format!("POST {url}"))?;

            let status = resp.status();
            // Operator-configured and generally trusted, but still bounded:
            // see fetch.rs for why this is not reused from lantern-tools.
            let text = crate::fetch::read_capped_text(resp, 16 * 1024 * 1024).await;

            if status.is_success() {
                return serde_json::from_str(&text)
                    .with_context(|| format!("decoding message from {}", self.base_url));
            }

            let retryable = status.as_u16() == 429
                || status.is_server_error()
                || status.as_u16() == 402 /* quota blip */;
            if retryable && attempt <= self.retries {
                let delay = Duration::from_millis(400 * u64::from(attempt) * u64::from(attempt));
                tracing::warn!(
                    attempt,
                    status = %status,
                    delay_ms = delay.as_millis() as u64,
                    "anthropic request failed, retrying"
                );
                tokio::time::sleep(delay).await;
                continue;
            }

            // Never echo the key; the body may quote request metadata only.
            let snippet: String = text.chars().take(400).collect();
            bail!("anthropic http {status}: {snippet}");
        }
    }

    /// Streaming twin of `post`: retries only before the first body byte so
    /// a retry can never replay deltas already shown.
    async fn post_stream<F: FnMut(&str)>(
        &self,
        body: &WireRequest<'_>,
        on_line: &mut F,
    ) -> anyhow::Result<()> {
        let url = self.url();
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let resp = self
                .client
                .post(&url)
                .header("x-api-key", &self.api_key)
                .header("anthropic-version", "2023-06-01")
                .json(body)
                .send()
                .await
                .with_context(|| format!("POST {url}"))?;

            let status = resp.status();
            if status.is_success() {
                return crate::fetch::read_sse_lines(resp, 16 * 1024 * 1024, on_line).await;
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
                    "anthropic stream request failed, retrying"
                );
                tokio::time::sleep(delay).await;
                continue;
            }
            let snippet: String = text.chars().take(400).collect();
            bail!("anthropic http {status}: {snippet}");
        }
    }
}

/// Accumulation state for one streamed Anthropic reply, keyed by the
/// endpoint's content-block index.
#[derive(Default)]
struct StreamState {
    blocks: std::collections::BTreeMap<usize, StreamBlock>,
    stop_reason: Option<String>,
    input_tokens: u64,
    output_tokens: u64,
    model: Option<String>,
}

#[derive(Default)]
struct StreamBlock {
    kind: String,
    id: String,
    name: String,
    text: String,
}

/// Fold one Anthropic SSE event payload into the state, invoking `sink` for
/// each delta it carries.
fn apply_stream_event(state: &mut StreamState, payload: &str, sink: &StreamSink) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) else {
        return;
    };
    match v.get("type").and_then(|t| t.as_str()) {
        Some("message_start") => {
            let msg = v.get("message");
            if let Some(m) = msg.and_then(|m| m.get("model")).and_then(|m| m.as_str()) {
                state.model = Some(m.to_string());
            }
            if let Some(u) = msg.and_then(|m| m.get("usage")) {
                state.input_tokens = u
                    .get("input_tokens")
                    .and_then(|n| n.as_u64())
                    .unwrap_or_default();
                state.output_tokens = u
                    .get("output_tokens")
                    .and_then(|n| n.as_u64())
                    .unwrap_or_default();
            }
        }
        Some("content_block_start") => {
            let index = v.get("index").and_then(|i| i.as_u64()).unwrap_or(0) as usize;
            let block = v.get("content_block");
            let kind = block
                .and_then(|b| b.get("type"))
                .and_then(|t| t.as_str())
                .unwrap_or_default()
                .to_string();
            let acc = state.blocks.entry(index).or_default();
            acc.kind = kind;
            if let Some(b) = block {
                acc.id = b
                    .get("id")
                    .and_then(|i| i.as_str())
                    .unwrap_or_default()
                    .to_string();
                acc.name = b
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or_default()
                    .to_string();
                if let Some(t) = b.get("text").and_then(|t| t.as_str()) {
                    if !t.is_empty() {
                        acc.text.push_str(t);
                        sink(StreamEvent::TextDelta(t.to_string()));
                    }
                }
            }
            if acc.kind == "tool_use" {
                sink(StreamEvent::ToolCallDelta {
                    index,
                    id: acc.id.clone(),
                    name: acc.name.clone(),
                    args_fragment: String::new(),
                });
            }
        }
        Some("content_block_delta") => {
            let index = v.get("index").and_then(|i| i.as_u64()).unwrap_or(0) as usize;
            let Some(delta) = v.get("delta") else { return };
            let dtype = delta
                .get("type")
                .and_then(|t| t.as_str())
                .unwrap_or_default();
            let acc = state.blocks.entry(index).or_default();
            if acc.kind.is_empty() {
                acc.kind = match dtype {
                    "text_delta" => "text".to_string(),
                    "thinking_delta" => "thinking".to_string(),
                    "input_json_delta" => "tool_use".to_string(),
                    other => other.to_string(),
                };
            }
            match dtype {
                "text_delta" => {
                    let t = delta
                        .get("text")
                        .and_then(|t| t.as_str())
                        .unwrap_or_default();
                    acc.text.push_str(t);
                    if !t.is_empty() {
                        sink(StreamEvent::TextDelta(t.to_string()));
                    }
                }
                "thinking_delta" => {
                    let t = delta
                        .get("thinking")
                        .and_then(|t| t.as_str())
                        .unwrap_or_default();
                    acc.text.push_str(t);
                    sink(StreamEvent::ThinkingDelta(t.to_string()));
                }
                "input_json_delta" => {
                    let t = delta
                        .get("partial_json")
                        .and_then(|t| t.as_str())
                        .unwrap_or_default();
                    acc.text.push_str(t);
                    sink(StreamEvent::ToolCallDelta {
                        index,
                        id: acc.id.clone(),
                        name: acc.name.clone(),
                        args_fragment: t.to_string(),
                    });
                }
                _ => {}
            }
        }
        Some("message_delta") => {
            if let Some(s) = v
                .get("delta")
                .and_then(|d| d.get("stop_reason"))
                .and_then(|s| s.as_str())
            {
                state.stop_reason = Some(s.to_string());
            }
            if let Some(u) = v.get("usage") {
                if let Some(o) = u.get("output_tokens").and_then(|n| n.as_u64()) {
                    state.output_tokens = o;
                }
            }
        }
        _ => {}
    }
}

impl StreamState {
    fn finish(self, fallback_model: String) -> ChatReply {
        let mut text = String::new();
        let mut reasoning = String::new();
        let mut calls: Vec<ToolCall> = Vec::new();
        for (_, block) in self.blocks {
            match block.kind.as_str() {
                "text" => text.push_str(&block.text),
                "thinking" => reasoning.push_str(&block.text),
                "tool_use" => calls.push(ToolCall {
                    id: block.id,
                    name: block.name,
                    arguments: if block.text.is_empty() {
                        "{}".to_string()
                    } else {
                        block.text
                    },
                }),
                _ => {}
            }
        }
        let has_calls = !calls.is_empty();
        ChatReply {
            finish_reason: match self.stop_reason.as_deref() {
                Some("tool_use") => "tool_calls".to_string(),
                Some("max_tokens") => "length".to_string(),
                Some(other) => other.to_string(),
                None if has_calls => "tool_calls".to_string(),
                None => "stop".to_string(),
            },
            usage: Some(Usage {
                input_tokens: self.input_tokens,
                output_tokens: self.output_tokens,
            }),
            model: self.model.unwrap_or(fallback_model),
            message: Message {
                role: Role::Assistant,
                content: text,
                tool_call_id: None,
                tool_calls: calls,
                reasoning_content: if reasoning.is_empty() {
                    None
                } else {
                    Some(reasoning)
                },
            },
        }
    }
}

impl ChatProvider for Anthropic {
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
            let model = request.model.clone().unwrap_or_else(|| self.model_name());
            let body = build_body(
                &model,
                &request.messages,
                &request.tools,
                request.max_tokens,
                request.temperature,
                request.json_mode,
                request.effort,
            );

            let resp: WireResponse = self.post(&body).await?;

            let mut text = String::new();
            let mut calls = Vec::new();
            for block in resp.content {
                match block.kind.as_str() {
                    "text" => text.push_str(block.text.as_deref().unwrap_or_default()),
                    "tool_use" => {
                        calls.push(ToolCall {
                            id: block.id.unwrap_or_default(),
                            name: block.name.unwrap_or_default(),
                            arguments: block.input.unwrap_or(serde_json::json!({})).to_string(),
                        });
                    }
                    _ => {}
                }
            }
            if text.is_empty() && calls.is_empty() {
                return Err(anyhow!("anthropic returned no content"));
            }

            let finish_reason = match resp.stop_reason.as_deref() {
                Some("tool_use") => "tool_calls".to_string(),
                Some("max_tokens") => "length".to_string(),
                Some(other) => other.to_string(),
                None if !calls.is_empty() => "tool_calls".to_string(),
                None => "stop".to_string(),
            };

            Ok(ChatReply {
                message: Message {
                    role: Role::Assistant,
                    content: text,
                    tool_call_id: None,
                    tool_calls: calls,
                    reasoning_content: None,
                },
                finish_reason,
                usage: resp.usage.map(|u| Usage {
                    input_tokens: u.input_tokens.unwrap_or_default(),
                    output_tokens: u.output_tokens.unwrap_or_default(),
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
            let model = request.model.clone().unwrap_or_else(|| self.model_name());
            let mut body = build_body(
                &model,
                &request.messages,
                &request.tools,
                request.max_tokens,
                request.temperature,
                request.json_mode,
                request.effort,
            );
            body.stream = true;

            let mut state = StreamState::default();
            let mut on_line = |line: &str| {
                if let Some(payload) = line.strip_prefix("data:") {
                    apply_stream_event(&mut state, payload.trim(), &sink);
                }
            };
            self.post_stream(&body, &mut on_line).await?;
            let reply = state.finish(model);
            if reply.message.content.is_empty() && reply.message.tool_calls.is_empty() {
                return Err(anyhow!("anthropic returned no content"));
            }
            Ok(reply)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{ChatRequest, ToolDef};
    use proptest::prelude::*;

    fn req(messages: Vec<Message>) -> WireRequest<'static> {
        build_body("claude-test", &messages, &[], 1_000, 0.2, false, None)
    }

    #[test]
    fn stream_events_accumulate_text_thinking_and_tool_input() {
        use std::sync::Mutex;
        let seen: std::sync::Arc<Mutex<Vec<StreamEvent>>> = Default::default();
        let sink: StreamSink = {
            let seen = seen.clone();
            std::sync::Arc::new(move |ev| seen.lock().unwrap().push(ev))
        };
        let mut state = StreamState::default();
        for payload in [
            r#"{"type":"message_start","message":{"model":"claude-x","usage":{"input_tokens":9,"output_tokens":1}}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking"}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"plan "}}"#,
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}"#,
            r#"{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"hel"}}"#,
            r#"{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"t1","name":"dns_lookup","input":{}}}"#,
            r#"{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"ho"}}"#,
            r#"{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"lo"}}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":12}}"#,
        ] {
            apply_stream_event(&mut state, payload, &sink);
        }
        let reply = state.finish("fallback".into());
        assert_eq!(reply.message.content, "hello");
        assert_eq!(reply.message.reasoning_content.as_deref(), Some("plan "));
        assert_eq!(reply.message.tool_calls.len(), 1);
        assert_eq!(reply.message.tool_calls[0].arguments, "{\"ho");
        assert_eq!(reply.finish_reason, "tool_calls");
        assert_eq!(reply.usage.unwrap().input_tokens, 9);
        assert_eq!(reply.usage.unwrap().output_tokens, 12);
        assert_eq!(reply.model, "claude-x");
    }

    #[test]
    fn effort_selects_the_right_thinking_shape() {
        let msgs = vec![Message::user("hi")];
        let manual = build_body(
            "claude-haiku-4-5",
            &msgs,
            &[],
            2_000,
            0.2,
            false,
            Some(Effort::High),
        );
        assert_eq!(manual.thinking.as_ref().unwrap()["type"], "enabled");
        assert_eq!(manual.thinking.as_ref().unwrap()["budget_tokens"], 16_000);
        assert!(
            manual.max_tokens > 16_000,
            "budget must sit below max_tokens"
        );

        let adaptive = build_body(
            "claude-sonnet-4-6",
            &msgs,
            &[],
            2_000,
            0.2,
            false,
            Some(Effort::Low),
        );
        assert_eq!(adaptive.thinking.as_ref().unwrap()["type"], "adaptive");
        assert_eq!(adaptive.output_config.as_ref().unwrap()["effort"], "low");

        let off = build_body(
            "claude-sonnet-5",
            &msgs,
            &[],
            2_000,
            0.2,
            false,
            Some(Effort::Off),
        );
        assert!(off.thinking.is_none() && off.output_config.is_none());

        let default = build_body("claude-sonnet-5", &msgs, &[], 2_000, 0.2, false, None);
        assert!(default.thinking.is_none());
    }

    #[test]
    fn system_turns_move_to_the_top_level_system_field() {
        let body = req(vec![
            Message::system("be brief"),
            Message::user("hello"),
            Message::assistant("hi"),
        ]);
        assert_eq!(body.system[0]["text"], "be brief");
        assert_eq!(body.system[0]["cache_control"]["type"], "ephemeral");
        let roles: Vec<&str> = body.messages.iter().map(|t| t.role.as_str()).collect();
        assert_eq!(roles, ["user", "assistant"], "system is not a message turn");
    }

    #[test]
    fn tool_results_become_one_user_turn_and_alternation_holds() {
        let body = req(vec![
            Message::system("s"),
            Message::user("scan"),
            Message::assistant_with_calls(
                "scanning",
                vec![
                    ToolCall {
                        id: "c1".into(),
                        name: "dns".into(),
                        arguments: "{\"host\":\"x\"}".into(),
                    },
                    ToolCall {
                        id: "c2".into(),
                        name: "tcp".into(),
                        arguments: "{\"port\":80}".into(),
                    },
                ],
            ),
            Message::tool("c1", "10.0.0.5"),
            Message::tool("c2", "80/tcp open"),
            Message::user("what now?"),
        ]);
        let roles: Vec<&str> = body.messages.iter().map(|t| t.role.as_str()).collect();
        // consecutive user turns arrive as one: results first, then the question
        assert_eq!(roles, ["user", "assistant", "user"]);
        let blocks = &body.messages[2].content;
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0]["type"], "tool_result");
        assert_eq!(blocks[0]["tool_use_id"], "c1");
        assert_eq!(blocks[0]["content"], "10.0.0.5");
        assert_eq!(blocks[1]["tool_use_id"], "c2");
        assert_eq!(blocks[1]["content"], "80/tcp open");
        assert_eq!(blocks[2]["type"], "text");
        assert_eq!(blocks[2]["text"], "what now?");
    }

    #[test]
    fn assistant_tool_calls_carry_a_json_object_input() {
        let body = req(vec![
            Message::user("scan"),
            Message::assistant_with_calls(
                "on it",
                vec![
                    ToolCall {
                        id: "c1".into(),
                        name: "dns".into(),
                        arguments: "{\"host\":\"x\"}".into(),
                    },
                    ToolCall {
                        id: "c2".into(),
                        name: "odd".into(),
                        arguments: "not json at all".into(),
                    },
                ],
            ),
        ]);
        let blocks = &body.messages[1].content;
        assert_eq!(blocks[1]["type"], "tool_use");
        assert_eq!(blocks[1]["input"]["host"], "x");
        assert_eq!(blocks[1]["id"], "c1");
        // unparseable arguments are preserved rather than dropped
        assert_eq!(blocks[2]["input"]["_raw"], "not json at all");
    }

    #[test]
    fn a_transcript_that_opens_with_the_assistant_gets_a_user_turn_first() {
        let body = req(vec![Message::assistant("already talking")]);
        assert_eq!(body.messages[0].role, "user");
        assert_eq!(body.messages[1].role, "assistant");
        assert_eq!(body.messages[1].content[0]["text"], "already talking");
    }

    #[test]
    fn empty_turns_are_dropped_not_sent() {
        let body = req(vec![
            Message::user(""),
            Message::assistant(""),
            Message::user("real question"),
        ]);
        assert_eq!(body.messages.len(), 1);
        assert_eq!(body.messages[0].content[0]["text"], "real question");
    }

    #[test]
    fn json_mode_adds_the_instruction_to_the_system_field() {
        let msgs = vec![Message::system("s"), Message::user("q")];
        let tools = vec![ToolDef::new("t", "d", serde_json::json!({}))];
        let body = build_body("claude-test", &msgs, &tools, 500, 0.1, true, None);
        assert_eq!(body.system.len(), 2);
        assert!(body.system[1]["text"]
            .as_str()
            .unwrap()
            .contains("JSON object"));
        assert_eq!(body.tools.len(), 1);
        assert_eq!(body.tools[0]["type"], "function");
    }

    #[test]
    fn url_ends_in_v1_messages() {
        let a = Anthropic::new(
            "https://api.anthropic.com",
            "m",
            "k",
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(a.url(), "https://api.anthropic.com/v1/messages");
        let b =
            Anthropic::new("https://proxy.local/v1/", "m", "k", Duration::from_secs(1)).unwrap();
        assert_eq!(b.url(), "https://proxy.local/v1/messages");
    }

    #[test]
    fn a_reply_decodes_text_tool_use_and_usage() {
        let raw = r#"{
            "model": "claude-test",
            "content": [
                {"type": "text", "text": "running scan\n"},
                {"type": "tool_use", "id": "toolu_1", "name": "nmap", "input": {"target": "10.0.0.5"}}
            ],
            "stop_reason": "tool_use",
            "usage": {"input_tokens": 120, "output_tokens": 34}
        }"#;
        let parsed: WireResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.content.len(), 2);
        let replies = Anthropic::new(
            "https://api.anthropic.com",
            "m",
            "k",
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(replies.url(), "https://api.anthropic.com/v1/messages");

        // decode exactly what `chat` does
        let mut text = String::new();
        let mut calls = Vec::new();
        for block in parsed.content {
            match block.kind.as_str() {
                "text" => text.push_str(block.text.as_deref().unwrap_or_default()),
                "tool_use" => calls.push(ToolCall {
                    id: block.id.unwrap_or_default(),
                    name: block.name.unwrap_or_default(),
                    arguments: block.input.unwrap_or_default().to_string(),
                }),
                _ => {}
            }
        }
        assert_eq!(text, "running scan\n");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].args()["target"], "10.0.0.5");
        assert_eq!(
            parsed.usage.unwrap().input_tokens,
            Some(120),
            "usage arrives as input/output tokens"
        );
        assert_eq!(parsed.stop_reason.as_deref(), Some("tool_use"));
    }

    #[test]
    fn builds_without_network() {
        let c = Anthropic::new(
            "https://example.invalid",
            "claude-test",
            "sk-test",
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(c.name(), "anthropic:https://example.invalid");
        let req = ChatRequest::new(vec![Message::user("hi")]).max_tokens(16);
        assert!(req.estimate_tokens() > 0);
    }

    // --- stream assembly property tests ------------------------------------
    //
    // As in openai_compat, `apply_stream_event` folds whole SSE payloads
    // (line framing is upstream in `fetch::read_sse_lines`): the invariant
    // is that interleaving/grouping of per-block deltas cannot change the
    // assembled reply, and garbage payloads emit nothing.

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

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn anthropic_stream_event_sequence_assembles_regardless_of_interleaving(
            think_frags in prop::collection::vec("[a-zA-Z ]{0,5}", 0..8),
            text_frags in prop::collection::vec("[a-zA-Z0-9é🚀 ]{0,5}", 0..8),
            tool_frags in prop::collection::vec("[a-z0-9\":{} ]{0,6}", 0..8),
            choices in prop::collection::vec(0u8..3, 0..64),
        ) {
            // Block indices: 0 = thinking, 1 = text, 2 = tool_use.
            let groups: Vec<Vec<String>> = vec![think_frags, text_frags, tool_frags];
            let starts: Vec<String> = vec![
                serde_json::json!({"type": "message_start", "message": {"model": "claude-x", "usage": {"input_tokens": 9, "output_tokens": 1}}}).to_string(),
                serde_json::json!({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking"}}).to_string(),
                serde_json::json!({"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}}).to_string(),
                serde_json::json!({"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "t1", "name": "fn", "input": {}}}).to_string(),
            ];
            let delta = |g: usize, frag: &str| -> String {
                match g {
                    0 => serde_json::json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": frag}}).to_string(),
                    1 => serde_json::json!({"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": frag}}).to_string(),
                    _ => serde_json::json!({"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": frag}}).to_string(),
                }
            };
            let end = serde_json::json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 12}}).to_string();

            let mut pos = [0usize; 3];
            let mut expected: [String; 3] = Default::default();
            let mut deltas: Vec<String> = Vec::new();
            let mut order: Vec<usize> = (0..3).filter(|&g| !groups[g].is_empty()).collect();
            for ch in &choices {
                order.push((*ch % 3) as usize);
            }
            for g in order {
                if pos[g] >= groups[g].len() {
                    continue;
                }
                let frag = groups[g][pos[g]].clone();
                pos[g] += 1;
                expected[g].push_str(&frag);
                deltas.push(delta(g, &frag));
            }
            let mut interleaved: Vec<String> = starts.clone();
            interleaved.extend(deltas.iter().cloned());
            interleaved.push(end.clone());

            // The same consumed fragments, grouped block by block.
            let mut grouped: Vec<String> = starts;
            for g in 0..3 {
                for frag in &groups[g][..pos[g]] {
                    grouped.push(delta(g, frag));
                }
            }
            grouped.push(end);

            let feed = |payloads: &[String]| -> ChatReply {
                let (_seen, sink) = collecting_sink();
                let mut state = StreamState::default();
                for p in payloads {
                    apply_stream_event(&mut state, p, &sink);
                }
                state.finish("fallback".to_string())
            };
            let reply = feed(&interleaved);

            prop_assert_eq!(&reply.message.content, &expected[1]);
            prop_assert_eq!(
                reply.message.reasoning_content.as_deref(),
                if expected[0].is_empty() { None } else { Some(expected[0].as_str()) }
            );
            prop_assert_eq!(reply.message.tool_calls.len(), 1);
            prop_assert_eq!(&reply.message.tool_calls[0].id, "t1");
            prop_assert_eq!(&reply.message.tool_calls[0].name, "fn");
            let expected_args =
                if expected[2].is_empty() { "{}".to_string() } else { expected[2].clone() };
            prop_assert_eq!(&reply.message.tool_calls[0].arguments, &expected_args);
            prop_assert_eq!(&reply.finish_reason, "tool_calls");
            let usage = reply.usage.clone().unwrap();
            prop_assert_eq!(usage.input_tokens, 9);
            prop_assert_eq!(usage.output_tokens, 12);
            prop_assert_eq!(&reply.model, "claude-x");

            // Interleaving must not matter: grouped assembly is identical.
            let grouped_reply = feed(&grouped);
            prop_assert_eq!(&grouped_reply.message.content, &reply.message.content);
            prop_assert_eq!(&grouped_reply.message.reasoning_content, &reply.message.reasoning_content);
            let call_key = |r: &ChatReply| -> Vec<(String, String, String)> {
                r.message
                    .tool_calls
                    .iter()
                    .map(|c| (c.id.clone(), c.name.clone(), c.arguments.clone()))
                    .collect()
            };
            prop_assert_eq!(call_key(&grouped_reply), call_key(&reply));
            prop_assert_eq!(&grouped_reply.finish_reason, &reply.finish_reason);
            prop_assert_eq!(&grouped_reply.model, &reply.model);
        }

        #[test]
        fn anthropic_stream_garbage_payloads_never_panic_or_emit(
            garbage in prop::collection::vec(garbage_without_open_brace(), 0..24),
        ) {
            let (seen, sink) = collecting_sink();
            let mut state = StreamState::default();
            for g in &garbage {
                apply_stream_event(&mut state, g, &sink);
            }
            prop_assert!(state.blocks.is_empty());
            prop_assert!(state.stop_reason.is_none());
            prop_assert!(seen.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn anthropic_stream_wrong_shapes_and_truncated_payloads_emit_no_content() {
        // Every proper prefix of a valid payload is incomplete JSON: the
        // unclosed opening brace keeps it from parsing at all.
        let payload = r#"{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"hello"}}"#;
        for end in 0..payload.len() {
            let (_seen, sink) = collecting_sink();
            let mut state = StreamState::default();
            apply_stream_event(&mut state, &payload[..end], &sink);
            let reply = state.finish("fallback".to_string());
            assert!(
                reply.message.content.is_empty(),
                "prefix {end} produced content"
            );
            assert!(
                reply.message.tool_calls.is_empty(),
                "prefix {end} produced calls"
            );
        }
        for bad in [
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":42}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":7}}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":5},"usage":{"output_tokens":"x"}}"#,
            r#"{"type":"nope","index":0}"#,
            "",
            "garbage",
            "{",
        ] {
            let (_seen, sink) = collecting_sink();
            let mut state = StreamState::default();
            apply_stream_event(&mut state, bad, &sink);
            let reply = state.finish("fallback".to_string());
            assert!(reply.message.content.is_empty(), "{bad}");
            assert!(reply.message.tool_calls.is_empty(), "{bad}");
        }
    }
}
