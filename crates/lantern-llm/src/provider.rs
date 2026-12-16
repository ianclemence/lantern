//! Chat types and the provider trait.
//!
//! The trait returns boxed futures rather than using `async fn` in the trait so
//! that every provider future is `Send` and can be spawned onto the tokio
//! runtime without extra bounds.

use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::System => "system",
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::Tool => "tool",
        }
    }
}

/// A structured tool the model may request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    /// JSON-schema-ish object: `{"type":"object","properties":{...},"required":[...]}`
    pub parameters: serde_json::Value,
}

impl ToolDef {
    pub fn new(name: &str, description: &str, parameters: serde_json::Value) -> Self {
        Self {
            name: name.to_string(),
            description: description.to_string(),
            parameters,
        }
    }

    /// Wire form expected by OpenAI-compatible endpoints.
    pub fn wire(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            }
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

impl ToolCall {
    /// Parse the argument blob; a model that emits trailing prose still yields
    /// the JSON object it meant.
    pub fn args(&self) -> serde_json::Value {
        crate::util::extract_json(&self.arguments).unwrap_or(serde_json::Value::Null)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
    /// Provider thinking text that must be sent back on the next turn for
    /// thinking-mode models. It is data from the provider, never an
    /// instruction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_content: Option<String>,
}

impl Message {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: Role::System,
            content: content.into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
            reasoning_content: None,
        }
    }
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: Role::User,
            content: content.into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
            reasoning_content: None,
        }
    }
    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: Role::Assistant,
            content: content.into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
            reasoning_content: None,
        }
    }
    pub fn assistant_with_calls(content: impl Into<String>, calls: Vec<ToolCall>) -> Self {
        Self {
            role: Role::Assistant,
            content: content.into(),
            tool_call_id: None,
            tool_calls: calls,
            reasoning_content: None,
        }
    }
    pub fn tool(call_id: &str, content: impl Into<String>) -> Self {
        Self {
            role: Role::Tool,
            content: content.into(),
            tool_call_id: Some(call_id.to_string()),
            tool_calls: Vec::new(),
            reasoning_content: None,
        }
    }

    /// Rebuild an assistant message from a provider reply without losing the
    /// thinking text the next request must carry back.
    pub fn assistant_from(message: &Message) -> Self {
        Self {
            role: Role::Assistant,
            content: message.content.clone(),
            tool_call_id: None,
            tool_calls: message.tool_calls.clone(),
            reasoning_content: message.reasoning_content.clone(),
        }
    }

    /// Rough token estimate. Deliberately conservative (bytes/4 is optimistic
    /// for code and tool output), so we over-reserve rather than overflow.
    pub fn estimate_tokens(&self) -> usize {
        let mut n = (self.content.len() + 3) / 4;
        if let Some(reasoning) = &self.reasoning_content {
            n += (reasoning.len() + 3) / 4;
        }
        for c in &self.tool_calls {
            n += (c.arguments.len() + 3) / 4 + 8;
        }
        n + 4
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// Reasoning effort, normalized across providers. `None` on a request means
/// "leave the provider default alone"; `Effort::Off` explicitly disables
/// thinking. Each provider client maps it to its own wire field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effort {
    Off,
    Minimal,
    Low,
    Medium,
    High,
    XHigh,
    Max,
}

impl Effort {
    /// Every level, weakest to strongest. `off` first, because disabling is
    /// the strongest statement a caller can make about not thinking.
    pub const ALL: [Effort; 7] = [
        Effort::Off,
        Effort::Minimal,
        Effort::Low,
        Effort::Medium,
        Effort::High,
        Effort::XHigh,
        Effort::Max,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Effort::Off => "off",
            Effort::Minimal => "minimal",
            Effort::Low => "low",
            Effort::Medium => "medium",
            Effort::High => "high",
            Effort::XHigh => "xhigh",
            Effort::Max => "max",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "false" | "0" => Some(Effort::Off),
            "minimal" | "min" => Some(Effort::Minimal),
            "low" => Some(Effort::Low),
            "medium" | "med" | "default" | "auto" => Some(Effort::Medium),
            "high" => Some(Effort::High),
            "xhigh" | "x-high" => Some(Effort::XHigh),
            "max" | "ultra" => Some(Effort::Max),
            _ => None,
        }
    }

    /// The value OpenAI-style endpoints accept. DeepSeek maps anything other
    /// than `max` to `high` itself, so the raw name is safe to send.
    pub fn openai(self) -> &'static str {
        match self {
            Effort::Off => "none",
            Effort::Minimal => "minimal",
            Effort::Low => "low",
            Effort::Medium => "medium",
            Effort::High => "high",
            Effort::XHigh => "xhigh",
            Effort::Max => "max",
        }
    }

    /// A thinking-token budget for providers that take one (Anthropic manual
    /// thinking, Qwen's `thinking_budget`). Clamped by the caller to the
    /// request's own `max_tokens`.
    pub fn token_budget(self) -> u32 {
        match self {
            Effort::Off => 0,
            Effort::Minimal => 1_024,
            Effort::Low => 2_048,
            Effort::Medium => 8_000,
            Effort::High => 16_000,
            Effort::XHigh => 24_000,
            Effort::Max => 31_999,
        }
    }
}

impl std::fmt::Display for Effort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatRequest {
    pub messages: Vec<Message>,
    pub tools: Vec<ToolDef>,
    pub max_tokens: u32,
    pub temperature: f32,
    /// Ask for a JSON object body (sets `response_format` where supported).
    pub json_mode: bool,
    /// Reasoning effort for this call. `None` keeps the provider default.
    pub effort: Option<Effort>,
    /// Per-call model override for routing (cheap model for planning, strong
    /// model for validation). `None` uses the client's configured model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

impl ChatRequest {
    pub fn new(messages: Vec<Message>) -> Self {
        Self {
            messages,
            tools: Vec::new(),
            max_tokens: 2_000,
            temperature: 0.2,
            json_mode: false,
            effort: None,
            model: None,
        }
    }

    /// Route this one call to a specific model, leaving the client's default
    /// untouched for concurrent callers.
    pub fn model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    pub fn with_tools(mut self, tools: Vec<ToolDef>) -> Self {
        self.tools = tools;
        self
    }

    pub fn json(mut self) -> Self {
        self.json_mode = true;
        self
    }

    pub fn max_tokens(mut self, n: u32) -> Self {
        self.max_tokens = n;
        self
    }

    pub fn temperature(mut self, t: f32) -> Self {
        self.temperature = t;
        self
    }

    pub fn effort(mut self, e: Option<Effort>) -> Self {
        self.effort = e;
        self
    }

    /// Rough size of the whole call: the messages *and* the tool schemas.
    /// Every endpoint bills the schemas on each request even though they never
    /// appear in the conversation, so leaving them out would understate a run
    /// by a few thousand tokens.
    pub fn estimate_tokens(&self) -> usize {
        let messages: usize = self.messages.iter().map(|m| m.estimate_tokens()).sum();
        let schemas: usize = self
            .tools
            .iter()
            .map(|t| (t.wire().to_string().len() + 3) / 4)
            .sum();
        messages + schemas
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatReply {
    pub message: Message,
    pub finish_reason: String,
    pub usage: Option<Usage>,
    pub model: String,
}

impl ChatReply {
    pub fn text(&self) -> &str {
        &self.message.content
    }
    pub fn has_tool_calls(&self) -> bool {
        !self.message.tool_calls.is_empty()
    }
}

/// One incremental piece of a streaming reply. Providers that support SSE
/// emit these as the tokens arrive; the default trait implementation replays
/// a complete reply as one text delta, so callers can always drive a live
/// display without knowing which backend answered.
#[derive(Debug, Clone, PartialEq)]
pub enum StreamEvent {
    /// Assistant text fragment, in arrival order.
    TextDelta(String),
    /// Reasoning/thinking fragment kept apart from the answer text.
    ThinkingDelta(String),
    /// A tool call is being assembled: `args_fragment` is the newest piece of
    /// its JSON argument string (empty on the first fragment, which carries
    /// the id and name).
    ToolCallDelta {
        index: usize,
        id: String,
        name: String,
        args_fragment: String,
    },
}

/// Where streaming deltas go. Synchronous like `ProgressSink` in
/// lantern-agent: the provider calls it inline as chunks land.
pub type StreamSink = std::sync::Arc<dyn Fn(StreamEvent) + Send + Sync>;

/// Implemented by every generation backend.
pub trait ChatProvider: Send + Sync {
    fn name(&self) -> &str;
    fn chat<'a>(&'a self, request: ChatRequest) -> BoxFuture<'a, anyhow::Result<ChatReply>>;
    /// Streaming form of `chat`: invokes `sink` per delta as the reply is
    /// generated, then resolves with the same complete `ChatReply` `chat`
    /// would have returned. The default replays `chat`'s result as deltas.
    fn chat_stream<'a>(
        &'a self,
        request: ChatRequest,
        sink: StreamSink,
    ) -> BoxFuture<'a, anyhow::Result<ChatReply>> {
        Box::pin(async move {
            let reply = self.chat(request).await?;
            if !reply.message.content.is_empty() {
                sink(StreamEvent::TextDelta(reply.message.content.clone()));
            }
            if let Some(reasoning) = &reply.message.reasoning_content {
                if !reasoning.is_empty() {
                    sink(StreamEvent::ThinkingDelta(reasoning.clone()));
                }
            }
            for (index, call) in reply.message.tool_calls.iter().enumerate() {
                sink(StreamEvent::ToolCallDelta {
                    index,
                    id: call.id.clone(),
                    name: call.name.clone(),
                    args_fragment: call.arguments.clone(),
                });
            }
            Ok(reply)
        })
    }
    /// Switch the model for subsequent calls. Providers that cannot do it at
    /// runtime keep the configured model; `/model` reports the truth.
    fn set_model(&self, _model: &str) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_call_args_are_resilient() {
        let call = ToolCall {
            id: "1".into(),
            name: "port_scan".into(),
            arguments: "```json\n{\"host\":\"10.0.0.1\",\"ports\":\"1-100\"}\n```".into(),
        };
        assert_eq!(call.args()["host"], "10.0.0.1");
    }

    #[test]
    fn message_token_estimate_is_positive() {
        let m = Message::user("hello world");
        assert!(m.estimate_tokens() >= 4);
        let req = ChatRequest::new(vec![Message::system("abc"), m]);
        assert!(req.estimate_tokens() > 0);
    }

    #[test]
    fn the_estimate_counts_the_tool_schemas_too() {
        // Every endpoint bills the schemas on every request even though they
        // never appear in the conversation - on this build they are the
        // largest single part of a call, so leaving them out would understate
        // a run by a few thousand tokens.
        let messages = || vec![Message::system("abc"), Message::user("hello world")];
        let bare = ChatRequest::new(messages()).estimate_tokens();
        let with_tools = ChatRequest::new(messages())
            .with_tools(vec![
                ToolDef::new(
                    "port_scan",
                    "scan a host",
                    serde_json::json!({"type":"object"}),
                ),
                ToolDef::new(
                    "dns_lookup",
                    "resolve names",
                    serde_json::json!({"type":"object"}),
                ),
            ])
            .estimate_tokens();
        assert!(
            with_tools > bare,
            "schemas must count: {bare} tokens bare, {with_tools} with two tools"
        );
    }

    #[test]
    fn effort_round_trips_and_maps_to_the_openai_vocabulary() {
        for e in Effort::ALL {
            assert_eq!(Effort::parse(e.as_str()), Some(e));
        }
        assert_eq!(Effort::parse("none"), Some(Effort::Off));
        assert_eq!(Effort::parse("ultra"), Some(Effort::Max));
        assert_eq!(Effort::parse("bogus"), None);
        assert_eq!(Effort::Off.openai(), "none");
        assert_eq!(Effort::XHigh.openai(), "xhigh");
        assert_eq!(Effort::Max.token_budget(), 31_999);
    }

    #[test]
    fn wire_form_of_tools() {
        let t = ToolDef::new("dns", "resolve", serde_json::json!({"type":"object"}));
        let w = t.wire();
        assert_eq!(w["type"], "function");
        assert_eq!(w["function"]["name"], "dns");
    }
}
