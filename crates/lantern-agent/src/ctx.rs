//! Everything a flow needs, wired once: config, storage, budget, scope, tool
//! registry, model provider and embeddings.

use anyhow::Context as _;
use lantern_core::budget::Budget;
use lantern_core::config::{Config, EmbedMode};
use lantern_core::scope::Scope;
use lantern_core::storage::Db;
use lantern_llm::embed::{Embedder, NoEmbedder, OllamaEmbedder};
use lantern_llm::provider::{
    ChatProvider, ChatReply, ChatRequest, Effort, Message, StreamEvent, StreamSink, Usage,
};
use lantern_tools::ctx::ToolCtx;
use lantern_tools::memory::Memory;
use lantern_tools::registry::Registry;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// What a flow actually spent, read back when it finishes.
///
/// Every number is measured rather than modelled: tokens come from the
/// endpoint's own usage block, the context high-water mark from the working set
/// that was really rendered. Together they answer the two questions the
/// defaults were guessed on - what a run costs and whether the token budget
/// ever got in the way.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Footprint {
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// Largest working set any role reached before it was summarized.
    pub peak_context: usize,
    /// Times a working set was compressed to stay inside the budget.
    pub summarizations: usize,
    /// Times the budget ended a role before it said it was done.
    pub budget_stops: usize,
}

/// Live counters for one flow. Every phase of the run writes to them, so they
/// are atomic and the flow reads a snapshot once at the end.
#[derive(Default)]
pub struct Counters {
    input_tokens: AtomicU64,
    output_tokens: AtomicU64,
    peak_context: AtomicUsize,
    summarizations: AtomicUsize,
    budget_stops: AtomicUsize,
}

impl Counters {
    pub fn usage(&self, u: Usage) {
        self.input_tokens
            .fetch_add(u.input_tokens, Ordering::Relaxed);
        self.output_tokens
            .fetch_add(u.output_tokens, Ordering::Relaxed);
    }

    /// Note the size of a working set on its way out; only the peak matters.
    pub fn context(&self, tokens: usize) {
        self.peak_context.fetch_max(tokens, Ordering::Relaxed);
    }

    pub fn summarization(&self) {
        self.summarizations.fetch_add(1, Ordering::Relaxed);
    }

    pub fn budget_stop(&self) {
        self.budget_stops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> Footprint {
        Footprint {
            input_tokens: self.input_tokens.load(Ordering::Relaxed),
            output_tokens: self.output_tokens.load(Ordering::Relaxed),
            peak_context: self.peak_context.load(Ordering::Relaxed),
            summarizations: self.summarizations.load(Ordering::Relaxed),
            budget_stops: self.budget_stops.load(Ordering::Relaxed),
        }
    }
}

pub struct AgentCtx {
    pub config: Arc<Config>,
    pub db: Arc<Db>,
    pub budget: Arc<Budget>,
    pub scope: Arc<Scope>,
    pub registry: Registry,
    pub provider: Arc<dyn ChatProvider>,
    pub embedder: Arc<dyn Embedder>,
    pub dry_run: bool,
    /// Live reasoning effort: 0 means "provider default", otherwise the
    /// index of the level in `Effort::ALL` plus one. `/effort` changes this
    /// for the rest of the session without rebuilding the client.
    pub effort: Arc<AtomicU8>,
    /// What the flow has spent so far. Counted, never estimated.
    pub counters: Counters,
    /// IPs observed resolving from in-scope hostnames, shared by every worker.
    pub resolved_ips: Arc<Mutex<HashSet<IpAddr>>>,
    /// Cheap model for decomposition/planning. `None` keeps the provider's
    /// configured model.
    pub fast_model: Option<String>,
    /// Strong model for tool work and validation. `None` keeps the default.
    pub strong_model: Option<String>,
    /// Retry policy for a single model call.
    pub retry: crate::router::RetryPolicy,
}

impl AgentCtx {
    /// Build a context. `scope_spec` is the operator's declaration for this run
    /// and is what every tool will be checked against.
    pub fn new(config: Config, scope_spec: &str, dry_run: bool) -> anyhow::Result<Self> {
        config.init_dirs().context("creating the data root")?;
        let scope = Scope::parse(scope_spec).context("parsing scope")?;
        if scope.is_empty() {
            anyhow::bail!("scope is empty: pass at least one host, IP or CIDR");
        }

        let db = Arc::new(Db::open(&config.paths.db()).context("opening database")?);
        let existing = lantern_core::budget::dir_size(&config.paths.root);
        let budget = Arc::new(Budget::new(config.data_cap_bytes, existing));
        let registry = Registry::new(&config).context("building tool registry")?;

        // One factory for the agent and the wizard, so both agree on when a
        // configuration is runnable.
        let provider = crate::provider::provider_for(&config, dry_run)?;

        let embedder: Arc<dyn Embedder> = match config.embed.mode {
            EmbedMode::Ollama => Arc::new(OllamaEmbedder::new(
                &config.embed.url,
                &config.embed.model,
                config.embed.dims,
            )),
            EmbedMode::Disabled => Arc::new(NoEmbedder),
        };

        let effort = config
            .llm
            .effort
            .as_deref()
            .and_then(Effort::parse)
            .map(effort_code)
            .unwrap_or(0);
        Ok(Self {
            config: Arc::new(config),
            db,
            budget,
            scope: Arc::new(scope),
            registry,
            provider,
            embedder,
            dry_run,
            effort: Arc::new(AtomicU8::new(effort)),
            counters: Counters::default(),
            resolved_ips: Arc::new(Mutex::new(HashSet::new())),
            fast_model: non_empty_env("LANTERN_LLM_MODEL_FAST"),
            strong_model: non_empty_env("LANTERN_LLM_MODEL_STRONG"),
            retry: crate::router::RetryPolicy::default(),
        })
    }

    /// Override the retry policy (tests use `RetryPolicy::immediate`).
    pub fn with_retry_policy(mut self, retry: crate::router::RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// Route a call by class: cheap for decomposition/planning, strong for
    /// work/validation. A `None` route leaves the provider default in place.
    fn route(&self, class: crate::router::CallClass) -> Option<&str> {
        if class.is_cheap() {
            self.fast_model.as_deref()
        } else {
            self.strong_model.as_deref()
        }
    }

    /// One counted, retried model call with an explicit routing class.
    pub async fn chat_class(
        &self,
        class: crate::router::CallClass,
        mut request: ChatRequest,
    ) -> anyhow::Result<ChatReply> {
        if request.model.is_none() {
            if let Some(model) = self.route(class) {
                request.model = Some(model.to_string());
            }
        }
        self.chat(request).await
    }

    /// Swap the model provider (tests, `--dry-run` with a fixed script).
    pub fn with_provider(mut self, provider: Arc<dyn ChatProvider>) -> Self {
        self.provider = provider;
        self.dry_run = true;
        self
    }

    /// Per-flow execution context handed to every tool.
    pub fn tool_ctx(&self, flow_id: Option<&str>, offensive: bool) -> anyhow::Result<ToolCtx> {
        let mut ctx = ToolCtx::new(
            self.config.clone(),
            self.db.clone(),
            self.budget.clone(),
            self.scope.clone(),
            flow_id.map(|s| s.to_string()),
            offensive,
        )?;
        ctx.resolved_ips = self.resolved_ips.clone();
        Ok(ctx)
    }

    /// Memory namespace for a flow (its declared scope string).
    pub fn memory(&self, scope_key: &str) -> Memory {
        Memory::new(self.db.clone(), scope_key, self.embedder.clone())
    }

    /// The live effort, or `None` for the provider default.
    pub fn effort(&self) -> Option<Effort> {
        effort_from_code(self.effort.load(Ordering::Relaxed))
    }

    /// Change the effort for every later call in this session.
    pub fn set_effort(&self, effort: Option<Effort>) {
        self.effort
            .store(effort.map(effort_code).unwrap_or(0), Ordering::Relaxed);
    }

    /// One model call, counted.
    ///
    /// Every phase reaches the provider through here, so what the flow reports
    /// at the end is what the endpoint actually billed rather than a number
    /// reconstructed afterwards from logs.
    pub async fn chat(&self, mut request: ChatRequest) -> anyhow::Result<ChatReply> {
        if request.effort.is_none() {
            request.effort = self.effort();
        }
        let mut attempt = 0u32;
        loop {
            match self.provider.chat(request.clone()).await {
                Ok(reply) => {
                    if let Some(u) = reply.usage {
                        self.counters.usage(u);
                    }
                    return Ok(reply);
                }
                Err(e) => {
                    attempt = attempt.saturating_add(1);
                    if attempt >= self.retry.attempts.max(1)
                        || !crate::router::is_transient(&format!("{e:#}"))
                    {
                        return Err(e);
                    }
                    tracing::warn!(
                        attempt,
                        error = %e,
                        delay_ms = self.retry.delay_ms(attempt),
                        "model call failed; retrying"
                    );
                    self.retry.wait(attempt).await;
                }
            }
        }
    }

    /// Streaming twin of `chat`: deltas go to `sink` as they arrive and the
    /// complete reply is counted exactly once, on success. A failed attempt
    /// is retried only when it emitted no delta yet — replaying a retry
    /// after partial text reached the operator would duplicate output, the
    /// same reason reference omits a failed attempt from the projection instead of
    /// re-sending it.
    pub async fn chat_streaming(
        &self,
        mut request: ChatRequest,
        sink: StreamSink,
    ) -> anyhow::Result<ChatReply> {
        if request.effort.is_none() {
            request.effort = self.effort();
        }
        let emitted = Arc::new(AtomicU64::new(0));
        let wrapped: StreamSink = {
            let emitted = emitted.clone();
            Arc::new(move |ev: StreamEvent| {
                emitted.fetch_add(1, Ordering::Relaxed);
                sink(ev);
            })
        };
        let mut attempt = 0u32;
        loop {
            match self
                .provider
                .chat_stream(request.clone(), wrapped.clone())
                .await
            {
                Ok(reply) => {
                    if let Some(u) = reply.usage {
                        self.counters.usage(u);
                    }
                    return Ok(reply);
                }
                Err(e) => {
                    attempt = attempt.saturating_add(1);
                    let already_streamed = emitted.load(Ordering::Relaxed) > 0;
                    if already_streamed
                        || attempt >= self.retry.attempts.max(1)
                        || !crate::router::is_transient(&format!("{e:#}"))
                    {
                        return Err(e);
                    }
                    tracing::warn!(
                        attempt,
                        error = %e,
                        delay_ms = self.retry.delay_ms(attempt),
                        "model stream failed before first delta; retrying"
                    );
                    self.retry.wait(attempt).await;
                }
            }
        }
    }

    /// `chat_streaming` with role-based model routing applied first.
    pub async fn chat_class_streaming(
        &self,
        class: crate::router::CallClass,
        mut request: ChatRequest,
        sink: StreamSink,
    ) -> anyhow::Result<ChatReply> {
        if request.model.is_none() {
            if let Some(model) = self.route(class) {
                request.model = Some(model.to_string());
            }
        }
        self.chat_streaming(request, sink).await
    }

    /// One-shot completion for the planning and reflection phases.
    ///
    /// A reasoning model spends the completion budget thinking before it
    /// answers: asked for 500 tokens on this host, one returned 500 reasoning
    /// tokens and an empty string, and the plan with it. So the ask carries
    /// headroom, and a blank reply is asked for once more at double the
    /// budget before the caller is told the model said nothing.
    pub async fn complete(&self, prompt: &str, max_tokens: u32) -> anyhow::Result<String> {
        let mut budget = max_tokens.saturating_mul(4).max(2_048);
        for attempt in 0..2u8 {
            let reply = self
                .chat_class(
                    crate::router::CallClass::Plan,
                    lantern_llm::provider::ChatRequest::new(vec![
                        lantern_llm::provider::Message::system(format!(
                            "{} Answer concisely.",
                            crate::prompts::identity_preamble()
                        )),
                        lantern_llm::provider::Message::user(prompt),
                    ])
                    .max_tokens(budget),
                )
                .await?;
            let text = reply.text().to_string();
            if !text.trim().is_empty() {
                return Ok(text);
            }
            if attempt == 0 {
                budget = budget.saturating_mul(2).min(8_192);
            }
        }
        anyhow::bail!("model returned no content with {budget} tokens of budget")
    }
}

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Structured completion: ask for a JSON object, parse it, and retry once with
/// a stricter instruction when the model wrapped it in prose. This replaces
/// prose scraping at the pipeline boundaries.
impl AgentCtx {
    pub async fn complete_json(
        &self,
        prompt: &str,
        max_tokens: u32,
    ) -> anyhow::Result<serde_json::Value> {
        let mut last = String::new();
        for attempt in 0..2u32 {
            let mut ask = prompt.to_string();
            if attempt > 0 {
                ask.push_str("\n\nReturn ONLY one JSON object. No prose, no code fence.");
            }
            let reply = self
                .chat_class(
                    crate::router::CallClass::Plan,
                    ChatRequest::new(vec![
                        Message::system(format!(
                            "{} Reply with exactly one JSON object and nothing else.",
                            crate::prompts::identity_preamble()
                        )),
                        Message::user(ask),
                    ])
                    .max_tokens(max_tokens)
                    .json(),
                )
                .await?;
            last = reply.text().to_string();
            if let Some(value) = lantern_llm::util::extract_json::<serde_json::Value>(&last) {
                return Ok(value);
            }
        }
        anyhow::bail!(
            "model did not return a JSON object: {}",
            lantern_core::text_clip(&last, 200)
        )
    }
}

fn effort_code(effort: Effort) -> u8 {
    Effort::ALL
        .iter()
        .position(|e| *e == effort)
        .map(|i| i as u8 + 1)
        .unwrap_or(0)
}

fn effort_from_code(code: u8) -> Option<Effort> {
    code.checked_sub(1)
        .and_then(|i| Effort::ALL.get(i as usize).copied())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_core::config::Paths;

    fn config() -> Config {
        let root = std::env::temp_dir().join(format!(
            "lantern-agentctx-{}-{}",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("t")
                .replace("::", "_")
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mut c = Config::load().unwrap();
        c.paths = Paths::new(root);
        c
    }

    #[tokio::test]
    async fn complete_asks_again_when_thinking_eats_the_whole_budget() {
        use lantern_llm::mock::{MockProvider, Scripted};
        let mock = std::sync::Arc::new(MockProvider::with_script(vec![
            Scripted::Text(String::new()),
            Scripted::Text("1. Resolve DNS\n2. Fingerprint TLS".into()),
        ]));
        let ctx = AgentCtx::new(config(), "example.com", true)
            .unwrap()
            .with_provider(mock.clone());

        let out = ctx.complete("write the plan", 500).await.unwrap();
        assert!(out.contains("Resolve DNS"), "{out}");
        assert_eq!(
            mock.calls.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "the empty reply must be retried once"
        );
    }

    #[tokio::test]
    async fn complete_reports_a_model_that_never_answers() {
        use lantern_llm::mock::{MockProvider, Scripted};
        let mock = std::sync::Arc::new(MockProvider::with_script(vec![
            Scripted::Text(String::new()),
            Scripted::Text(String::new()),
        ]));
        let ctx = AgentCtx::new(config(), "example.com", true)
            .unwrap()
            .with_provider(mock);

        let err = ctx.complete("write the plan", 500).await.unwrap_err();
        assert!(err.to_string().contains("no content"), "{err}");
    }

    #[test]
    fn rejects_an_empty_scope() {
        let err = AgentCtx::new(config(), "  ", true)
            .err()
            .expect("empty scope must be rejected");
        assert!(err.to_string().contains("scope"), "got: {err}");
    }

    #[test]
    fn dry_run_needs_no_key() {
        let mut c = config();
        c.llm.api_key.clear();
        let ctx = AgentCtx::new(c, "example.com", true).unwrap();
        assert!(ctx.dry_run);
        assert_eq!(ctx.provider.name(), "mock");
        assert!(ctx.scope.allows("example.com"));
    }

    #[test]
    fn live_mode_demands_a_key() {
        let mut c = config();
        c.llm.api_key.clear();
        c.offline = false;
        let err = AgentCtx::new(c, "example.com", false)
            .err()
            .expect("live mode without a key must be rejected");
        assert!(err.to_string().contains("DEEPSEEK_API_KEY"), "got: {err}");
    }

    #[test]
    fn registry_only_exposes_allowlisted_hosts() {
        let mut c = config();
        c.allowlist = vec!["nmap".into()];
        let ctx = AgentCtx::new(c, "example.com", true).unwrap();
        assert!(ctx.registry.get("host_nmap").is_some());
        assert!(ctx.registry.get("host_sqlmap").is_none());
        assert!(ctx.registry.get("port_scan").is_some());
    }

    #[tokio::test]
    async fn tool_ctx_is_scoped_and_per_flow() {
        let ctx = AgentCtx::new(config(), "example.com, 93.184.216.0/24", true).unwrap();
        let t = ctx.tool_ctx(Some("flw_x"), false).unwrap();
        assert!(t.check_scope("example.com").is_ok());
        assert!(t.check_scope("evil.test").is_err());
        assert!(t.workdir.ends_with("flw_x"));
        assert!(!t.offensive);
    }

    #[tokio::test]
    async fn every_model_call_adds_what_it_cost() {
        use lantern_llm::mock::{MockProvider, Scripted};
        use lantern_llm::provider::Message;
        let mock = Arc::new(MockProvider::with_script(vec![
            Scripted::Text("first".into()),
            Scripted::Text("second".into()),
        ]));
        let ctx = AgentCtx::new(config(), "example.com", true)
            .unwrap()
            .with_provider(mock);

        for _ in 0..2 {
            ctx.chat(ChatRequest::new(vec![Message::user("hi")]))
                .await
                .unwrap();
        }

        let fp = ctx.counters.snapshot();
        assert!(
            fp.input_tokens > 0,
            "the endpoint's own usage block must reach the footprint: {fp:?}"
        );
        assert_eq!(
            fp.output_tokens, 16,
            "two scripted replies at 8 output tokens each"
        );
    }

    #[test]
    fn effort_round_trips_through_the_live_override() {
        let ctx = AgentCtx::new(config(), "example.com", true).unwrap();
        assert_eq!(
            ctx.effort(),
            None,
            "no configured effort means provider default"
        );
        for e in Effort::ALL {
            ctx.set_effort(Some(e));
            assert_eq!(ctx.effort(), Some(e));
        }
        ctx.set_effort(None);
        assert_eq!(ctx.effort(), None);
    }

    #[test]
    fn the_footprint_keeps_peaks_not_last_readings() {
        let c = Counters::default();
        c.context(100);
        c.context(900);
        c.context(500);
        c.summarization();
        c.budget_stop();

        let fp = c.snapshot();
        assert_eq!(fp.peak_context, 900, "the high-water mark survives");
        assert_eq!(fp.summarizations, 1);
        assert_eq!(fp.budget_stops, 1);
        assert_eq!(fp.input_tokens, 0, "nothing was called");
    }

    #[tokio::test]
    async fn transient_model_failure_is_retried() {
        use lantern_llm::mock::{MockProvider, Scripted};
        use std::sync::Arc;
        let mock = Arc::new(MockProvider::with_script(vec![
            Scripted::Fail("HTTP 503 Service Unavailable".into()),
            Scripted::Text("recovered".into()),
        ]));
        let ctx = AgentCtx::new(config(), "example.com", true)
            .unwrap()
            .with_provider(mock.clone())
            .with_retry_policy(crate::router::RetryPolicy::immediate());
        let reply = ctx
            .chat(ChatRequest::new(vec![Message::user("hi")]))
            .await
            .expect("retry recovers");
        assert_eq!(reply.text(), "recovered");
        assert_eq!(mock.call_count(), 2);
    }

    #[tokio::test]
    async fn permanent_model_failure_is_not_retried() {
        use lantern_llm::mock::{MockProvider, Scripted};
        use std::sync::Arc;
        let mock = Arc::new(MockProvider::with_script(vec![
            Scripted::Fail("HTTP 401 unauthorized".into()),
            Scripted::Text("must not run".into()),
        ]));
        let ctx = AgentCtx::new(config(), "example.com", true)
            .unwrap()
            .with_provider(mock.clone())
            .with_retry_policy(crate::router::RetryPolicy::immediate());
        assert!(ctx
            .chat(ChatRequest::new(vec![Message::user("hi")]))
            .await
            .is_err());
        assert_eq!(mock.call_count(), 1, "a 401 is not a transient error");
    }

    #[tokio::test]
    async fn complete_json_retries_prose_and_parses_a_fence() {
        use lantern_llm::mock::{MockProvider, Scripted};
        use std::sync::Arc;
        let mock = Arc::new(MockProvider::with_script(vec![
            Scripted::Text("Sure, here is the plan in words.".into()),
            Scripted::Text("```json\n{\"goals\":[{\"text\":\"map surface\"}]}\n```".into()),
        ]));
        let ctx = AgentCtx::new(config(), "example.com", true)
            .unwrap()
            .with_provider(mock.clone())
            .with_retry_policy(crate::router::RetryPolicy::immediate());
        let value = ctx.complete_json("decompose", 100).await.expect("json");
        assert_eq!(value["goals"][0]["text"], "map surface");
        assert_eq!(mock.call_count(), 2, "the prose reply is retried");
    }

    struct Capturing {
        seen: std::sync::Mutex<Vec<Option<String>>>,
    }

    impl lantern_llm::provider::ChatProvider for Capturing {
        fn name(&self) -> &str {
            "capturing"
        }
        fn chat<'a>(
            &'a self,
            request: ChatRequest,
        ) -> lantern_llm::provider::BoxFuture<'a, anyhow::Result<ChatReply>> {
            Box::pin(async move {
                self.seen
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(request.model.clone());
                Ok(ChatReply {
                    message: Message::assistant("{}"),
                    finish_reason: "stop".into(),
                    usage: None,
                    model: "capturing".into(),
                })
            })
        }
    }

    #[tokio::test]
    async fn call_class_routes_to_fast_or_strong_model() {
        use std::sync::Arc;
        let cap = Arc::new(Capturing {
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let mut ctx = AgentCtx::new(config(), "example.com", true)
            .unwrap()
            .with_provider(cap.clone());
        ctx.fast_model = Some("cheap-model".into());
        ctx.strong_model = Some("strong-model".into());
        ctx.chat_class(
            crate::router::CallClass::Plan,
            ChatRequest::new(vec![Message::user("plan")]),
        )
        .await
        .unwrap();
        ctx.chat_class(
            crate::router::CallClass::Validate,
            ChatRequest::new(vec![Message::user("validate")]),
        )
        .await
        .unwrap();
        let seen = cap.seen.lock().unwrap();
        assert_eq!(seen[0].as_deref(), Some("cheap-model"));
        assert_eq!(seen[1].as_deref(), Some("strong-model"));
    }
}
