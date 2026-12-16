//! The runtime loop: plan -> roles (tool calling) -> judgement -> report.
//!
//! Design notes:
//! * one `ToolCtx` per flow, so every tool call is checked against that flow's
//!   scope, budget and workdir;
//! * every model turn is bounded (`max_steps`, token budget, wall clock);
//! * a role failure is recorded and does not abort the flow - the report has to
//!   explain what happened, including partial runs.

use crate::ctx::{AgentCtx, Footprint};
use crate::findings;
use crate::prompts;
use crate::report;
use crate::roles::{role, RoleId};
use anyhow::Context as _;
use lantern_llm::provider::{ChatRequest, Message, StreamEvent, StreamSink};
use lantern_llm::ContextWindow;
use lantern_tools::ctx::ToolCtx;
use lantern_tools::memory::Memory;
use serde_json::json;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// One live progress event from a running flow. The terminal renders these as
/// they arrive; the plain CLI prints nothing for them.
#[derive(Debug, Clone)]
pub enum ProgressEvent {
    PlanStarted,
    /// A model call is about to start. The UI uses this to show "thinking"
    /// while the request is in flight; nothing else is emitted until it
    /// returns.
    ModelCall {
        role: RoleId,
        step: usize,
    },
    /// The assistant text a model step produced (clipped by the producer;
    /// this is what lets an operator see the agent's reasoning, not just the
    /// names of its tools). Emitted at step end only when the step produced
    /// no live deltas; streamed steps arrive as `ModelDelta` instead.
    ModelText {
        role: RoleId,
        step: usize,
        text: String,
    },
    /// One live token delta from a streaming model call, tagged with the
    /// actor that produced it (a role name, `sub-task`, or a worker id).
    /// `thinking` separates reasoning text from answer text, mirroring the
    /// provider's own split.
    ModelDelta {
        tag: String,
        thinking: bool,
        delta: String,
    },
    /// A tool call's arguments are streaming in, before execution starts.
    /// `args_fragment` is the newest piece; name arrives with the call.
    ToolCallDelta {
        name: String,
        args_fragment: String,
    },
    /// The working set is being summarized (`started=true`) or has been
    /// (`started=false`).
    Compaction {
        started: bool,
    },
    /// Token usage reported by the endpoint for one call.
    Tokens {
        input: u64,
        output: u64,
    },
    RoleStarted(RoleId),
    ToolStarted {
        name: String,
        args: serde_json::Value,
    },
    ToolFinished {
        name: String,
        ok: bool,
        summary: String,
        duration_ms: u64,
    },
    RoleFinished {
        role: RoleId,
        steps: usize,
        error: bool,
    },
    /// A role's `delegate_task` call passed validation and is about to run
    /// its own bounded sub-loop. `objective` is clipped for display -
    /// terminals don't want a 3,000-character line.
    DelegateStarted {
        parent: RoleId,
        objective: String,
    },
    DelegatedModelCall {
        step: usize,
    },
    DelegatedModelText {
        step: usize,
        text: String,
    },
    DelegatedToolStarted {
        name: String,
        args: serde_json::Value,
    },
    DelegatedToolFinished {
        name: String,
        ok: bool,
        summary: String,
        duration_ms: u64,
    },
    /// The delegated sub-task returned (successfully or not).
    DelegateFinished {
        steps: usize,
        error: bool,
    },
    /// One autonomous graph event: a goal, intent, worker, fact, finding, or
    /// proof. The label is stable and the text is already human-readable.
    Auto {
        label: String,
        text: String,
        ok: bool,
    },
}

/// Where progress events go. `None` means nobody is watching.
pub type ProgressSink = std::sync::Arc<dyn Fn(ProgressEvent) + Send + Sync>;

/// What the operator asked for.
#[derive(Clone)]
pub struct FlowOptions {
    pub target: String,
    pub scope: String,
    pub offensive: bool,
    /// Empty means "run the default pipeline".
    pub roles: Vec<RoleId>,
    /// Override the per-role step cap (clamped down, never up, per role).
    pub max_steps: Option<usize>,
    /// Additional steps earned by a role from how much of the operator's own
    /// instruction (`lantern ask`) pointed at it - see
    /// `intent::Intent::step_boosts`. Raises a role's budget above its
    /// static default, unlike `max_steps`, which only ever lowers it; an
    /// explicit `max_steps` still wins as the hard ceiling over both.
    pub extra_steps: Vec<(RoleId, usize)>,
    /// What kind of engagement the operator's own instruction sounds like -
    /// see `intent::Intent::engagement_profile` and
    /// `prompts::engagement_addendum`. `General` (the default) changes
    /// nothing about the system prompt a plain `lantern run` gets.
    pub engagement_profile: crate::intent::EngagementProfile,
    /// Roles may stop and ask the operator a question (`ask_operator`).
    pub interactive: bool,
    /// The chat session that started this flow, when it came from `lantern
    /// chat`. Stored on the flow row so reports and session listings can link
    /// a run back to the conversation.
    pub session_id: Option<String>,
    /// The operator's own instruction, verbatim (`lantern ask`). Stored with
    /// the flow as an artifact; each role sees the condensed head of it.
    pub directive: Option<String>,
    /// Live progress feed for the terminal. Nothing else reads it.
    pub progress: Option<ProgressSink>,
    /// Set to stop the flow at the next step boundary. Checked per model step
    /// and per tool call; the flow then reports `aborted` with whatever it
    /// finished, instead of silently running on.
    pub abort: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// Lines the operator typed while the flow runs. Drained at each step
    /// boundary into the working set and cross-role memory, so later roles
    /// act on them.
    pub steering: Option<std::sync::Arc<std::sync::Mutex<Vec<String>>>>,
    /// Resume an existing flow instead of creating a new one. The supervisor
    /// reads that flow's checkpoint and skips phases it already completed.
    pub resume_of: Option<String>,
    /// Run the goal/intent graph engine instead of the fixed role pipeline.
    pub autonomous: bool,
    /// Concurrent intent workers.
    pub workers: usize,
    /// Planner rounds. Each round may add several intents.
    pub rounds: usize,
    /// Model turns allowed for one intent.
    pub intent_turns: usize,
    /// Minimum spacing between tool calls to the same host, in milliseconds.
    pub noise_ms: u64,
    /// Operator-owned marker proving data access without reading a real row.
    pub canary: Option<String>,
    /// Supplied test identities, label only (never a password).
    pub test_accounts: Vec<String>,
    /// Supplied test tenants.
    pub tenants: Vec<String>,
    /// Hard ceiling on HTTP requests to one host; 0 means unlimited.
    pub max_requests_per_host: u32,
    /// Hard ceiling on total network operations in the flow; 0 means unlimited.
    pub max_total_requests: u32,
    /// Strict evidence: an open finding with no bound traffic is downgraded to
    /// `needs-review` before the report renders.
    pub strict_evidence: bool,
    /// Reproduce-twice: replay each finding's bound request twice and downgrade
    /// it unless both replays match the captured response.
    pub verify_findings: bool,
}

// `progress` and `abort` carry no printable state, so they debug as presence.
impl std::fmt::Debug for FlowOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowOptions")
            .field("target", &self.target)
            .field("scope", &self.scope)
            .field("offensive", &self.offensive)
            .field("roles", &self.roles)
            .field("max_steps", &self.max_steps)
            .field("extra_steps", &self.extra_steps)
            .field("engagement_profile", &self.engagement_profile)
            .field("interactive", &self.interactive)
            .field(
                "directive",
                &self.directive.as_ref().map(|d| d.chars().count()),
            )
            .field("progress", &self.progress.is_some())
            .field("abort", &self.abort.is_some())
            .field("steering", &self.steering.is_some())
            .field("resume_of", &self.resume_of)
            .field("autonomous", &self.autonomous)
            .field("workers", &self.workers)
            .field("rounds", &self.rounds)
            .field("intent_turns", &self.intent_turns)
            .field("noise_ms", &self.noise_ms)
            .field("canary_configured", &self.canary.is_some())
            .field("test_accounts", &self.test_accounts.len())
            .field("tenants", &self.tenants.len())
            .field("max_requests_per_host", &self.max_requests_per_host)
            .field("max_total_requests", &self.max_total_requests)
            .field("strict_evidence", &self.strict_evidence)
            .field("verify_findings", &self.verify_findings)
            .finish()
    }
}

fn emit(opts: &FlowOptions, ev: ProgressEvent) {
    if let Some(sink) = &opts.progress {
        sink(ev);
    }
}

/// Build the streaming sink for one model call: provider deltas become
/// `ModelDelta`/`ToolCallDelta` progress events under `tag`, and `streamed`
/// records whether any text delta arrived (so the step-final `ModelText`
/// event is skipped when the operator already watched the text arrive).
fn delta_sink(opts: &FlowOptions, tag: &str, streamed: Arc<AtomicBool>) -> StreamSink {
    let progress = opts.progress.clone();
    let tag = tag.to_string();
    Arc::new(move |ev: StreamEvent| {
        let Some(sink) = &progress else { return };
        match ev {
            StreamEvent::TextDelta(delta) => {
                if !delta.is_empty() {
                    // Only answer text suppresses the final ModelText event;
                    // a thinking-only stream must not hide the answer (X5).
                    streamed.store(true, Ordering::Relaxed);
                }
                sink(ProgressEvent::ModelDelta {
                    tag: tag.clone(),
                    thinking: false,
                    delta,
                });
            }
            StreamEvent::ThinkingDelta(delta) => {
                // Reasoning is shown live but does not mark the answer as
                // streamed (X5): the step-final ModelText still fires.
                sink(ProgressEvent::ModelDelta {
                    tag: tag.clone(),
                    thinking: true,
                    delta,
                });
            }
            StreamEvent::ToolCallDelta {
                name,
                args_fragment,
                ..
            } => {
                sink(ProgressEvent::ToolCallDelta {
                    name,
                    args_fragment,
                });
            }
        }
    })
}

fn aborted(opts: &FlowOptions) -> bool {
    opts.abort
        .as_ref()
        .map(|a| a.load(Ordering::Relaxed))
        .unwrap_or(false)
}

/// Await a model call while watching the operator's abort flag. Dropping the
/// future cancels the request instead of waiting for a long completion.
async fn abortable<F, T>(opts: &FlowOptions, future: F) -> anyhow::Result<T>
where
    F: Future<Output = anyhow::Result<T>>,
{
    let Some(flag) = opts.abort.clone() else {
        return future.await;
    };
    let mut future = std::pin::pin!(future);
    loop {
        if flag.load(Ordering::Relaxed) {
            anyhow::bail!("aborted by operator");
        }
        tokio::select! {
            result = &mut future => return result,
            _ = tokio::time::sleep(Duration::from_millis(40)) => {}
        }
    }
}

impl FlowOptions {
    pub fn new(target: impl Into<String>, scope: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            scope: scope.into(),
            offensive: false,
            roles: Vec::new(),
            max_steps: None,
            extra_steps: Vec::new(),
            engagement_profile: crate::intent::EngagementProfile::default(),
            interactive: false,
            session_id: None,
            directive: None,
            progress: None,
            abort: None,
            steering: None,
            resume_of: None,
            autonomous: false,
            workers: 2,
            rounds: 6,
            intent_turns: 8,
            noise_ms: 200,
            canary: None,
            test_accounts: Vec::new(),
            tenants: Vec::new(),
            max_requests_per_host: 0,
            max_total_requests: 0,
            strict_evidence: false,
            verify_findings: false,
        }
    }

    pub fn offensive(mut self, yes: bool) -> Self {
        self.offensive = yes;
        self
    }

    pub fn interactive(mut self, yes: bool) -> Self {
        self.interactive = yes;
        self
    }

    pub fn roles(mut self, roles: Vec<RoleId>) -> Self {
        self.roles = roles;
        self
    }

    pub fn autonomous(mut self) -> Self {
        self.autonomous = true;
        self
    }

    /// Continue an existing flow from its stored checkpoint.
    pub fn resume(mut self, flow_id: impl Into<String>) -> Self {
        self.resume_of = Some(flow_id.into());
        self
    }

    pub fn workers(mut self, workers: usize) -> Self {
        self.workers = workers.max(1);
        self
    }

    pub fn rounds(mut self, rounds: usize) -> Self {
        self.rounds = rounds.max(1);
        self
    }

    pub fn intent_turns(mut self, turns: usize) -> Self {
        self.intent_turns = turns.max(1);
        self
    }

    pub fn noise_ms(mut self, ms: u64) -> Self {
        self.noise_ms = ms;
        self
    }

    pub fn canary(mut self, marker: Option<String>) -> Self {
        self.canary = marker;
        self
    }

    pub fn test_accounts(mut self, labels: Vec<String>) -> Self {
        self.test_accounts = labels;
        self
    }

    pub fn tenants(mut self, tenants: Vec<String>) -> Self {
        self.tenants = tenants;
        self
    }

    pub fn max_requests_per_host(mut self, max: u32) -> Self {
        self.max_requests_per_host = max;
        self
    }

    pub fn max_total_requests(mut self, max: u32) -> Self {
        self.max_total_requests = max;
        self
    }

    pub fn strict_evidence(mut self, yes: bool) -> Self {
        self.strict_evidence = yes;
        self
    }

    pub fn verify_findings(mut self, yes: bool) -> Self {
        self.verify_findings = yes;
        self
    }

    /// Build the validated canary for the tool context. An invalid marker is
    /// an operator error, never silently ignored.
    pub fn canary_config(&self) -> anyhow::Result<Option<lantern_core::canary::Canary>> {
        let Some(marker) = &self.canary else {
            return Ok(None);
        };
        let accounts = self
            .test_accounts
            .iter()
            .map(|label| lantern_core::canary::TestAccount::new(label.clone()))
            .collect();
        let canary = lantern_core::canary::Canary::new(marker.clone())?
            .with_accounts(accounts)
            .with_tenants(self.tenants.clone());
        Ok(Some(canary))
    }
}

/// Result of one role.
#[derive(Debug, Clone)]
pub struct RoleOutcome {
    pub role: RoleId,
    pub summary: String,
    pub steps: usize,
    pub findings: usize,
    pub error: Option<String>,
}

/// Result of a whole flow.
#[derive(Debug, Clone)]
pub struct FlowOutcome {
    pub flow_id: String,
    pub plan: String,
    pub roles: Vec<RoleOutcome>,
    pub findings: usize,
    pub steps: usize,
    /// Tool invocations across every role, failures included.
    pub tool_calls: usize,
    pub report: Option<PathBuf>,
    pub warnings: Vec<String>,
    pub elapsed_ms: u64,
    /// Measured spend: what the endpoint billed and how hard the context
    /// budget was pushed. Read back so the operator can tune the defaults from
    /// a run instead of from a guess.
    pub footprint: Footprint,
}

fn default_plan(target: &str) -> String {
    format!(
        "1. Resolve DNS for {target} and record the addresses.\n\
         2. Fingerprint TLS certificates and HTTP response headers.\n\
         3. Discover open TCP ports on the target.\n\
         4. Enumerate exposed paths and known web-server issues.\n\
         5. Correlate everything into findings with evidence."
    )
}

/// Run a complete assessment flow.
pub async fn run_flow(agent: &AgentCtx, mut opts: FlowOptions) -> anyhow::Result<FlowOutcome> {
    let started = std::time::Instant::now();
    // Jev (System One) is the swarm's router: when configured, it may name
    // the engagement profile the heuristics could not. It only ever
    // overrides a `General` read, only at high confidence, and any failure
    // is a silent no-op — deterministic routing stays authoritative.
    if opts.engagement_profile == crate::intent::EngagementProfile::General {
        if let Some(jev) = crate::jev::JevClient::from_env() {
            let directive = opts
                .directive
                .clone()
                .unwrap_or_else(|| opts.target.clone());
            let criteria: [(&str, &str); 6] = [
                ("web_application", "A web application security assessment (OWASP territory: injection, access control, auth/session, misconfiguration)"),
                ("api", "An API security assessment (REST/GraphQL endpoints, object/function authorization, exposed data)"),
                ("internal_ad", "Internal network or Active Directory assessment (SMB/Kerberos/LDAP, domain services)"),
                ("cloud", "Cloud posture assessment (cloud storage, identity, exposed cloud endpoints)"),
                ("network_infrastructure", "Network infrastructure assessment (ports, services, protocols, segmentation)"),
                ("general", "A general question that is not clearly any of the above assessments"),
            ];
            match jev
                .choice(
                    &directive,
                    "What kind of security assessment is the operator asking for?",
                    &criteria,
                )
                .await
            {
                Ok(ans) if ans.confidence >= 0.70 => {
                    let picked = match ans.choice.as_str() {
                        "web_application" => Some(crate::intent::EngagementProfile::WebApp),
                        "api" => Some(crate::intent::EngagementProfile::Api),
                        "internal_ad" => Some(crate::intent::EngagementProfile::InternalAd),
                        "cloud" => Some(crate::intent::EngagementProfile::Cloud),
                        "network_infrastructure" => {
                            Some(crate::intent::EngagementProfile::NetworkInfra)
                        }
                        _ => None,
                    };
                    if let Some(profile) = picked {
                        opts.engagement_profile = profile;
                        if let Some(sink) = &opts.progress {
                            sink(ProgressEvent::Auto {
                                label: "jev".into(),
                                text: format!(
                                    "engagement profile \u{2192} {} (confidence {:.2})",
                                    ans.choice, ans.confidence
                                ),
                                ok: true,
                            });
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "jev routing unavailable; continuing with heuristic profile");
                }
            }
        }
    }
    let target = opts.target.trim().to_string();
    if target.is_empty() {
        anyhow::bail!("empty target");
    }
    let scope = agent.scope.render();
    agent
        .scope
        .require(&target)
        .with_context(|| format!("target `{target}` is outside the declared scope `{scope}`"))?;

    let resume_id = opts
        .resume_of
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let flow_id = match &resume_id {
        Some(id) => id.clone(),
        None => lantern_core::ids::new_flow(),
    };
    let order: Vec<RoleId> = if opts.roles.is_empty() {
        crate::roles::pipeline().to_vec()
    } else {
        opts.roles.clone()
    };
    if resume_id.is_some() {
        if agent.db.get_flow(&flow_id)?.is_none() {
            anyhow::bail!("cannot resume unknown flow `{flow_id}`");
        }
    } else {
        agent.db.create_flow(
            &flow_id,
            &target,
            &scope,
            &json!({
                "offensive": opts.offensive,
                "roles": order.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
                "dry_run": agent.dry_run,
                "directive_chars": opts.directive.as_ref().map(|d| d.chars().count()).unwrap_or(0),
                "session_id": opts.session_id,
                "autonomous": opts.autonomous,
                "workers": opts.workers,
                "rounds": opts.rounds,
                "intent_turns": opts.intent_turns,
                "noise_ms": opts.noise_ms,
                "canary_configured": opts.canary.is_some(),
                "test_accounts": opts.test_accounts,
                "tenants": opts.tenants,
                "strict_evidence": opts.strict_evidence,
                "verify_findings": opts.verify_findings,
            }),
        )?;
    }
    agent.db.set_flow_status(&flow_id, "running")?;
    agent.db.add_event(
        Some(&flow_id),
        None,
        "info",
        "flow",
        &format!("flow started for {target}"),
        Some(&json!({"scope": scope, "offensive": opts.offensive})),
    )?;

    let mut outcome = run_inner(agent, &flow_id, &target, &scope, &opts, &order).await;
    // Reproduce-twice runs after the assessment and before the operator sees
    // the outcome: a finding whose exchange does not replay is downgraded.
    if opts.verify_findings && outcome.is_ok() && !aborted(&opts) {
        match agent.tool_ctx(Some(&flow_id), opts.offensive) {
            Ok(tool_ctx) => match crate::verify::verify_flow(agent, &flow_id, &tool_ctx).await {
                Ok(summary) => {
                    let _ = report::write(&agent.config, &agent.db, &flow_id);
                    if let Ok(o) = &mut outcome {
                        if summary.needs_review > 0 {
                            o.warnings.push(format!(
                                "{} finding(s) did not reproduce 2/2; marked needs-review",
                                summary.needs_review
                            ));
                        }
                    }
                }
                Err(e) => {
                    if let Ok(o) = &mut outcome {
                        o.warnings
                            .push(format!("reproduce-twice verification failed: {e:#}"));
                    }
                }
            },
            Err(e) => {
                if let Ok(o) = &mut outcome {
                    o.warnings
                        .push(format!("reproduce-twice context failed: {e:#}"));
                }
            }
        }
    }
    match &outcome {
        Ok(o) => {
            // Status, counters and spend were already on the row before the
            // report was rendered; only the completion event is left. An
            // aborted flow keeps its own status rather than being
            // re-labelled completed here.
            let current = agent
                .db
                .get_flow(&flow_id)?
                .map(|f| f.status)
                .unwrap_or_default();
            // `aborted` and `partial` are conclusions from run_inner; the
            // wrapper must not flatten them back to "completed".
            let final_status = wrapper_status(&current);
            if final_status == "completed" {
                agent.db.set_flow_status(&flow_id, "completed")?;
            }
            agent.db.add_event(
                Some(&flow_id),
                None,
                "info",
                "flow",
                &format!(
                    "flow {final_status}: {} finding(s) in {} ms",
                    o.findings,
                    started.elapsed().as_millis()
                ),
                None,
            )?;
        }
        Err(e) => {
            agent.db.set_flow_status(&flow_id, "failed")?;
            agent.db.add_event(
                Some(&flow_id),
                None,
                "error",
                "flow",
                &format!("flow failed: {e:#}"),
                None,
            )?;
        }
    }
    // Consolidate only a live, successful flow: a dry run produced no real
    // observations, and a failed one may have left a partial narrative. This
    // is best-effort - it must never turn a finished assessment into an error.
    // An aborted flow must return to the operator immediately; consolidating
    // memory would make another model call after the abort was requested.
    if outcome.is_ok()
        && !agent.dry_run
        && agent.config.memory_consolidate
        && !aborted(&opts)
        && opts.resume_of.is_none()
    {
        match crate::memory_extract::consolidate(agent, &scope, &flow_id).await {
            Ok(report) => {
                if report.atoms_stored > 0 || report.scenes > 0 {
                    tracing::info!(
                        atoms = report.atoms_stored,
                        scenes = report.scenes,
                        "memory consolidated"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "memory consolidation failed; the flow is still complete")
            }
        }
    }
    outcome
}

/// The outer wrapper may complete only a flow that run_inner left running.
/// `partial`, `aborted`, and `failed` are conclusions, not intermediate states.
fn wrapper_status(current: &str) -> &str {
    match current {
        "aborted" | "partial" | "failed" => current,
        _ => "completed",
    }
}

/// A run that stopped with open goals did not achieve its objective.
/// "completed" is reserved for a run where every goal is proven or blocked.
fn final_status(aborted: bool, goals_open: usize) -> &'static str {
    if aborted {
        "aborted"
    } else if goals_open > 0 {
        "partial"
    } else {
        "completed"
    }
}

/// Finish a flow whose assessment was already recorded. This is the `report`
/// node of a resumed run: it re-renders the report from stored findings and
/// goals, preserves `partial` when goals are still open, and advances the
/// checkpoint to `done`. It never repeats a tool call.
fn finish_from_store(
    agent: &AgentCtx,
    flow_id: &str,
    supervisor: &mut crate::graph::Supervisor,
    strict_evidence: bool,
) -> anyhow::Result<FlowOutcome> {
    if strict_evidence {
        let _ = agent.db.mark_unverified_findings_needs_review(flow_id);
    }
    let findings = agent.db.findings_for_flow(flow_id)?;
    let goals = agent.db.goals_for_flow(flow_id)?;
    let open = goals.iter().filter(|g| g.status == "open").count();
    let proven = goals.iter().filter(|g| g.status == "proven").count();
    let status = final_status(false, open);
    agent.db.set_flow_status(flow_id, status)?;

    let mut warnings = Vec::new();
    if open > 0 {
        warnings.push(format!(
            "{open} goal(s) remain open; the report lists them as incomplete"
        ));
    }
    let path = match report::write(&agent.config, &agent.db, flow_id) {
        Ok(p) => Some(p),
        Err(e) => {
            warnings.push(format!("report not written: {e:#}"));
            None
        }
    };
    supervisor.complete(
        &agent.db,
        crate::graph::Phase::Done,
        0,
        0,
        "resumed; report rendered from stored evidence",
    )?;

    Ok(FlowOutcome {
        flow_id: flow_id.to_string(),
        plan: format!(
            "resumed flow: {proven}/{} goal(s) proven, {open} open; assessment already recorded",
            goals.len()
        ),
        roles: vec![RoleOutcome {
            role: RoleId::Orchestrator,
            summary: "resumed from checkpoint; no tools replayed".into(),
            steps: 0,
            findings: findings.len(),
            error: None,
        }],
        findings: findings.len(),
        steps: 0,
        tool_calls: 0,
        report: path,
        warnings,
        elapsed_ms: 0,
        footprint: agent.counters.snapshot(),
    })
}

async fn run_inner(
    agent: &AgentCtx,
    flow_id: &str,
    target: &str,
    scope: &str,
    opts: &FlowOptions,
    order: &[RoleId],
) -> anyhow::Result<FlowOutcome> {
    let mut supervisor = crate::graph::Supervisor::load_or_start(&agent.db, flow_id)?;
    // A resumed flow that already recorded its assessment goes straight to the
    // report node. No tool or model call is repeated: the goals, findings and
    // evidence are already in the database.
    if opts.resume_of.is_some() && !supervisor.needs_assessment() {
        return finish_from_store(agent, flow_id, &mut supervisor, opts.strict_evidence);
    }
    if opts.autonomous {
        let started = std::time::Instant::now();
        let auto = crate::autonomy::run(agent, flow_id, target, scope, opts).await?;
        supervisor.complete(
            &agent.db,
            crate::graph::Phase::Verify,
            auto.intents_done as i64,
            auto.steps as i64,
            "autonomous assessment and proof pass complete",
        )?;
        let mut warnings = auto.warnings.clone();
        if aborted(opts) && !warnings.iter().any(|w| w.contains("aborted")) {
            warnings.push("aborted by operator".to_string());
        }
        let open = auto.goals_total.saturating_sub(auto.goals_proven);
        if open > 0 {
            warnings.push(format!(
                "{open} goal(s) remain open; the report lists them as incomplete"
            ));
        }
        let footprint = agent.counters.snapshot();
        let status = final_status(aborted(opts), auto.goals_open);
        agent.db.set_flow_status(flow_id, status)?;
        agent
            .db
            .set_flow_stats(flow_id, auto.steps, auto.tool_calls)?;
        agent.db.set_flow_footprint(
            flow_id,
            &json!({
                "input_tokens": footprint.input_tokens,
                "output_tokens": footprint.output_tokens,
                "peak_context": footprint.peak_context,
                "summarizations": footprint.summarizations,
                "budget_stops": footprint.budget_stops,
                "budget": agent.config.token_budget,
                "autonomous": true,
                "goals_proven": auto.goals_proven,
                "goals_total": auto.goals_total,
            }),
        )?;
        if opts.strict_evidence {
            let downgraded = agent.db.mark_unverified_findings_needs_review(flow_id)?;
            if downgraded > 0 {
                warnings.push(format!(
                    "{downgraded} finding(s) had no bound traffic; marked needs-review"
                ));
            }
        }
        let findings_count = agent.db.findings_for_flow(flow_id)?.len();
        let path = report::write(&agent.config, &agent.db, flow_id)
            .context("writing the report")
            .map_err(|e| {
                warnings.push(format!("report not written: {e:#}"));
                e
            })
            .ok();
        supervisor.complete(
            &agent.db,
            crate::graph::Phase::Done,
            auto.intents_done as i64,
            auto.steps as i64,
            "autonomous report written",
        )?;
        return Ok(FlowOutcome {
            flow_id: flow_id.to_string(),
            plan: auto.summary.clone(),
            roles: vec![RoleOutcome {
                role: RoleId::Orchestrator,
                summary: auto.summary,
                steps: auto.steps,
                findings: findings_count,
                error: None,
            }],
            findings: findings_count,
            steps: auto.steps,
            tool_calls: auto.tool_calls,
            report: path,
            warnings,
            elapsed_ms: started.elapsed().as_millis() as u64,
            footprint,
        });
    }

    let mut tool_ctx = agent
        .tool_ctx(Some(flow_id), opts.offensive)
        .context("creating the flow execution context")?;
    tool_ctx.interactive = opts.interactive;
    if let Some(canary) = opts.canary_config()? {
        tool_ctx.set_canary(canary);
    }
    tool_ctx.set_request_budget(opts.max_requests_per_host);
    tool_ctx.set_total_request_budget(opts.max_total_requests);
    let memory = agent.memory(scope);
    let mut warnings: Vec<String> = Vec::new();
    let mut outcomes: Vec<RoleOutcome> = Vec::new();
    let mut steps = 0usize;
    let started = std::time::Instant::now();

    if opts.offensive && !agent.config.offensive {
        warnings.push(
            "flow requested active testing but the process was not started with --offensive"
                .to_string(),
        );
    }

    // --- plan -------------------------------------------------------------
    // The operator's words are stored verbatim as an artifact and travel
    // condensed into every objective: the model acts on the instruction, but
    // the 6,000-token working set cannot carry a whole framework per call.
    let directive_brief = opts
        .directive
        .as_deref()
        .map(|d| crate::intent::condense_directive(d, crate::intent::DIRECTIVE_CHARS));
    if let Some(full) = &opts.directive {
        if let Err(e) = tool_ctx.write_artifact("directive.md", full.as_bytes()) {
            warnings.push(format!("directive not stored: {e:#}"));
        }
    }
    emit(opts, ProgressEvent::PlanStarted);
    let plan = match abortable(
        opts,
        plan_phase(agent, target, scope, opts.directive.as_deref()),
    )
    .await
    {
        Ok(p) => p,
        Err(_) if aborted(opts) => default_plan(target),
        Err(e) => {
            warnings.push(format!("planning failed, using the default plan: {e:#}"));
            default_plan(target)
        }
    };
    tool_ctx.set_plan(lantern_tools::tools::plan::steps_from_plan_text(&plan));
    if !agent.dry_run {
        outcomes.push(RoleOutcome {
            role: RoleId::Orchestrator,
            summary: plan.clone(),
            steps: 1,
            findings: 0,
            error: None,
        });
        steps += 1;
    }

    // --- roles ------------------------------------------------------------
    for id in order {
        if *id == RoleId::Orchestrator {
            continue; // already covered by the plan phase
        }
        if aborted(opts) {
            warnings.push("aborted by operator".to_string());
            break;
        }
        emit(opts, ProgressEvent::RoleStarted(*id));
        let res = match id {
            RoleId::Planner => {
                let ordered = abortable(
                    opts,
                    planner_phase(agent, flow_id, target, &tool_ctx.plan_text()),
                )
                .await;
                if let Ok(o) = &ordered {
                    // The planner's ordering becomes the live plan, so every
                    // later role - and every amendment - builds on it.
                    let steps = lantern_tools::tools::plan::steps_from_plan_text(&o.summary);
                    if steps.len() >= 2 {
                        tool_ctx.set_plan(steps);
                    }
                }
                ordered
            }
            RoleId::Reflector => {
                abortable(opts, reflect_phase(agent, flow_id, &mut warnings)).await
            }
            _ => {
                let recalled = memory.recall(target, 5);
                let plan_now = tool_ctx.plan_text();
                let mut objective =
                    prompts::role_objective(*id, target, &plan_now, &Memory::render(&recalled));
                if let Some(brief) = &directive_brief {
                    objective = format!("OPERATOR DIRECTIVE:\n{brief}\n\n{objective}");
                }
                run_role(
                    agent, flow_id, target, scope, opts, &tool_ctx, &memory, *id, objective,
                )
                .await
            }
        };
        match res {
            Ok(o) => {
                steps += o.steps;
                if let Some(err) = &o.error {
                    warnings.push(format!("{}: {err}", o.role));
                }
                emit(
                    opts,
                    ProgressEvent::RoleFinished {
                        role: o.role,
                        steps: o.steps,
                        error: o.error.is_some(),
                    },
                );
                outcomes.push(o);
            }
            Err(e) => {
                // An abort is reported once, at the break below - not once per
                // role on the way out.
                if !aborted(opts) {
                    warnings.push(format!("{} failed: {e:#}", id));
                }
                agent.db.add_event(
                    Some(flow_id),
                    None,
                    "error",
                    "role",
                    &format!("{id}: {e:#}"),
                    None,
                )?;
                emit(
                    opts,
                    ProgressEvent::RoleFinished {
                        role: *id,
                        steps: 0,
                        error: true,
                    },
                );
                outcomes.push(RoleOutcome {
                    role: *id,
                    summary: format!("failed: {e:#}"),
                    steps: 0,
                    findings: 0,
                    error: Some(format!("{e:#}")),
                });
            }
        }
        if aborted(opts) {
            warnings.push("aborted by operator".to_string());
            break;
        }
    }

    supervisor.complete(
        &agent.db,
        crate::graph::Phase::Assess,
        0,
        steps as i64,
        "role pipeline complete",
    )?;

    // --- report -----------------------------------------------------------
    // Rendered last, but describing a flow that is finished: status, counters
    // and spend go on the row *before* the report reads them. Otherwise every
    // report claims the flow is still running and quotes whatever fallback the
    // rows can offer instead of what the run measured.
    let footprint = agent.counters.snapshot();
    // An aborted flow is reported as aborted, not completed: the report must
    // say what actually happened.
    agent.db.set_flow_status(
        flow_id,
        if aborted(opts) {
            "aborted"
        } else {
            "completed"
        },
    )?;
    agent
        .db
        .set_flow_stats(flow_id, steps, tool_ctx.tool_call_count())?;
    agent.db.set_flow_footprint(
        flow_id,
        &json!({
            "input_tokens": footprint.input_tokens,
            "output_tokens": footprint.output_tokens,
            "peak_context": footprint.peak_context,
            "summarizations": footprint.summarizations,
            "budget_stops": footprint.budget_stops,
            "budget": agent.config.token_budget,
        }),
    )?;
    if opts.strict_evidence {
        let downgraded = agent.db.mark_unverified_findings_needs_review(flow_id)?;
        if downgraded > 0 {
            warnings.push(format!(
                "{downgraded} finding(s) had no bound traffic; marked needs-review"
            ));
        }
    }
    let findings_count = agent.db.findings_for_flow(flow_id)?.len();
    let path = report::write(&agent.config, &agent.db, flow_id)
        .context("writing the report")
        .map_err(|e| {
            warnings.push(format!("report not written: {e:#}"));
            e
        })
        .ok();
    supervisor.complete(
        &agent.db,
        crate::graph::Phase::Done,
        0,
        steps as i64,
        "role report written",
    )?;

    Ok(FlowOutcome {
        flow_id: flow_id.to_string(),
        plan: tool_ctx.plan_text(),
        roles: outcomes,
        findings: findings_count,
        steps,
        tool_calls: tool_ctx.tool_call_count(),
        report: path,
        warnings,
        elapsed_ms: started.elapsed().as_millis() as u64,
        footprint,
    })
}

async fn plan_phase(
    agent: &AgentCtx,
    target: &str,
    scope: &str,
    directive: Option<&str>,
) -> anyhow::Result<String> {
    if agent.dry_run {
        return Ok(default_plan(target));
    }
    let mut prompt = prompts::plan_objective(target, scope);
    if let Some(d) = directive {
        prompt.push_str("\n\nOPERATOR DIRECTIVE:\n");
        prompt.push_str(&crate::intent::condense_directive(
            d,
            crate::intent::DIRECTIVE_CHARS,
        ));
    }
    let text = agent
        .complete(&prompt, 500)
        .await
        .context("orchestrator call")?;
    let text = text.trim().to_string();
    if text.is_empty() {
        anyhow::bail!("empty plan");
    }
    Ok(text)
}

async fn planner_phase(
    agent: &AgentCtx,
    flow_id: &str,
    target: &str,
    plan: &str,
) -> anyhow::Result<RoleOutcome> {
    let text = if agent.dry_run {
        format!("(scripted ordering of the plan for {target})")
    } else {
        let prompt = format!(
            "Reorder this assessment plan by risk and effort, one numbered step per line, \
             naming the tool each step needs. Answer with the list only.\n\n{plan}"
        );
        agent.complete(&prompt, 500).await?
    };
    agent.db.insert_task(
        flow_id,
        RoleId::Planner.as_str(),
        "plan",
        &json!({"steps": lantern_core::text_clip(&text, 400)}),
    )?;
    Ok(RoleOutcome {
        role: RoleId::Planner,
        summary: text,
        steps: 1,
        findings: 0,
        error: None,
    })
}

/// The tool-calling loop for one role.
async fn run_role(
    agent: &AgentCtx,
    flow_id: &str,
    target: &str,
    scope: &str,
    opts: &FlowOptions,
    tool_ctx: &ToolCtx,
    memory: &Memory,
    id: RoleId,
    objective: String,
) -> anyhow::Result<RoleOutcome> {
    let meta = role(id);
    let task = agent.db.insert_task(
        flow_id,
        id.as_str(),
        "role",
        &json!({"objective": lantern_core::text_clip(&objective, 300)}),
    )?;
    agent.db.task_started(task)?;

    let boost = opts
        .extra_steps
        .iter()
        .find(|(r, _)| *r == id)
        .map(|(_, n)| *n)
        .unwrap_or(0);
    let boosted_default = meta.max_steps + boost;
    let max_steps = match opts.max_steps {
        // An explicit --steps is the operator's own hard ceiling and still
        // wins over a vocabulary-earned boost, the same way --offensive is
        // always the final word over what a prompt asks for.
        Some(n) => boosted_default.min(n.max(1)),
        None => boosted_default,
    };
    let budget =
        Duration::from_secs(max_steps as u64 * (agent.config.llm.timeout_secs.saturating_add(60)));

    let looped = tokio::time::timeout(
        budget,
        role_loop(
            agent, id, target, scope, &objective, tool_ctx, memory, max_steps, opts,
        ),
    )
    .await;

    match looped {
        Err(_) => {
            let msg = format!("role exceeded its {}s time budget", budget.as_secs());
            agent.db.task_finished(task, "error", None, Some(&msg)).ok();
            anyhow::bail!(msg);
        }
        Ok(Err(e)) => {
            agent
                .db
                .task_finished(task, "error", None, Some(&format!("{e:#}")))
                .ok();
            return Err(e);
        }
        Ok(Ok((text, steps))) => {
            let mut count = 0usize;
            if meta.emits_findings {
                for f in findings::extract(&text) {
                    agent.db.add_finding(flow_id, &f)?;
                    count += 1;
                }
            }
            if !text.trim().is_empty() {
                memory.remember(id.as_str(), &text).await;
            }
            agent.db.task_finished(
                task,
                "done",
                Some(&json!({
                    "summary": lantern_core::text_clip(&text, 400),
                    "findings": count,
                    "steps": steps,
                })),
                None,
            )?;
            Ok(RoleOutcome {
                role: id,
                summary: lantern_core::text_clip(&text, 600),
                steps,
                findings: count,
                error: None,
            })
        }
    }
}

/// Returns (final text, model steps used).
async fn role_loop(
    agent: &AgentCtx,
    id: RoleId,
    target: &str,
    scope: &str,
    objective: &str,
    tool_ctx: &ToolCtx,
    memory: &Memory,
    max_steps: usize,
    opts: &FlowOptions,
) -> anyhow::Result<(String, usize)> {
    let meta = role(id);
    let system = prompts::system(
        meta,
        target,
        scope,
        tool_ctx.offensive,
        opts.engagement_profile,
    );
    let mut window = ContextWindow::new(
        agent.config.token_budget,
        agent.config.summarize_at,
        agent.config.keep_recent_tokens,
    );
    window.push(Message::user(objective));

    // Scoped to this role's own focus: every role already pays this cost on
    // every request, and `meta.focus` is exactly what the system prompt's
    // `YOUR TOOLS:` line already told the model it may use - sending schemas
    // for everything else is pure overhead that only grows as the registry
    // does. A role with no declared focus (there are none on the tool-calling
    // path today) falls back to the full registry rather than silently
    // seeing nothing.
    let defs = agent.registry.defs_for(meta.focus);
    let mut text = String::new();
    let mut steps = 0usize;
    // Shared across every `delegate_task` call this role makes this
    // invocation - see `run_delegate_task`. Decremented by whatever a
    // sub-task actually spent, so a role that calls it several times still
    // cannot multiply its own step budget unboundedly.
    let mut delegate_budget = lantern_tools::tools::delegate::TOTAL_STEP_BUDGET;

    while steps < max_steps {
        if aborted(opts) {
            anyhow::bail!("aborted by operator");
        }
        // Steering typed mid-flow joins the working set at the next boundary,
        // so the roles still to run act on it.
        if let Some(queue) = &opts.steering {
            // Drain into a local Vec and drop the lock before the first
            // `.await`: holding a std::sync::Mutex guard across an await
            // point blocks whoever next tries to lock it (chat's UI thread
            // pushing a newly typed steering line) for the duration of a
            // model/network call rather than a pointer swap.
            let lines: Vec<String> = {
                let mut queued = queue.lock().unwrap_or_else(|e| e.into_inner());
                queued.drain(..).collect()
            };
            for line in lines {
                memory.remember("operator", &line).await;
                memory.record_l0(tool_ctx.flow_id.as_deref(), "operator", &line);
                window.push(Message::user(format!("OPERATOR (live steering): {line}")));
            }
        }
        let request = ChatRequest::new(window.render(&system))
            .with_tools(defs.clone())
            .max_tokens(agent.config.llm.max_output_tokens)
            .temperature(agent.config.llm.temperature);
        agent.counters.context(window.tokens());
        emit(
            opts,
            ProgressEvent::ModelCall {
                role: id,
                step: steps + 1,
            },
        );
        let streamed = Arc::new(AtomicBool::new(false));
        let sink = delta_sink(opts, id.as_str(), streamed.clone());
        let reply = abortable(opts, agent.chat_streaming(request, sink))
            .await
            .with_context(|| format!("model call for {id}"))?;
        steps += 1;
        if let Some(u) = reply.usage {
            emit(
                opts,
                ProgressEvent::Tokens {
                    input: u.input_tokens,
                    output: u.output_tokens,
                },
            );
        }

        if !reply.message.content.trim().is_empty() {
            // Live deltas already showed this text as it was generated; the
            // step-final event exists for providers without streaming.
            if !streamed.load(Ordering::Relaxed) {
                emit(
                    opts,
                    ProgressEvent::ModelText {
                        role: id,
                        step: steps,
                        text: lantern_core::text_clip(&reply.message.content, 900),
                    },
                );
            }
            text.push_str(&reply.message.content);
            text.push('\n');
        }

        if reply.message.tool_calls.is_empty() {
            window.push(Message::assistant_from(&reply.message));
            break;
        }

        window.push(Message::assistant_from(&reply.message));

        for call in &reply.message.tool_calls {
            if aborted(opts) {
                anyhow::bail!("aborted by operator");
            }
            // `delegate_task` is intercepted here, before the registry: the
            // real work needs to call the model, which lantern-tools has no
            // access to. This is the only place a delegated sub-task can be
            // started - see delegate.rs for why its own registry body fails
            // closed - and the only place `delegate_budget` is spent.
            let body = if call.name == "delegate_task" {
                run_delegate_task(
                    agent,
                    id,
                    target,
                    scope,
                    meta.focus,
                    tool_ctx,
                    memory,
                    opts,
                    call.args(),
                    &mut delegate_budget,
                )
                .await
            } else {
                emit(
                    opts,
                    ProgressEvent::ToolStarted {
                        name: call.name.clone(),
                        args: call.args(),
                    },
                );
                let call_started = std::time::Instant::now();
                match abortable(
                    opts,
                    agent.registry.execute(&call.name, call.args(), tool_ctx),
                )
                .await
                {
                    Ok(out) => {
                        let data = lantern_core::text_clip(&out.data.to_string(), 500);
                        let combined = format!("{}\n\nDATA: {}", out.summary, data);
                        if out.summary.len() > 40 {
                            memory.remember("tool", &out.summary).await;
                        }
                        memory.record_l0(
                            tool_ctx.flow_id.as_deref(),
                            "tool",
                            &format!("{}: {}", call.name, out.summary),
                        );
                        emit(
                            opts,
                            ProgressEvent::ToolFinished {
                                name: call.name.clone(),
                                ok: out.ok,
                                summary: lantern_core::text_clip(&out.summary, 8000),
                                duration_ms: call_started.elapsed().as_millis() as u64,
                            },
                        );
                        combined
                    }
                    Err(e) => {
                        emit(
                            opts,
                            ProgressEvent::ToolFinished {
                                name: call.name.clone(),
                                ok: false,
                                summary: lantern_core::text_clip(&format!("{e:#}"), 8000),
                                duration_ms: call_started.elapsed().as_millis() as u64,
                            },
                        );
                        format!("TOOL ERROR: {e:#}")
                    }
                }
            };
            // Skill bodies are meant to be read, not sampled: give them room
            // in the working set instead of the 700-char tool-result clip.
            let clip = match call.name.as_str() {
                "skill_load" => 24_000,
                "skill_list" => 12_000,
                _ => 700,
            };
            window.push(Message::tool(&call.id, ContextWindow::clip(&body, clip)));
        }

        if window.needs_summary() {
            emit(opts, ProgressEvent::Compaction { started: true });
            let transcript = window.material_for_summary();
            let prompt = lantern_llm::context::summarization_prompt(&transcript);
            match abortable(opts, agent.chat(ChatRequest::new(prompt).max_tokens(500))).await {
                Ok(reply) => {
                    window.apply_summary(reply.text().to_string());
                    agent.counters.summarization();
                    emit(opts, ProgressEvent::Compaction { started: false });
                }
                Err(_) if aborted(opts) => anyhow::bail!("aborted by operator"),
                Err(e) => {
                    tracing::warn!(error = %e, "summarization failed; keeping the transcript");
                    emit(opts, ProgressEvent::Compaction { started: false });
                }
            }
        }
        agent.counters.context(window.tokens());
        if window.tokens() >= agent.config.token_budget {
            // The cap ends the role here, whatever it still had left to say.
            // Counted so a budget set too low shows up as stops instead of as
            // quietly shorter answers.
            agent.counters.budget_stop();
            break;
        }
    }

    memory.record_l0(tool_ctx.flow_id.as_deref(), meta.id.as_str(), &text);
    Ok((text, steps))
}

/// Validate a `delegate_task` call and, if it passes, run the bounded
/// sub-task. Always returns a tool-response body (an error string on
/// refusal, never a hard failure of the parent role) - the same contract
/// every other tool call in this loop has.
#[allow(clippy::too_many_arguments)]
async fn run_delegate_task(
    agent: &AgentCtx,
    parent: RoleId,
    target: &str,
    scope: &str,
    parent_focus: &[&str],
    tool_ctx: &ToolCtx,
    memory: &Memory,
    opts: &FlowOptions,
    args: serde_json::Value,
    delegate_budget: &mut usize,
) -> String {
    let objective = match args.get("objective").and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => return "TOOL ERROR: delegate_task needs a non-empty `objective`".into(),
    };
    let requested: Vec<String> = match args.get("tools").and_then(|v| v.as_array()) {
        Some(a) => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        None => return "TOOL ERROR: delegate_task needs a `tools` array".into(),
    };
    if requested.is_empty() {
        return "TOOL ERROR: delegate_task's `tools` array is empty - name at least one".into();
    }
    // The sub-task's tool set can only ever be a subset of what the parent
    // already has - and can never include delegate_task itself, however the
    // parent's own focus is defined, so a delegated sub-task can never
    // delegate again. This check is what makes that true; it does not rely
    // on the sub-loop's own tool defs happening to exclude it (though they
    // do too - see delegated_loop).
    let mut tools: Vec<&str> = Vec::new();
    for want in &requested {
        if want == "delegate_task" {
            return "TOOL ERROR: delegate_task cannot be delegated to a sub-task".into();
        }
        match parent_focus.iter().find(|f| *f == want) {
            Some(f) => tools.push(f),
            None => {
                return format!(
                    "TOOL ERROR: `{want}` is not one of your own tools, so a sub-task cannot \
                     have it either"
                )
            }
        }
    }
    let max_steps = args
        .get("max_steps")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .unwrap_or(3)
        .clamp(1, lantern_tools::tools::delegate::MAX_STEPS_PER_CALL)
        .min(*delegate_budget);
    if max_steps == 0 {
        return format!(
            "TOOL ERROR: delegated-task budget exhausted for this turn \
             ({} steps already spent across earlier delegate_task calls)",
            lantern_tools::tools::delegate::TOTAL_STEP_BUDGET
        );
    }

    emit(
        opts,
        ProgressEvent::DelegateStarted {
            parent,
            objective: lantern_core::text_clip(&objective, 140),
        },
    );
    // A delegated call skips Registry::execute entirely (see the comment at
    // its call site in role_loop), which is also where every other tool
    // call's audit event gets written - so without this, the one fact that
    // a delegation happened at all, to whom, and with what outcome would
    // exist only in this process's live progress stream, never in the
    // database every other tool call lands in. Logged the same way
    // Registry::execute logs everything else (`ctx.event`, same "tool"
    // kind), not a parallel audit mechanism of its own.
    tool_ctx.event(
        "info",
        "tool",
        &format!("delegate_task: {parent} -> {}", lantern_core::text_clip(&objective, 200)),
        Some(json!({"tool": "delegate_task", "parent": parent.as_str(), "tools": tools, "max_steps": max_steps})),
    );
    let result = delegated_loop(
        agent, parent, target, scope, &objective, &tools, max_steps, tool_ctx, memory, opts,
    )
    .await;

    match result {
        Ok((text, spent)) => {
            *delegate_budget = delegate_budget.saturating_sub(spent);
            emit(
                opts,
                ProgressEvent::DelegateFinished {
                    steps: spent,
                    error: false,
                },
            );
            tool_ctx.event(
                "info",
                "tool",
                &format!("delegate_task: {parent} sub-task finished in {spent} step(s)"),
                Some(json!({"tool": "delegate_task", "parent": parent.as_str(), "ok": true, "steps": spent})),
            );
            format!("DELEGATED SUB-TASK RESULT ({spent} step(s) spent):\n{text}")
        }
        Err(e) => {
            emit(
                opts,
                ProgressEvent::DelegateFinished {
                    steps: 0,
                    error: true,
                },
            );
            tool_ctx.event(
                "warn",
                "tool",
                &format!("delegate_task: {parent} sub-task failed: {e:#}"),
                Some(json!({"tool": "delegate_task", "parent": parent.as_str(), "ok": false})),
            );
            format!("TOOL ERROR: delegated sub-task failed: {e:#}")
        }
    }
}

/// The bounded sub-loop itself. Structurally a smaller copy of `role_loop`,
/// not a call to it: a delegated sub-task is not a `Role` (no findings
/// contract, no static focus list, no mission beyond the objective it was
/// given), and keeping the two loops textually separate means the one
/// property that matters most - this loop's own tool defs never include
/// `delegate_task`, so a sub-task cannot delegate again - is visible by
/// reading this function alone, not by tracing a shared one with branches.
/// Returns (condensed answer, steps actually spent).
#[allow(clippy::too_many_arguments)]
async fn delegated_loop(
    agent: &AgentCtx,
    parent: RoleId,
    target: &str,
    scope: &str,
    objective: &str,
    tools: &[&str],
    max_steps: usize,
    tool_ctx: &ToolCtx,
    memory: &Memory,
    opts: &FlowOptions,
) -> anyhow::Result<(String, usize)> {
    let system = prompts::delegated_system(parent, target, scope, tool_ctx.offensive, tools);
    let mut window = ContextWindow::new(
        agent.config.token_budget,
        agent.config.summarize_at,
        agent.config.keep_recent_tokens,
    );
    window.push(Message::user(objective.to_string()));
    let defs = agent.registry.defs_for(tools);
    let mut text = String::new();
    let mut steps = 0usize;

    while steps < max_steps {
        if aborted(opts) {
            anyhow::bail!("aborted by operator");
        }
        // Live steering reaches sub-tasks too, at their next step boundary
        // (same drain discipline as `role_loop`: lock dropped before await).
        if let Some(queue) = &opts.steering {
            let lines: Vec<String> = {
                let mut queued = queue.lock().unwrap_or_else(|e| e.into_inner());
                queued.drain(..).collect()
            };
            for line in lines {
                window.push(Message::user(format!("OPERATOR (live steering): {line}")));
            }
        }
        let request = ChatRequest::new(window.render(&system))
            .with_tools(defs.clone())
            .max_tokens(agent.config.llm.max_output_tokens)
            .temperature(agent.config.llm.temperature);
        agent.counters.context(window.tokens());
        emit(opts, ProgressEvent::DelegatedModelCall { step: steps + 1 });
        let streamed = Arc::new(AtomicBool::new(false));
        let sink = delta_sink(opts, "sub-task", streamed.clone());
        let reply = abortable(opts, agent.chat_streaming(request, sink))
            .await
            .with_context(|| format!("delegated sub-task call for {parent}"))?;
        steps += 1;
        if let Some(u) = reply.usage {
            emit(
                opts,
                ProgressEvent::Tokens {
                    input: u.input_tokens,
                    output: u.output_tokens,
                },
            );
        }

        if !reply.message.content.trim().is_empty() {
            if !streamed.load(Ordering::Relaxed) {
                emit(
                    opts,
                    ProgressEvent::DelegatedModelText {
                        step: steps,
                        text: lantern_core::text_clip(&reply.message.content, 900),
                    },
                );
            }
            text.push_str(&reply.message.content);
            text.push('\n');
        }
        if reply.message.tool_calls.is_empty() {
            window.push(Message::assistant_from(&reply.message));
            break;
        }
        window.push(Message::assistant_from(&reply.message));

        for call in &reply.message.tool_calls {
            if aborted(opts) {
                anyhow::bail!("aborted by operator");
            }
            // Defense in depth: `defs` above never includes delegate_task,
            // so the model has no schema for it here - but refuse by name
            // too rather than trust that alone.
            if call.name == "delegate_task" {
                window.push(Message::tool(
                    &call.id,
                    "TOOL ERROR: delegation is not available inside a delegated sub-task",
                ));
                continue;
            }
            emit(
                opts,
                ProgressEvent::DelegatedToolStarted {
                    name: call.name.clone(),
                    args: call.args(),
                },
            );
            let call_started = std::time::Instant::now();
            let body = match abortable(
                opts,
                agent.registry.execute(&call.name, call.args(), tool_ctx),
            )
            .await
            {
                Ok(out) => {
                    let data = lantern_core::text_clip(&out.data.to_string(), 500);
                    let combined = format!("{}\n\nDATA: {}", out.summary, data);
                    if out.summary.len() > 40 {
                        memory.remember("delegated-tool", &out.summary).await;
                    }
                    memory.record_l0(tool_ctx.flow_id.as_deref(), "delegated-tool", &out.summary);
                    emit(
                        opts,
                        ProgressEvent::DelegatedToolFinished {
                            name: call.name.clone(),
                            ok: out.ok,
                            summary: lantern_core::text_clip(&out.summary, 8000),
                            duration_ms: call_started.elapsed().as_millis() as u64,
                        },
                    );
                    combined
                }
                Err(e) => {
                    emit(
                        opts,
                        ProgressEvent::DelegatedToolFinished {
                            name: call.name.clone(),
                            ok: false,
                            summary: lantern_core::text_clip(&format!("{e:#}"), 8000),
                            duration_ms: call_started.elapsed().as_millis() as u64,
                        },
                    );
                    format!("TOOL ERROR: {e:#}")
                }
            };
            // Skill bodies are meant to be read, not sampled: give them room
            // in the working set instead of the 700-char tool-result clip.
            let clip = match call.name.as_str() {
                "skill_load" => 24_000,
                "skill_list" => 12_000,
                _ => 700,
            };
            window.push(Message::tool(&call.id, ContextWindow::clip(&body, clip)));
        }

        // Same bounds as the role loop (X10): summarize instead of growing
        // past the token budget, and stop when the budget is spent. The
        // step cap alone did not bound a 24k skill body.
        if window.needs_summary() {
            emit(opts, ProgressEvent::Compaction { started: true });
            let transcript = window.material_for_summary();
            let prompt = lantern_llm::context::summarization_prompt(&transcript);
            match abortable(opts, agent.chat(ChatRequest::new(prompt).max_tokens(500))).await {
                Ok(reply) => {
                    window.apply_summary(reply.text().to_string());
                    agent.counters.summarization();
                }
                Err(_) if aborted(opts) => anyhow::bail!("aborted by operator"),
                Err(e) => {
                    tracing::warn!(error = %e, "delegated summarization failed; keeping the transcript");
                }
            }
            emit(opts, ProgressEvent::Compaction { started: false });
        }
        agent.counters.context(window.tokens());
        if window.tokens() >= agent.config.token_budget {
            agent.counters.budget_stop();
            break;
        }
    }

    let clipped = lantern_core::text_clip(&text, 1_500);
    memory.record_l0(tool_ctx.flow_id.as_deref(), "delegated", &clipped);
    Ok((clipped, steps))
}

/// Review every finding for evidence quality and severity accuracy. Never
/// fatal: the report ships either way.
async fn reflect_phase(
    agent: &AgentCtx,
    flow_id: &str,
    warnings: &mut Vec<String>,
) -> anyhow::Result<RoleOutcome> {
    let found = agent.db.findings_for_flow(flow_id)?;
    if found.is_empty() {
        return Ok(RoleOutcome {
            role: RoleId::Reflector,
            summary: "no findings to review".into(),
            steps: 0,
            findings: 0,
            error: None,
        });
    }

    let mut reviewed = 0usize;
    // A scripted run makes no model calls, the same as every other phase here.
    if !agent.dry_run {
        let prompt = format!(
            "Review these findings for evidence quality and severity accuracy. \
             One line each, prefix `NAME:` with a confidence from 0 to 1.\n\n{}",
            findings_json(&found)
        );
        match agent.complete(&prompt, 500).await {
            Ok(text) => {
                agent.db.insert_task(
                    flow_id,
                    RoleId::Reflector.as_str(),
                    "review",
                    &json!({"review": lantern_core::text_clip(&text, 500)}),
                )?;
                reviewed = found.len();
            }
            Err(e) => warnings.push(format!("review skipped: {e:#}")),
        }
    }

    let summary = if reviewed == found.len() {
        format!("reviewed {reviewed} finding(s)")
    } else {
        format!("reviewed {reviewed} of {} finding(s)", found.len())
    };
    Ok(RoleOutcome {
        role: RoleId::Reflector,
        summary,
        steps: 1,
        findings: found.len(),
        error: None,
    })
}

fn findings_json(found: &[lantern_core::storage::models::Finding]) -> String {
    let arr: Vec<serde_json::Value> = found
        .iter()
        .map(|f| {
            json!({
                "title": f.title,
                "severity": f.severity,
                "asset": f.asset,
                "port": f.port,
                "description": f.description,
                "evidence": f.evidence,
                "confidence": f.confidence,
            })
        })
        .collect();
    serde_json::to_string_pretty(&serde_json::Value::Array(arr)).unwrap_or_else(|_| "[]".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::AgentCtx;
    use lantern_core::config::{Config, Paths};
    use lantern_llm::mock::{MockProvider, Scripted};

    #[test]
    fn outer_wrapper_does_not_flatten_partial_to_completed() {
        assert_eq!(wrapper_status("partial"), "partial");
        assert_eq!(wrapper_status("aborted"), "aborted");
        assert_eq!(wrapper_status("failed"), "failed");
        assert_eq!(wrapper_status("running"), "completed");
    }

    #[test]
    fn open_goals_make_the_flow_partial_not_completed() {
        assert_eq!(final_status(false, 0), "completed");
        assert_eq!(final_status(false, 3), "partial");
        assert_eq!(final_status(true, 3), "aborted");
    }

    fn config() -> Config {
        let root = std::env::temp_dir().join(format!(
            "lantern-run-{}-{}",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("t")
                .replace("::", "_")
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mut c = Config::load().unwrap();
        c.paths = Paths::new(root);
        c.allowlist = vec!["nmap".into()];
        c
    }

    fn scripted(script: Vec<Scripted>) -> AgentCtx {
        AgentCtx::new(config(), "127.0.0.1, localhost", true)
            .unwrap()
            .with_provider(std::sync::Arc::new(MockProvider::with_script(script)))
    }

    fn findings_reply() -> Scripted {
        Scripted::Text(
            r#"Done. Findings:
```json
{"findings":[{"title":"Closed port 1","severity":"info","asset":"127.0.0.1",
"description":"Nothing is listening on the probed port.",
"evidence":"port_scan -> 0 open of 1 probed","confidence":0.9}]}
```"#
                .into(),
        )
    }

    #[tokio::test]
    async fn runs_the_pipeline_with_a_scripted_model() {
        let agent = scripted(vec![
            Scripted::ToolCall {
                name: "port_scan".into(),
                arguments: r#"{"host":"127.0.0.1","ports":"1"}"#.into(),
            },
            findings_reply(),
            findings_reply(),
            findings_reply(),
        ]);
        let opts = FlowOptions::new("127.0.0.1", "127.0.0.1, localhost").roles(vec![
            RoleId::Researcher,
            RoleId::Coder,
            RoleId::Pentester,
        ]);
        let out = run_flow(&agent, opts).await.expect("flow runs");

        assert!(out.findings >= 1, "at least one finding: {out:?}");
        assert!(out.steps > 0);
        assert!(out.report.is_some(), "report path: {:?}", out.warnings);
        let body = std::fs::read_to_string(out.report.unwrap()).unwrap();
        assert!(body.contains("Closed port 1"));
        // The report describes a finished flow: final status, the counters the
        // run measured and what it spent - not what the rows held before the
        // last role returned.
        assert!(
            body.contains("Status: completed"),
            "not still running: {body}"
        );
        assert!(
            body.contains(&format!("{} model step(s)", out.steps)),
            "quoted step counter: {body}"
        );
        assert!(
            body.contains("Request context peaked at"),
            "spend is recorded: {body}"
        );
        assert!(body.contains("tokens"), "token line: {body}");

        let flow = agent.db.get_flow(&out.flow_id).unwrap().unwrap();
        assert_eq!(flow.status, "completed");
        assert_eq!(flow.target, "127.0.0.1");
    }

    #[tokio::test]
    async fn a_role_can_amend_the_plan_and_the_outcome_shows_it() {
        let agent = scripted(vec![
            Scripted::ToolCall {
                name: "plan_patch".into(),
                arguments: r#"{"add":"crack the captured hash with host_john"}"#.into(),
            },
            findings_reply(),
        ]);
        let opts =
            FlowOptions::new("127.0.0.1", "127.0.0.1, localhost").roles(vec![RoleId::Researcher]);
        let out = run_flow(&agent, opts).await.expect("flow runs");

        assert!(
            out.plan.contains("crack the captured hash with host_john"),
            "plan: {}",
            out.plan
        );
        // The default plan has five steps: the amendment lands as the sixth,
        // and the whole list is renumbered rather than appended to blindly.
        assert!(
            out.plan
                .ends_with("6. crack the captured hash with host_john"),
            "{}",
            out.plan
        );
        assert!(out.plan.starts_with("1. "), "{}", out.plan);
    }

    #[tokio::test]
    async fn refuses_targets_outside_scope_before_anything_happens() {
        let agent = scripted(vec![]);
        let err = run_flow(&agent, FlowOptions::new("10.99.99.99", "127.0.0.1"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("scope"), "got: {err}");
        assert!(agent.db.list_flows(10).unwrap().is_empty());
    }

    #[tokio::test]
    async fn empty_target_is_rejected() {
        let agent = scripted(vec![]);
        let err = run_flow(&agent, FlowOptions::new("  ", "127.0.0.1"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("empty target"), "got: {err}");
    }

    #[tokio::test]
    async fn default_plan_is_used_in_dry_run() {
        let agent = scripted(vec![]);
        let p = plan_phase(&agent, "127.0.0.1", "127.0.0.1", None)
            .await
            .unwrap();
        assert!(p.contains("Resolve DNS"));
    }
    #[tokio::test]
    async fn a_directive_is_stored_and_names_the_flow_options() {
        let agent = scripted(vec![findings_reply()]);
        let mut opts =
            FlowOptions::new("127.0.0.1", "127.0.0.1, localhost").roles(vec![RoleId::Researcher]);
        opts.directive = Some("MISSION: check TLS\nTARGETS: 127.0.0.1".into());
        let out = run_flow(&agent, opts).await.expect("flow runs");

        let artifact = agent
            .config
            .paths
            .artifacts()
            .join(&out.flow_id)
            .join("directive.md");
        let stored = std::fs::read_to_string(&artifact).expect("directive artifact");
        assert!(stored.contains("MISSION: check TLS"), "{stored}");

        let flow = agent.db.get_flow(&out.flow_id).unwrap().unwrap();
        assert_eq!(flow.options["directive_chars"].as_u64().unwrap(), 37);
    }

    #[tokio::test]
    async fn an_aborted_flow_reports_aborted_with_what_it_finished() {
        let agent = scripted(vec![findings_reply(), findings_reply()]);
        let abort = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut opts = FlowOptions::new("127.0.0.1", "127.0.0.1, localhost")
            .roles(vec![RoleId::Researcher, RoleId::Coder]);
        opts.abort = Some(abort);
        let out = run_flow(&agent, opts).await.expect("abort is not an error");

        let flow = agent.db.get_flow(&out.flow_id).unwrap().unwrap();
        assert_eq!(flow.status, "aborted");
        assert!(
            out.warnings.iter().any(|w| w.contains("aborted")),
            "warnings: {:?}",
            out.warnings
        );
        // The second role never ran: the abort stopped the pipeline.
        assert!(
            !out.roles.iter().any(|r| r.role == RoleId::Coder),
            "roles: {:?}",
            out.roles.iter().map(|r| r.role).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn progress_events_cover_a_role_from_start_to_finish() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink_sink = seen.clone();
        let agent = scripted(vec![
            Scripted::ToolCall {
                name: "port_scan".into(),
                arguments: r#"{"host":"127.0.0.1","ports":"1"}"#.into(),
            },
            findings_reply(),
        ]);
        let mut opts =
            FlowOptions::new("127.0.0.1", "127.0.0.1, localhost").roles(vec![RoleId::Researcher]);
        opts.progress = Some(std::sync::Arc::new(move |ev| {
            sink_sink.lock().unwrap().push(format!("{ev:?}"));
        }));
        run_flow(&agent, opts).await.expect("flow runs");

        let log = seen.lock().unwrap().join("\n");
        assert!(log.contains("RoleStarted(Researcher)"), "{log}");
        assert!(log.contains("ToolStarted"), "{log}");
        assert!(log.contains("port_scan"), "{log}");
        assert!(log.contains("ToolFinished"), "{log}");
        assert!(log.contains("RoleFinished"), "{log}");
    }

    // --- delegate_task -----------------------------------------------------

    #[tokio::test]
    async fn a_role_can_delegate_a_bounded_sub_task_end_to_end() {
        // researcher's own call -> delegate_task; the delegated sub-loop's
        // one call -> plain text, no further tool calls, ending the
        // sub-task at 1 step; back in the role's own loop -> findings.
        let agent = scripted(vec![
            Scripted::ToolCall {
                name: "delegate_task".into(),
                arguments:
                    r#"{"objective":"resolve example.com","tools":["dns_lookup"],"max_steps":2}"#
                        .into(),
            },
            Scripted::Text("sub-task done: A record found".into()),
            findings_reply(),
        ]);
        let opts =
            FlowOptions::new("127.0.0.1", "127.0.0.1, localhost").roles(vec![RoleId::Researcher]);
        let out = run_flow(&agent, opts).await.expect("flow runs");
        assert!(
            out.findings >= 1,
            "the role still reaches its own findings: {out:?}"
        );

        // A delegation skips Registry::execute, which is also where every
        // other tool call's audit event gets written - so this is the one
        // thing that has to be asserted directly rather than inherited for
        // free: the database, not just the live progress stream, must show
        // that a delegation happened and how it ended.
        let events = agent.db.events_for_flow(&out.flow_id).unwrap();
        assert!(
            events
                .iter()
                .any(|e| e.message.starts_with("delegate_task: researcher ->")),
            "no start event for the delegation: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|e| e.message.contains("sub-task finished in 1 step")),
            "no finish event for the delegation: {events:?}"
        );
    }

    #[tokio::test]
    async fn delegation_cannot_grant_a_tool_the_parent_does_not_have() {
        let agent = scripted(vec![]);
        let tool_ctx = agent.tool_ctx(None, false).unwrap();
        let memory = agent.memory("test");
        let opts = FlowOptions::new("127.0.0.1", "127.0.0.1");
        let mut budget = lantern_tools::tools::delegate::TOTAL_STEP_BUDGET;

        let body = run_delegate_task(
            &agent,
            RoleId::Researcher,
            "127.0.0.1",
            "127.0.0.1",
            role(RoleId::Researcher).focus,
            &tool_ctx,
            &memory,
            &opts,
            serde_json::json!({"objective": "x", "tools": ["host_msfconsole"]}),
            &mut budget,
        )
        .await;
        assert!(body.contains("TOOL ERROR"), "{body}");
        assert!(body.contains("host_msfconsole"), "{body}");
        assert_eq!(
            budget,
            lantern_tools::tools::delegate::TOTAL_STEP_BUDGET,
            "a refused call spends nothing"
        );
    }

    #[tokio::test]
    async fn delegation_cannot_delegate_itself() {
        let agent = scripted(vec![]);
        let tool_ctx = agent.tool_ctx(None, false).unwrap();
        let memory = agent.memory("test");
        let opts = FlowOptions::new("127.0.0.1", "127.0.0.1");
        let mut budget = lantern_tools::tools::delegate::TOTAL_STEP_BUDGET;

        let body = run_delegate_task(
            &agent,
            RoleId::Pentester,
            "127.0.0.1",
            "127.0.0.1",
            role(RoleId::Pentester).focus,
            &tool_ctx,
            &memory,
            &opts,
            serde_json::json!({"objective": "x", "tools": ["delegate_task"]}),
            &mut budget,
        )
        .await;
        assert!(body.contains("TOOL ERROR"), "{body}");
        assert!(
            body.to_lowercase().contains("cannot be delegated"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn empty_objective_and_empty_tools_are_both_refused() {
        let agent = scripted(vec![]);
        let tool_ctx = agent.tool_ctx(None, false).unwrap();
        let memory = agent.memory("test");
        let opts = FlowOptions::new("127.0.0.1", "127.0.0.1");

        let mut budget = lantern_tools::tools::delegate::TOTAL_STEP_BUDGET;
        let body = run_delegate_task(
            &agent,
            RoleId::Researcher,
            "127.0.0.1",
            "127.0.0.1",
            role(RoleId::Researcher).focus,
            &tool_ctx,
            &memory,
            &opts,
            serde_json::json!({"objective": "  ", "tools": ["dns_lookup"]}),
            &mut budget,
        )
        .await;
        assert!(body.contains("objective"), "{body}");

        let mut budget = lantern_tools::tools::delegate::TOTAL_STEP_BUDGET;
        let body = run_delegate_task(
            &agent,
            RoleId::Researcher,
            "127.0.0.1",
            "127.0.0.1",
            role(RoleId::Researcher).focus,
            &tool_ctx,
            &memory,
            &opts,
            serde_json::json!({"objective": "find things", "tools": []}),
            &mut budget,
        )
        .await;
        assert!(body.contains("TOOL ERROR"), "{body}");
    }

    #[tokio::test]
    async fn total_delegate_budget_is_enforced_across_calls() {
        let agent = scripted(vec![]);
        let tool_ctx = agent.tool_ctx(None, false).unwrap();
        let memory = agent.memory("test");
        let opts = FlowOptions::new("127.0.0.1", "127.0.0.1");
        let mut budget = 0usize; // already exhausted by earlier (hypothetical) calls

        let body = run_delegate_task(
            &agent,
            RoleId::Researcher,
            "127.0.0.1",
            "127.0.0.1",
            role(RoleId::Researcher).focus,
            &tool_ctx,
            &memory,
            &opts,
            serde_json::json!({"objective": "find things", "tools": ["dns_lookup"]}),
            &mut budget,
        )
        .await;
        assert!(body.contains("budget exhausted"), "{body}");
    }
}
