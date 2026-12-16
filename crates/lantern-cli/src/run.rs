//! `lantern run` - the assessment flow.

use lantern_agent::{run_flow, AgentCtx, FlowOptions, FlowOutcome, Footprint, RoleId};
use lantern_core::budget::{dir_size, Budget};
use lantern_core::config::Config;
use lantern_core::retention;

pub struct Args {
    pub target: String,
    pub scope: String,
    /// Continue an existing flow from its supervisor checkpoint.
    pub resume_of: Option<String>,
    pub roles: Option<String>,
    pub offensive: bool,
    pub dry_run: bool,
    pub steps: Option<usize>,
    pub interactive: bool,
    pub autonomous: bool,
    pub workers: usize,
    pub rounds: usize,
    pub intent_turns: usize,
    pub noise_ms: u64,
    pub canary: Option<String>,
    pub test_accounts: Vec<String>,
    pub tenants: Vec<String>,
    pub max_requests_per_host: u32,
    pub max_total_requests: u32,
    pub strict_evidence: bool,
    pub verify_findings: bool,
    /// Stream ProgressEvents as JSON lines to stdout (reference JSON mode).
    pub events: bool,
}

pub(crate) fn parse_roles(spec: Option<&str>) -> anyhow::Result<Vec<RoleId>> {
    let Some(spec) = spec else {
        return Ok(Vec::new()); // default pipeline
    };
    let mut out = Vec::new();
    for raw in spec.split(',') {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        match RoleId::parse(raw) {
            Some(r) => out.push(r),
            None => anyhow::bail!(
                "unknown role `{raw}` (available: {})",
                RoleId::ALL
                    .iter()
                    .map(|r| r.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
    if out.is_empty() {
        anyhow::bail!("--roles was given but parsed to nothing");
    }
    Ok(out)
}

/// One progress event as a JSON line (the reference's JSON event mode): the same event
/// stream the TUI renders, for scripts and other harnesses.
pub(crate) fn progress_json(ev: &lantern_agent::ProgressEvent) -> serde_json::Value {
    use lantern_agent::ProgressEvent as E;
    match ev {
        E::PlanStarted => serde_json::json!({"type": "plan_started"}),
        E::ModelCall { role, step } => serde_json::json!({
            "type": "model_call", "role": role.as_str(), "step": step
        }),
        E::ModelText { role, step, text } => serde_json::json!({
            "type": "model_text", "role": role.as_str(), "step": step, "text": text
        }),
        E::ModelDelta {
            tag,
            thinking,
            delta,
        } => serde_json::json!({
            "type": "model_delta", "tag": tag, "thinking": thinking, "delta": delta
        }),
        E::ToolCallDelta {
            name,
            args_fragment,
        } => serde_json::json!({
            "type": "tool_call_delta", "name": name, "args_fragment": args_fragment
        }),
        E::Compaction { started } => serde_json::json!({
            "type": "compaction", "started": started
        }),
        E::Tokens { input, output } => serde_json::json!({
            "type": "tokens", "input": input, "output": output
        }),
        E::RoleStarted(id) => serde_json::json!({
            "type": "role_started", "role": id.as_str()
        }),
        E::ToolStarted { name, args } => serde_json::json!({
            "type": "tool_started", "name": name, "args": args
        }),
        E::ToolFinished {
            name,
            ok,
            summary,
            duration_ms,
        } => serde_json::json!({
            "type": "tool_finished", "name": name, "ok": ok,
            "summary": summary, "duration_ms": duration_ms
        }),
        E::RoleFinished { role, steps, error } => serde_json::json!({
            "type": "role_finished", "role": role.as_str(), "steps": steps, "error": error
        }),
        E::DelegateStarted { parent, objective } => serde_json::json!({
            "type": "delegate_started", "parent": parent.as_str(), "objective": objective
        }),
        E::DelegatedModelCall { step } => serde_json::json!({
            "type": "delegated_model_call", "step": step
        }),
        E::DelegatedModelText { step, text } => serde_json::json!({
            "type": "delegated_model_text", "step": step, "text": text
        }),
        E::DelegatedToolStarted { name, args } => serde_json::json!({
            "type": "delegated_tool_started", "name": name, "args": args
        }),
        E::DelegatedToolFinished {
            name,
            ok,
            summary,
            duration_ms,
        } => serde_json::json!({
            "type": "delegated_tool_finished", "name": name, "ok": ok,
            "summary": summary, "duration_ms": duration_ms
        }),
        E::DelegateFinished { steps, error } => serde_json::json!({
            "type": "delegate_finished", "steps": steps, "error": error
        }),
        E::Auto { label, text, ok } => serde_json::json!({
            "type": "auto", "label": label, "text": text, "ok": ok
        }),
    }
}

pub async fn run(config: Config, args: Args) -> anyhow::Result<()> {
    let budget = Budget::new(config.data_cap_bytes, dir_size(&config.paths.root));
    println!("{}", retention::startup_line(&config, &budget));
    if config.degraded() && !args.dry_run {
        let key_env = lantern_core::providers::by_id(&config.llm.provider)
            .and_then(|p| p.key_env)
            .unwrap_or("LANTERN_LLM_API_KEY");
        anyhow::bail!(
            "no generation key: export {key_env} (or add it with `lantern setup`), \
             or pass --dry-run for a scripted run"
        );
    }

    let roles = if args.autonomous {
        Vec::new()
    } else {
        parse_roles(args.roles.as_deref())?
    };
    let agent = AgentCtx::new(config, &args.scope, args.dry_run)?;
    let scope = agent.scope.render();
    let mut opts = FlowOptions::new(&args.target, &scope)
        .offensive(args.offensive)
        .interactive(args.interactive)
        .roles(roles)
        .canary(args.canary.clone())
        .test_accounts(args.test_accounts.clone())
        .tenants(args.tenants.clone())
        .max_requests_per_host(args.max_requests_per_host)
        .max_total_requests(args.max_total_requests)
        .strict_evidence(args.strict_evidence)
        .verify_findings(args.verify_findings);
    opts.max_steps = args.steps;
    if let Some(id) = &args.resume_of {
        opts = opts.resume(id.clone());
    }
    if args.autonomous {
        opts.autonomous = true;
        opts.workers = args.workers.max(1);
        opts.rounds = args.rounds.max(1);
        opts.intent_turns = args.intent_turns.max(1);
        opts.noise_ms = args.noise_ms;
    }

    if args.events {
        opts.progress = Some(std::sync::Arc::new(|ev| {
            use std::io::Write as _;
            let _ = writeln!(std::io::stdout(), "{}", progress_json(&ev));
        }));
    }
    if args.interactive {
        println!("operator questions ENABLED (--interactive): roles may pause for your answer\n");
    }

    if args.offensive {
        println!(
            "active testing ENABLED (--offensive): sqlmap/hydra may run against in-scope targets\n"
        );
    } else {
        println!("active testing disabled: reconnaissance and defensive checks only\n");
    }

    let out = run_flow(&agent, opts).await?;
    print_outcome(&agent, &out)
}

/// Shared outcome block: `run` and `ask` report a finished flow identically.
pub(crate) fn print_outcome(agent: &AgentCtx, out: &FlowOutcome) -> anyhow::Result<()> {
    println!("{}", format_outcome(agent, out)?);
    Ok(())
}

/// The same block as text, for surfaces that place it themselves (the
/// terminal inserts it above its viewport; `print_outcome` prints it).
pub(crate) fn format_outcome(agent: &AgentCtx, out: &FlowOutcome) -> anyhow::Result<String> {
    let mut s = String::new();
    use std::fmt::Write as _;
    // --- outcome -----------------------------------------------------------
    let status = agent
        .db
        .get_flow(&out.flow_id)?
        .map(|f| f.status)
        .unwrap_or_else(|| "unknown".into());
    writeln!(
        s,
        "flow {} {} in {:.1}s ({} model step(s))",
        short_flow_id(&out.flow_id),
        status,
        out.elapsed_ms as f64 / 1000.0,
        out.steps
    )
    .unwrap();
    for r in &out.roles {
        let mark = if r.error.is_some() { "!" } else { "+" };
        writeln!(
            s,
            "  {mark} {:<13} {:>2} step(s), {} finding(s): {}",
            r.role.as_str(),
            r.steps,
            r.findings,
            one_line(&r.summary, 52)
        )
        .unwrap();
    }
    writeln!(s, "\nfindings: {}", out.findings).unwrap();
    match &out.report {
        Some(p) => writeln!(s, "report  : {}", report_label(p)).unwrap(),
        None => writeln!(s, "report  : NOT WRITTEN (see warnings)").unwrap(),
    }
    writeln!(
        s,
        "{}",
        model_line(agent.dry_run, out.footprint, rate_from_env())
    )
    .unwrap();
    writeln!(
        s,
        "{}",
        context_line(out.footprint, agent.config.token_budget)
    )
    .unwrap();
    if !out.warnings.is_empty() {
        writeln!(s, "warnings:").unwrap();
        for (w, count) in group_warnings(&out.warnings).into_iter().take(8) {
            if count > 1 {
                writeln!(s, "  - {w} ×{count}").unwrap();
            } else {
                writeln!(s, "  - {w}").unwrap();
            }
        }
        let unique = group_warnings(&out.warnings).len();
        if unique > 8 {
            writeln!(s, "  - …and {} more unique warning(s)", unique - 8).unwrap();
        }
    }
    Ok(s)
}

fn short_flow_id(id: &str) -> String {
    if id.len() <= 20 {
        id.to_string()
    } else {
        format!("…{}", &id[id.len() - 16..])
    }
}

/// Keep the report discoverable without spending half the row on an absolute
/// path that wraps in a narrow terminal: `target/file.md`.
fn report_label(path: &std::path::Path) -> String {
    let file = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());
    match path.parent().and_then(|p| p.file_name()) {
        Some(dir) => format!("{}/{}", dir.to_string_lossy(), file),
        None => file,
    }
}

/// Collapse repeated warnings while preserving first-seen order. A worker that
/// hit its turn limit eight times is one warning with a count, not eight rows.
fn group_warnings(warnings: &[String]) -> Vec<(String, usize)> {
    let mut order: Vec<String> = Vec::new();
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for w in warnings {
        let key = w.trim().to_string();
        if !counts.contains_key(&key) {
            order.push(key.clone());
        }
        *counts.entry(key).or_insert(0) += 1;
    }
    order
        .into_iter()
        .map(|w| {
            let n = counts[&w];
            (w, n)
        })
        .collect()
}

pub(crate) fn one_line(text: &str, max: usize) -> String {
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        flat
    } else {
        let cut: String = flat.chars().take(max.saturating_sub(1)).collect();
        format!("{cut}…")
    }
}

/// What the run cost the model account.
///
/// Tokens are always printed: the endpoint reports them on every reply. Money
/// is printed only when the operator has said what a token costs here, because
/// a rate recalled from memory would be a fiction wearing a dollar sign.
fn model_line(dry_run: bool, f: Footprint, rate: Option<(f64, f64)>) -> String {
    let (input, output) = (
        lantern_core::grouped(f.input_tokens),
        lantern_core::grouped(f.output_tokens),
    );
    if dry_run {
        return format!(
            "model   : {input} in / {output} out tokens (scripted - estimate, nothing billed)"
        );
    }
    if f.input_tokens == 0 && f.output_tokens == 0 {
        return "model   : usage not reported by this endpoint".to_string();
    }
    match rate {
        Some((in_rate, out_rate)) => format!(
            "model   : {input} in / {output} out tokens - ${:.4}",
            f.input_tokens as f64 / 1_000_000.0 * in_rate
                + f.output_tokens as f64 / 1_000_000.0 * out_rate
        ),
        None => format!("model   : {input} in / {output} out tokens"),
    }
}

/// How hard the context budget was pushed. A peak sitting at the cap, or any
/// budget stop at all, is the signal that `LANTERN_TOKEN_BUDGET` cut a role
/// short rather than letting it finish.
fn context_line(f: Footprint, budget: usize) -> String {
    format!(
        "context : peak {} / {} tokens, {} summarization(s), {} budget stop(s)",
        lantern_core::grouped(f.peak_context as u64),
        lantern_core::grouped(budget as u64),
        f.summarizations,
        f.budget_stops
    )
}

fn rate_from_env() -> Option<(f64, f64)> {
    parse_rate(
        std::env::var("LANTERN_PRICE_INPUT_PER_MTOK")
            .ok()
            .as_deref(),
        std::env::var("LANTERN_PRICE_OUTPUT_PER_MTOK")
            .ok()
            .as_deref(),
    )
}

/// USD per million tokens, both directions or neither: one rate alone would
/// let the missing half be invented.
fn parse_rate(input: Option<&str>, output: Option<&str>) -> Option<(f64, f64)> {
    let input: f64 = input?.trim().parse().ok()?;
    let output: f64 = output?.trim().parse().ok()?;
    if input.is_finite() && output.is_finite() && input >= 0.0 && output >= 0.0 {
        Some((input, output))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_list_parses_and_rejects() {
        assert!(parse_roles(None).unwrap().is_empty(), "default pipeline");
        let r = parse_roles(Some("researcher, pentester")).unwrap();
        assert_eq!(r, vec![RoleId::Researcher, RoleId::Pentester]);
        let err = parse_roles(Some("wizard")).err().expect("must reject");
        assert!(err.to_string().contains("unknown role"));
        assert!(err.to_string().contains("reflector"), "lists valid roles");
        assert!(parse_roles(Some(" , ")).is_err());
    }

    #[test]
    fn warnings_are_grouped_in_first_seen_order() {
        let warnings = vec![
            "worker-2: turn limit".to_string(),
            "goals remain open".to_string(),
            "worker-2: turn limit".to_string(),
        ];
        let grouped = group_warnings(&warnings);
        assert_eq!(grouped[0], ("worker-2: turn limit".into(), 2));
        assert_eq!(grouped[1], ("goals remain open".into(), 1));
    }

    #[test]
    fn flow_id_is_shortened_for_the_outcome_panel() {
        assert_eq!(short_flow_id("flw_short"), "flw_short");
        assert_eq!(
            short_flow_id("flw_000001a2314eca4200029fa8_0000000000000001"),
            "…0000000000000001"
        );
    }

    #[test]
    fn report_label_keeps_target_and_file() {
        let p =
            std::path::Path::new("/home/x/lantern/reports/ikulu.go.tz/2026-12-01_11-12-56_0001.md");
        assert_eq!(report_label(p), "ikulu.go.tz/2026-12-01_11-12-56_0001.md");
        assert_eq!(report_label(std::path::Path::new("report.md")), "report.md");
    }

    #[test]
    fn one_line_truncates() {
        assert_eq!(one_line("short", 10), "short");
        assert!(one_line(&"word ".repeat(50), 20).chars().count() <= 20);
        assert!(!one_line("a\nb", 10).contains('\n'), "flattens newlines");
    }

    fn footprint() -> Footprint {
        Footprint {
            input_tokens: 41_208,
            output_tokens: 9_872,
            peak_context: 4_812,
            summarizations: 1,
            budget_stops: 0,
        }
    }

    #[test]
    fn money_is_only_claimed_when_a_rate_was_supplied() {
        let plain = model_line(false, footprint(), None);
        assert!(plain.contains("41,208 in / 9,872 out tokens"), "{plain}");
        assert!(!plain.contains('$'), "no price without a rate: {plain}");

        let priced = model_line(false, footprint(), Some((0.27, 1.10)));
        // 41,208 * $0.27/M + 9,872 * $1.10/M
        assert!(priced.contains("$0.0220"), "{priced}");
    }

    #[test]
    fn a_scripted_run_never_claims_a_spend() {
        let line = model_line(true, footprint(), Some((1.0, 1.0)));
        assert!(line.contains("estimate"), "{line}");
        assert!(line.contains("nothing billed"), "{line}");

        let unmeasured = model_line(false, Footprint::default(), None);
        assert!(unmeasured.contains("not reported"), "{unmeasured}");
    }

    #[test]
    fn a_rate_needs_both_halves() {
        assert_eq!(parse_rate(Some("0.27"), Some("1.10")), Some((0.27, 1.10)));
        assert_eq!(
            parse_rate(Some("0.27"), None),
            None,
            "half a rate must not become a whole price"
        );
        assert_eq!(parse_rate(None, Some("1.10")), None);
        assert_eq!(parse_rate(Some("free"), Some("1.10")), None);
        assert_eq!(parse_rate(Some("-1"), Some("1.10")), None);
        assert_eq!(parse_rate(Some(" 0.5 "), Some(" 0 ")), Some((0.5, 0.0)));
    }

    #[test]
    fn the_context_line_reports_what_the_budget_is_tuned_from() {
        let f = Footprint {
            peak_context: 5_900,
            summarizations: 2,
            budget_stops: 1,
            ..Footprint::default()
        };
        let line = context_line(f, 6_000);
        assert!(line.contains("peak 5,900 / 6,000 tokens"), "{line}");
        assert!(
            line.contains("2 summarization(s), 1 budget stop(s)"),
            "{line}"
        );
    }
}
