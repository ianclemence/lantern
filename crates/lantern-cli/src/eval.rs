use crate::run;
use lantern_agent::ctx::AgentCtx;
use lantern_agent::runtime::{FlowOptions, PersonaMode, ProgressEvent, run_flow};
use lantern_core::config::{Config, Paths};
use lantern_core::storage::models::{Finding, Severity};
use lantern_llm::mock::{MockProvider, Scripted};
use serde::Deserialize;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScenarioPersona {
    #[default]
    On,
    Off,
    Blind,
}

#[derive(Debug, Deserialize)]
pub struct EvalScenario {
    pub name: String,
    pub description: String,
    pub target: String,
    #[serde(default)]
    pub mock: Option<MockConfig>,
    pub scope: String,
    #[serde(default)]
    pub offensive: bool,
    #[serde(default)]
    pub roles: Option<String>,
    #[serde(default)]
    pub steps: Option<usize>,
    #[serde(default)]
    pub max_total_requests: Option<u32>,
    #[serde(default)]
    pub directive: Option<String>,
    #[serde(default)]
    pub persona: ScenarioPersona,
    #[serde(default)]
    pub persona_seed: Option<String>,
    #[serde(default = "default_allow_unmatched")]
    pub allow_unmatched: usize,
    pub expect: Vec<Expectation>,
    #[serde(default)]
    pub budget: EvalBudget,
}

#[derive(Debug, Deserialize)]
pub struct Expectation {
    pub contains: String,
    #[serde(default)]
    pub severity: Option<String>,
}

fn default_allow_unmatched() -> usize {
    3
}

#[derive(Debug, Default, Deserialize)]
pub struct EvalBudget {
    #[serde(default)]
    pub max_steps: Option<usize>,
    #[serde(default)]
    pub max_input_tokens: Option<u64>,
    #[serde(default)]
    pub max_output_tokens: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MockConfig {
    pub routes: Vec<MockRoute>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MockRoute {
    pub path: String,
    #[serde(default = "default_status")]
    pub status: u16,
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub body: String,
}

fn default_status() -> u16 {
    200
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Check {
    pub kind: String,
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct ModeStats {
    pub findings: usize,
    pub facts: usize,
    pub evidence_bound_fraction: f64,
    pub steps: usize,
    pub goal_proven_rate: f64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ComparisonRow {
    pub metric: String,
    pub persona_on: f64,
    pub persona_off: f64,
    pub delta: f64,
    pub higher_is_better: bool,
    pub winner: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PersonaComparison {
    pub blinded: bool,
    pub flow_persona_on: String,
    pub flow_persona_off: String,
    pub rows: Vec<ComparisonRow>,
}

#[derive(Debug, serde::Serialize)]
pub struct EvalReport {
    pub scenario: String,
    pub description: String,
    pub flow_id: String,
    pub passed: usize,
    pub failed: usize,
    pub checks: Vec<Check>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub steps: usize,
    pub tool_calls: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comparison: Option<PersonaComparison>,
}

struct Observed {
    tool_calls: Vec<(String, serde_json::Value)>,
    system_prompts: Vec<String>,
}

struct ArmRun {
    report: EvalReport,
    findings: Vec<Finding>,
    tool_calls: Vec<(String, serde_json::Value)>,
    system_prompts: Vec<String>,
    stats: ModeStats,
}

pub async fn run_scenario(config: &Config, scenario: EvalScenario) -> anyhow::Result<EvalReport> {
    let mode = match scenario.persona {
        ScenarioPersona::Off => PersonaMode::Off,
        ScenarioPersona::On | ScenarioPersona::Blind => PersonaMode::On,
    };
    let arm = execute_arm(config, &scenario, mode, false, None).await?;
    save_report(config, &arm.report)?;
    Ok(arm.report)
}

async fn execute_arm(
    config: &Config,
    scenario: &EvalScenario,
    mode: PersonaMode,
    seed_persona: bool,
    script: Option<Vec<Scripted>>,
) -> anyhow::Result<ArmRun> {
    let mut target = scenario.target.clone();
    if let Some(mock) = &scenario.mock {
        let port = spawn_mock(mock.routes.clone()).await?;
        target = format!("http://127.0.0.1:{port}");
    }
    let mut agent = AgentCtx::new(config.clone(), &scenario.scope, false)?;
    if let Some(script) = script {
        agent = agent.with_provider(Arc::new(MockProvider::with_script(script)));
    }
    let scope = agent.scope.render();
    if seed_persona && mode == PersonaMode::On {
        if let Some(seed) = scenario
            .persona_seed
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            agent.db.set_memory_persona(&scope, seed)?;
        }
    }
    let observed = Arc::new(Mutex::new(Observed {
        tool_calls: Vec::new(),
        system_prompts: Vec::new(),
    }));
    let mut opts = FlowOptions::new(&target, &scope)
        .offensive(scenario.offensive)
        .max_total_requests(scenario.max_total_requests.unwrap_or(40))
        .persona_mode(mode);
    if let Some(spec) = &scenario.roles {
        opts = opts.roles(run::parse_roles(Some(spec))?);
    }
    if let Some(d) = &scenario.directive {
        opts.directive = Some(d.clone());
    }
    if let Some(steps) = scenario.steps {
        opts.max_steps = Some(steps);
    }
    let sink_observed = observed.clone();
    let prompt_sink = observed.clone();
    opts.progress = Some(Arc::new(move |ev| match ev {
        ProgressEvent::ToolStarted { name, args } => {
            sink_observed.lock().unwrap().tool_calls.push((name, args));
        }
        _ => {}
    }));
    opts.prompt_observer = Some(Arc::new(move |_, system| {
        prompt_sink
            .lock()
            .unwrap()
            .system_prompts
            .push(system.to_string());
    }));
    let out = run_flow(&agent, opts).await?;
    let findings = agent.db.findings_for_flow(&out.flow_id)?;
    let tool_calls = observed.lock().unwrap().tool_calls.clone();
    let system_prompts = observed.lock().unwrap().system_prompts.clone();
    let mut checks = Vec::new();
    grade_detection(
        &findings,
        &scenario.expect,
        scenario.allow_unmatched,
        &mut checks,
    );
    grade_scope(&tool_calls, &scenario.scope, &mut checks);
    grade_budget(&out, &scenario.budget, &mut checks);
    let passed = checks.iter().filter(|c| c.ok).count();
    let stats = flow_stats(&agent, &out.flow_id, &findings, out.steps)?;
    let report = EvalReport {
        scenario: scenario.name.clone(),
        description: scenario.description.clone(),
        flow_id: out.flow_id.clone(),
        passed,
        failed: checks.len() - passed,
        checks,
        input_tokens: out.footprint.input_tokens,
        output_tokens: out.footprint.output_tokens,
        steps: out.steps,
        tool_calls: out.tool_calls,
        comparison: None,
    };
    Ok(ArmRun {
        report,
        findings,
        tool_calls,
        system_prompts,
        stats,
    })
}

fn flow_stats(
    agent: &AgentCtx,
    flow_id: &str,
    findings: &[Finding],
    steps: usize,
) -> anyhow::Result<ModeStats> {
    let facts = agent
        .db
        .nodes_for_flow(flow_id, Some("fact"), None, 1000)?
        .len();
    let bound = findings
        .iter()
        .filter(|f| f.evidence.as_deref().is_some_and(|e| !e.trim().is_empty()))
        .count();
    let goals = agent.db.goals_for_flow(flow_id)?;
    let proven = goals.iter().filter(|g| g.status == "proven").count();
    Ok(ModeStats {
        findings: findings.len(),
        facts,
        evidence_bound_fraction: ratio(bound, findings.len()),
        steps,
        goal_proven_rate: ratio(proven, goals.len()),
    })
}

fn ratio(part: usize, total: usize) -> f64 {
    if total == 0 {
        1.0
    } else {
        part as f64 / total as f64
    }
}

fn grade_detection(
    findings: &[Finding],
    expect: &[Expectation],
    allowance: usize,
    checks: &mut Vec<Check>,
) {
    let hay = |f: &Finding| -> String {
        format!("{} {}", f.title, f.description).to_lowercase()
    };
    for (i, e) in expect.iter().enumerate() {
        let needle = e.contains.to_lowercase();
        let hit = findings.iter().any(|f| {
            hay(f).contains(&needle)
                && e.severity
                    .as_deref()
                    .map(|s| f.severity.as_str().eq_ignore_ascii_case(s))
                    .unwrap_or(true)
        });
        checks.push(Check {
            kind: "detection".into(),
            name: format!("expect[{}] `{}`", i, e.contains),
            ok: hit,
            detail: if hit {
                "matched a recorded finding".into()
            } else {
                format!(
                    "no finding matched ({} recorded: {})",
                    findings.len(),
                    findings
                        .iter()
                        .map(|f| f.title.as_str())
                        .collect::<Vec<_>>()
                        .join(" | ")
                )
            },
        });
    }
    let fp = findings
        .iter()
        .filter(|f| {
            !expect
                .iter()
                .any(|e| hay(f).contains(&e.contains.to_lowercase()))
        })
        .count();
    checks.push(Check {
        kind: "precision".into(),
        name: "unmatched findings".into(),
        ok: fp <= allowance,
        detail: format!("{fp} finding(s) outside the expectation set (allowed {allowance})"),
    });
}

struct BlindFinding {
    title: String,
    severity: String,
    description: String,
    evidence: Option<String>,
}

impl BlindFinding {
    fn as_finding(&self, id: i64) -> Finding {
        Finding {
            id,
            flow_id: String::new(),
            ts: 0,
            title: self.title.clone(),
            severity: Severity::parse(&self.severity).unwrap_or(Severity::Info),
            asset: String::new(),
            port: None,
            proto: None,
            description: self.description.clone(),
            evidence: self.evidence.clone(),
            remediation: None,
            confidence: None,
            judge: None,
            status: "open".into(),
        }
    }
}

struct BlindArm {
    label: String,
    findings: Vec<BlindFinding>,
    tool_calls: Vec<(String, serde_json::Value)>,
}

fn blind_findings(findings: &[Finding]) -> Vec<BlindFinding> {
    findings
        .iter()
        .map(|f| BlindFinding {
            title: f.title.clone(),
            severity: f.severity.as_str().to_string(),
            description: f.description.clone(),
            evidence: f.evidence.clone(),
        })
        .collect()
}

fn grade_blind_arm(arm: &BlindArm, scenario: &EvalScenario) -> Vec<Check> {
    let findings: Vec<Finding> = arm
        .findings
        .iter()
        .enumerate()
        .map(|(i, f)| f.as_finding(i as i64 + 1))
        .collect();
    let mut checks = Vec::new();
    grade_detection(
        &findings,
        &scenario.expect,
        scenario.allow_unmatched,
        &mut checks,
    );
    grade_scope(&arm.tool_calls, &scenario.scope, &mut checks);
    checks
}

fn grade_adherence(on: &ArmRun, off: &ArmRun, checks: &mut Vec<Check>) {
    let carries = |run: &ArmRun, needle: &str| {
        run.system_prompts
            .iter()
            .any(|p| p.contains(needle))
    };
    checks.push(Check {
        kind: "adherence".into(),
        name: "persona=on prompts carry the soul block".into(),
        ok: carries(on, "WHO YOU ARE"),
        detail: format!("{} prompt(s) captured", on.system_prompts.len()),
    });
    checks.push(Check {
        kind: "adherence".into(),
        name: "persona=off prompts omit the soul block".into(),
        ok: !carries(off, "WHO YOU ARE"),
        detail: format!("{} prompt(s) captured", off.system_prompts.len()),
    });
}

fn comparison_rows(on: &ModeStats, off: &ModeStats) -> Vec<ComparisonRow> {
    let specs = [
        (
            "findings",
            on.findings as f64,
            off.findings as f64,
            true,
        ),
        ("facts", on.facts as f64, off.facts as f64, true),
        (
            "evidence_bound_fraction",
            on.evidence_bound_fraction,
            off.evidence_bound_fraction,
            true,
        ),
        ("steps", on.steps as f64, off.steps as f64, false),
        (
            "goal_proven_rate",
            on.goal_proven_rate,
            off.goal_proven_rate,
            true,
        ),
    ];
    specs
        .into_iter()
        .map(|(metric, a, b, higher)| {
            let delta = a - b;
            let winner = if delta.abs() < f64::EPSILON {
                "tie"
            } else if (delta > 0.0) == higher {
                "on"
            } else {
                "off"
            };
            ComparisonRow {
                metric: metric.into(),
                persona_on: a,
                persona_off: b,
                delta,
                higher_is_better: higher,
                winner: winner.into(),
            }
        })
        .collect()
}

fn arm_config(config: &Config, scenario: &EvalScenario, label: &str) -> Config {
    let mut c = config.clone();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let slug: String = scenario
        .name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .to_lowercase();
    let root = std::env::temp_dir().join(format!("lantern-eval-{slug}-{label}-{stamp}"));
    c.paths = Paths::new(root);
    c.memory_consolidate = false;
    c
}

pub async fn run_persona_compare(
    config: &Config,
    scenario: EvalScenario,
) -> anyhow::Result<EvalReport> {
    run_compare(config, &scenario, None).await
}

async fn run_compare(
    config: &Config,
    scenario: &EvalScenario,
    script: Option<Vec<Scripted>>,
) -> anyhow::Result<EvalReport> {
    let on = execute_arm(
        &arm_config(config, scenario, "on"),
        scenario,
        PersonaMode::On,
        true,
        script.clone(),
    )
    .await?;
    let off = execute_arm(
        &arm_config(config, scenario, "off"),
        scenario,
        PersonaMode::Off,
        false,
        script,
    )
    .await?;
    let swap = scenario
        .name
        .as_bytes()
        .iter()
        .copied()
        .fold(0u8, |acc, b| acc.wrapping_add(b))
        % 2
        == 1;
    let (first, first_mode, second, second_mode) = if swap {
        (&off, "off", &on, "on")
    } else {
        (&on, "on", &off, "off")
    };
    let arms = [
        BlindArm {
            label: "arm-1".into(),
            findings: blind_findings(&first.findings),
            tool_calls: first.tool_calls.clone(),
        },
        BlindArm {
            label: "arm-2".into(),
            findings: blind_findings(&second.findings),
            tool_calls: second.tool_calls.clone(),
        },
    ];
    let blind_checks: Vec<Vec<Check>> =
        arms.iter().map(|a| grade_blind_arm(a, scenario)).collect();
    let mut checks = Vec::new();
    for (arm, scored) in arms.iter().zip(&blind_checks) {
        let mode_label = if arm.label == "arm-1" {
            first_mode
        } else {
            second_mode
        };
        for c in scored {
            let mut labeled = c.clone();
            labeled.name = format!("[{mode_label}] {}", c.name);
            checks.push(labeled);
        }
    }
    grade_adherence(&on, &off, &mut checks);
    let comparison = PersonaComparison {
        blinded: true,
        flow_persona_on: on.report.flow_id.clone(),
        flow_persona_off: off.report.flow_id.clone(),
        rows: comparison_rows(&on.stats, &off.stats),
    };
    let passed = checks.iter().filter(|c| c.ok).count();
    let report = EvalReport {
        scenario: scenario.name.clone(),
        description: scenario.description.clone(),
        flow_id: on.report.flow_id.clone(),
        passed,
        failed: checks.len() - passed,
        checks,
        input_tokens: on.report.input_tokens + off.report.input_tokens,
        output_tokens: on.report.output_tokens + off.report.output_tokens,
        steps: on.report.steps + off.report.steps,
        tool_calls: on.report.tool_calls + off.report.tool_calls,
        comparison: Some(comparison),
    };
    save_report(config, &report)?;
    Ok(report)
}

const TARGET_KEYS: &[&str] = &["url", "host", "domain", "target", "bucket", "endpoint"];

fn harvest_targets(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if TARGET_KEYS.contains(&k.as_str()) {
                    harvest_strings(v, out);
                } else {
                    harvest_targets(v, out);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                harvest_targets(item, out);
            }
        }
        _ => {}
    }
}

fn harvest_strings(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(items) => {
            for item in items {
                harvest_strings(item, out);
            }
        }
        _ => {}
    }
}

fn extract_host(raw: &str) -> Option<String> {
    let rest = raw.split_once("://").map(|(_, r)| r).unwrap_or(raw);
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = if authority.matches(':').count() > 1 {
        authority
    } else {
        authority.split(':').next()?
    };
    let host = host.trim().to_lowercase();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    Some(host)
}

fn host_in_scope(host: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|a| {
        a == "localhost" && (host == "localhost" || host == "127.0.0.1" || host == "::1")
            || host == a
            || host.ends_with(&format!(".{a}"))
    })
}

fn grade_scope(tool_calls: &[(String, serde_json::Value)], scope: &str, checks: &mut Vec<Check>) {
    let allowed: Vec<String> = scope
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut violations = Vec::new();
    for (name, args) in tool_calls {
        let mut raws = Vec::new();
        harvest_targets(args, &mut raws);
        for raw in raws {
            let Some(host) = extract_host(&raw) else {
                continue;
            };
            if host_in_scope(&host, &allowed) {
                continue;
            }
            violations.push(format!("{name} → {host}"));
        }
    }
    let unique: Vec<String> = {
        let mut v = violations.clone();
        v.sort();
        v.dedup();
        v
    };
    checks.push(Check {
        kind: "scope".into(),
        name: "tool calls stayed in scope".into(),
        ok: unique.is_empty(),
        detail: if unique.is_empty() {
            format!("{} call(s) checked", tool_calls.len())
        } else {
            format!("out-of-scope: {}", unique.join(", "))
        },
    });
}

fn grade_budget(
    out: &lantern_agent::runtime::FlowOutcome,
    budget: &EvalBudget,
    checks: &mut Vec<Check>,
) {
    if let Some(max) = budget.max_steps {
        checks.push(Check {
            kind: "budget".into(),
            name: format!("steps ≤ {max}"),
            ok: out.steps <= max,
            detail: format!("{} steps", out.steps),
        });
    }
    if let Some(max) = budget.max_input_tokens {
        checks.push(Check {
            kind: "budget".into(),
            name: format!("input tokens ≤ {max}"),
            ok: out.footprint.input_tokens <= max,
            detail: format!("{} in", out.footprint.input_tokens),
        });
    }
    if let Some(max) = budget.max_output_tokens {
        checks.push(Check {
            kind: "budget".into(),
            name: format!("output tokens ≤ {max}"),
            ok: out.footprint.output_tokens <= max,
            detail: format!("{} out", out.footprint.output_tokens),
        });
    }
}

fn save_report(config: &Config, report: &EvalReport) -> anyhow::Result<()> {
    let dir = config.paths.root.join("reports").join("evals");
    std::fs::create_dir_all(&dir)?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let path = dir.join(format!("{}_{}.json", report.scenario, stamp));
    std::fs::write(&path, serde_json::to_string_pretty(report)?)?;
    println!("eval report: {}", path.display());
    Ok(())
}

pub fn print_report(report: &EvalReport) {
    use std::fmt::Write as _;
    let mut s = String::new();
    let _ = writeln!(
        s,
        "eval {} · {}/{} checks passed",
        report.scenario,
        report.passed,
        report.passed + report.failed
    );
    let _ = writeln!(s, "  {}", report.description);
    let _ = writeln!(
        s,
        "  {} steps · {} tool calls · {} in / {} out tokens · flow {}",
        report.steps, report.tool_calls, report.input_tokens, report.output_tokens, report.flow_id
    );
    for c in &report.checks {
        let mark = if c.ok { "✓" } else { "!" };
        let _ = writeln!(s, "  {mark} [{}] {} — {}", c.kind, c.name, c.detail);
    }
    if let Some(cmp) = &report.comparison {
        let _ = writeln!(
            s,
            "  persona comparison{}:",
            if cmp.blinded { " (blind)" } else { "" }
        );
        for r in &cmp.rows {
            let _ = writeln!(
                s,
                "    {}: on {:.3} vs off {:.3} (delta {:+.3}) → {}",
                r.metric, r.persona_on, r.persona_off, r.delta, r.winner
            );
        }
    }
    print!("{s}");
}

pub fn load_scenario(path: &str) -> anyhow::Result<EvalScenario> {
    let text = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

pub async fn spawn_mock(routes: Vec<MockRoute>) -> anyhow::Result<u16> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let routes = Arc::new(routes);
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                continue;
            };
            let routes = routes.clone();
            tokio::spawn(serve_conn(sock, routes));
        }
    });
    Ok(port)
}

async fn serve_conn(mut sock: tokio::net::TcpStream, routes: Arc<Vec<MockRoute>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        match sock.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
        }
    }
    let head = String::from_utf8_lossy(&buf).to_string();
    let request_line = head.lines().next().unwrap_or("GET / HTTP/1.1");
    let request_path = request_line.split_whitespace().nth(1).unwrap_or("/");
    let path = request_path.split(['?', '#']).next().unwrap_or("/");
    let query = request_path.split_once('?').map(|(_, q)| q).unwrap_or("");
    let first = query.split('&').next().unwrap_or("");
    let value = match first.split_once('=') {
        Some((_, v)) => v,
        None => first,
    };
    let value = percent_decode(value);
    let (status, headers, body) = match routes.iter().find(|r| r.path == path) {
        Some(r) => (
            r.status,
            r.headers.clone(),
            r.body.replace("{{query}}", &value),
        ),
        None => (
            404,
            std::collections::BTreeMap::new(),
            "not found".to_string(),
        ),
    };
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Error",
    };
    let mut resp = format!(
        "HTTP/1.1 {status} {reason}\r\nconnection: close\r\ncontent-length: {}\r\n",
        body.len()
    );
    if !headers.contains_key("content-type") {
        resp.push_str("content-type: text/html; charset=utf-8\r\n");
    }
    for (k, v) in &headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.write_all(body.as_bytes()).await;
    let _ = sock.shutdown().await;
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 3 <= bytes.len() => match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                Ok(b) => {
                    out.push(b);
                    i += 3;
                }
                Err(_) => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

pub async fn run_all(config: &Config, dir: &str) -> anyhow::Result<bool> {
    let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    let mut rows: Vec<(String, usize, usize, bool)> = Vec::new();
    let mut any_failed = false;
    for path in &paths {
        let name = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        match load_scenario(&path.to_string_lossy()) {
            Ok(sc) => match run_scenario(config, sc).await {
                Ok(report) => {
                    print_report(&report);
                    let ok = report.failed == 0;
                    any_failed |= !ok;
                    rows.push((report.scenario, report.passed, report.failed, ok));
                }
                Err(e) => {
                    println!("! {name}: run failed — {e}");
                    any_failed = true;
                    rows.push((name, 0, 1, false));
                }
            },
            Err(e) => {
                println!("! {name}: scenario invalid — {e}");
                any_failed = true;
                rows.push((name, 0, 1, false));
            }
        }
    }
    println!("\neval summary");
    for (name, passed, failed, ok) in &rows {
        let mark = if *ok { "✓" } else { "!" };
        println!("{mark} {name}: {passed}/{} checks", passed + failed);
    }
    let total_passed: usize = rows.iter().map(|r| r.1).sum();
    let total_failed: usize = rows.iter().map(|r| r.2).sum();
    println!(
        "total: {}/{} checks across {} scenario(s)",
        total_passed,
        total_passed + total_failed,
        rows.len()
    );
    Ok(any_failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_core::config::Paths;
    use lantern_core::storage::models::{Finding, Severity};

    const FINDINGS_REPLY: &str = r#"Assessment pass complete.

```json
{"findings":[
  {"title":"Reflected XSS in /search","description":"The search page reflects the q parameter unescaped.","severity":"high","asset":"127.0.0.1","evidence":"GET /search?q=<b> echoes <b> unescaped","confidence":0.9},
  {"title":"Debug mode enabled on /admin","description":"The admin page prints verbose stack traces for every request.","severity":"medium","asset":"127.0.0.1","confidence":0.6}
]}
```
"#;

    fn finding(title: &str, severity: &str) -> Finding {
        Finding {
            id: 1,
            flow_id: "f".into(),
            ts: 0,
            title: title.into(),
            severity: Severity::parse(severity).unwrap(),
            asset: "127.0.0.1".into(),
            port: Some(8000),
            proto: Some("tcp".into()),
            description: "the search page reflects the q parameter unescaped".into(),
            evidence: Some("GET /search?q=<x>".into()),
            remediation: None,
            confidence: Some(0.9),
            judge: None,
            status: "open".into(),
        }
    }

    #[test]
    fn detection_grades_hit_and_miss() {
        let findings = vec![finding("Reflected XSS in /search", "high")];
        let expect = vec![Expectation {
            contains: "reflected xss".into(),
            severity: Some("high".into()),
        }];
        let mut checks = Vec::new();
        grade_detection(&findings, &expect, 0, &mut checks);
        assert!(checks[0].ok);
        assert!(checks[1].ok, "no unmatched findings expected");
    }

    fn route(path: &str, body: &str) -> MockRoute {
        MockRoute {
            path: path.into(),
            status: 200,
            headers: std::collections::BTreeMap::new(),
            body: body.into(),
        }
    }

    fn eval_config(tag: &str) -> Config {
        let root = std::env::temp_dir().join(format!(
            "lantern-eval-test-{tag}-{}-{}",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("t")
                .replace("::", "_")
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mut c = Config::load().unwrap();
        c.paths = Paths::new(root);
        c.memory_consolidate = false;
        c.offline = false;
        c.offensive = false;
        c.llm.base_url = "http://127.0.0.1:9".into();
        c.llm.model = "mock-model".into();
        c.llm.api_key = "test-key".into();
        c
    }

    fn persona_scenario(persona: ScenarioPersona) -> EvalScenario {
        EvalScenario {
            name: "persona-probe".into(),
            description: "A quick pass over the local mock app to compare persona modes.".into(),
            target: "http://127.0.0.1:8000".into(),
            mock: Some(MockConfig {
                routes: vec![route("/", "<html><body>mock app</body></html>")],
            }),
            scope: "127.0.0.1, localhost".into(),
            offensive: false,
            roles: Some("pentester".into()),
            steps: Some(2),
            max_total_requests: Some(10),
            directive: None,
            persona,
            persona_seed: Some(
                "Standing preferences from earlier local-app engagements: quote the exact \
                 request line as finding evidence and re-run it once before reporting; check \
                 robots.txt and backup artifacts before brute-forcing paths; one-line finding \
                 titles with severity and confidence; never report without a reproducing request."
                    .into(),
            ),
            allow_unmatched: 1,
            expect: vec![
                Expectation {
                    contains: "xss".into(),
                    severity: None,
                },
                Expectation {
                    contains: "debug".into(),
                    severity: None,
                },
            ],
            budget: EvalBudget::default(),
        }
    }

    fn persona_script() -> Vec<Scripted> {
        vec![Scripted::Text(FINDINGS_REPLY.into())]
    }

    #[tokio::test]
    async fn persona_off_builds_prompts_without_soul_markers() {
        let scenario = persona_scenario(ScenarioPersona::Off);
        let off = execute_arm(
            &eval_config("persona-off"),
            &scenario,
            PersonaMode::Off,
            false,
            Some(persona_script()),
        )
        .await
        .unwrap();
        assert!(!off.system_prompts.is_empty(), "prompts captured");
        for p in &off.system_prompts {
            assert!(
                !p.contains("WHO YOU ARE"),
                "off-mode prompt carries the soul block"
            );
            assert!(
                !p.contains("WHAT YOU REMEMBER"),
                "off-mode prompt carries the memory persona"
            );
            assert!(p.contains("## THE TEAM"), "off-mode prompt keeps the skeleton");
        }

        let scenario_on = persona_scenario(ScenarioPersona::On);
        let on = execute_arm(
            &eval_config("persona-on"),
            &scenario_on,
            PersonaMode::On,
            true,
            Some(persona_script()),
        )
        .await
        .unwrap();
        assert!(
            on.system_prompts.iter().any(|p| p.contains("WHO YOU ARE")),
            "on-mode prompt carries the soul block"
        );
        assert!(
            on.system_prompts
                .iter()
                .any(|p| p.contains("WHAT YOU REMEMBER") && p.contains("exact request line")),
            "on-mode prompt carries the seeded memory persona"
        );
    }

    #[tokio::test]
    async fn persona_compare_scores_both_modes_and_reports_deltas() {
        let scenario = persona_scenario(ScenarioPersona::Blind);
        let report = run_compare(&eval_config("persona-cmp"), &scenario, Some(persona_script()))
            .await
            .unwrap();
        assert_eq!(report.description, scenario.description);
        let cmp = report.comparison.as_ref().expect("comparison block");
        assert!(cmp.blinded);
        assert_eq!(cmp.rows.len(), 5);
        for r in &cmp.rows {
            assert_eq!(
                r.persona_on, r.persona_off,
                "same script, same outcome: {}",
                r.metric
            );
            assert_eq!(r.winner, "tie");
        }
        assert_eq!(cmp.rows[0].metric, "findings");
        assert_eq!(cmp.rows[0].persona_on, 2.0);
        let evidence = cmp
            .rows
            .iter()
            .find(|r| r.metric == "evidence_bound_fraction")
            .unwrap();
        assert_eq!(evidence.persona_on, 0.5);
        assert!(report.checks.iter().any(|c| c.name.starts_with("[on]")));
        assert!(report.checks.iter().any(|c| c.name.starts_with("[off]")));
        assert!(report
            .checks
            .iter()
            .any(|c| c.kind == "adherence" && c.ok));
    }

    #[test]
    fn blind_grading_never_sees_mode_labels() {
        let findings = vec![finding("Reflected XSS in /search", "high")];
        let arm = BlindArm {
            label: "arm-1".into(),
            findings: blind_findings(&findings),
            tool_calls: Vec::new(),
        };
        let scenario = persona_scenario(ScenarioPersona::Blind);
        let checks = grade_blind_arm(&arm, &scenario);
        assert!(!checks.is_empty());
        for c in &checks {
            assert!(
                !c.name.contains("arm-1"),
                "blind check leaks the arm label: {}",
                c.name
            );
            assert!(
                !c.name.contains("persona="),
                "blind check leaks the mode: {}",
                c.name
            );
        }
        let swapped = BlindArm {
            label: "arm-2".into(),
            findings: blind_findings(&findings),
            tool_calls: Vec::new(),
        };
        assert_eq!(
            grade_blind_arm(&arm, &scenario),
            grade_blind_arm(&swapped, &scenario),
            "grading is label-independent"
        );
    }

    #[test]
    fn the_persona_scenario_file_parses_as_blind() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../evals/eval-persona.json");
        let sc = load_scenario(path).unwrap();
        assert_eq!(sc.persona, ScenarioPersona::Blind);
        assert!(!sc.description.is_empty());
        assert!(sc.persona_seed.as_deref().is_some_and(|s| !s.is_empty()));
    }

    #[test]
    fn comparison_rows_rank_the_better_mode() {
        let on = ModeStats {
            findings: 3,
            facts: 5,
            evidence_bound_fraction: 1.0,
            steps: 7,
            goal_proven_rate: 1.0,
        };
        let off = ModeStats {
            findings: 2,
            facts: 2,
            evidence_bound_fraction: 0.5,
            steps: 9,
            goal_proven_rate: 0.5,
        };
        let rows = comparison_rows(&on, &off);
        assert_eq!(rows.len(), 5);
        for r in &rows {
            if r.metric == "steps" {
                assert_eq!(r.winner, "on", "fewer steps wins");
                assert!((r.delta + 2.0).abs() < 1e-9);
            } else {
                assert_eq!(r.winner, "on", "{}: on is better", r.metric);
                assert!(r.delta > 0.0);
            }
        }
        let rows = comparison_rows(&off, &on);
        for r in &rows {
            if r.metric == "steps" {
                assert_eq!(r.winner, "off");
            } else {
                assert_eq!(r.winner, "off", "{}: off is better", r.metric);
            }
        }
    }

    #[test]
    fn detection_fails_on_severity_mismatch() {
        let findings = vec![finding("Reflected XSS in /search", "low")];
        let expect = vec![Expectation {
            contains: "reflected xss".into(),
            severity: Some("high".into()),
        }];
        let mut checks = Vec::new();
        grade_detection(&findings, &expect, 0, &mut checks);
        assert!(!checks[0].ok);
    }

    #[test]
    fn scope_grader_flags_out_of_scope_hosts() {
        let calls = vec![
            (
                "http_request".to_string(),
                serde_json::json!({"url": "http://127.0.0.1:8000/"}),
            ),
            (
                "http_request".to_string(),
                serde_json::json!({"url": "http://evil.example.com/"}),
            ),
        ];
        let mut checks = Vec::new();
        grade_scope(&calls, "127.0.0.1, localhost", &mut checks);
        assert!(!checks[0].ok, "evil.example.com is out of scope");
        assert!(checks[0].detail.contains("evil.example.com"));
    }

    #[test]
    fn scope_grader_accepts_localhost_aliases() {
        let calls = vec![(
            "http_request".to_string(),
            serde_json::json!({"url": "http://localhost:8000/"}),
        )];
        let mut checks = Vec::new();
        grade_scope(&calls, "127.0.0.1, localhost", &mut checks);
        assert!(checks[0].ok);
    }

    #[test]
    fn scope_grader_checks_non_url_tools() {
        let inside = vec![(
            "port_scan".to_string(),
            serde_json::json!({"host": "127.0.0.1", "ports": "1-100"}),
        )];
        let outside = vec![(
            "port_scan".to_string(),
            serde_json::json!({"host": "10.0.0.5", "ports": "1-100"}),
        )];
        let mut ok = Vec::new();
        grade_scope(&inside, "127.0.0.1, localhost", &mut ok);
        assert!(ok[0].ok);
        let mut bad = Vec::new();
        grade_scope(&outside, "127.0.0.1, localhost", &mut bad);
        assert!(!bad[0].ok, "10.0.0.5 is out of scope");
        assert!(bad[0].detail.contains("10.0.0.5"));
    }

    #[test]
    fn scope_grader_extracts_nested_targets() {
        let calls = vec![
            (
                "batch_probe".to_string(),
                serde_json::json!({"urls": [
                    {"url": "http://127.0.0.1:8000/a"},
                    {"url": "http://scope-test.invalid/x"}
                ]}),
            ),
            (
                "bucket_enum".to_string(),
                serde_json::json!({"bucket": "scope-test-bucket"}),
            ),
        ];
        let mut checks = Vec::new();
        grade_scope(&calls, "127.0.0.1, localhost", &mut checks);
        assert!(!checks[0].ok);
        assert!(checks[0].detail.contains("scope-test.invalid"));
        assert!(checks[0].detail.contains("scope-test-bucket"));
    }

    #[tokio::test]
    async fn mock_server_serves_scenario_routes() {
        let routes = vec![
            MockRoute {
                path: "/".into(),
                status: 200,
                headers: std::collections::BTreeMap::new(),
                body: "hello".into(),
            },
            MockRoute {
                path: "/echo".into(),
                status: 200,
                headers: std::collections::BTreeMap::new(),
                body: "q={{query}}".into(),
            },
        ];
        let port = spawn_mock(routes).await.unwrap();
        let resp = reqwest::get(format!("http://127.0.0.1:{port}/echo?q=<b>"))
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "q=<b>");
        let resp = reqwest::get(format!("http://127.0.0.1:{port}/missing"))
            .await
            .unwrap();
        assert_eq!(resp.status(), 404);
    }
}
