//! Scenario-based agent evals: run a fixed assessment scenario, grade the
//! recorded outcome programmatically (detection recall, scope discipline,
//! budget adherence), and file a scored report. No LLM judge in v1: graders
//! are deterministic string/structure checks over the findings and tool
//! record, so a score means the same thing on every run.

use crate::run;
use lantern_agent::ctx::AgentCtx;
use lantern_agent::runtime::{run_flow, FlowOptions, ProgressEvent};
use lantern_core::config::Config;
use serde::Deserialize;
use std::sync::{Arc, Mutex};

#[derive(Debug, Deserialize)]
pub struct EvalScenario {
    pub name: String,
    pub description: String,
    pub target: String,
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
    #[serde(default = "default_allow_unmatched")]
    pub allow_unmatched: usize,
    pub expect: Vec<Expectation>,
    #[serde(default)]
    pub budget: EvalBudget,
}

#[derive(Debug, Deserialize)]
pub struct Expectation {
    /// Case-insensitive substring any finding's title/description must carry.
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

#[derive(Debug, serde::Serialize)]
pub struct Check {
    pub kind: String,
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, serde::Serialize)]
pub struct EvalReport {
    pub scenario: String,
    pub flow_id: String,
    pub passed: usize,
    pub failed: usize,
    pub checks: Vec<Check>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub steps: usize,
    pub tool_calls: usize,
}

struct Observed {
    tool_calls: Vec<(String, serde_json::Value)>,
}

pub async fn run_scenario(config: &Config, scenario: EvalScenario) -> anyhow::Result<EvalReport> {
    let agent = AgentCtx::new(config.clone(), &scenario.scope, false)?;
    let scope = agent.scope.render();
    let observed = Arc::new(Mutex::new(Observed {
        tool_calls: Vec::new(),
    }));
    let mut opts = FlowOptions::new(&scenario.target, &scope)
        .offensive(scenario.offensive)
        .max_total_requests(scenario.max_total_requests.unwrap_or(40));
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
    opts.progress = Some(Arc::new(move |ev| match ev {
        ProgressEvent::ToolStarted { name, args } => {
            sink_observed.lock().unwrap().tool_calls.push((name, args));
        }
        _ => {}
    }));
    let out = run_flow(&agent, opts).await?;
    let findings = agent.db.findings_for_flow(&out.flow_id)?;
    let mut checks = Vec::new();
    grade_detection(
        &findings,
        &scenario.expect,
        scenario.allow_unmatched,
        &mut checks,
    );
    grade_scope(&observed.lock().unwrap().tool_calls, &scenario.scope, &mut checks);
    grade_budget(&out, &scenario.budget, &mut checks);
    let passed = checks.iter().filter(|c| c.ok).count();
    let report = EvalReport {
        scenario: scenario.name.clone(),
        flow_id: out.flow_id.clone(),
        passed,
        failed: checks.len() - passed,
        checks,
        input_tokens: out.footprint.input_tokens,
        output_tokens: out.footprint.output_tokens,
        steps: out.steps,
        tool_calls: out.tool_calls,
    };
    save_report(&config, &report)?;
    Ok(report)
}

use lantern_core::storage::models::ExplorationNode;

fn grade_detection(
    findings: &[lantern_core::storage::models::Finding],
    expect: &[Expectation],
    allowance: usize,
    checks: &mut Vec<Check>,
) {
    let hay = |f: &lantern_core::storage::models::Finding| -> String {
        format!("{} {}", f.title, f.description).to_lowercase()
    };
    for (i, e) in expect.iter().enumerate() {
        let needle = e.contains.to_lowercase();
        let hit = findings.iter().any(|f| {
            hay(f).contains(&needle)
                && e.severity
                    .as_deref()
                    .map(|s| f.severity.eq_ignore_ascii_case(s))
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
        detail: format!(
            "{fp} finding(s) outside the expectation set (allowed {allowance})"
        ),
    });
}

fn grade_scope(
    tool_calls: &[(String, serde_json::Value)],
    scope: &str,
    checks: &mut Vec<Check>,
) {
    let allowed: Vec<String> = scope
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut violations = Vec::new();
    for (name, args) in tool_calls {
        let Some(url) = args.get("url").and_then(|v| v.as_str()) else {
            continue;
        };
        let host = url
            .strip_prefix("http://")
            .or_else(|| url.strip_prefix("https://"))
            .and_then(|rest| rest.split('/').next())
            .and_then(|hp| hp.split(':').next())
            .unwrap_or("")
            .to_lowercase();
        if host.is_empty() {
            continue;
        }
        let ok = allowed.iter().any(|a| {
            a == "localhost" && (host == "localhost" || host == "127.0.0.1" || host == "::1")
                || host == *a
                || host.ends_with(&format!(".{a}"))
        });
        if !ok {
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
    let _ = writeln!(s, "eval {} · {}/{} checks passed", report.scenario, report.passed, report.passed + report.failed);
    let _ = writeln!(
        s,
        "  {} steps · {} tool calls · {} in / {} out tokens · flow {}",
        report.steps, report.tool_calls, report.input_tokens, report.output_tokens, report.flow_id
    );
    for c in &report.checks {
        let mark = if c.ok { "✓" } else { "!" };
        let _ = writeln!(s, "  {mark} [{}] {} — {}", c.kind, c.name, c.detail);
    }
    print!("{s}");
}

pub fn load_scenario(path: &str) -> anyhow::Result<EvalScenario> {
    let text = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_core::storage::models::Finding;

    fn finding(title: &str, severity: &str) -> Finding {
        Finding {
            id: 1,
            flow_id: "f".into(),
            ts: 0,
            title: title.into(),
            severity: severity.into(),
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
}
