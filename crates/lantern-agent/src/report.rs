//! Deterministic report rendering. No model call: the report is assembled from
//! SQLite so it always matches what actually happened (and costs nothing).

use lantern_core::config::Config;
use lantern_core::storage::models::TrafficEvidence;
use lantern_core::storage::Db;
use lantern_core::timeutil;
use std::collections::HashMap;
use std::path::PathBuf;

fn severity_order(s: &str) -> u8 {
    match s {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

/// Render the full markdown report for a flow.
pub fn build(db: &Db, flow_id: &str) -> anyhow::Result<String> {
    let flow = db
        .get_flow(flow_id)?
        .ok_or_else(|| anyhow::anyhow!("no such flow: {flow_id}"))?;

    let mut findings = db.findings_for_flow(flow_id)?;
    findings.sort_by_key(|f| {
        (
            severity_order(&f.severity),
            -f.confidence.unwrap_or(0.0) as i64,
        )
    });

    let tasks = db.tasks_for_flow(flow_id)?;
    let commands = db.commands_for_flow(flow_id)?;
    let events = db.events_for_flow(flow_id)?;
    let artifacts = db.artifacts_for_flow(flow_id)?;

    // One query per relation for the whole report. Asking per finding made a
    // report with N findings issue 2N queries.
    let mut retests: HashMap<i64, Vec<(String, String, i64)>> = HashMap::new();
    for (finding_id, verdict, notes, ts) in db.retests_for_flow(flow_id)? {
        retests
            .entry(finding_id)
            .or_default()
            .push((verdict, notes, ts));
    }
    let mut evidence: HashMap<i64, Vec<TrafficEvidence>> = HashMap::new();
    for (finding_id, row) in db.traffic_for_flow_findings(flow_id)? {
        evidence.entry(finding_id).or_default().push(row);
    }

    let mut s = String::new();
    s.push_str("# Lantern assessment report\n\n");
    s.push_str(&format!("- Flow: `{}`\n", flow.id));
    s.push_str(&format!("- Target: `{}`\n", flow.target));
    s.push_str(&format!("- Scope: `{}`\n", flow.scope));
    s.push_str(&format!("- Status: {}\n", flow.status));
    s.push_str(&format!(
        "- Started: {}\n",
        timeutil::rfc3339(flow.created_at)
    ));
    s.push_str(&format!("- Generated: {}\n\n", timeutil::rfc3339_now()));

    let active = flow
        .options
        .get("offensive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let scripted = flow
        .options
        .get("dry_run")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if active {
        s.push_str("> **Active testing was enabled for this flow** (`--offensive`).\n\n");
    }

    s.push_str("## Summary\n\n");
    // Counters recorded when the flow finished. Flows that predate them fall
    // back to what the rows can actually show: child processes and stages.
    let steps = flow
        .options
        .get("steps")
        .and_then(|v| v.as_u64())
        .unwrap_or(tasks.len() as u64);
    let invocations = flow
        .options
        .get("tool_calls")
        .and_then(|v| v.as_u64())
        .unwrap_or(commands.len() as u64);
    let footprint = flow.options.get("footprint");
    let counter = |key: &str| -> u64 {
        footprint
            .and_then(|f| f.get(key))
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    };
    // Token spend only appears when a run actually measured it: an older flow
    // says nothing instead of claiming it spent nothing.
    let tokens = if footprint.is_some() {
        format!(
            ", {} in / {} out tokens{}",
            lantern_core::grouped(counter("input_tokens")),
            lantern_core::grouped(counter("output_tokens")),
            if scripted {
                " (scripted - estimate)"
            } else {
                ""
            }
        )
    } else {
        String::new()
    };
    s.push_str(&format!(
        "{} finding(s), {} tool invocation(s), {} model step(s){}.\n\n",
        findings.len(),
        invocations,
        steps,
        tokens,
    ));
    if footprint.and_then(|f| f.get("budget")).is_some() {
        s.push_str(&format!(
            "Request context peaked at {} tokens (working-set budget {}): \
             {} summarization(s), {} budget stop(s). System and tool schemas are \
             counted on top of the working set.\n\n",
            lantern_core::grouped(counter("peak_context")),
            lantern_core::grouped(counter("budget")),
            counter("summarizations"),
            counter("budget_stops"),
        ));
    }

    let goals = db.goals_for_flow(flow_id).unwrap_or_default();
    let assets = db.assets_for_flow(flow_id).unwrap_or_default();
    let traffic = db.traffic_for_flow(flow_id, 100).unwrap_or_default();
    if !goals.is_empty() {
        let proven = goals.iter().filter(|g| g.status == "proven").count();
        s.push_str(&format!(
            "{} of {} goal(s) proven; {} asset(s); {} captured exchange(s).\n\n",
            proven,
            goals.len(),
            assets.len(),
            traffic.len()
        ));
    }

    if !goals.is_empty() {
        s.push_str("## Goals\n\n");
        s.push_str("| # | Status | Goal | Proof |\n|---|---|---|---|\n");
        for g in &goals {
            s.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                g.id,
                g.status,
                g.text.replace('|', "/"),
                g.proof.as_deref().unwrap_or("-").replace('|', "/")
            ));
        }
        s.push('\n');
    }

    if !assets.is_empty() {
        s.push_str("## Assets\n\n");
        s.push_str("| ID | Kind | Value | Source |\n|---|---|---|---|\n");
        for a in &assets {
            s.push_str(&format!(
                "| {} | {} | `{}` | {} |\n",
                a.id,
                a.kind,
                a.value.replace('|', "/"),
                a.source
            ));
        }
        s.push('\n');
    }

    if !traffic.is_empty() {
        s.push_str("## Captured evidence\n\n");
        s.push_str("| ID | Method | URL | Status | Bytes | Response SHA-256 |\n|---|---|---|---|---|---|\n");
        for t in &traffic {
            s.push_str(&format!(
                "| {} | {} | `{}` | {} | {} | `{}` |\n",
                t.id,
                t.method,
                t.url.replace('|', "/"),
                t.status,
                t.response_bytes,
                if t.response_hash.is_empty() {
                    "-"
                } else {
                    &t.response_hash
                }
            ));
        }
        s.push('\n');
    }

    if findings.is_empty() {
        s.push_str("_No findings were recorded._\n\n");
    } else {
        s.push_str("## Findings\n\n");
        s.push_str("| # | Severity | Title | Asset | Confidence |\n|---|---|---|---|---|\n");
        for (i, f) in findings.iter().enumerate() {
            s.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                i + 1,
                f.severity,
                f.title.replace('|', "/"),
                f.asset.replace('|', "/"),
                f.confidence
                    .map(|c| format!("{c:.2}"))
                    .unwrap_or_else(|| "-".into()),
            ));
        }
        s.push('\n');

        for (i, f) in findings.iter().enumerate() {
            s.push_str(&format!("### {}. [{}] {}\n\n", i + 1, f.severity, f.title));
            s.push_str(&format!("- Asset: `{}`", f.asset));
            if let Some(p) = f.port {
                s.push_str(&format!(" ({}/{})", f.proto.as_deref().unwrap_or("tcp"), p));
            }
            s.push('\n');
            if !f.description.is_empty() {
                s.push_str(&format!("- Impact: {}\n", f.description));
            }
            if let Some(e) = &f.evidence {
                s.push_str(&format!("- Evidence: {}\n", e));
            }
            if let Some(r) = &f.remediation {
                s.push_str(&format!("- Remediation: {}\n", r));
            }
            if let Some(c) = f.confidence {
                s.push_str(&format!(
                    "- Confidence: {:.2}{}\n",
                    c,
                    f.judge
                        .as_deref()
                        .map(|j| format!(" (judged by {j})"))
                        .unwrap_or_default()
                ));
            }
            if let Some(retests) = retests.get(&f.id) {
                for (verdict, notes, ts) in retests {
                    s.push_str(&format!(
                        "- Retest {}: {} — {}\n",
                        timeutil::rfc3339(*ts),
                        verdict,
                        notes.replace('\n', " ")
                    ));
                }
            }
            let linked = evidence.get(&f.id).map(Vec::as_slice).unwrap_or(&[]);
            if linked.is_empty() {
                s.push_str("- Captured evidence: none (this finding cannot prove a goal)\n");
            } else {
                s.push_str("- Captured evidence:\n");
                for t in linked {
                    s.push_str(&format!(
                        "  - exchange {}: `{} {}` -> {} ({} bytes, response sha256 `{}`)\n",
                        t.id,
                        t.method,
                        t.url,
                        t.status,
                        t.response_bytes,
                        if t.response_hash.is_empty() {
                            "-"
                        } else {
                            &t.response_hash
                        }
                    ));
                }
            }
            s.push('\n');
        }
    }

    let nodes = db
        .nodes_for_flow(flow_id, None, None, 200)
        .unwrap_or_default();
    if !nodes.is_empty() {
        s.push_str("## Exploration graph\n\n");
        s.push_str("| Node | Kind | State | Summary |\n|---|---|---|---|\n");
        for n in nodes.iter().rev() {
            s.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                n.id,
                n.kind,
                n.state,
                n.title.replace('|', "/")
            ));
        }
        s.push('\n');
    }

    s.push_str("## Activity\n\n");
    if tasks.is_empty() {
        s.push_str("_No role tasks recorded._\n\n");
    } else {
        s.push_str("| Role | Status | Started |\n|---|---|---|\n");
        for t in &tasks {
            s.push_str(&format!(
                "| {} | {} | {} |\n",
                t.role,
                t.status,
                t.started_at
                    .map(timeutil::rfc3339)
                    .unwrap_or_else(|| "-".into())
            ));
        }
        s.push('\n');
    }

    s.push_str("## Commands executed\n\n");
    s.push_str(
        "Every host binary below ran with a cleared environment, a restricted PATH,\n\
         rlimits, a timeout and an output cap. There is no shell anywhere.\n\n",
    );
    if commands.is_empty() {
        s.push_str("_No host binaries were invoked._\n\n");
    } else {
        s.push_str("| Tool | Command | Resolved | Exit | Duration |\n|---|---|---|---|---|\n");
        for c in &commands {
            let mut line = String::new();
            line.push_str(&c.binary);
            for a in &c.args {
                line.push(' ');
                if a.len() > 40 {
                    line.push_str(&format!("{}…", &a[..40]));
                } else {
                    line.push_str(a);
                }
            }
            // DNS resolved immediately before this command ran, for a
            // hostname target — a divergence from what `--scope` declared
            // (DNS drift between scope time and execution time) is visible
            // here without digging through the trace file.
            let resolved = if c.resolved_ips.is_empty() {
                "-".to_string()
            } else {
                c.resolved_ips.join(", ")
            };
            s.push_str(&format!(
                "| {} | `{}` | {} | {} | {} ms |\n",
                c.tool,
                line.replace('|', "/"),
                resolved,
                c.exit_code
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "timeout".into()),
                c.duration_ms,
            ));
        }
        s.push('\n');
    }

    if !artifacts.is_empty() {
        s.push_str("## Artifacts\n\n");
        for a in &artifacts {
            s.push_str(&format!("- `{}` ({} bytes, {})\n", a.path, a.bytes, a.kind));
        }
        s.push('\n');
    }

    s.push_str("## Notable events\n\n");
    let notable: Vec<_> = events
        .iter()
        .filter(|e| e.level != "info")
        .take(50)
        .collect();
    if notable.is_empty() {
        s.push_str("_No warnings or errors._\n");
    } else {
        for e in notable {
            s.push_str(&format!(
                "- `{}` {} — {}\n",
                timeutil::rfc3339(e.ts),
                e.level,
                e.message
            ));
        }
    }

    s.push_str(
        "\n---\n_Generated by Lantern. Scope-bounded, allowlisted, audited. \
         This tool does not exploit services; it observes and reports._\n",
    );
    Ok(s)
}

/// Publish the report where an operator can find it without knowing the data
/// root: `~/lantern-reports/<target>/<timestamp>_<flow>.md`.
pub fn write(config: &Config, db: &Db, flow_id: &str) -> anyhow::Result<PathBuf> {
    let text = build(db, flow_id)?;
    let flow = db
        .get_flow(flow_id)?
        .ok_or_else(|| anyhow::anyhow!("flow {flow_id} vanished before its report was written"))?;
    let path = config
        .paths
        .report_path(&flow.target, flow.created_at, flow_id);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, text)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_core::config::Paths;
    use lantern_core::storage::models::NewFinding;

    fn fixture() -> (Config, Db, String) {
        let root = std::env::temp_dir().join(format!(
            "lantern-report-{}-{}",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("t")
                .replace("::", "_")
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::load().unwrap();
        config.paths = Paths::new(root.clone());
        config.paths.set_published_reports(root.join("published"));
        config.paths.ensure().unwrap();
        let db = Db::open(&config.paths.db()).unwrap();
        let flow = db
            .create_flow(
                "flw_test",
                "example.com",
                "example.com",
                &serde_json::json!({"offensive": false}),
            )
            .unwrap();
        (config, db, flow.id)
    }

    #[test]
    fn summary_quotes_the_counters_recorded_at_completion() {
        let (_c, db, flow_id) = fixture();
        db.set_flow_stats(&flow_id, 11, 15).unwrap();

        let text = build(&db, &flow_id).unwrap();
        assert!(
            text.contains("15 tool invocation(s), 11 model step(s)"),
            "{text}"
        );
    }

    #[test]
    fn summary_falls_back_to_the_rows_when_no_counters_were_recorded() {
        let (_c, db, flow_id) = fixture();
        let text = build(&db, &flow_id).unwrap();
        assert!(
            text.contains("0 tool invocation(s), 0 model step(s)"),
            "{text}"
        );
    }

    #[test]
    fn renders_flow_findings_and_commands() {
        let (_c, db, flow_id) = fixture();
        db.add_finding(
            &flow_id,
            &NewFinding {
                title: "Missing CSP".into(),
                severity: "medium".into(),
                asset: "example.com".into(),
                port: Some(443),
                proto: Some("tcp".into()),
                description: "No Content-Security-Policy header.".into(),
                evidence: Some("header absent on /".into()),
                remediation: Some("Add a CSP header.".into()),
                confidence: Some(0.7),
                judge: None,
            },
        )
        .unwrap();

        let text = build(&db, &flow_id).unwrap();
        assert!(text.contains("# Lantern assessment report"));
        assert!(text.contains("Missing CSP"));
        assert!(text.contains("No Content-Security-Policy"));
        assert!(text.contains("| 1 | medium |"), "findings table: {text}");
        assert!(text.contains("No host binaries were invoked."));
        assert!(text.contains("no shell anywhere"));
    }

    #[test]
    fn unknown_flow_is_an_error() {
        let (_c, db, _) = fixture();
        let err = build(&db, "flw_missing").unwrap_err();
        assert!(err.to_string().contains("no such flow"));
    }

    #[test]
    fn write_creates_the_file() {
        let (config, db, flow_id) = fixture();
        let path = write(&config, &db, &flow_id).unwrap();
        assert!(path.exists());
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.contains("example.com"));
    }
}
