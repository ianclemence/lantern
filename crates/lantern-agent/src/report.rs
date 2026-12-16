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

/// How a non-info event is presented. A dead host or a blocked path is a
/// limitation of the assessment, not an engine problem; mixing the two made
/// real findings unreadable (NMB C).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventClass {
    Limitation,
    EngineWarning,
}

/// Classify a warning/error event. Connectivity and environment failures are
/// limitations; tool, provider, and internal failures are engine warnings.
pub fn classify_event(level: &str, message: &str) -> Option<EventClass> {
    if level == "info" {
        return None;
    }
    let m = message.to_ascii_lowercase();
    const LIMITATION: &[&str] = &[
        "error sending request",
        "timed out",
        "timeout",
        "connection refused",
        "connection reset",
        "connection closed",
        "could not resolve",
        "dns",
        "no route",
        "network is unreachable",
        "certificate",
        "tls",
        "handshake",
        "host seems down",
        "no protocols available",
        "resolver",
        "no dig",
        "no host",
        "smtp block",
        "isp smtp",
    ];
    if LIMITATION.iter().any(|p| m.contains(p)) {
        return Some(EventClass::Limitation);
    }
    const ENGINE: &[&str] = &[
        "not installed",
        "missing",
        "unknown tool",
        "provider",
        "api key",
        "panicked",
        "internal error",
        "exit code",
        "exit some(",
        "failed to run",
    ];
    if ENGINE.iter().any(|p| m.contains(p)) {
        return Some(EventClass::EngineWarning);
    }
    // Unknown non-info events stay visible as engine warnings rather than
    // being silently dropped.
    Some(EventClass::EngineWarning)
}

fn display_goal_status(status: &str) -> &str {
    match status {
        "abandoned" => "blocked — retest required",
        other => other,
    }
}

/// Did this capture reach an application, or only a TLS/edge error page?
/// A plaintext request to port 443 returns a 362-byte Apache mod_ssl 400:
/// counting that as "the app answered" is the exact false comfort the NMB
/// report warned about.
fn is_app_layer_exchange(t: &TrafficEvidence) -> bool {
    if t.method == "TLS" || t.method == "PROTO" || t.status <= 0 {
        return false;
    }
    if t.status == 400 && t.response_bytes < 1_000 {
        return false;
    }
    true
}

/// Causal class of a finding, used only to draw deterministic edges.
fn attack_kind(title: &str, description: &str) -> &'static str {
    let t = format!("{title} {description}").to_ascii_lowercase();
    if t.contains("debug")
        || t.contains("stack trace")
        || t.contains("disallowedhost")
        || t.contains("source map")
        || t.contains("directory listing")
        || t.contains("information disclosure")
        || t.contains("verbose")
    {
        "disclosure"
    } else if t.contains("postgres")
        || t.contains("mysql")
        || t.contains("database")
        || t.contains(":5432")
        || t.contains(":3306")
    {
        "database"
    } else if t.contains("admin")
        || t.contains("login")
        || t.contains("authentication")
        || t.contains("dashboard")
    {
        "auth"
    } else if t.contains("header")
        || t.contains("cookie")
        || t.contains("csp")
        || t.contains("hsts")
        || t.contains("samesite")
    {
        "headers"
    } else if t.contains("dmarc") || t.contains("spoof") {
        "spoofing"
    } else if t.contains("chain") || t.contains("certificate") {
        "tls"
    } else {
        "other"
    }
}

fn attack_impact(title: &str, description: &str) -> &'static str {
    attack_impact_kind(attack_kind(title, description))
}

fn attack_impact_kind(kind: &str) -> &'static str {
    match kind {
        "disclosure" => {
            "reveals versions, paths, configuration, or data names that shorten the next step"
        }
        "database" => {
            "a directly reachable data service; access depends on credentials or a separate flaw"
        }
        "auth" => "an authentication surface an attacker can target or enumerate",
        "headers" => "raises the impact of content injection or session theft",
        "spoofing" => "enables mail/domain impersonation",
        "tls" => "strict clients fail or cannot authenticate the endpoint",
        _ => "context-dependent; see the finding evidence",
    }
}

/// A deterministic edge: only a disclosure or a header gap can lead to a
/// more privileged surface on the same host. No edge is drawn between peer
/// findings, which would imply an exploit chain that was not tested.
fn causal_edge(
    a: &lantern_core::storage::models::Finding,
    b: &lantern_core::storage::models::Finding,
) -> Option<&'static str> {
    causal_edge_kind(
        attack_kind(&a.title, &a.description),
        attack_kind(&b.title, &b.description),
    )
}

fn causal_edge_kind(ak: &str, bk: &str) -> Option<&'static str> {
    match (ak, bk) {
        ("disclosure", "database") => {
            Some("the disclosure names a database/configuration surface that is separately exposed")
        }
        ("disclosure", "auth") => {
            Some("disclosed paths/versions make the authentication surface easier to target")
        }
        ("headers", "auth") => {
            Some("missing session hardening increases the impact of an authentication weakness")
        }
        ("headers", "disclosure") => {
            Some("missing headers increase the impact of injected content on the disclosure page")
        }
        _ => None,
    }
}

/// Host part of an asset (`http://h:8001/` -> `h`), used to group findings
/// that an attacker reaches from the same asset.
fn asset_host(asset: &str) -> String {
    let after = asset.split("://").nth(1).unwrap_or(asset);
    let authority = after.split('/').next().unwrap_or(after);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_ascii_lowercase();
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) => {
            h.to_ascii_lowercase()
        }
        _ => authority.trim_end_matches('.').to_ascii_lowercase(),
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
    let offensive = flow
        .options
        .get("offensive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    s.push_str(&format!(
        "- Mode: {}\n",
        if offensive {
            "offensive (active testing enabled)"
        } else {
            "observational (no active exploitation)"
        }
    ));
    let canary = flow
        .options
        .get("canary_configured")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    s.push_str(&format!(
        "- Canary: {}\n",
        if canary {
            "configured — data-access proof uses the operator marker only"
        } else {
            "not configured — object/database access cannot be proven"
        }
    ));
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

    let traffic = db.traffic_for_flow(flow_id, 100).unwrap_or_default();
    s.push_str("## Summary\n\n");
    let app_exchanges = traffic.iter().filter(|t| is_app_layer_exchange(t)).count();
    if findings.is_empty() {
        if app_exchanges == 0 {
            s.push_str(
                "**Surface not reached — 0 confirmed findings (not a security verdict).** \
                 No application-layer response was captured, so absent findings mean the \
                 assessment could not test the surface, not that the target is secure.\n\n",
            );
        } else {
            s.push_str(
                "**0 confirmed findings.** The surface was reached; absence of a finding \
                 is not proof of security, and blocked or untested goals are listed below.\n\n",
            );
        }
    }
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
        "{} {}, {} tool invocation(s), {} model step(s){}.\n\n",
        findings.len(),
        if findings.is_empty() {
            "confirmed finding(s)"
        } else {
            "finding(s)"
        },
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
        for g in &goals {
            s.push_str(&format!(
                "### Goal {} — {}\n\n**Status:** {}  \n**Goal:** {}\n",
                g.id,
                display_goal_status(&g.status),
                display_goal_status(&g.status),
                g.text.replace('|', "/")
            ));
            match g.proof.as_deref().map(str::trim) {
                Some(proof) if !proof.is_empty() => {
                    s.push_str(&format!("\n{proof}\n"));
                }
                _ => s.push_str("\n_No proof recorded._\n"),
            }
            s.push('\n');
        }
    }

    if !assets.is_empty() {
        s.push_str("## Assets\n\n");
        // Grouped by kind with the noisy URL class capped: a full asset
        // dump buries hosts/endpoints/technologies under probed URLs
        // (including 404 probes) and makes the report unreadable.
        const KIND_ORDER: &[&str] = &["host", "endpoint", "technology", "url"];
        let mut kinds: Vec<&str> = KIND_ORDER
            .iter()
            .copied()
            .filter(|k| assets.iter().any(|a| a.kind == *k))
            .collect();
        for a in &assets {
            if !kinds.contains(&a.kind.as_str()) {
                kinds.push(a.kind.as_str());
            }
        }
        for kind in kinds {
            let mut mine: Vec<_> = assets.iter().filter(|a| a.kind == kind).collect();
            mine.sort_by_key(|a| a.id);
            mine.dedup_by(|a, b| a.value == b.value);
            let cap = if kind == "url" { 25 } else { usize::MAX };
            s.push_str(&format!("### {} ({})\n\n", kind, mine.len()));
            s.push_str("| ID | Value | Source |\n|---|---|---|\n");
            for a in mine.iter().take(cap) {
                s.push_str(&format!(
                    "| {} | `{}` | {} |\n",
                    a.id,
                    a.value.replace('|', "/"),
                    a.source
                ));
            }
            if mine.len() > cap {
                s.push_str(&format!(
                    "| … | *{} more not shown* | |\n",
                    mine.len() - cap
                ));
            }
            s.push('\n');
        }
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

    // Causal graph over findings that share a host. Edges are deterministic
    // rules, not an invented exploit narrative; each edge names the disclosed
    // surface that makes the next finding reachable.
    if findings.len() >= 2 {
        let mut by_host: HashMap<String, Vec<&lantern_core::storage::models::Finding>> =
            HashMap::new();
        for f in &findings {
            by_host.entry(asset_host(&f.asset)).or_default().push(f);
        }
        let chains: Vec<(&String, &Vec<&lantern_core::storage::models::Finding>)> =
            by_host.iter().filter(|(_, v)| v.len() >= 2).collect();
        if !chains.is_empty() {
            s.push_str("## Attack path\n\n");
            s.push_str(
                "Edges are deterministic causal rules over the finding text, not a \
                 claim that exploitation was executed.\n\n",
            );
            for (host, items) in chains {
                s.push_str(&format!("**{host}**\n\n"));
                // Classify once. The old code re-lowercased both findings for
                // every ordered pair; with 1,000 findings on one host that was
                // a million string allocations and made report::build 2.5 s.
                let kinds: Vec<&str> = items
                    .iter()
                    .map(|f| attack_kind(&f.title, &f.description))
                    .collect();
                for (i, f) in items.iter().enumerate() {
                    s.push_str(&format!(
                        "- [{}] {} (`{}`)\n  - impact: {}\n",
                        f.severity,
                        f.title.replace('\n', " "),
                        f.asset,
                        attack_impact_kind(kinds[i])
                    ));
                }
                let mut edges = 0usize;
                for i in 0..items.len() {
                    if !matches!(kinds[i], "disclosure" | "headers") {
                        continue;
                    }
                    for j in 0..items.len() {
                        if i == j || edges >= 200 {
                            continue;
                        }
                        if let Some(reason) = causal_edge_kind(kinds[i], kinds[j]) {
                            s.push_str(&format!(
                                "  → `{}` → `{}`: {reason}\n",
                                items[i].title.replace('\n', " "),
                                items[j].title.replace('\n', " ")
                            ));
                            edges += 1;
                        }
                    }
                }
                s.push('\n');
            }
        }
    }

    // What was actually ruled out is as important as what was found: it keeps
    // a reader from treating an untested path as clean.
    let facts = db
        .nodes_for_flow(flow_id, Some("fact"), Some("confirmed"), 200)
        .unwrap_or_default();
    let mut ruled_out = Vec::new();
    let mut unverified = Vec::new();
    for f in &facts {
        let t = f.title.to_ascii_lowercase();
        if t.contains("limitation")
            || t.contains("unconfirmed")
            || t.contains("could not")
            || t.contains("not tested")
            || t.contains("undetermined")
            || t.contains("unanswered")
        {
            unverified.push(f.title.clone());
        } else if t.starts_with("no ")
            || t.contains("not found")
            || t.contains("absent")
            || t.contains("not injectable")
            || t.contains("not vulnerable")
            || t.contains("does not exist")
        {
            ruled_out.push(f.title.clone());
        }
    }
    if !ruled_out.is_empty() || !unverified.is_empty() {
        s.push_str("## What was ruled out\n\n");
        if ruled_out.is_empty() {
            s.push_str(
                "_No check produced a negative result that can be stated as ruled out._\n\n",
            );
        } else {
            for r in ruled_out.iter().take(30) {
                s.push_str(&format!("- {r}\n"));
            }
            s.push('\n');
        }
        if !unverified.is_empty() {
            s.push_str("### Unverified / needs retest\n\n");
            for u in unverified.iter().take(30) {
                s.push_str(&format!("- {u}\n"));
            }
            s.push('\n');
        }
    }

    // Limitations first: a blocked transport or unreachable host gates most of
    // the engagement and must not be buried under tool noise.
    let mut limitations: Vec<String> = Vec::new();
    for g in &goals {
        if g.status == "abandoned" {
            let proof = g
                .proof
                .as_deref()
                .map(|p| lantern_core::text_clip(p, 80))
                .unwrap_or_else(|| "no proof recorded".into());
            limitations.push(format!("goal #{} blocked — retest required: {proof}", g.id));
        }
    }
    let mut seen_limits = std::collections::HashSet::new();
    for e in &events {
        if classify_event(&e.level, &e.message) == Some(EventClass::Limitation) {
            let key = e.message.chars().take(120).collect::<String>();
            if seen_limits.insert(key) {
                limitations.push(format!(
                    "`{}` {} — {}",
                    timeutil::rfc3339(e.ts),
                    e.level,
                    e.message
                ));
            }
        }
    }
    s.push_str("## Limitations\n\n");
    if limitations.is_empty() {
        s.push_str("_No blocked paths or connectivity failures were recorded._\n\n");
    } else {
        s.push_str(
            "These are limits of the assessment, not findings. A blocked path means the \
             result is unverified; it must not be read as \"secure\".\n\n",
        );
        for l in limitations.iter().take(30) {
            s.push_str(&format!("- {l}\n"));
        }
        if limitations.len() > 30 {
            s.push_str(&format!(
                "- …and {} more (see events)\n",
                limitations.len() - 30
            ));
        }
        s.push('\n');
    }

    s.push_str("## Engine warnings\n\n");
    let engine: Vec<_> = events
        .iter()
        .filter(|e| classify_event(&e.level, &e.message) == Some(EventClass::EngineWarning))
        .take(50)
        .collect();
    if engine.is_empty() {
        s.push_str("_No tool, provider, or internal warnings._\n");
    } else {
        for e in engine {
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
    fn asset_host_groups_ports_and_paths() {
        assert_eq!(asset_host("http://jxr:8001/"), "jxr");
        assert_eq!(asset_host("jxr:5432"), "jxr");
        assert_eq!(asset_host("https://[::1]:443/x"), "::1");
        assert_eq!(asset_host("Example.COM."), "example.com");
    }

    fn f(sev: &str, title: &str, desc: &str) -> lantern_core::storage::models::Finding {
        lantern_core::storage::models::Finding {
            id: 0,
            flow_id: "flw".into(),
            ts: 0,
            title: title.into(),
            severity: sev.into(),
            asset: "host".into(),
            port: None,
            proto: None,
            description: desc.into(),
            evidence: None,
            remediation: None,
            confidence: None,
            judge: None,
            status: "open".into(),
        }
    }

    #[test]
    fn causal_graph_links_a_disclosure_to_the_database_it_names() {
        let debug = f(
            "medium",
            "Django DEBUG page",
            "leaks database name safari_survey_db_v1",
        );
        let db = f("medium", "PostgreSQL exposed", "port 5432 reachable");
        assert_eq!(attack_kind(&debug.title, &debug.description), "disclosure");
        assert_eq!(attack_kind(&db.title, &db.description), "database");
        assert!(causal_edge(&debug, &db).is_some());
        assert!(causal_edge(&db, &debug).is_none(), "no reverse edge");
    }

    #[test]
    fn causal_graph_does_not_invent_edges_between_peers() {
        let a = f("medium", "PostgreSQL exposed", "port 5432");
        let b = f("low", "DMARC sp=none", "spoofing possible");
        assert!(causal_edge(&a, &b).is_none());
        assert!(causal_edge(&b, &a).is_none());
    }

    #[test]
    fn a_mod_ssl_400_is_not_the_application_layer() {
        let mut t = TrafficEvidence {
            id: 1,
            flow_id: "flw".into(),
            node_id: None,
            source: "http_probe".into(),
            method: "GET".into(),
            url: "http://www.example.com:443/".into(),
            request_headers: serde_json::json!({}),
            request_body: String::new(),
            status: 400,
            response_headers: serde_json::json!({}),
            response_body: String::new(),
            content_type: "text/html".into(),
            request_hash: String::new(),
            response_hash: String::new(),
            request_bytes: 0,
            response_bytes: 362,
            truncated: false,
            created_at: 0,
        };
        assert!(!is_app_layer_exchange(&t));
        t.response_bytes = 61_000; // a real Django debug page
        assert!(is_app_layer_exchange(&t));
        t.status = 200;
        t.response_bytes = 100;
        assert!(is_app_layer_exchange(&t));
        t.method = "TLS".into();
        assert!(!is_app_layer_exchange(&t));
    }

    #[test]
    fn classifies_limitations_separately_from_engine_warnings() {
        assert_eq!(
            classify_event(
                "warn",
                "http_request: request to https://x/ failed: error sending request"
            ),
            Some(EventClass::Limitation)
        );
        assert_eq!(
            classify_event("warn", "connect to host:5432 timed out"),
            Some(EventClass::Limitation)
        );
        assert_eq!(
            classify_event(
                "warn",
                "testssl.sh aborted: no dig/host/drill/nslookup present"
            ),
            Some(EventClass::Limitation)
        );
        assert_eq!(
            classify_event("error", "provider api key missing"),
            Some(EventClass::EngineWarning)
        );
        assert_eq!(classify_event("info", "anything"), None);
        assert_eq!(
            display_goal_status("abandoned"),
            "blocked — retest required"
        );
    }

    #[test]
    fn zero_findings_without_http_is_not_a_security_verdict() {
        let (config, db, flow_id) = fixture();
        let text = build(&db, &flow_id).unwrap();
        assert!(text.contains("Surface not reached"), "{text}");
        assert!(text.contains("not a security verdict"));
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
