use lantern_core::storage::models::{EventRow, Finding, Goal, Severity, TrafficEvidence};
use lantern_core::storage::Db;
use lantern_core::timeutil;
use std::collections::{HashMap, HashSet};
use std::path::Path;

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn posture(findings: &[Finding]) -> &'static str {
    match findings.iter().map(|f| f.severity).min_by_key(|s| s.rank()) {
        Some(Severity::Critical) => "CRITICAL",
        Some(Severity::High) => "HIGH",
        Some(Severity::Medium) => "MEDIUM",
        _ => "LOW",
    }
}

fn badge(posture: &str) -> String {
    let cls = posture.to_ascii_lowercase();
    format!("<span class=\"badge badge-{cls}\">{posture}</span>")
}

fn severity_chip(sev: Severity) -> String {
    let label = sev.as_str();
    format!(
        "<span class=\"chip chip-{label}\">{}</span>",
        label.to_uppercase()
    )
}

fn severity_color(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "#991b1b",
        Severity::High => "#c2410c",
        Severity::Medium => "#a16207",
        Severity::Low => "#3f6212",
        Severity::Info => "#475569",
    }
}

fn exec_summary(target: &str, findings: &[Finding], goals: &[Goal], exchanges: usize, offensive: bool) -> String {
    let mut counts = [0usize; 5];
    for f in findings {
        counts[f.severity.rank() as usize] += 1;
    }
    let names = ["critical", "high", "medium", "low", "informational"];
    let mut sentences: Vec<String> = Vec::new();
    if findings.is_empty() {
        sentences.push(format!(
            "The assessment of {} recorded 0 confirmed findings; absence of a finding is not proof of security.",
            esc(target)
        ));
    } else {
        let parts: Vec<String> = names
            .iter()
            .zip(counts.iter())
            .filter(|(_, c)| **c > 0)
            .map(|(n, c)| format!("{c} {n}"))
            .collect();
        sentences.push(format!(
            "The assessment of {} recorded {} confirmed finding{} ({}).",
            esc(target),
            findings.len(),
            if findings.len() == 1 { "" } else { "s" },
            parts.join(", ")
        ));
        let worst = &findings[0];
        let title = worst.title.replace('\n', " ");
        sentences.push(format!(
            "The most severe is {} \u{201c}{}\u{201d} on {}.",
            worst.severity,
            esc(&title),
            esc(&worst.asset)
        ));
        if counts[0] + counts[1] > 0 {
            sentences.push(format!(
                "One click from breach: while the {} finding \u{201c}{}\u{201d} on {} stands, an attacker needs no prior foothold.",
                worst.severity,
                esc(&title),
                esc(&worst.asset)
            ));
        }
    }
    sentences.push(format!(
        "Testing ran in {}.",
        if offensive {
            "offensive mode (active testing enabled)"
        } else {
            "observational mode (no active exploitation)"
        }
    ));
    if !goals.is_empty() {
        let proven = goals.iter().filter(|g| g.status == "proven").count();
        sentences.push(format!(
            "{} of {} goal{} proven.",
            proven,
            goals.len(),
            if goals.len() == 1 { "" } else { "s" }
        ));
    }
    if exchanges > 0 {
        sentences.push(format!(
            "{exchanges} captured exchange(s) back the conclusions in this report."
        ));
    }
    sentences.push(format!("Overall posture: {}.", posture(findings)));
    format!("<p>{}</p>", sentences.join(" "))
}

fn findings_table(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "<p class=\"muted\">No findings were recorded.</p>".into();
    }
    let mut s = String::from(
        "<table><thead><tr><th>#</th><th>Severity</th><th>Title</th><th>Asset</th><th>Confidence</th></tr></thead><tbody>",
    );
    for (i, f) in findings.iter().enumerate() {
        s.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
            i + 1,
            severity_chip(f.severity),
            esc(&f.title.replace('\n', " ")),
            esc(&f.asset),
            f.confidence
                .map(|c| format!("{c:.2}"))
                .unwrap_or_else(|| "-".into()),
        ));
    }
    s.push_str("</tbody></table>");
    s
}

fn finding_details(findings: &[Finding], linked: &HashMap<i64, Vec<TrafficEvidence>>) -> String {
    let mut s = String::new();
    for (i, f) in findings.iter().enumerate() {
        s.push_str(&format!(
            "<details class=\"finding\"><summary>{} {}. {} — <code>{}</code></summary><dl>",
            severity_chip(f.severity),
            i + 1,
            esc(&f.title.replace('\n', " ")),
            esc(&f.asset),
        ));
        s.push_str(&format!("<dt>Impact</dt><dd>{}</dd>", esc(&f.description)));
        if let Some(e) = &f.evidence {
            s.push_str(&format!("<dt>Evidence</dt><dd>{}</dd>", esc(e)));
        }
        if let Some(r) = &f.remediation {
            s.push_str(&format!("<dt>Remediation</dt><dd>{}</dd>", esc(r)));
        }
        if let Some(c) = f.confidence {
            s.push_str(&format!(
                "<dt>Confidence</dt><dd>{c:.2}{}</dd>",
                f.judge
                    .as_deref()
                    .map(|j| format!(" (judged by {})", esc(j)))
                    .unwrap_or_default()
            ));
        }
        match linked.get(&f.id) {
            Some(rows) if !rows.is_empty() => {
                s.push_str("<dt>Linked exchanges</dt><dd><ul>");
                for t in rows {
                    s.push_str(&format!(
                        "<li>exchange {}: {} {} -&gt; {} ({} bytes)</li>",
                        t.id, t.method, esc(&t.url), t.status, t.response_bytes
                    ));
                }
                s.push_str("</ul></dd>");
            }
            _ => s.push_str(
                "<dt>Linked exchanges</dt><dd class=\"muted\">none (this finding cannot prove a goal)</dd>",
            ),
        }
        s.push_str("</dl></details>");
    }
    s
}

struct Chain<'a> {
    host: String,
    items: Vec<&'a Finding>,
}

fn attack_chains(findings: &[Finding]) -> Vec<Chain<'_>> {
    if findings.len() < 2 {
        return Vec::new();
    }
    let mut by_host: HashMap<String, Vec<&Finding>> = HashMap::new();
    for f in findings {
        by_host
            .entry(crate::report::asset_host(&f.asset))
            .or_default()
            .push(f);
    }
    let mut chains: Vec<Chain> = by_host
        .into_iter()
        .filter(|(_, v)| v.len() >= 2)
        .map(|(host, items)| Chain { host, items })
        .collect();
    chains.sort_by(|a, b| a.host.cmp(&b.host));
    chains
}

fn attack_path_svg(chains: &[Chain<'_>]) -> String {
    let node_w: i64 = 190;
    let node_h: i64 = 56;
    let gap: i64 = 250;
    let row_h: i64 = 104;
    let margin: i64 = 20;
    let max_len = chains.iter().map(|c| c.items.len()).max().unwrap_or(1) as i64;
    let width = margin * 2 + (max_len - 1) * gap + node_w;
    let height = margin * 2 + chains.len() as i64 * row_h;
    let mut s = format!(
        "<svg class=\"attack-svg\" xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" width=\"{width}\" height=\"{height}\" role=\"img\" aria-label=\"attack path\">"
    );
    s.push_str(
        "<defs><marker id=\"arw\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto\"><path d=\"M0,0 L10,5 L0,10 z\" fill=\"#475569\"/></marker></defs>",
    );
    for (ci, chain) in chains.iter().enumerate() {
        let y = margin + ci as i64 * row_h;
        s.push_str(&format!(
            "<text x=\"{margin}\" y=\"{}\" class=\"svg-host\">{}</text>",
            y + 14,
            esc(&chain.host)
        ));
        let kinds: Vec<&str> = chain
            .items
            .iter()
            .map(|f| crate::report::attack_kind(&f.title, &f.description))
            .collect();
        for (i, f) in chain.items.iter().enumerate() {
            let x = margin + i as i64 * gap;
            s.push_str(&format!(
                "<rect x=\"{x}\" y=\"{}\" width=\"{node_w}\" height=\"{node_h}\" rx=\"8\" fill=\"{}\"/>",
                y + 24,
                severity_color(f.severity)
            ));
            s.push_str(&format!(
                "<text x=\"{}\" y=\"{}\" class=\"svg-sev\">{} · {}</text>",
                x + 10,
                y + 44,
                f.severity.to_string().to_uppercase(),
                esc(&lantern_core::text_clip(&f.asset, 24))
            ));
            s.push_str(&format!(
                "<text x=\"{}\" y=\"{}\" class=\"svg-title\">{}</text>",
                x + 10,
                y + 64,
                esc(&lantern_core::text_clip(&f.title.replace('\n', " "), 28))
            ));
        }
        let mut edges = 0usize;
        for i in 0..chain.items.len() {
            if !matches!(kinds[i], "disclosure" | "headers") {
                continue;
            }
            for j in 0..chain.items.len() {
                if i == j || edges >= 200 {
                    continue;
                }
                if let Some(reason) = crate::report::causal_edge_kind(kinds[i], kinds[j]) {
                    let x1 = margin + i as i64 * gap + node_w;
                    let x2 = margin + j as i64 * gap;
                    let ym = y + 24 + node_h / 2;
                    let mx = (x1 + x2) / 2;
                    let my = ym + if j > i { 20 } else { -20 };
                    s.push_str(&format!(
                        "<path class=\"svg-edge\" d=\"M{x1},{ym} Q{mx},{my} {x2},{ym}\" marker-end=\"url(#arw)\"><title>{}</title></path>",
                        esc(reason)
                    ));
                    edges += 1;
                }
            }
        }
    }
    s.push_str("</svg>");
    s
}

fn collect_limitations(goals: &[Goal], events: &[EventRow]) -> Vec<String> {
    let mut limitations: Vec<String> = Vec::new();
    for g in goals {
        if g.status == "abandoned" {
            let proof = g
                .proof
                .as_deref()
                .map(|p| lantern_core::text_clip(p, 80))
                .unwrap_or_else(|| "no proof recorded".into());
            limitations.push(format!("goal #{} blocked — retest required: {proof}", g.id));
        }
    }
    let mut seen = HashSet::new();
    for e in events {
        if crate::report::classify_event(&e.level, &e.message)
            == Some(crate::report::EventClass::Limitation)
        {
            let key = e.message.chars().take(120).collect::<String>();
            if seen.insert(key) {
                limitations.push(format!(
                    "`{}` {} — {}",
                    timeutil::rfc3339(e.ts),
                    e.level,
                    e.message
                ));
            }
        }
    }
    limitations
}

fn limitations_html(limitations: &[String]) -> String {
    if limitations.is_empty() {
        return "<p class=\"muted\">No blocked paths or connectivity failures were recorded.</p>".into();
    }
    let mut s = String::from("<ul>");
    for l in limitations.iter().take(30) {
        s.push_str(&format!("<li>{}</li>", esc(l)));
    }
    if limitations.len() > 30 {
        s.push_str(&format!(
            "<li class=\"muted\">…and {} more (see events)</li>",
            limitations.len() - 30
        ));
    }
    s.push_str("</ul>");
    s
}

fn evidence_table(traffic: &[TrafficEvidence]) -> String {
    if traffic.is_empty() {
        return "<p class=\"muted\">No exchanges were captured.</p>".into();
    }
    let mut s = String::from(
        "<table><thead><tr><th>ID</th><th>Method</th><th>URL</th><th>Status</th><th>Bytes</th><th>Response SHA-256</th></tr></thead><tbody>",
    );
    for t in traffic {
        s.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
            t.id,
            t.method,
            esc(&t.url),
            t.status,
            t.response_bytes,
            if t.response_hash.is_empty() {
                "-".to_string()
            } else {
                esc(&t.response_hash)
            }
        ));
    }
    s.push_str("</tbody></table>");
    s
}

pub fn build_html(db: &Db, flow_id: &str) -> anyhow::Result<String> {
    let flow = db
        .get_flow(flow_id)?
        .ok_or_else(|| anyhow::anyhow!("no such flow: {flow_id}"))?;
    let mut findings = db.findings_for_flow(flow_id)?;
    findings.sort_by_key(|f| {
        (
            f.severity.rank(),
            -f.confidence.unwrap_or(0.0) as i64,
        )
    });
    let goals = db.goals_for_flow(flow_id).unwrap_or_default();
    let traffic = db.traffic_for_flow(flow_id, 100).unwrap_or_default();
    let events = db.events_for_flow(flow_id).unwrap_or_default();
    let mut linked: HashMap<i64, Vec<TrafficEvidence>> = HashMap::new();
    for (finding_id, row) in db.traffic_for_flow_findings(flow_id).unwrap_or_default() {
        linked.entry(finding_id).or_default().push(row);
    }

    let offensive = flow
        .options
        .get("offensive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let canary = flow
        .options
        .get("canary_configured")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mode = if offensive {
        "offensive (active testing enabled)"
    } else {
        "observational (no active exploitation)"
    };
    let canary_text = if canary {
        "configured — data-access proof uses the operator marker only"
    } else {
        "not configured — object/database access cannot be proven"
    };

    let chains = attack_chains(&findings);
    let limitations = collect_limitations(&goals, &events);
    let svg = if chains.is_empty() {
        "<p class=\"muted\">No host accumulated enough findings to form a causal chain.</p>".to_string()
    } else {
        attack_path_svg(&chains)
    };

    let mut s = String::new();
    s.push_str("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    s.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    s.push_str(&format!(
        "<title>Lantern executive report — {}</title>\n",
        esc(&flow.target)
    ));
    s.push_str("<style>\n");
    s.push_str(
        ":root { --ink:#0f172a; --muted:#64748b; --line:#e2e8f0; --card:#ffffff }\n\
         * { box-sizing:border-box }\n\
         body { margin:0; background:#f1f5f9; color:var(--ink); font:15px/1.55 -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif }\n\
         .banner { background:#0f172a; color:#e2e8f0; text-align:center; font-size:12px; letter-spacing:.14em; text-transform:uppercase; padding:8px 16px }\n\
         main { max-width:940px; margin:0 auto; padding:24px 24px 48px }\n\
         h1 { font-size:30px; margin:8px 0 2px }\n\
         h2 { font-size:20px; margin:32px 0 10px; border-bottom:1px solid var(--line); padding-bottom:6px }\n\
         h3 { font-size:16px; margin:20px 0 8px }\n\
         .cover-target { font-size:17px; color:var(--muted); margin:0 0 14px }\n\
         .meta { display:grid; grid-template-columns:repeat(auto-fit, minmax(210px, 1fr)); gap:6px 24px; margin:0 }\n\
         .meta div { border-left:3px solid var(--line); padding-left:10px }\n\
         .meta dt { font-size:11px; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); margin:0 }\n\
         .meta dd { margin:0; font-weight:600; overflow-wrap:anywhere }\n\
         .badge { display:inline-block; color:#fff; border-radius:999px; padding:4px 14px; font-size:13px; font-weight:700; letter-spacing:.06em; margin:14px 0 4px }\n\
         .badge-critical { background:#991b1b }\n\
         .badge-high { background:#c2410c }\n\
         .badge-medium { background:#a16207 }\n\
         .badge-low { background:#3f6212 }\n\
         .card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:16px 20px }\n\
         .chip { display:inline-block; color:#fff; border-radius:4px; padding:1px 8px; font-size:12px; font-weight:700 }\n\
         .chip-critical { background:#991b1b }\n\
         .chip-high { background:#c2410c }\n\
         .chip-medium { background:#a16207 }\n\
         .chip-low { background:#3f6212 }\n\
         .chip-info { background:#475569 }\n\
         table { width:100%; border-collapse:collapse; background:var(--card); font-size:14px }\n\
         th, td { border:1px solid var(--line); padding:6px 10px; text-align:left; vertical-align:top }\n\
         th { background:#f8fafc; font-size:12px; text-transform:uppercase; letter-spacing:.06em }\n\
         details.finding { background:var(--card); border:1px solid var(--line); border-radius:8px; margin:8px 0; padding:8px 14px }\n\
         details.finding summary { cursor:pointer; font-weight:600 }\n\
         details.finding dl { margin:10px 0 4px }\n\
         details.finding dt { font-size:12px; text-transform:uppercase; color:var(--muted); margin-top:8px }\n\
         details.finding dd { margin:2px 0 0 }\n\
         .muted { color:var(--muted); font-style:italic }\n\
         .note { font-size:13px; color:var(--muted) }\n\
         .attack-svg { width:100%; height:auto; background:var(--card); border:1px solid var(--line); border-radius:10px }\n\
         .svg-host { font-size:13px; font-weight:700; fill:#0f172a }\n\
         .svg-sev { font-size:10px; fill:#f8fafc; font-weight:700; letter-spacing:.05em }\n\
         .svg-title { font-size:11px; fill:#f8fafc }\n\
         .svg-edge { fill:none; stroke:#475569; stroke-width:1.6 }\n\
         code { background:#f1f5f9; border-radius:4px; padding:0 4px; font-size:13px; overflow-wrap:anywhere }\n\
         footer { margin-top:40px }\n\
         @media print {\n\
           body { background:#fff }\n\
           main { max-width:none; padding:0 12mm }\n\
           .badge, .chip, .banner { print-color-adjust:exact; -webkit-print-color-adjust:exact }\n\
           details.finding { break-inside:avoid }\n\
           table { font-size:11px }\n\
         }\n",
    );
    s.push_str("</style>\n</head>\n<body>\n");
    s.push_str(&format!(
        "<div class=\"banner\">Confidential — authorized engagement ERO-{}</div>\n<main>\n",
        esc(flow_id)
    ));
    s.push_str("<header>\n<h1>Lantern executive report</h1>\n");
    s.push_str(&format!(
        "<p class=\"cover-target\">{}</p>\n",
        esc(&flow.target)
    ));
    s.push_str("<dl class=\"meta\">\n");
    for (label, value) in [
        ("Target", flow.target.clone()),
        ("Scope", flow.scope.clone()),
        ("Status", flow.status.to_string()),
        ("Mode", mode.to_string()),
        ("Canary", canary_text.to_string()),
        ("Started", timeutil::rfc3339(flow.created_at)),
        ("Generated", timeutil::rfc3339_now()),
    ] {
        s.push_str(&format!(
            "<div><dt>{label}</dt><dd>{}</dd></div>\n",
            esc(&value)
        ));
    }
    s.push_str("</dl>\n");
    s.push_str(&format!("{}\n</header>\n", badge(posture(&findings))));

    s.push_str("<section><h2>Executive summary</h2>\n<div class=\"card\">\n");
    s.push_str(&exec_summary(
        &flow.target,
        &findings,
        &goals,
        traffic.len(),
        offensive,
    ));
    s.push_str("\n</div></section>\n");

    s.push_str("<section><h2>Findings</h2>\n");
    s.push_str(&findings_table(&findings));
    s.push('\n');
    s.push_str(&finding_details(&findings, &linked));
    s.push_str("\n</section>\n");

    s.push_str("<section><h2>Attack path</h2>\n");
    s.push_str(
        "<p class=\"note\">Edges are deterministic causal rules over the finding text, not a claim that exploitation was executed.</p>\n",
    );
    s.push_str(&svg);
    s.push_str("\n</section>\n");

    s.push_str("<footer>\n<h2>Scope &amp; methodology</h2>\n");
    s.push_str(&format!(
        "<p>Scope: <code>{}</code>. Mode: {mode}. Canary: {canary_text}.</p>\n",
        esc(&flow.scope)
    ));
    s.push_str(
        "<p>Every host binary ran with a cleared environment, a restricted PATH, rlimits, a timeout and an output cap. There is no shell anywhere. This tool does not exploit services; it observes and reports.</p>\n",
    );
    s.push_str("<h3>Limitations</h3>\n");
    s.push_str(
        "<p class=\"note\">These are limits of the assessment, not findings. A blocked path means the result is unverified; it must not be read as &quot;secure&quot;.</p>\n",
    );
    s.push_str(&limitations_html(&limitations));
    s.push_str("\n</footer>\n");

    s.push_str("<section><h2>Appendix — captured exchanges</h2>\n");
    s.push_str(&evidence_table(&traffic));
    s.push_str("\n</section>\n");

    s.push_str("</main>\n</body>\n</html>\n");
    Ok(s)
}

pub fn write_html(db: &Db, flow_id: &str, path: &Path) -> anyhow::Result<()> {
    let html = build_html(db, flow_id)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, html)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_core::storage::models::{Finding, NewFinding};

    fn fixture() -> (Db, String) {
        let root = std::env::temp_dir().join(format!(
            "lantern-report-html-{}-{}",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("t")
                .replace("::", "_")
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let db = Db::open(&root.join("test.db")).unwrap();
        let flow = db
            .create_flow(
                "flw_html",
                "example.com",
                "example.com",
                &serde_json::json!({}),
            )
            .unwrap();
        (db, flow.id)
    }

    fn finding(sev: Severity, title: &str, desc: &str) -> Finding {
        Finding {
            id: 0,
            flow_id: "flw".into(),
            ts: 0,
            title: title.into(),
            severity: sev,
            asset: "example.com".into(),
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

    fn push(db: &Db, flow_id: &str, sev: Severity, title: &str, desc: &str) {
        db.add_finding(
            flow_id,
            &NewFinding {
                title: title.into(),
                severity: sev,
                asset: "example.com".into(),
                port: None,
                proto: None,
                description: desc.into(),
                evidence: None,
                remediation: None,
                confidence: None,
                judge: None,
            },
        )
        .unwrap();
    }

    fn count_tag(html: &str, open: bool, tag: &str) -> usize {
        let needle = if open {
            format!("<{tag}")
        } else {
            format!("</{tag}>")
        };
        let mut n = 0;
        let mut from = 0;
        while let Some(rel) = html[from..].find(&needle) {
            let at = from + rel;
            if open {
                let after = html[at + needle.len()..].chars().next();
                if matches!(after, Some('>') | Some(' ') | Some('/')) {
                    n += 1;
                }
            } else {
                n += 1;
            }
            from = at + 1;
        }
        n
    }

    #[test]
    fn finding_titles_with_markup_are_escaped() {
        let (db, flow_id) = fixture();
        push(
            &db,
            &flow_id,
            Severity::High,
            "<script>alert(1)</script>",
            "an authentication surface",
        );
        let html = build_html(&db, &flow_id).unwrap();
        assert!(html.contains("&lt;script&gt;"), "{html}");
        assert!(!html.contains("<script>"), "{html}");
    }

    #[test]
    fn posture_badge_follows_the_worst_finding() {
        assert_eq!(posture(&[]), "LOW");
        let mut fs = vec![
            finding(Severity::Low, "a", "x"),
            finding(Severity::Medium, "b", "x"),
            finding(Severity::High, "c", "x"),
        ];
        assert_eq!(posture(&fs), "HIGH");
        fs.push(finding(Severity::Critical, "d", "x"));
        assert_eq!(posture(&fs), "CRITICAL");
        assert_eq!(posture(&[finding(Severity::Medium, "b", "x")]), "MEDIUM");
        assert_eq!(
            posture(&[finding(Severity::Info, "a", "x")]),
            "LOW"
        );
    }

    #[test]
    fn svg_builder_renders_a_two_edge_chain() {
        let d = finding(
            Severity::Medium,
            "Django DEBUG page",
            "leaks database name safari_survey_db_v1",
        );
        let a = finding(Severity::Medium, "Admin login exposed", "dashboard reachable");
        let p = finding(Severity::Medium, "PostgreSQL exposed", "port 5432 reachable");
        let chain = Chain {
            host: "example.com".into(),
            items: vec![&d, &a, &p],
        };
        let svg = attack_path_svg(&[chain]);
        assert!(svg.starts_with("<svg"), "{svg}");
        assert!(svg.ends_with("</svg>"), "{svg}");
        assert_eq!(
            svg.matches("<path class=\"svg-edge\"").count(),
            2,
            "{svg}"
        );
        let paths: Vec<&str> = svg
            .split("<path class=\"svg-edge\"")
            .skip(1)
            .map(|rest| rest.split("</path>").next().unwrap_or(""))
            .collect();
        for seg in paths {
            assert!(seg.contains("d=\"M") && seg.contains("Q"), "{seg}");
        }
    }

    #[test]
    fn full_render_is_well_formed_html() {
        let (db, flow_id) = fixture();
        push(
            &db,
            &flow_id,
            Severity::High,
            "Admin panel reachable",
            "an authentication surface an attacker can target",
        );
        push(
            &db,
            &flow_id,
            Severity::Medium,
            "Django DEBUG page",
            "leaks database name",
        );
        push(&db, &flow_id, Severity::Low, "DMARC sp=none", "spoofing possible");
        let goal = db.add_goal(&flow_id, "prove data access", 5).unwrap();
        db.set_goal_status(goal.id, "abandoned", None).unwrap();
        let html = build_html(&db, &flow_id).unwrap();
        assert!(html.contains("badge-high"));
        assert!(html.contains("One click from breach"));
        for tag in [
            "html", "head", "body", "style", "main", "header", "footer", "section", "div", "dl",
            "table", "thead", "tbody", "tr", "th", "td", "details", "summary", "ul", "li", "h1",
            "h2", "h3", "p", "code", "svg",
        ] {
            assert_eq!(
                count_tag(&html, true, tag),
                count_tag(&html, false, tag),
                "unbalanced <{tag}>: {html}"
            );
        }
    }
}
