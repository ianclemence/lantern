//! `lantern flows`, `report`, `tools` and `gc`.

use lantern_core::config::Config;
use lantern_core::retention;
use lantern_core::storage::Db;
use lantern_core::timeutil;
use lantern_tools::registry::Registry;
use std::path::PathBuf;

pub fn flows(config: &Config, limit: i64) -> anyhow::Result<()> {
    let db = Db::open(&config.paths.db())?;
    let flows = db.list_flows(limit)?;
    if flows.is_empty() {
        println!(
            "no flows recorded yet (data root: {})",
            config.paths.root.display()
        );
        return Ok(());
    }
    println!(
        "{:<46} {:<10} {:<28} {:<21} SCOPE",
        "FLOW", "STATUS", "TARGET", "CREATED"
    );
    for f in flows {
        println!(
            "{:<46} {:<10} {:<28} {:<21} {}",
            f.id,
            f.status,
            clip(&f.target, 28),
            timeutil::rfc3339(f.created_at),
            clip(&f.scope, 60)
        );
    }
    Ok(())
}

/// Remove a flow and everything it owns: every database row across every
/// table (`Db::delete_flow`, one transaction), the flow's own artifact
/// files, its per-flow working directory, and its rendered report. Asks for
/// `yes` to actually happen unless the caller already confirmed - this is
/// the one command in this CLI that destroys data with no retention window
/// behind it (`gc` ages things out on a schedule the operator already set;
/// this is immediate, and the point of giving it a name of its own, `rm`
/// aside, is that it should never be the thing a tab-completion accident
/// runs).
///
/// Returns the result message rather than printing it: `chat` is a managed
/// inline-viewport TUI, and a raw `println!` from here mid-session would
/// land outside that viewport's own redraw and corrupt the display until
/// the next full redraw happened to paper over it. The CLI entry point
/// prints the string itself; `chat` hands it to `say()`.
pub fn delete_flow(config: &Config, flow_id: &str, yes: bool) -> anyhow::Result<String> {
    let db = Db::open(&config.paths.db())?;
    let Some(flow) = db.get_flow(flow_id)? else {
        anyhow::bail!("no such flow: {flow_id}");
    };
    if !yes {
        anyhow::bail!(
            "this permanently deletes flow {flow_id} ({}, {} finding(s) if any) and every \
             command, event, artifact and report it owns - confirm with `yes` to proceed",
            clip(&flow.target, 60),
            db.findings_for_flow(flow_id).map(|f| f.len()).unwrap_or(0)
        );
    }

    let summary = db
        .delete_flow(flow_id)?
        .ok_or_else(|| anyhow::anyhow!("flow {flow_id} vanished mid-delete"))?;

    let mut files_removed = 0usize;
    for a in &summary.artifacts {
        if std::fs::remove_file(&a.path).is_ok() {
            files_removed += 1;
        }
    }
    let artifact_dir = config.paths.artifacts().join(flow_id);
    if artifact_dir.is_dir() {
        let _ = std::fs::remove_dir_all(&artifact_dir);
    }
    let workdir = config.paths.flows().join(flow_id);
    if workdir.is_dir() {
        let _ = std::fs::remove_dir_all(&workdir);
    }
    // Remove the published report (per-target folder) and, for older flows,
    // the original `<data root>/reports/<flow>.md` location.
    let published = config
        .paths
        .report_path(&flow.target, flow.created_at, flow_id);
    let legacy = config.paths.reports().join(format!("{flow_id}.md"));
    // Remove both locations. `.any()` short-circuits, so a flow that had a
    // published report and an old legacy copy kept the legacy file forever.
    let mut report_removed = false;
    for path in [&published, &legacy] {
        if path.is_file() && std::fs::remove_file(path).is_ok() {
            report_removed = true;
        }
    }

    Ok(format!(
        "deleted {flow_id}: {} command(s), {} event(s), {} artifact row(s) ({} file(s) \
         removed), working directory {}, report {}",
        summary.commands,
        summary.events,
        summary.artifacts.len(),
        files_removed,
        if workdir.exists() {
            "left (in use?)"
        } else {
            "removed"
        },
        if report_removed { "removed" } else { "none" },
    ))
}

/// Published report files, newest first: the per-target folders are walked
/// one level deep, plus any top-level `.md` for hand-placed reports.
fn published_files(config: &Config) -> Vec<(PathBuf, std::time::SystemTime)> {
    let dir = config.paths.reports_public();
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() && path.extension().is_some_and(|e| e == "md") {
            if let Ok(meta) = entry.metadata() {
                out.push((path, meta.modified().unwrap_or(std::time::UNIX_EPOCH)));
            }
        } else if path.is_dir() {
            if let Ok(inner) = std::fs::read_dir(&path) {
                for f in inner.flatten() {
                    let p = f.path();
                    if p.extension().is_some_and(|e| e == "md") {
                        if let Ok(meta) = f.metadata() {
                            out.push((p, meta.modified().unwrap_or(std::time::UNIX_EPOCH)));
                        }
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| b.1.cmp(&a.1));
    out
}

/// A transcript-safe listing (no direct stdout): chat renders this inside its
/// own viewport, the CLI prints it verbatim.
pub fn reports_text(config: &Config, limit: usize) -> anyhow::Result<String> {
    let dir = config.paths.reports_public();
    let files = published_files(config);
    let mut s = format!("published reports: {}\n", dir.display());
    if files.is_empty() {
        s.push_str("  (none yet - run an instruction and the report lands here)");
        return Ok(s);
    }
    for (path, _) in files.iter().take(limit) {
        let rel = path.strip_prefix(&dir).unwrap_or(path);
        let mut line = format!("  {}\n", rel.display());
        if let Ok(meta) = std::fs::metadata(path) {
            line.push_str(&format!("      {:.1} KB\n", meta.len() as f64 / 1024.0));
            s.push_str(&line);
        } else {
            s.push_str(&line);
        }
    }
    if files.len() > limit {
        s.push_str(&format!("  … {} more\n", files.len() - limit));
    }
    Ok(s)
}

pub fn reports(config: &Config, open: bool) -> anyhow::Result<()> {
    let dir = config.paths.reports_public();
    print!("{}", reports_text(config, 20)?);
    if open {
        let _ = std::fs::create_dir_all(&dir);
        match std::process::Command::new("xdg-open").arg(&dir).spawn() {
            Ok(_) => println!("opened {}", dir.display()),
            Err(e) => println!("could not open a file manager ({e}); the folder is above"),
        }
    }
    Ok(())
}

pub fn report(config: &Config, flow_id: &str, out: Option<PathBuf>) -> anyhow::Result<()> {
    let db = Db::open(&config.paths.db())?;
    let text = lantern_agent::report::build(&db, flow_id)?;
    match out {
        Some(path) => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, text)?;
            println!("wrote {}", path.display());
        }
        None => println!("{text}"),
    }
    Ok(())
}

pub fn graph(config: &Config, flow_id: &str) -> anyhow::Result<()> {
    let db = Db::open(&config.paths.db())?;
    let flow = db
        .get_flow(flow_id)?
        .ok_or_else(|| anyhow::anyhow!("no such flow: {flow_id}"))?;
    println!("flow   : {}", flow.id);
    println!("target : {}", flow.target);
    println!("scope  : {}\n", flow.scope);

    let goals = db.goals_for_flow(flow_id)?;
    println!("goals ({}):", goals.len());
    for g in &goals {
        println!("  #{:<3} {:<10} {}", g.id, g.status, clip(&g.text, 100));
        if let Some(p) = &g.proof {
            println!("       proof: {}", clip(p, 100));
        }
    }

    let assets = db.assets_for_flow(flow_id)?;
    println!(
        "
assets ({}):",
        assets.len()
    );
    for a in &assets {
        println!("  #{:<3} {:<12} {}", a.id, a.kind, clip(&a.value, 96));
    }

    let nodes = db.nodes_for_flow(flow_id, None, None, 200)?;
    println!(
        "
exploration ({}):",
        nodes.len()
    );
    for n in nodes.iter().rev() {
        println!(
            "  #{:<3} {:<8} {:<9} {}",
            n.id,
            n.kind,
            n.state,
            clip(&n.title, 96)
        );
    }
    Ok(())
}

pub fn evidence(config: &Config, flow_id: &str, id: Option<i64>) -> anyhow::Result<()> {
    let db = Db::open(&config.paths.db())?;
    let flow = db
        .get_flow(flow_id)?
        .ok_or_else(|| anyhow::anyhow!("no such flow: {flow_id}"))?;
    if let Some(id) = id {
        let t = db
            .traffic(id)?
            .ok_or_else(|| anyhow::anyhow!("no such captured exchange: {id}"))?;
        if t.flow_id != flow.id {
            anyhow::bail!("capture {id} does not belong to flow {flow_id}");
        }
        println!("{} {} -> {}", t.method, t.url, t.status);
        println!("captured: {}", timeutil::rfc3339(t.created_at));
        println!("source  : {}", t.source);
        println!(
            "bytes   : request {}, response {}",
            t.request_bytes, t.response_bytes
        );
        println!("req sha : {}", t.request_hash);
        println!("res sha : {}", t.response_hash);
        println!(
            "
--- request headers ---"
        );
        println!("{}", serde_json::to_string_pretty(&t.request_headers)?);
        if !t.request_body.is_empty() {
            println!(
                "
--- request body ---\n{}",
                clip(&t.request_body, 4000)
            );
        }
        println!(
            "
--- response headers ---"
        );
        println!("{}", serde_json::to_string_pretty(&t.response_headers)?);
        if !t.response_body.is_empty() {
            println!("\n--- response body ---\n{}", clip(&t.response_body, 8000));
        }
        let linked = db.finding_evidence_for_traffic(id)?;
        if !linked.is_empty() {
            println!("\n--- linked findings ---");
            for f in linked {
                println!("  finding #{} ({})", f.0, f.1);
            }
        }
        return Ok(());
    }
    let captures = db.traffic_for_flow(flow_id, 100)?;
    if captures.is_empty() {
        println!("no captured exchanges for {flow_id}");
        return Ok(());
    }
    println!(
        "{:<6} {:<7} {:<48} {:<6} {:<8} SOURCE",
        "ID", "METHOD", "URL", "STATUS", "BYTES"
    );
    for t in captures {
        println!(
            "{:<6} {:<7} {:<48} {:<6} {:<8} {}",
            t.id,
            t.method,
            clip(&t.url, 48),
            t.status,
            t.response_bytes,
            t.source
        );
    }
    Ok(())
}

/// Append the gate once. The description sometimes already names
/// `--offensive`; printing it again was the 0.1.14 duplicate.
fn offensive_badge(requires_offensive: bool, description: &str) -> &'static str {
    if requires_offensive && !description.contains("--offensive") {
        " [requires --offensive]"
    } else {
        ""
    }
}

pub fn tools(config: &Config) -> anyhow::Result<()> {
    let registry = Registry::new(config)?;
    println!("native tools (in-process, no child process):");
    for t in registry.tools() {
        if t.name().starts_with("host_") {
            continue;
        }
        println!("  {:<16} {}", t.name(), clip(t.description(), 96));
    }
    println!("\nhost binaries (allowlisted, sandboxed, audited):");
    let any = registry
        .tools()
        .iter()
        .any(|t| t.name().starts_with("host_"));
    if !any {
        println!("  (none allowlisted - set LANTERN_ALLOWLIST)");
    }
    for t in registry.tools() {
        if !t.name().starts_with("host_") {
            continue;
        }
        let gate = offensive_badge(t.requires_offensive(), t.description());
        println!("  {:<16} {}{gate}", t.name(), clip(t.description(), 92));
    }
    println!("\nscope and --offensive are enforced centrally in the registry,");
    println!("before any tool body runs. There is no shell anywhere in the system.");
    Ok(())
}

pub fn gc(config: &Config) -> anyhow::Result<()> {
    let db = Db::open(&config.paths.db())?;
    let before = lantern_core::budget::dir_size(&config.paths.root);
    let budget = lantern_core::budget::Budget::new(config.data_cap_bytes, before);
    let report = retention::run(config, &db, &budget)?;
    println!("{}", report.summary());
    let after = lantern_core::budget::dir_size(&config.paths.root);
    println!(
        "data root {:.1} MB -> {:.1} MB (cap {:.1} MB, {:.1} MB of budget left)",
        before as f64 / 1_048_576.0,
        after as f64 / 1_048_576.0,
        config.data_cap_bytes as f64 / 1_048_576.0,
        config.data_cap_bytes.saturating_sub(after) as f64 / 1_048_576.0
    );
    Ok(())
}

fn clip(text: &str, max: usize) -> String {
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        flat
    } else {
        let cut: String = flat.chars().take(max.saturating_sub(1)).collect();
        format!("{cut}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_offensive_badge_is_never_printed_twice() {
        assert_eq!(
            offensive_badge(true, "run sqlmap"),
            " [requires --offensive]"
        );
        assert_eq!(offensive_badge(false, "run sqlmap"), "");
        assert_eq!(offensive_badge(true, "run sqlmap --offensive"), "");
    }

    #[test]
    fn clip_is_single_line_and_bounded() {
        assert_eq!(clip("a b", 10), "a b");
        assert!(clip(&"x ".repeat(80), 30).chars().count() <= 30);
        assert!(!clip("a\nb", 10).contains('\n'));
    }

    /// 0.1.17: deleting a flow removes the report from both the published
    /// location and the legacy per-flow location, not only the database row.
    #[test]
    fn delete_flow_removes_the_published_and_legacy_reports() {
        let root = std::env::temp_dir().join(format!(
            "lantern-delete-report-{}-{}",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("t")
                .replace("::", "_")
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(root.clone());
        config.paths.set_published_reports(root.join("published"));
        config.paths.ensure().unwrap();
        let db = Db::open(&config.paths.db()).unwrap();
        let flow = db
            .create_flow(
                "flw_del",
                "example.com",
                "example.com",
                &serde_json::json!({}),
            )
            .unwrap();
        let published = config
            .paths
            .report_path(&flow.target, flow.created_at, &flow.id);
        std::fs::create_dir_all(published.parent().unwrap()).unwrap();
        std::fs::write(&published, "# report").unwrap();
        let legacy = config.paths.reports().join(format!("{}.md", flow.id));
        std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        std::fs::write(&legacy, "# old report").unwrap();

        let message = delete_flow(&config, &flow.id, true).unwrap();
        assert!(message.contains("report removed"), "{message}");
        assert!(!published.exists());
        assert!(!legacy.exists());
        assert!(db.get_flow(&flow.id).unwrap().is_none());
        let _ = std::fs::remove_dir_all(root);
    }
}
