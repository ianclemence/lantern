//! `lantern trace export|replay` - observability over a finished flow.
//!
//! Export writes one deterministic JSON document (flow row, supervisor
//! checkpoint, events, findings, traffic, goals). Replay prints the same
//! evidence as a chronological timeline. Neither touches the network.

use anyhow::{anyhow, Context, Result};
use lantern_core::config::Config;
use lantern_core::storage::Db;
use serde_json::{json, Value};
use std::path::PathBuf;

fn open(config: &Config) -> Result<Db> {
    Db::open(&config.paths.db()).context("opening the database")
}

fn clock(ts: i64) -> String {
    let secs = ts.rem_euclid(86_400);
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3_600,
        (secs % 3_600) / 60,
        secs % 60
    )
}

/// The export document, without writing it.
pub fn export_doc(db: &Db, flow: &str) -> Result<Value> {
    let f = db
        .get_flow(flow)?
        .ok_or_else(|| anyhow!("no such flow `{flow}`"))?;
    let checkpoint = db.flow_checkpoint(flow)?;
    let events = db.events_for_flow(flow)?;
    let findings = db.findings_for_flow(flow)?;
    let traffic = db.traffic_for_flow(flow, 100_000)?;
    let goals = db.goals_for_flow(flow)?;

    Ok(json!({
        "format": "lantern-trace/v1",
        "flow": {
            "id": f.id,
            "target": f.target,
            "scope": f.scope,
            "status": f.status,
            "created_at": f.created_at,
            "updated_at": f.updated_at,
        },
        "checkpoint": checkpoint.map(|c| json!({
            "phase": c.phase,
            "rounds": c.rounds,
            "steps": c.steps,
            "note": c.note,
            "updated_at": c.updated_at,
        })),
        "events": events.iter().map(|e| json!({
            "id": e.id,
            "ts": e.ts,
            "level": e.level,
            "kind": e.kind,
            "message": e.message,
        })).collect::<Vec<_>>(),
        "findings": findings.iter().map(|f| json!({
            "id": f.id,
            "title": f.title,
            "severity": f.severity,
            "asset": f.asset,
            "status": f.status,
            "judge": f.judge,
            "confidence": f.confidence,
        })).collect::<Vec<_>>(),
        "goals": goals.iter().map(|g| json!({
            "id": g.id,
            "text": g.text,
            "status": g.status,
            "priority": g.priority,
        })).collect::<Vec<_>>(),
        "traffic": traffic.iter().map(|t| json!({
            "id": t.id,
            "source": t.source,
            "method": t.method,
            "url": t.url,
            "status": t.status,
            "content_type": t.content_type,
            "response_bytes": t.response_bytes,
            "truncated": t.truncated,
        })).collect::<Vec<_>>(),
    }))
}

/// Replay lines: a header, the checkpoint, then every event in order.
pub fn replay_lines(db: &Db, flow: &str) -> Result<Vec<String>> {
    let f = db
        .get_flow(flow)?
        .ok_or_else(|| anyhow!("no such flow `{flow}`"))?;
    let mut out = vec![
        format!("flow {} {} [{}]", f.id, f.target, f.status),
        format!("scope: {}", f.scope),
    ];
    if let Some(cp) = db.flow_checkpoint(flow)? {
        out.push(format!(
            "checkpoint: {} ({} step(s), {} round(s)) {}",
            cp.phase, cp.steps, cp.rounds, cp.note
        ));
    }
    for e in db.events_for_flow(flow)? {
        out.push(format!(
            "{} {:<5} {:<10} {}",
            clock(e.ts),
            e.level,
            e.kind,
            e.message
        ));
    }
    let findings = db.findings_for_flow(flow)?;
    out.push(format!(
        "findings: {} ({} confirmed, {} needs-review)",
        findings.len(),
        findings.iter().filter(|f| f.status == "open").count(),
        findings
            .iter()
            .filter(|f| f.status == "needs-review")
            .count()
    ));
    for f in findings {
        out.push(format!("  [{}] {} ({})", f.status, f.title, f.severity));
    }
    Ok(out)
}

pub fn export(config: &Config, flow: &str, out: Option<PathBuf>) -> Result<()> {
    let db = open(config)?;
    let doc = export_doc(&db, flow)?;
    let text = serde_json::to_string_pretty(&doc)?;
    match out {
        Some(path) => {
            std::fs::write(&path, text).with_context(|| format!("writing {}", path.display()))?;
            println!("wrote {}", path.display());
        }
        None => println!("{text}"),
    }
    Ok(())
}

pub fn replay(config: &Config, flow: &str) -> Result<()> {
    let db = open(config)?;
    for line in replay_lines(&db, flow)? {
        println!("{line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_core::config::Paths;

    fn db(tag: &str) -> Db {
        let root = std::env::temp_dir().join(format!("lantern-trace-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::load().unwrap();
        config.paths = Paths::new(root);
        config.paths.ensure().unwrap();
        Db::open(&config.paths.db()).unwrap()
    }

    #[test]
    fn export_contains_flow_checkpoint_and_events() {
        let db = db("export");
        db.create_flow("flw_t", "example.com", "example.com", &json!({}))
            .unwrap();
        db.add_event(Some("flw_t"), None, "info", "flow", "started", None)
            .unwrap();
        db.save_flow_checkpoint("flw_t", "assess", 1, 2, "mid")
            .unwrap();
        let doc = export_doc(&db, "flw_t").unwrap();
        assert_eq!(doc["format"], "lantern-trace/v1");
        assert_eq!(doc["checkpoint"]["phase"], "assess");
        assert_eq!(doc["events"][0]["message"], "started");
    }

    #[test]
    fn replay_is_chronological_and_names_the_phase() {
        let db = db("replay");
        db.create_flow("flw_r", "example.com", "example.com", &json!({}))
            .unwrap();
        db.add_event(Some("flw_r"), None, "info", "flow", "started", None)
            .unwrap();
        db.save_flow_checkpoint("flw_r", "done", 0, 0, "finished")
            .unwrap();
        let lines = replay_lines(&db, "flw_r").unwrap();
        assert!(lines[0].contains("flw_r"));
        assert!(lines.iter().any(|l| l.contains("checkpoint: done")));
        assert!(lines.iter().any(|l| l.contains("started")));
    }

    #[test]
    fn unknown_flow_is_an_error() {
        let db = db("missing");
        assert!(export_doc(&db, "flw_none").is_err());
        assert!(replay_lines(&db, "flw_none").is_err());
    }
}
