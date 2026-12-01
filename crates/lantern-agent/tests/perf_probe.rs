//! Empirical probe for report rendering at scale.
//!
//! Run with:
//!   cargo test -p lantern-agent --release --test perf_probe -- --ignored --nocapture

use lantern_agent::report;
use lantern_core::config::{Config, Paths};
use lantern_core::storage::Db;
use serde_json::json;
use std::time::Instant;

const FLOW: &str = "flw_perf_report";
const FINDINGS: usize = 1_000;

fn fixture() -> (Db, std::path::PathBuf) {
    let root = std::env::temp_dir().join(format!("lantern-perf-report-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mut config = Config::load().unwrap();
    config.paths = Paths::new(root.clone());
    config.paths.ensure().unwrap();
    let db = Db::open(&config.paths.db()).unwrap();
    db.create_flow(FLOW, "example.com", "example.com", &json!({}))
        .unwrap();
    let now = lantern_core::timeutil::now();
    db.with(|c| {
        c.execute("BEGIN IMMEDIATE", [])?;
        let mut traffic = c.prepare(
            "INSERT INTO traffic
             (id, flow_id, source, method, url, request_headers, request_body, status,
              response_headers, response_body, content_type, request_hash, response_hash,
              request_bytes, response_bytes, truncated, created_at)
             VALUES (?1,?2,'http_probe','GET',?3,'{}','',200,'{}','ok','text/html','a','b',0,2,0,?4)",
        )?;
        let mut finding = c.prepare(
            "INSERT INTO findings
             (id, flow_id, ts, title, severity, asset, port, proto, description,
              evidence, remediation, confidence, judge, status)
             VALUES (?1,?2,?3,?4,'low','example.com',NULL,NULL,'d','e','r',0.8,NULL,'open')",
        )?;
        let mut link = c.prepare(
            "INSERT INTO finding_traffic(finding_id, traffic_id, role, note, position)
             VALUES (?1,?1,'proof','n',0)",
        )?;
        let mut retest = c.prepare(
            "INSERT INTO finding_retests(finding_id, verdict, notes, traffic_id, created_at)
             VALUES (?1,'reproduced','n',NULL,?2)",
        )?;
        for i in 1..=FINDINGS {
            traffic.execute(rusqlite::params![
                i as i64,
                FLOW,
                format!("https://example.com/{i}"),
                now
            ])?;
            finding.execute(rusqlite::params![
                i as i64,
                FLOW,
                now,
                format!("Finding {i}")
            ])?;
            link.execute(rusqlite::params![i as i64])?;
            retest.execute(rusqlite::params![i as i64, now])?;
        }
        let mut asset = c.prepare(
            "INSERT INTO assets(id, flow_id, kind, value, parent_id, attrs, source, first_seen, last_seen)
             VALUES (?1,?2,'url',?3,NULL,'{}','seed',?4,?4)",
        )?;
        for i in 1..=2_000 {
            asset.execute(rusqlite::params![
                i as i64,
                FLOW,
                format!("https://example.com/a/{i}"),
                now
            ])?;
        }
        c.execute("COMMIT", [])?;
        Ok::<(), lantern_core::CoreError>(())
    })
    .unwrap();
    (db, root)
}

#[test]
#[ignore = "empirical performance probe"]
fn probe_report_scaling() {
    let (db, root) = fixture();
    let mut samples = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        let text = report::build(&db, FLOW).unwrap();
        samples.push(t.elapsed().as_secs_f64() * 1_000.0);
        assert!(text.contains("Finding 1000"));
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!(
        "\n== report probe: {FINDINGS} findings\nreport::build median {:9.2} ms (min {:.2}, max {:.2})",
        samples[samples.len() / 2],
        samples[0],
        samples[samples.len() - 1]
    );
    // Regression guard: 1,000 findings used to take ~2.5 s because the
    // attack-path section lowercased every ordered pair (O(n²)). The
    // classified-once implementation is ~16 ms; 100 ms leaves headroom.
    assert!(
        samples[samples.len() / 2] < 100.0,
        "report::build regressed to {:.1} ms for {FINDINGS} findings",
        samples[samples.len() / 2]
    );
    let _ = std::fs::remove_dir_all(root);
}
