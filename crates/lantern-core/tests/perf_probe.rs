

use lantern_core::config::{Config, Paths};
use lantern_core::storage::Db;
use serde_json::json;
use std::time::Instant;

const FLOW: &str = "flw_perf";
const MEMORY_ROWS: usize = 10_000;
const TRAFFIC_ROWS: usize = 10_000;
const FINDING_ROWS: usize = 2_000;
const ASSET_ROWS: usize = 5_000;
const NODE_ROWS: usize = 5_000;
const DIMS: usize = 384;

fn fixture() -> (Db, std::path::PathBuf) {
    let root = std::env::temp_dir().join(format!("lantern-perf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mut config = Config::load().unwrap();
    config.paths = Paths::new(root.clone());
    config.paths.ensure().unwrap();
    let db = Db::open(&config.paths.db()).unwrap();
    db.create_flow(FLOW, "example.com", "example.com", &json!({}))
        .unwrap();

    let now = lantern_core::timeutil::now();
    let mut embedding = vec![0f32; DIMS];
    for (i, v) in embedding.iter_mut().enumerate() {
        *v = ((i * 31 + 7) % 97) as f32 / 100.0;
    }
    let blob = lantern_core::storage::encode_embedding(&embedding);

    db.with(|c| {
        c.execute("BEGIN IMMEDIATE", [])?;
        {
            let mut st = c.prepare(
                "INSERT INTO memory
                 (id, scope, kind, text, embedding, hits, created_at, priority, scene,
                  source_ids, metadata, updated_at, version)
                 VALUES (?1,'example.com','fact',?2,?3,0,?4,50,'','','{}',?4,0)",
            )?;
            let mut fts = c.prepare("INSERT INTO memory_fts(rowid, text) VALUES (?1, ?2)")?;
            for i in 1..=MEMORY_ROWS {
                let text = format!("memory row {i} nmap port {i} open on host example.com");
                st.execute(rusqlite::params![i as i64, text, blob, now])?;
                fts.execute(rusqlite::params![i as i64, text])?;
            }
        }
        {
            let mut st = c.prepare(
                "INSERT INTO traffic
                 (id, flow_id, node_id, source, method, url, request_headers,
                  request_body, status, response_headers, response_body, content_type,
                  request_hash, response_hash, request_bytes, response_bytes, truncated, created_at)
                 VALUES (?1,?2,NULL,'http_probe','GET',?3,'{}','',200,'{}','ok','text/html','a','b',0,2,0,?4)",
            )?;
            for i in 1..=TRAFFIC_ROWS {
                let url = format!("https://example.com/path/{i}");
                st.execute(rusqlite::params![i as i64, FLOW, url, now])?;
            }
        }
        {
            let mut st = c.prepare(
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
            for i in 1..=FINDING_ROWS {
                st.execute(rusqlite::params![
                    i as i64,
                    FLOW,
                    now,
                    format!("Finding {i}")
                ])?;
                link.execute(rusqlite::params![i as i64])?;
                retest.execute(rusqlite::params![i as i64, now])?;
            }
        }
        {
            let mut st = c.prepare(
                "INSERT INTO assets
                 (id, flow_id, kind, value, parent_id, attrs, source, first_seen, last_seen)
                 VALUES (?1,?2,'url',?3,NULL,'{}','seed',?4,?4)",
            )?;
            for i in 1..=ASSET_ROWS {
                st.execute(rusqlite::params![
                    i as i64,
                    FLOW,
                    format!("https://example.com/a/{i}"),
                    now
                ])?;
            }
        }
        {
            let mut st = c.prepare(
                "INSERT INTO exploration_nodes
                 (id, flow_id, goal_id, parent_id, kind, state, title, payload, origin,
                  worker, attempts, created_at, updated_at)
                 VALUES (?1,?2,NULL,NULL,'fact','confirmed',?3,'{}','worker',NULL,0,?4,?4)",
            )?;
            for i in 1..=NODE_ROWS {
                st.execute(rusqlite::params![
                    i as i64,
                    FLOW,
                    format!("Fact {i}"),
                    now
                ])?;
            }
        }
        c.execute("COMMIT", [])?;
        Ok::<(), lantern_core::CoreError>(())
    })
    .unwrap();

    (db, root)
}

fn median(mut xs: Vec<f64>) -> f64 {
    xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
    xs[xs.len() / 2]
}

fn time<T>(iters: usize, mut f: impl FnMut() -> T) -> f64 {
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t = Instant::now();
        let _ = f();
        samples.push(t.elapsed().as_secs_f64() * 1_000.0);
    }
    median(samples)
}

#[test]
#[ignore = "empirical performance probe"]
fn probe_storage_scaling() {
    let (db, root) = fixture();
    let vec = vec![0.5f32; DIMS];

    println!("\n== storage probe: {MEMORY_ROWS} memory, {TRAFFIC_ROWS} traffic, {FINDING_ROWS} findings, {ASSET_ROWS} assets, {NODE_ROWS} nodes");
    let cold = Instant::now();
    let _ = db.memory_vector("example.com", &vec, 6);
    println!("memory_vector (cold)      {:9.2} ms", cold.elapsed().as_secs_f64() * 1_000.0);
    let cold = Instant::now();
    let _ = db.memory_keyword("example.com", "nmap port", 6);
    println!("memory_keyword (cold)     {:9.2} ms", cold.elapsed().as_secs_f64() * 1_000.0);
    let other = vec![0.25f32; DIMS];
    let fresh = Instant::now();
    let _ = db.memory_search("example.com", "open host", Some(&other), 6);
    println!("memory_search (new query) {:9.2} ms", fresh.elapsed().as_secs_f64() * 1_000.0);
    println!(
        "memory_add (dedup)        {:9.2} ms",
        time(100, || db.memory_add(
            "example.com",
            "fact",
            "a new unique observation that is not present",
            None
        ))
    );
    println!(
        "memory_vector             {:9.2} ms",
        time(20, || db.memory_vector("example.com", &vec, 6))
    );
    println!(
        "memory_keyword            {:9.2} ms",
        time(50, || db.memory_keyword("example.com", "nmap port", 6))
    );
    println!(
        "memory_search             {:9.2} ms",
        time(20, || db.memory_search(
            "example.com",
            "nmap port",
            Some(&vec),
            6
        ))
    );
    println!(
        "findings_for_flow         {:9.2} ms",
        time(50, || db.findings_for_flow(FLOW))
    );
    println!(
        "assets_for_flow           {:9.2} ms",
        time(50, || db.assets_for_flow(FLOW))
    );
    println!(
        "assets_for_flow(40)       {:9.2} ms",
        time(100, || db.assets_for_flow_limited(FLOW, 40))
    );
    println!(
        "traffic_for_flow(100)     {:9.2} ms",
        time(50, || db.traffic_for_flow(FLOW, 100))
    );
    println!(
        "traffic_for_finding        {:9.2} ms",
        time(100, || db.traffic_for_finding(1))
    );
    println!(
        "retests_for_finding        {:9.2} ms",
        time(100, || db.retests_for_finding(1))
    );

    let t = Instant::now();
    db.delete_flow(FLOW).unwrap();
    let delete_ms = t.elapsed().as_secs_f64() * 1_000.0;
    println!("delete_flow (explicit)    {delete_ms:9.2} ms");

    assert!(
        delete_ms < 100.0,
        "delete_flow regressed to {delete_ms:.1} ms"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
#[ignore = "empirical performance probe"]
fn probe_hotpath_classification_and_evidence() {
    use lantern_core::evidence::{extract_secrets, EvidenceVault};
    use lantern_core::ops::{classify_response_with_headers, TargetState};
    let html = format!(
        "<html><title>Just a moment...</title><body>{}</body></html>",
        "normal marker row with token field and account data ".repeat(4000)
    );
    let headers = json!({"server":"cloudflare","cf-ray":"abc","content-type":"text/html"});
    println!("\n== hot path probe: {} byte body", html.len());
    println!(
        "classify_response median {:9.3} ms",
        time(50, || classify_response_with_headers(Some(403), Some(&headers), &html, None))
    );
    println!(
        "redact_secrets   median {:9.3} ms",
        time(50, || lantern_core::canary::redact_secrets(&html))
    );
    println!(
        "extract_secrets  median {:9.3} ms",
        time(50, || extract_secrets(&html))
    );
    let root = std::env::temp_dir().join(format!("lantern-perf-evidence-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let vault = EvidenceVault::new(&root);
    let body = "OPS_HMAC_KEY=super_secret_hmac_123456\nPASSWORD=hunter2pass\n";
    println!(
        "secret register  median {:9.3} ms",
        time(50, || vault.register_secrets_from(body))
    );
    let mut state = TargetState::default();
    state.slug = "example-com".into();
    state.accounts.push(json!({"token":"abc"}));
    state.balances.push(json!({"amount":1}));
    state.evidence_ids.push(1);
    println!(
        "target merge     median {:9.3} ms",
        time(100, || {
            let mut s = state.clone();
            let mut patch = serde_json::Map::new();
            patch.insert("summary".into(), json!("x"));
            s.merge_patch(&patch);
            s.to_value()
        })
    );
    let _ = std::fs::remove_dir_all(root);
}
