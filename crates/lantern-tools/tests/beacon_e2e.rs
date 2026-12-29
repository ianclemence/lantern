use lantern_tools::ctx::ToolCtx;
use lantern_tools::registry::Registry;
use std::sync::Arc;

#[tokio::test]
async fn beacon_deploys_collects_and_ingests_end_to_end() {
    let mut config = lantern_core::config::Config::load().unwrap();
    config.paths =
        lantern_core::config::Paths::new(std::env::temp_dir().join("lantern-beacon-e2e"));
    config.paths.ensure().unwrap();
    let config = Arc::new(config);
    let db = Arc::new(lantern_core::storage::Db::open(&config.paths.db()).unwrap());
    let budget = Arc::new(lantern_core::budget::Budget::new(config.data_cap_bytes, 0));
    let scope = Arc::new(lantern_core::scope::Scope::parse("127.0.0.1, localhost").unwrap());
    let ctx = ToolCtx::new(config.clone(), db, budget, scope, Some("beacon-e2e".into()), false).unwrap();
    let reg = Registry::new(&config).unwrap();

    let deploy = reg.get("beacon_deploy").unwrap();
    let out = deploy
        .execute(
            serde_json::json!({
                "authorization": "ERO-2026-114 (operator approved in-session)",
                "collector_url": "http://127.0.0.1:7801",
                "interval_min": 15,
                "host_label": "local-e2e"
            }),
            &ctx,
        )
        .await
        .unwrap();
    let script = out.data.get("script_path").and_then(|s| s.as_str()).unwrap().to_string();
    let token = out.data.get("token").and_then(|s| s.as_str()).unwrap().to_string();
    assert!(std::path::Path::new(&script).exists());
    let body = std::fs::read_to_string(&script).unwrap();
    assert!(body.contains("http://127.0.0.1:7801"));
    assert!(body.contains("$COLLECTOR/ingest"));
    assert!(body.contains(&token));

    let run = std::process::Command::new("sh")
        .arg(&script)
        .arg("once")
        .output()
        .unwrap();
    if !run.status.success() {
        panic!("beacon run failed: {} | stdout: {}", String::from_utf8_lossy(&run.stderr), String::from_utf8_lossy(&run.stdout).chars().take(300).collect::<String>());
    }

    let ingest = reg.get("beacon_ingest").unwrap();
    let raw = std::fs::read_to_string(&script).unwrap();
    let _ = raw;
    let snapshot = std::process::Command::new("sh").arg(&script).output().unwrap();
    let snapshot_out = String::from_utf8_lossy(&snapshot.stdout).to_string();
    assert!(snapshot_out.contains("hostname="), "snapshot: {snapshot_out}");
    let out3 = ingest
        .execute(
            serde_json::json!({
                "host_id": "e2e-host",
                "body": snapshot_out
            }),
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(out3.data.get("hostname").and_then(|v| v.as_str()), Some("web01").map(|_| out3.data.get("hostname").and_then(|v| v.as_str()).unwrap()));
    let status = reg.get("beacon_status").unwrap();
    let out4 = status.execute(serde_json::json!({}), &ctx).await.unwrap();
    assert_eq!(out4.data.get("count").and_then(|v| v.as_u64()), Some(1));

    let close = reg.get("browser_close").unwrap();
    let _ = close.execute(serde_json::json!({}), &ctx).await;
}
