use lantern_core::budget::Budget;
use lantern_core::storage::Db;
use lantern_tools::ctx::ToolCtx;
use lantern_tools::registry::Registry;
use std::sync::Arc;

#[tokio::test]
async fn browser_drives_the_eval_target_end_to_end() {
    let mut config = lantern_core::config::Config::load().unwrap();
    config.paths =
        lantern_core::config::Paths::new(std::env::temp_dir().join("lantern-browser-e2e"));
    config.paths.ensure().unwrap();
    let config = Arc::new(config);
    let db = Arc::new(Db::open(&config.paths.db()).unwrap());
    let budget = Arc::new(Budget::new(config.data_cap_bytes, 0));
    let scope = Arc::new(
        lantern_core::scope::Scope::parse("127.0.0.1, localhost").unwrap(),
    );
    let ctx = ToolCtx::new(
        config.clone(),
        db,
        budget,
        scope,
        Some("browser-e2e".into()),
        false,
    )
    .unwrap();
    let reg = Registry::new(&config).unwrap();

    let open = reg.get("browser_open").unwrap();
    let out = open
        .execute(serde_json::json!({"url": "http://127.0.0.1:8000/"}), &ctx)
        .await
        .unwrap();
    let snap = out.data.get("snapshot").and_then(|s| s.as_str()).unwrap_or("");
    assert!(snap.contains("link"), "snapshot should list links: {snap}");

    let click = reg.get("browser_click").unwrap();
    let link_ref = snap
        .lines()
        .find(|l| l.contains("search"))
        .and_then(|l| l.split(' ').next())
        .unwrap()
        .to_string();
    let out3 = click
        .execute(serde_json::json!({"ref": link_ref}), &ctx)
        .await
        .unwrap();
    let url = out3.data.get("url").and_then(|u| u.as_str()).unwrap_or("");
    assert!(url.contains("/search"), "clicked through to {url}");

    let shot = reg.get("browser_screenshot").unwrap();
    let out4 = shot.execute(serde_json::json!({}), &ctx).await.unwrap();
    let path = out4.data.get("path").and_then(|p| p.as_str()).unwrap();
    assert!(
        std::path::Path::new(path).exists(),
        "screenshot saved at {path}"
    );

    let close = reg.get("browser_close").unwrap();
    close.execute(serde_json::json!({}), &ctx).await.unwrap();
}
