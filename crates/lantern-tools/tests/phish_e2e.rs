use lantern_tools::ctx::ToolCtx;
use lantern_tools::registry::Registry;
use std::sync::Arc;

#[tokio::test]
async fn phish_campaign_captures_credentials_end_to_end() {
    let mut config = lantern_core::config::Config::load().unwrap();
    config.paths =
        lantern_core::config::Paths::new(std::env::temp_dir().join("lantern-phish-e2e"));
    config.paths.ensure().unwrap();
    let config = Arc::new(config);
    let db = Arc::new(lantern_core::storage::Db::open(&config.paths.db()).unwrap());
    let budget = Arc::new(lantern_core::budget::Budget::new(config.data_cap_bytes, 0));
    let scope = Arc::new(lantern_core::scope::Scope::parse("127.0.0.1, localhost").unwrap());
    let ctx = ToolCtx::new(config.clone(), db, budget, scope, Some("phish-e2e".into()), false).unwrap();
    let reg = Registry::new(&config).unwrap();

    let deploy = reg.get("phish_campaign").unwrap();
    let out = deploy
        .execute(
            serde_json::json!({
                "authorization": "ERO-2026-115 (operator approved in-session)",
                "brand": "TestBank",
                "port": 8091
            }),
            &ctx,
        )
        .await
        .unwrap();
    let url = out.data.get("capture_url").and_then(|v| v.as_str()).unwrap().to_string();
    let campaign = out.data.get("campaign").and_then(|v| v.as_str()).unwrap().to_string();

    let client = reqwest::Client::new();
    let page = client.get(&url).send().await.unwrap();
    assert!(page.status().is_success());
    let html = page.text().await.unwrap();
    assert!(html.contains("TestBank"));
    assert!(html.contains("name=\"password\""));

    let marker = out.data.get("marker").and_then(|v| v.as_str()).unwrap().to_string();
    let submit = client
        .post(&url.replace("/?m=", "/submit?m="))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("username=victim%40test.tz&password=Hunter2&c=".to_string() + &campaign + "&m=" + &marker)
        .send()
        .await
        .unwrap();
    assert!(submit.status().is_success());

    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let results = reg.get("phish_results").unwrap();
    let res = results
        .execute(serde_json::json!({"campaign": campaign}), &ctx)
        .await
        .unwrap();
    let count = res.data.get("count").and_then(|v| v.as_u64()).unwrap();
    assert!(count >= 1, "submission logged");
    let ser = serde_json::to_string(&res.data).unwrap();
    assert!(!ser.contains("Hunter2"), "password values never stored");
    assert!(ser.contains("victim@test.tz"));

    let close = reg.get("browser_close").unwrap();
    let _ = close.execute(serde_json::json!({}), &ctx).await;
}
