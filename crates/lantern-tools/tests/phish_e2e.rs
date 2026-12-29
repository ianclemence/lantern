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

    let open_url = format!("http://127.0.0.1:8091/track.png?c={}&m={}", campaign, marker);
    let pixel = client.get(&open_url).send().await.unwrap();
    assert!(pixel.status().is_success());
    assert_eq!(
        pixel.headers().get("content-type").and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    let png = pixel.bytes().await.unwrap();
    assert_eq!(&png[..4], b"\x89PNG", "the tracking pixel is a real PNG");

    let marker_body = "username=victim%40test.tz&password=Hunter2&c=".to_string() + &campaign + "&m=" + &marker;
    let submit = client
        .post(&url.replace("/?m=", "/submit?m="))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(marker_body)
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
    let funnel = res.data.get("funnel").unwrap();
    assert_eq!(
        funnel.get("opened").and_then(|v| v.as_u64()),
        Some(1),
        "the pixel open is recorded: {funnel}"
    );
    assert_eq!(funnel.get("submitted").and_then(|v| v.as_u64()), Some(1));

    let close = reg.get("browser_close").unwrap();
    let _ = close.execute(serde_json::json!({}), &ctx).await;
}

#[tokio::test]
async fn two_instances_over_one_db_see_the_same_phish_results() {
    let dir = std::env::temp_dir().join(format!(
        "lantern-phish-xinst-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let mut config = lantern_core::config::Config::load().unwrap();
    config.paths = lantern_core::config::Paths::new(dir);
    config.paths.ensure().unwrap();
    let config = Arc::new(config);
    let db_a = Arc::new(lantern_core::storage::Db::open(&config.paths.db()).unwrap());
    let db_b = Arc::new(lantern_core::storage::Db::open(&config.paths.db()).unwrap());
    let budget = Arc::new(lantern_core::budget::Budget::new(config.data_cap_bytes, 0));
    let scope = Arc::new(lantern_core::scope::Scope::parse("127.0.0.1, localhost").unwrap());
    let ctx_a = ToolCtx::new(
        config.clone(),
        db_a,
        budget.clone(),
        scope.clone(),
        Some("xinst-a".into()),
        false,
    )
    .unwrap();
    let ctx_b = ToolCtx::new(config.clone(), db_b, budget, scope, Some("xinst-b".into()), false)
        .unwrap();

    let campaign = format!(
        "phc_xinst_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    ctx_a
        .db
        .add_phish_event(&campaign, "open", "mk1", "", false, "UA/1", "")
        .unwrap();
    ctx_a
        .db
        .add_phish_event(&campaign, "submission", "", "victim@test.tz", true, "UA/1", "direct")
        .unwrap();

    let reg = Registry::new(&config).unwrap();
    let results = reg.get("phish_results").unwrap();
    let res = results
        .execute(serde_json::json!({"campaign": campaign}), &ctx_b)
        .await
        .unwrap();
    assert_eq!(
        res.data.get("count").and_then(|v| v.as_u64()),
        Some(1),
        "instance B must see the submission instance A wrote"
    );
    let ser = serde_json::to_string(&res.data).unwrap();
    assert!(ser.contains("victim@test.tz"));
    let funnel = res.data.get("funnel").unwrap();
    assert_eq!(funnel.get("opened").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(funnel.get("submitted").and_then(|v| v.as_u64()), Some(1));
}
