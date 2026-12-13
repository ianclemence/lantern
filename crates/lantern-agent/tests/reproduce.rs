//! Reproduce-twice: a finding whose captured exchange replays byte-for-byte
//! stays open; one that does not is downgraded to needs-review.

use lantern_agent::{verify, AgentCtx};
use lantern_core::config::{Config, Paths};
use lantern_core::storage::models::{NewFinding, NewTraffic};
use serde_json::json;

fn config(tag: &str) -> Config {
    let root = std::env::temp_dir().join(format!("lantern-reproduce-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mut c = Config::load().unwrap();
    c.paths = Paths::new(root);
    c
}

fn agent(tag: &str) -> AgentCtx {
    AgentCtx::new(config(tag), "127.0.0.1", true).expect("dry-run agent")
}

fn traffic(url: &str, body: &str) -> NewTraffic {
    NewTraffic {
        node_id: None,
        source: "http_request".into(),
        method: "GET".into(),
        url: url.into(),
        request_headers: json!({}),
        request_body: String::new(),
        status: 200,
        response_headers: json!({"content-type": "text/plain"}),
        response_body: body.into(),
        content_type: "text/plain".into(),
        request_hash: "a".into(),
        response_hash: "b".into(),
        request_bytes: 0,
        response_bytes: body.len() as i64,
        truncated: false,
    }
}

fn finding() -> NewFinding {
    NewFinding {
        title: "Missing header".into(),
        severity: "low".into(),
        asset: "127.0.0.1".into(),
        port: None,
        proto: None,
        description: "x".into(),
        evidence: None,
        remediation: None,
        confidence: Some(0.7),
        judge: None,
    }
}

#[tokio::test]
async fn a_reproducible_finding_stays_open() {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nok",
                )
                .await;
        }
    });

    let agent = agent("ok");
    let flow = "flw_reproduce_ok";
    agent
        .db
        .create_flow(flow, "127.0.0.1", "127.0.0.1", &json!({}))
        .unwrap();
    let id = agent.db.add_finding(flow, &finding()).unwrap();
    let t = agent
        .db
        .add_traffic(flow, &traffic(&format!("http://{addr}/"), "ok"))
        .unwrap();
    agent
        .db
        .link_finding_traffic(id, t.id, "proof", "")
        .unwrap();

    let ctx = agent.tool_ctx(Some(flow), false).unwrap();
    let summary = verify::verify_flow(&agent, flow, &ctx).await.unwrap();
    assert_eq!(summary.reproduced, 1, "{summary:?}");
    assert_eq!(summary.needs_review, 0);

    let f = &agent.db.findings_for_flow(flow).unwrap()[0];
    assert_eq!(f.status, "open");
    assert_eq!(f.judge.as_deref(), Some("reproduced 2/2"));
}

#[tokio::test]
async fn an_unreproducible_finding_is_downgraded() {
    let agent = agent("closed");
    let flow = "flw_reproduce_closed";
    agent
        .db
        .create_flow(flow, "127.0.0.1", "127.0.0.1", &json!({}))
        .unwrap();
    let id = agent.db.add_finding(flow, &finding()).unwrap();
    // Port 1 refuses the replay, so neither attempt can match.
    let t = agent
        .db
        .add_traffic(flow, &traffic("http://127.0.0.1:1/", "ok"))
        .unwrap();
    agent
        .db
        .link_finding_traffic(id, t.id, "proof", "")
        .unwrap();

    let ctx = agent.tool_ctx(Some(flow), false).unwrap();
    let summary = verify::verify_flow(&agent, flow, &ctx).await.unwrap();
    assert_eq!(summary.needs_review, 1, "{summary:?}");

    let f = &agent.db.findings_for_flow(flow).unwrap()[0];
    assert_eq!(f.status, "needs-review");
    assert_eq!(f.judge.as_deref(), Some("did not reproduce 2/2"));
}
