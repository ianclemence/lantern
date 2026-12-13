//! End-to-end checks for the supervisor graph: a flow records durable phase
//! checkpoints, and resuming an existing flow continues from that checkpoint
//! instead of restarting the assessment.

use lantern_agent::graph::{Phase, Supervisor};
use lantern_agent::{run_flow, AgentCtx, FlowOptions};
use lantern_core::config::{Config, Paths};

fn config(tag: &str) -> Config {
    let root = std::env::temp_dir().join(format!("lantern-resume-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mut c = Config::load().unwrap();
    c.paths = Paths::new(root);
    c
}

fn agent(tag: &str) -> AgentCtx {
    AgentCtx::new(config(tag), "example.com", true).expect("dry-run agent")
}

#[tokio::test]
async fn autonomous_flow_reaches_done_and_resume_does_not_duplicate_goals() {
    let agent = agent("auto");
    let opts = FlowOptions::new("example.com", "example.com")
        .autonomous()
        .rounds(1)
        .workers(1);
    let first = run_flow(&agent, opts).await.expect("first run");

    let checkpoint = Supervisor::load_or_start(&agent.db, &first.flow_id).unwrap();
    assert_eq!(
        checkpoint.at(),
        Phase::Done,
        "a finished flow must checkpoint at done"
    );

    let goals_before = agent.db.goals_for_flow(&first.flow_id).unwrap().len();
    assert!(goals_before >= 2, "dry-run decomposition creates goals");

    let resumed = run_flow(
        &agent,
        FlowOptions::new("example.com", "example.com")
            .autonomous()
            .rounds(1)
            .workers(1)
            .resume(&first.flow_id),
    )
    .await
    .expect("resume run");

    assert_eq!(resumed.flow_id, first.flow_id, "resume reuses the flow");
    assert_eq!(
        agent.db.goals_for_flow(&first.flow_id).unwrap().len(),
        goals_before,
        "resume must not re-run goal decomposition"
    );
    assert_eq!(
        Supervisor::load_or_start(&agent.db, &first.flow_id)
            .unwrap()
            .at(),
        Phase::Done
    );
}

#[tokio::test]
async fn resume_from_assess_skips_the_assessment_and_writes_the_report() {
    let agent = agent("from-assess");
    let flow_id = "flw_resume_assess";
    agent
        .db
        .create_flow(
            flow_id,
            "example.com",
            "example.com",
            &serde_json::json!({}),
        )
        .unwrap();
    agent
        .db
        .add_goal(flow_id, "Map the reachable surface", 5)
        .unwrap();
    // Simulate a crash after the assessment node but before the report node.
    let mut sup = Supervisor::load_or_start(&agent.db, flow_id).unwrap();
    sup.complete(&agent.db, Phase::Assess, 0, 4, "assessment done")
        .unwrap();

    let out = run_flow(
        &agent,
        FlowOptions::new("example.com", "example.com").resume(flow_id),
    )
    .await
    .expect("resume run");

    assert_eq!(out.flow_id, flow_id);
    assert_eq!(out.steps, 0, "no assessment step is replayed");
    assert_eq!(out.tool_calls, 0, "no tool is replayed");
    assert!(out.report.is_some(), "the report node still runs");
    assert_eq!(
        Supervisor::load_or_start(&agent.db, flow_id).unwrap().at(),
        Phase::Done
    );
    // The open goal keeps the run `partial`, not `completed`.
    assert_eq!(
        agent.db.get_flow(flow_id).unwrap().unwrap().status,
        "partial"
    );
}

#[tokio::test]
async fn resuming_an_unknown_flow_is_an_error() {
    let agent = agent("unknown");
    let err = run_flow(
        &agent,
        FlowOptions::new("example.com", "example.com").resume("flw_does_not_exist"),
    )
    .await
    .expect_err("unknown flow must not resume");
    assert!(
        format!("{err:#}").contains("cannot resume unknown flow"),
        "unexpected error: {err:#}"
    );
}
