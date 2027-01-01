use lantern_core::config::{Config, Paths};
use lantern_core::scope::{authority_host, Scope};
use lantern_core::storage::graph::host_of;
use lantern_core::storage::models::{
    FlowStatus, NewFinding, NodeState, QueueStatus, Severity,
};
use lantern_core::storage::Db;
use proptest::prelude::*;
use serde_json::json;

fn db(tag: &str) -> (Db, std::path::PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "lantern-bugs-{}-{tag}-{}",
        std::process::id(),
        std::thread::current()
            .name()
            .unwrap_or("t")
            .replace("::", "_")
    ));
    let _ = std::fs::remove_dir_all(&root);
    let mut config = Config::load().unwrap();
    config.paths = Paths::new(root.clone());
    config.paths.ensure().unwrap();
    (Db::open(&config.paths.db()).unwrap(), root)
}

fn finding(title: &str) -> NewFinding {
    NewFinding {
        title: title.into(),
        severity: Severity::Low,
        asset: "example.com".into(),
        port: None,
        proto: None,
        description: "d".into(),
        evidence: None,
        remediation: None,
        confidence: Some(0.8),
        judge: None,
    }
}

const FLOW_LABELS: [(&str, FlowStatus); 6] = [
    ("created", FlowStatus::Created),
    ("running", FlowStatus::Running),
    ("completed", FlowStatus::Completed),
    ("failed", FlowStatus::Failed),
    ("aborted", FlowStatus::Aborted),
    ("partial", FlowStatus::Partial),
];
const SEVERITY_LABELS: [(&str, Severity); 5] = [
    ("info", Severity::Info),
    ("low", Severity::Low),
    ("medium", Severity::Medium),
    ("high", Severity::High),
    ("critical", Severity::Critical),
];
const NODE_LABELS: [(&str, NodeState); 5] = [
    ("open", NodeState::Open),
    ("running", NodeState::Running),
    ("done", NodeState::Done),
    ("blocked", NodeState::Blocked),
    ("confirmed", NodeState::Confirmed),
];
const QUEUE_LABELS: [(&str, QueueStatus); 4] = [
    ("pending", QueueStatus::Pending),
    ("running", QueueStatus::Running),
    ("done", QueueStatus::Done),
    ("failed", QueueStatus::Failed),
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn text_clip_keeps_a_utf8_suffix_inside_the_budget(
        text in ".{0,800}",
        max_tokens in 0usize..64,
    ) {
        let clipped = lantern_core::text_clip(&text, max_tokens);
        let max_bytes = max_tokens.saturating_mul(4);
        if text.len() <= max_bytes {
            prop_assert_eq!(clipped, text);
        } else {
            let prefix = "[...truncated...]\n";
            prop_assert!(clipped.starts_with(prefix));
            let tail = &clipped[prefix.len()..];
            prop_assert!(tail.len() <= max_bytes);
            prop_assert!(text.ends_with(tail));
            prop_assert!(std::str::from_utf8(clipped.as_bytes()).is_ok());
        }
    }

    #[test]
    fn grouped_round_trips_every_u64(n in any::<u64>()) {
        let s = lantern_core::grouped(n);
        prop_assert_eq!(s.replace(',', ""), n.to_string());
        prop_assert!(!s.starts_with(','));
        prop_assert!(!s.ends_with(','));
        prop_assert!(!s.contains(",,"));
        let groups: Vec<&str> = s.split(',').collect();
        prop_assert!(groups[0].len() >= 1 && groups[0].len() <= 3);
        for group in &groups[1..] {
            prop_assert_eq!(group.len(), 3);
        }
    }

    #[test]
    fn authority_host_normalizes_url_case_port_and_dot(
        label in "[a-z][a-z0-9-]{0,12}",
        tld in "[a-z]{2,8}",
        port in 0u16..65535,
    ) {
        let host = format!("{label}.{tld}");
        prop_assert_eq!(authority_host(&host), host.clone());
        prop_assert_eq!(authority_host(&format!("{host}.")), host.clone());
        prop_assert_eq!(authority_host(&format!("HTTPS://{}.:{port}/x?y#z", host.to_ascii_uppercase())), host.clone());
        prop_assert_eq!(host_of(&format!("http://user@{host}:{port}/a")), host.clone());
        prop_assert_eq!(host_of(&format!("https://{host}./")), host.clone());
    }

    #[test]
    fn scope_metadata_exemption_is_only_canonical(
        label in "[a-z][a-z0-9-]{0,10}",
    ) {
        let apex = format!("{label}.example");
        let scope = Scope::parse(&apex).unwrap();
        prop_assert!(scope.allows(&apex));
        for prefix in [
            "_dmarc",
            "selector._domainkey",
            "_mta-sts",
            "_smtp-tlsrpt",
            "_acme-challenge",
        ] {
            let name = format!("{prefix}.{apex}");
            prop_assert!(scope.allows(&name));
        }
        for prefix in [
            format!("_z{label}"),
            "evil".to_string(),
            "a.b._domainkey".to_string(),
            "_dmarc.evil".to_string(),
        ] {
            let name = format!("{prefix}.{apex}");
            prop_assert!(!scope.allows(&name));
        }
    }

    #[test]
    fn every_stored_enum_variant_round_trips_and_has_no_implicit_aliases(raw in ".{0,60}") {
        let flow = FLOW_LABELS.iter().find(|(label, _)| *label == raw).map(|(_, v)| *v);
        prop_assert_eq!(FlowStatus::parse(&raw), flow);
        let sev = SEVERITY_LABELS.iter().find(|(label, _)| *label == raw).map(|(_, v)| *v);
        prop_assert_eq!(Severity::parse(&raw), sev);
        let node = NODE_LABELS.iter().find(|(label, _)| *label == raw).map(|(_, v)| *v);
        prop_assert_eq!(NodeState::parse(&raw), node);
        let queue = QUEUE_LABELS.iter().find(|(label, _)| *label == raw).map(|(_, v)| *v);
        prop_assert_eq!(QueueStatus::parse(&raw), queue);
        for (label, value) in FLOW_LABELS {
            prop_assert_eq!(FlowStatus::parse(label), Some(value));
            prop_assert_eq!(value.as_str(), label);
            prop_assert_eq!(serde_json::to_string(&value).unwrap(), format!("\"{label}\""));
        }
        for (label, value) in SEVERITY_LABELS {
            prop_assert_eq!(Severity::parse(label), Some(value));
            prop_assert_eq!(value.as_str(), label);
            prop_assert_eq!(serde_json::to_string(&value).unwrap(), format!("\"{label}\""));
        }
        for (label, value) in NODE_LABELS {
            prop_assert_eq!(NodeState::parse(label), Some(value));
            prop_assert_eq!(value.as_str(), label);
            prop_assert_eq!(serde_json::to_string(&value).unwrap(), format!("\"{label}\""));
        }
        for (label, value) in QUEUE_LABELS {
            prop_assert_eq!(QueueStatus::parse(label), Some(value));
            prop_assert_eq!(value.as_str(), label);
            prop_assert_eq!(serde_json::to_string(&value).unwrap(), format!("\"{label}\""));
        }
        let mut ranks: Vec<u8> = SEVERITY_LABELS.iter().map(|(_, v)| v.rank()).collect();
        ranks.sort_unstable();
        prop_assert_eq!(ranks, vec![0, 1, 2, 3, 4]);
    }

    #[test]
    fn queue_options_round_trip_and_keep_legacy_rows_readable(
        target in "[a-z][a-z0-9.-]{0,30}",
        scope in "[a-z][a-z0-9., -]{0,40}",
        offensive in any::<bool>(),
        dry_run in any::<bool>(),
        steps in proptest::option::of(0i64..500),
        options in proptest::option::of(
            prop::collection::vec(any::<i64>(), 0..8)
                .prop_map(|items| json!({"autonomous": true, "turns": items, "note": "x"}))
        ),
    ) {
        let (db, root) = db("queue");
        let job = db
            .enqueue(&target, &scope, None, offensive, dry_run, steps, options.as_ref())
            .unwrap();
        let stored = db.get_queue_job(job.id).unwrap().unwrap();
        prop_assert_eq!(stored.target, target.clone());
        prop_assert_eq!(stored.scope, scope.clone());
        prop_assert_eq!(stored.offensive, offensive);
        prop_assert_eq!(stored.dry_run, dry_run);
        prop_assert_eq!(stored.steps, steps);
        prop_assert_eq!(stored.options, options);
        let legacy = db
            .enqueue(&target, &scope, None, false, false, None, None)
            .unwrap();
        prop_assert_eq!(legacy.options, None);
        prop_assert_eq!(legacy.status, QueueStatus::Pending);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn claiming_queued_jobs_is_ordered_and_exclusive(count in 0usize..12, tag in "[a-z]{1,8}") {
        let (db, root) = db("claim");
        let mut ids = Vec::new();
        for i in 0..count {
            ids.push(
                db.enqueue(&format!("{tag}{i}"), "scope", None, false, false, None, None)
                    .unwrap()
                    .id,
            );
        }
        let mut claimed = Vec::new();
        while let Some(job) = db.claim_next_queued().unwrap() {
            prop_assert!(!claimed.contains(&job.id));
            prop_assert_eq!(job.status, QueueStatus::Running);
            claimed.push(job.id);
        }
        prop_assert_eq!(claimed, ids);
        prop_assert!(db.claim_next_queued().unwrap().is_none());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn invalid_stored_enum_cells_fail_loudly(raw in "[A-Za-z_]{1,20}") {
        prop_assume!(!FLOW_LABELS.iter().any(|(label, _)| *label == raw));
        let (db, root) = db("invalid");
        let flow = db
            .create_flow("flw_bad", "example.com", "example.com", &json!({}))
            .unwrap();
        db.add_finding(&flow.id, &finding("T")).unwrap();
        db.add_node(
            &flow.id,
            None,
            None,
            "fact",
            NodeState::Open,
            "node",
            &json!({}),
            "agent",
            None,
        )
        .unwrap();
        let job = db.enqueue("example.com", "example.com", None, false, false, None, None).unwrap();
        db.with(|c| {
            c.execute("UPDATE flows SET status=?1 WHERE id=?2", rusqlite::params![raw, flow.id])?;
            c.execute("UPDATE findings SET severity=?1", rusqlite::params![raw])?;
            c.execute("UPDATE exploration_nodes SET state=?1", rusqlite::params![raw])?;
            c.execute("UPDATE queue SET status=?1 WHERE id=?2", rusqlite::params![raw, job.id])?;
            Ok(())
        })
        .unwrap();
        prop_assert!(db.get_flow(&flow.id).is_err());
        prop_assert!(db.findings_for_flow(&flow.id).is_err());
        prop_assert!(db.nodes_for_flow(&flow.id, None, None, 10).is_err());
        prop_assert!(db.get_queue_job(job.id).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn memory_caches_follow_add_update_touch_and_forget(tag in "[a-z]{1,10}") {
        let (db, root) = db("memory-cache");
        let scope = format!("scope:{tag}");
        let q_alpha = format!("alpha{tag}");
        let q_omega = format!("omega{tag}");
        let first = db
            .memory_add_full(
                &scope,
                "fact",
                &format!("alpha{tag} shared token"),
                Some(&[1.0, 0.0]),
                50,
                "",
                "",
                "{}",
            )
            .unwrap();
        prop_assert_eq!(db.memory_keyword(&scope, &q_alpha, 10).unwrap().len(), 1);
        prop_assert_eq!(db.memory_vector(&scope, &[1.0, 0.0], 10).unwrap().len(), 1);
        db.memory_add_full(
            &scope,
            "fact",
            &format!("alpha{tag} second row"),
            Some(&[0.8, 0.2]),
            50,
            "",
            "",
            "{}",
        )
        .unwrap();
        prop_assert_eq!(db.memory_keyword(&scope, &q_alpha, 10).unwrap().len(), 2);
        prop_assert_eq!(db.memory_vector(&scope, &[1.0, 0.0], 10).unwrap().len(), 2);
        db.memory_update_text(first, &format!("omega{tag} replaced")).unwrap();
        let after_update = db.memory_keyword(&scope, &q_alpha, 10).unwrap();
        prop_assert_eq!(after_update.len(), 1);
        prop_assert_ne!(after_update[0].id, first);
        prop_assert_eq!(db.memory_keyword(&scope, &q_omega, 10).unwrap().len(), 1);
        db.memory_touch(first).unwrap();
        let touched = db.memory_keyword(&scope, &q_omega, 10).unwrap();
        prop_assert_eq!(touched[0].hits, 1);
        db.memory_forget(&scope).unwrap();
        prop_assert!(db.memory_keyword(&scope, &q_alpha, 10).unwrap().is_empty());
        prop_assert!(db.memory_vector(&scope, &[1.0, 0.0], 10).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(root);
    }
}
