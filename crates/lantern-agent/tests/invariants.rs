//! Property tests for intent parsing, finding extraction, and reports.
//!
//! See `docs/INVARIANTS.md` for the fix-to-invariant map.

use lantern_agent::findings;
use lantern_agent::intent::{infer_target, parse_intent, resolve_offensive, MAX_ROLE_STEP_BOOST};
use lantern_agent::report;
use lantern_core::config::{Config, Paths};
use lantern_core::scope::Scope;
use lantern_core::storage::models::{NewFinding, NewTraffic};
use lantern_core::storage::Db;
use proptest::prelude::*;
use serde_json::json;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// The inferred scope must always contain the inferred target; otherwise
    /// the first tool call would reject the very target the command named.
    #[test]
    fn inferred_scope_always_contains_the_target(text in ".{0,200}") {
        if let Some(t) = infer_target(&text) {
            prop_assert!(!t.target.is_empty());
            prop_assert!(!t.scope.is_empty());
            let scope = Scope::parse(&t.scope).unwrap();
            prop_assert!(
                scope.allows(&t.target),
                "scope {:?} does not contain target {:?} from {:?}",
                t.scope,
                t.target,
                text
            );
        }
    }

    /// Deterministic intent: the same words always produce the same decisions.
    #[test]
    fn parse_intent_is_deterministic(text in ".{0,500}") {
        let a = parse_intent(&text);
        let b = parse_intent(&text);
        prop_assert_eq!(a.wants_offensive, b.wants_offensive);
        prop_assert_eq!(a.defensive_only, b.defensive_only);
        prop_assert_eq!(&a.signals, &b.signals);
        prop_assert_eq!(&a.roles_hint, &b.roles_hint);
        prop_assert_eq!(&a.role_weight, &b.role_weight);
        prop_assert_eq!(a.engagement_profile, b.engagement_profile);
        prop_assert_eq!(a.step_boosts(), b.step_boosts());
    }

    /// A restraint wins over the flag; a request for active testing without
    /// the flag stays defensive; otherwise the flag decides.
    #[test]
    fn offensive_resolution_is_monotone(text in ".{0,500}", flag: bool) {
        let intent = parse_intent(&text);
        let (effective, warning) = resolve_offensive(flag, &intent);
        if intent.defensive_only {
            prop_assert!(!effective);
            if flag { prop_assert!(warning.is_some()); }
        } else if intent.wants_offensive && !flag {
            prop_assert!(!effective);
            prop_assert!(warning.is_some());
        } else {
            prop_assert_eq!(effective, flag);
        }
    }

    /// Vocabulary can raise a role's budget, never without bound.
    #[test]
    fn step_boosts_are_bounded_and_unique(text in ".{0,1000}") {
        let boosts = parse_intent(&text).step_boosts();
        let mut seen: Vec<lantern_agent::RoleId> = Vec::new();
        for (role, boost) in &boosts {
            prop_assert!(!seen.contains(role), "role {:?} listed twice", role);
            seen.push(*role);
            prop_assert!(*boost >= 1);
            prop_assert!(*boost <= MAX_ROLE_STEP_BOOST);
        }
    }

    /// Extraction is total: arbitrary text never panics, and every finding it
    /// returns is bounded and in the stored vocabulary.
    #[test]
    fn extraction_is_total_and_bounded(text in ".{0,4000}") {
        let out = findings::extract(&text);
        for f in out {
            prop_assert!(!f.title.is_empty() || !f.description.is_empty());
            // `text_clip(_, n)` bounds the kept tail to n*4 bytes and adds a
            // short truncation marker; the bound is bytes, not characters.
            prop_assert!(f.title.len() <= 260);
            prop_assert!(f.description.len() <= 420);
            prop_assert!(["critical", "high", "medium", "low", "info"].contains(&f.severity.as_str()));
            if let Some(c) = f.confidence {
                prop_assert!((0.0..=1.0).contains(&c));
            }
        }
    }

    /// A text without the word "finding" cannot produce a finding; an empty
    /// JSON findings array produces none.
    #[test]
    fn extraction_never_invents(text in "[^fF]{0,2000}") {
        prop_assert!(findings::extract(&text).is_empty());
        let empty = r#"{"findings":[]}"#;
        prop_assert!(findings::extract(empty).is_empty());
    }

    /// Event classification is total: every level/message pair returns either
    /// a limitation, an engine warning, or nothing, and never panics.
    #[test]
    fn event_classification_is_total(
        level in "(info|warn|error|debug|trace)",
        message in ".{0,500}",
    ) {
        let _ = report::classify_event(&level, &message);
        if level == "info" {
            prop_assert!(report::classify_event(&level, &message).is_none());
        }
    }

    /// Planner dedup is stable under its own normalization.
    #[test]
    fn intent_key_is_idempotent(text in ".{0,300}") {
        let once = lantern_agent::autonomy::intent_key(&text);
        prop_assert_eq!(lantern_agent::autonomy::intent_key(&once), once);
    }

    /// Mandatory-goal extraction never emits the same key twice, however many
    /// times a service or class is named.
    #[test]
    fn explicit_goals_are_unique(text in ".{0,2000}") {
        let goals = lantern_agent::autonomy::explicit_goal_candidates(&text, "example.com");
        let mut keys = std::collections::HashSet::new();
        for g in goals {
            prop_assert!(keys.insert(g.key.clone()), "duplicate key {}", g.key);
            prop_assert!(!g.text.is_empty());
        }
    }
}

fn db(tag: &str) -> (Db, std::path::PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "lantern-agent-inv-{}-{tag}-{}",
        std::process::id(),
        std::thread::current()
            .name()
            .unwrap_or("t")
            .replace("::", "_")
    ));
    let _ = std::fs::remove_dir_all(&root);
    let mut config = Config::load().unwrap();
    config.paths = Paths::new(root.clone());
    config.paths.set_published_reports(root.join("published"));
    config.paths.ensure().unwrap();
    (Db::open(&config.paths.db()).unwrap(), root)
}

fn traffic(url: &str) -> NewTraffic {
    NewTraffic {
        node_id: None,
        source: "http_probe".into(),
        method: "GET".into(),
        url: url.into(),
        request_headers: json!({}),
        request_body: String::new(),
        status: 200,
        response_headers: json!({}),
        response_body: "ok".into(),
        content_type: "text/html".into(),
        request_hash: "a".into(),
        response_hash: "b".into(),
        request_bytes: 0,
        response_bytes: 2,
        truncated: false,
    }
}

fn finding(title: &str, asset: &str) -> NewFinding {
    NewFinding {
        title: title.into(),
        severity: "low".into(),
        asset: asset.into(),
        port: None,
        proto: None,
        description: "d".into(),
        evidence: None,
        remediation: None,
        confidence: Some(0.8),
        judge: None,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// A report contains every finding it was given, every bound exchange,
    /// and every retest, and an empty flow says so instead of pretending.
    #[test]
    fn report_is_complete(
        count in 0usize..12,
        with_traffic in 0usize..6,
        with_retest in 0usize..6,
    ) {
        let (db, root) = db("report");
        let flow = db
            .create_flow("flw_rep", "example.com", "example.com", &json!({}))
            .unwrap();
        let mut titles = Vec::new();
        let mut traffic_ids = Vec::new();
        for i in 0..with_traffic.min(count) {
            traffic_ids.push(
                db.add_traffic(&flow.id, &traffic(&format!("https://example.com/{i}")))
                    .unwrap()
                    .id,
            );
        }
        for i in 0..count {
            let title = format!("Finding number {i} unique");
            let id = db.add_finding(&flow.id, &finding(&title, "example.com")).unwrap();
            if let Some(t) = traffic_ids.get(i % traffic_ids.len().max(1)) {
                let _ = db.link_finding_traffic(id, *t, "proof", "n");
            }
            if i < with_retest.min(count) {
                let _ = db.add_retest(id, "reproduced", "still there", None);
            }
            titles.push(title);
        }
        let text = report::build(&db, &flow.id).unwrap();
        if count == 0 {
            prop_assert!(text.contains("_No findings were recorded._"));
        }
        for title in &titles {
            prop_assert!(text.contains(title), "report omitted {title:?}");
        }
        if with_traffic.min(count) > 0 {
            prop_assert!(text.contains("Captured evidence"));
            prop_assert!(text.contains("response sha256"));
        }
        if with_retest.min(count) > 0 {
            prop_assert!(text.contains("Retest"));
            prop_assert!(text.contains("reproduced"));
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// A published report lands under the configured root and can be written
    /// more than once without corrupting the file.
    #[test]
    fn report_write_is_repeatable(count in 0usize..5) {
        let (db, root) = db("write");
        let mut config = Config::load().unwrap();
        config.paths = Paths::new(root.clone());
        config.paths.set_published_reports(root.join("published"));
        config.paths.ensure().unwrap();
        let flow = db
            .create_flow("flw_w", "example.com", "example.com", &json!({}))
            .unwrap();
        for i in 0..count {
            db.add_finding(&flow.id, &finding(&format!("T{i}"), "example.com"))
                .unwrap();
        }
        let first = report::write(&config, &db, &flow.id).unwrap();
        let second = report::write(&config, &db, &flow.id).unwrap();
        prop_assert_eq!(&first, &second);
        prop_assert!(first.starts_with(root.join("published")));
        prop_assert!(first.exists());
        let body = std::fs::read_to_string(&first).unwrap();
        prop_assert_eq!(body.matches("### ").count(), count);
        let _ = std::fs::remove_dir_all(root);
    }
}
