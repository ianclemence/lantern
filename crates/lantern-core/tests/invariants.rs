//! Property tests for the invariants behind historical fixes.
//!
//! Every test here is a general statement, not a replay of one bug: the
//! generator explores the input space and proptest shrinks any counterexample
//! it finds. Run with `cargo test -p lantern-core --test invariants`.
//!
//! The mapping from changelog fix to invariant lives in
//! `docs/INVARIANTS.md`.

use lantern_core::config::{Config, Paths};
use lantern_core::scope::Scope;
use lantern_core::storage::models::{NewFinding, NewTraffic};
use lantern_core::storage::{graph::host_of, Db};
use proptest::prelude::*;
use serde_json::json;
use std::net::{Ipv4Addr, Ipv6Addr};

fn in_net_v4(ip: u32, base: u32, prefix: u8) -> bool {
    if prefix == 0 {
        true
    } else {
        let bits = 32 - prefix as u32;
        (ip >> bits) == (base >> bits)
    }
}

fn in_net_v6(ip: u128, base: u128, prefix: u8) -> bool {
    if prefix == 0 {
        true
    } else {
        let bits = 128 - prefix as u32;
        (ip >> bits) == (base >> bits)
    }
}

fn host() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9-]{0,10}(\\.[a-z0-9-]{1,10}){0,2}".prop_map(|s| s.to_string())
}

fn probe() -> impl Strategy<Value = String> {
    prop_oneof![
        host(),
        any::<u32>().prop_map(|v| Ipv4Addr::from(v).to_string()),
        any::<u128>().prop_map(|v| Ipv6Addr::from(v).to_string()),
        any::<u16>().prop_map(|port| format!("example.com:{port}")),
        any::<u16>().prop_map(|port| format!("https://example.com:{port}/path")),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Fix: CIDR scope bypass. A plain address is in scope exactly when the
    /// reference bit test says its network matches a declared network.
    #[test]
    fn ipv4_membership_is_exact(base: u32, prefix in 0u8..=32, ip: u32) {
        let scope = Scope::parse(&format!("{}/{}", Ipv4Addr::from(base), prefix)).unwrap();
        prop_assert_eq!(
            scope.allows(&Ipv4Addr::from(ip).to_string()),
            in_net_v4(ip, base, prefix)
        );
    }

    #[test]
    fn ipv6_membership_is_exact(base: u128, prefix in 0u8..=128, ip: u128) {
        let scope = Scope::parse(&format!("{}/{}", Ipv6Addr::from(base), prefix)).unwrap();
        prop_assert_eq!(
            scope.allows(&Ipv6Addr::from(ip).to_string()),
            in_net_v6(ip, base, prefix)
        );
    }

    /// A CIDR target names a whole range. It is allowed only when the entire
    /// target range falls inside one declared network; a wider target that
    /// happens to share a base address is refused.
    #[test]
    fn cidr_target_is_a_subset(
        entry_base: u32,
        entry_prefix in 0u8..=32,
        target_base: u32,
        target_prefix in 0u8..=32,
    ) {
        let scope = Scope::parse(&format!(
            "{}/{}",
            Ipv4Addr::from(entry_base),
            entry_prefix
        ))
        .unwrap();
        let target = format!("{}/{}", Ipv4Addr::from(target_base), target_prefix);
        let expected = target_prefix >= entry_prefix
            && in_net_v4(target_base, entry_base, entry_prefix);
        prop_assert_eq!(scope.allows(&target), expected, "{}", target);
    }

    /// `render` is a serialization of the scope; reparsing it must not widen
    /// or narrow what the scope accepts.
    #[test]
    fn render_round_trip_preserves_membership(
        net_base: u32,
        net_prefix in 0u8..=32,
        wildcard in host(),
        exact in host(),
        candidate in probe(),
    ) {
        let spec = format!(
            "{}/{} *.{} {}",
            Ipv4Addr::from(net_base),
            net_prefix,
            wildcard,
            exact
        );
        let scope = Scope::parse(&spec).unwrap();
        let reparsed = Scope::parse(&scope.render()).unwrap();
        prop_assert_eq!(scope.allows(&candidate), reparsed.allows(&candidate));
    }

    /// A wildcard covers its apex and true subdomains, never a sibling whose
    /// name merely ends with the same characters.
    #[test]
    fn wildcard_matches_apex_and_subdomains_only(
        suffix in "[a-z][a-z0-9]{1,8}\\.[a-z]{2,6}",
        sub in "[a-z][a-z0-9]{0,8}",
    ) {
        let scope = Scope::parse(&format!("*.{suffix}")).unwrap();
        let apex = scope.allows(&suffix);
        let child = scope.allows(&format!("{sub}.{suffix}"));
        let reversed = scope.allows(&format!("{suffix}.{sub}"));
        let concatenated = scope.allows(&format!("{sub}{suffix}"));
        prop_assert!(apex);
        prop_assert!(child);
        prop_assert!(!reversed);
        prop_assert!(!concatenated);
    }

    /// A trailing dot is the DNS root label. It must not put a host out of
    /// scope, and a URL or port must not widen one.
    #[test]
    fn fqdn_and_url_shapes_do_not_change_membership(host in host()) {
        let scope = Scope::parse(&host).unwrap();
        let dotted = scope.allows(&format!("{host}."));
        let url = scope.allows(&format!("https://{host}./path"));
        let port = scope.allows(&format!("http://{host}:8443/path"));
        prop_assert!(dotted);
        prop_assert!(url);
        prop_assert!(port);
    }
}

// ---------------------------------------------------------------- storage

fn db(tag: &str) -> (Db, std::path::PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "lantern-invariants-{}-{tag}-{}",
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

fn finding(asset: &str) -> NewFinding {
    NewFinding {
        title: "Finding".into(),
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
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Fix: a partial finding must never be possible. A mix of valid and
    /// invalid traffic/asset references either records one finding with only
    /// the references that belong to this flow, or records nothing.
    #[test]
    fn finding_evidence_is_all_or_nothing(
        valid_count in 0usize..4,
        bogus_count in 0usize..3,
        bad_ids in prop::collection::vec(1_000_000i64..1_000_100, 0..3),
    ) {
        let (db, root) = db("finding");
        let flow = db
            .create_flow("flw_inv", "example.com", "example.com", &json!({}))
            .unwrap();
        let other = db
            .create_flow("flw_other", "other.test", "other.test", &json!({}))
            .unwrap();
        let mut valid = Vec::new();
        for i in 0..valid_count {
            valid.push(
                db.add_traffic(&flow.id, &traffic(&format!("https://example.com/{i}")))
                    .unwrap()
                    .id,
            );
        }
        // A real exchange from a sibling flow satisfies the foreign key but
        // must never become evidence for this flow's finding.
        let foreign = db
            .add_traffic(&other.id, &traffic("https://other.test/"))
            .unwrap()
            .id;
        let foreign_asset = db
            .upsert_asset(&other.id, "host", "other.test", None, &json!({}), "test")
            .unwrap()
            .id;
        let mut refs: Vec<(i64, String, String)> = valid
            .iter()
            .map(|id| (*id, "proof".into(), String::new()))
            .chain(std::iter::once((
                foreign,
                "proof".into(),
                String::new(),
            )))
            .collect();
        for id in bad_ids.iter().take(bogus_count) {
            refs.push((*id, "proof".into(), String::new()));
        }
        let result = db.record_finding_with_evidence(
            &flow.id,
            &finding("example.com"),
            &refs,
            &[foreign_asset],
        );
        let findings = db.findings_for_flow(&flow.id).unwrap();
        match result {
            Ok(id) => {
                prop_assert_eq!(findings.len(), 1);
                prop_assert_eq!(findings[0].id, id);
                let linked: Vec<i64> = db
                    .traffic_for_finding(id)
                    .unwrap()
                    .into_iter()
                    .map(|t| t.id)
                    .collect();
                for id in &valid {
                    prop_assert!(linked.contains(id), "valid exchange {id} was dropped");
                }
                prop_assert!(!linked.contains(&foreign), "cross-flow exchange was bound");
                for id in &bad_ids {
                    prop_assert!(!linked.contains(id), "foreign exchange {id} was bound");
                }
                let assets: Vec<i64> = db
                    .assets_for_finding(id)
                    .unwrap()
                    .into_iter()
                    .map(|a| a.id)
                    .collect();
                prop_assert!(
                    !assets.contains(&foreign_asset),
                    "cross-flow asset was anchored"
                );
            }
            Err(_) => prop_assert!(findings.is_empty(), "a failed write left a finding"),
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// Fix: fail-closed goal proof. A finding proves only when at least one
    /// bound exchange has the finding's host (or a subdomain of it).
    #[test]
    fn proof_requires_matching_live_traffic(
        asset in host(),
        urls in prop::collection::vec(host(), 0..4),
    ) {
        let (db, root) = db("proof");
        let flow = db
            .create_flow("flw_inv", "example.com", "example.com", &json!({}))
            .unwrap();
        let f = db.add_finding(&flow.id, &finding(&asset)).unwrap();
        let finding_row = db.findings_for_flow(&flow.id).unwrap().remove(0);
        let mut expected = false;
        for url in &urls {
            let t = db
                .add_traffic(&flow.id, &traffic(&format!("https://{url}/")))
                .unwrap();
            db.link_finding_traffic(f, t.id, "proof", "n").unwrap();
            let want = host_of(&asset);
            let got = host_of(&format!("https://{url}/"));
            if want.is_empty() || got == want || got.ends_with(&format!(".{want}")) {
                expected = true;
            }
        }
        prop_assert_eq!(db.finding_has_live_evidence(&finding_row).unwrap(), expected);
        let _ = std::fs::remove_dir_all(root);
    }

    /// Fix: deleting one flow removes every row it owns and never touches a
    /// sibling flow.
    #[test]
    fn delete_cascade_is_exact(
        traffic_count in 0usize..6,
        finding_count in 0usize..5,
        asset_count in 0usize..5,
    ) {
        let (db, root) = db("delete");
        let keep = db
            .create_flow("flw_keep", "keep.test", "keep.test", &json!({}))
            .unwrap();
        let gone = db
            .create_flow("flw_gone", "gone.test", "gone.test", &json!({}))
            .unwrap();
        for flow in [&keep, &gone] {
            let mut ids = Vec::new();
            for i in 0..traffic_count {
                ids.push(
                    db.add_traffic(&flow.id, &traffic(&format!("https://{}/{}", flow.target, i)))
                        .unwrap()
                        .id,
                );
            }
            for _ in 0..finding_count {
                let id = db.add_finding(&flow.id, &finding(&flow.target)).unwrap();
                if let Some(t) = ids.first() {
                    db.link_finding_traffic(id, *t, "proof", "n").unwrap();
                }
                db.add_retest(id, "reproduced", "n", ids.first().copied())
                    .unwrap();
            }
            for i in 0..asset_count {
                db.upsert_asset(
                    &flow.id,
                    "host",
                    &format!("{}-{i}.{}", flow.id, flow.target),
                    None,
                    &json!({}),
                    "test",
                )
                .unwrap();
            }
        }
        db.delete_flow(&gone.id).unwrap();

        let count = |sql: &str, id: &str| -> i64 {
            db.with(|c| {
                Ok(c.query_row(sql, rusqlite::params![id], |r| r.get(0))?)
            })
            .unwrap()
        };
        for (table, column) in [
            ("flows", "id"),
            ("assets", "flow_id"),
            ("goals", "flow_id"),
            ("traffic", "flow_id"),
            ("exploration_nodes", "flow_id"),
            ("findings", "flow_id"),
            ("constraints", "flow_id"),
        ] {
            prop_assert_eq!(
                count(&format!("SELECT COUNT(*) FROM {table} WHERE {column}=?1"), &gone.id),
                0,
                "table {} kept rows for the deleted flow",
                table
            );
        }
        prop_assert_eq!(
            count("SELECT COUNT(*) FROM flows WHERE id=?1", &keep.id),
            1
        );
        prop_assert_eq!(
            count("SELECT COUNT(*) FROM traffic WHERE flow_id=?1", &keep.id),
            traffic_count as i64
        );
        prop_assert_eq!(
            count("SELECT COUNT(*) FROM findings WHERE flow_id=?1", &keep.id),
            finding_count as i64
        );
        prop_assert_eq!(
            count("SELECT COUNT(*) FROM assets WHERE flow_id=?1", &keep.id),
            asset_count as i64
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// Fix: memory dedup is case- and surrounding-whitespace-insensitive.
    /// The same statement updates one row; a different statement adds one.
    #[test]
    fn memory_dedup_normalizes_case_and_edges(
        body in "[a-zA-Z0-9 ]{1,40}",
        pad_left in "[ ]{0,3}",
        pad_right in "[ ]{0,3}",
    ) {
        let body = body.trim();
        prop_assume!(!body.is_empty());
        let (db, root) = db("memory");
        let first = db
            .memory_add("example.com", "fact", &format!("{pad_left}{body}{pad_right}"), None)
            .unwrap();
        let second = db
            .memory_add(
                "example.com",
                "fact",
                &format!("{}{}{}", pad_left, body.to_ascii_uppercase(), pad_right),
                None,
            )
            .unwrap();
        prop_assert_eq!(first, second, "case/edge variation created a second row");
        prop_assert_eq!(db.memory_count().unwrap(), 1);
        let other = db
            .memory_add("example.com", "fact", &format!("{body} other"), None)
            .unwrap();
        prop_assert_ne!(first, other);
        prop_assert_eq!(db.memory_count().unwrap(), 2);
        let _ = std::fs::remove_dir_all(root);
    }

    /// Fix: schema migration is idempotent and never loses rows. Reopening a
    /// database leaves the version current and every flow readable.
    #[test]
    fn reopening_is_idempotent(flow_count in 1usize..6) {
        let (db, root) = db("reopen");
        for i in 0..flow_count {
            db.create_flow(
                &format!("flw_{i}"),
                "example.com",
                "example.com",
                &json!({"n": i}),
            )
            .unwrap();
        }
        drop(db);
        let db = Db::open(&root.join("lantern.db")).unwrap();
        let version: i64 = db
            .with(|c| Ok(c.query_row("PRAGMA user_version", [], |r| r.get(0))?))
            .unwrap();
        prop_assert_eq!(version, lantern_core::storage::schema::SCHEMA_VERSION);
        prop_assert_eq!(db.list_flows(100).unwrap().len(), flow_count);
        let _ = std::fs::remove_dir_all(root);
    }
}
