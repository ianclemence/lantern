use lantern_core::ops::{
    action_signature, classify_response, evaluate_cashier, next_actions, plan_identity,
    ActionKind, BlockerKind, CashierFacts, IdentityFacts, Signal, Stage,
};
use proptest::prelude::*;

#[test]
fn fastlink_replay_pivots_to_public_data_plane_first() {
    let reading = classify_response(
        Some(200),
        r#"{"users":[{"phone":"2547...","balance":120}]}"#,
        None,
    );
    assert!(reading.signals.contains(&Signal::DataPresent));
    let next = next_actions(Stage::Discover, "fastlink", &[], &[]);
    assert_eq!(next[0].action, ActionKind::PivotDataPlane);
    let second = next_actions(
        Stage::Discover,
        "fastlink",
        &[],
        &[
            action_signature(ActionKind::PivotDataPlane, "fastlink"),
            action_signature(ActionKind::PivotDataPlane, "fastlink"),
        ],
    );
    assert_ne!(second[0].action, ActionKind::PivotDataPlane);
}

#[test]
fn betwinner_replay_handles_captcha_then_bep20_cashier() {
    let captcha = classify_response(
        Some(400),
        r#"{"error_code":113,"message":"Captcha error"}"#,
        None,
    );
    assert!(captcha.blockers.contains(&BlockerKind::Captcha));
    let next = next_actions(Stage::Identity, "betwinner", &captcha.blockers, &[]);
    assert_eq!(next[0].action, ActionKind::SolveCaptcha);
    let plan = plan_identity(&IdentityFacts {
        has_email: true,
        has_phone: true,
        captcha_present: true,
        otp_pending: false,
        activation_pending: false,
        logged_in: false,
    });
    assert!(plan.actions.contains(&ActionKind::SolveCaptcha));
    assert!(plan.actions.contains(&ActionKind::Login));
    let cashier = evaluate_cashier(&CashierFacts {
        methods: vec!["usdtbsc".into(), "binancecoinbsc".into()],
        withdraw_methods: vec!["USDTBSC".into(), "binancecoinbsc".into()],
        balance: 0.0,
        destination_chain: "BEP20".into(),
    });
    assert!(cashier.supported.contains(&"usdtbsc".to_string()));
    assert!(cashier.blockers.contains(&BlockerKind::ZeroBalance));
    assert!(cashier.next.contains(&ActionKind::FundAccount));
}

#[test]
fn betfury_replay_distinguishes_pending_activation_and_stale_epoch() {
    let pending = classify_response(Some(403), "403 key_pending_activation", None);
    assert!(pending.blockers.contains(&BlockerKind::PendingActivation));
    let next = next_actions(Stage::Identity, "betfury", &pending.blockers, &[]);
    assert_eq!(next[0].action, ActionKind::ActivateAccount);
    let epoch = classify_response(Some(403), "stale_epoch", None);
    assert!(epoch.blockers.contains(&BlockerKind::StaleEpoch));
    let next = next_actions(Stage::Identity, "betfury", &epoch.blockers, &[]);
    assert_eq!(next[0].action, ActionKind::ActivateAccount);
    let plan = plan_identity(&IdentityFacts {
        has_email: true,
        has_phone: true,
        captcha_present: false,
        otp_pending: false,
        activation_pending: true,
        logged_in: false,
    });
    assert!(plan.actions.contains(&ActionKind::ActivateAccount));
}

#[test]
fn card_replay_routes_proxy_geo_and_hidden_rails() {
    let proxy = classify_response(None, "", Some("connect tunnel via proxy failed"));
    assert!(proxy.blockers.contains(&BlockerKind::ProxyBlock));
    let next = next_actions(Stage::Money, "cards", &proxy.blockers, &[]);
    assert_eq!(next[0].action, ActionKind::RotateEgress);
    let geo = classify_response(
        Some(403),
        "not available in your country",
        None,
    );
    assert!(geo.blockers.contains(&BlockerKind::GeoBlock));
    let next = next_actions(Stage::Money, "cards", &geo.blockers, &[]);
    assert_eq!(next[0].action, ActionKind::RotateEgress);
    let hidden = evaluate_cashier(&CashierFacts {
        methods: vec!["usdtbsc".into()],
        withdraw_methods: vec![],
        balance: 25.0,
        destination_chain: "bsc".into(),
    });
    assert!(hidden.blockers.contains(&BlockerKind::MethodHidden));
    assert!(hidden.next.contains(&ActionKind::SwitchGeoOrAccount));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn response_classification_is_total_and_blockers_are_known(
        status in proptest::option::of(100u16..600),
        body in ".{0,500}",
        error in proptest::option::of(".{0,200}"),
    ) {
        let reading = classify_response(status, &body, error.as_deref());
        for blocker in &reading.blockers {
            prop_assert!(BlockerKind::ALL.contains(blocker));
        }
        prop_assert!(reading.summary.len() <= 500);
    }

    #[test]
    fn next_actions_are_unique_nonempty_and_respect_the_two_strike_rule(
        stage_index in 0usize..7,
        blocker_bits in any::<u32>(),
        target in "[a-z][a-z0-9-]{0,20}",
    ) {
        let stage = Stage::ALL[stage_index];
        let blockers: Vec<BlockerKind> = BlockerKind::ALL
            .iter()
            .enumerate()
            .filter(|(i, _)| blocker_bits & (1u32 << i) != 0)
            .map(|(_, b)| *b)
            .collect();
        let first = next_actions(stage, &target, &blockers, &[]);
        prop_assert!(!first.is_empty());
        let mut seen = std::collections::HashSet::new();
        for rec in &first {
            prop_assert!(seen.insert(rec.signature.clone()));
        }
        let top = first[0].clone();
        if top.action != ActionKind::Stop {
            let blocked = next_actions(
                stage,
                &target,
                &blockers,
                &[top.signature.clone(), top.signature.clone()],
            );
            prop_assert!(blocked.iter().all(|rec| rec.signature != top.signature));
            prop_assert!(!blocked.is_empty());
        }
    }
}
