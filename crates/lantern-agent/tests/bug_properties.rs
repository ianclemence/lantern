use lantern_agent::classify::{limitation_markers, EVENT_ENGINE_MARKERS, EVENT_LIMITATION_MARKERS};
use lantern_agent::findings::{extract, severity_norm};
use lantern_agent::graph::Phase;
use lantern_agent::roles::RoleId;
use lantern_agent::intent::condense_directive;
use lantern_agent::report::{classify_event, EventClass};
use lantern_agent::router::{is_provider_exhausted, is_transient, RetryPolicy};
use lantern_core::storage::models::Severity;
use proptest::prelude::*;
use serde_json::json;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn severity_normalization_is_total_and_prefix_driven(raw in ".{0,80}") {
        let s = raw.trim().to_ascii_lowercase();
        let expected = if s.starts_with("crit") {
            Severity::Critical
        } else if s.starts_with("high") {
            Severity::High
        } else if s.starts_with("med") {
            Severity::Medium
        } else if s.starts_with("low") {
            Severity::Low
        } else {
            Severity::Info
        };
        prop_assert_eq!(severity_norm(&raw), expected);
        prop_assert_eq!(severity_norm(&format!("  {}  ", raw.to_ascii_uppercase())), expected);
    }

    #[test]
    fn finding_json_round_trips_through_prose_and_fences(
        title in "[A-Za-z][A-Za-z0-9 ]{0,39}",
        description in "[A-Za-z0-9 .,:/_-]{1,100}",
        asset in "[a-z][a-z0-9.-]{1,30}",
        severity in prop_oneof![
            Just("critical".to_string()),
            Just("HIGH".to_string()),
            Just("Medium".to_string()),
            Just("low".to_string()),
            Just("urgent".to_string()),
        ],
        confidence in 0.0f64..1.0,
        prefix in "[^{}\\[\\]]{0,40}",
        suffix in "[^{}\\[\\]]{0,40}",
        prose in any::<bool>(),
    ) {
        let finding = json!({
            "title": title,
            "description": description,
            "asset": asset,
            "severity": severity,
            "confidence": confidence,
        });
        let payload = if prose {
            json!({"findings": [finding]}).to_string()
        } else {
            finding.to_string()
        };
        let text = if prose {
            format!("{prefix}\n```json\n{payload}\n```\n{suffix}")
        } else {
            format!("finding: {prefix} {payload} {suffix}")
        };
        let out = extract(&text);
        prop_assert_eq!(out.len(), 1);
        prop_assert_eq!(&out[0].title, title.trim());
        prop_assert_eq!(&out[0].description, description.trim());
        prop_assert_eq!(out[0].severity, severity_norm(&severity));
        let got = out[0].confidence.unwrap();
        prop_assert!((got - confidence.clamp(0.0, 1.0)).abs() < 1e-12);
    }

    #[test]
    fn finding_extraction_is_bounded_for_arbitrary_payloads(text in ".{0,4000}") {
        let out = extract(&text);
        for f in out {
            prop_assert!(f.title.len() <= 240);
            prop_assert!(f.description.len() <= 1600);
            prop_assert!(f.severity.rank() <= 4);
            if let Some(c) = f.confidence {
                prop_assert!((0.0..=1.0).contains(&c));
            }
        }
    }

    #[test]
    fn event_limitation_markers_always_classify_as_limitations(
        prefix in "[a-z ]{0,40}",
        suffix in "[a-z ]{0,40}",
        level in "(warn|error|debug|trace|warning)",
    ) {
        prop_assert!(!EVENT_LIMITATION_MARKERS.is_empty());
        let marker = EVENT_LIMITATION_MARKERS[0];
        let message = format!("{prefix}{marker}{suffix}");
        prop_assert_eq!(classify_event(&level, &message), Some(EventClass::Limitation));
        for marker in EVENT_LIMITATION_MARKERS {
            let message = format!("{prefix}{marker}{suffix}");
            prop_assert_eq!(classify_event("warn", &message), Some(EventClass::Limitation));
        }
        for marker in EVENT_ENGINE_MARKERS {
            prop_assert!(!EVENT_LIMITATION_MARKERS.iter().any(|m| marker.to_ascii_lowercase().contains(m)));
        }
        prop_assert_eq!(classify_event("info", &format!("{prefix}{marker}{suffix}")), None);
    }

    #[test]
    fn clean_messages_are_engine_warnings_not_limitations(noise in "[xyz]{0,30}") {
        prop_assert_eq!(classify_event("warn", &noise), Some(EventClass::EngineWarning));
        prop_assert!(limitation_markers().iter().all(|m| !noise.contains(m)));
        prop_assert!(EVENT_LIMITATION_MARKERS.iter().all(|m| !noise.contains(m)));
        prop_assert!(EVENT_ENGINE_MARKERS.iter().all(|m| !noise.contains(m)));
    }

    #[test]
    fn retry_backoff_is_monotone_and_capped(base_ms in 0u64..5000, attempt in 0u32..40) {
        let policy = RetryPolicy { attempts: 20, base_ms };
        let shift = attempt.saturating_sub(1).min(6);
        let expected = base_ms.saturating_mul(1u64 << shift).min(8_000);
        prop_assert_eq!(policy.delay_ms(attempt), expected);
        prop_assert!(policy.delay_ms(attempt) <= 8_000);
        prop_assert!(policy.delay_ms(attempt + 1) >= policy.delay_ms(attempt));
    }

    #[test]
    fn transient_and_exhausted_classification_is_case_insensitive(
        prefix in "[a-z ]{0,20}",
        suffix in "[a-z ]{0,20}",
    ) {
        for marker in [
            "429", "500", "502", "503", "504", "rate limit", "too many requests",
            "overloaded", "temporarily unavailable", "service unavailable", "timed out",
            "timeout", "connection reset", "connection closed", "unexpected eof",
            "broken pipe", "error sending request",
        ] {
            let text = format!("{prefix}{}{suffix}", marker.to_ascii_uppercase());
            prop_assert!(is_transient(&text), "{text:?} did not classify transient");
        }
        for marker in [
            "402", "insufficient balance", "insufficient credit", "payment required",
            "insufficient funds",
        ] {
            let text = format!("{prefix}{}{suffix}", marker.to_ascii_uppercase());
            prop_assert!(is_provider_exhausted(&text));
        }
        let clean = format!("{prefix}xyz{suffix}");
        prop_assert!(!is_transient(&clean));
        prop_assert!(!is_provider_exhausted(&clean));
    }

    #[test]
    fn directive_condensing_keeps_prefix_and_marks_truncation(
        text in ".{0,400}",
        max_chars in 0usize..120,
    ) {
        let trimmed = text.trim();
        let out = condense_directive(&text, max_chars);
        if trimmed.chars().count() <= max_chars {
            prop_assert_eq!(out, trimmed);
        } else {
            let head: String = trimmed.chars().take(max_chars).collect();
            prop_assert!(out.starts_with(&head));
            prop_assert!(out.contains("directive truncated"));
        }
    }
}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn role_parsers_accept_only_canonical_names(raw in ".{0,60}") {
        let norm = raw.trim().to_ascii_lowercase();
        let expected = RoleId::ALL.iter().copied().find(|role| role.as_str() == norm);
        prop_assert_eq!(RoleId::parse(&raw), expected);
        for role in RoleId::ALL {
            prop_assert_eq!(RoleId::parse(role.as_str()), Some(role));
            prop_assert_eq!(role.to_string(), role.as_str());
            prop_assert_eq!(RoleId::parse(&format!(" {} ", role.as_str().to_ascii_uppercase())), Some(role));
        }
    }

    #[test]
    fn phase_parsers_accept_only_canonical_names(raw in ".{0,60}") {
        let norm = raw.trim().to_ascii_lowercase();
        let expected = Phase::ALL.iter().copied().find(|phase| phase.as_str() == norm);
        prop_assert_eq!(Phase::parse(&raw), expected);
        let mut last = 0u8;
        for phase in Phase::ALL {
            prop_assert_eq!(Phase::parse(phase.as_str()), Some(phase));
            prop_assert_eq!(phase.as_str(), phase.as_str());
            prop_assert!(phase.order() >= last);
            last = phase.order();
        }
    }
}

