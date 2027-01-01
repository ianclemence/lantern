use lantern_llm::models::parse_target;
use lantern_llm::openai_compat::Dialect;
use lantern_llm::provider::Effort;
use lantern_llm::util::{extract_json, plain_text, strip_fences};
use proptest::prelude::*;
use serde_json::Value;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn extract_json_finds_objects_and_arrays_after_prose(
        prefix in "[a-z ]{0,80}",
        suffix in "[a-z ]{0,80}",
        key in "[a-z]{1,8}",
        value in "[a-zA-Z0-9 ._-]{0,40}",
        is_array in any::<bool>(),
    ) {
        let payload = if is_array {
            serde_json::json!([value]).to_string()
        } else {
            serde_json::json!({key: value}).to_string()
        };
        let text = format!("{prefix} {payload} {suffix}");
        let parsed: Value = extract_json(&text).unwrap();
        let expected: Value = serde_json::from_str(&payload).unwrap();
        prop_assert_eq!(parsed, expected);
    }

    #[test]
    fn strip_fences_round_trips_any_json_value(
        value in "[a-zA-Z0-9 ]{0,30}",
        lang in prop_oneof![Just(""), Just("json"), Just("JSON")],
        outer in "[ \\n\\t]{0,8}",
    ) {
        let body = serde_json::json!({"v": value}).to_string();
        let fenced = format!("{outer}```{lang}\n{body}\n```{outer}");
        let stripped = strip_fences(&fenced);
        prop_assert_eq!(stripped.clone(), body.clone());
        prop_assert_eq!(strip_fences(&stripped), stripped.clone());
        prop_assert_eq!(plain_text(&fenced), body.clone());
    }

    #[test]
    fn effort_aliases_map_to_one_canonical_variant(raw in ".{0,40}") {
        let aliases: [(&[&str], Effort); 7] = [
            (&["off", "none", "false", "0"], Effort::Off),
            (&["minimal", "min"], Effort::Minimal),
            (&["low"], Effort::Low),
            (&["medium", "med", "default", "auto"], Effort::Medium),
            (&["high"], Effort::High),
            (&["xhigh", "x-high"], Effort::XHigh),
            (&["max", "ultra"], Effort::Max),
        ];
        let norm = raw.trim().to_ascii_lowercase();
        let expected = aliases
            .iter()
            .find(|(names, _)| names.contains(&norm.as_str()))
            .map(|(_, effort)| *effort);
        prop_assert_eq!(Effort::parse(&raw), expected);
        for (names, effort) in aliases {
            prop_assert_eq!(Effort::parse(effort.as_str()), Some(effort));
            prop_assert_eq!(effort.to_string(), effort.as_str());
            for alias in names {
                prop_assert_eq!(Effort::parse(alias), Some(effort));
                prop_assert_eq!(Effort::parse(&format!(" {} ", alias.to_ascii_uppercase())), Some(effort));
            }
        }
    }

    #[test]
    fn model_targets_keep_unknown_slashes_in_the_model(
        model in "[A-Za-z0-9][A-Za-z0-9._/:-]{0,40}",
        known in prop_oneof![Just("deepseek"), Just("openai"), Just("anthropic"), Just("numes")],
        current in prop_oneof![Just("openai"), Just("anthropic"), Just("numes")],
    ) {
        let (provider, parsed) = parse_target(&format!("{known}:{model}"), current);
        prop_assert_eq!(provider, known);
        prop_assert_eq!(parsed, model.clone());
        let (provider, parsed) = parse_target(&format!("{known}/{model}"), current);
        prop_assert_eq!(provider, known);
        prop_assert_eq!(parsed, model.clone());
        let unknown = format!("meta/{model}");
        let (provider, parsed) = parse_target(&unknown, current);
        prop_assert_eq!(provider, current);
        prop_assert_eq!(parsed, unknown);
    }
}

#[test]
fn effort_budgets_grow_with_effort_level() {
    let all = Effort::ALL;
    for pair in all.windows(2) {
        assert!(pair[1].token_budget() >= pair[0].token_budget());
        assert_ne!(pair[1].as_str(), pair[0].as_str());
    }
    assert_eq!(Effort::Off.token_budget(), 0);
    assert!(Effort::Max.token_budget() > Effort::High.token_budget());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn dialect_parsers_accept_only_canonical_names(raw in ".{0,60}") {
        let cases = [
            ("openai", Dialect::OpenAi),
            ("deepseek", Dialect::DeepSeek),
            ("openrouter", Dialect::OpenRouter),
            ("qwen", Dialect::Qwen),
            ("thinking_toggle", Dialect::ThinkingToggle),
            ("no_reasoning", Dialect::NoReasoning),
        ];
        let expected = cases.iter().find(|(name, _)| *name == raw).map(|(_, value)| *value);
        prop_assert_eq!(Dialect::parse(&raw), expected);
        for (name, value) in cases {
            prop_assert_eq!(Dialect::parse(name), Some(value));
            prop_assert_eq!(Dialect::parse(&name.to_ascii_uppercase()), None);
        }
    }
}
