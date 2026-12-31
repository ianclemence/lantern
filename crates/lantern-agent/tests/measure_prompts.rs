

use lantern_agent::prompts;
use lantern_agent::roles::{role, roles, RoleId};
use lantern_core::config::Config;
use lantern_tools::registry::Registry;

#[test]
fn the_fixed_overhead_of_a_call_stays_small() {
    let cfg = Config::load().unwrap();
    let reg = Registry::new(&cfg).unwrap();
    let all = reg.defs();
    println!(
        "registry     : {} tools total (index-only names cost a fraction of a schema)",
        all.len()
    );

    let scope = "example.com, 104.20.23.154/32, 172.66.147.243/32";
    let mut worst = 0usize;
    let mut worst_role = "";
    for r in roles() {
        let system = prompts::system(
            r,
            "example.com",
            scope,
            false,
            lantern_agent::intent::EngagementProfile::General,
        );
        let sys_tokens = (system.len() + 3) / 4;

        if r.focus.is_empty() {

            println!(
                "role {:11}: no tool-calling loop (plain completion) + {:>4} tokens system \
                 = {:>4} tokens before the first word",
                r.id.as_str(),
                sys_tokens,
                sys_tokens
            );
            continue;
        }

        let focused = reg.focused_tools(r.focus);
        let schema: usize = focused
            .defs
            .iter()
            .map(|d| (d.wire().to_string().len() + 3) / 4)
            .sum();
        let empty: usize = focused
            .defs
            .iter()
            .filter(|d| d.parameters == serde_json::json!({}))
            .count();
        assert_eq!(
            empty,
            focused.index_only.len(),
            "{}: every index-only tool must ship without a schema",
            r.id
        );
        let overhead = schema + sys_tokens;
        if overhead > worst {
            worst = overhead;
            worst_role = r.id.as_str();
        }
        println!(
            "role {:11}: {:>4} defs ({} full-schema, {:>4} index-only) ~{:>4} tokens \
             + {:>4} tokens system = {:>4} tokens before the first word",
            r.id.as_str(),
            focused.defs.len(),
            focused.defs.len() - focused.index_only.len(),
            focused.index_only.len(),
            schema,
            sys_tokens,
            overhead
        );
    }

    let pentester = reg.focused_tools(role(RoleId::Pentester).focus);
    let full = pentester.defs.len() - pentester.index_only.len();
    assert!(
        pentester.index_only.len() > full,
        "the pentester must run mostly on the index ({} full vs {} index-only)",
        full,
        pentester.index_only.len()
    );
    assert!(
        worst <= 15_500,
        "the fixed overhead of a call is now {worst} tokens on {worst_role} - either shrink the \
         prompts, narrow a role's focus, or move LANTERN_TOKEN_BUDGET"
    );
    assert!(!all.is_empty(), "the registry lost its tools");
}

#[test]
fn role_scoped_schemas_are_never_larger_than_the_full_registry() {

    let cfg = Config::load().unwrap();
    let reg = Registry::new(&cfg).unwrap();
    let all_tokens: usize = reg
        .defs()
        .iter()
        .map(|d| (d.wire().to_string().len() + 3) / 4)
        .sum();
    for r in roles() {
        let scoped_tokens: usize = reg
            .focused_tools(r.focus)
            .defs
            .iter()
            .map(|d| (d.wire().to_string().len() + 3) / 4)
            .sum();
        assert!(
            scoped_tokens <= all_tokens,
            "{} exceeded the full registry cost",
            r.id
        );
        if !r.focus.is_empty() {
            assert!(
                scoped_tokens < all_tokens,
                "{} has a focus list but was sent every tool's schema anyway",
                r.id
            );
        }
    }
}
