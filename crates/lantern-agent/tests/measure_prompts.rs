

use lantern_agent::prompts;
use lantern_agent::roles::roles;
use lantern_core::config::Config;
use lantern_tools::registry::Registry;

#[test]
fn the_fixed_overhead_of_a_call_stays_small() {
    let cfg = Config::load().unwrap();
    let reg = Registry::new(&cfg).unwrap();
    let all = reg.defs();
    println!(
        "registry     : {} tools total (not all sent to every role - see below)",
        all.len()
    );

    let scope = "example.com, 104.20.23.154/32, 172.66.147.243/32";
    let mut worst = 0usize;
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

        let defs = reg.defs_for(r.focus);
        let schema: usize = defs
            .iter()
            .map(|d| (d.wire().to_string().len() + 3) / 4)
            .sum();
        let overhead = schema + sys_tokens;
        worst = worst.max(overhead);
        println!(
            "role {:11}: {:>4} tool(s) focused (~{:>4} tokens) + {:>4} tokens system \
             = {:>4} tokens before the first word",
            r.id.as_str(),
            defs.len(),
            schema,
            sys_tokens,
            overhead
        );
    }

    assert!(
        worst <= 18_000,
        "the fixed overhead of a call is now {worst} tokens - either shrink the \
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
            .defs_for(r.focus)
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
