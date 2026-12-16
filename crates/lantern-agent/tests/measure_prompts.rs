//! What a model call costs before the conversation has said anything.
//!
//! The budget (`LANTERN_TOKEN_BUDGET`, 6,000 by default) only counts the
//! working set: the system prompt and the tool schemas are on top of it, on
//! every single request. This test measures both so prompt bloat is caught
//! here instead of at the end of a bill, and prints the numbers with
//! `cargo test --test measure_prompts -- --nocapture`.
//!
//! Tool schemas are scoped to each role's own `focus` (`Registry::defs_for`),
//! matching what `run_role` actually sends - not the whole registry. That
//! matters here specifically: a flat "every tool, every role" measurement
//! means the fixed overhead grows every time *any* tool is added, even one
//! only the pentester role ever sees, and this test would eventually fail
//! for a researcher-only addition that costs the researcher role nothing.
//!
//! Orchestrator and planner are measured separately, not folded into
//! `worst`: they have an empty `focus` and never call `with_tools` at all
//! (`plan_phase`/`planner_phase` use a plain `agent.complete()`, not
//! `role_loop`) - `defs_for(&[])`'s "empty focus falls back to everything"
//! rule exists for a future caller with no declared focus, not for these
//! two, whose real tool-schema cost on every request is zero. Measuring
//! them against the full registry would make this test fail every time any
//! tool is added anywhere, for a cost neither role ever actually pays.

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
            // orchestrator/planner: no tool-calling loop, no schema cost -
            // see the module doc comment for why this isn't folded into `worst`.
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

    // The conversation has to own most of the budget: schemas plus system
    // prompt sit on top of the 6,000-token working set, so the cap keeps the
    // fixed prefix from dominating the request. The pentester's cap sits above
    // the other roles' because it alone carries the AD/Impacket-style tool set
    // (host_getuserspns/host_getnpusers/host_crackmapexec/host_bloodhound),
    // kube-hunter, and the cloud/container exposure checks on top of
    // everything it already had - real, intentional capability cost, not
    // drift. The pentester also gained the skill index and `skill_load` (the
    // audit and reverse-engineering methodologies are core to its mission).
    // The 0.6.0 operating contract (scope, working loop, evidence standard,
    // untrusted tool output, communication) adds ~500 tokens per role; the
    // native protocol/web probes (postgres_probe, smtp_probe, tcp_banner,
    // tls_versions, sqli_probe, idor_probe) are real capability and add their
    // schemas only to the pentester. The structured injection validators
    // (xss_probe, ssti_probe, auth_compare) add three more real schemas to
    // that same role, so the ceiling moved with the capability: 8,600 keeps
    // the fixed prefix bounded while leaving the working set for the
    // conversation.
    // The canonical model prompt (identity/product information, instruction
    // authority, responsibilities, team roster, capabilities catalog,
    // self-protection) adds roughly a thousand tokens of fixed prefix per
    // role. That is deliberate capability, in the same documented series as
    // the bumps above: the prompt now carries the whole operating charter
    // every surface shares, instead of each role re-deriving it. The
    // ceiling moved 8,600 -> 9,800 to match, leaving the 6,000-token working
    // set for the conversation itself.
    assert!(
        worst <= 9_800,
        "the fixed overhead of a call is now {worst} tokens - either shrink the \
         prompts, narrow a role's focus, or move LANTERN_TOKEN_BUDGET"
    );
    assert!(!all.is_empty(), "the registry lost its tools");
}

#[test]
fn role_scoped_schemas_are_never_larger_than_the_full_registry() {
    // Confirms defs_for is actually doing its job here, not just compiling:
    // every role's scoped schema cost must be <= what sending everything
    // would have cost, and strictly less for any role with a real focus list.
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
