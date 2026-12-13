//! Drift guards between what the model is told, what every role points at, and
//! what the registry actually ships.
//!
//! The failure this prevents is silent: a tool lands in `registry.rs`, but
//! `prompts.rs` keeps telling the model the capability does not exist, so the
//! model either skips a real check or describes one it never ran. A role's
//! `focus` list can also name a tool that no longer exists, which the runtime
//! silently drops from the function schemas.

use lantern_agent::intent::EngagementProfile;
use lantern_agent::prompts::engagement_addendum;
use lantern_agent::roles::roles;
use lantern_core::config::Config;
use lantern_tools::registry::Registry;
use lantern_tools::tools::host::host_tool_names;
use std::collections::HashSet;

/// Native tool names plus every host tool name, regardless of the operator's
/// allowlist. Host tools are only registered when allowlisted, but a role may
/// legitimately focus on one that the current config has not enabled.
fn valid_tool_names() -> HashSet<String> {
    let config = Config::load().expect("config loads");
    let registry = Registry::new(&config).expect("registry builds");
    let mut names: HashSet<String> = registry
        .tools()
        .iter()
        .map(|t| t.name().to_string())
        .filter(|n| !n.starts_with("host_"))
        .collect();
    for name in host_tool_names() {
        names.insert(name.to_string());
    }
    names
}

#[test]
fn every_role_focus_entry_is_a_real_tool() {
    let valid = valid_tool_names();
    for role in roles() {
        for name in role.focus {
            assert!(
                valid.contains(*name),
                "role `{}` focuses on unknown tool `{name}`; \
                 add the tool to the registry or remove it from the focus list",
                role.id
            );
        }
    }
}

#[test]
fn prompts_do_not_deny_registered_capabilities() {
    let web = engagement_addendum(EngagementProfile::WebApp);
    let api = engagement_addendum(EngagementProfile::Api);

    // `api_schema_scan` and `graphql_introspect` are registered, so no prompt
    // may claim they do not exist. Case-insensitive and substring based: the
    // exact phrasing has changed before and will change again.
    for text in [web, api] {
        let lower = text.to_ascii_lowercase();
        for false_claim in [
            "no graphql",
            "no openapi",
            "no schema parser",
            "no openapi/graphql",
            "no graphql-aware",
            "no jwt",
            "no jwt claim",
            "no oauth",
            "no saml",
        ] {
            assert!(
                !lower.contains(false_claim),
                "prompt still claims `{false_claim}` while api_schema_scan/\
                 graphql_introspect are registered:\n{text}"
            );
        }
    }

    // The addenda should name the tools that do exist, and keep stating the
    // gap that is still real.
    assert!(
        web.contains("api_schema_scan"),
        "web addendum omits api_schema_scan"
    );
    assert!(
        web.contains("graphql_introspect"),
        "web addendum omits graphql_introspect"
    );
    assert!(
        web.contains("jwt_analyze"),
        "web addendum omits jwt_analyze"
    );
    assert!(
        api.contains("graphql_introspect"),
        "api addendum omits graphql_introspect"
    );
    assert!(
        api.contains("jwt_analyze"),
        "api addendum omits jwt_analyze"
    );
    assert!(web.contains("sso_probe"), "web addendum omits sso_probe");
    assert!(api.contains("sso_probe"), "api addendum omits sso_probe");
    assert!(
        !api.contains("no structured OAuth/SAML flow tester"),
        "the addendum must not deny the sso_probe capability"
    );
}

fn backticked(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

fn is_snake_identifier(token: &str) -> bool {
    !token.is_empty()
        && token
            .chars()
            .next()
            .map(|c| c.is_ascii_lowercase())
            .unwrap_or(false)
        && token
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

#[test]
fn capability_matrix_only_names_real_tools() {
    let valid = valid_tool_names();
    // External binaries and non-tool identifiers the matrix names in prose.
    let external: HashSet<&str> = [
        "dnsx",
        "feroxbuster",
        "ffuf",
        "gobuster",
        "httpx",
        "katana",
        "masscan",
        "nikto",
        "rustscan",
        "searchsploit",
        "subfinder",
        "whatweb",
        "wpscan",
        "traffic_id",
        "kid",
    ]
    .into_iter()
    .collect();

    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/CAPABILITY_MATRIX.md"
    );
    let text = std::fs::read_to_string(path).expect("capability matrix is readable");

    let mut checked = 0usize;
    for token in backticked(&text) {
        if !is_snake_identifier(token) || external.contains(token) {
            continue;
        }
        checked += 1;
        assert!(
            valid.contains(token),
            "CAPABILITY_MATRIX.md names `{token}`, which is not a registered \
             tool or a known external binary"
        );
    }
    assert!(
        checked > 15,
        "matrix parsing found too few tool names ({checked})"
    );
}
