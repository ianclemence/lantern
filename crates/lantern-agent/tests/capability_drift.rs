

use lantern_agent::intent::EngagementProfile;
use lantern_agent::prompts::engagement_addendum;
use lantern_agent::roles::roles;
use lantern_core::config::Config;
use lantern_tools::registry::Registry;
use lantern_tools::tools::host::host_tool_names;
use std::collections::HashSet;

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

    let text = std::fs::read_to_string(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/README.md"),
    )
    .or_else(|_| {
        std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/exploitation.md"
        ))
    })
    .expect("capability docs are readable");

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
        checked > 2,
        "capability docs parsed only {checked} tool names"
    );
}

#[test]
fn docs_folder_contains_only_markdown_guides() {
    let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs"));
    let mut guides = 0usize;
    for entry in std::fs::read_dir(dir).expect("docs dir") {
        let path = entry.expect("entry").path();
        assert!(
            path.extension().and_then(|e| e.to_str()) == Some("md"),
            "docs contains a non-guide file: {}",
            path.display()
        );
        let text = std::fs::read_to_string(&path).expect("guide readable");
        assert!(
            text.lines().any(|line| line.starts_with("# ")),
            "{} has no guide heading",
            path.display()
        );
        guides += 1;
    }
    assert!(guides >= 15, "expected the guide set, found {guides} files");
}
