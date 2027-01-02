use lantern_agent::intent::EngagementProfile;
use lantern_agent::prompts;
use lantern_agent::roles::{role, roles, RoleId};
use lantern_core::config::Config;
use lantern_tools::registry::Registry;

#[test]
fn system_and_worker_prompts_carry_the_operator_policy() {
    let system = prompts::system(
        role(RoleId::Pentester),
        "example.com",
        "example.com",
        true,
        EngagementProfile::WebApp,
    );
    for needle in [
        "OPERATOR DECISION POLICY",
        "ops_classify",
        "ops_next",
        "ops_state",
        "identity_plan",
        "cashier_check",
        "egress",
        "Never repeat the same action signature twice",
        "Stop only when the objective is proven",
    ] {
        assert!(system.contains(needle), "system prompt missing {needle}");
    }
    let contract = prompts::autonomous_contract();
    assert!(contract.contains("OPERATOR DECISION POLICY"));
    assert!(contract.contains("ops_next"));
}

#[test]
fn operator_tools_are_registered_and_reachable_by_active_roles() {
    let cfg = Config::load().unwrap();
    let reg = Registry::new(&cfg).unwrap();
    for name in [
        "ops_classify",
        "ops_next",
        "ops_state",
        "identity_plan",
        "cashier_check",
        "egress",
    ] {
        assert!(reg.get(name).is_some(), "tool {name} is not registered");
    }
    for role in roles() {
        if role.id == RoleId::Pentester || role.id == RoleId::Researcher {
            for name in [
                "ops_classify",
                "ops_next",
                "ops_state",
                "identity_plan",
                "cashier_check",
                "egress",
            ] {
                assert!(
                    role.focus.contains(&name),
                    "{} focus missing {name}",
                    role.id
                );
            }
        }
    }
}
