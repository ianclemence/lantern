

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleId {
    Orchestrator,
    Planner,
    Researcher,
    Coder,
    Pentester,
    Reflector,
}

impl RoleId {
    pub const ALL: [RoleId; 6] = [
        RoleId::Orchestrator,
        RoleId::Planner,
        RoleId::Researcher,
        RoleId::Coder,
        RoleId::Pentester,
        RoleId::Reflector,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            RoleId::Orchestrator => "orchestrator",
            RoleId::Planner => "planner",
            RoleId::Researcher => "researcher",
            RoleId::Coder => "coder",
            RoleId::Pentester => "pentester",
            RoleId::Reflector => "reflector",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let want = s.trim().to_ascii_lowercase();
        RoleId::ALL.into_iter().find(|r| r.as_str() == want)
    }
}

impl std::fmt::Display for RoleId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Role {
    pub id: RoleId,
    
    pub mission: &'static str,
    
    pub focus: &'static [&'static str],
    
    pub max_steps: usize,
    
    pub emits_findings: bool,
}

static ROLES: [Role; 6] = [
    Role {
        id: RoleId::Orchestrator,
        mission: "Turn the engagement objective into a short written plan.",
        focus: &[],
        max_steps: 1,
        emits_findings: false,
    },
    Role {
        id: RoleId::Planner,
        mission: "Order the plan by risk and effort, naming the tool for each step.",
        focus: &[],
        max_steps: 1,
        emits_findings: false,
    },
    Role {
        id: RoleId::Researcher,
        mission: "Passive reconnaissance only: what exists, what it runs, what it says.",
        focus: &[
            "dns_lookup",
            "subdomain_enum",
            "discovery_sweep",
            "whois",
            "http_probe",
            "http_request",
            "web_crawl",
            "js_analyze",
            "jwt_analyze",
            "tls_inspect",
            "waf_fingerprint",
            "secret_scan",
            "api_schema_scan",
            "graphql_introspect",
            "cloud_bucket_check",
            "container_expose_check",
            "web_search",
            "arsenal_lookup",
            "crypto_audit",
            "host_waybackpack",
            "port_scan",
            "umber_finch",
            "browser_open",
            "skill_list",
            "skill_load",
            "memory_search",
            "memory_store",
            "ops_classify",
            "ops_next",
            "ops_state",
            "identity_plan",
            "cashier_check",
            "egress",
            "profile_detect",
            "evidence_body",
            "campaign",
            "invariant_check",
            "grpc_web_call",
            "oidc_helper",
            "leak_lookup",
            "browser_select",
            "browser_wait",
            "browser_frames",
            "browser_turnstile",
            "ask_operator",
            "plan_patch",
            "delegate_task",
            "triage_finding",
        ],
        max_steps: 6,
        emits_findings: true,
    },
    Role {
        id: RoleId::Coder,
        mission: "Turn observations into reproducible check steps and remediation advice.",
        focus: &[
            "memory_search",
            "memory_store",
            "ops_classify",
            "ops_next",
            "ops_state",
            "identity_plan",
            "cashier_check",
            "egress",
            "ask_operator",
            "plan_patch",
            "code_run",
            "arsenal_lookup",
            "tool_install",
            "host_yara",
            "host_gitleaks",
            "host_trufflehog",
            "host_jadx",
            "host_bulk_extractor",
            "host_vol",
            "host_checksec",
            "skill_list",
            "skill_load",
            "secret_scan",
            "evidence_body",
            "campaign",
            "invariant_check",
            "profile_detect",
            "delegate_task",
        ],
        max_steps: 2,
        emits_findings: true,
    },
    Role {
        id: RoleId::Pentester,
        mission: "Active verification inside scope; intrusive steps only with --offensive, \
                  and only against declared targets.",
        focus: &[
            "port_scan",
            "umber_finch",
            "llm_probe",
            "browser_open",
            "brute_force",
            "cve_match",
            "spoof_audit",
            "phish_campaign",
            "phish_results",
            "beacon_deploy",
            "beacon_ingest",
            "beacon_status",
            "beacon_jobs",
            "exploit_run",
            "form_brute",
            "ntlm_spray",
            "kerberos_enum",
            "ad_graph",
            "win_beacon_deploy",
            "win_beacon_cred_surface",
            "phish_proxy",
            "beacon_pivot",
            "lateral_exec",
            "logic_probe",
            "crypto_exploit",
            "crypto_audit",
            "exfil",
            "intrusion_sweep",
            "cve_match",
            "mcp_scan",
            "dir_bruteforce",
            "discovery_sweep",
            "http_request",
            "profile_detect",
            "evidence_body",
            "campaign",
            "invariant_check",
            "grpc_web_call",
            "oidc_helper",
            "leak_lookup",
            "browser_select",
            "browser_wait",
            "browser_frames",
            "browser_turnstile",
            "postgres_probe",
            "mysql_probe",
            "redis_probe",
            "ssh_probe",
            "docker_probe",
            "kubelet_probe",
            "ldap_probe",
            "rdp_probe",
            "smtp_probe",
            "tcp_banner",
            "tls_versions",
            "sqli_probe",
            "xss_probe",
            "ssti_probe",
            "auth_compare",
            "sso_probe",
            "idor_probe",
            "cors_probe",
            "crlf_probe",
            "xxe_probe",
            "jwt_analyze",
            "host_nmap",
            "host_nikto",
            "host_tcpdump",
            "host_testssl",
            "host_gobuster",
            "host_sqlmap",
            "host_hydra",
            "host_nuclei",
            "host_msfconsole",
            "host_john",
            "host_amass",
            "host_getuserspns",
            "host_getnpusers",
            "host_crackmapexec",
            "host_bloodhound",
            "host_kubehunter",
            "host_subfinder",
            "host_sslscan",
            "host_wafw00f",
            "host_dnsrecon",
            "host_wfuzz",
            "host_dirsearch",
            "host_wig",
            "host_parameth",
            "host_commix",
            "host_photon",
            "host_githack",
            "host_dvcsripper",
            "host_svnextractor",
            "host_knockpy",
            "host_gitdumper",
            "host_sshaudit",
            "host_dnstwist",
            "host_smbmap",
            "host_crowbar",
            "host_tplmap",
            "host_patator",
            "host_droopescan",
            "host_drupwn",
            "host_habu",
            "catalogue_run",
            "arsenal_lookup",
            "skill_load",
            "triage_finding",
            "cloud_bucket_check",
            "container_expose_check",
            "memory_search",
            "memory_store",
            "ops_classify",
            "ops_next",
            "ops_state",
            "identity_plan",
            "cashier_check",
            "egress",
            "ask_operator",
            "plan_patch",
            "delegate_task",
        ],

        max_steps: 14,
        emits_findings: true,
    },
    Role {
        id: RoleId::Reflector,
        mission: "Judge evidence quality and confidence of every finding.",
        focus: &["memory_search", "ask_operator", "plan_patch"],
        max_steps: 1,
        emits_findings: false,
    },
];

pub fn roles() -> &'static [Role] {
    &ROLES
}

pub fn role(id: RoleId) -> &'static Role {
    ROLES
        .iter()
        .find(|r| r.id == id)
        .expect("every RoleId has metadata")
}

pub fn pipeline() -> [RoleId; 6] {
    RoleId::ALL
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_role_is_described() {
        assert_eq!(roles().len(), 6);
        for id in RoleId::ALL {
            let r = role(id);
            assert_eq!(r.id, id);
            assert!(!r.mission.is_empty());
            assert!(r.max_steps >= 1);
        }
    }

    #[test]
    fn roles_round_trip_from_strings() {
        for id in RoleId::ALL {
            assert_eq!(RoleId::parse(id.as_str()), Some(id));
            assert_eq!(id.to_string(), id.as_str());
        }
        assert_eq!(RoleId::parse("RESEARCHER"), Some(RoleId::Researcher));
        assert_eq!(RoleId::parse("nobody"), None);
    }

    #[test]
    fn active_tools_only_reach_the_pentester() {

        let config = lantern_core::config::Config::load().expect("config");
        let registry = lantern_tools::registry::Registry::new(&config).expect("registry");
        let gated: Vec<&str> = registry
            .tools()
            .iter()
            .filter(|t| t.requires_offensive())
            .map(|t| t.name())
            .collect();
        assert!(
            gated.len() >= 5,
            "expected the gated host tools in the registry, got {gated:?}"
        );
        assert!(
            gated.contains(&"host_nuclei")
                && gated.contains(&"host_msfconsole")
                && gated.contains(&"host_john"),
            "the new gated tools must be registered: {gated:?}"
        );

        for r in roles() {
            if r.id == RoleId::Pentester {
                continue;
            }
            for name in &gated {
                assert!(
                    !r.focus.contains(name),
                    "{} must not be steered at {name}",
                    r.id
                );
            }
        }
        
        let pentester = role(RoleId::Pentester);
        for name in gated {
            assert!(
                pentester.focus.contains(&name),
                "pentester focus is missing {name}"
            );
        }
    }
}
