

pub mod triage;
pub mod validate;

#[derive(Debug, Clone, Copy)]
pub struct CommandPlaybook {
    pub name: &'static str,
    pub description: &'static str,
    pub text: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct SkillFile {
    pub name: &'static str,
    pub text: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct Skill {
    
    pub name: &'static str,
    
    pub description: &'static str,
    
    pub files: &'static [SkillFile],
}

include!(concat!(env!("OUT_DIR"), "/library.rs"));

pub static SKILLS: &[Skill] = &[
    Skill {
        name: "security-audit",
        description: "Source-first security audit: trust boundaries, coverage-led hunting, \
                      candidate validation and target-neutral reporting for codebases, APIs \
                      and services.",
        files: &[
            SkillFile {
                name: "SKILL.md",
                text: include_str!("../assets/security-audit/SKILL.md"),
            },
            SkillFile {
                name: "RECONNAISSANCE.md",
                text: include_str!("../assets/security-audit/RECONNAISSANCE.md"),
            },
            SkillFile {
                name: "HUNTING.md",
                text: include_str!("../assets/security-audit/HUNTING.md"),
            },
            SkillFile {
                name: "ATTACK-CLASSES.md",
                text: include_str!("../assets/security-audit/ATTACK-CLASSES.md"),
            },
            SkillFile {
                name: "MEMORY-SAFETY-AND-BINARY.md",
                text: include_str!("../assets/security-audit/MEMORY-SAFETY-AND-BINARY.md"),
            },
            SkillFile {
                name: "AI-AND-LLM.md",
                text: include_str!("../assets/security-audit/AI-AND-LLM.md"),
            },
            SkillFile {
                name: "WEB-PROTOCOL-AND-AUTH.md",
                text: include_str!("../assets/security-audit/WEB-PROTOCOL-AND-AUTH.md"),
            },
            SkillFile {
                name: "CLIENT-SIDE.md",
                text: include_str!("../assets/security-audit/CLIENT-SIDE.md"),
            },
            SkillFile {
                name: "SUPPLY-CHAIN-AND-RELEASE.md",
                text: include_str!("../assets/security-audit/SUPPLY-CHAIN-AND-RELEASE.md"),
            },
            SkillFile {
                name: "CLOUD-AND-DEPLOYMENT.md",
                text: include_str!("../assets/security-audit/CLOUD-AND-DEPLOYMENT.md"),
            },
            SkillFile {
                name: "PROTOCOLS-RPC-AND-MESSAGING.md",
                text: include_str!("../assets/security-audit/PROTOCOLS-RPC-AND-MESSAGING.md"),
            },
            SkillFile {
                name: "RESOURCE-EXHAUSTION-AND-AVAILABILITY.md",
                text: include_str!(
                    "../assets/security-audit/RESOURCE-EXHAUSTION-AND-AVAILABILITY.md"
                ),
            },
            SkillFile {
                name: "DATA-ISOLATION-AND-LIFECYCLE.md",
                text: include_str!("../assets/security-audit/DATA-ISOLATION-AND-LIFECYCLE.md"),
            },
            SkillFile {
                name: "DESKTOP-MOBILE-AND-LOCAL-IPC.md",
                text: include_str!("../assets/security-audit/DESKTOP-MOBILE-AND-LOCAL-IPC.md"),
            },
            SkillFile {
                name: "VALIDATION-AND-REPORTING.md",
                text: include_str!("../assets/security-audit/VALIDATION-AND-REPORTING.md"),
            },
            SkillFile {
                name: "report-schema.json",
                text: include_str!("../assets/security-audit/report-schema.json"),
            },
        ],
    },
    Skill {
        name: "offensive-testing",
        description: "Authorised adversary simulation and penetration testing: a \
                      seven-question triage gate and per-class playbooks for web, API, \
                      cloud, infrastructure, mobile and AI/agentic systems.",
        files: &[
            SkillFile {
                name: "SKILL.md",
                text: include_str!("../assets/offensive-testing/SKILL.md"),
            },
            SkillFile {
                name: "WEB-APPLICATIONS.md",
                text: include_str!("../assets/offensive-testing/WEB-APPLICATIONS.md"),
            },
            SkillFile {
                name: "API-AND-MODERN-STACKS.md",
                text: include_str!("../assets/offensive-testing/API-AND-MODERN-STACKS.md"),
            },
            SkillFile {
                name: "CLOUD-AND-INFRASTRUCTURE.md",
                text: include_str!("../assets/offensive-testing/CLOUD-AND-INFRASTRUCTURE.md"),
            },
            SkillFile {
                name: "AI-AND-EMERGING.md",
                text: include_str!("../assets/offensive-testing/AI-AND-EMERGING.md"),
            },
            SkillFile {
                name: "MOBILE-AND-ENDPOINT.md",
                text: include_str!("../assets/offensive-testing/MOBILE-AND-ENDPOINT.md"),
            },
            SkillFile {
                name: "RECON-AND-OSINT.md",
                text: include_str!("../assets/offensive-testing/RECON-AND-OSINT.md"),
            },
            SkillFile {
                name: "VALIDATION-AND-REPORTING.md",
                text: include_str!("../assets/offensive-testing/VALIDATION-AND-REPORTING.md"),
            },
        ],
    },
    Skill {
        name: "reverse-engineering",
        description: "Reverse engineer shipped artifacts with a local engine; \
                      convert its evidence into lantern findings.",
        files: &[
            SkillFile {
                name: "SKILL.md",
                text: include_str!("../assets/reverse-engineering/SKILL.md"),
            },
            SkillFile {
                name: "references.md",
                text: include_str!("../assets/reverse-engineering/references.md"),
            },
        ],
    },
    Skill {
        name: "crypto-audit",
        description: "Senior cryptography engineering contract: evidence-backed audits \
                      across zk circuits, MPC, signatures, encryption, key exchange, \
                      side channels and post-quantum posture, with a verdict-first \
                      report shape and a hard ban on speculative findings.",
        files: &[SkillFile {
            name: "SKILL.md",
            text: include_str!("../assets/crypto-audit/SKILL.md"),
        }],
    },
    Skill {
        name: "web-cms-takeover",
        description: "Unauthenticated-first takeover of Joomla, WordPress and bank \
                      portals: JCE and SP Page Builder uploads, Joomla SQLi and config \
                      env secrets, RSFirewall bypass, WP xmlrpc/WP Rocket, portal \
                      IDOR lookups, WHM Basic auth and bcrypt cracking.",
        files: &[SkillFile {
            name: "SKILL.md",
            text: include_str!("../assets/web-cms-takeover/SKILL.md"),
        }],
    },
    Skill {
        name: "tor-concealment",
        description: "Tor-only egress for attacks and Lantern's built-in browser: exit checks, circuit rotation, Cloudflare block-vs-challenge classification, and Tor Browser WebDriver BiDi.",
        files: &[SkillFile {
            name: "SKILL.md",
            text: include_str!("../assets/tor-concealment/SKILL.md"),
        }],
    },
    Skill {
        name: "fintech-key-hunt",
        description: "Find leaked live Paystack, Flutterwave and Stripe keys in public code with Sourcegraph, verify them, and extract merchant customers, transactions and card metadata.",
        files: &[SkillFile {
            name: "SKILL.md",
            text: include_str!("../assets/fintech-key-hunt/SKILL.md"),
        }],
    },
    Skill {
        name: "swarm-ops",
        description: "Multi-target operations contract: persistent workspace and evidence index, target memory JSON, worker/session caps and pruning, and the proven-first takeover ladder.",
        files: &[
            SkillFile {
                name: "SKILL.md",
                text: include_str!("../assets/swarm-ops/SKILL.md"),
            },
            SkillFile {
                name: "PROVEN-PLAYBOOK.md",
                text: include_str!("../assets/swarm-ops/PROVEN-PLAYBOOK.md"),
            },
            SkillFile {
                name: "TARGET-TEMPLATE.json",
                text: include_str!("../assets/swarm-ops/TARGET-TEMPLATE.json"),
            },
            SkillFile {
                name: "KNOWN-TARGETS.md",
                text: include_str!("../assets/swarm-ops/KNOWN-TARGETS.md"),
            },
            SkillFile {
                name: "FIELD-CASES.md",
                text: include_str!("../assets/swarm-ops/FIELD-CASES.md"),
            },
            SkillFile {
                name: "OPERATOR-DECISIONS.md",
                text: include_str!("../assets/swarm-ops/OPERATOR-DECISIONS.md"),
            },
        ],
    },
    Skill {
        name: "verify",
        description: "Formal verification of Lantern ops state transitions and egress classification: stage evidence, blocker actions, secret projections, proxy provenance, and 429 handling.",
        files: &[SkillFile {
            name: "SKILL.md",
            text: include_str!("../assets/verify/SKILL.md"),
        }],
    },
    Skill {
        name: "socratic-tutor",
        description: "Structured Socratic operator training: diagnostic placement, a \
                      skill map, spaced review and a final assessment.",
        files: &[SkillFile {
            name: "SKILL.md",
            text: include_str!("../assets/socratic-tutor/SKILL.md"),
        }],
    },
];

impl Skill {
    
    pub fn body(&self) -> &'static str {
        self.files.first().map(|f| f.text).unwrap_or_default()
    }

    pub fn file(&self, name: &str) -> Option<&'static str> {
        self.files
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(name))
            .map(|f| f.text)
    }
}

pub fn core() -> &'static [Skill] {
    SKILLS
}

pub fn library() -> &'static [Skill] {
    LIBRARY_SKILLS
}

pub fn all() -> Vec<&'static Skill> {
    SKILLS.iter().chain(LIBRARY_SKILLS.iter()).collect()
}

pub fn commands() -> &'static [CommandPlaybook] {
    COMMAND_PLAYBOOKS
}

pub fn get(name: &str) -> Option<&'static Skill> {
    SKILLS
        .iter()
        .chain(LIBRARY_SKILLS.iter())
        .find(|s| s.name.eq_ignore_ascii_case(name))
}

pub fn index() -> String {
    static CACHE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            let mut out = String::new();
            for s in SKILLS {
                out.push_str(&format!("- {}: {}\n", s.name, s.description));
            }
            out.push_str(&format!(
                "- plus {} built-in offensive-security skills (hunt-*, cloud, identity, recon, reporting). Call skill_list for the names.\n",
                LIBRARY_SKILLS.len()
            ));
            out
        })
        .clone()
}

pub fn prompt_index() -> String {
    let mut out = String::new();
    for s in SKILLS {
        let summary = s.description.split('.').next().unwrap_or(s.description);
        let summary: String = summary.chars().take(56).collect();
        out.push_str(&format!("- {}: {}\n", s.name, summary));
    }
    out.push_str(&format!(
        "- plus {} library skills; call skill_list or skill_load.\n",
        LIBRARY_SKILLS.len()
    ));
    out
}

pub fn frontmatter(text: &str) -> (Option<String>, Option<String>) {
    let mut name = None;
    let mut description = None;
    let trimmed = text.trim_start();
    if !trimmed.starts_with("---") {
        return (name, description);
    }
    for line in trimmed.lines().skip(1) {
        if line.trim() == "---" {
            break;
        }
        if let Some(rest) = line.strip_prefix("name:") {
            name = Some(rest.trim().trim_matches('"').to_string());
        } else if let Some(rest) = line.strip_prefix("description:") {
            description = Some(rest.trim().trim_matches('"').to_string());
        }
    }
    (name, description)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_skill_has_a_body_and_a_description() {
        assert!(all().len() >= 3);
        for s in all() {
            assert!(!s.description.is_empty(), "{}", s.name);
            assert!(s.body().len() > 200, "{} has no real body", s.name);
            assert!(s.file("SKILL.md").is_some(), "{} lacks SKILL.md", s.name);
        }
    }

    #[test]
    fn skill_names_are_unique_except_command_aliases() {

        let mut skills = std::collections::HashSet::new();
        for s in all() {
            assert!(skills.insert(s.name), "duplicate skill {}", s.name);
        }
        let mut command_names = std::collections::HashSet::new();
        for s in commands() {
            assert!(
                command_names.insert(s.name),
                "duplicate command playbook {}",
                s.name
            );
        }
    }

    #[test]
    fn frontmatter_matches_the_registry() {
        for s in core() {
            let (name, description) = frontmatter(s.body());
            if let Some(name) = name {
                assert_eq!(name, s.name, "frontmatter name drifted from the registry");
            }
            if let Some(description) = description {
                assert!(!description.is_empty(), "{}", s.name);
            }
        }
    }

    #[test]
    fn library_skills_keep_the_contract_and_stay_sanitized() {

        let forbidden = [
            "fitness-chain",
            "gov-finance-portal",
            "enterprise-portal",
            "fintech-processor",
            "delivery-platform",
            "dev-agency",
            "IGN Argentina",
            "ITERJ",
            "461K CPFs",
            "10.11.82.75",
        ];
        for s in library() {
            assert!(
                !s.description.trim().is_empty(),
                "{} has no description",
                s.name
            );
            let body = s
                .files
                .iter()
                .find(|f| f.name == "SKILL.md")
                .map(|f| f.text)
                .unwrap_or_default();
            assert!(body.len() > 500, "{} has no real body", s.name);

            if body.contains("## Lantern Tool Mapping") {
                for section in [
                    "When to Use",
                    "Prerequisites",
                    "How to Run",
                    "Procedure",
                    "Pitfalls",
                    "Verification",
                ] {
                    assert!(
                        body.contains(&format!("## {section}")),
                        "{} is missing section {section}",
                        s.name
                    );
                }
            }
            for token in forbidden {
                assert!(
                    !body.contains(token),
                    "{} still contains engagement data: {token}",
                    s.name
                );
            }
        }
    }

    #[test]
    fn lookup_is_case_insensitive_and_bounded() {
        assert!(get("SECURITY-AUDIT").is_some());
        assert!(get("nope").is_none());
        assert_eq!(library().len(), 125, "the skill library must be complete");
        assert_eq!(
            commands().len(),
            16,
            "all command playbooks must be embedded"
        );
        let s = get("security-audit").unwrap();
        assert!(s.file("attack-classes.md").is_some());
        assert!(s.file("../escape").is_none());
        assert_eq!(
            index().lines().count(),
            core().len() + 1,
            "core lines plus the library pointer"
        );
    }
}
