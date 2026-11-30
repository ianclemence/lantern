//! Built-in skills: Lantern's own methodologies plus the embedded offensive
//! security playbook library.
//!
//! A skill is a `SKILL.md` plus optional companion documents. The agent sees
//! only an index (name + one-line description) in its system prompt and pulls
//! the body on demand with the `skill_load` tool, so a large methodology costs
//! nothing until it is needed. `lantern skills` exposes the same content to a
//! human operator.

pub mod triage;
pub mod validate;

/// A built-in command playbook: a `SKILL.md` variant with a command-shaped
/// entry point, embedded from the library assets.
#[derive(Debug, Clone, Copy)]
pub struct CommandPlaybook {
    pub name: &'static str,
    pub description: &'static str,
    pub text: &'static str,
}

/// One document of a skill. `name` is the file name inside the skill
/// directory, e.g. `SKILL.md` or `ATTACK-CLASSES.md`.
#[derive(Debug, Clone, Copy)]
pub struct SkillFile {
    pub name: &'static str,
    pub text: &'static str,
}

/// A built-in skill.
#[derive(Debug, Clone, Copy)]
pub struct Skill {
    /// Stable identifier used by `skill_load` and `lantern skills show`.
    pub name: &'static str,
    /// One line the model reads in the index.
    pub description: &'static str,
    /// Every document, `SKILL.md` first.
    pub files: &'static [SkillFile],
}

include!(concat!(env!("OUT_DIR"), "/library.rs"));

/// Every skill this build ships. Order is the index order.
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
    /// The `SKILL.md` body.
    pub fn body(&self) -> &'static str {
        self.files.first().map(|f| f.text).unwrap_or_default()
    }

    /// Look up one document by file name (case-insensitive on the name).
    pub fn file(&self, name: &str) -> Option<&'static str> {
        self.files
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(name))
            .map(|f| f.text)
    }
}

/// Core skills shipped directly by Lantern.
pub fn core() -> &'static [Skill] {
    SKILLS
}

/// Additional built-in skills embedded from the library assets.
pub fn library() -> &'static [Skill] {
    LIBRARY_SKILLS
}

/// Every built-in skill, core first. All of them are first-class skills; the
/// split only describes where the text lives in the assets tree.
pub fn all() -> Vec<&'static Skill> {
    SKILLS.iter().chain(LIBRARY_SKILLS.iter()).collect()
}

/// Built-in command playbooks.
pub fn commands() -> &'static [CommandPlaybook] {
    COMMAND_PLAYBOOKS
}

/// One skill by its stable name, from the core or library registry.
pub fn get(name: &str) -> Option<&'static Skill> {
    SKILLS
        .iter()
        .chain(LIBRARY_SKILLS.iter())
        .find(|s| s.name.eq_ignore_ascii_case(name))
}

/// The index injected into the system prompt. Kept deliberately small: the
/// model should know the core methodologies by name and that the full library
/// is one `skill_list` call away, not pay for every body or description.
pub fn index() -> String {
    let mut out = String::new();
    for s in SKILLS {
        out.push_str(&format!("- {}: {}\n", s.name, s.description));
    }
    out.push_str(&format!(
        "- plus {} built-in offensive-security skills (hunt-*, cloud, identity, recon, reporting). Call skill_list for the names.\n",
        LIBRARY_SKILLS.len()
    ));
    out
}

/// Frontmatter `name:`/`description:` of an embedded `SKILL.md`, for tests and
/// for `lantern skills show` when the table and the asset must agree.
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
        // A command playbook may deliberately share a skill's name (for
        // example `web3-audit` is both a skill and a slash command). The
        // invariant is that the built-in skill set has no duplicate and the
        // command set has no duplicate.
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
        // The four engagement-specific aliases and the private address were
        // removed from the upstream clone before embedding. Keep them out.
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
            // New and deepened playbooks carry the Lantern adaptation block;
            // the earlier embedded entries predate that contract.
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
        assert_eq!(library().len(), 99, "the skill library must be complete");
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
