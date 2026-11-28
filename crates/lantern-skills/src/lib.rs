//! Built-in skills: the security-audit methodology, the reverse-engineering
//! playbook and the operator-training skill, embedded in the binary.
//!
//! A skill is a `SKILL.md` plus optional companion documents. The agent sees
//! only an index (name + one-line description) in its system prompt and pulls
//! the body on demand with the `skill_load` tool, so a large methodology costs
//! nothing until it is needed. `lantern skills` exposes the same content to a
//! human operator.

pub mod triage;
pub mod validate;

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
        description: "Reverse engineer shipped binaries, firmware, archives, \
                      JavaScript/Electron applications and Android packages with the local \
                      REA engine: install and route targets, read Evidence, and convert \
                      results into lantern findings while separating observations from \
                      inferences and unknowns.",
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
        description: "Structured Socratic tutoring for operator training when someone asks \
                      to be taught, quizzed or drilled to mastery: diagnostic placement, a \
                      skill map with levels 0-5, spaced review and a final assessment. Not \
                      for one-off explanations.",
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

/// The skill registry.
pub fn all() -> &'static [Skill] {
    SKILLS
}

/// One skill by its stable name.
pub fn get(name: &str) -> Option<&'static Skill> {
    SKILLS.iter().find(|s| s.name.eq_ignore_ascii_case(name))
}

/// The index injected into the system prompt. Kept deliberately small: the
/// model should know a skill exists and what it is for, not pay for its body.
pub fn index() -> String {
    let mut out = String::new();
    for s in SKILLS {
        out.push_str(&format!("- {}: {}\n", s.name, s.description));
    }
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
    fn frontmatter_matches_the_registry() {
        for s in all() {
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
    fn lookup_is_case_insensitive_and_bounded() {
        assert!(get("SECURITY-AUDIT").is_some());
        assert!(get("nope").is_none());
        let s = get("security-audit").unwrap();
        assert!(s.file("attack-classes.md").is_some());
        assert!(s.file("../escape").is_none());
        assert_eq!(index().lines().count(), all().len());
    }
}
