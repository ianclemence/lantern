//! Built-in skill access: the model sees an index in its system prompt and
//! pulls a skill's body on demand. Progressive disclosure keeps the fixed
//! prompt small while making the full methodology available when a task
//! calls for it.

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::json;

/// One skill body is at most a few hundred lines; cap what reaches a prompt.
const MAX_CHARS: usize = 160_000;

pub struct SkillList;
pub struct SkillLoad;

impl Tool for SkillList {
    fn name(&self) -> &'static str {
        "skill_list"
    }

    fn description(&self) -> &'static str {
        "List every built-in skill and command playbook with a one-line purpose. \
         Use skill_load to read one."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({"type": "object", "properties": {}})
    }

    fn execute<'a>(
        &'a self,
        _input: serde_json::Value,
        _ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let mut summary = String::from("core skills:\n");
            let mut data = Vec::new();
            for skill in lantern_skills::all() {
                summary.push_str(&format!("- {}: {}\n", skill.name, skill.description));
                data.push(json!({
                    "name": skill.name,
                    "description": skill.description,
                    "files": skill.files.iter().map(|f| f.name).collect::<Vec<_>>(),
                }));
            }
            summary.push_str("\nported playbooks:\n");
            for skill in lantern_skills::ported() {
                summary.push_str(&format!("- {}\n", skill.name));
                data.push(json!({
                    "name": skill.name,
                    "description": skill.description,
                    "files": skill.files.iter().map(|f| f.name).collect::<Vec<_>>(),
                }));
            }
            summary.push_str(&format!(
                "\n{} command playbooks: {}",
                lantern_skills::commands().len(),
                lantern_skills::commands()
                    .iter()
                    .map(|c| c.name)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            summary.push_str("\nRead one with skill_load {\"name\": \"hunt-sqli\"}.");
            Ok(ToolOutput::ok(
                summary,
                json!({"skills": data, "commands": lantern_skills::commands().len()}),
            ))
        })
    }
}

impl Tool for SkillLoad {
    fn name(&self) -> &'static str {
        "skill_load"
    }

    fn description(&self) -> &'static str {
        "Load a skill's instructions: SKILL.md by default, or a named companion \
         (e.g. references/secret-patterns.md). Follow it for the rest of the task."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "skill name from skill_list, e.g. hunt-sqli"
                },
                "file": {
                    "type": "string",
                    "description": "optional companion file name, e.g. references/secret-patterns.md"
                }
            },
            "required": ["name"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        _ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let name = super::str_field(&input, "name")?;
            let file = super::opt_str_field(&input, "file");
            // Command playbooks are loadable by their own name.
            if let Some(command) = lantern_skills::commands()
                .iter()
                .find(|c| c.name.eq_ignore_ascii_case(&name))
            {
                let text = clip(command.text, MAX_CHARS);
                return Ok(ToolOutput::ok(
                    format!("loaded command /{}\n\n{text}", command.name),
                    json!({"name": command.name, "kind": "command", "text": text}),
                ));
            }
            let Some(skill) = lantern_skills::get(&name) else {
                let mut names: Vec<&str> = lantern_skills::all().iter().map(|s| s.name).collect();
                names.extend(lantern_skills::ported().iter().map(|s| s.name));
                anyhow::bail!(
                    "unknown skill `{name}`; {} available (call skill_list)",
                    names.len()
                );
            };
            let file_name = file.as_deref().unwrap_or("SKILL.md");
            let Some(text) = skill.file(file_name) else {
                anyhow::bail!(
                    "skill `{}` has no file `{file_name}`; available: {}",
                    skill.name(),
                    skill.files().join(", ")
                );
            };
            let text = clip(text, MAX_CHARS);
            let summary = format!(
                "loaded skill {} / {} ({} chars)\n\n{text}",
                skill.name(),
                file_name,
                text.chars().count()
            );
            Ok(ToolOutput::ok(
                summary,
                json!({"name": skill.name(), "file": file_name, "text": text}),
            ))
        })
    }
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let cut: String = text.chars().take(max).collect();
    format!("{cut}\n\n[...truncated at {max} characters...]")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::test_ctx;

    #[tokio::test]
    async fn the_index_lists_every_skill_and_its_files() {
        let out = SkillList.execute(json!({}), &test_ctx()).await.unwrap();
        assert!(out.ok);
        assert!(out.summary.contains("security-audit"));
        assert!(out.summary.contains("reverse-engineering"));
        let files = out.data["skills"][0]["files"].as_array().unwrap();
        assert!(files.iter().any(|f| f == "HUNTING.md"));
    }

    #[tokio::test]
    async fn load_returns_the_body_and_companions() {
        let ctx = test_ctx();
        let body = SkillLoad
            .execute(json!({"name": "security-audit"}), &ctx)
            .await
            .unwrap();
        assert!(body.summary.contains("Security Audit"));
        assert!(body.data["text"].as_str().unwrap().len() > 1000);

        let hunt = SkillLoad
            .execute(
                json!({"name": "security-audit", "file": "HUNTING.md"}),
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(hunt.data["file"], "HUNTING.md");

        let err = SkillLoad
            .execute(
                json!({"name": "security-audit", "file": "../etc/passwd"}),
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no file"), "{err}");

        let err = SkillLoad
            .execute(json!({"name": "nope"}), &ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unknown skill"), "{err}");
    }
}
