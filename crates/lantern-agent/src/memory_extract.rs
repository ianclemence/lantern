//! Layered memory consolidation: L0 observations -> L1 atoms -> L2 scenes ->
//! L3 persona.
//!
//! The design is a faithful Rust port of the layered agent-memory model:
//!
//! * **L0** is the raw stream every role and tool appends while a flow runs.
//!   It is cheap, unbounded within retention, and never read straight into a
//!   prompt.
//! * **L1** is distilled, standalone statements with a priority and a source
//!   trail. Extraction is one model call over new L0 rows only (a per-scope
//!   cursor makes it incremental), then a semantic dedup pass against what is
//!   already stored.
//! * **L2** groups L1 atoms into scenes (a target/objective thread) with a
//!   summary.
//! * **L3** synthesizes a persona/operating profile from the scene layer, so a
//!   later engagement starts with the operator's standing rules and the
//!   organisation's accumulated practice.
//!
//! Everything here is best-effort: a failed consolidation never fails the
//! flow that produced it.

use crate::ctx::AgentCtx;
use lantern_llm::provider::{ChatRequest, Message};
use serde::Deserialize;
use serde_json::json;

/// L0 rows distilled in one pass. A larger backlog is handled over several
/// flows rather than blowing the model's context.
const BATCH: i64 = 40;
/// Per-row clip handed to the extractor.
const ROW_CHARS: usize = 600;
/// Memory types the extractor may emit.
const KINDS: &[&str] = &[
    "target_fact",
    "technique",
    "procedure",
    "finding",
    "instruction",
    "artifact",
];
/// Below this priority an extracted atom is dropped, not stored.
const MIN_PRIORITY: i64 = 55;
/// Cosine similarity above which a new atom is considered already known.
const DEDUP_COSINE: f32 = 0.93;
/// Persona is regenerated when it is missing or older than this.
const PERSONA_MAX_AGE_SECS: i64 = 7 * 86_400;

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct ConsolidationReport {
    pub l0_read: usize,
    pub atoms_stored: usize,
    pub duplicates: usize,
    pub dropped: usize,
    pub scenes: usize,
    pub persona: bool,
}

const EXTRACT_SYSTEM: &str = r#"You distil a security assessment's running log into durable memory.

You receive numbered raw observations (L0) produced by the assessment roles and tools. Return only what will still be true and useful in a later session, organised by scene.

## Scenes

A scene is one coherent thread: a target being assessed, one module or subsystem, one incident, one objective. Continue the previous scene when the new messages still serve it. Start a new scene when the target, objective or topic clearly changes. Name each scene in one sentence of 30-80 characters, naming the object and the activity.

## Atom types (use exactly one)

- target_fact: a durable fact about the target or environment (service, version, architecture, ownership, constraint, exposure). priority 70-100 for a decisive fact, 55-69 for a useful detail; drop the rest.
- technique: a reusable method or tool invocation that worked or failed, with the exact shape that matters (flags, endpoint, payload class, detection). priority 70-100 for a broadly reusable method, 55-69 for a narrow one.
- procedure: a standing rule, workflow, safety constraint or operator preference for how assessments are run. priority 80-100.
- finding: a security-relevant result with its evidence and scope. priority 80-100 for a confirmed or high-impact issue, 60-79 for a lead that still needs validation.
- instruction: a standing instruction from the operator that must shape future work. priority 100.
- artifact: a durable deliverable or reference (report path, wordlist, sample hash, signature, certificate). priority 60-90.

## Rules

1. Each atom must stand alone: a reader with no access to the log must understand it.
2. Merge strongly related observations into one atom; never fragment one conclusion.
3. Extract only from the numbered observations given, never from background knowledge.
4. Do not store greetings, progress chatter, duplicated tool noise, transient one-off requests, or speculation presented as fact.
5. Never store secrets, keys, tokens or credentials. Describe the kind and location instead.
6. Attribute uncertainty: write "observed", "reported" or "suspected" when the evidence does not settle it.
7. A tool error is not a target fact unless the error itself is evidence.

## Output

Return only a JSON array:

[
  {
    "scene_name": "Assessment of example.com web tier",
    "message_ids": ["12", "13"],
    "memories": [
      {
        "content": "example.com exposes an outdated Tomcat 9.0.31 on 8080 (observed).",
        "type": "target_fact",
        "priority": 85,
        "source_message_ids": ["12"],
        "metadata": {}
      }
    ]
  }
]

If the observations contain nothing durable, return the scene split with an empty memories array. No markdown fences, no prose."#;

const PERSONA_SYSTEM: &str = r#"You maintain the operating profile of a security assessment programme.

Given (a) the highest-priority durable memories for one engagement namespace and (b) the scene summaries, write a compact profile that a new assessment session should know before it starts.

Include, only where the evidence supports it:
- the recurring targets/environments and what is known about them;
- standing operator instructions, safety constraints and reporting rules;
- techniques and procedures that reliably worked, and known dead ends;
- open questions that the accumulated evidence has not settled.

Rules: no secrets; no speculation beyond the records; keep it under 250 words; write plain prose with short headed bullets. If the records do not support a section, omit it."#;

#[derive(Debug, Deserialize)]
struct SceneOut {
    #[serde(default)]
    scene_name: String,
    #[serde(default)]
    message_ids: Vec<String>,
    #[serde(default)]
    memories: Vec<AtomOut>,
}

#[derive(Debug, Deserialize)]
struct AtomOut {
    #[serde(default)]
    content: String,
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    priority: i64,
    #[serde(default)]
    source_message_ids: Vec<String>,
    #[serde(default)]
    metadata: serde_json::Value,
}

/// Distil new L0 rows for `scope` into L1, then refresh L2/L3 as needed.
pub async fn consolidate(
    agent: &AgentCtx,
    scope: &str,
    flow_id: &str,
) -> anyhow::Result<ConsolidationReport> {
    let mut report = ConsolidationReport::default();
    let cursor = agent.db.memory_cursor(scope)?;
    let rows = agent.db.memory_l0_after(scope, cursor, BATCH)?;
    if rows.is_empty() {
        return Ok(report);
    }
    report.l0_read = rows.len();

    let mut payload = String::new();
    for row in &rows {
        let text = lantern_core::text_clip(&row.text, ROW_CHARS);
        payload.push_str(&format!(
            "[{}] [{}] {}: {}\n\n",
            row.id,
            row.role,
            row.flow_id.as_deref().unwrap_or(flow_id),
            text
        ));
    }

    let reply = agent
        .chat(
            ChatRequest::new(vec![
                Message::system(EXTRACT_SYSTEM),
                Message::user(format!(
                    "Scope: {scope}\n\nRaw observations (L0):\n{payload}"
                )),
            ])
            .max_tokens(2_000)
            .temperature(0.1),
        )
        .await?;
    let scenes: Vec<SceneOut> = lantern_llm::util::extract_json(reply.text())
        .ok_or_else(|| anyhow::anyhow!("the extractor returned no JSON array"))?;

    let min_priority = agent.config.memory_min_priority.max(MIN_PRIORITY);
    let mut first_id_by_scene: std::collections::HashMap<String, i64> =
        std::collections::HashMap::new();

    for scene in scenes {
        let scene_name = scene.scene_name.trim();
        if scene_name.is_empty() {
            continue;
        }
        let mut top_for_scene: Vec<(i64, String)> = Vec::new();
        for atom in scene.memories {
            let content = atom.content.trim();
            let kind = atom.kind.trim().to_ascii_lowercase();
            if content.is_empty() || !KINDS.contains(&kind.as_str()) {
                report.dropped += 1;
                continue;
            }
            let priority = atom.priority.clamp(0, 100);
            if priority < min_priority {
                report.dropped += 1;
                continue;
            }
            // Semantic dedup against what is already stored in this scope and
            // the shared namespace. Exact duplicates are caught inside the
            // store; this catches paraphrases.
            if let Some(id) = duplicate_of(agent, scope, content, &kind).await {
                let _ = agent.db.memory_touch(id);
                report.duplicates += 1;
                continue;
            }
            let embedding = match agent.embedder.embed(content).await {
                Ok(v) if v.len() == agent.embedder.dims() => Some(v),
                _ => None,
            };
            let sources = if atom.source_message_ids.is_empty() {
                scene.message_ids.join(",")
            } else {
                atom.source_message_ids.join(",")
            };
            let metadata = if atom.metadata.is_object() {
                atom.metadata.to_string()
            } else {
                "{}".to_string()
            };
            let stored = agent.db.memory_add_full(
                scope,
                &kind,
                content,
                embedding.as_deref(),
                priority,
                scene_name,
                &sources,
                &metadata,
            );
            if let Ok(id) = stored {
                report.atoms_stored += 1;
                top_for_scene.push((priority, content.to_string()));
                first_id_by_scene
                    .entry(scene_name.to_string())
                    .or_insert(id);
            }
        }
        if !top_for_scene.is_empty() {
            top_for_scene.sort_by_key(|(p, _)| std::cmp::Reverse(*p));
            let summary = top_for_scene
                .iter()
                .take(6)
                .map(|(_, text)| format!("- {text}"))
                .collect::<Vec<_>>()
                .join("\n");
            let priority = top_for_scene.iter().map(|(p, _)| *p).max().unwrap_or(50);
            agent
                .db
                .memory_scene_upsert(scope, scene_name, &summary, priority)?;
            report.scenes += 1;
        }
    }

    if let Some(last) = rows.last() {
        agent.db.set_memory_cursor(scope, last.id)?;
    }

    // L3: refresh the persona when the evidence base is big enough and the
    // existing profile has gone stale. This is a second call, so it does not
    // run on every small flow.
    let total = agent.db.memory_count()?;
    let now = lantern_core::timeutil::now();
    let age = agent
        .db
        .memory_persona_updated(scope)?
        .map(|updated| now - updated)
        .unwrap_or(i64::MAX);
    if total >= 10 && age > PERSONA_MAX_AGE_SECS {
        report.persona = refresh_persona(agent, scope).await.unwrap_or(false);
    }

    agent.db.add_event(
        Some(flow_id),
        None,
        "info",
        "memory",
        &format!(
            "consolidated {} L0 row(s): {} atom(s), {} duplicate(s), {} scene(s){}",
            report.l0_read,
            report.atoms_stored,
            report.duplicates,
            report.scenes,
            if report.persona {
                ", persona refreshed"
            } else {
                ""
            }
        ),
        Some(&json!({
            "l0": report.l0_read,
            "atoms": report.atoms_stored,
            "scenes": report.scenes,
        })),
    )?;
    Ok(report)
}

async fn duplicate_of(agent: &AgentCtx, scope: &str, content: &str, kind: &str) -> Option<i64> {
    if agent.embedder.dims() == 0 {
        return None;
    }
    let vec = agent.embedder.embed(content).await.ok()?;
    let near = agent
        .db
        .memory_vector(scope, &vec, 5)
        .ok()?
        .into_iter()
        .find(|row| row.score.unwrap_or(0.0) >= f64::from(DEDUP_COSINE))?;
    // Same-kind paraphrase is a duplicate; a different kind may legitimately
    // restate the same fact from another angle, so it is kept.
    if near.kind == kind || near.text.eq_ignore_ascii_case(content) {
        Some(near.id)
    } else {
        None
    }
}

async fn refresh_persona(agent: &AgentCtx, scope: &str) -> anyhow::Result<bool> {
    let rows = agent.db.memory_recent(scope, 40)?;
    if rows.is_empty() {
        return Ok(false);
    }
    let scenes = agent.db.memory_scenes(scope, 20)?;
    let mut material = String::new();
    for row in &rows {
        material.push_str(&format!(
            "- [{}] (priority {}) {}\n",
            row.kind, row.priority, row.text
        ));
    }
    let mut scene_text = String::new();
    for scene in &scenes {
        scene_text.push_str(&format!("## {}\n{}\n", scene.name, scene.summary));
    }
    let reply = agent
        .chat(
            ChatRequest::new(vec![
                Message::system(PERSONA_SYSTEM),
                Message::user(format!(
                    "Scope: {scope}\n\nDurable memories:\n{material}\nScenes:\n{scene_text}"
                )),
            ])
            .max_tokens(700)
            .temperature(0.2),
        )
        .await?;
    let text = reply.text().trim();
    if text.is_empty() {
        return Ok(false);
    }
    agent
        .db
        .set_memory_persona(scope, &lantern_core::text_clip(text, 4_000))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_llm::mock::{MockProvider, Scripted};
    use std::sync::Arc;

    fn agent() -> AgentCtx {
        let root = std::env::temp_dir().join(format!(
            "lantern-memx-{}-{}",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("t")
                .replace("::", "_")
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = lantern_core::config::Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(root);
        config.memory_consolidate = true;
        AgentCtx::new(config, "example.com", true).unwrap()
    }

    #[tokio::test]
    async fn extracts_atoms_and_scenes_and_advances_the_cursor() {
        let a = agent().with_provider(Arc::new(MockProvider::with_script(vec![
            Scripted::Text(
                r#"[{"scene_name":"Assessment of example.com",
                     "message_ids":["1","2"],
                     "memories":[
                       {"content":"example.com exposes Tomcat 9.0.31 on 8080 (observed).",
                        "type":"target_fact","priority":85,"source_message_ids":["1"],"metadata":{}},
                       {"content":"greeting noise","type":"target_fact","priority":5,"source_message_ids":["2"]}
                     ]}]"#
                    .into(),
            ),
        ])));
        a.db.memory_l0_add("example.com", None, "researcher", "8080 runs Tomcat 9.0.31")
            .unwrap();
        let report = consolidate(&a, "example.com", "flw_x").await.unwrap();
        assert_eq!(report.l0_read, 1);
        assert_eq!(
            report.atoms_stored, 1,
            "low-priority atom dropped: {report:?}"
        );
        assert_eq!(report.dropped, 1);
        assert_eq!(report.scenes, 1);
        assert_eq!(a.db.memory_count().unwrap(), 1);
        assert_eq!(a.db.memory_scene_count("example.com").unwrap(), 1);
        // The cursor advanced, so a second pass reads nothing new.
        let again = consolidate(&a, "example.com", "flw_x").await.unwrap();
        assert_eq!(again.l0_read, 0);
    }

    #[tokio::test]
    async fn a_garbage_reply_is_an_error_not_a_corruption() {
        let a = agent().with_provider(Arc::new(MockProvider::with_script(vec![Scripted::Text(
            "I cannot help with that.".into(),
        )])));
        a.db.memory_l0_add("example.com", None, "tool", "port 22 open")
            .unwrap();
        assert!(consolidate(&a, "example.com", "flw_x").await.is_err());
        assert_eq!(a.db.memory_count().unwrap(), 0);
        assert_eq!(
            a.db.memory_cursor("example.com").unwrap(),
            0,
            "cursor untouched"
        );
    }
}
