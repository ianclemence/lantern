//! `triage_finding`: the seven-question gate as an agent tool, so a role can
//! check a candidate before it writes it into the findings block.

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::json;

pub struct TriageFinding;

impl Tool for TriageFinding {
    fn name(&self) -> &'static str {
        "triage_finding"
    }

    fn description(&self) -> &'static str {
        "Apply the seven-question gate to a candidate finding (boundary, \
         preconditions, reproduction, observed result, impact, evidence, fix). \
         Returns pass/hold/fail with what is missing; `hold` means \
         needs_validation."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "boundary": {"type": "string", "description": "which trust boundary is crossed"},
                "preconditions": {"type": "string", "description": "required access/configuration"},
                "reproduction": {"type": "string", "description": "exact request or sequence"},
                "observed_result": {"type": "string", "description": "what the target actually returned"},
                "impact": {"type": "string", "description": "whose data/capability is affected"},
                "evidence": {"type": "string", "description": "the proof, replayable by a second operator"},
                "remediation": {"type": "string", "description": "smallest effective fix"}
            },
            "required": []
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        _ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let gate = lantern_skills::triage::triage(&input);
            let summary = format!(
                "triage {}: answered [{}]; missing [{}]\n{}",
                gate.gate,
                gate.answered.join(", "),
                if gate.missing.is_empty() {
                    "none".into()
                } else {
                    gate.missing.join(", ")
                },
                gate.note
            );
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "gate": gate.gate,
                    "answered": gate.answered,
                    "missing": gate.missing,
                    "note": gate.note,
                }),
            ))
        })
    }
}
