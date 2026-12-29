

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::json;

pub const MAX_STEPS_PER_CALL: usize = 5;

pub const TOTAL_STEP_BUDGET: usize = 10;

pub struct DelegateTask;

impl Tool for DelegateTask {
    fn name(&self) -> &'static str {
        "delegate_task"
    }

    fn description(&self) -> &'static str {
        "Spin off one bounded, focused sub-investigation and get back a condensed summary - \
         useful when your own objective has a distinct sub-question worth its own short tool-\
         calling loop (e.g. \"confirm this one finding with a fresh request\" or \"enumerate \
         just this one thing in more depth\") rather than doing it inline. The sub-task shares \
         your scope and --offensive grant exactly - it can never reach beyond them - and can \
         only use tools from the `tools` list you give it, which can only be tools you \
         yourself already have. It cannot delegate again: this tool is never available inside \
         a delegated sub-task. Capped at 5 steps per call, 10 total across every delegation \
         you make this turn."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "objective": {
                    "type": "string",
                    "description": "what the sub-task should find out or verify, as a self-contained instruction"
                },
                "tools": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "which of your own tools the sub-task may use (a subset of what you have - naming one you don't have is refused)"
                },
                "max_steps": {
                    "type": "integer",
                    "description": "1-5, default 3"
                }
            },
            "required": ["objective", "tools"]
        })
    }

    fn execute<'a>(
        &'a self,
        _input: serde_json::Value,
        _ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            anyhow::bail!(
                "delegate_task must run through the calling role's own tool-calling loop \
                 (lantern_agent::runtime::role_loop intercepts it); reaching this body means \
                 that interception was skipped, so it refuses rather than doing anything \
                 unbounded"
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn direct_invocation_fails_closed() {
        let ctx = super::super::test_ctx();
        let err = DelegateTask
            .execute(json!({"objective": "x", "tools": []}), &ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("role_loop"), "{err}");
    }

    #[test]
    fn schema_requires_objective_and_tools() {
        let p = DelegateTask.parameters();
        let required: Vec<&str> = p["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(required.contains(&"objective"));
        assert!(required.contains(&"tools"));
    }
}
