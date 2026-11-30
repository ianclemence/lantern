//! Property tests for the context window.
//!
//! The historical fixes here were a provider rejecting a tool reply whose
//! request had been trimmed away, and a summary that left an orphan reply.
//! The invariants are stated over arbitrary valid transcripts.

use lantern_llm::provider::{Message, Role, ToolCall};
use lantern_llm::ContextWindow;
use proptest::prelude::*;

fn call(id: &str) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: "probe".into(),
        arguments: "{}".into(),
    }
}

/// Every tool reply follows the assistant message that requested it, and the
/// request's call id matches the reply's id.
fn assert_pairs_intact(messages: &[Message]) {
    let mut open: Vec<&str> = Vec::new();
    for (i, m) in messages.iter().enumerate() {
        match m.role {
            Role::Tool => {
                assert!(
                    open.contains(&m.tool_call_id.as_deref().unwrap_or("")),
                    "reply at {i} has no matching request"
                );
            }
            Role::Assistant if !m.tool_calls.is_empty() => {
                open = m.tool_calls.iter().map(|c| c.id.as_str()).collect();
            }
            _ => open.clear(),
        }
    }
}

fn transcript(ops: Vec<(u8, u8)>) -> ContextWindow {
    let mut cw = ContextWindow::new(400, 400, 80);
    cw.push(Message::user("objective"));
    for (i, (op, size)) in ops.iter().enumerate() {
        let filler = "x".repeat(usize::from(*size) * 40);
        match op % 4 {
            0 => cw.push(Message::user(format!("note {i} {filler}"))),
            1 => {
                let id = format!("c{i}");
                cw.push(Message::assistant_with_calls("calling", vec![call(&id)]));
                cw.push(Message::tool(&id, &filler));
            }
            2 => cw.push(Message::assistant(format!("answer {i} {filler}"))),
            _ => {
                let id = format!("c{i}");
                cw.push(Message::assistant_with_calls(
                    "two calls",
                    vec![call(&id), call("x")],
                ));
                cw.push(Message::tool(&id, &filler));
                cw.push(Message::tool("x", &filler));
            }
        }
    }
    cw
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn render_keeps_the_system_prompt_and_never_opens_with_a_reply(
        ops in prop::collection::vec((0u8..4, 0u8..8), 0..80),
    ) {
        let cw = transcript(ops);
        let out = cw.render("SYSTEM PROMPT");
        prop_assert_eq!(out[0].role, Role::System);
        prop_assert_eq!(&out[0].content, "SYSTEM PROMPT");
        let live = &out[1..];
        prop_assert!(!matches!(live.first().map(|m| m.role), Some(Role::Tool)));
        assert_pairs_intact(live);
    }

    #[test]
    fn render_stays_inside_the_budget(
        ops in prop::collection::vec((0u8..4, 0u8..8), 0..80),
    ) {
        let cw = transcript(ops);
        let out = cw.render("SYSTEM PROMPT");
        let used: usize = out.iter().map(Message::estimate_tokens).sum();
        // The algorithm accounts for the system prompt and the summary before
        // fitting live messages, so the whole request must fit.
        prop_assert!(used <= 400, "rendered {used} tokens into a 400-token window");
    }

    #[test]
    fn summarizing_never_leaves_an_orphan_and_keeps_recent(
        ops in prop::collection::vec((0u8..4, 0u8..8), 1..80),
    ) {
        let mut cw = transcript(ops);
        // A summary is only claimed to shrink a window that actually crossed
        // the threshold; on a tiny window, adding a summary can add tokens.
        prop_assume!(cw.needs_summary());
        let before = cw.tokens();
        cw.apply_summary("short summary".into());
        prop_assert!(cw.tokens() < before);
        let out = cw.render("SYSTEM PROMPT");
        prop_assert!(out.iter().any(|m| m.content.contains("Summary of earlier work")));
        prop_assert!(!matches!(out.get(2).map(|m| m.role), Some(Role::Tool)));
        assert_pairs_intact(&out[1..]);
    }

    #[test]
    fn clip_keeps_the_tail_and_never_splits_utf8(
        text in ".{0,2000}",
        tokens in 1usize..64,
    ) {
        let clipped = ContextWindow::clip(&text, tokens);
        let max = tokens * 4;
        if text.len() > max {
            prop_assert!(clipped.starts_with("[...truncated...]"));
            let tail = &clipped["[...truncated...]\n".len()..];
            prop_assert!(text.ends_with(tail), "clip did not keep the tail");
        } else {
            prop_assert_eq!(clipped, text);
        }
    }
}
