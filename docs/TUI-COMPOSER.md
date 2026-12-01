# Prompt-box scrolling: what OpenCode and Codex do, and what Lantern does

The bug: a long prompt could not be inspected or edited without losing the
insertion point. Lantern's composer already wrapped and grew, but the visible
window always followed the caret, so scrolling was impossible.

## What OpenCode does

OpenCode treats the prompt as a text buffer with explicit editing actions:

- `input.move.up` / `input.move.down` move the **caret** by a visual line.
- `input.visual.line.home` / `input.visual.line.end` move to the visual line
  edges.
- `input.buffer.home` / `input.buffer.end` move to the whole buffer edges.
- `input.select.*` uses Shift for selection, not for scrolling.
- The prompt viewport follows the caret; the transcript has its own pager.

Source: <https://opencode.ai/docs/keybinds> (Input editing / Composer tables).

## What Codex does

Codex keeps a separate draft-history and transcript pager:

- `Up` / `Down` browse draft history in the composer.
- `Page Up` / `Page Down` scroll the transcript when the composer is focused.
- `Ctrl+T` opens the full transcript overlay, where arrows, Page Up/Down,
  Home/End, and half-page keys scroll independently of the prompt.
- The composer itself is multi-line (`Ctrl+J`, `Shift+Enter`, `Alt+Enter`).

Sources: OpenAI Codex CLI shortcut references and the transcript-overlay
discussion (`Ctrl+T`), plus the `tui.keymap` schema for `scroll_up`,
`scroll_down`, `page_up`, `page_down`.

## Lantern's implementation

Lantern has one screen with a transcript pane and a multi-line composer, so it
combines the useful parts of both:

| Action | Binding | Behaviour |
|---|---|---|
| Scroll prompt up/down | `Shift+Up/Down`, `Ctrl+Up/Down` | Moves the prompt's visible window only; the caret does not move. |
| Page the prompt | `PgUp/PgDn` when the prompt is non-empty | Moves five visual lines, not the transcript. |
| Wheel over the prompt | Mouse wheel inside the composer rectangle | Scrolls the prompt, not the transcript. |
| Wheel elsewhere | Mouse wheel outside the composer | Scrolls the transcript, preserving follow mode semantics. |
| Return to caret | Any edit, Left/Right, Home/End, history recall | Resets the prompt scroll to zero. |
| Caret visibility | Automatic | The caret is hidden while the caret's line is outside the scrolled window. |

The implementation classifies once (`composer_wrap`), clamps the offset to the
real line count, and never moves the caret. Tests:

- `composer_scrolls_inside_the_prompt_without_moving_the_caret`
- `mouse_wheel_over_the_composer_scrolls_the_prompt_not_the_transcript`

The key difference from OpenCode is that Lantern does not need a separate
selection mode yet; the priority was preserving the insertion point while
reading a long drafted prompt. The difference from Codex is that Lantern does
not require a transcript overlay: the wheel target decides which pane scrolls.
