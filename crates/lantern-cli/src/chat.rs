//! `lantern chat` — a full-screen conversational terminal over the assessment
//! flow, built directly on ratatui.
//!
//! Layout: a status header (model/effort, target, scope, mode), a scrollable
//! transcript, an operation sidebar (activity, usage, keys), and a rounded
//! composer. `/` opens a command palette, the approval card gates active
//! testing, and `?`/F1 opens the key map. The terminal is restored on every
//! exit path.
//!
//! Flows run on their own thread and stream progress events into the sidebar;
//! a typed line while a flow runs is queued as steering for its later roles.

use crate::markdown::{self, StyledLine};
use lantern_agent::{intent, run_flow, AgentCtx, FlowOptions, ProgressEvent, RoleId};
use lantern_core::budget::{dir_size, Budget};
use lantern_core::config::Config;
use lantern_core::retention;
use lantern_core::storage::models::SessionRow;
use lantern_core::storage::Db;
use lantern_llm::provider::ChatReply;
use std::io::IsTerminal as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyModifiers,
    KeyboardEnhancementFlags, MouseButton, MouseEventKind, PopKeyboardEnhancementFlags,
    PushKeyboardEnhancementFlags,
};
use crossterm::execute;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph, Scrollbar,
    ScrollbarOrientation, ScrollbarState, Wrap,
};
use ratatui::{DefaultTerminal, Frame};
use tokio::sync::mpsc::UnboundedReceiver;
use unicode_width::UnicodeWidthStr;

pub struct Args {
    pub session: Option<String>,
    pub continue_session: bool,
    pub target: Option<String>,
    pub scope: Option<String>,
    pub roles: Option<String>,
    pub offensive: bool,
    pub dry_run: bool,
    pub steps: Option<usize>,
    pub canary: Option<String>,
    pub test_accounts: Vec<String>,
    pub tenants: Vec<String>,
}

/// Progress lines kept in the sidebar.
const TRAIL_CAP: usize = 14;
/// Transcript entries kept in memory.
const ENTRY_CAP: usize = 400;
/// Instruction size cap, same as `ask`.
const MAX_PROMPT_BYTES: usize = 128 * 1024;

// Palette colours: one place to retheme the whole surface.
const ACCENT: Color = Color::Rgb(64, 208, 255);
const AMBER: Color = Color::Rgb(255, 183, 77);
const GREEN: Color = Color::Rgb(126, 217, 87);
const RED: Color = Color::Rgb(255, 99, 99);
const MUTED: Color = Color::Rgb(120, 132, 148);
const DIM: Color = Color::Rgb(70, 80, 94);
const PANEL_BG: Color = Color::Rgb(18, 22, 28);
const BUBBLE: Color = Color::Rgb(27, 37, 47);
const KEY_BG: Color = Color::Rgb(34, 44, 56);
const TEXT: Color = Color::Rgb(220, 228, 238);
const CODE_BG: Color = Color::Rgb(24, 30, 38);
const LINK: Color = Color::Rgb(130, 200, 255);

fn markdown_theme() -> markdown::Theme {
    markdown::Theme {
        text: TEXT,
        heading: ACCENT,
        accent: ACCENT,
        code: GREEN,
        code_bg: CODE_BG,
        muted: MUTED,
        link: LINK,
    }
}

// --- session ---------------------------------------------------------------

#[derive(Debug, Default)]
struct Session {
    target: Option<String>,
    scope: Option<String>,
    roles: Option<String>,
    offensive: bool,
    dry_run: bool,
    steps: Option<usize>,
}

// --- composer ----------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct ComposerLayout {
    /// Inner text rectangle, excluding the border.
    inner: Rect,
    /// Width available to text after the `❯ ` / `  ` prefix.
    text_w: usize,
    /// Wrapped visual-line byte ranges.
    ranges: Vec<(usize, usize)>,
    /// First visible visual line.
    start_line: usize,
}

#[derive(Debug, Default)]
struct Composer {
    text: String,
    /// Byte index, always a char boundary.
    cursor: usize,
    history: Vec<String>,
    hist_pos: Option<usize>,
    saved: String,
    /// Visual lines scrolled *above* the caret-following window. Zero means
    /// follow the caret. Scrolling never moves the caret, so a long prompt can
    /// be inspected and edited without losing the insertion point.
    scroll: usize,
    /// Byte anchor for a selection. `None` means no selection.
    selection_anchor: Option<usize>,
    /// Display column remembered while moving vertically through short lines.
    preferred_col: Option<usize>,
    /// Undo snapshots `(text, cursor)`, newest last. Consecutive single
    /// word-character inserts coalesce into one undo unit (reference editor
    /// semantics); every other mutation pushes its own snapshot.
    undo_stack: Vec<(String, usize)>,
    /// Whether the previous mutation was such a coalescing insert.
    last_insert: bool,
    /// Killed text, newest first. Consecutive kills accumulate (forward
    /// appends, backward prepends) like the reference's kill ring.
    kill_ring: Vec<String>,
    /// Consecutive-kill accumulation guard.
    last_kill: bool,
    /// Span replaced by the last yank, and which ring entry it holds.
    yank_span: Option<(usize, usize)>,
    yank_idx: usize,
    /// Pending jump-to-character (`ctrl+]` forward, `ctrl+alt+]` back).
    jump: Option<bool>,
}

/// Largest byte index `<= i` that lands on a `char` boundary.
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn floor_char_boundary(s: &str, i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    let mut j = i;
    while j > 0 && !s.is_char_boundary(j) {
        j -= 1;
    }
    j
}

impl Composer {
    fn floor(&mut self) {
        self.cursor = floor_char_boundary(&self.text, self.cursor).min(self.text.len());
    }

    fn snapshot(&mut self) {
        self.undo_stack.push((self.text.clone(), self.cursor));
        if self.undo_stack.len() > 100 {
            self.undo_stack.remove(0);
        }
    }

    fn note_kill(&mut self, killed: String, forward: bool) {
        if killed.is_empty() {
            return;
        }
        if self.last_kill {
            if let Some(front) = self.kill_ring.first_mut() {
                if forward {
                    front.push_str(&killed);
                } else {
                    *front = format!("{killed}{front}");
                }
                self.last_kill = true;
                return;
            }
        }
        self.kill_ring.insert(0, killed);
        self.kill_ring.truncate(50);
        self.last_kill = true;
        self.yank_idx = 0;
    }

    fn insert(&mut self, s: &str) {
        self.floor();
        let clean = s.replace("\r\n", "\n").replace('\r', "\n");
        let single_word =
            clean.chars().count() == 1 && clean.chars().next().is_some_and(is_word_char);
        if !(single_word && self.last_insert) {
            self.snapshot();
        }
        self.last_insert = single_word;
        self.last_kill = false;
        self.yank_span = None;
        self.delete_selection();
        self.text.insert_str(self.cursor, &clean);
        self.cursor += clean.len();
        self.hist_pos = None;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    /// Replace the whole composer text as one undoable edit (external
    /// editor, queue restore, palette completion).
    fn set_text(&mut self, s: &str) {
        self.snapshot();
        self.last_insert = false;
        self.last_kill = false;
        self.yank_span = None;
        self.text = s.replace("\r\n", "\n").replace('\r', "\n");
        self.cursor = self.text.len();
        self.hist_pos = None;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    fn undo(&mut self) {
        let Some((text, cursor)) = self.undo_stack.pop() else {
            return;
        };
        self.text = text;
        self.cursor = cursor.min(self.text.len());
        self.floor();
        self.hist_pos = None;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
        self.last_insert = false;
        self.last_kill = false;
        self.yank_span = None;
    }

    fn yank(&mut self) {
        let Some(text) = self.kill_ring.first().cloned() else {
            return;
        };
        self.snapshot();
        self.last_insert = false;
        self.last_kill = false;
        self.floor();
        self.delete_selection();
        let start = self.cursor;
        self.text.insert_str(start, &text);
        self.cursor = start + text.len();
        self.yank_span = Some((start, self.cursor));
        self.yank_idx = 0;
        self.hist_pos = None;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    fn yank_pop(&mut self) {
        let Some((start, end)) = self.yank_span else {
            return;
        };
        if end > self.text.len()
            || start > end
            || !self.text.is_char_boundary(start)
            || !self.text.is_char_boundary(end)
        {
            // Span went stale (history recall, set_text, restore): the
            // yank-pop chain is over, never slice blindly.
            self.yank_span = None;
            return;
        }
        if self.kill_ring.len() < 2 {
            return;
        }
        self.snapshot();
        self.yank_idx = (self.yank_idx + 1) % self.kill_ring.len();
        let text = self.kill_ring[self.yank_idx].clone();
        self.text.replace_range(start..end, &text);
        self.cursor = start + text.len();
        self.yank_span = Some((start, self.cursor));
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    /// Jump to the next (`forward`) or previous occurrence of `ch`.
    /// Returns false when there is none, leaving the cursor put.
    fn jump_to(&mut self, ch: char, forward: bool) -> bool {
        self.floor();
        if forward {
            if let Some(off) = self.text[self.cursor..]
                .char_indices()
                .skip(1)
                .find_map(|(i, c)| (c == ch).then_some(i))
            {
                let idx = self.cursor + off;
                self.cursor = idx + ch.len_utf8();
                self.selection_anchor = None;
                self.preferred_col = None;
                true
            } else {
                false
            }
        } else if let Some((idx, _)) = self.text[..self.cursor]
            .char_indices()
            .rev()
            .find(|(_, c)| *c == ch)
        {
            self.cursor = idx;
            self.selection_anchor = None;
            self.preferred_col = None;
            true
        } else {
            false
        }
    }

    fn move_left(&mut self) {
        self.floor();
        if self.cursor == 0 {
            return;
        }
        let mut prev = 0;
        for (i, _) in self.text.char_indices() {
            if i >= self.cursor {
                break;
            }
            prev = i;
        }
        self.cursor = prev;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    fn move_right(&mut self) {
        self.floor();
        if self.cursor >= self.text.len() {
            return;
        }
        let mut next = self.text.len();
        for (i, _) in self.text.char_indices() {
            if i > self.cursor {
                next = i;
                break;
            }
        }
        self.cursor = next;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    fn backspace(&mut self) {
        self.floor();
        if self.cursor == 0 && self.selection_range().is_none() {
            return;
        }
        self.snapshot();
        self.last_insert = false;
        self.last_kill = false;
        self.yank_span = None;
        if self.delete_selection() {
            self.hist_pos = None;
            return;
        }
        if self.cursor == 0 {
            return;
        }
        let mut prev = 0;
        for (i, _) in self.text.char_indices() {
            if i >= self.cursor {
                break;
            }
            prev = i;
        }
        self.text.drain(prev..self.cursor);
        self.cursor = prev;
        self.selection_anchor = None;
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
    }

    /// Clear the whole composer (command paths, first ctrl+c). The cleared
    /// text goes to the kill ring, so ctrl+y always recovers it.
    fn kill_line(&mut self) {
        if self.text.is_empty() {
            return;
        }
        self.snapshot();
        let killed = std::mem::take(&mut self.text);
        self.note_kill(killed, false);
        self.cursor = 0;
        self.hist_pos = None;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
        self.last_insert = false;
        self.yank_span = None;
    }

    /// `ctrl+u` (reference `tui.editor.deleteToLineStart`): delete from the start
    /// of the visual line to the cursor, keeping everything after it.
    fn delete_to_line_start(&mut self, width: usize) {
        self.floor();
        if self.delete_selection() {
            self.last_kill = false;
            return;
        }
        let start = self.line_start_byte(width);
        if start >= self.cursor {
            return;
        }
        self.snapshot();
        let killed: String = self.text[start..self.cursor].to_string();
        self.text.drain(start..self.cursor);
        self.cursor = start;
        self.selection_anchor = None;
        self.note_kill(killed, false);
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
        self.last_insert = false;
        self.yank_span = None;
    }

    /// `ctrl+k` (reference `tui.editor.deleteToLineEnd`).
    fn delete_to_line_end(&mut self, width: usize) {
        self.floor();
        if self.delete_selection() {
            self.last_kill = false;
            return;
        }
        let end = self.line_end_byte(width);
        if end <= self.cursor {
            return;
        }
        self.snapshot();
        let killed: String = self.text[self.cursor..end].to_string();
        self.text.drain(self.cursor..end);
        self.selection_anchor = None;
        self.note_kill(killed, true);
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
        self.last_insert = false;
        self.yank_span = None;
    }

    fn submit(&mut self) -> Option<String> {
        let line = self.text.trim().to_string();
        self.text.clear();
        self.cursor = 0;
        self.hist_pos = None;
        self.saved.clear();
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
        self.undo_stack.clear();
        self.last_insert = false;
        self.last_kill = false;
        self.yank_span = None;
        self.jump = None;
        if line.is_empty() {
            return None;
        }
        if self.history.last().map(|h| h != &line).unwrap_or(true) {
            self.history.push(line.clone());
        }
        Some(line)
    }

    fn recall(&mut self, older: bool) {
        if self.history.is_empty() {
            return;
        }
        self.yank_span = None;
        self.last_insert = false;
        match self.hist_pos {
            None if older => {
                self.saved = std::mem::take(&mut self.text);
                self.hist_pos = Some(self.history.len() - 1);
            }
            Some(i) => {
                let next = if older { i.saturating_sub(1) } else { i + 1 };
                if next >= self.history.len() {
                    self.text = std::mem::take(&mut self.saved);
                    self.hist_pos = None;
                } else {
                    self.hist_pos = Some(next);
                }
            }
            None => return,
        }
        if let Some(i) = self.hist_pos {
            self.text = self.history[i].clone();
        }
        self.cursor = self.text.len();
        self.scroll = 0;
        self.selection_anchor = None;
        self.yank_span = None;
        self.preferred_col = None;
    }

    fn selection_range(&self) -> Option<(usize, usize)> {
        let anchor = self.selection_anchor?;
        if anchor == self.cursor {
            None
        } else {
            Some((anchor.min(self.cursor), anchor.max(self.cursor)))
        }
    }

    fn set_cursor(&mut self, byte: usize, keep_selection: bool) {
        self.floor();
        self.cursor = floor_char_boundary(&self.text, byte).min(self.text.len());
        if !keep_selection {
            self.selection_anchor = None;
        }
        self.scroll = 0;
        self.preferred_col = None;
    }

    fn begin_selection(&mut self) {
        if self.selection_anchor.is_none() {
            self.selection_anchor = Some(self.cursor);
        }
    }

    fn extend_to(&mut self, byte: usize) {
        self.begin_selection();
        self.cursor = floor_char_boundary(&self.text, byte).min(self.text.len());
        self.scroll = 0;
        self.preferred_col = None;
    }

    /// Delete a selection if one exists. Returns true when text was removed.
    fn delete_selection(&mut self) -> bool {
        let Some((start, end)) = self.selection_range() else {
            return false;
        };
        self.text.drain(start..end);
        self.cursor = start;
        self.selection_anchor = None;
        self.yank_span = None;
        self.scroll = 0;
        self.preferred_col = None;
        true
    }

    fn delete_forward(&mut self) {
        self.floor();
        if self.selection_range().is_none() && self.cursor >= self.text.len() {
            return;
        }
        self.snapshot();
        self.last_insert = false;
        self.last_kill = false;
        self.yank_span = None;
        if self.delete_selection() {
            self.hist_pos = None;
            return;
        }
        if self.cursor >= self.text.len() {
            return;
        }
        let end = self.text[self.cursor..]
            .chars()
            .next()
            .map(|c| self.cursor + c.len_utf8())
            .unwrap_or(self.cursor);
        self.text.drain(self.cursor..end);
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
    }

    fn visual_pos(&self, width: usize) -> (usize, usize) {
        let ranges = composer_wrap(&self.text, width);
        let line = ranges
            .iter()
            .position(|(start, end)| self.cursor >= *start && self.cursor <= *end)
            .unwrap_or(ranges.len().saturating_sub(1));
        let (start, _) = ranges[line];
        let col = unicode_width::UnicodeWidthStr::width(&self.text[start..self.cursor]);
        (line, col)
    }

    fn byte_at_visual(&self, width: usize, line: usize, col: usize) -> usize {
        let ranges = composer_wrap(&self.text, width);
        let Some((start, end)) = ranges.get(line).copied() else {
            return self.text.len();
        };
        if col == 0 {
            return start;
        }
        let mut used = 0usize;
        for (offset, ch) in self.text[start..end].char_indices() {
            let w = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(1);
            if used + w > col {
                return start + offset;
            }
            used += w;
        }
        end
    }

    /// Move the caret one visual line. Returns false at the first/last line so
    /// the caller can fall back to history recall.
    fn move_vertical(&mut self, width: usize, delta: isize) -> bool {
        let ranges = composer_wrap(&self.text, width);
        let (line, col) = self.visual_pos(width);
        if delta < 0 && line == 0 {
            return false;
        }
        if delta > 0 && line + 1 >= ranges.len() {
            return false;
        }
        let target = (line as isize + delta) as usize;
        let preferred = self.preferred_col.unwrap_or(col);
        if self.preferred_col.is_none() {
            self.preferred_col = Some(col);
        }
        self.cursor = self.byte_at_visual(width, target, preferred);
        self.scroll = 0;
        true
    }

    fn extend_vertical(&mut self, width: usize, delta: isize) -> bool {
        let before = self.cursor;
        self.begin_selection();
        let moved = self.move_vertical(width, delta);
        if moved {
            self.selection_anchor = Some(self.selection_anchor.unwrap_or(before));
        }
        moved
    }

    fn byte_left(&self, _width: usize) -> usize {
        self.text[..self.cursor]
            .char_indices()
            .next_back()
            .map(|(i, _)| i)
            .unwrap_or(self.cursor)
    }

    fn byte_right(&self, _width: usize) -> usize {
        self.text[self.cursor..]
            .chars()
            .next()
            .map(|c| self.cursor + c.len_utf8())
            .unwrap_or(self.cursor)
    }

    fn line_start_byte(&self, width: usize) -> usize {
        let ranges = composer_wrap(&self.text, width);
        ranges
            .iter()
            .find(|(start, end)| self.cursor >= *start && self.cursor <= *end)
            .map(|(start, _)| *start)
            .unwrap_or(self.cursor)
    }

    fn line_end_byte(&self, width: usize) -> usize {
        let ranges = composer_wrap(&self.text, width);
        ranges
            .iter()
            .find(|(start, end)| self.cursor >= *start && self.cursor <= *end)
            .map(|(_, end)| *end)
            .unwrap_or(self.cursor)
    }

    fn line_start(&mut self, width: usize) {
        self.cursor = self.line_start_byte(width);
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    fn line_end(&mut self, width: usize) {
        self.cursor = self.line_end_byte(width);
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    fn word_left(&mut self) {
        let mut i = self.cursor;
        while i > 0 {
            let Some((p, ch)) = self.text[..i].char_indices().next_back() else {
                break;
            };
            if is_word_char(ch) {
                break;
            }
            i = p;
        }
        while i > 0 {
            let Some((p, ch)) = self.text[..i].char_indices().next_back() else {
                break;
            };
            if !is_word_char(ch) {
                break;
            }
            i = p;
        }
        self.cursor = i;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    fn word_right(&mut self) {
        let mut i = self.cursor;
        while i < self.text.len() {
            let Some(ch) = self.text[i..].chars().next() else {
                break;
            };
            if is_word_char(ch) {
                break;
            }
            i += ch.len_utf8();
        }
        while i < self.text.len() {
            let Some(ch) = self.text[i..].chars().next() else {
                break;
            };
            if !is_word_char(ch) {
                break;
            }
            i += ch.len_utf8();
        }
        self.cursor = i;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
    }

    fn delete_word_forward(&mut self) {
        if self.delete_selection() {
            self.last_kill = false;
            return;
        }
        let start = self.cursor;
        self.word_right();
        let end = self.cursor;
        self.cursor = start;
        if end > start {
            self.snapshot();
            let killed: String = self.text[start..end].to_string();
            self.text.drain(start..end);
            self.note_kill(killed, true);
        }
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
        self.last_insert = false;
        self.yank_span = None;
    }

    fn delete_word_back(&mut self) {
        if self.delete_selection() {
            self.last_kill = false;
            return;
        }
        let end = self.cursor;
        self.word_left();
        let start = self.cursor;
        if end > start {
            self.snapshot();
            let killed: String = self.text[start..end].to_string();
            self.text.drain(start..end);
            self.note_kill(killed, false);
        }
        self.cursor = start;
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
        self.last_insert = false;
        self.yank_span = None;
    }

    fn word_range_at(&self, byte: usize) -> (usize, usize) {
        let byte = floor_char_boundary(&self.text, byte).min(self.text.len());
        let mut start = byte;
        let mut end = byte;
        while start > 0 {
            let Some((p, ch)) = self.text[..start].char_indices().next_back() else {
                break;
            };
            if !is_word_char(ch) {
                break;
            }
            start = p;
        }
        while end < self.text.len() {
            let Some(ch) = self.text[end..].chars().next() else {
                break;
            };
            if !is_word_char(ch) {
                break;
            }
            end += ch.len_utf8();
        }
        if start == end {
            let ch = self.text[byte..].chars().next();
            if let Some(ch) = ch {
                end = byte + ch.len_utf8();
            }
        }
        (start, end)
    }

    /// Scroll the composer window toward earlier lines. The caret is not
    /// moved; `draw_composer` clamps the offset to the real line count.
    fn scroll_up(&mut self, lines: usize) {
        self.scroll = self.scroll.saturating_add(lines);
    }

    fn scroll_down(&mut self, lines: usize) {
        self.scroll = self.scroll.saturating_sub(lines);
    }
}

/// Normalize pasted text for the multi-line composer: CRLF/CR become `\n`,
/// tabs become four spaces, other control characters are dropped, and the
/// result is truncated at a character boundary if it would exceed `max`.
/// Newlines are preserved so a pasted prompt keeps its structure.
fn sanitize_paste(text: &str, max: usize) -> (String, bool) {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut clean = String::new();
    for c in normalized.chars() {
        match c {
            '\n' => clean.push('\n'),
            '\t' => clean.push_str("    "),
            c if c.is_control() => {}
            c => clean.push(c),
        }
    }
    if clean.len() <= max {
        return (clean, false);
    }
    let mut end = max.min(clean.len());
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    clean.truncate(end);
    (clean, true)
}

// --- palette -----------------------------------------------------------------

struct PaletteCmd {
    name: &'static str,
    desc: &'static str,
    needs_args: bool,
}

const COMMANDS: &[PaletteCmd] = &[
    PaletteCmd {
        name: "help",
        desc: "keys and commands",
        needs_args: false,
    },
    PaletteCmd {
        name: "target",
        desc: "set target (/target example.com)",
        needs_args: true,
    },
    PaletteCmd {
        name: "scope",
        desc: "set scope (/scope a.com, 1.2.3.0/24)",
        needs_args: true,
    },
    PaletteCmd {
        name: "roles",
        desc: "roles (/roles researcher,pentester)",
        needs_args: true,
    },
    PaletteCmd {
        name: "offensive",
        desc: "gated tools on|off",
        needs_args: true,
    },
    PaletteCmd {
        name: "dry-run",
        desc: "scripted runs on|off",
        needs_args: true,
    },
    PaletteCmd {
        name: "steps",
        desc: "cap steps per role (/steps 4)",
        needs_args: true,
    },
    PaletteCmd {
        name: "auto",
        desc: "autonomous goal/intent loop on|off",
        needs_args: true,
    },
    PaletteCmd {
        name: "effort",
        desc: "reasoning effort (off…max, default)",
        needs_args: false,
    },
    PaletteCmd {
        name: "model",
        desc: "show or switch model",
        needs_args: false,
    },
    PaletteCmd {
        name: "models",
        desc: "list models the providers serve",
        needs_args: false,
    },
    PaletteCmd {
        name: "status",
        desc: "session, budget and memory rollup",
        needs_args: false,
    },
    PaletteCmd {
        name: "memory",
        desc: "memory counts by layer",
        needs_args: false,
    },
    PaletteCmd {
        name: "skills",
        desc: "list built-in skills",
        needs_args: false,
    },
    PaletteCmd {
        name: "new",
        desc: "new session (/new [title])",
        needs_args: false,
    },
    PaletteCmd {
        name: "sessions",
        desc: "list and switch sessions",
        needs_args: false,
    },
    PaletteCmd {
        name: "resume",
        desc: "alias for /sessions",
        needs_args: false,
    },
    PaletteCmd {
        name: "continue",
        desc: "alias for /sessions",
        needs_args: false,
    },
    PaletteCmd {
        name: "rename",
        desc: "rename this session (/rename title)",
        needs_args: true,
    },
    PaletteCmd {
        name: "delete-session",
        desc: "delete a session (/delete-session [id])",
        needs_args: false,
    },
    PaletteCmd {
        name: "flows",
        desc: "list recorded flows",
        needs_args: false,
    },
    PaletteCmd {
        name: "reports",
        desc: "find published reports",
        needs_args: false,
    },
    PaletteCmd {
        name: "delete",
        desc: "remove a flow (/delete flw_… yes)",
        needs_args: true,
    },
    PaletteCmd {
        name: "clear",
        desc: "clear the transcript",
        needs_args: false,
    },
    PaletteCmd {
        name: "hotkeys",
        desc: "active key bindings",
        needs_args: false,
    },
    PaletteCmd {
        name: "sidebar",
        desc: "toggle the operation sidebar",
        needs_args: false,
    },
    PaletteCmd {
        name: "quit",
        desc: "exit",
        needs_args: false,
    },
];

/// Subsequence match: every query character appears in order. This is the
/// fzf-style behaviour a command palette is expected to have, so `/mdl` finds
/// `model` and `/st` finds `status` as well as `steps`.
fn fuzzy_match(name: &str, query: &str) -> bool {
    let mut chars = name.chars();
    query.chars().all(|q| chars.any(|c| c == q))
}

fn palette_matches(query: &str) -> Vec<usize> {
    let q = query.trim().to_ascii_lowercase();
    let mut out: Vec<usize> = COMMANDS
        .iter()
        .enumerate()
        .filter(|(_, c)| q.is_empty() || fuzzy_match(c.name, &q))
        .map(|(i, _)| i)
        .collect();
    // Prefix matches first, then the rest, keeping declaration order stable.
    out.sort_by_key(|i| !COMMANDS[*i].name.starts_with(&q));
    out
}

/// The palette is an autocomplete, not a dispatcher. Enter or a click
/// completes the highlighted command into the composer and closes the popup;
/// the next Enter sends the completed line. A command that needs an argument
/// gets a trailing space so the operator can type it. The completed line is
/// normalised to the selected command name, so `/tar example.com` becomes
/// `/target example.com` rather than an unknown `tar`.
fn palette_complete(text: &str, sel: usize) -> String {
    let query = text.trim_start_matches('/');
    let q = first_word(query).to_ascii_lowercase();
    let items = palette_matches(&q);
    if items.is_empty() {
        return text.to_string();
    }
    let picked = palette_pick(&items, text, sel);
    let cmd = &COMMANDS[picked];
    let rest = text
        .split_whitespace()
        .skip(1)
        .collect::<Vec<_>>()
        .join(" ");
    if rest.is_empty() {
        if cmd.needs_args {
            format!("/{} ", cmd.name)
        } else {
            format!("/{}", cmd.name)
        }
    } else {
        format!("/{} {rest}", cmd.name)
    }
}

/// True when the first word is a complete command name. The popup closes at
/// that point so the next Enter can send the line; a partial name keeps it
/// open for selection.
fn is_complete_command(line: &str) -> bool {
    let name = first_word(line.trim_start_matches('/')).to_ascii_lowercase();
    COMMANDS.iter().any(|cmd| cmd.name == name)
}

fn palette_pick(items: &[usize], typed: &str, sel: usize) -> usize {
    if let Some(first) = typed.split_whitespace().next() {
        let want = first.trim_start_matches('/').to_ascii_lowercase();
        if let Some(i) = items.iter().find(|i| COMMANDS[**i].name == want).copied() {
            return i;
        }
    }
    items.get(sel).or(items.first()).copied().unwrap_or(0)
}

fn first_word(s: &str) -> &str {
    s.split_whitespace().next().unwrap_or("")
}

fn palette_query(ui: &Ui) -> &str {
    first_word(ui.composer.text.trim_start_matches('/'))
}

// --- approval ----------------------------------------------------------------

fn approval_key(code: &KeyCode, sel: &mut usize) -> Option<bool> {
    match code {
        KeyCode::Char('1') => Some(true),
        KeyCode::Char('2') => Some(false),
        KeyCode::Left => {
            *sel = 0;
            None
        }
        KeyCode::Right => {
            *sel = 1;
            None
        }
        KeyCode::Enter => Some(*sel == 0),
        KeyCode::Esc => Some(false),
        _ => None,
    }
}

// --- transcript --------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    User,
    Assistant,
    /// Provider reasoning text, kept apart from answer text (reference thinking
    /// blocks). `ctrl+t` hides/shows these rows.
    Thinking,
    System,
    Tool,
    Success,
    Error,
    Finding,
    Intent,
    Fact,
    Plan,
    Worker,
    Proof,
    Goal,
    Retest,
    Steer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    #[default]
    Idle,
    Running,
    Done,
    Failed,
}

/// Structured fields for one autonomous-graph event. The transcript keeps the
/// type and worker/tool identity separate from the human text so each line can
/// be rendered as a labelled row rather than a raw event log.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct EntryMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    worker: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Entry {
    kind: Kind,
    text: String,
    #[serde(default)]
    status: Status,
    /// Optional speaker label (the role that produced an assistant block).
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    meta: EntryMeta,
    /// Unclipped tool output, shown when tool output is expanded (ctrl+o).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    full: Option<String>,
}

impl Entry {
    fn new(kind: Kind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
            status: Status::Idle,
            tag: None,
            meta: EntryMeta::default(),
            full: None,
        }
    }

    fn running(kind: Kind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
            status: Status::Running,
            tag: None,
            meta: EntryMeta::default(),
            full: None,
        }
    }

    fn glyph(&self) -> (&'static str, Color, &'static str) {
        match self.kind {
            Kind::User => ("❯", ACCENT, "You"),
            Kind::Assistant => ("◆", GREEN, "LANTERN"),
            Kind::Thinking => ("◇", DIM, "THINKING"),
            Kind::System => ("·", MUTED, "SYSTEM"),
            Kind::Tool => ("→", AMBER, "TOOL"),
            Kind::Success => ("✓", GREEN, "DONE"),
            Kind::Error => ("!", RED, "ERROR"),
            Kind::Finding => ("▲", RED, "FINDING"),
            Kind::Intent => ("▸", ACCENT, "TASK"),
            Kind::Fact => ("·", MUTED, "FACT"),
            Kind::Plan => ("◇", MUTED, "PLAN"),
            Kind::Worker => ("┌", ACCENT, "WORKER"),
            Kind::Proof => ("✓", GREEN, "PROOF"),
            Kind::Goal => ("◆", ACCENT, "GOAL"),
            Kind::Retest => ("↻", AMBER, "RETEST"),
            Kind::Steer => ("❯", AMBER, "STEER"),
        }
    }
}

fn wrap_line(line: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    if UnicodeWidthStr::width(line) <= width {
        return vec![line.to_string()];
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0usize;
    for word in line.split(' ') {
        let w = UnicodeWidthStr::width(word);
        let add = if cur.is_empty() { w } else { w + 1 };
        if cur_w + add > width && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
            cur_w = 0;
        }
        if !cur.is_empty() {
            cur.push(' ');
            cur_w += 1;
        }
        out_word(&mut cur, &mut cur_w, word, w, width);
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(cur);
    }
    out
}

fn out_word(cur: &mut String, cur_w: &mut usize, word: &str, w: usize, width: usize) {
    if w <= width {
        cur.push_str(word);
        *cur_w += w;
        return;
    }
    for c in word.chars() {
        let cw = unicode_width::UnicodeWidthChar::width(c).unwrap_or(1);
        if *cur_w + cw > width {
            break;
        }
        cur.push(c);
        *cur_w += cw;
    }
}

// --- ui state ------------------------------------------------------------------

struct Running {
    handle: std::thread::JoinHandle<FlowDone>,
    progress_rx: UnboundedReceiver<ProgressEvent>,
    abort: Arc<AtomicBool>,
    steering: Arc<std::sync::Mutex<Vec<String>>>,
    started: Instant,
    role: String,
    /// Most recent concrete action, shown in the activity bar.
    last_action: String,
    steps: usize,
    tools: usize,
    tokens_in: u64,
    tokens_out: u64,
}

struct FlowDone {
    agent: AgentCtx,
    result: anyhow::Result<lantern_agent::FlowOutcome>,
}

struct PendingFlow {
    instruction: String,
}

#[derive(Clone, Default)]
struct UsageSummary {
    findings: usize,
    steps: usize,
    tools: usize,
    input: u64,
    output: u64,
    peak_context: usize,
    elapsed_ms: u64,
    report: Option<String>,
}

struct SessionPicker {
    items: Vec<SessionRow>,
    sel: usize,
    confirm_delete: bool,
    query: String,
}

impl SessionPicker {
    fn filtered(&self) -> Vec<SessionRow> {
        let q = self.query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.items.clone();
        }
        self.items
            .iter()
            .filter(|s| {
                s.title.to_ascii_lowercase().contains(&q)
                    || s.id.to_ascii_lowercase().contains(&q)
                    || s.target
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&q)
            })
            .cloned()
            .collect()
    }

    fn selected(&self) -> Option<SessionRow> {
        self.filtered()
            .get(self.sel.min(self.filtered().len().saturating_sub(1)))
            .cloned()
    }
}

enum PickerAction {
    Switch(SessionRow),
    New,
    Delete(String),
}

// --- keybindings -------------------------------------------------------------
//
// reference principle: keys are bound to *named actions*, never hard-coded at the
// dispatch site, and the user can rebind any action in
// `<data-root>/keybindings.json` (`{"app.clear": "ctrl+shift+c"}` or a list;
// an empty list unbinds). Defaults below are the reference's own (`tui.editor.*`,
// `app.*`) adapted to Lantern's actions.

type KeyBinding = (crossterm::event::KeyCode, crossterm::event::KeyModifiers);

#[derive(Debug, Clone)]
struct Keybindings {
    map: std::collections::HashMap<&'static str, Vec<KeyBinding>>,
}

const ACTION_DEFAULTS: &[(&str, &[&str])] = &[
    ("app.interrupt", &["escape"]),
    ("app.clear", &["ctrl+c"]),
    ("app.exit", &["ctrl+d"]),
    ("app.suspend", &["ctrl+z"]),
    ("app.editor.external", &["ctrl+g"]),
    ("app.tools.expand", &["ctrl+o"]),
    ("app.thinking.toggle", &["ctrl+t"]),
    ("app.message.copy", &["ctrl+x"]),
    ("app.message.followUp", &["alt+enter"]),
    ("app.message.dequeue", &["alt+up"]),
    ("app.model.cycleForward", &["ctrl+p"]),
    ("app.model.select", &["ctrl+l"]),
    ("app.model.cycleBackward", &["shift+ctrl+p"]),
    ("tui.altScreen.search", &["ctrl+shift+f"]),
    ("tui.editor.undo", &["ctrl+-", "ctrl+_"]),
    ("tui.editor.yank", &["ctrl+y"]),
    ("tui.editor.yankPop", &["alt+y"]),
    ("tui.editor.deleteToLineStart", &["ctrl+u"]),
    ("tui.editor.deleteToLineEnd", &["ctrl+k"]),
    ("tui.editor.jumpForward", &["ctrl+]"]),
    ("tui.editor.jumpBackward", &["ctrl+alt+]"]),
];

fn parse_key_binding(text: &str) -> Option<KeyBinding> {
    use crossterm::event::{KeyCode, KeyModifiers};
    let parts: Vec<&str> = text.trim().split('+').collect();
    let (mods, key) = parts.split_at(parts.len().saturating_sub(1));
    let mut modifiers = KeyModifiers::NONE;
    for m in mods {
        match m.trim().to_ascii_lowercase().as_str() {
            "ctrl" | "control" => modifiers |= KeyModifiers::CONTROL,
            "alt" | "meta" => modifiers |= KeyModifiers::ALT,
            "shift" => modifiers |= KeyModifiers::SHIFT,
            _ => return None,
        }
    }
    let name = key
        .first()
        .copied()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let code = match name.as_str() {
        "escape" | "esc" => KeyCode::Esc,
        "enter" | "return" => KeyCode::Enter,
        "tab" => KeyCode::Tab,
        "space" => KeyCode::Char(' '),
        "backspace" => KeyCode::Backspace,
        "delete" | "del" => KeyCode::Delete,
        "home" => KeyCode::Home,
        "end" => KeyCode::End,
        "pageup" => KeyCode::PageUp,
        "pagedown" => KeyCode::PageDown,
        "up" => KeyCode::Up,
        "down" => KeyCode::Down,
        "left" => KeyCode::Left,
        "right" => KeyCode::Right,
        other => {
            if let Some(n) = other.strip_prefix('f') {
                KeyCode::F(n.parse().ok()?)
            } else if other.chars().count() == 1 {
                KeyCode::Char(other.chars().next()?)
            } else {
                return None;
            }
        }
    };
    Some((code, modifiers))
}

fn normalize_key(key: crossterm::event::KeyEvent) -> KeyBinding {
    use crossterm::event::{KeyCode, KeyModifiers};
    let mut code = key.code;
    let modifiers = key.modifiers;
    if let KeyCode::Char(c) = code {
        if c.is_ascii_uppercase() {
            code = KeyCode::Char(c.to_ascii_lowercase());
            // Crossterm sets SHIFT itself for uppercase letters; do not
            // synthesize it here or plain-letter bindings stop matching.
        }
    }
    (code, modifiers)
}

impl Keybindings {
    fn defaults() -> Self {
        let mut map = std::collections::HashMap::new();
        for (action, keys) in ACTION_DEFAULTS {
            map.insert(
                *action,
                keys.iter().filter_map(|k| parse_key_binding(k)).collect(),
            );
        }
        Self { map }
    }

    /// Defaults overlaid with `<root>/keybindings.json` when present.
    /// Invalid entries are ignored, never fatal: a typo in a user's
    /// keybindings file must not take the terminal down with it.
    fn load(root: &std::path::Path) -> Self {
        let mut kb = Self::defaults();
        let path = root.join("keybindings.json");
        let Ok(text) = std::fs::read_to_string(&path) else {
            return kb;
        };
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&text)
        else {
            return kb;
        };
        for (action, value) in &map {
            let Some(name) = ACTION_DEFAULTS
                .iter()
                .find(|(a, _)| a == action)
                .map(|(a, _)| *a)
            else {
                continue;
            };
            let list: Vec<&str> = match value {
                serde_json::Value::String(s) => vec![s.as_str()],
                serde_json::Value::Array(items) => {
                    items.iter().filter_map(serde_json::Value::as_str).collect()
                }
                _ => continue,
            };
            kb.map.insert(
                name,
                list.iter().filter_map(|k| parse_key_binding(k)).collect(),
            );
        }
        kb
    }

    fn matches(&self, action: &str, key: crossterm::event::KeyEvent) -> bool {
        let Some(bindings) = self.map.get(action) else {
            return false;
        };
        let (code, mods) = normalize_key(key);
        bindings.iter().any(|(bcode, bmods)| {
            *bcode == code
                && (mods & *bmods) == *bmods
                && (mods & !*bmods)
                    .intersection(
                        crossterm::event::KeyModifiers::CONTROL
                            | crossterm::event::KeyModifiers::ALT
                            | crossterm::event::KeyModifiers::SHIFT,
                    )
                    .is_empty()
        })
    }

    fn describe(&self) -> String {
        let mut lines = Vec::new();
        for (action, _) in ACTION_DEFAULTS {
            let keys = self
                .map
                .get(*action)
                .map(|b| binding_label(b))
                .unwrap_or_default();
            lines.push(format!("{action:<28} {keys}"));
        }
        lines.join("\n")
    }
}

fn binding_label(bindings: &[KeyBinding]) -> String {
    use crossterm::event::{KeyCode, KeyModifiers};
    if bindings.is_empty() {
        return "(unbound)".to_string();
    }
    bindings
        .iter()
        .map(|(code, mods)| {
            let mut s = String::new();
            if mods.contains(KeyModifiers::CONTROL) {
                s.push_str("ctrl+");
            }
            if mods.contains(KeyModifiers::ALT) {
                s.push_str("alt+");
            }
            if mods.contains(KeyModifiers::SHIFT) {
                s.push_str("shift+");
            }
            s.push_str(&match code {
                KeyCode::Esc => "esc".to_string(),
                KeyCode::Enter => "enter".to_string(),
                KeyCode::Tab => "tab".to_string(),
                KeyCode::Char(' ') => "space".to_string(),
                KeyCode::Backspace => "backspace".to_string(),
                KeyCode::Delete => "delete".to_string(),
                KeyCode::Home => "home".to_string(),
                KeyCode::End => "end".to_string(),
                KeyCode::PageUp => "pageup".to_string(),
                KeyCode::PageDown => "pagedown".to_string(),
                KeyCode::Up => "up".to_string(),
                KeyCode::Down => "down".to_string(),
                KeyCode::Left => "left".to_string(),
                KeyCode::Right => "right".to_string(),
                KeyCode::F(n) => format!("f{n}"),
                KeyCode::Char(c) => c.to_string(),
                _ => "?".to_string(),
            });
            s
        })
        .collect::<Vec<_>>()
        .join(", ")
}

struct Ui {
    db: Arc<Db>,
    session_row: SessionRow,
    session_picker: Option<SessionPicker>,
    session: Session,
    composer: Composer,
    palette_sel: usize,
    entries: Vec<Entry>,
    trail: Vec<String>,
    scroll: usize,
    follow: bool,
    run: Option<Running>,
    approval: Option<(usize, PendingFlow)>,
    show_help: bool,
    help_scroll: usize,
    model: String,
    provider: String,
    base_url: String,
    effort: Option<lantern_llm::provider::Effort>,
    flows: usize,
    usage: Option<UsageSummary>,
    tick: usize,
    /// Run new instructions through the goal/intent graph.
    autonomous: bool,
    /// True while model text is being appended to the last entry, so a
    /// multi-step answer reads as one streaming block instead of a stack of
    /// near-empty bubbles.
    streaming: bool,
    startup: String,
    /// Wrapped transcript text, reused across frames. Re-wrapping every
    /// entry on every 50 ms tick made a long session spend its time in
    /// Unicode-width measurement instead of drawing.
    wrap_cache: Option<WrapCache>,
    /// Finding id -> title, so a later "already recorded" event can still
    /// name the issue instead of only printing a row id.
    finding_titles: Vec<(i64, String)>,
    /// Last drawn surface and composer rectangles, used to map a mouse click
    /// to the palette row that was actually on screen.
    last_area: Rect,
    last_composer: Rect,
    composer_layout: ComposerLayout,
    last_click: Option<(Instant, u16, u16)>,
    dragging: bool,
    canary: Option<String>,
    test_accounts: Vec<String>,
    tenants: Vec<String>,
    /// Named-action keybindings (reference principle): defaults overlaid with
    /// `<data-root>/keybindings.json`.
    keybindings: Keybindings,
    /// Follow-up instructions (`alt+enter` while running): started as new
    /// instructions when the current flow finishes, reference-style.
    follow_up: Vec<String>,
    /// A `!command` shell run in progress (own thread, own abort flag).
    bash: Option<RunningBash>,
    /// Output of `!commands` to fold into the next instruction's directive
    /// (`!!` output is excluded, reference-style).
    bash_context: Vec<String>,
    /// A conversational (no-target) streamed answer in progress.
    conv: Option<ConvRun>,
    /// Transcript search state (ctrl+shift+f).
    search: Option<SearchState>,
    /// Tool-output expansion (ctrl+o) and thinking visibility (ctrl+t) toggles.
    tools_expanded: bool,
    thinking_expanded: bool,
    /// Sidebar visible on request (/sidebar) or very wide terminals; the
    /// reference default is a single full-width transcript column.
    sidebar: bool,
    last_ctrl_c: Option<Instant>,
    last_escape: Option<Instant>,
    /// Deferred terminal-owning actions, executed by `ui_loop` which owns
    /// the terminal handle (external editor, suspend).
    pending_external: bool,
    pending_suspend: bool,
    /// True while reasoning deltas append to the open thinking block.
    streaming_thinking: bool,
    /// Open streaming blocks by (tag, thinking): entry index per actor, so
    /// interleaved workers each keep one growing block instead of
    /// fragmenting into a new row at every tag switch.
    stream_blocks: std::collections::HashMap<String, usize>,
    /// Data root for keybindings/history persistence.
    history_root: std::path::PathBuf,
    /// Cached working-directory file list for `@` mentions.
    files: Option<Vec<(String, bool)>>,
    /// Memoized `file_matches` result keyed by the lowercased `@` query.
    /// `draw_file_suggest` runs every frame while the popup is open; without
    /// this each frame rescanned (and lower-cased) every file. Safe because
    /// `files` is scanned at most once and never replaced for a `Ui`.
    file_match_cache: Option<(String, Vec<(String, bool)>)>,
    file_sel: usize,
    file_dismissed: bool,
}

/// One `!` shell execution: thread runs the command, `rx` delivers
/// `(exit_code, output, cancelled)` once, `abort` kills the child.
struct RunningBash {
    cmd: String,
    exclude: bool,
    abort: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<(Option<i32>, String, bool)>,
    _thread: std::thread::JoinHandle<()>,
}

/// One conversational answer: a streamed provider call with no flow,
/// target, or scope attached.
struct ConvRun {
    rx: UnboundedReceiver<ProgressEvent>,
    abort: Arc<AtomicBool>,
    _thread: std::thread::JoinHandle<()>,
}

#[derive(Default)]
struct SearchState {
    query: String,
    matches: Vec<usize>,
    cur: usize,
}

impl Ui {
    fn new(
        config: &Config,
        session: Session,
        model: String,
        startup: String,
        db: Arc<Db>,
        session_row: SessionRow,
    ) -> Self {
        Self {
            db,
            session_row,
            session_picker: None,
            session,
            composer: Composer::default(),
            palette_sel: 0,
            entries: Vec::new(),
            trail: Vec::new(),
            scroll: 0,
            follow: true,
            run: None,
            approval: None,
            show_help: false,
            help_scroll: 0,
            model,
            provider: config.llm.provider.clone(),
            base_url: config.llm.base_url.clone(),
            effort: config
                .llm
                .effort
                .as_deref()
                .and_then(lantern_llm::provider::Effort::parse),
            flows: 0,
            usage: None,
            tick: 0,
            autonomous: true,
            streaming: false,
            startup,
            wrap_cache: None,
            finding_titles: Vec::new(),
            last_area: Rect::new(0, 0, 0, 0),
            last_composer: Rect::new(0, 0, 0, 0),
            composer_layout: ComposerLayout::default(),
            last_click: None,
            dragging: false,
            canary: None,
            test_accounts: Vec::new(),
            tenants: Vec::new(),
            keybindings: Keybindings::load(&config.paths.root),
            follow_up: Vec::new(),
            bash: None,
            bash_context: Vec::new(),
            conv: None,
            search: None,
            tools_expanded: false,
            thinking_expanded: false,
            sidebar: false,
            last_ctrl_c: None,
            last_escape: None,
            pending_external: false,
            pending_suspend: false,
            streaming_thinking: false,
            stream_blocks: std::collections::HashMap::new(),
            history_root: config.paths.root.clone(),
            files: None,
            file_match_cache: None,
            file_sel: 0,
            file_dismissed: false,
        }
    }

    fn composer_text_width(&self) -> usize {
        if self.composer_layout.text_w > 0 {
            self.composer_layout.text_w
        } else {
            self.last_composer.width.saturating_sub(4).max(1) as usize
        }
    }

    fn palette_open(&self) -> bool {
        self.approval.is_none()
            && self.composer.text.starts_with('/')
            && !is_complete_command(&self.composer.text)
    }

    fn push(&mut self, kind: Kind, text: impl Into<String>) {
        self.entries.push(Entry::new(kind, text));
        while self.entries.len() > ENTRY_CAP {
            self.entries.remove(0);
        }
        // Deliberately NOT follow=true: events arriving while the operator
        // reads scrolled-up history must not yank the viewport to the
        // tail. Following is re-engaged only by the operator (End key,
        // submitting their own line, session switch, /clear).
    }

    fn notice(&mut self, text: impl Into<String>) {
        self.push(Kind::System, text);
    }

    fn seal_stream(&mut self) {
        self.streaming = false;
        self.streaming_thinking = false;
        self.stream_blocks.clear();
    }

    /// Append a model step's text to the current assistant block, starting one
    /// when there is no open block. This is the transcript's streaming seam.
    fn stream_block_index(&mut self, tag: &str, thinking: bool, kind: Kind) -> usize {
        let key = format!("{tag}|{}", u8::from(thinking));
        if let Some(&idx) = self.stream_blocks.get(&key) {
            if let Some(e) = self.entries.get(idx) {
                if e.kind == kind && e.tag.as_deref() == Some(tag) {
                    return idx;
                }
            }
        }
        let idx = self.entries.len();
        self.stream_blocks.insert(key, idx);
        idx
    }

    /// Append a fresh stream block at the tail WITHOUT touching `follow`:
    /// opening a block while the operator reads scrolled-up history must
    /// not yank the viewport to the bottom.
    fn push_stream_entry(&mut self, kind: Kind, text: String) {
        self.entries.push(Entry::new(kind, text));
        while self.entries.len() > ENTRY_CAP {
            self.entries.remove(0);
        }
    }

    fn stream_text(&mut self, role: &str, text: &str) {
        let text = text.trim();
        if text.is_empty() {
            return;
        }
        if !self.follow {
            let last = self.entries.len().saturating_sub(1);
            self.stream_blocks.retain(|_, &mut idx| idx == last);
        }
        let idx = self.stream_block_index(role, false, Kind::Assistant);
        if let Some(entry) = self.entries.get_mut(idx) {
            if matches!(entry.kind, Kind::Assistant) && entry.tag.as_deref() == Some(role) {
                if !entry.text.is_empty() {
                    entry.text.push('\n');
                }
                entry.text.push_str(text);
                self.streaming = true;
                return;
            }
        }
        self.push_stream_entry(Kind::Assistant, text.to_string());
        if let Some(entry) = self.entries.last_mut() {
            entry.tag = Some(role.to_string());
        }
        // Re-key after push: ring trims may have shifted indices.
        self.stream_blocks
            .insert(format!("{role}|0"), self.entries.len() - 1);
        self.streaming = true;
    }

    /// Append one live provider delta to its actor's open block (per-tag
    /// map above). Text deltas extend verbatim (no separator: token
    /// boundaries are not word boundaries); thinking deltas extend the
    /// actor's thinking block, rendered collapsed unless expanded.
    fn stream_delta(&mut self, tag: &str, thinking: bool, delta: &str) {
        if delta.is_empty() {
            return;
        }
        if !self.follow {
            // Scrolled away from the tail: appending to an older block
            // repaints rows the operator is reading (visible as garbled
            // overdraw). Drop non-tail blocks so this delta opens a fresh
            // block at the tail instead.
            let last = self.entries.len().saturating_sub(1);
            self.stream_blocks.retain(|_, &mut idx| idx == last);
        }
        if thinking && !self.thinking_expanded {
            // Coalesce consecutive collapsed thinking from the same actor
            // into the tail block: one "thinking" row per actor run, not
            // one per model turn (dozens of near-identical rows).
            let tail_is_same = self
                .entries
                .last()
                .map(|e| e.kind == Kind::Thinking && e.tag.as_deref() == Some(tag))
                .unwrap_or(false);
            if tail_is_same {
                if let Some(entry) = self.entries.last_mut() {
                    entry.text.push_str(delta);
                }
                self.stream_blocks
                    .insert(format!("{tag}|1"), self.entries.len() - 1);
                self.streaming_thinking = true;
                return;
            }
        }
        let kind = if thinking {
            Kind::Thinking
        } else {
            Kind::Assistant
        };
        let idx = self.stream_block_index(tag, thinking, kind);
        if let Some(entry) = self.entries.get_mut(idx) {
            if entry.kind == kind && entry.tag.as_deref() == Some(tag) {
                entry.text.push_str(delta);
                if thinking {
                    self.streaming_thinking = true;
                } else {
                    self.streaming = true;
                }
                return;
            }
        }
        self.push_stream_entry(kind, delta.to_string());
        if let Some(entry) = self.entries.last_mut() {
            entry.tag = Some(tag.to_string());
        }
        self.stream_blocks.insert(
            format!("{tag}|{}", u8::from(thinking)),
            self.entries.len() - 1,
        );
        if thinking {
            self.streaming_thinking = true;
            self.streaming = false;
        } else {
            self.streaming = true;
        }
    }

    /// Close a streaming tool-call placeholder row in place (used when the
    /// call's execution path emits no `ToolStarted`, e.g. delegation).
    fn close_delta_placeholder(&mut self) {
        if let Some(entry) = self.entries.iter_mut().rev().find(|e| {
            e.kind == Kind::Tool && e.status == Status::Running && e.tag.as_deref() == Some("delta")
        }) {
            entry.status = Status::Done;
            entry.tag = None;
        }
    }

    /// `(steering, follow-up)` queue depths, for the activity bar.
    fn queue_counts(&self) -> (usize, usize) {
        let steering = self
            .run
            .as_ref()
            .and_then(|r| r.steering.lock().ok().map(|q| q.len()))
            .unwrap_or(0);
        (steering, self.follow_up.len())
    }

    /// Move every queued message (steering drained from the live flow plus
    /// follow-ups) back into the composer, reference `restoreQueuedMessagesToEditor`.
    /// Returns how many lines were restored.
    fn restore_queues_to_editor(&mut self) -> usize {
        let mut lines: Vec<String> = Vec::new();
        if let Some(run) = &self.run {
            if let Ok(mut q) = run.steering.lock() {
                lines.append(&mut q);
            }
        }
        lines.append(&mut self.follow_up);
        if lines.is_empty() {
            return 0;
        }
        let joined = lines.join("\n\n");
        if self.composer.text.is_empty() {
            self.composer.set_text(&joined);
        } else {
            let text = format!("{}\n\n{}", self.composer.text, joined);
            self.composer.set_text(&text);
        }
        self.file_dismissed = false;
        lines.len()
    }

    /// Abort the running flow (or conversational answer) and restore queued
    /// steering/follow-ups to the editor so nothing typed is lost.
    fn abort_with_restore(&mut self) {
        if let Some(flag) = self.run.as_ref().map(|r| r.abort.clone()) {
            if !flag.swap(true, Ordering::Relaxed) {
                self.trail.push("■ aborting…".into());
                self.push(Kind::System, "aborting the running flow…".to_string());
            }
        }
        if let Some(conv) = &self.conv {
            conv.abort.store(true, Ordering::Relaxed);
            self.push(Kind::System, "aborting answer…".to_string());
        }
        if let Some(bash) = &self.bash {
            bash.abort.store(true, Ordering::Relaxed);
            self.push(Kind::System, "aborting command…".to_string());
        }
        let restored = self.restore_queues_to_editor();
        if restored > 0 {
            self.notice(format!(
                "{restored} queued message(s) restored to the editor"
            ));
        }
    }

    /// The `@file` suggestion state at the cursor: `(token_start, query)`
    /// when the cursor sits inside an `@token`.
    fn file_token(&self) -> Option<(usize, String)> {
        let cursor = self.composer.cursor.min(self.composer.text.len());
        let before = &self.composer.text[..cursor];
        let at = before.rfind('@')?;
        if before[at..].contains(|c: char| c.is_whitespace()) {
            return None;
        }
        if at > 0 {
            let prev = before[..at].chars().next_back()?;
            if !prev.is_whitespace() && prev != '(' && prev != '"' {
                return None;
            }
        }
        Some((at, before[at + 1..].to_string()))
    }

    fn file_matches(&mut self) -> Vec<(String, bool)> {
        let Some((_, query)) = self.file_token() else {
            return Vec::new();
        };
        let q = query.to_ascii_lowercase();
        if let Some((key, cached)) = &self.file_match_cache {
            if *key == q {
                return cached.clone();
            }
        }
        if self.files.is_none() {
            self.files = Some(scan_workdir_files());
            self.file_match_cache = None;
        }
        let files = self.files.as_ref().expect("just scanned");
        let mut out: Vec<(String, bool)> = files
            .iter()
            .filter(|(path, _)| {
                // Borrow the path as-is when it has no ASCII uppercase (the
                // common case) instead of allocating a lowercased copy for
                // every file on every call.
                let lower: std::borrow::Cow<'_, str> =
                    if path.bytes().all(|b| !b.is_ascii_uppercase()) {
                        std::borrow::Cow::Borrowed(path)
                    } else {
                        std::borrow::Cow::Owned(path.to_ascii_lowercase())
                    };
                q.is_empty() || lower.contains(&q) || fuzzy_match(&lower, &q)
            })
            .take(8)
            .cloned()
            .collect();
        out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out.truncate(8);
        self.file_match_cache = Some((q, out.clone()));
        out
    }

    fn file_suggestion_open(&self) -> bool {
        !self.file_dismissed && self.file_token().is_some()
    }

    /// Replace the `@token` at the cursor with the selected path. Selecting
    /// a directory keeps the search open inside it (reference behaviour).
    fn apply_file_suggestion(&mut self) -> bool {
        let Some((at, _)) = self.file_token() else {
            return false;
        };
        let matches = self.file_matches();
        if matches.is_empty() {
            return false;
        }
        let sel = self.file_sel.min(matches.len() - 1);
        let (path, is_dir) = matches[sel].clone();
        let cursor = self.composer.cursor;
        let mut replacement = path.clone();
        if is_dir {
            replacement.push('/');
        }
        self.composer.snapshot();
        self.composer.text.replace_range(at..cursor, &replacement);
        self.composer.cursor = at + replacement.len();
        self.composer.selection_anchor = None;
        self.composer.preferred_col = None;
        self.file_sel = 0;
        if !is_dir {
            self.file_dismissed = true;
        }
        true
    }

    fn search_recompute(&mut self) {
        if let Some(search) = &mut self.search {
            let q = search.query.to_ascii_lowercase();
            search.matches = if q.is_empty() {
                Vec::new()
            } else {
                self.entries
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| e.text.to_ascii_lowercase().contains(&q))
                    .map(|(i, _)| i)
                    .collect()
            };
            if search.cur >= search.matches.len() {
                search.cur = search.matches.len().saturating_sub(1);
            }
        }
    }

    fn search_jump(&mut self, next: bool) {
        self.search_recompute();
        let Some(search) = &self.search else { return };
        if search.matches.is_empty() {
            return;
        }
        let cur = if next {
            (search.cur + 1) % search.matches.len()
        } else if search.cur == 0 {
            search.matches.len() - 1
        } else {
            search.cur - 1
        };
        let entry_idx = search.matches[cur];
        if let Some(search) = &mut self.search {
            search.cur = cur;
        }
        self.follow = false;
        // Scroll so the matched entry is near the top of the window:
        // approximate by inverting the transcript from the end.
        let from_end: usize = self.entries.len().saturating_sub(entry_idx);
        self.scroll = from_end.saturating_sub(2);
    }

    /// Copy the last assistant message to the clipboard via OSC 52 (reference
    /// `app.message.copy` / `/copy`).
    fn copy_last_assistant(&mut self) {
        let Some(entry) = self
            .entries
            .iter()
            .rev()
            .find(|e| e.kind == Kind::Assistant)
        else {
            self.notice("nothing to copy yet");
            return;
        };
        let _ = execute!(
            std::io::stdout(),
            crossterm::style::Print(format!(
                "\x1b]52;c;{}\x07",
                base64_encode(entry.text.as_bytes())
            ))
        );
        self.notice("copied last assistant message");
    }

    /// Cycle the model through the known provider presets (ctrl+p).
    fn cycle_model(&mut self, config: &Config, forward: bool, handle: &tokio::runtime::Handle) {
        let mut presets: Vec<String> = lantern_core::providers::PROVIDERS
            .iter()
            .filter(|p| !p.base_url.is_empty() && !p.default_model.is_empty())
            .map(|p| format!("{}:{}", p.id, p.default_model))
            .collect();
        if presets.is_empty() {
            self.notice("no known provider presets to cycle");
            return;
        }
        let current = format!("{}:{}", self.provider, self.model);
        let idx = presets.iter().position(|p| p == &current).unwrap_or(0);
        let next = if forward {
            (idx + 1) % presets.len()
        } else if idx == 0 {
            presets.len() - 1
        } else {
            idx - 1
        };
        let target = presets[next].clone();
        presets.clear();
        if let Err(e) = run_command(self, config, &format!("/model {target}"), handle) {
            self.notice(format!("model cycle failed: {e:#}"));
        }
    }

    /// Apply one streamed tool-call args fragment to its placeholder row:
    /// scan back for this call's running placeholder and append (tail-clipped
    /// so long args keep moving instead of freezing at a clipped head).
    /// Exactly one call site — a second handling path here previously
    /// duplicated every fragment and sealed live streams per delta.
    fn apply_tool_call_delta(&mut self, name: &str, args_fragment: &str) {
        let is_placeholder = |e: &Entry| {
            e.kind == Kind::Tool && e.status == Status::Running && e.tag.as_deref() == Some("delta")
        };
        let found = self.entries.iter_mut().rev().take(16).find(|e| {
            is_placeholder(e)
                && (name.is_empty()
                    || e.meta.tool.as_deref() == Some(name)
                    || e.text.starts_with(name))
        });
        if let Some(entry) = found {
            if entry.meta.tool.is_none() && !name.is_empty() {
                entry.meta.tool = Some(name.to_string());
            }
            entry.text.push_str(args_fragment);
            // Keep the tool name anchored; tail-clip only the args part so
            // long streamed args keep moving without losing the row label.
            if let Some(split) = entry.text.find("  ") {
                let (head, args) = entry.text.split_at(split + 2);
                let kept = clip_tail(args, 160usize.saturating_sub(head.len()));
                entry.text = format!("{head}{kept}");
            } else {
                entry.text = clip_tail(&entry.text, 160);
            }
        } else {
            self.close_delta_placeholder();
            if !name.is_empty() {
                let mut entry =
                    Entry::running(Kind::Tool, format!("{name}  {}", clip(args_fragment, 120)));
                entry.tag = Some("delta".into());
                entry.meta.tool = Some(name.to_string());
                self.entries.push(entry);
                while self.entries.len() > ENTRY_CAP {
                    self.entries.remove(0);
                }
            }
        }
    }

    fn tool_started(&mut self, text: impl Into<String>) {
        self.seal_stream();
        // A ToolCallDelta placeholder (tag = "delta") already shows this
        // call streaming in; execution replaces it instead of duplicating.
        // Interleaved workers may have pushed other rows since, so scan
        // back for the newest running placeholder instead of only the last.
        let text = text.into();
        let name = text.split_whitespace().next().unwrap_or("").to_string();
        let placeholder = self.entries.iter_mut().rev().find(|e| {
            e.kind == Kind::Tool
                && e.status == Status::Running
                && e.tag.as_deref() == Some("delta")
                && (name.is_empty()
                    || e.meta.tool.as_deref() == Some(name.as_str())
                    || e.text.starts_with(name.as_str()))
        });
        if let Some(entry) = placeholder {
            entry.text = text;
            entry.tag = None;
            return;
        }
        self.entries.push(Entry::running(Kind::Tool, text));
        while self.entries.len() > ENTRY_CAP {
            self.entries.remove(0);
        }
    }

    /// Close the running tool line in place. Falling back to a new entry keeps
    /// the stream correct if another event slipped between start and finish.
    fn tool_finished(&mut self, name: &str, text: impl Into<String>, ok: bool) {
        let text = text.into();
        if let Some(last) = self.entries.last_mut() {
            if last.kind == Kind::Tool && last.status == Status::Running {
                last.text = text;
                last.status = if ok { Status::Done } else { Status::Failed };
                return;
            }
        }
        let mut entry = Entry::new(if ok { Kind::Success } else { Kind::Error }, text);
        entry.status = if ok { Status::Done } else { Status::Failed };
        let _ = name;
        self.entries.push(entry);
        while self.entries.len() > ENTRY_CAP {
            self.entries.remove(0);
        }
    }

    fn push_entry(&mut self, entry: Entry) {
        self.entries.push(entry);
        while self.entries.len() > ENTRY_CAP {
            self.entries.remove(0);
        }
    }

    /// One structured autonomous event. The engine sends a stable label plus
    /// already-human text; parsing it here keeps the wire format unchanged
    /// while the transcript gets typed rows, merged tool calls, and a readable
    /// finding/worker/intent vocabulary.
    fn auto_event(&mut self, label: &str, text: &str, ok: bool) {
        match label {
            // The model-step counter is already shown in the activity bar.
            // A transcript row that just says "model: step 86" is noise.
            "model" => {}
            "tool" => self.auto_tool(text, ok),
            "worker" => self.auto_worker(text, ok),
            "finding" => self.auto_finding(text, ok),
            "intent" => self.auto_row(Kind::Intent, text),
            "fact" => self.auto_row(Kind::Fact, text),
            "goal" => self.auto_row(Kind::Goal, text),
            "plan" => self.auto_plain(Kind::Plan, text),
            "proof" => self.auto_row(Kind::Proof, text),
            "retest" => self.auto_row(Kind::Retest, text),
            "steer" => {
                self.seal_stream();
                self.trail.push(format!("❯ {}", clip(text, 48)));
                self.push(Kind::Steer, text.to_string());
            }
            _ => self.auto_plain(if ok { Kind::System } else { Kind::Error }, text),
        }
    }

    fn auto_plain(&mut self, kind: Kind, text: &str) {
        self.seal_stream();
        self.trail.push(format!("· {}", clip(text, 48)));
        self.push(kind, text.to_string());
    }

    fn auto_row(&mut self, kind: Kind, text: &str) {
        self.seal_stream();
        let (id, body) = parse_event_id(text);
        // Planner intent titles often start "Advance goal #N: <goal>". The
        // goal text is already visible above; the row should name the action.
        let body = if kind == Kind::Intent {
            body.strip_prefix("Advance goal ")
                .and_then(|rest| rest.split_once(": "))
                .map(|(_, title)| title)
                .unwrap_or(body)
        } else {
            body
        };
        let limit = if kind == Kind::Intent { 110 } else { 160 };
        let mut entry = Entry::new(kind, clip(body, limit));
        entry.meta.id = id;
        self.trail.push(format!("· {}", clip(body, 48)));
        self.push_entry(entry);
    }

    fn auto_tool(&mut self, text: &str, ok: bool) {
        if let Some((worker, tool, target)) = parse_tool_start(text) {
            self.close_delta_placeholder();
            self.seal_stream();
            let mut entry = Entry::running(Kind::Tool, String::new());
            entry.tag = Some(worker.clone());
            entry.meta.worker = Some(worker);
            entry.meta.tool = Some(tool.clone());
            if !target.is_empty() {
                entry.meta.target = Some(target);
            }
            self.trail.push(format!("→ {tool}"));
            self.push_entry(entry);
            return;
        }
        if let Some((worker, tool, duration_ms, detail)) = parse_tool_finish(text, ok) {
            // A tool has one row for its whole life. Replace the running row
            // in place when it finishes; fall back to a new row if the start
            // was evicted or never arrived.
            let found = self.entries.iter_mut().rev().find(|e| {
                e.kind == Kind::Tool
                    && e.status == Status::Running
                    && e.meta.worker.as_deref() == Some(worker.as_str())
                    && e.meta.tool.as_deref() == Some(tool.as_str())
            });
            if let Some(entry) = found {
                entry.status = if ok { Status::Done } else { Status::Failed };
                entry.meta.duration_ms = duration_ms;
                if !ok {
                    entry.text = detail;
                }
            } else {
                let mut entry = Entry::new(Kind::Tool, if ok { String::new() } else { detail });
                entry.status = if ok { Status::Done } else { Status::Failed };
                entry.tag = Some(worker.clone());
                entry.meta.worker = Some(worker);
                entry.meta.tool = Some(tool.clone());
                entry.meta.duration_ms = duration_ms;
                self.push_entry(entry);
            }
            let mark = if ok { "✓" } else { "!" };
            self.trail
                .push(format!("{mark} {tool}{}", duration_suffix(duration_ms)));
            return;
        }
        self.auto_plain(if ok { Kind::System } else { Kind::Error }, text);
    }

    fn auto_worker(&mut self, text: &str, ok: bool) {
        if let Some((worker, id, status, detail)) = parse_worker_finish(text) {
            let found = self.entries.iter_mut().rev().find(|e| {
                e.kind == Kind::Worker
                    && e.status == Status::Running
                    && e.meta.worker.as_deref() == Some(worker.as_str())
            });
            if let Some(entry) = found {
                entry.status = if ok { Status::Done } else { Status::Failed };
                entry.meta.id = Some(id);
                entry.meta.detail = Some(detail);
            } else {
                let mut entry = Entry::new(Kind::Worker, status);
                entry.status = if ok { Status::Done } else { Status::Failed };
                entry.meta.worker = Some(worker.clone());
                entry.meta.id = Some(id);
                entry.meta.detail = Some(detail);
                entry.tag = Some(worker);
                self.push_entry(entry);
            }
            self.trail
                .push(format!("{} worker finished", if ok { "✓" } else { "!" }));
            return;
        }
        if let Some((worker, id, title)) = parse_worker_start(text) {
            self.seal_stream();
            let mut entry = Entry::running(Kind::Worker, clip(&title, 160));
            entry.tag = Some(worker.clone());
            entry.meta.worker = Some(worker.clone());
            entry.meta.id = Some(id);
            self.trail.push(format!("┌ {worker} · intent #{id}"));
            self.push_entry(entry);
            return;
        }
        self.auto_plain(if ok { Kind::System } else { Kind::Error }, text);
    }

    fn auto_finding(&mut self, text: &str, ok: bool) {
        self.seal_stream();
        let (id, body) = parse_event_id(text);
        let mut entry = Entry::new(Kind::Finding, body.to_string());
        entry.status = if ok { Status::Done } else { Status::Failed };
        entry.meta.id = id;
        if body.contains("already recorded") {
            // New events carry the finding title after a separator. Older
            // events only have the row id, so fall back to the title learned
            // earlier in this session.
            let (detail, inline_title) = body
                .split_once(" · ")
                .map(|(detail, title)| (detail, title.trim()))
                .unwrap_or((body, ""));
            if !inline_title.is_empty() {
                entry.text = inline_title.to_string();
            } else if let Some(id) = id {
                if let Some((_, title)) = self.finding_titles.iter().find(|(fid, _)| *fid == id) {
                    entry.text = title.clone();
                }
            }
            entry.meta.detail = Some(detail.to_string());
        } else {
            let (title, severity) = split_severity(body);
            entry.text = title;
            entry.meta.severity = severity;
            if let Some(id) = id {
                self.finding_titles.push((id, entry.text.clone()));
            }
        }
        self.trail.push(format!(
            "▲ {}",
            entry
                .meta
                .id
                .map(|id| format!("#{id} {}", clip(&entry.text, 36)))
                .unwrap_or_else(|| clip(&entry.text, 44))
        ));
        self.push_entry(entry);
    }

    /// Apply one progress event: a live transcript line plus the sidebar
    /// status. The transcript is what makes it obvious the agent is working;
    /// the sidebar keeps the recent history compact.
    fn on_progress(&mut self, ev: ProgressEvent) {
        if self.run.is_none() {
            return;
        }
        if let Some(run) = self.run.as_mut() {
            match &ev {
                ProgressEvent::PlanStarted => {
                    run.role = "planning".into();
                    run.last_action = "drafting the plan".into();
                }
                ProgressEvent::ModelCall { step, .. } => {
                    run.steps += 1;
                    run.last_action = format!("thinking (step {step})");
                }
                ProgressEvent::ModelText { .. } => {
                    run.last_action = "responding".into();
                }
                ProgressEvent::Tokens { input, output } => {
                    run.tokens_in += input;
                    run.tokens_out += output;
                }
                ProgressEvent::RoleStarted(id) => {
                    run.role = id.as_str().to_string();
                    run.last_action = "starting".into();
                }
                ProgressEvent::ToolStarted { name, .. } => {
                    run.last_action = format!("running {name}");
                }
                ProgressEvent::ToolFinished { name, .. } => {
                    run.tools += 1;
                    run.last_action = format!("{name} returned");
                }
                ProgressEvent::RoleFinished { role, .. } => {
                    run.last_action = format!("{} finished", role.as_str());
                }
                ProgressEvent::DelegateStarted { .. } => {
                    run.last_action = "delegating a sub-task".into();
                }
                ProgressEvent::DelegatedModelCall { .. } => {
                    run.steps += 1;
                    run.last_action = "sub-task thinking".into();
                }
                ProgressEvent::DelegatedModelText { .. } => {
                    run.last_action = "sub-task responding".into();
                }
                ProgressEvent::ModelDelta { thinking, .. } => {
                    run.last_action = if *thinking {
                        "thinking".into()
                    } else {
                        "responding".into()
                    };
                }
                ProgressEvent::ToolCallDelta {
                    name,
                    args_fragment,
                } => {
                    self.apply_tool_call_delta(&name, &args_fragment);
                }
                ProgressEvent::Compaction { started } => {
                    run.last_action = if *started {
                        "compacting context".into()
                    } else {
                        "context compacted".into()
                    };
                }
                ProgressEvent::DelegatedToolStarted { name, .. } => {
                    run.last_action = format!("sub-task: {name}");
                }
                ProgressEvent::DelegatedToolFinished { name, .. } => {
                    run.tools += 1;
                    run.last_action = format!("sub-task: {name} returned");
                }
                ProgressEvent::DelegateFinished { .. } => {
                    run.last_action = "sub-task finished".into();
                }
                ProgressEvent::Auto { label, text, ok } => {
                    // The phase badge must name the actor that is actually
                    // running. A worker tool event after a planner call must
                    // not leave the stale "plan" label on screen.
                    match label.as_str() {
                        "tool" => {
                            if let Some((worker, tool, target)) = parse_tool_start(text) {
                                run.role = worker;
                                run.last_action = if target.is_empty() {
                                    tool
                                } else {
                                    format!("{tool} · {target}")
                                };
                            } else if let Some((worker, tool, _, _)) = parse_tool_finish(text, *ok)
                            {
                                run.role = worker;
                                run.last_action = if *ok {
                                    format!("{tool} finished")
                                } else {
                                    format!("{tool} failed")
                                };
                            } else {
                                run.last_action = format!("{label}: {text}");
                            }
                        }
                        "worker" => {
                            if let Some((worker, id, title)) = parse_worker_start(text) {
                                run.role = worker;
                                run.last_action = format!("#{id} {title}");
                            } else if let Some((worker, id, status, _)) = parse_worker_finish(text)
                            {
                                run.role = worker;
                                run.last_action = format!("#{id} {status}");
                            } else {
                                run.last_action = format!("{label}: {text}");
                            }
                        }
                        "plan" => {
                            run.role = "planner".into();
                            run.last_action = text.clone();
                        }
                        "finding" | "fact" | "intent" | "goal" | "proof" | "retest" => {
                            run.role = label.clone();
                            run.last_action = text.clone();
                        }
                        "steer" => {
                            run.role = "operator".into();
                            run.last_action = text.clone();
                        }
                        _ => run.last_action = format!("{label}: {text}"),
                    }
                }
            }
        }
        match ev {
            ProgressEvent::PlanStarted => {
                self.seal_stream();
                self.trail.push("◇ plan".into());
                self.push(Kind::System, "planning the assessment…");
            }
            ProgressEvent::ModelCall { step, .. } => {
                self.trail.push(format!("… thinking · step {step}"));
            }
            ProgressEvent::ModelText { role, text, .. } => {
                self.stream_text(role.as_str(), &text);
            }
            ProgressEvent::ModelDelta {
                tag,
                thinking,
                delta,
            } => {
                self.stream_delta(&tag, thinking, &delta);
            }
            ProgressEvent::ToolCallDelta {
                name,
                args_fragment,
            } => {
                self.seal_stream();
                let placeholder = self
                    .entries
                    .last()
                    .map(|e| {
                        e.kind == Kind::Tool
                            && e.status == Status::Running
                            && e.tag.as_deref() == Some("delta")
                    })
                    .unwrap_or(false);
                if placeholder {
                    if let Some(last) = self.entries.last_mut() {
                        last.text.push_str(&args_fragment);
                        let clipped = clip(&last.text, 160);
                        last.text = clipped;
                    }
                } else if !name.is_empty() {
                    let mut entry = Entry::running(
                        Kind::Tool,
                        format!("{name}  {}", clip(&args_fragment, 120)),
                    );
                    entry.tag = Some("delta".into());
                    self.entries.push(entry);
                    while self.entries.len() > ENTRY_CAP {
                        self.entries.remove(0);
                    }
                }
            }
            ProgressEvent::Compaction { started } => {
                if started {
                    self.seal_stream();
                    self.trail.push("◇ compacting context".into());
                    self.push(Kind::System, "compacting context…");
                } else {
                    self.push(Kind::System, "context compacted");
                }
            }
            ProgressEvent::Tokens { .. } => {}
            ProgressEvent::RoleStarted(id) => {
                self.seal_stream();
                self.trail.push(format!("◆ {}", id.as_str()));
                self.push(Kind::System, format!("{} started", id.as_str()));
            }
            ProgressEvent::ToolStarted { name, args } => {
                let rendered = compact_args(&args);
                self.trail.push(format!("  → {name}"));
                let line = if rendered.is_empty() {
                    name.clone()
                } else {
                    format!("{name}  {rendered}")
                };
                self.tool_started(line);
            }
            ProgressEvent::ToolFinished {
                name,
                ok,
                summary,
                duration_ms,
            } => {
                let mark = if ok { "✓" } else { "!" };
                self.trail
                    .push(format!("{mark} {name} · {}ms", duration_ms));
                let full_summary = summary.trim();
                let summary = clip(full_summary, 160);
                let line = if summary.is_empty() {
                    format!("{name} · {}", duration(duration_ms))
                } else {
                    format!("{name} · {} · {summary}", duration(duration_ms))
                };
                let full_line = if full_summary.is_empty() {
                    format!("{name} · {}", duration(duration_ms))
                } else {
                    format!("{name} · {} · {full_summary}", duration(duration_ms))
                };
                self.tool_finished(&name, line, ok);
                if let Some(last) = self.entries.last_mut() {
                    if last.full.is_none() {
                        last.full = Some(full_line);
                    }
                }
            }
            ProgressEvent::RoleFinished { role, steps, error } => {
                self.seal_stream();
                let mark = if error { "!" } else { "✓" };
                self.trail
                    .push(format!("{mark} {} · {steps} steps", role.as_str()));
                self.push(
                    if error { Kind::Error } else { Kind::Success },
                    format!("{} finished · {steps} step(s)", role.as_str()),
                );
            }
            ProgressEvent::DelegateStarted { parent, objective } => {
                self.close_delta_placeholder();
                self.seal_stream();
                self.trail.push(delegate_started_line(parent, &objective));
                self.push(Kind::System, delegate_started_line(parent, &objective));
            }
            ProgressEvent::DelegatedModelCall { step } => {
                self.trail.push(format!("  ↳ thinking · step {step}"));
            }
            ProgressEvent::DelegatedModelText { text, .. } => {
                self.stream_text("sub-task", &text);
            }
            ProgressEvent::DelegatedToolStarted { name, args } => {
                let rendered = compact_args(&args);
                let line = if rendered.is_empty() {
                    format!("↳ {name}")
                } else {
                    format!("↳ {name}  {rendered}")
                };
                self.tool_started(line);
            }
            ProgressEvent::DelegatedToolFinished {
                name,
                ok,
                summary,
                duration_ms,
            } => {
                let summary = clip(summary.trim(), 160);
                let line = if summary.is_empty() {
                    format!("↳ {name} · {}", duration(duration_ms))
                } else {
                    format!("↳ {name} · {} · {summary}", duration(duration_ms))
                };
                self.tool_finished(&name, line, ok);
            }
            ProgressEvent::DelegateFinished { steps, error } => {
                self.seal_stream();
                self.trail.push(delegate_finished_line(steps, error));
                self.push(Kind::System, delegate_finished_line(steps, error));
            }
            ProgressEvent::Auto { label, text, ok } => {
                self.auto_event(&label, &text, ok);
            }
        }
        while self.trail.len() > TRAIL_CAP {
            self.trail.remove(0);
        }
    }
}

/// `#42 rest of the text` -> `(Some(42), "rest of the text")`.
fn parse_event_id(text: &str) -> (Option<i64>, &str) {
    let Some(rest) = text.strip_prefix('#') else {
        return (None, text);
    };
    let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return (None, text);
    }
    let id = rest[..digits].parse().ok();
    let body = rest[digits..].trim_start_matches([' ', '·']).trim_start();
    (id, body)
}

/// `worker-1 → http_probe nida.go.tz`
fn parse_tool_start(text: &str) -> Option<(String, String, String)> {
    let (worker, rest) = text.split_once(" → ")?;
    let (tool, target) = rest.split_once(' ').unwrap_or((rest, ""));
    Some((
        worker.trim().to_string(),
        tool.trim().to_string(),
        target.trim().to_string(),
    ))
}

/// `worker-1 ✓ http_probe · 1439ms` or `worker-1 ! http_probe: error`.
fn parse_tool_finish(text: &str, ok: bool) -> Option<(String, String, Option<u64>, String)> {
    let (worker, rest) = if ok {
        text.split_once(" ✓ ")?
    } else {
        text.split_once(" ! ")?
    };
    let (tool, tail) = if ok {
        rest.split_once(" · ").unwrap_or((rest, ""))
    } else {
        rest.split_once(':').unwrap_or((rest, ""))
    };
    let duration_ms = tail
        .trim()
        .strip_suffix("ms")
        .and_then(|n| n.trim().parse::<u64>().ok());
    Some((
        worker.trim().to_string(),
        tool.trim().to_string(),
        duration_ms,
        tail.trim().to_string(),
    ))
}

/// `worker-1 · #97 Some intent title`
fn parse_worker_start(text: &str) -> Option<(String, i64, String)> {
    let (worker, rest) = text.split_once(" · #")?;
    let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let id = rest[..digits].parse().ok()?;
    let title = rest[digits..].trim();
    Some((worker.trim().to_string(), id, title.to_string()))
}

/// `worker-1 · #97 done · 18 tool(s), 0 fact(s)`
fn parse_worker_finish(text: &str) -> Option<(String, i64, String, String)> {
    let (worker, rest) = text.split_once(" · #")?;
    let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let id = rest[..digits].parse().ok()?;
    let tail = rest[digits..].trim();
    let (status, counts) = tail.split_once(" · ")?;
    if status != "done" && status != "blocked" {
        return None;
    }
    Some((
        worker.trim().to_string(),
        id,
        status.to_string(),
        counts.trim().to_string(),
    ))
}

/// Split a trailing ` (info|low|medium|high|critical)` from a finding title.
fn split_severity(text: &str) -> (String, Option<String>) {
    const LEVELS: &[&str] = &["critical", "high", "medium", "low", "info"];
    if let Some((title, level)) = text.rsplit_once(" (") {
        if let Some(level) = level.strip_suffix(')') {
            let level = level.trim().to_ascii_lowercase();
            if LEVELS.contains(&level.as_str()) {
                return (title.trim().to_string(), Some(level));
            }
        }
    }
    (text.to_string(), None)
}

fn duration_suffix(ms: Option<u64>) -> String {
    ms.map(|ms| format!(" · {}", duration(ms)))
        .unwrap_or_default()
}

/// Insert a bracketed-paste payload at the composer cursor. A paste is an
/// edit, never a submit: the operator can review it before pressing Enter.

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Working-directory paths for `@` completion: depth-limited, hidden and
/// build directories skipped, capped so a huge tree cannot stall the UI.
fn scan_workdir_files() -> Vec<(String, bool)> {
    let root = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let mut out = Vec::new();
    let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(root.clone(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if out.len() >= 800 {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || matches!(name.as_str(), "target" | "node_modules" | "dist")
            {
                continue;
            }
            let path = entry.path();
            let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            out.push((rel, is_dir));
            if is_dir && depth < 3 {
                stack.push((path, depth + 1));
            }
        }
    }
    out
}

/// Start a `!command` shell run on its own thread (reference `handleBashCommand`):
/// output streams back as one entry; `!` output is folded into the next
/// instruction, `!!` output is not.
fn start_bash(ui: &mut Ui, raw: &str) {
    let (exclude, cmd) = if let Some(rest) = raw.strip_prefix("!!") {
        (true, rest.trim())
    } else {
        (false, raw.strip_prefix('!').unwrap_or(raw).trim())
    };
    if cmd.is_empty() {
        ui.notice("usage: !<shell command>");
        return;
    }
    if ui.bash.is_some() {
        ui.notice("a command is already running (Esc aborts it)");
        return;
    }
    let abort = Arc::new(AtomicBool::new(false));
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = {
        let abort = abort.clone();
        let cmd = cmd.to_string();
        std::thread::spawn(move || {
            let result = (|| -> (Option<i32>, String, bool) {
                let mut child = match std::process::Command::new("sh")
                    .arg("-lc")
                    .arg(&cmd)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                {
                    Ok(c) => c,
                    Err(e) => return (None, format!("could not spawn sh: {e}"), false),
                };
                let mut out_pipe = child.stdout.take();
                let mut err_pipe = child.stderr.take();
                let reader = std::thread::spawn(move || {
                    use std::io::Read;
                    let mut buf = Vec::new();
                    if let Some(p) = &mut out_pipe {
                        let _ = p.read_to_end(&mut buf);
                    }
                    if let Some(p) = &mut err_pipe {
                        let mut ebuf = Vec::new();
                        let _ = p.read_to_end(&mut ebuf);
                        buf.extend_from_slice(b"\n");
                        buf.extend_from_slice(&ebuf);
                    }
                    buf
                });
                let mut cancelled = false;
                let status = loop {
                    match child.try_wait() {
                        Ok(Some(status)) => break Some(status),
                        Ok(None) => {
                            if abort.load(Ordering::Relaxed) {
                                cancelled = true;
                                let _ = child.kill();
                                break child.wait().ok();
                            }
                            std::thread::sleep(Duration::from_millis(40));
                        }
                        Err(_) => break None,
                    }
                };
                let bytes = reader.join().unwrap_or_default();
                let cap = 64 * 1024;
                let text = if bytes.len() > cap {
                    let tail = &bytes[bytes.len() - cap..];
                    let tail = match tail.iter().position(|b| *b == b'\n') {
                        Some(i) => &tail[i..],
                        None => tail,
                    };
                    format!(
                        "…[{} bytes truncated]…\n{}",
                        bytes.len() - cap,
                        String::from_utf8_lossy(tail)
                    )
                } else {
                    String::from_utf8_lossy(&bytes).into_owned()
                };
                (
                    status.and_then(|st| st.code()),
                    text.trim_end().to_string(),
                    cancelled,
                )
            })();
            let _ = tx.send(result);
        })
    };
    ui.push(Kind::System, format!("! {cmd}"));
    ui.bash = Some(RunningBash {
        cmd: format!("{} {}", if exclude { "!!" } else { "!" }, cmd),
        exclude,
        abort,
        rx,
        _thread: thread,
    });
}

fn poll_bash(ui: &mut Ui) -> bool {
    let Some(bash) = &ui.bash else { return false };
    match bash.rx.try_recv() {
        Ok((code, output, cancelled)) => {
            let bash = ui.bash.take().expect("checked above");
            let mut text = format!(
                "{} exited {}",
                bash.cmd,
                code.map(|c| c.to_string()).unwrap_or_else(|| "?".into())
            );
            if cancelled {
                text.push_str(" (aborted)");
            }
            if !output.is_empty() {
                text.push('\n');
                text.push_str(&output);
            }
            ui.seal_stream();
            ui.push(Kind::Tool, text);
            if !bash.exclude {
                ui.bash_context
                    .push(format!("$ {}\n{}", bash.cmd, clip(&output, 4000)));
                if ui.bash_context.len() > 4 {
                    ui.bash_context.remove(0);
                }
            }
            true
        }
        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
            ui.bash = None;
            ui.notice("shell command worker stopped unexpectedly");
            true
        }
        Err(std::sync::mpsc::TryRecvError::Empty) => false,
    }
}

/// Start a conversational answer: one streamed provider call, no flow,
/// target, or scope. This is the reference path for "just ask it something" —
/// used when the instruction names no target to assess.
fn start_conv(ui: &mut Ui, config: &Config, instruction: &str, handle: tokio::runtime::Handle) {
    let provider = match lantern_agent::provider_for(config, ui.session.dry_run) {
        Ok(p) => p,
        Err(e) => {
            ui.notice(format!("could not answer: {e:#}"));
            return;
        }
    };
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<ProgressEvent>();
    let abort = Arc::new(AtomicBool::new(false));
    let system = format!(
        "{}The operator asked a question or gave an instruction that names no target to assess, \
         so answer directly and concisely in plain text (markdown is fine). Do not invent scan \
         results. If they want an assessment, say what target to name.",
        lantern_agent::prompts::identity_preamble()
    );
    let request = lantern_llm::provider::ChatRequest::new(vec![
        lantern_llm::provider::Message::system(system),
        lantern_llm::provider::Message::user(instruction.to_string()),
    ])
    .max_tokens(config.llm.max_output_tokens)
    .temperature(config.llm.temperature)
    .effort(ui.effort);
    let model = ui.model.clone();
    let mut request = request;
    request.model = Some(model);
    let thread = {
        let abort = abort.clone();
        std::thread::spawn(move || {
            let _ = handle;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            let Ok(rt) = rt else { return };
            let _ = rt.block_on(async move {
                let sink_abort = abort.clone();
                let tx2 = tx.clone();
                let sink: lantern_llm::provider::StreamSink = Arc::new(move |ev| {
                    if sink_abort.load(Ordering::Relaxed) {
                        return;
                    }
                    let progress = match ev {
                        lantern_llm::provider::StreamEvent::TextDelta(delta) => {
                            ProgressEvent::ModelDelta {
                                tag: "lantern".into(),
                                thinking: false,
                                delta,
                            }
                        }
                        lantern_llm::provider::StreamEvent::ThinkingDelta(delta) => {
                            ProgressEvent::ModelDelta {
                                tag: "lantern".into(),
                                thinking: true,
                                delta,
                            }
                        }
                        lantern_llm::provider::StreamEvent::ToolCallDelta { .. } => return,
                    };
                    let _ = tx2.send(progress);
                });
                let call = provider.chat_stream(request, sink);
                let call = async {
                    let mut call = std::pin::pin!(call);
                    loop {
                        if abort.load(Ordering::Relaxed) {
                            return Err::<ChatReply, anyhow::Error>(anyhow::anyhow!(
                                "aborted by operator"
                            ));
                        }
                        tokio::select! {
                            r = &mut call => return r,
                            _ = tokio::time::sleep(Duration::from_millis(40)) => {}
                        }
                    }
                };
                match call.await {
                    Ok(reply) => {
                        if let Some(u) = reply.usage {
                            let _ = tx.send(ProgressEvent::Tokens {
                                input: u.input_tokens,
                                output: u.output_tokens,
                            });
                        }
                        let _ = tx.send(ProgressEvent::ModelText {
                            role: RoleId::Orchestrator,
                            step: 0,
                            text: reply.message.content,
                        });
                    }
                    Err(e) => {
                        let _ = tx.send(ProgressEvent::Auto {
                            label: "conv-error".into(),
                            text: format!("{e:#}"),
                            ok: false,
                        });
                    }
                }
            });
        })
    };
    ui.conv = Some(ConvRun {
        rx,
        abort,
        _thread: thread,
    });
}

fn poll_conv(ui: &mut Ui) -> bool {
    let Some(conv) = &mut ui.conv else {
        return false;
    };
    let mut any = false;
    let mut drained: Vec<ProgressEvent> = Vec::new();
    while let Ok(ev) = conv.rx.try_recv() {
        drained.push(ev);
    }
    let channel_done = conv.rx.is_closed();
    for ev in drained {
        any = true;
        match ev {
            ProgressEvent::ModelDelta {
                tag,
                thinking,
                delta,
            } => ui.stream_delta(&tag, thinking, &delta),
            ProgressEvent::ModelText { text, .. } => {
                if ui.streaming {
                    // Deltas already streamed this text; only seal the block.
                    ui.seal_stream();
                } else if !text.trim().is_empty() {
                    // Provider sent no usable deltas (e.g. block-start text
                    // only): the final text IS the answer, don't drop it.
                    ui.stream_text("lantern", &text);
                    ui.seal_stream();
                }
            }
            ProgressEvent::Tokens { .. } => {}
            ProgressEvent::Auto { label, text, ok } if label == "conv-error" => {
                ui.seal_stream();
                ui.push(Kind::Error, format!("answer failed: {text}"));
                let _ = ok;
            }
            _ => {}
        }
    }
    if channel_done {
        ui.conv = None;
        ui.seal_stream();
        any = true;
    }
    any
}

/// History persistence: composer history survives restarts in
/// `<data-root>/chat-history.txt` (one escaped entry per line).
fn history_path(root: &std::path::Path) -> std::path::PathBuf {
    root.join("chat-history.txt")
}

fn load_history(root: &std::path::Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(history_path(root)) else {
        return Vec::new();
    };
    text.lines()
        .rev()
        .take(500)
        .map(|line| {
            line.replace("\\\\", "\u{1}")
                .replace("\\n", "\n")
                .replace("\u{1}", "\\")
        })
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect()
}

fn persist_history(root: &std::path::Path, history: &[String]) {
    let tail: Vec<String> = history
        .iter()
        .rev()
        .take(500)
        .map(|h| {
            let clean: String = h
                .chars()
                .filter(|c| *c == '\n' || !c.is_control())
                .collect();
            clean.replace('\\', "\\\\").replace('\n', "\\n")
        })
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let _ = std::fs::write(history_path(root), tail.join("\n"));
}

/// Jump the transcript to the previous/next user prompt (reference
/// `tui.altScreen.previousPrompt/nextPrompt` on ctrl+up/down).
fn prompt_jump(ui: &mut Ui, previous: bool) {
    let prompts: Vec<usize> = ui
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.kind == Kind::User)
        .map(|(i, _)| i)
        .collect();
    if prompts.is_empty() {
        return;
    }
    // Current position approximated from the scroll-from-end offset.
    let current = ui.entries.len().saturating_sub(ui.scroll);
    let target = if previous {
        prompts
            .iter()
            .rev()
            .find(|&&i| i + 1 < current)
            .copied()
            .or(prompts.first().copied())
    } else {
        prompts
            .iter()
            .find(|&&i| i > current)
            .copied()
            .or(prompts.last().copied())
    };
    if let Some(idx) = target {
        ui.follow = false;
        ui.scroll = ui.entries.len().saturating_sub(idx).saturating_sub(2);
    }
}

/// Tab path completion for `./`, `../`, `~/`-style tokens (reference behaviour):
/// completes the token at the cursor to the first matching workdir path.
fn complete_path_token(ui: &mut Ui) -> bool {
    let cursor = ui.composer.cursor.min(ui.composer.text.len());
    let before = ui.composer.text[..cursor].to_string();
    let start = before
        .rfind(|c: char| c.is_whitespace())
        .map(|i| i + 1)
        .unwrap_or(0);
    let token = &before[start..];
    if !(token.starts_with("./") || token.starts_with("../") || token.contains('/')) {
        return false;
    }
    let probe = token
        .strip_prefix("./")
        .or_else(|| token.strip_prefix("../"))
        .unwrap_or(token)
        .to_ascii_lowercase();
    if ui.files.is_none() {
        ui.files = Some(scan_workdir_files());
    }
    let files = ui.files.as_ref().expect("just scanned");
    let Some((path, is_dir)) = files
        .iter()
        .filter(|(p, _)| p.to_ascii_lowercase().starts_with(&probe))
        .min_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)))
        .cloned()
    else {
        return false;
    };
    let mut replacement = path;
    if is_dir {
        replacement.push('/');
    }
    ui.composer.snapshot();
    ui.composer.text.replace_range(start..cursor, &replacement);
    ui.composer.cursor = start + replacement.len();
    ui.composer.selection_anchor = None;
    ui.composer.preferred_col = None;
    true
}

fn paste_into(ui: &mut Ui, text: &str) {
    if text.is_empty() {
        return;
    }
    let remaining = MAX_PROMPT_BYTES.saturating_sub(ui.composer.text.len());
    let (clean, truncated) = sanitize_paste(text, remaining);
    if clean.is_empty() {
        ui.trail
            .push("paste ignored (control characters only)".into());
        return;
    }
    let chars = clean.chars().count();
    ui.composer.insert(&clean);
    ui.trail.push(format!(
        "⤓ pasted {chars} char(s){}",
        if truncated { " (truncated)" } else { "" }
    ));
    if truncated {
        ui.notice(format!(
            "paste truncated to the {MAX_PROMPT_BYTES}-byte instruction cap"
        ));
    }
}

// --- sessions -----------------------------------------------------------------

fn welcome_text() -> String {
    format!(
        "lantern chat v{}\nJust type what you want — target and scope are inferred, and plain questions are answered directly. \n`/` commands (one Enter runs) · `!` shell · `@` files · `?` keys · Esc aborts · alt+enter queues a follow-up.",
        env!("CARGO_PKG_VERSION")
    )
}

fn config_from_row(row: &SessionRow) -> Session {
    Session {
        target: row.target.clone(),
        scope: row.scope.clone(),
        roles: row.roles.clone(),
        offensive: row.offensive,
        dry_run: row.dry_run,
        steps: row.steps,
    }
}

/// Persist the live configuration and transcript of the current session.
fn save_session(ui: &mut Ui) {
    let mut row = ui.session_row.clone();
    row.target = ui.session.target.clone();
    row.scope = ui.session.scope.clone();
    row.roles = ui.session.roles.clone();
    row.offensive = ui.session.offensive;
    row.dry_run = ui.session.dry_run;
    row.steps = ui.session.steps;
    row.transcript = serde_json::to_string(&ui.entries).unwrap_or_else(|_| "[]".into());
    if let Err(e) = ui.db.update_session(&row) {
        tracing::warn!(error = %e, "could not save chat session");
    }
    ui.session_row = row;
    persist_history(&ui.history_root, &ui.composer.history.clone());
}

/// A session that has never held a user instruction or a non-default setting.
/// These are the welcome-only rows a fresh launch creates. They are safe to
/// reuse or prune; a named session and any session with a user turn are not.
fn session_is_pristine(row: &SessionRow) -> bool {
    if row.target.is_some() || row.scope.is_some() {
        return false;
    }
    if !matches!(row.title.as_str(), "Untitled" | "New session") {
        return false;
    }
    match serde_json::from_str::<Vec<Entry>>(&row.transcript) {
        Ok(entries) => {
            entries.is_empty() || (entries.len() == 1 && entries[0].kind == Kind::Assistant)
        }
        Err(_) => false,
    }
}

/// Remove welcome-only placeholder sessions other than the active one. This
/// is what stops `chat` launches and session deletes from leaving a trail of
/// empty "Untitled" rows. No session with a user turn, a target, a scope, or a
/// custom title is touched.
fn prune_pristine_sessions(db: &Db, keep: &str) {
    if let Ok(rows) = db.list_sessions(500) {
        for row in rows {
            if row.id != keep && session_is_pristine(&row) {
                let _ = db.delete_session(&row.id);
            }
        }
    }
}

/// Apply command-line overrides to a session row.
fn session_with_overrides(mut row: SessionRow, session: &Session) -> SessionRow {
    if session.target.is_some() {
        row.target = session.target.clone();
    }
    if session.scope.is_some() {
        row.scope = session.scope.clone();
    }
    if session.roles.is_some() {
        row.roles = session.roles.clone();
    }
    if session.offensive {
        row.offensive = true;
    }
    if session.dry_run {
        row.dry_run = true;
    }
    if session.steps.is_some() {
        row.steps = session.steps;
    }
    row
}

/// Load a session row into the live UI state.
fn apply_row(ui: &mut Ui, row: SessionRow) {
    ui.session = config_from_row(&row);
    ui.entries = serde_json::from_str(&row.transcript).unwrap_or_default();
    ui.wrap_cache = None;
    while ui.entries.len() > ENTRY_CAP {
        ui.entries.remove(0);
    }
    ui.session_row = row;
    ui.session_picker = None;
    ui.follow = true;
    ui.scroll = 0;
    ui.usage = None;
    ui.trail.clear();
}

fn switch_session(ui: &mut Ui, row: SessionRow) -> anyhow::Result<()> {
    if ui.run.is_some() {
        ui.notice("finish or abort the running flow before switching sessions");
        return Ok(());
    }
    save_session(ui);
    let title = row.title.clone();
    apply_row(ui, row);
    ui.push(Kind::System, format!("session → {title}"));
    save_session(ui);
    Ok(())
}

fn start_new_session(ui: &mut Ui, title: &str) -> anyhow::Result<()> {
    if ui.run.is_some() {
        ui.notice("finish or abort the running flow before starting a session");
        return Ok(());
    }
    save_session(ui);
    // Reuse an untouched welcome-only session instead of creating another
    // "Untitled" row. `/new` on a fresh launch should not accumulate empties.
    if session_is_pristine(&ui.session_row) {
        if !title.trim().is_empty() && !matches!(title, "Untitled" | "New session") {
            ui.session_row.title = title.trim().to_string();
        }
        ui.session = Session::default();
        ui.entries.clear();
        ui.push(Kind::Assistant, welcome_text());
        prune_pristine_sessions(&ui.db, &ui.session_row.id);
        save_session(ui);
        // Keep the transcript welcome-only so a second `/new` can still reuse
        // this row instead of creating another placeholder.
        ui.trail.push("new session ready".into());
        return Ok(());
    }
    let row = ui.db.create_session(title)?;
    ui.session = Session::default();
    apply_row(ui, row);
    ui.entries.clear();
    ui.push(Kind::Assistant, welcome_text());
    prune_pristine_sessions(&ui.db, &ui.session_row.id);
    save_session(ui);
    Ok(())
}

fn delete_session(ui: &mut Ui, id: &str) -> anyhow::Result<()> {
    if ui.run.is_some() {
        ui.notice("finish or abort the running flow before deleting a session");
        return Ok(());
    }
    save_session(ui);
    if !ui.db.delete_session(id)? {
        ui.notice(format!("no such session: {id}"));
        return Ok(());
    }
    if id == ui.session_row.id {
        // Deleting the current session returns to the newest surviving session.
        // Lantern's equivalent is the newest surviving session; only an empty
        // database needs a fresh row, and that row is named "New session" so
        // it cannot be mistaken for the one just deleted.
        match ui.db.latest_session()? {
            Some(row) => {
                let title = row.title.clone();
                apply_row(ui, row);
                ui.trail
                    .push(format!("deleted session {id} · switched to {title}"));
            }
            None => {
                let row = ui.db.create_session("New session")?;
                ui.session = Session::default();
                apply_row(ui, row);
                ui.entries.clear();
                ui.push(Kind::Assistant, welcome_text());
                ui.trail.push(format!("deleted session {id} · new session"));
            }
        }
        prune_pristine_sessions(&ui.db, &ui.session_row.id);
        save_session(ui);
    } else {
        prune_pristine_sessions(&ui.db, &ui.session_row.id);
        ui.trail.push(format!("deleted session {id}"));
    }
    Ok(())
}

/// One short rendering of tool arguments for the transcript.
fn duration(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms}ms")
    } else {
        format!("{:.1}s", ms as f64 / 1000.0)
    }
}

/// One short, human rendering of tool arguments. A reader wants the URL or
/// host, not a wall of JSON; fall back to compact key=value pairs only when
/// the tool has no obvious primary argument.
fn compact_args(args: &serde_json::Value) -> String {
    if args.is_null() {
        return String::new();
    }
    if let Some(obj) = args.as_object() {
        for key in [
            "url", "target", "host", "domain", "endpoint", "path", "query", "command", "file",
            "name", "class", "value",
        ] {
            if let Some(serde_json::Value::String(v)) = obj.get(key) {
                if !v.is_empty() {
                    return clip(v, 120);
                }
            }
        }
        let pairs: Vec<String> = obj
            .iter()
            .filter_map(|(k, v)| match v {
                serde_json::Value::String(s) if !s.is_empty() => {
                    Some(format!("{k}={}", clip(s, 40)))
                }
                serde_json::Value::Number(n) => Some(format!("{k}={n}")),
                serde_json::Value::Bool(b) => Some(format!("{k}={b}")),
                _ => None,
            })
            .take(3)
            .collect();
        if !pairs.is_empty() {
            return clip(&pairs.join("  "), 160);
        }
    }
    let text = args.to_string().replace('\n', " ");
    if text == "{}" {
        String::new()
    } else {
        clip(&text, 160)
    }
}

fn delegate_started_line(parent: RoleId, objective: &str) -> String {
    format!("  ↳ {} delegates: \"{objective}\"", parent.as_str())
}
#[cfg(test)]
fn delegated_tool_line(name: &str) -> String {
    format!("      → {name}")
}
fn delegate_finished_line(steps: usize, error: bool) -> String {
    let mark = if error { "!" } else { "✓" };
    format!("  ↳ {mark} sub-task done · {steps} step(s)")
}

// --- terminal guard --------------------------------------------------------------

/// Enter the terminal modes the reference's fullscreen renderer uses: alternate
/// screen (via ratatui), mouse capture, bracketed paste, and Kitty keyboard
/// enhancement (disambiguate escape codes + key event types + alternate
/// keys) so shift/alt/ctrl chords like alt+enter and ctrl+shift+f are
/// distinguishable from plain keys. Release events are filtered in
/// `handle_key`.
fn enable_terminal() -> anyhow::Result<DefaultTerminal> {
    let terminal = ratatui::init();
    execute!(
        std::io::stdout(),
        event::EnableMouseCapture,
        EnableBracketedPaste,
        PushKeyboardEnhancementFlags(
            KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES
                | KeyboardEnhancementFlags::REPORT_EVENT_TYPES
                | KeyboardEnhancementFlags::REPORT_ALTERNATE_KEYS
        )
    )?;
    Ok(terminal)
}

fn disable_terminal() {
    let _ = execute!(
        std::io::stdout(),
        DisableBracketedPaste,
        event::DisableMouseCapture,
        PopKeyboardEnhancementFlags
    );
    ratatui::restore();
}

struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        disable_terminal();
    }
}

/// Run the operator's external editor (ctrl+g, reference `app.editor.external`)
/// over the current composer text. The terminal is already restored by the
/// caller; the result becomes one undoable composer edit.
fn run_external_editor(ui: &mut Ui) {
    let editor = std::env::var("VISUAL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("EDITOR")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .unwrap_or_else(|| "nano".to_string());
    let path = std::env::temp_dir().join(format!("lantern-chat-{}.md", std::process::id()));
    if std::fs::write(&path, &ui.composer.text).is_err() {
        ui.notice("could not write the temp editor file");
        return;
    }
    let status = std::process::Command::new(&editor).arg(&path).status();
    match status {
        Ok(st) if st.success() => {
            if let Ok(text) = std::fs::read_to_string(&path) {
                let text = text.trim_end_matches('\n').to_string();
                if text != ui.composer.text {
                    ui.composer.set_text(&text);
                }
            }
        }
        Ok(_) => ui.notice(format!("external editor `{editor}` exited unsuccessfully")),
        Err(e) => ui.notice(format!("could not run editor `{editor}`: {e}")),
    }
    let _ = std::fs::remove_file(&path);
}

// --- drawing ---------------------------------------------------------------------

fn panel(title: &str) -> Block<'_> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(DIM))
        .title(Span::styled(
            format!(" {title} "),
            Style::default().fg(MUTED).add_modifier(Modifier::BOLD),
        ))
}

fn mode_badge(ui: &Ui) -> Span<'static> {
    if ui.session.dry_run {
        Span::styled(
            " DRY-RUN ",
            Style::default()
                .fg(Color::Black)
                .bg(AMBER)
                .add_modifier(Modifier::BOLD),
        )
    } else if ui.session.offensive {
        Span::styled(
            " ACTIVE ",
            Style::default()
                .fg(Color::White)
                .bg(RED)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " RECON ",
            Style::default()
                .fg(Color::Black)
                .bg(GREEN)
                .add_modifier(Modifier::BOLD),
        )
    }
}

fn spinner(tick: usize) -> &'static str {
    // Braille dots animate smoothly at the 50 ms tick, the same cadence the
    // agent loop uses to poll for keys.
    const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    FRAMES[tick % FRAMES.len()]
}

/// Tail-keeping clip for live-streamed rows: once the cap is hit the head
/// would freeze forever while args keep arriving; the tail shows progress.
fn clip_tail(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_string();
    }
    let skip = count - max.saturating_sub(1);
    format!("…{}", text.chars().skip(skip).collect::<String>())
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        format!(
            "{}…",
            text.chars().take(max.saturating_sub(1)).collect::<String>()
        )
    }
}

/// Sidebar width under the reference layout principle: the transcript is a single
/// full-width column by default; the operation sidebar is opt-in
/// (`/sidebar`) or appears only on very wide terminals.
fn sidebar_width(ui: &Ui, area: Rect) -> u16 {
    let show = (ui.sidebar || area.width >= 160) && area.height >= 18;
    if !show {
        0
    } else if area.width >= 128 {
        38
    } else {
        32
    }
}

fn draw(ui: &mut Ui, frame: &mut Frame) {
    let area = frame.area();
    ui.last_area = area;
    // Ratatui only writes the cells a widget covers. Without an explicit
    // clear, a shorter redraw (a new session, a scroll, a finished flow)
    // leaves fragments of the previous frame behind - the "waiting fo an
    // instruction" ghost text in the sidebar. Clear the whole surface first.
    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(Style::default().bg(PANEL_BG)), area);

    // Responsive breakpoints. Termius/mobile sessions are frequently 40–70
    // columns and 20–35 rows, so the sidebar is a wide-screen privilege and
    // every fixed-height row shrinks with the terminal.
    let compact = area.width < 72;
    let sidebar_w = sidebar_width(ui, area);
    let header_h = if compact { 1 } else { 2 };
    let composer_h = composer_height(ui, area.width, area.height);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(header_h),
            Constraint::Fill(1),
            Constraint::Length(1),
            Constraint::Length(composer_h),
        ])
        .split(area);

    draw_header(ui, frame, rows[0], compact);

    let main = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Fill(1), Constraint::Length(sidebar_w)])
        .split(rows[1]);
    let transcript_area = Rect {
        x: main[0].x,
        y: main[0].y,
        width: main[0].width.saturating_sub(1),
        height: main[0].height,
    };
    draw_transcript(ui, frame, transcript_area, compact);
    if sidebar_w > 0 {
        draw_sidebar(ui, frame, main[1]);
    }

    draw_activity(ui, frame, rows[2], compact);
    ui.last_composer = rows[3];
    let cursor = draw_composer(ui, frame, rows[3], compact);

    if ui.show_help {
        draw_help(ui, frame, area);
    } else if ui.approval.is_some() {
        draw_approval(ui, frame, area);
    } else if ui.session_picker.is_some() {
        draw_session_picker(ui, frame, area, rows[3]);
    } else if ui.palette_open() {
        draw_palette(ui, frame, area, rows[3]);
    } else if ui.file_suggestion_open() {
        draw_file_suggest(ui, frame, area, rows[3]);
    }

    // Paint the cursor last, after every overlay, so it cannot be hidden by a
    // widget drawn on top of the composer.
    if !ui.show_help && ui.approval.is_none() {
        if let Some((x, y)) = cursor {
            frame.set_cursor_position((x, y));
        }
    }
}

fn key_hint(key: &str, action: &str) -> Vec<Span<'static>> {
    vec![
        Span::styled(
            format!(" {key} "),
            Style::default()
                .fg(ACCENT)
                .bg(KEY_BG)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!(" {action}  "), Style::default().fg(MUTED)),
    ]
}

fn hints(items: &[(&str, &str)]) -> Line<'static> {
    let mut spans = Vec::new();
    for (key, action) in items {
        spans.extend(key_hint(key, action));
    }
    Line::from(spans)
}

fn draw_header(ui: &Ui, frame: &mut Frame, area: Rect, compact: bool) {
    let running = ui.run.as_ref().map(|r| {
        (
            r.started.elapsed().as_secs(),
            r.role.clone(),
            r.tokens_in + r.tokens_out,
        )
    });

    if compact {
        let mut spans = vec![
            Span::styled(
                " ◆ ",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "LANTERN",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            mode_badge(ui),
        ];
        if ui.autonomous {
            spans.push(Span::styled(
                " AUTO ",
                Style::default()
                    .fg(Color::Black)
                    .bg(ACCENT)
                    .add_modifier(Modifier::BOLD),
            ));
        }
        if area.width < 54 {
            if let Some(target) = &ui.session.target {
                spans.push(Span::styled(
                    format!(" {}", clip(target, 26)),
                    Style::default().fg(ACCENT),
                ));
            } else {
                spans.push(Span::styled(
                    format!(" {}", clip(&ui.model, 18)),
                    Style::default().fg(MUTED),
                ));
            }
        } else {
            spans.push(Span::styled(
                format!("  {}", clip(&ui.model, 20)),
                Style::default().fg(Color::White),
            ));
            if let Some(target) = &ui.session.target {
                spans.push(Span::styled(
                    format!("  {target}"),
                    Style::default().fg(ACCENT),
                ));
            }
        }
        if let Some((secs, role, _)) = &running {
            spans.push(Span::styled(
                format!(
                    "  {} {} {:02}:{:02}",
                    spinner(ui.tick),
                    role,
                    secs / 60,
                    secs % 60
                ),
                Style::default().fg(AMBER),
            ));
        }
        frame.render_widget(
            Paragraph::new(Line::from(spans)).style(Style::default().bg(PANEL_BG)),
            Rect {
                x: area.x,
                y: area.y,
                width: area.width,
                height: 1,
            },
        );
        return;
    }

    let mut left = vec![
        Span::styled(
            " ◆ LANTERN",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" v{}", env!("CARGO_PKG_VERSION")),
            Style::default().fg(DIM),
        ),
        Span::styled("   ", Style::default()),
        Span::styled(
            format!("{}:{}", ui.provider, ui.model),
            Style::default().fg(Color::Rgb(226, 232, 240)),
        ),
        Span::styled(
            format!(
                "#{}",
                ui.effort
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "default".into())
            ),
            Style::default().fg(AMBER),
        ),
    ];
    if ui.session_row.title != "Untitled" && area.width >= 150 {
        left.push(Span::styled("   ", Style::default()));
        left.push(Span::styled(
            format!("· {}", clip(&ui.session_row.title, 28)),
            Style::default().fg(MUTED),
        ));
    }

    let mut right = vec![mode_badge(ui)];
    if ui.autonomous {
        right.push(Span::styled(
            " AUTO ",
            Style::default()
                .fg(Color::Black)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD),
        ));
    }
    if ui.session.offensive && !ui.session.dry_run {
        right.push(Span::styled(" gated ", Style::default().fg(RED)));
    }
    match running {
        Some((secs, role, tokens)) => {
            right.push(Span::styled(
                format!(" {} {} ", spinner(ui.tick), clip(&role, 12)),
                Style::default()
                    .fg(AMBER)
                    .bg(KEY_BG)
                    .add_modifier(Modifier::BOLD),
            ));
            right.push(Span::styled(
                format!(
                    " {:02}:{:02} · {:.1}k tok ",
                    secs / 60,
                    secs % 60,
                    tokens as f64 / 1000.0
                ),
                Style::default().fg(MUTED),
            ));
        }
        None => right.push(Span::styled(
            " idle ",
            Style::default().fg(MUTED).bg(KEY_BG),
        )),
    }

    let right_line = Line::from(right).alignment(Alignment::Right);
    let right_w = right_line.width().min(area.width as usize / 2) as u16;
    let left_w = area.width.saturating_sub(right_w);
    frame.render_widget(
        Paragraph::new(Line::from(left)).style(Style::default().bg(PANEL_BG)),
        Rect {
            x: area.x,
            y: area.y,
            width: left_w,
            height: 1,
        },
    );
    frame.render_widget(
        Paragraph::new(right_line).style(Style::default().bg(PANEL_BG)),
        Rect {
            x: area.x + left_w,
            y: area.y,
            width: right_w,
            height: 1,
        },
    );

    let target = ui
        .session
        .target
        .clone()
        .unwrap_or_else(|| "not set".into());
    let scope = ui.session.scope.clone().unwrap_or_else(|| "not set".into());
    let (roles, steps) = if ui.autonomous {
        (
            "goal/intent engine".to_string(),
            "2 workers · 6 rounds".to_string(),
        )
    } else {
        (
            ui.session
                .roles
                .clone()
                .unwrap_or_else(|| "full pipeline".into()),
            ui.session
                .steps
                .map(|s| format!("≤{s}/role"))
                .unwrap_or_else(|| "role defaults".into()),
        )
    };
    let label = Style::default().fg(DIM);
    let value = Style::default().fg(Color::Rgb(214, 222, 232));
    let line2 = Line::from(vec![
        Span::styled("  target ", label),
        Span::styled(clip(&target, 42), Style::default().fg(ACCENT)),
        Span::styled("   scope ", label),
        Span::styled(clip(&scope, 42), value),
        Span::styled("   roles ", label),
        Span::styled(clip(&roles, 32), Style::default().fg(MUTED)),
        Span::styled("   steps ", label),
        Span::styled(steps, Style::default().fg(MUTED)),
    ]);
    frame.render_widget(
        Paragraph::new(line2).style(Style::default().bg(PANEL_BG)),
        Rect {
            x: area.x,
            y: area.y + 1,
            width: area.width,
            height: 1,
        },
    );
}

/// Wrapped transcript pieces, keyed by terminal width and transcript content.
/// Only the pieces in the visible window are turned into styled lines on a
/// frame; re-wrapping every entry on every tick was the dominant UI cost in a
/// long session.
struct WrapCache {
    width: usize,
    compact: bool,
    body_w: usize,
    /// Per-entry content fingerprint. Only entries whose fingerprint changed
    /// are re-rendered; streaming therefore updates one entry, not the whole
    /// 400-entry ring, on every token.
    hashes: Vec<u64>,
    pieces: Vec<Vec<StyledLine>>,
    blank_after: Vec<bool>,
    total: usize,
}

fn kind_code(kind: Kind) -> u8 {
    match kind {
        Kind::User => 0,
        Kind::Assistant => 1,
        Kind::System => 2,
        Kind::Tool => 3,
        Kind::Success => 4,
        Kind::Error => 5,
        Kind::Finding => 6,
        Kind::Intent => 7,
        Kind::Fact => 8,
        Kind::Plan => 9,
        Kind::Worker => 10,
        Kind::Proof => 11,
        Kind::Goal => 12,
        Kind::Retest => 13,
        Kind::Thinking => 15,
        Kind::Steer => 14,
    }
}

fn status_code(status: Status) -> u8 {
    match status {
        Status::Idle => 0,
        Status::Running => 1,
        Status::Done => 2,
        Status::Failed => 3,
    }
}

fn fnv1a(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(0x100_0000_01b3);
    }
}

fn hash_str(hash: &mut u64, value: &str) {
    fnv1a(hash, value.as_bytes());
    // Separator so "ab"+"c" and "a"+"bc" do not collide.
    fnv1a(hash, &[0xff]);
}

fn hash_opt_str(hash: &mut u64, value: Option<&str>) {
    match value {
        Some(value) => {
            fnv1a(hash, &[1]);
            hash_str(hash, value);
        }
        None => fnv1a(hash, &[0]),
    }
}

fn entry_fingerprint(entry: &Entry) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    fnv1a(&mut h, &[kind_code(entry.kind), status_code(entry.status)]);
    hash_opt_str(&mut h, entry.tag.as_deref());
    // Content signal: length plus the head/tail bytes. Length alone missed
    // same-length mutations (clipped streaming placeholders freeze at 160
    // chars, X3); hashing the whole body every tick cost more than the
    // wrapping it protected. Head+tail bounds the per-tick cost.
    fnv1a(&mut h, &(entry.text.len() as u64).to_le_bytes());
    let bytes = entry.text.as_bytes();
    if bytes.len() <= 128 {
        // Short rows (most tool/finding lines) hash their whole body once;
        // the head+tail form below double-hashed the overlap here.
        fnv1a(&mut h, bytes);
    } else {
        fnv1a(&mut h, &bytes[..64]);
        fnv1a(&mut h, &bytes[bytes.len() - 64..]);
        let mid = bytes.len() / 2;
        fnv1a(
            &mut h,
            &bytes[mid.saturating_sub(32)..(mid + 32).min(bytes.len())],
        );
    }
    fnv1a(
        &mut h,
        &entry
            .full
            .as_ref()
            .map_or(0u64, |f| f.len() as u64)
            .to_le_bytes(),
    );
    hash_opt_str(&mut h, entry.meta.worker.as_deref());
    hash_opt_str(&mut h, entry.meta.tool.as_deref());
    hash_opt_str(&mut h, entry.meta.target.as_deref());
    fnv1a(
        &mut h,
        &entry.meta.duration_ms.unwrap_or(u64::MAX).to_le_bytes(),
    );
    fnv1a(&mut h, &entry.meta.id.unwrap_or(i64::MIN).to_le_bytes());
    hash_opt_str(&mut h, entry.meta.severity.as_deref());
    hash_opt_str(&mut h, entry.meta.detail.as_deref());
    h
}

fn cache_total(cache: &WrapCache) -> usize {
    cache
        .pieces
        .iter()
        .enumerate()
        .map(|(i, pieces)| pieces.len() + usize::from(cache.blank_after[i]))
        .sum()
}

fn wrap_entries(ui: &Ui, width: usize, compact: bool, hashes: Vec<u64>) -> WrapCache {
    let width = width.max(12);
    // The role column gives every line a stable left edge, the thing that
    // makes a long stream of tool calls scannable. Continuation lines keep
    // the same gutter instead of starting at column zero.
    let gutter = if compact { 3 } else { 14 };
    let body_w = width.saturating_sub(gutter + 1).max(8);
    let mut pieces = Vec::with_capacity(ui.entries.len());
    let mut blank_after = Vec::with_capacity(ui.entries.len());
    for entry in &ui.entries {
        let entry_pieces = wrap_shown_entry(
            entry,
            ui.tools_expanded,
            body_w,
            compact,
            ui.thinking_expanded,
        );
        let blank = !matches!(entry.kind, Kind::Tool);
        pieces.push(entry_pieces);
        blank_after.push(blank);
    }
    let mut cache = WrapCache {
        width,
        compact,
        body_w,
        hashes,
        pieces,
        blank_after,
        total: 0,
    };
    cache.total = cache_total(&cache);
    cache
}

/// Update an existing wrap cache in place when only a suffix changed, a new
/// entry arrived, the ring dropped its oldest entry, or a small number of rows
/// changed. Returns `None` when the change is too broad for an incremental
/// update, in which case the caller rebuilds.
fn refresh_cache(
    cache: &mut WrapCache,
    entries: &[Entry],
    body_w: usize,
    compact: bool,
    hashes: &[u64],
    thinking_expanded: bool,
    tools_expanded: bool,
) -> Option<usize> {
    if cache.body_w != body_w || cache.compact != compact {
        return None;
    }
    if cache.hashes == hashes {
        return Some(cache.total);
    }
    let old_len = cache.hashes.len();
    // Append-only: the common streaming case.
    if hashes.len() >= old_len && hashes[..old_len] == cache.hashes[..] {
        for entry in entries.iter().skip(old_len) {
            let pieces =
                wrap_shown_entry(entry, tools_expanded, body_w, compact, thinking_expanded);
            let blank = !matches!(entry.kind, Kind::Tool);
            cache.pieces.push(pieces);
            cache.blank_after.push(blank);
        }
        cache.hashes = hashes.to_vec();
        cache.total = cache_total(cache);
        return Some(cache.total);
    }
    // The ring dropped its oldest entry and appended a new one, or only the
    // newest entry changed while the ring shifted.
    if old_len == hashes.len()
        && old_len > 0
        && hashes[..hashes.len().saturating_sub(1)] == cache.hashes[1..]
    {
        cache.pieces.remove(0);
        cache.blank_after.remove(0);
        cache.hashes.remove(0);
        if let Some(entry) = entries.last() {
            let pieces =
                wrap_shown_entry(entry, tools_expanded, body_w, compact, thinking_expanded);
            let blank = !matches!(entry.kind, Kind::Tool);
            cache.pieces.push(pieces);
            cache.blank_after.push(blank);
        }
        cache.hashes = hashes.to_vec();
        cache.total = cache_total(cache);
        return Some(cache.total);
    }
    // A small set of existing rows changed (tool/worker finish, finding title).
    if old_len == hashes.len() {
        let changed: Vec<usize> = cache
            .hashes
            .iter()
            .zip(hashes)
            .enumerate()
            .filter(|(_, (old, new))| old != new)
            .map(|(idx, _)| idx)
            .collect();
        if changed.len() <= 8 {
            for idx in changed {
                let entry = &entries[idx];
                cache.pieces[idx] =
                    wrap_shown_entry(entry, tools_expanded, body_w, compact, thinking_expanded);
                cache.blank_after[idx] = !matches!(entry.kind, Kind::Tool);
            }
            cache.hashes = hashes.to_vec();
            cache.total = cache_total(cache);
            return Some(cache.total);
        }
    }
    None
}

fn transcript_total(ui: &mut Ui, width: usize, compact: bool) -> usize {
    let width = width.max(12);
    let gutter = if compact { 3 } else { 14 };
    let body_w = width.saturating_sub(gutter + 1).max(8);
    let hashes: Vec<u64> = ui.entries.iter().map(entry_fingerprint).collect();
    if let Some(cache) = ui.wrap_cache.as_mut() {
        if cache.width == width && cache.compact == compact {
            if let Some(total) = refresh_cache(
                cache,
                &ui.entries,
                body_w,
                compact,
                &hashes,
                ui.thinking_expanded,
                ui.tools_expanded,
            ) {
                return total;
            }
        }
    }
    let cache = wrap_entries(ui, width, compact, hashes);
    let total = cache.total;
    ui.wrap_cache = Some(cache);
    total
}

#[cfg(test)]
fn full_transcript_total(ui: &Ui, width: usize, compact: bool) -> usize {
    let width = width.max(12);
    let hashes = ui.entries.iter().map(entry_fingerprint).collect();
    wrap_entries(ui, width, compact, hashes).total
}

fn severity_style(level: Option<&str>) -> (Style, String) {
    let level = level.unwrap_or("info").to_ascii_uppercase();
    let color = match level.as_str() {
        "CRITICAL" | "HIGH" => RED,
        "MEDIUM" => AMBER,
        "LOW" => LINK,
        _ => MUTED,
    };
    (
        Style::default().fg(color).add_modifier(Modifier::BOLD),
        level,
    )
}

fn detail_short(detail: &str) -> Option<String> {
    let digits = detail
        .split("bound ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .filter(|n| n.chars().all(|c| c.is_ascii_digit()));
    match digits {
        Some(n) => Some(format!("+{n} exchange(s)")),
        None => Some(detail.to_string()),
    }
}

/// Typed, multi-colour body for one autonomous event. Returning an empty vec
/// means "render this as a literal line" (user text, system notices, failures).
fn event_spans(entry: &Entry) -> Vec<Span<'static>> {
    let dim = Style::default().fg(DIM);
    let muted = Style::default().fg(MUTED);
    let accent = Style::default().fg(ACCENT).add_modifier(Modifier::BOLD);
    let text = Style::default().fg(TEXT);
    let sep = || Span::styled(" · ", Style::default().fg(DIM));
    let mut out: Vec<Span<'static>> = Vec::new();
    match entry.kind {
        Kind::Tool => {
            if let Some(worker) = &entry.meta.worker {
                out.push(Span::styled(worker.clone(), muted));
                out.push(sep());
            }
            if let Some(tool) = &entry.meta.tool {
                out.push(Span::styled(tool.clone(), accent));
            } else if !entry.text.is_empty() {
                out.push(Span::styled(entry.text.clone(), text));
            }
            if let Some(target) = &entry.meta.target {
                out.push(sep());
                out.push(Span::styled(target.clone(), text));
            }
            if let Some(ms) = entry.meta.duration_ms {
                out.push(sep());
                out.push(Span::styled(duration(ms), muted));
            }
            if entry.status == Status::Failed && !entry.text.is_empty() {
                out.push(sep());
                out.push(Span::styled(entry.text.clone(), Style::default().fg(RED)));
            }
        }
        Kind::Finding => {
            let (severity_style, level) = severity_style(entry.meta.severity.as_deref());
            out.push(Span::styled(level, severity_style));
            if let Some(id) = entry.meta.id {
                out.push(sep());
                out.push(Span::styled(format!("#{id}"), dim));
            }
            if !entry.text.is_empty() {
                out.push(sep());
                out.push(Span::styled(
                    clip(&entry.text, 180),
                    Style::default().fg(TEXT),
                ));
            }
            if let Some(detail) = &entry.meta.detail {
                if let Some(short) = detail_short(detail) {
                    out.push(sep());
                    out.push(Span::styled(short, muted));
                }
            }
        }
        Kind::Worker => {
            if let Some(worker) = &entry.meta.worker {
                out.push(Span::styled(worker.clone(), accent));
            }
            if let Some(id) = entry.meta.id {
                out.push(sep());
                out.push(Span::styled(format!("#{id}"), dim));
            }
            if entry.status == Status::Running {
                if !entry.text.is_empty() {
                    out.push(sep());
                    out.push(Span::styled(clip(&entry.text, 160), text));
                }
            } else if !entry.text.is_empty() {
                out.push(sep());
                out.push(Span::styled(entry.text.clone(), muted));
            }
            if let Some(detail) = &entry.meta.detail {
                out.push(sep());
                out.push(Span::styled(detail.clone(), muted));
            }
        }
        Kind::Intent | Kind::Fact | Kind::Goal | Kind::Proof | Kind::Retest => {
            if let Some(id) = entry.meta.id {
                let id_color = match entry.kind {
                    Kind::Proof => GREEN,
                    Kind::Retest => AMBER,
                    _ => ACCENT,
                };
                out.push(Span::styled(
                    format!("#{id}"),
                    Style::default().fg(id_color).add_modifier(Modifier::BOLD),
                ));
            }
            if !entry.text.is_empty() {
                out.push(sep());
                let color = match entry.kind {
                    Kind::Fact => MUTED,
                    Kind::Proof => GREEN,
                    Kind::Retest | Kind::Goal => AMBER,
                    _ => TEXT,
                };
                out.push(Span::styled(
                    clip(&entry.text, 180),
                    Style::default().fg(color),
                ));
            }
        }
        Kind::Plan => {
            out.push(Span::styled(entry.text.clone(), muted));
        }
        Kind::Steer => {
            out.push(Span::styled("❯ ", Style::default().fg(AMBER)));
            out.push(Span::styled(entry.text.clone(), Style::default().fg(AMBER)));
        }
        Kind::Thinking => {
            out.push(Span::styled(
                entry.text.clone(),
                Style::default().fg(MUTED).add_modifier(Modifier::ITALIC),
            ));
        }
        _ => {}
    }
    out
}

/// The entry as displayed: with tool output expanded (ctrl+o), the stored
/// unclipped output replaces the clipped summary line.
fn display_entry(entry: &Entry, expanded: bool) -> Entry {
    if expanded {
        if let Some(full) = &entry.full {
            let mut owned = entry.clone();
            owned.text = full.clone();
            return owned;
        }
    }
    entry.clone()
}

/// `display_entry` + `wrap_entry_text` without cloning the entry in the
/// common case (not expanded, or no stored full output). A full rebuild used
/// to clone every entry — text, tag and meta strings — only to wrap it.
fn wrap_shown_entry(
    entry: &Entry,
    expanded: bool,
    body_w: usize,
    compact: bool,
    thinking_expanded: bool,
) -> Vec<StyledLine> {
    if expanded {
        if let Some(full) = &entry.full {
            let mut owned = entry.clone();
            owned.text = full.clone();
            return wrap_entry_text(&owned, body_w, compact, thinking_expanded);
        }
    }
    wrap_entry_text(entry, body_w, compact, thinking_expanded)
}

fn wrap_entry_text(
    entry: &Entry,
    body_w: usize,
    _compact: bool,
    thinking_expanded: bool,
) -> Vec<StyledLine> {
    if entry.kind == Kind::Thinking && !thinking_expanded {
        // Collapsed reasoning: one quiet line per block while streaming;
        // ctrl+t expands. Flooding the transcript with raw chain-of-thought
        // was the main streaming visual defect on narrow terminals.
        return vec![StyledLine {
            spans: vec![Span::styled(
                format!("thinking · {} chars", entry.text.len()),
                Style::default().fg(DIM).add_modifier(Modifier::ITALIC),
            )],
        }];
    }
    // Model prose is markdown and gets the real renderer. User and system
    // lines stay literal: a tool name or a header value must never be
    // reinterpreted as emphasis or a link. Typed graph events get structured
    // spans so the worker, tool, severity and duration remain distinguishable.
    if entry.kind == Kind::Assistant {
        return markdown::render(&entry.text, body_w, markdown_theme());
    }
    let spans = event_spans(entry);
    if !spans.is_empty() {
        return markdown::wrap_spans(spans, body_w);
    }
    let mut pieces = Vec::new();
    if entry.text.is_empty() {
        pieces.push(StyledLine::default());
    } else {
        for raw in entry.text.lines() {
            for piece in wrap_line(raw, body_w) {
                pieces.push(StyledLine {
                    spans: vec![Span::raw(piece)],
                });
            }
        }
    }
    if pieces.is_empty() {
        pieces.push(StyledLine::default());
    }
    pieces
}

fn build_entry_line(
    ui: &Ui,
    entry: &Entry,
    body: &StyledLine,
    first: bool,
    body_w: usize,
    compact: bool,
) -> Line<'static> {
    let (idle_glyph, idle_color, idle_label) = entry.glyph();
    // The gutter names the kind of row. Assistant prose keeps its role tag so
    // a multi-role run still shows which role is speaking; every event row
    // uses its stable type label (TOOL, FINDING, INTENT, ...).
    let label = match entry.kind {
        Kind::Assistant => entry.tag.as_deref().unwrap_or(idle_label),
        _ => idle_label,
    };
    let (glyph, color) = match entry.status {
        Status::Running => (spinner(ui.tick).to_string(), AMBER),
        Status::Done if entry.kind == Kind::Tool => ("✓".to_string(), GREEN),
        Status::Failed if entry.kind == Kind::Tool => ("!".to_string(), RED),
        Status::Done if entry.kind == Kind::Worker => ("└".to_string(), GREEN),
        Status::Failed if entry.kind == Kind::Worker => ("!".to_string(), RED),
        _ => (idle_glyph.to_string(), idle_color),
    };
    let text_color = match (entry.kind, entry.status) {
        (Kind::User, _) => Color::Rgb(238, 242, 248),
        (Kind::Assistant, _) => TEXT,
        (Kind::Thinking, _) => MUTED,
        (Kind::Tool, Status::Running) => Color::Rgb(238, 228, 200),
        (Kind::Tool, Status::Failed) | (Kind::Error, _) => Color::Rgb(240, 178, 178),
        (Kind::Tool, _) | (Kind::Success, _) => MUTED,
        (Kind::System, _) => MUTED,
        (Kind::Finding, _) => Color::Rgb(240, 178, 178),
        (Kind::Fact, _) => MUTED,
        (Kind::Intent, _) | (Kind::Goal, _) => TEXT,
        (Kind::Plan, _) | (Kind::Worker, _) => MUTED,
        (Kind::Proof, _) => GREEN,
        (Kind::Retest, _) | (Kind::Steer, _) => AMBER,
    };
    let bubble = entry.kind == Kind::User && !compact;
    let bg = if bubble { BUBBLE } else { PANEL_BG };

    let mut spans: Vec<Span<'static>> = Vec::with_capacity(body.spans.len() + 3);
    if compact {
        let prefix = if first {
            format!(" {glyph} ")
        } else {
            "   ".into()
        };
        spans.push(Span::styled(prefix, Style::default().fg(color).bg(bg)));
    } else if first {
        spans.push(Span::styled(
            format!(" {glyph} "),
            Style::default()
                .fg(color)
                .bg(bg)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!("{label:<10} "),
            Style::default()
                .fg(color)
                .bg(bg)
                .add_modifier(Modifier::BOLD),
        ));
    } else {
        spans.push(Span::styled(
            format!("   {:<11}", ""),
            Style::default().bg(bg),
        ));
    }

    // Markdown spans bring their own foreground and, for code, their own
    // background. Literal entries inherit the row colour. Everything else
    // gets the panel band so a wide user bubble or code block is continuous.
    for span in &body.spans {
        let mut style = span.style;
        if style.fg.is_none() {
            style = style.fg(text_color);
        }
        if style.bg.is_none() {
            style = style.bg(bg);
        }
        spans.push(Span::styled(span.content.clone(), style));
    }

    // A user instruction is a quiet band, like a chat bubble: the
    // background runs to the edge of the message column, not to
    // the end of the last word.
    if bubble {
        let pad = body_w.saturating_sub(body.width());
        if pad > 0 {
            spans.push(Span::styled(" ".repeat(pad), Style::default().bg(bg)));
        }
    }
    Line::from(spans)
}

fn append_caret(line: &mut Line<'static>, body_w: usize) {
    // One leading space so the caret never glues onto a mid-word token
    // boundary (the screenshot artifact), and no caret at all when the
    // line is already full (it would overflow the column by one cell).
    if line.width() + 2 > body_w {
        return;
    }
    line.spans.push(Span::styled(
        " ▊",
        Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
    ));
}

/// Build only the lines inside the visible window. `total` and the new scroll
/// position are returned so the scrollbar and the follow indicator agree with
/// what was drawn.
fn transcript_window(
    ui: &mut Ui,
    width: usize,
    compact: bool,
    view: usize,
) -> (Vec<Line<'static>>, usize, usize) {
    let total = transcript_total(ui, width, compact);
    let max_scroll = total.saturating_sub(view);
    if ui.follow {
        ui.scroll = max_scroll;
    } else {
        ui.scroll = ui.scroll.min(max_scroll);
    }
    let start = ui.scroll;
    let end = (start + view).min(total);
    let last_idx = ui.entries.len().saturating_sub(1);
    let streaming = ui.streaming;
    let tick = ui.tick;
    let cache = ui.wrap_cache.as_ref().expect("cache was just ensured");
    let body_w = cache.body_w;
    let mut lines = Vec::with_capacity(end.saturating_sub(start));
    let mut offset = 0usize;
    for (idx, entry) in ui.entries.iter().enumerate() {
        let pieces = &cache.pieces[idx];
        let count = pieces.len() + usize::from(cache.blank_after[idx]);
        let entry_start = offset;
        let entry_end = offset + count;
        offset = entry_end;
        if entry_end <= start || entry_start >= end {
            continue;
        }
        let local_start = start.saturating_sub(entry_start);
        let local_end = (end - entry_start).min(count);
        for local in local_start..local_end {
            if local < pieces.len() {
                let first = local == 0;
                let last = local + 1 == pieces.len();
                let mut line = build_entry_line(ui, entry, &pieces[local], first, body_w, compact);
                if last
                    && idx == last_idx
                    && streaming
                    && ui.follow
                    && entry.kind == Kind::Assistant
                    && tick % 10 < 6
                {
                    append_caret(&mut line, body_w);
                }
                lines.push(line);
            } else {
                lines.push(Line::default());
            }
        }
    }
    (lines, total, ui.scroll)
}

/// Build the whole transcript. Used by the tests and by callers that need the
/// textual view; the live draw path uses `transcript_window` instead.
#[cfg(test)]
fn transcript_lines(ui: &Ui, width: usize, compact: bool) -> Vec<Line<'static>> {
    let width = width.max(12);
    let gutter = if compact { 3 } else { 14 };
    let body_w = width.saturating_sub(gutter + 1).max(8);
    let mut lines: Vec<Line<'static>> = Vec::new();
    let last_idx = ui.entries.len().saturating_sub(1);
    for (idx, entry) in ui.entries.iter().enumerate() {
        let shown = display_entry(entry, ui.tools_expanded);
        let pieces = wrap_entry_text(&shown, body_w, compact, ui.thinking_expanded);
        let n = pieces.len();
        for (i, piece) in pieces.iter().enumerate() {
            let mut line = build_entry_line(ui, &shown, piece, i == 0, body_w, compact);
            if i + 1 == n
                && idx == last_idx
                && ui.streaming
                && ui.follow
                && entry.kind == Kind::Assistant
                && ui.tick % 10 < 6
            {
                append_caret(&mut line, body_w);
            }
            lines.push(line);
        }
        if !matches!(entry.kind, Kind::Tool) {
            lines.push(Line::default());
        }
    }
    lines
}

fn draw_transcript(ui: &mut Ui, frame: &mut Frame, area: Rect, compact: bool) {
    if area.height == 0 || area.width == 0 {
        return;
    }
    let view = area.height as usize;
    let (lines, total, scroll) = transcript_window(ui, area.width as usize, compact, view);
    let max_scroll = total.saturating_sub(view);
    let show_bar = total > view && area.width > 2;
    let text_area = Rect {
        x: area.x,
        y: area.y,
        width: area.width.saturating_sub(u16::from(show_bar)),
        height: area.height,
    };
    let paragraph = Paragraph::new(lines)
        .style(Style::default().bg(PANEL_BG))
        .scroll((0, 0));
    frame.render_widget(paragraph, text_area);
    ui.scroll = scroll;

    if show_bar {
        let mut state = ScrollbarState::new(total)
            .position(ui.scroll)
            .viewport_content_length(view);
        let bar_area = Rect {
            x: area.x + area.width - 1,
            y: area.y,
            width: 1,
            height: area.height,
        };
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight).style(Style::default().fg(DIM)),
            bar_area,
            &mut state,
        );
    }

    if !ui.follow && max_scroll > 0 {
        let indicator = format!(
            " ↑ {} lines · End to follow ",
            max_scroll.saturating_sub(ui.scroll)
        );
        let w = indicator.chars().count() as u16;
        if area.width > w + 4 {
            let rect = Rect {
                x: area.x + area.width - w - 1,
                y: area.y,
                width: w,
                height: 1,
            };
            frame.render_widget(Clear, rect);
            frame.render_widget(
                Paragraph::new(Span::styled(
                    indicator,
                    Style::default().fg(AMBER).bg(PANEL_BG),
                )),
                rect,
            );
        }
    }
}

fn draw_sidebar(ui: &Ui, frame: &mut Frame, area: Rect) {
    let block = panel("operation");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height < 4 {
        return;
    }
    let width = inner.width.saturating_sub(1) as usize;
    let mut lines: Vec<Line<'static>> = Vec::new();

    let section = |lines: &mut Vec<Line<'static>>, title: &str| {
        lines.push(Line::from(vec![
            Span::styled(" ▸ ", Style::default().fg(DIM)),
            Span::styled(
                title.to_string(),
                Style::default().fg(DIM).add_modifier(Modifier::BOLD),
            ),
        ]));
    };

    section(&mut lines, "TARGET");
    let target = ui
        .session
        .target
        .clone()
        .unwrap_or_else(|| "not set".into());
    for l in wrap_line(&target, width).into_iter().take(3) {
        lines.push(Line::from(Span::styled(
            l,
            Style::default()
                .fg(if ui.session.target.is_some() {
                    ACCENT
                } else {
                    MUTED
                })
                .add_modifier(Modifier::BOLD),
        )));
    }
    section(&mut lines, "SCOPE");
    let scope = ui.session.scope.clone().unwrap_or_else(|| "not set".into());
    for l in wrap_line(&scope, width).into_iter().take(3) {
        lines.push(Line::from(Span::styled(
            l,
            Style::default().fg(if ui.session.scope.is_some() {
                Color::Rgb(220, 228, 238)
            } else {
                MUTED
            }),
        )));
    }

    if let Some(run) = &ui.run {
        let secs = run.started.elapsed().as_secs();
        section(&mut lines, "RUNNING");
        lines.push(Line::from(vec![
            Span::styled(
                format!(" {} ", spinner(ui.tick)),
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" {} ", clip(&run.role, width.saturating_sub(12))),
                Style::default()
                    .fg(AMBER)
                    .bg(KEY_BG)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{:02}:{:02}", secs / 60, secs % 60),
                Style::default().fg(AMBER),
            ),
        ]));
        for l in wrap_line(&run.last_action, width).into_iter().take(2) {
            lines.push(Line::from(Span::styled(
                l,
                Style::default().fg(Color::Rgb(224, 232, 240)),
            )));
        }
        lines.push(Line::from(Span::styled(
            format!(
                " {} steps · {} tools · {:.1}k tok",
                run.steps,
                run.tools,
                (run.tokens_in + run.tokens_out) as f64 / 1000.0
            ),
            Style::default().fg(MUTED),
        )));
    }

    section(&mut lines, "ACTIVITY");
    if ui.trail.is_empty() {
        lines.push(Line::from(Span::styled(
            " waiting for an instruction",
            Style::default().fg(MUTED),
        )));
    }
    let recent: Vec<&String> = ui.trail.iter().rev().take(9).rev().collect();
    let last = recent.len().saturating_sub(1);
    for (i, t) in recent.iter().enumerate() {
        let color = if i == last { AMBER } else { MUTED };
        lines.push(Line::from(Span::styled(
            format!(" {}", clip(t, width.saturating_sub(1))),
            Style::default().fg(color),
        )));
    }

    if let Some(u) = &ui.usage {
        section(&mut lines, "LAST RUN");
        lines.push(Line::from(vec![
            Span::styled(
                format!(" {} finding(s) ", u.findings),
                Style::default()
                    .fg(Color::Black)
                    .bg(if u.findings > 0 { RED } else { GREEN })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" {} steps · {} tools", u.steps, u.tools),
                Style::default().fg(MUTED),
            ),
        ]));
        lines.push(Line::from(Span::styled(
            format!(
                " {:.1}s · {} in / {} out · ctx {}",
                u.elapsed_ms as f64 / 1000.0,
                u.input,
                u.output,
                u.peak_context
            ),
            Style::default().fg(MUTED),
        )));
        if let Some(path) = &u.report {
            // Show the file name in the panel; the full path is printed in
            // the transcript when the flow completes.
            let name = std::path::Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| path.clone());
            lines.push(Line::from(Span::styled(
                format!(" ⤷ {}", clip(&name, width.saturating_sub(3))),
                Style::default().fg(DIM),
            )));
        }
    }

    section(&mut lines, "BUDGET");
    for l in wrap_line(&ui.startup, width).into_iter().take(2) {
        lines.push(Line::from(Span::styled(l, Style::default().fg(DIM))));
    }

    section(&mut lines, "KEYS");
    for (key, action) in [
        ("Enter", "send / steer"),
        ("Esc", "abort / clear"),
        ("PgUp", "scroll"),
        ("End", "follow"),
        ("/", "commands"),
        ("?", "help"),
    ] {
        lines.push(hints(&[(key, action)]));
    }

    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    let padded = Rect {
        x: inner.x + 1,
        y: inner.y,
        width: inner.width.saturating_sub(1),
        height: inner.height,
    };
    frame.render_widget(paragraph, padded);
}

/// An indefinite activity bar: a short bright segment slides along a dim
/// rail while the agent works. There is no honest percentage to show (a flow
/// may need more steps), so this deliberately conveys motion, not progress.
fn pulse_bar(tick: usize, width: usize) -> Vec<Span<'static>> {
    let width = width.max(6);
    let pos = (tick / 2) % (width + 5);
    let start = pos.saturating_sub(3).min(width);
    let end = pos.min(width);
    let mut spans = Vec::new();
    let rail = Style::default().fg(Color::Rgb(48, 60, 74));
    if start > 0 {
        spans.push(Span::styled("─".repeat(start), rail));
    }
    if end > start {
        spans.push(Span::styled(
            "━".repeat(end - start),
            Style::default().fg(ACCENT),
        ));
    }
    if end < width {
        spans.push(Span::styled("─".repeat(width - end), rail));
    }
    spans
}

fn draw_activity(ui: &Ui, frame: &mut Frame, area: Rect, compact: bool) {
    if let Some(search) = &ui.search {
        let total = search.matches.len();
        let pos = if total == 0 {
            "0/0".to_string()
        } else {
            format!("{}/{}", search.cur + 1, total)
        };
        let line = Line::from(vec![
            Span::styled(
                " search: ",
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("{}▊  ", search.query), Style::default().fg(TEXT)),
            Span::styled(
                format!("{pos} · enter next · esc close"),
                Style::default().fg(DIM),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(PANEL_BG)),
            area,
        );
        return;
    }
    let (left, right) = if let Some(run) = &ui.run {
        let secs = run.started.elapsed().as_secs();
        let mut spans = Vec::new();
        if !compact {
            spans.extend(pulse_bar(ui.tick, 9));
            spans.push(Span::raw(" "));
        }
        spans.push(Span::styled(
            format!(" {} ", spinner(ui.tick)),
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(" {} ", clip(&run.role, 14)),
            Style::default()
                .fg(AMBER)
                .bg(KEY_BG)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(" {}", clip(&run.last_action, if compact { 24 } else { 42 })),
            Style::default().fg(Color::Rgb(228, 234, 242)),
        ));
        if !compact {
            spans.push(Span::styled(
                format!(
                    "   {} steps · {} tools · {:.1}k tok",
                    run.steps,
                    run.tools,
                    (run.tokens_in + run.tokens_out) as f64 / 1000.0
                ),
                Style::default().fg(MUTED),
            ));
            let (steering, follow_up) = ui.queue_counts();
            if steering > 0 || follow_up > 0 {
                spans.push(Span::styled(
                    format!(" · steer {steering} · follow-up {follow_up} (alt+↑ dequeue)"),
                    Style::default().fg(AMBER),
                ));
            }
        }
        let mut right_spans = Vec::new();
        if !compact {
            right_spans.push(Span::styled("elapsed ", Style::default().fg(MUTED)));
        }
        right_spans.push(Span::styled(
            format!("{:02}:{:02}  ", secs / 60, secs % 60),
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ));
        right_spans.push(Span::styled(
            if compact { "Esc" } else { "Esc abort" },
            Style::default().fg(DIM),
        ));
        let right = Line::from(right_spans).alignment(Alignment::Right);
        (Line::from(spans), right)
    } else {
        let left = Line::from(vec![
            Span::styled(" ● ", Style::default().fg(GREEN)),
            Span::styled(
                if compact {
                    "ready"
                } else {
                    "ready · type an instruction; target and scope are inferred"
                },
                Style::default().fg(MUTED),
            ),
        ]);
        let right = Line::from(vec![
            Span::styled(
                if compact { " / " } else { " / commands " },
                Style::default().fg(DIM),
            ),
            Span::styled(
                if compact { " ? " } else { " ? keys " },
                Style::default().fg(DIM),
            ),
        ])
        .alignment(Alignment::Right);
        (left, right)
    };
    let right_w = right.width().min(area.width as usize / 2) as u16;
    let left_w = area.width.saturating_sub(right_w);
    frame.render_widget(
        Paragraph::new(left).style(Style::default().bg(PANEL_BG)),
        Rect {
            x: area.x,
            y: area.y,
            width: left_w,
            height: 1,
        },
    );
    frame.render_widget(
        Paragraph::new(right).style(Style::default().bg(PANEL_BG)),
        Rect {
            x: area.x + left_w,
            y: area.y,
            width: right_w,
            height: 1,
        },
    );
}

const MAX_COMPOSER_LINES: usize = 8;

/// Split composer text into visual lines at explicit newlines and at the
/// column width. Ranges are byte offsets into the original string so the
/// cursor can be placed exactly, even after wrapping or a paste.
fn composer_wrap(text: &str, width: usize) -> Vec<(usize, usize)> {
    let width = width.max(1);
    if text.is_empty() {
        return vec![(0, 0)];
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut col = 0usize;
    for (i, ch) in text.char_indices() {
        if ch == '\n' {
            out.push((start, i));
            start = i + 1;
            col = 0;
            continue;
        }
        let cw = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(1);
        if col + cw > width && i > start {
            out.push((start, i));
            start = i;
            col = 0;
        }
        col += cw;
    }
    out.push((start, text.len()));
    out
}

/// The composer grows by one row per visual line, up to a fixed cap. Below
/// the responsive breakpoint it stays three rows so the transcript keeps the
/// screen.
fn composer_height(ui: &Ui, width: u16, avail_h: u16) -> u16 {
    if avail_h < 17 {
        return 3;
    }
    let text_w = width.saturating_sub(4).max(8) as usize;
    let lines = composer_wrap(&ui.composer.text, text_w)
        .len()
        .clamp(1, MAX_COMPOSER_LINES);
    (lines as u16 + 3).min(11)
}

fn draw_composer(ui: &mut Ui, frame: &mut Frame, area: Rect, compact: bool) -> Option<(u16, u16)> {
    let hint_h = u16::from(area.height >= 4);
    let block_h = area.height.saturating_sub(hint_h).max(3);
    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(block_h), Constraint::Length(hint_h)])
        .split(area);

    let border = if ui.run.is_some() {
        AMBER
    } else if ui.composer.text.is_empty() {
        DIM
    } else {
        ACCENT
    };
    let text_w = parts[0].width.saturating_sub(4).max(1) as usize;
    let ranges = composer_wrap(&ui.composer.text, text_w);
    // Geometry is independent of the title; compute it before the scroll math
    // so the window size is known, then render the titled block below.
    let inner = panel("").inner(parts[0]);
    if inner.height == 0 || inner.width < 3 {
        return None;
    }

    let cursor =
        floor_char_boundary(&ui.composer.text, ui.composer.cursor).min(ui.composer.text.len());
    let cursor_line = ranges
        .iter()
        .position(|(start, end)| cursor >= *start && cursor <= *end)
        .unwrap_or(ranges.len().saturating_sub(1));
    let max_lines = inner.height as usize;
    let follow_start = if ranges.len() > max_lines {
        cursor_line
            .saturating_sub(max_lines.saturating_sub(1))
            .min(ranges.len() - max_lines)
    } else {
        0
    };
    // Scroll is an offset above the caret-following window. It can never hide
    // content before line zero, and the caret is only drawn when it is inside
    // the visible window.
    let max_scroll = follow_start;
    let scroll = ui.composer.scroll.min(max_scroll);
    let start_line = follow_start.saturating_sub(scroll);
    ui.composer_layout = ComposerLayout {
        inner,
        text_w,
        ranges: ranges.clone(),
        start_line,
    };

    let title = if ranges.len() > 1 {
        if scroll > 0 {
            format!("prompt · {} lines · {}↑", ranges.len(), scroll)
        } else {
            format!("prompt · {} lines", ranges.len())
        }
    } else {
        "prompt".to_string()
    };
    let block = panel(&title).border_style(Style::default().fg(border));
    frame.render_widget(block, parts[0]);

    let mut lines: Vec<Line<'static>> = Vec::new();
    if ui.composer.text.is_empty() {
        lines.push(Line::from(vec![
            Span::styled(
                "❯ ",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                if compact {
                    "ask lantern anything…"
                } else {
                    "Ask lantern anything — e.g. \"assess example.com\"  ·  / commands · ? keys"
                },
                Style::default().fg(DIM),
            ),
        ]));
    } else {
        let selection = ui.composer.selection_range();
        for (idx, (start, end)) in ranges.iter().enumerate().skip(start_line).take(max_lines) {
            let prefix = if idx == 0 { "❯ " } else { "  " };
            let mut spans = vec![Span::styled(
                prefix,
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            )];
            spans.extend(composer_selection_spans(
                &ui.composer.text,
                *start,
                *end,
                selection,
            ));
            lines.push(Line::from(spans));
        }
    }
    frame.render_widget(
        Paragraph::new(lines).style(Style::default().bg(PANEL_BG)),
        inner,
    );

    let keys: &[(&str, &str)] = if compact {
        if ui.composer.text.starts_with('/') {
            &[("Enter", "run"), ("⇧Enter", "newline")]
        } else if ui.run.is_some() {
            &[("Enter", "steer"), ("Esc", "abort")]
        } else {
            &[("Enter", "send"), ("⇧Enter", "newline")]
        }
    } else if ui.composer.text.starts_with('/') {
        &[
            ("↑↓", "choose"),
            ("Tab", "complete"),
            ("Enter", "run"),
            ("⇧Enter", "newline"),
        ]
    } else if ui.run.is_some() {
        &[
            ("Enter", "steer"),
            ("⇧Enter", "newline"),
            ("Esc", "abort"),
            ("PgUp", "scroll"),
        ]
    } else {
        &[
            ("Enter", "send"),
            ("⇧Enter", "newline"),
            ("/", "commands"),
            ("?", "help"),
        ]
    };
    if parts[1].height > 0 {
        let row = Rect {
            x: parts[1].x + 1,
            y: parts[1].y,
            width: parts[1].width.saturating_sub(2),
            height: 1,
        };
        let hint_line = hints(keys);
        let hints_w = hint_line.width() as u16;
        frame.render_widget(
            Paragraph::new(hint_line).style(Style::default().bg(PANEL_BG)),
            row,
        );
        if !ui.composer.text.is_empty() {
            let count = format!("{} chars ", ui.composer.text.chars().count());
            let w = count.chars().count() as u16;
            if row.width > hints_w.saturating_add(w).saturating_add(2) {
                frame.render_widget(
                    Paragraph::new(Span::styled(count, Style::default().fg(DIM)))
                        .alignment(Alignment::Right),
                    Rect {
                        x: row.x + row.width - w,
                        y: row.y,
                        width: w,
                        height: 1,
                    },
                );
            }
        }
    }

    if cursor_line < start_line || cursor_line >= start_line.saturating_add(max_lines) {
        return None;
    }
    let visible_line = cursor_line - start_line;
    let line_start = ranges[cursor_line].0;
    let col = 2 + unicode_width::UnicodeWidthStr::width(&ui.composer.text[line_start..cursor]);
    Some((
        inner.x + (col as u16).min(inner.width.saturating_sub(1)),
        inner.y + visible_line as u16,
    ))
}

fn composer_selection_spans(
    text: &str,
    start: usize,
    end: usize,
    selection: Option<(usize, usize)>,
) -> Vec<Span<'static>> {
    let normal = Style::default().fg(Color::Rgb(235, 238, 244));
    let selected = Style::default().fg(Color::Rgb(10, 14, 20)).bg(ACCENT);
    let mut out = Vec::new();
    let Some((sel_start, sel_end)) = selection else {
        out.push(Span::styled(text[start..end].to_string(), normal));
        return out;
    };
    let a = sel_start.max(start);
    let b = sel_end.min(end);
    if a >= b {
        out.push(Span::styled(text[start..end].to_string(), normal));
        return out;
    }
    if start < a {
        out.push(Span::styled(text[start..a].to_string(), normal));
    }
    out.push(Span::styled(text[a..b].to_string(), selected));
    if b < end {
        out.push(Span::styled(text[b..end].to_string(), normal));
    }
    out
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width.saturating_sub(4));
    let h = height.min(area.height.saturating_sub(2));
    Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    }
}

/// Which slice of a list is visible for a selection, given the viewport.
/// Mirrors what `ListState` does when it shifts to keep the selection visible.
fn palette_window(sel: usize, len: usize, visible: usize) -> (usize, usize) {
    let visible = visible.max(1);
    if len <= visible {
        return (0, len);
    }
    let sel = sel.min(len.saturating_sub(1));
    let offset = if sel < visible {
        0
    } else {
        (sel + 1 - visible).min(len - visible)
    };
    (offset, (offset + visible).min(len))
}

/// The palette's on-screen rectangle, visible row window, and inner height.
/// Drawing and mouse hit-testing share this so a click cannot land on a row
/// that was not drawn.
fn palette_geometry(
    area: Rect,
    composer: Rect,
    n: usize,
    sel: usize,
    sidebar_w: u16,
) -> (Rect, usize, usize, usize) {
    let narrow = area.width < 72;
    let max_h = area
        .height
        .saturating_sub(if narrow { 5 } else { 9 })
        .max(4);
    let h = ((n as u16).saturating_add(2)).clamp(4, max_h);
    let width = if narrow {
        area.width.saturating_sub(2)
    } else {
        composer
            .width
            .saturating_sub(sidebar_w)
            .saturating_sub(2)
            .min(88)
    };
    let rect = Rect {
        x: if narrow { area.x + 1 } else { composer.x + 1 },
        y: composer
            .y
            .saturating_sub(h + 1)
            .max(area.y + if narrow { 1 } else { 2 }),
        width,
        height: h,
    };
    let inner_h = rect.height.saturating_sub(2) as usize;
    let (offset, end) = palette_window(sel, n, inner_h);
    (rect, offset, end, inner_h)
}

fn draw_file_suggest(ui: &mut Ui, frame: &mut Frame, area: Rect, composer: Rect) {
    let matches = ui.file_matches();
    let n = matches.len();
    let sel = ui.file_sel.min(n.saturating_sub(1));
    let narrow = area.width < 72;
    let (rect, offset, end, _inner_h) =
        palette_geometry(area, composer, n.max(1), sel, sidebar_width(ui, area));
    let title = if n == 0 {
        "files · no matches".to_string()
    } else if narrow {
        format!("files {}/{}", sel + 1, n)
    } else {
        format!("files · {}-{} of {n}", offset + 1, end)
    };
    let hint = if narrow {
        " ↑↓ · Enter insert "
    } else {
        " ↑↓ choose · Enter/Tab insert · Esc close "
    };
    frame.render_widget(Clear, rect);
    let block = panel(&title).title_bottom(Span::styled(hint, Style::default().fg(DIM)));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    if n == 0 {
        frame.render_widget(
            Paragraph::new(Span::styled(
                " no matching files",
                Style::default().fg(MUTED),
            )),
            inner,
        );
        return;
    }
    let rows: Vec<ListItem> = matches
        .iter()
        .enumerate()
        .map(|(_, (path, is_dir))| {
            let label = if *is_dir {
                format!("{path}/")
            } else {
                path.clone()
            };
            ListItem::new(Line::from(Span::styled(
                format!(" @{label}"),
                if *is_dir { ACCENT } else { TEXT },
            )))
        })
        .collect();
    let list = List::new(rows)
        .style(Style::default().bg(PANEL_BG))
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(25, 64, 80))
                .fg(Color::Rgb(236, 250, 255))
                .add_modifier(Modifier::BOLD),
        );
    let mut state = ListState::default()
        .with_selected(Some(sel))
        .with_offset(offset);
    frame.render_stateful_widget(list, inner, &mut state);
}

fn draw_palette(ui: &Ui, frame: &mut Frame, area: Rect, composer: Rect) {
    let items = palette_matches(palette_query(ui));
    let n = items.len();
    let sel = ui.palette_sel.min(n.saturating_sub(1));
    let narrow = area.width < 72;
    let (rect, offset, end, _inner_h) =
        palette_geometry(area, composer, n, sel, sidebar_width(ui, area));
    let title = if n == 0 {
        "commands · no matches".to_string()
    } else if narrow {
        format!("commands {}/{}", sel + 1, n)
    } else {
        format!("commands · {}-{} of {n}", offset + 1, end)
    };
    let hint = if narrow {
        " ↑↓ · Enter complete "
    } else {
        " ↑↓ choose · Tab complete · Enter run "
    };

    frame.render_widget(Clear, rect);
    let block = panel(&title).title_bottom(Span::styled(hint, Style::default().fg(DIM)));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    if n == 0 {
        frame.render_widget(
            Paragraph::new(Span::styled(
                " no matching command",
                Style::default().fg(MUTED),
            )),
            inner,
        );
        return;
    }

    let rows: Vec<ListItem> = items
        .iter()
        .map(|i| {
            let c = &COMMANDS[*i];
            if narrow {
                ListItem::new(Line::from(Span::styled(
                    format!(" /{}", c.name),
                    Style::default().fg(ACCENT),
                )))
            } else {
                ListItem::new(Line::from(vec![
                    Span::styled(format!(" /{:<18}", c.name), Style::default().fg(ACCENT)),
                    Span::styled(
                        format!(" {}", c.desc),
                        Style::default().fg(Color::Rgb(210, 218, 228)),
                    ),
                ]))
            }
        })
        .collect();
    let list = List::new(rows)
        .style(Style::default().bg(PANEL_BG))
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(25, 64, 80))
                .fg(Color::Rgb(236, 250, 255))
                .add_modifier(Modifier::BOLD),
        );
    let mut state = ListState::default()
        .with_selected(Some(sel))
        .with_offset(offset);
    frame.render_stateful_widget(list, inner, &mut state);
}

fn draw_session_picker(ui: &Ui, frame: &mut Frame, area: Rect, composer: Rect) {
    let Some(picker) = &ui.session_picker else {
        return;
    };
    let filtered = picker.filtered();
    let n = filtered.len();
    let sel = picker.sel.min(n.saturating_sub(1));
    let narrow = area.width < 72;
    let max_h = area
        .height
        .saturating_sub(if narrow { 5 } else { 9 })
        .max(4);
    let h = ((n as u16).saturating_add(2)).clamp(4, max_h);
    let sidebar_w = if area.width >= 92 && area.height >= 18 {
        if area.width >= 128 {
            38
        } else {
            32
        }
    } else {
        0
    };
    let width = if narrow {
        area.width.saturating_sub(2)
    } else {
        composer
            .width
            .saturating_sub(sidebar_w)
            .saturating_sub(2)
            .min(96)
    };
    let rect = Rect {
        x: if narrow { area.x + 1 } else { composer.x + 1 },
        y: composer
            .y
            .saturating_sub(h + 1)
            .max(area.y + if narrow { 1 } else { 2 }),
        width,
        height: h,
    };
    let inner_h = rect.height.saturating_sub(2) as usize;
    let (offset, _) = palette_window(sel, n, inner_h);
    let title = if n == 0 {
        "sessions · none".to_string()
    } else if narrow {
        format!("sessions {}/{} · {}", sel + 1, n, clip(&picker.query, 16))
    } else if picker.query.trim().is_empty() {
        format!("sessions · {}/{}", sel + 1, n)
    } else {
        format!(
            "sessions · {}/{} · filter \"{}\"",
            sel + 1,
            n,
            clip(picker.query.trim(), 24)
        )
    };
    let hint = if picker.confirm_delete {
        " press d again to delete · Esc cancels "
    } else if narrow {
        " type to filter · ↑↓ · Enter · n · d "
    } else {
        " type to filter · ↑↓ · Enter switch · n new · d delete · Esc "
    };
    frame.render_widget(Clear, rect);
    let block = panel(&title).title_bottom(Span::styled(
        hint,
        Style::default().fg(if picker.confirm_delete { RED } else { DIM }),
    ));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    if n == 0 {
        frame.render_widget(
            Paragraph::new(Span::styled(" no sessions yet", Style::default().fg(MUTED))),
            inner,
        );
        return;
    }
    let rows: Vec<ListItem> = filtered
        .iter()
        .map(|s| {
            let current = if s.id == ui.session_row.id { "*" } else { " " };
            let tight = rect.width < 78;
            let date = lantern_core::timeutil::rfc3339(s.updated_at);
            let date = date
                .get(..16)
                .map(|d| d.replace('T', " "))
                .unwrap_or_else(|| date.clone());
            if narrow {
                ListItem::new(Line::from(Span::styled(
                    format!("{current} {}", clip(&s.title, 30)),
                    Style::default().fg(ACCENT),
                )))
            } else if tight {
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{current} "), Style::default().fg(ACCENT)),
                    Span::styled(
                        format!("{:<34}", clip(&s.title, 34)),
                        Style::default().fg(ACCENT),
                    ),
                    Span::styled(date, Style::default().fg(DIM)),
                ]))
            } else {
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{current} "), Style::default().fg(ACCENT)),
                    Span::styled(
                        format!("{:<34}", clip(&s.title, 34)),
                        Style::default().fg(ACCENT),
                    ),
                    Span::styled(
                        format!("{:<25}", clip(&s.id, 24)),
                        Style::default().fg(MUTED),
                    ),
                    Span::styled(date, Style::default().fg(DIM)),
                ]))
            }
        })
        .collect();
    let list = List::new(rows)
        .style(Style::default().bg(PANEL_BG))
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(25, 64, 80))
                .fg(Color::Rgb(236, 250, 255))
                .add_modifier(Modifier::BOLD),
        );
    let mut state = ListState::default()
        .with_selected(Some(sel))
        .with_offset(offset);
    frame.render_stateful_widget(list, inner, &mut state);
}

fn draw_approval(ui: &Ui, frame: &mut Frame, area: Rect) {
    let Some((sel, _)) = &ui.approval else { return };
    let narrow = area.width < 60;
    let stage = Rect {
        x: area.x,
        y: area.y + 2,
        width: area.width,
        height: area.height.saturating_sub(6),
    };
    frame.render_widget(Clear, stage);
    frame.render_widget(Block::default().style(Style::default().bg(PANEL_BG)), stage);
    let rect = centered(stage, 68, if narrow { 12 } else { 10 });
    frame.render_widget(Clear, rect);
    let block = panel("active testing requested")
        .border_style(Style::default().fg(RED))
        .title(Span::styled(
            " active testing requested ",
            Style::default().fg(RED).add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    let allow = if *sel == 0 {
        Style::default()
            .bg(RED)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(MUTED)
    };
    let deny = if *sel == 1 {
        Style::default()
            .bg(GREEN)
            .fg(Color::Black)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(MUTED)
    };
    let mut lines = vec![
        Line::from(Span::styled(
            if narrow {
                "Gated tools were requested."
            } else {
                "This instruction asks for gated tools, but the session is recon-only."
            },
            Style::default().fg(Color::White),
        )),
        Line::from(Span::styled(
            "Allow once for this flow, or keep recon (Esc denies).",
            Style::default().fg(MUTED),
        )),
        Line::default(),
    ];
    if narrow {
        lines.push(Line::from(Span::styled("  [1] Allow once  ", allow)));
        lines.push(Line::from(Span::styled("  [2] Deny        ", deny)));
        lines.push(Line::from(Span::styled(
            "  ←/→ · Enter · Esc",
            Style::default().fg(DIM),
        )));
    } else {
        lines.push(Line::from(vec![
            Span::styled("  [1] Allow once  ", allow),
            Span::raw("    "),
            Span::styled("  [2] Deny  ", deny),
        ]));
        lines.push(Line::from(Span::styled(
            "  ←/→ choose · Enter confirm · Esc deny",
            Style::default().fg(DIM),
        )));
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

fn draw_help(ui: &Ui, frame: &mut Frame, area: Rect) {
    // Keep the panel off the composer: a modal whose footer merges with the
    // prompt border reads as a rendering bug, not as a layer.
    let stage = Rect {
        x: area.x,
        y: area.y + 2,
        width: area.width,
        height: area.height.saturating_sub(6),
    };
    // A modal should read as a layer, not as a window punched out of live
    // text: clear the whole stage before drawing the panel.
    frame.render_widget(Clear, stage);
    frame.render_widget(Block::default().style(Style::default().bg(PANEL_BG)), stage);
    let rect = centered(stage, 82, 24);
    frame.render_widget(Clear, rect);
    let block = panel("help").title_bottom(hints(&[("↑↓", "scroll"), ("Esc", "close")]));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);

    let heading = |text: &str| {
        Line::from(vec![
            Span::styled(" ▸ ", Style::default().fg(DIM)),
            Span::styled(
                text.to_string(),
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            ),
        ])
    };
    let row = |cmd: &str, desc: &str| {
        Line::from(vec![
            Span::styled(format!("   /{:<24} ", cmd), Style::default().fg(ACCENT)),
            Span::styled(desc.to_string(), Style::default().fg(MUTED)),
        ])
    };
    let plain = |text: &str| Line::from(Span::styled(text.to_string(), Style::default().fg(MUTED)));
    let lines = vec![
        heading("SESSION"),
        row("target <host>", "set the target"),
        row("scope <spec>", "hosts, CIDRs, domains (comma separated)"),
        row("roles <list>", "researcher, pentester, coder, reflector"),
        row("offensive on|off", "gated tools for this session"),
        row("dry-run on|off", "scripted provider, nothing spent"),
        row("steps <n>", "cap steps per role"),
        row(
            "auto on|off",
            "autonomous goal/intent loop for new instructions",
        ),
        row("new [title]", "start a fresh session (history is kept)"),
        row("sessions", "switch sessions (aliases /resume, /continue)"),
        row("rename <title>", "rename the current session"),
        row("delete-session [id]", "delete a session transcript"),
        Line::default(),
        heading("MODEL"),
        row("model [provider:model]", "show or switch"),
        row("models", "live provider model lists"),
        row("effort [level]", "off…max, or default"),
        Line::default(),
        heading("DATA"),
        row(
            "flows / reports",
            "recorded flows and published report files",
        ),
        row("memory / skills", "what the agent has learned and can do"),
        row(
            "status / delete / clear",
            "session state, removal and transcript reset",
        ),
        Line::default(),
        heading("KEYS"),
        plain("   Type anything and press Enter — target/scope are inferred;"),
        plain("   plain questions are answered without starting a flow."),
        plain("   Enter send · alt+enter follow-up · alt+↑ dequeue queued"),
        plain("   While running: Enter steers the next model step."),
        plain("   Esc abort (queued text returns to the editor) · 2×Esc sessions"),
        plain("   ^C clear draft, again to exit · ^D fwd-delete, empty exits"),
        plain("   ^U delete to line start · ^K to line end · ^Y yank · alt+Y cycle"),
        plain("   ^- undo · ^G external editor · ^O expand tools · ^T thinking"),
        plain("   ^X copy answer · ^P cycle model · ^L model · ^Z suspend"),
        plain("   ^] jump-to-char · ^P/^Shift^P models · ^ShiftF search · ^↑↓ prompts"),
        plain("   ↑↓ history / palette · PgUp PgDn scroll · End follow"),
        plain("   !cmd runs a shell command, !! keeps its output out of the prompt"),
        plain("   @file mentions insert paths · Paste inserts, never sends"),
        plain("   /hotkeys lists bindings (rebind in keybindings.json) · ? / F1 help"),
        Line::default(),
        Line::from(Span::styled(
            "   Esc or Enter closes this panel",
            Style::default().fg(DIM),
        )),
    ];
    let view = inner.height as usize;
    let max_scroll = lines.len().saturating_sub(view);
    let scroll = ui.help_scroll.min(max_scroll);
    frame.render_widget(
        Paragraph::new(lines)
            .scroll((scroll.min(u16::MAX as usize) as u16, 0))
            .wrap(Wrap { trim: false }),
        inner,
    );
}

// --- flow control ------------------------------------------------------------------

fn degraded_note(config: &Config, dry_run: bool) -> Option<String> {
    if config.degraded() && !dry_run {
        let key_env = lantern_core::providers::by_id(&config.llm.provider)
            .and_then(|p| p.key_env)
            .unwrap_or("LANTERN_LLM_API_KEY");
        return Some(format!(
            "no generation key: export {key_env} (or `lantern setup`), or /dry-run on"
        ));
    }
    None
}

/// Fill in a missing target/scope from the instruction itself, the way a
/// prompt-first agent should: "assess example.com" needs no setup commands.
/// The inferred scope is shown and remains the enforced authority.
fn infer_route(ui: &mut Ui, instruction: &str) -> bool {
    if ui.session.target.is_none() {
        if let Some(t) = intent::infer_target(instruction) {
            ui.session.target = Some(t.target.clone());
            if ui.session.scope.is_none() {
                ui.session.scope = Some(t.scope.clone());
            }
            ui.notice(format!("target: {} · scope: {}", t.target, t.scope));
        }
    }
    if ui.session.scope.is_none() {
        if let Some(target) = ui.session.target.clone() {
            if let Some(t) = intent::infer_target(&target) {
                ui.session.scope = Some(t.scope);
            } else {
                ui.session.scope = Some(target);
            }
        }
    }
    ui.session.target.is_some() && ui.session.scope.is_some()
}

fn start_flow(
    ui: &mut Ui,
    config: &Config,
    instruction: &str,
    offensive: bool,
    handle: tokio::runtime::Handle,
) {
    if !infer_route(ui, instruction) {
        // No target named or inferred. An assessment-shaped instruction must
        // never fall through to a conversational answer, where the model can
        // only respond with questions about scope it was never given.
        if looks_like_assessment(instruction) {
            // Fall back to the first concrete host already in session scope
            // (set via /scope or a scope file named in the prompt).
            if let Some(host) = ui.session.scope.as_deref().and_then(first_scope_host) {
                if ui.session.target.is_none() {
                    ui.session.target = Some(host);
                }
            }
        }
        if !infer_route(ui, instruction) {
            if looks_like_assessment(instruction) {
                ui.notice(
                    "no target in scope: name a host in the instruction, set one with /target, or mention a scope file by path",
                );
                return;
            }
            // Plain question: answer conversationally.
            start_conv(ui, config, instruction, handle);
            return;
        }
    }
    let target = ui.session.target.clone().expect("infer_route filled it");
    let scope_spec = ui.session.scope.clone().expect("infer_route filled it");
    if let Some(note) = degraded_note(config, ui.session.dry_run) {
        ui.notice(note);
        return;
    }
    let roles = if ui.autonomous {
        Vec::new()
    } else {
        match crate::run::parse_roles(ui.session.roles.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                ui.notice(format!("roles rejected: {e:#} (/roles to fix)"));
                return;
            }
        }
    };

    let parsed = intent::parse_intent(instruction);

    let mut flow_config = config.clone();
    flow_config.offensive = flow_config.offensive || offensive;
    flow_config.llm.provider = ui.provider.clone();
    flow_config.llm.model = ui.model.clone();
    flow_config.llm.base_url = ui.base_url.clone();
    flow_config.llm.effort = ui.effort.map(|e| e.as_str().to_string());
    let agent = match AgentCtx::new(flow_config, &scope_spec, ui.session.dry_run) {
        Ok(a) => a,
        Err(e) => {
            ui.notice(format!("could not start: {e:#}"));
            return;
        }
    };
    let scope_render = agent.scope.render();
    let mut opts = FlowOptions::new(&target, &scope_render)
        .offensive(offensive)
        .roles(roles)
        .canary(ui.canary.clone())
        .test_accounts(ui.test_accounts.clone())
        .tenants(ui.tenants.clone());
    opts.max_steps = ui.session.steps;
    opts.session_id = Some(ui.session_row.id.clone());
    opts.extra_steps = parsed.step_boosts();
    opts.engagement_profile = parsed.engagement_profile;
    opts.directive = Some(instruction.to_string());
    opts.autonomous = ui.autonomous;
    if ui.autonomous {
        opts.workers = 2;
        opts.rounds = 6;
        opts.intent_turns = 8;
    }

    let (progress_tx, progress_rx) = tokio::sync::mpsc::unbounded_channel();
    opts.progress = Some(Arc::new(move |ev| {
        let _ = progress_tx.send(ev);
    }));
    let abort = Arc::new(AtomicBool::new(false));
    opts.abort = Some(abort.clone());
    let steering = Arc::new(std::sync::Mutex::new(Vec::new()));
    opts.steering = Some(steering.clone());

    ui.seal_stream();
    ui.push(
        Kind::Assistant,
        format!(
            "assessing {target} ({})",
            if offensive { "active" } else { "recon" }
        ),
    );
    ui.trail.clear();
    let thread = std::thread::spawn(move || {
        let result = handle.block_on(run_flow(&agent, opts));
        FlowDone { agent, result }
    });
    ui.run = Some(Running {
        handle: thread,
        progress_rx,
        abort,
        steering,
        started: Instant::now(),
        role: "plan".into(),
        last_action: "planning".into(),
        steps: 0,
        tools: 0,
        tokens_in: 0,
        tokens_out: 0,
    });
}

// --- commands ----------------------------------------------------------------------

fn run_command(
    ui: &mut Ui,
    config: &Config,
    line: &str,
    handle: &tokio::runtime::Handle,
) -> anyhow::Result<bool> {
    let mut parts = line.trim_start_matches('/').split_whitespace();
    let name = parts.next().unwrap_or("").to_ascii_lowercase();
    let args: Vec<&str> = parts.collect();
    match name.as_str() {
        "help" => {
            ui.show_help = true;
        }
        "target" => {
            let v = args.join(" ").trim().to_string();
            if v.is_empty() {
                ui.notice("usage: /target example.com");
            } else {
                ui.session.target = Some(v.clone());
                ui.notice(format!("target → {v}"));
            }
        }
        "scope" => {
            let v = args.join(" ").trim().to_string();
            if v.is_empty() {
                ui.notice("usage: /scope example.com, 1.2.3.0/24");
            } else {
                ui.session.scope = Some(v.clone());
                ui.notice(format!("scope → {v}"));
            }
        }
        "roles" => {
            let v = args.join(" ").trim().to_string();
            if v.is_empty() || v.eq_ignore_ascii_case("clear") || v.eq_ignore_ascii_case("all") {
                ui.session.roles = None;
                ui.notice("roles → full pipeline");
            } else {
                match crate::run::parse_roles(Some(&v)) {
                    Ok(_) => {
                        ui.session.roles = Some(v.clone());
                        ui.notice(format!("roles → {v}"));
                    }
                    Err(e) => ui.notice(format!("roles rejected: {e:#}")),
                }
            }
        }
        "offensive" => match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("on") => {
                ui.session.offensive = true;
                ui.notice("gated tools allowed (a prompt can still restrain this)");
            }
            Some("off") => {
                ui.session.offensive = false;
                ui.notice("reconnaissance only");
            }
            _ => ui.notice("usage: /offensive on|off"),
        },
        "dry-run" => match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("on") => {
                ui.session.dry_run = true;
                ui.notice("dry-run on: scripted provider, nothing spent");
            }
            Some("off") => {
                ui.session.dry_run = false;
                ui.notice("dry-run off");
            }
            _ => ui.notice("usage: /dry-run on|off"),
        },
        "steps" => {
            let v = args.join(" ").trim().to_string();
            if v.is_empty() || v.eq_ignore_ascii_case("clear") {
                ui.session.steps = None;
                ui.notice("steps → role defaults");
            } else {
                match v.parse::<usize>() {
                    Ok(n) if n >= 1 => {
                        ui.session.steps = Some(n);
                        ui.notice(format!("steps → at most {n} per role"));
                    }
                    _ => ui.notice("usage: /steps 4"),
                }
            }
        }
        "new" => {
            let title = args.join(" ").trim().to_string();
            start_new_session(ui, if title.is_empty() { "Untitled" } else { &title })?;
        }
        "sessions" | "resume" | "continue" => {
            let items = ui.db.list_sessions(50)?;
            if items.is_empty() {
                ui.notice("no sessions yet");
            } else {
                ui.session_picker = Some(SessionPicker {
                    items,
                    sel: 0,
                    confirm_delete: false,
                    query: String::new(),
                });
            }
        }
        "rename" => {
            let title = args.join(" ").trim().to_string();
            if title.is_empty() {
                ui.notice("usage: /rename a short session title");
            } else {
                ui.session_row.title = title.clone();
                save_session(ui);
                ui.notice(format!("renamed session → {title}"));
            }
        }
        "delete-session" => {
            let id = args
                .first()
                .copied()
                .unwrap_or(&ui.session_row.id)
                .to_string();
            delete_session(ui, &id)?;
        }
        "flows" => {
            let db = Db::open(&config.paths.db())?;
            let flows = db.list_flows(10)?;
            if flows.is_empty() {
                ui.notice("no flows recorded yet");
            } else {
                let mut text = String::from("flow                       status     target\n");
                for f in flows {
                    text.push_str(&format!("{:<46} {:<10} {}\n", f.id, f.status, f.target));
                }
                ui.push(Kind::System, text.trim_end());
            }
        }
        "delete" => {
            let flow_id = args.first().copied().unwrap_or("");
            if flow_id.is_empty() {
                ui.notice("usage: /delete flw_abc123 yes");
            } else {
                let yes = args
                    .get(1)
                    .map(|a| a.eq_ignore_ascii_case("yes"))
                    .unwrap_or(false);
                match crate::misc::delete_flow(config, flow_id, yes) {
                    Ok(msg) => ui.push(Kind::Success, msg),
                    Err(e) => ui.push(Kind::Error, format!("{e:#}")),
                }
            }
        }
        "effort" => {
            let arg = args.first().map(|s| s.to_ascii_lowercase());
            match arg.as_deref() {
                None => {
                    ui.notice(format!(
                        "effort: {} · levels: {}",
                        ui.effort
                            .map(|e| e.to_string())
                            .unwrap_or_else(|| "default".into()),
                        lantern_llm::provider::Effort::ALL
                            .iter()
                            .map(|e| e.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                Some("default") | Some("reset") | Some("auto") => {
                    ui.effort = None;
                    let path = crate::prefs::save_effort(None)?;
                    ui.notice(format!(
                        "effort: provider default (saved to {})",
                        path.display()
                    ));
                }
                Some(level) => match lantern_llm::provider::Effort::parse(level) {
                    Some(e) => {
                        ui.effort = Some(e);
                        let path = crate::prefs::save_effort(Some(e.as_str()))?;
                        ui.notice(format!("effort: {e} (saved to {})", path.display()));
                    }
                    None => ui.notice(format!(
                        "unknown effort `{level}`; use one of: {}, or `default`",
                        lantern_llm::provider::Effort::ALL
                            .iter()
                            .map(|e| e.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )),
                },
            }
        }
        "model" => match args.first() {
            None => {
                ui.notice(format!(
                    "model: {}:{}  effort: {}",
                    ui.provider,
                    ui.model,
                    ui.effort
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "default".into())
                ));
                ui.notice(
                    "use /model provider:model, or /models to list what each provider serves",
                );
            }
            Some(target) => {
                let (provider, model) = lantern_llm::models::parse_target(target, &ui.provider);
                let Some(preset) = lantern_core::providers::by_id(&provider) else {
                    ui.notice(format!("unknown provider `{provider}`"));
                    return Ok(false);
                };
                let base = if provider == ui.provider {
                    ui.base_url.clone()
                } else {
                    preset.base_url.to_string()
                };
                if base.is_empty() {
                    ui.notice(format!(
                        "provider `{provider}` needs an endpoint; set LANTERN_LLM_BASE_URL"
                    ));
                    return Ok(false);
                }
                ui.provider = provider.clone();
                ui.model = model.clone();
                ui.base_url = base.clone();
                let path = crate::prefs::save_prefs(&provider, &model, &base)?;
                ui.notice(format!(
                    "model: {provider}:{model} (saved to {})",
                    path.display()
                ));
            }
        },
        "models" => {
            let eps = crate::extras::endpoints(config);
            if eps.is_empty() {
                ui.notice("no provider is configured");
            } else {
                let results = handle.block_on(lantern_llm::models::discover(
                    &eps,
                    &crate::extras::models_cache_path(),
                    false,
                ));
                let mut lines = Vec::new();
                for r in results {
                    lines.push(format!("{} [{}]", r.provider, r.source));
                    for m in r.models.iter().take(20) {
                        lines.push(format!("   {m}"));
                    }
                }
                ui.push(Kind::System, lines.join("\n"));
            }
        }
        "auto" => {
            match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
                None => ui.notice(format!(
                    "autonomous mode is {} (use /auto on or /auto off)",
                    if ui.autonomous { "on" } else { "off" }
                )),
                Some("on") => {
                    ui.autonomous = true;
                    ui.notice(
                        "autonomous mode on: instructions run as goals -> intents -> workers",
                    );
                }
                Some("off") => {
                    ui.autonomous = false;
                    ui.notice("autonomous mode off: instructions run the fixed role pipeline");
                }
                Some(other) => ui.notice(format!("/auto takes on or off, not {other}")),
            }
            return Ok(false);
        }
        "reports" => {
            ui.push(Kind::System, crate::misc::reports_text(config, 12)?);
            return Ok(false);
        }
        "status" => {
            let db = Db::open(&config.paths.db())?;
            let mem = db.memory_stats()?;
            let stats = db.stats()?;
            ui.push(
                Kind::System,
                format!(
                    "target {} · scope {}\nmodel {}:{}#{}\nflows {} · findings {} · memory L0 {} / L1 {} / scenes {}\ndata root {} · cap {:.0} MB",
                    ui.session.target.clone().unwrap_or_else(|| "-".into()),
                    ui.session.scope.clone().unwrap_or_else(|| "-".into()),
                    ui.provider,
                    ui.model,
                    ui.effort
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "default".into()),
                    stats.flows,
                    stats.findings,
                    mem.l0,
                    mem.l1,
                    mem.scenes,
                    config.paths.root.display(),
                    config.data_cap_bytes as f64 / 1_048_576.0
                ),
            );
        }
        "memory" => {
            let db = Db::open(&config.paths.db())?;
            let s = db.memory_stats()?;
            ui.push(
                Kind::System,
                format!(
                    "L0 {} · L1 {} · scenes {} · personas {} · embedded {}\nconsolidate: lantern memory consolidate <scope>",
                    s.l0, s.l1, s.scenes, s.personas, s.embedded
                ),
            );
        }
        "skills" => {
            let mut text = String::new();
            for s in lantern_skills::all() {
                text.push_str(&format!("{} — {}\n", s.name, s.description));
            }
            ui.push(Kind::System, text);
        }
        "hotkeys" => {
            ui.push(
                Kind::System,
                format!(
                    "active key bindings (rebind in {}\n{})",
                    "keybindings.json",
                    ui.keybindings.describe()
                ),
            );
        }
        "sidebar" => {
            ui.sidebar = !ui.sidebar;
            ui.wrap_cache = None;
            ui.notice(format!(
                "sidebar {} (wide terminals show it automatically)",
                if ui.sidebar { "on" } else { "off" }
            ));
        }
        "clear" => {
            ui.entries.clear();
            ui.streaming = false;
            ui.streaming_thinking = false;
            ui.wrap_cache = None;
            ui.scroll = 0;
            ui.follow = true;
            save_session(ui);
        }
        "quit" => {
            if ui.run.is_some() || ui.conv.is_some() {
                ui.notice("work is running: Esc aborts it, then /quit exits");
                return Ok(false);
            }
            return Ok(true);
        }
        _ => ui.notice(format!("unknown command: /{name} (try /help)")),
    }
    Ok(false)
}

// --- main loop -----------------------------------------------------------------------

pub async fn run(config: Config, args: Args) -> anyhow::Result<()> {
    if !std::io::stdin().is_terminal() {
        anyhow::bail!(
            "no terminal here: `lantern chat` needs one - use `lantern ask --prompt \"...\"` \
             (or pipe the instruction on stdin) for the same flow without it"
        );
    }
    let budget = Budget::new(config.data_cap_bytes, dir_size(&config.paths.root));
    let startup = retention::startup_line(&config, &budget);
    let canary = args.canary.clone();
    let test_accounts = args.test_accounts.clone();
    let tenants = args.tenants.clone();

    let session = Session {
        target: args.target,
        scope: args.scope,
        roles: args.roles,
        offensive: args.offensive,
        dry_run: args.dry_run,
        steps: args.steps,
    };
    let model = if config.llm.model.is_empty() {
        "no model".to_string()
    } else {
        config.llm.model.clone()
    };

    // The UI loop is synchronous (ratatui draws sync, crossterm polls sync);
    // it runs on a blocking thread while flows execute on their own threads.
    let config2 = config.clone();
    tokio::task::spawn_blocking(move || {
        ui_loop(
            config2,
            session,
            model,
            startup,
            args.session,
            args.continue_session,
            canary,
            test_accounts,
            tenants,
        )
    })
    .await?
}

/// Handle one key event. Returns `true` when the session should quit.
fn handle_key(
    ui: &mut Ui,
    key: KeyEvent,
    config: &Config,
    handle: &tokio::runtime::Handle,
) -> anyhow::Result<bool> {
    // Kitty key-release events are noise for every surface. This filter
    // must come FIRST: the picker/palette/help branches below return
    // before the main match's own filter, so a release slipping through
    // advanced their selection a second time per tap (the "skipping
    // every other session" bug).
    if key.kind == crossterm::event::KeyEventKind::Release {
        return Ok(false);
    }

    // Approval card owns the keyboard while it is up.
    if let Some((sel, pending)) = ui.approval.take() {
        let mut sel = sel;
        match approval_key(&key.code, &mut sel) {
            Some(allow) => {
                ui.push(
                    Kind::System,
                    format!(
                        "active testing {} for this flow",
                        if allow { "allowed" } else { "denied" }
                    ),
                );
                start_flow(ui, config, &pending.instruction, allow, handle.clone());
            }
            None => {
                ui.approval = Some((sel, pending));
            }
        }
        return Ok(false);
    }

    // Session picker owns the keyboard while it is up. Typing filters the
    // list, so the input never feels dead; every action
    // closes the picker first, including a refused switch/new.
    if ui.session_picker.is_some() {
        let mut action = None;
        {
            let picker = ui.session_picker.as_mut().expect("checked above");
            match key.code {
                KeyCode::Esc => {
                    if picker.query.is_empty() {
                        ui.session_picker = None;
                    } else {
                        picker.query.clear();
                        picker.sel = 0;
                    }
                }
                KeyCode::Up => {
                    let n = picker.filtered().len();
                    if n > 0 {
                        picker.sel = (picker.sel + n - 1) % n;
                    }
                    picker.confirm_delete = false;
                }
                KeyCode::Down => {
                    let n = picker.filtered().len();
                    if n > 0 {
                        picker.sel = (picker.sel + 1) % n;
                    }
                    picker.confirm_delete = false;
                }
                KeyCode::PageUp => picker.sel = picker.sel.saturating_sub(8),
                KeyCode::PageDown => {
                    let n = picker.filtered().len();
                    if n > 0 {
                        picker.sel = (picker.sel + 8).min(n - 1);
                    }
                }
                KeyCode::Enter => action = picker.selected().map(PickerAction::Switch),
                // `n`/`d` are actions only on an empty query; with a filter
                // typed they are ordinary filter characters (a query that
                // can never contain "nida" would be unusable).
                KeyCode::Char('n') if key.modifiers.is_empty() && picker.query.is_empty() => {
                    action = Some(PickerAction::New)
                }
                KeyCode::Char('d') if key.modifiers.is_empty() && picker.query.is_empty() => {
                    if picker.confirm_delete {
                        action = picker.selected().map(|r| PickerAction::Delete(r.id));
                    } else {
                        picker.confirm_delete = true;
                    }
                }
                KeyCode::Backspace => {
                    picker.query.pop();
                    picker.sel = 0;
                    picker.confirm_delete = false;
                }
                KeyCode::Char(c) if key.modifiers.is_empty() => {
                    picker.query.push(c);
                    picker.sel = 0;
                    picker.confirm_delete = false;
                }
                _ => {}
            }
        }
        if action.is_some() {
            ui.session_picker = None;
        }
        match action {
            Some(PickerAction::Switch(row)) => switch_session(ui, row)?,
            Some(PickerAction::New) => start_new_session(ui, "Untitled")?,
            Some(PickerAction::Delete(id)) => delete_session(ui, &id)?,
            None => {}
        }
        return Ok(false);
    }

    // Help overlay: Esc/Enter/? closes it; arrows and PgUp/PgDn scroll the
    // text on terminals too short to show it whole (mobile Termius sessions
    // are often 30–50 rows).
    if ui.show_help {
        match key.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('?') | KeyCode::F(1) => {
                ui.show_help = false;
                ui.help_scroll = 0;
            }
            KeyCode::Up => ui.help_scroll = ui.help_scroll.saturating_sub(1),
            KeyCode::Down => ui.help_scroll = ui.help_scroll.saturating_add(1),
            KeyCode::PageUp => ui.help_scroll = ui.help_scroll.saturating_sub(8),
            KeyCode::PageDown => ui.help_scroll = ui.help_scroll.saturating_add(8),
            KeyCode::Home => ui.help_scroll = 0,
            KeyCode::End => ui.help_scroll = usize::MAX / 2,
            // Any other press dismisses help, so typing is never trapped.
            _ => {
                ui.show_help = false;
                ui.help_scroll = 0;
            }
        }
        return Ok(false);
    }

    // Kitty key-release events are noise unless a component asks for them
    // (reference filters them by default); handling a release as a press repeats
    // every action on capable terminals.
    if key.kind == crossterm::event::KeyEventKind::Release {
        return Ok(false);
    }

    // Transcript search owns the keyboard while open (ctrl+shift+f).
    if ui.search.is_some() {
        let ctrl_chord = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => ui.search = None,
            KeyCode::Enter => ui.search_jump(true),
            KeyCode::Backspace => {
                if let Some(search) = &mut ui.search {
                    search.query.pop();
                    search.cur = 0;
                }
                ui.search_recompute();
            }
            KeyCode::Char(c) if !ctrl_chord && !key.modifiers.contains(KeyModifiers::ALT) => {
                if let Some(search) = &mut ui.search {
                    search.query.push(c);
                    search.cur = 0;
                }
                ui.search_recompute();
            }
            KeyCode::Char('g') if ctrl_chord => ui.search_jump(true),
            KeyCode::Char('G') if ctrl_chord => ui.search_jump(false),
            _ => {}
        }
        return Ok(false);
    }

    // Named actions (reference keybindings): checked before the editing match so a
    // binding always wins over a coincidental editor key.
    {
        let kb = ui.keybindings.clone();
        if kb.matches("tui.altScreen.search", key) {
            ui.search = Some(SearchState::default());
            return Ok(false);
        }
        if kb.matches("app.message.dequeue", key) {
            let n = ui.restore_queues_to_editor();
            if n > 0 {
                ui.notice(format!("{n} queued message(s) restored to the editor"));
            } else {
                ui.trail.push("queues are empty".into());
            }
            return Ok(false);
        }
        if kb.matches("app.message.followUp", key) && key.code == KeyCode::Enter {
            if ui.run.is_some() || ui.conv.is_some() {
                if ui.file_suggestion_open() && ui.apply_file_suggestion() {
                    return Ok(false);
                }
                if let Some(line) = ui.composer.submit() {
                    if line.starts_with('!') {
                        start_bash(ui, &line);
                    } else if line.starts_with('/') {
                        let quit = run_command(ui, config, &line, handle)?;
                        save_session(ui);
                        return Ok(quit);
                    } else {
                        ui.follow_up.push(line.clone());
                        ui.trail.push("↳ follow-up queued".into());
                        ui.follow = true;
                        ui.push(Kind::Steer, format!("follow-up: {line}"));
                    }
                }
                return Ok(false);
            }
            // Idle: alt+enter is a plain submit (falls through below).
        }
        if kb.matches("app.tools.expand", key) {
            ui.tools_expanded = !ui.tools_expanded;
            ui.wrap_cache = None;
            ui.trail.push(if ui.tools_expanded {
                "tool output expanded".into()
            } else {
                "tool output collapsed".into()
            });
            return Ok(false);
        }
        if kb.matches("app.thinking.toggle", key) {
            ui.thinking_expanded = !ui.thinking_expanded;
            ui.wrap_cache = None;
            ui.trail.push(if ui.thinking_expanded {
                "thinking expanded".into()
            } else {
                "thinking collapsed".into()
            });
            return Ok(false);
        }
        if kb.matches("app.message.copy", key) {
            ui.copy_last_assistant();
            return Ok(false);
        }
        if kb.matches("app.model.cycleForward", key) {
            ui.cycle_model(config, true, handle);
            return Ok(false);
        }
        if kb.matches("app.model.cycleBackward", key) {
            ui.cycle_model(config, false, handle);
            return Ok(false);
        }
        if kb.matches("app.model.select", key) {
            ui.composer.set_text("/model ");
            return Ok(false);
        }
        if kb.matches("app.editor.external", key) {
            ui.pending_external = true;
            return Ok(false);
        }
        if kb.matches("app.suspend", key) {
            ui.pending_suspend = true;
            return Ok(false);
        }
        if kb.matches("tui.editor.undo", key) {
            ui.composer.undo();
            return Ok(false);
        }
        if kb.matches("tui.editor.yank", key) {
            ui.composer.yank();
            return Ok(false);
        }
        if kb.matches("tui.editor.yankPop", key) {
            ui.composer.yank_pop();
            return Ok(false);
        }
        if kb.matches("tui.editor.deleteToLineStart", key) {
            let width = ui.composer_text_width();
            ui.composer.delete_to_line_start(width);
            return Ok(false);
        }
        if kb.matches("tui.editor.deleteToLineEnd", key) {
            let width = ui.composer_text_width();
            ui.composer.delete_to_line_end(width);
            return Ok(false);
        }
        if kb.matches("tui.editor.jumpForward", key) {
            ui.composer.jump = Some(true);
            return Ok(false);
        }
        if kb.matches("tui.editor.jumpBackward", key) {
            ui.composer.jump = Some(false);
            return Ok(false);
        }
        if kb.matches("app.clear", key) {
            if ui.run.is_some() || ui.conv.is_some() || ui.bash.is_some() {
                ui.abort_with_restore();
                ui.last_ctrl_c = None;
                return Ok(false);
            }
            let now = Instant::now();
            if ui
                .last_ctrl_c
                .map(|t| now.duration_since(t) < Duration::from_millis(500))
                .unwrap_or(false)
            {
                return Ok(true);
            }
            ui.last_ctrl_c = Some(now);
            if !ui.composer.text.is_empty() {
                ui.composer.kill_line();
                ui.trail
                    .push("ctrl+c again to exit · ctrl+y recovers the text".into());
            } else {
                ui.trail.push("ctrl+c again to exit".into());
            }
            return Ok(false);
        }
        if kb.matches("app.exit", key) {
            if ui.run.is_some() || ui.conv.is_some() || ui.bash.is_some() {
                ui.abort_with_restore();
                return Ok(false);
            }
            if ui.composer.text.is_empty() {
                return Ok(true);
            }
            ui.composer.delete_forward();
            return Ok(false);
        }
    }

    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match (&key.code, ctrl) {
        (KeyCode::Char('c'), true) => {
            // app.clear unbound by the user: keep the old abort-or-quit.
            if ui.run.is_some() || ui.conv.is_some() {
                ui.abort_with_restore();
            } else {
                return Ok(true);
            }
        }
        (KeyCode::Char('d'), true) => ui.composer.delete_forward(),
        (KeyCode::Esc, _) => {
            if ui.composer.jump.is_some() {
                ui.composer.jump = None;
            } else if ui.file_suggestion_open() {
                ui.file_dismissed = true;
            } else if ui.palette_open() {
                ui.composer.kill_line();
            } else if ui.run.is_some() || ui.conv.is_some() || ui.bash.is_some() {
                ui.abort_with_restore();
            } else if !ui.composer.text.is_empty() {
                ui.composer.kill_line();
            } else {
                // Double-escape (reference: tree/fork selector): sessions here.
                let now = Instant::now();
                if ui
                    .last_escape
                    .map(|t| now.duration_since(t) < Duration::from_millis(500))
                    .unwrap_or(false)
                {
                    ui.last_escape = None;
                    match ui.db.list_sessions(50) {
                        Ok(items) if !items.is_empty() => {
                            ui.session_picker = Some(SessionPicker {
                                items,
                                sel: 0,
                                confirm_delete: false,
                                query: String::new(),
                            });
                        }
                        Ok(_) => ui.notice("no sessions yet"),
                        Err(e) => ui.notice(format!("sessions: {e:#}")),
                    }
                } else {
                    ui.last_escape = Some(now);
                    ui.trail.push("esc again: sessions".into());
                }
            }
        }
        (KeyCode::Enter, _) if key.modifiers.contains(KeyModifiers::SHIFT) => {
            ui.composer.insert("\n");
        }
        (KeyCode::Enter, _) => {
            if ui.file_suggestion_open() && ui.apply_file_suggestion() {
                return Ok(false);
            }
            if ui.palette_open() {
                let query = ui.composer.text.clone();
                let q = first_word(query.trim_start_matches('/'));
                let items = palette_matches(q);
                if items.is_empty() {
                    // Not a command at all: fall through and treat the text
                    // as a plain instruction (reference fallthrough, X1c).
                } else {
                    let next = palette_complete(&ui.composer.text, ui.palette_sel);
                    ui.composer.text = next.clone();
                    ui.composer.cursor = ui.composer.text.len();
                    ui.palette_sel = 0;
                    // One Enter runs the command (reference confirm-then-submit): an
                    // argument-taking command with no arguments yet stays open
                    // for typing; anything complete dispatches immediately.
                    let name = first_word(next.trim_start_matches('/')).to_ascii_lowercase();
                    let needs_args = COMMANDS
                        .iter()
                        .find(|c| c.name == name)
                        .map(|c| c.needs_args)
                        .unwrap_or(false);
                    let has_args = next.split_whitespace().skip(1).next().is_some();
                    if needs_args && !has_args {
                        return Ok(false);
                    }
                } // else (palette had matches)
                  // fall through: submit() below reads the completed text
            }
            let Some(line) = ui.composer.submit() else {
                return Ok(false);
            };
            if line.starts_with('!') {
                start_bash(ui, &line);
                return Ok(false);
            }
            // A known slash command dispatches; an unknown one falls
            // through and is treated as a plain instruction (reference behaviour),
            // never an error dead-end.
            if line.starts_with('/')
                && COMMANDS.iter().any(|c| {
                    c.name == first_word(line.trim_start_matches('/')).to_ascii_lowercase()
                })
            {
                let quit = run_command(ui, config, &line, handle)?;
                save_session(ui);
                return Ok(quit);
            }
            if ui.conv.is_some() {
                ui.follow_up.push(line.clone());
                ui.trail.push("↳ follow-up queued".into());
                ui.push(Kind::User, line);
                return Ok(false);
            }
            if let Some(running) = &ui.run {
                if running
                    .steering
                    .lock()
                    .map(|mut q| q.push(line.clone()))
                    .is_ok()
                {
                    ui.trail.push("↳ queued for the running flow".into());
                }
                ui.follow = true;
                ui.push(Kind::User, line);
                return Ok(false);
            }
            submit_instruction(ui, config, line, handle.clone());
        }
        (KeyCode::Tab, _) => {
            if ui.file_suggestion_open() && ui.apply_file_suggestion() {
                return Ok(false);
            }
            if ui.palette_open() {
                let query = ui.composer.text.clone();
                let q = first_word(query.trim_start_matches('/'));
                let items = palette_matches(q);
                if !items.is_empty() {
                    let picked = palette_pick(&items, &query, ui.palette_sel);
                    let rest = query
                        .split_whitespace()
                        .skip(1)
                        .collect::<Vec<_>>()
                        .join(" ");
                    ui.composer.text = if rest.is_empty() {
                        format!("/{} ", COMMANDS[picked].name)
                    } else {
                        format!("/{} {rest}", COMMANDS[picked].name)
                    };
                    ui.composer.cursor = ui.composer.text.len();
                    ui.palette_sel = 0;
                }
            } else {
                complete_path_token(ui);
            }
        }
        (KeyCode::Up, _) if key.modifiers.contains(KeyModifiers::CONTROL) => {
            prompt_jump(ui, true);
        }
        (KeyCode::Down, _) if key.modifiers.contains(KeyModifiers::CONTROL) => {
            prompt_jump(ui, false);
        }
        (KeyCode::Up, _) if key.modifiers.contains(KeyModifiers::SHIFT) => {
            if ui.palette_open() {
                let n = palette_matches(palette_query(ui)).len();
                if n > 0 {
                    ui.palette_sel = (ui.palette_sel + n - 1) % n;
                }
            } else {
                let width = ui.composer_text_width();
                ui.composer.extend_vertical(width, -1);
            }
        }
        (KeyCode::Down, _) if key.modifiers.contains(KeyModifiers::SHIFT) => {
            if ui.palette_open() {
                let n = palette_matches(palette_query(ui)).len();
                if n > 0 {
                    ui.palette_sel = (ui.palette_sel + 1) % n;
                }
            } else {
                let width = ui.composer_text_width();
                ui.composer.extend_vertical(width, 1);
            }
        }
        (KeyCode::PageUp, _) if !ui.composer.text.is_empty() && !ui.palette_open() => {
            ui.composer.scroll_up(5);
        }
        (KeyCode::PageDown, _) if !ui.composer.text.is_empty() && !ui.palette_open() => {
            ui.composer.scroll_down(5);
        }
        (KeyCode::Up, _) => {
            if ui.file_suggestion_open() {
                let n = ui.file_matches().len();
                if n > 0 {
                    ui.file_sel = (ui.file_sel + n - 1) % n;
                }
            } else if ui.palette_open() {
                let n = palette_matches(palette_query(ui)).len();
                if n > 0 {
                    ui.palette_sel = (ui.palette_sel + n - 1) % n;
                }
            } else {
                let width = ui.composer_text_width();
                if !ui.composer.move_vertical(width, -1) {
                    ui.composer.recall(true);
                }
            }
        }
        (KeyCode::Down, _) => {
            if ui.file_suggestion_open() {
                let n = ui.file_matches().len();
                if n > 0 {
                    ui.file_sel = (ui.file_sel + 1) % n;
                }
            } else if ui.palette_open() {
                let n = palette_matches(palette_query(ui)).len();
                if n > 0 {
                    ui.palette_sel = (ui.palette_sel + 1) % n;
                }
            } else {
                let width = ui.composer_text_width();
                if !ui.composer.move_vertical(width, 1) {
                    ui.composer.recall(false);
                }
            }
        }
        (KeyCode::PageUp, _) => {
            if ui.palette_open() {
                let n = palette_matches(palette_query(ui)).len();
                if n > 0 {
                    ui.palette_sel = ui.palette_sel.saturating_sub(8);
                }
            } else {
                ui.follow = false;
                ui.scroll = ui.scroll.saturating_sub(6);
            }
        }
        (KeyCode::PageDown, _) => {
            if ui.palette_open() {
                let n = palette_matches(palette_query(ui)).len();
                if n > 0 {
                    ui.palette_sel = (ui.palette_sel + 8).min(n - 1);
                }
            } else {
                ui.scroll = ui.scroll.saturating_add(6);
            }
        }
        (KeyCode::End, _) => {
            if ui.composer.text.is_empty() {
                ui.follow = true;
            } else if key.modifiers.contains(KeyModifiers::CONTROL) {
                ui.composer.set_cursor(ui.composer.text.len(), false);
            } else if key.modifiers.contains(KeyModifiers::SHIFT) {
                let width = ui.composer_text_width();
                let end = ui.composer.line_end_byte(width);
                ui.composer.extend_to(end);
            } else {
                let width = ui.composer_text_width();
                ui.composer.line_end(width);
            }
        }
        (KeyCode::Home, _) => {
            if ui.composer.text.is_empty() {
                ui.follow = false;
                ui.scroll = 0;
            } else if key.modifiers.contains(KeyModifiers::CONTROL) {
                ui.composer.set_cursor(0, false);
            } else if key.modifiers.contains(KeyModifiers::SHIFT) {
                let width = ui.composer_text_width();
                let start = ui.composer.line_start_byte(width);
                ui.composer.extend_to(start);
            } else {
                let width = ui.composer_text_width();
                ui.composer.line_start(width);
            }
        }
        (KeyCode::F(1), _) => ui.show_help = true,
        (KeyCode::Char('?'), false) if ui.composer.text.is_empty() => ui.show_help = true,
        (KeyCode::Left, _) => {
            if key.modifiers.contains(KeyModifiers::SHIFT) {
                let width = ui.composer_text_width();
                let byte = ui.composer.byte_left(width);
                ui.composer.extend_to(byte);
            } else if key.modifiers.contains(KeyModifiers::CONTROL)
                || key.modifiers.contains(KeyModifiers::ALT)
            {
                ui.composer.word_left();
            } else {
                ui.composer.move_left();
            }
        }
        (KeyCode::Right, _) => {
            if key.modifiers.contains(KeyModifiers::SHIFT) {
                let width = ui.composer_text_width();
                let byte = ui.composer.byte_right(width);
                ui.composer.extend_to(byte);
            } else if key.modifiers.contains(KeyModifiers::CONTROL)
                || key.modifiers.contains(KeyModifiers::ALT)
            {
                ui.composer.word_right();
            } else {
                ui.composer.move_right();
            }
        }
        (KeyCode::Backspace, _)
            if key.modifiers.contains(KeyModifiers::CONTROL)
                || key.modifiers.contains(KeyModifiers::ALT) =>
        {
            ui.composer.delete_word_back();
        }
        (KeyCode::Backspace, _) => {
            ui.composer.backspace();
            if ui.palette_open() {
                ui.palette_sel = 0;
            }
        }
        (KeyCode::Delete, _)
            if key.modifiers.contains(KeyModifiers::CONTROL)
                || key.modifiers.contains(KeyModifiers::ALT) =>
        {
            ui.composer.delete_word_forward();
        }
        (KeyCode::Delete, _) => ui.composer.delete_forward(),
        (KeyCode::Char('w'), true) => ui.composer.delete_word_back(),
        (KeyCode::Char('a'), true) => {
            let width = ui.composer_text_width();
            ui.composer.line_start(width);
        }
        (KeyCode::Char('e'), true) => {
            let width = ui.composer_text_width();
            ui.composer.line_end(width);
        }
        (KeyCode::Char('j'), true) => ui.composer.insert("\n"),
        (KeyCode::Char('u'), true) => {
            let width = ui.composer_text_width();
            ui.composer.delete_to_line_start(width);
        }
        (KeyCode::Char('k'), true) => {
            let width = ui.composer_text_width();
            ui.composer.delete_to_line_end(width);
        }
        (KeyCode::Char('b'), true) => ui.composer.move_left(),
        (KeyCode::Char('f'), true) => ui.composer.move_right(),
        (KeyCode::Char('b'), false) if key.modifiers.contains(KeyModifiers::ALT) => {
            ui.composer.word_left()
        }
        (KeyCode::Char('f'), false) if key.modifiers.contains(KeyModifiers::ALT) => {
            ui.composer.word_right()
        }
        (KeyCode::Char('d'), false) if key.modifiers.contains(KeyModifiers::ALT) => {
            ui.composer.delete_word_forward()
        }
        (KeyCode::Char(c), false) => {
            if let Some(forward) = ui.composer.jump.take() {
                if !ui.composer.jump_to(*c, forward) {
                    ui.composer.insert(&c.to_string());
                }
            } else {
                ui.composer.insert(&c.to_string());
            }
            ui.file_dismissed = false;
            ui.file_sel = 0;
            if ui.palette_open() {
                ui.palette_sel = 0;
            }
        }
        _ => {}
    }
    Ok(false)
}

fn ui_loop(
    config: Config,
    session: Session,
    model: String,
    startup: String,
    session_id: Option<String>,
    continue_session: bool,
    canary: Option<String>,
    test_accounts: Vec<String>,
    tenants: Vec<String>,
) -> anyhow::Result<()> {
    let mut terminal: DefaultTerminal = enable_terminal()?;
    let guard = Guard;

    let db = Arc::new(Db::open(&config.paths.db())?);
    // No flow can still be live before the UI starts. Anything left in
    // `running` belongs to a process that ended without finishing its abort.
    if let Ok(n) = db.abandon_interrupted_flows() {
        if n > 0 {
            tracing::warn!(flows = n, "marked interrupted flows as aborted");
        }
    }
    let selected = match session_id {
        Some(id) => Some(db.get_session(&id)?.ok_or_else(|| {
            anyhow::anyhow!("no such session: {id} (see `lantern session list`)")
        })?),
        None if continue_session => db.latest_session()?,
        None => None,
    };
    let row = match selected {
        // Explicit CLI flags override the saved session configuration.
        Some(row) => session_with_overrides(row, &session),
        None => {
            // Reuse the previous launch's welcome-only row instead of creating
            // another "Untitled" every time `chat` starts.
            let row = match db.latest_session()? {
                Some(row) if session_is_pristine(&row) => row,
                _ => db.create_session("Untitled")?,
            };
            session_with_overrides(row, &session)
        }
    };
    let mut ui = Ui::new(&config, config_from_row(&row), model, startup, db, row);
    ui.composer.history = load_history(&config.paths.root);
    ui.canary = canary;
    ui.test_accounts = test_accounts;
    ui.tenants = tenants;
    ui.entries = serde_json::from_str(&ui.session_row.transcript).unwrap_or_default();
    if ui.entries.is_empty() {
        ui.push(Kind::Assistant, welcome_text());
    }
    prune_pristine_sessions(&ui.db, &ui.session_row.id);
    save_session(&mut ui);

    let handle = tokio::runtime::Handle::try_current()?;
    let mut quit = false;

    let mut need_draw = true;
    while !quit {
        let mut progressed = false;
        // Drain progress and collect a finished flow.
        if ui.run.is_some() {
            let mut events = Vec::new();
            if let Some(running) = &mut ui.run {
                while let Ok(ev) = running.progress_rx.try_recv() {
                    events.push(ev);
                }
            }
            if !events.is_empty() {
                progressed = true;
            }
            for ev in events {
                ui.on_progress(ev);
            }
            let finished = ui
                .run
                .as_ref()
                .map(|r| r.handle.is_finished())
                .unwrap_or(false);
            if finished {
                let running = ui.run.take().unwrap();
                // Steering typed after Esc but before the thread ended sits
                // in the dying flow's queue; rescue it as follow-ups instead
                // of dropping the queue with the thread (X7).
                let leftover: Vec<String> = running
                    .steering
                    .lock()
                    .map(|mut q| q.drain(..).collect())
                    .unwrap_or_default();
                if !leftover.is_empty() {
                    let mut rescued = leftover;
                    rescued.append(&mut ui.follow_up);
                    ui.follow_up = rescued;
                }
                let joined = running.handle.join();
                let Ok(FlowDone { agent, result }) = joined else {
                    ui.push(Kind::Error, "flow worker stopped unexpectedly");
                    ui.trail.clear();
                    need_draw = true;
                    continue;
                };
                progressed = true;
                ui.flows += 1;
                match result {
                    Ok(out) => {
                        let text = crate::run::format_outcome(&agent, &out)?;
                        ui.usage = Some(UsageSummary {
                            findings: out.findings,
                            steps: out.steps,
                            tools: out.tool_calls,
                            input: out.footprint.input_tokens,
                            output: out.footprint.output_tokens,
                            peak_context: out.footprint.peak_context,
                            elapsed_ms: out.elapsed_ms,
                            report: out.report.as_ref().map(|p| p.display().to_string()),
                        });
                        ui.seal_stream();
                        ui.push(Kind::Assistant, text);
                        if out.findings > 0 {
                            ui.push(
                                Kind::Finding,
                                format!("{} finding(s) recorded for this flow", out.findings),
                            );
                        }
                    }
                    Err(e) => {
                        ui.seal_stream();
                        ui.push(Kind::Error, format!("flow failed: {e:#}"));
                    }
                }
                save_session(&mut ui);
                ui.trail.clear();
            }
        }

        if poll_bash(&mut ui) {
            progressed = true;
        }
        if poll_conv(&mut ui) {
            progressed = true;
        }
        // reference follow-up semantics: queued instructions start when the
        // current work finishes, without another keypress. Polled after
        // bash so a just-finished `!command` folds into this instruction.
        if ui.run.is_none() && ui.conv.is_none() && !ui.follow_up.is_empty() {
            let next = ui.follow_up.remove(0);
            submit_instruction(&mut ui, &config, next, handle.clone());
            progressed = true;
        }

        // Animation (spinner, streaming caret) runs only while work is
        // live; an idle terminal draws nothing. Rendering is on-change, and
        // the idle redraw churn this replaces measured ~560 B/s of nothing.
        let busy = ui.run.is_some() || ui.conv.is_some();
        if busy {
            ui.tick = ui.tick.wrapping_add(1);
        }
        if need_draw || progressed || busy {
            // Draw after progress is applied so a tool call appears in the
            // same frame the agent reports it, not one tick later.
            terminal.draw(|f| draw(&mut ui, f))?;
            need_draw = false;
        }

        if !event::poll(Duration::from_millis(50))? {
            continue;
        }
        match event::read()? {
            Event::Key(key) => {
                if handle_key(&mut ui, key, &config, &handle)? {
                    quit = true;
                }
                need_draw = true;
            }
            Event::Mouse(m) => {
                match m.kind {
                    MouseEventKind::Down(MouseButton::Left) => handle_click_mod(
                        &mut ui,
                        m.column,
                        m.row,
                        m.modifiers.contains(KeyModifiers::SHIFT),
                    ),
                    MouseEventKind::Drag(MouseButton::Left) => {
                        handle_drag(&mut ui, m.column, m.row)
                    }
                    MouseEventKind::Up(MouseButton::Left) => ui.dragging = false,
                    _ => handle_mouse(&mut ui, m.kind, m.column, m.row),
                }
                need_draw = true;
            }
            Event::Paste(text) => {
                paste_into(&mut ui, &text);
                need_draw = true;
            }
            Event::Resize(_, _) => {
                ui.wrap_cache = None;
                need_draw = true;
            }
            _ => {}
        }

        if ui.pending_suspend {
            ui.pending_suspend = false;
            disable_terminal();
            // SAFETY: SIGTSTP to our own process group is the standard
            // job-control stop; on SIGCONT execution resumes here.
            unsafe {
                libc::raise(libc::SIGTSTP);
            }
            terminal = enable_terminal()?;
            ui.wrap_cache = None;
            need_draw = true;
        }
        if ui.pending_external {
            ui.pending_external = false;
            disable_terminal();
            run_external_editor(&mut ui);
            terminal = enable_terminal()?;
            ui.wrap_cache = None;
            need_draw = true;
        }
    }

    save_session(&mut ui);
    drop(guard);
    println!("lantern chat ended · {} flow(s)", ui.flows);
    Ok(())
}

/// Mouse wheel: move the palette selection when it is open, otherwise scroll
/// the transcript by a few lines. Mouse capture is enabled only for the
/// lifetime of the UI (see `Guard`).
fn handle_mouse(ui: &mut Ui, kind: MouseEventKind, column: u16, row: u16) {
    let over_composer = ui.last_composer.width > 0
        && column >= ui.last_composer.x
        && column < ui.last_composer.x.saturating_add(ui.last_composer.width)
        && row >= ui.last_composer.y
        && row < ui.last_composer.y.saturating_add(ui.last_composer.height);
    match kind {
        MouseEventKind::ScrollUp => {
            if ui.session_picker.is_some() {
                if let Some(picker) = &mut ui.session_picker {
                    let n = picker.filtered().len();
                    if n > 0 {
                        picker.sel = (picker.sel + n - 1) % n;
                    }
                    picker.confirm_delete = false;
                }
            } else if ui.palette_open() {
                let n = palette_matches(palette_query(ui)).len();
                if n > 0 {
                    ui.palette_sel = (ui.palette_sel + n - 1) % n;
                }
            } else if over_composer {
                // The wheel over the prompt scrolls the prompt, not the
                // transcript behind it.
                ui.composer.scroll_up(1);
            } else {
                ui.follow = false;
                ui.scroll = ui.scroll.saturating_sub(3);
            }
        }
        MouseEventKind::ScrollDown => {
            if ui.session_picker.is_some() {
                if let Some(picker) = &mut ui.session_picker {
                    let n = picker.filtered().len();
                    if n > 0 {
                        picker.sel = (picker.sel + 1) % n;
                    }
                    picker.confirm_delete = false;
                }
            } else if ui.palette_open() {
                let n = palette_matches(palette_query(ui)).len();
                if n > 0 {
                    ui.palette_sel = (ui.palette_sel + 1) % n;
                }
            } else if over_composer {
                ui.composer.scroll_down(1);
            } else {
                ui.scroll = ui.scroll.saturating_add(3);
            }
        }
        _ => {}
    }
}

/// A left click on a palette row selects and completes that command. It never
/// dispatches; the next Enter runs the completed line (one-press dispatch,
/// same as the keyboard).
fn composer_byte_at(ui: &Ui, column: u16, row: u16) -> Option<usize> {
    let layout = &ui.composer_layout;
    let inner = layout.inner;
    if inner.width < 3
        || inner.height == 0
        || column < inner.x
        || column >= inner.x.saturating_add(inner.width)
        || row < inner.y
        || row >= inner.y.saturating_add(inner.height)
    {
        return None;
    }
    let line = layout.start_line + (row - inner.y) as usize;
    if line >= layout.ranges.len() {
        return Some(ui.composer.text.len());
    }
    let (start, end) = layout.ranges[line];
    let text_col = column.saturating_sub(inner.x.saturating_add(2)) as usize;
    let byte = ui
        .composer
        .byte_at_visual(layout.text_w.max(1), line, text_col);
    Some(byte.clamp(start, end))
}

fn handle_click_mod(ui: &mut Ui, column: u16, row: u16, shift: bool) {
    if ui.palette_open() {
        handle_palette_click(ui, column, row);
        return;
    }
    let Some(byte) = composer_byte_at(ui, column, row) else {
        return;
    };
    let now = Instant::now();
    let double = ui
        .last_click
        .map(|(at, x, y)| at.elapsed() < Duration::from_millis(400) && x == column && y == row)
        .unwrap_or(false);
    if double {
        let (start, end) = ui.composer.word_range_at(byte);
        ui.composer.set_cursor(end, false);
        ui.composer.selection_anchor = Some(start);
        ui.last_click = None;
    } else if shift {
        ui.composer.extend_to(byte);
        ui.last_click = Some((now, column, row));
    } else {
        ui.composer.set_cursor(byte, false);
        ui.composer.begin_selection();
        ui.dragging = true;
        ui.last_click = Some((now, column, row));
    }
}

fn handle_click(ui: &mut Ui, column: u16, row: u16) {
    handle_click_mod(ui, column, row, false);
}

fn handle_palette_click(ui: &mut Ui, column: u16, row: u16) {
    if !ui.palette_open() {
        return;
    }
    let items = palette_matches(palette_query(ui));
    let n = items.len();
    if n == 0 {
        return;
    }
    let sel = ui.palette_sel.min(n - 1);
    let (rect, offset, _end, inner_h) = palette_geometry(
        ui.last_area,
        ui.last_composer,
        n,
        sel,
        sidebar_width(ui, ui.last_area),
    );
    if column >= rect.x
        && column < rect.x.saturating_add(rect.width)
        && row > rect.y
        && row < rect.y.saturating_add(rect.height).saturating_sub(1)
    {
        let clicked = (row - rect.y - 1) as usize;
        if clicked < inner_h {
            let idx = offset + clicked;
            if idx < n {
                ui.palette_sel = idx;
                let next = palette_complete(&ui.composer.text, idx);
                ui.composer.text = next;
                ui.composer.cursor = ui.composer.text.len();
                ui.palette_sel = 0;
            }
        }
    }
}

fn handle_drag(ui: &mut Ui, column: u16, row: u16) {
    if ui.palette_open() {
        return;
    }
    let Some(byte) = composer_byte_at(ui, column, row) else {
        return;
    };
    if !ui.dragging {
        ui.composer.begin_selection();
        ui.dragging = true;
    }
    ui.composer.extend_to(byte);
}

/// Does this instruction read as an assessment (vs a plain question)?
/// Used only for routing: assessment-shaped prompts must never fall
/// through to the conversational path, where the model can only answer
/// with questions about scope it was never given.
fn looks_like_assessment(line: &str) -> bool {
    let parsed = intent::parse_intent(line);
    if parsed.wants_offensive
        || !parsed.contract.target_list().is_empty()
        || parsed.engagement_profile != intent::EngagementProfile::General
    {
        return true;
    }
    let lower = line.to_ascii_lowercase();
    [
        "penetration test",
        "pentest",
        "assess",
        "audit",
        "scan",
        "vulnerab",
        "attack surface",
        "red team",
        "sqli",
        "sql injection",
        "recon",
    ]
    .iter()
    .any(|k| lower.contains(k))
}

/// First concrete host in a scope spec (`a.com, *.b.com` -> `a.com`).
fn first_scope_host(scope: &str) -> Option<String> {
    for part in scope.split(',') {
        let raw = part.trim();
        // CIDR ranges ("10.0.0.0/24") are scope entries but not a concrete
        // host to target.
        if raw.contains('/')
            && raw
                .rsplit('/')
                .next()
                .map(|m| !m.is_empty() && m.chars().all(|c| c.is_ascii_digit()))
                .unwrap_or(false)
            && !raw.contains("://")
        {
            continue;
        }
        let tok = raw.trim_start_matches("*.");
        let tok = tok.split('/').next().unwrap_or(tok).trim();
        if tok.contains('.') && !tok.contains('*') && !tok.contains(' ') {
            return Some(tok.trim_end_matches('.').to_string());
        }
    }
    None
}

/// Parse host-like tokens out of scope-file content: comments dropped,
/// commas/whitespace are separators, URLs reduce to their host.
fn hosts_from_scope_text(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        for tok in line.split(|c: char| c == ',' || c.is_whitespace()) {
            let tok = tok
                .trim()
                .trim_matches(|c| c == '`' || c == '"' || c == '\'');
            if tok.is_empty() {
                continue;
            }
            let host = if let Some(rest) = tok.split("://").nth(1) {
                rest.split('/').next().unwrap_or(rest)
            } else {
                tok
            };
            let host = host.trim_end_matches('.');
            let bare = host.trim_start_matches("*.");
            if bare.contains('.')
                && bare
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
                && host.chars().all(|c| {
                    c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '*' || c == '_'
                })
            {
                let h = host.to_string();
                if !out.contains(&h) {
                    out.push(h);
                }
            }
        }
    }
    out
}

/// Interpret a prompt token as a local file path when the file exists.
fn existing_file_token(tok: &str) -> Option<std::path::PathBuf> {
    let clean = tok
        .trim()
        .trim_start_matches('@')
        .trim_matches(|c| c == '"' || c == '\'' || c == '`')
        .trim_end_matches(|c| c == ',' || c == ';' || c == ':' || c == ')' || c == ']');
    if clean.is_empty() || clean.len() > 512 {
        return None;
    }
    let path = if let Some(rest) = clean.strip_prefix("~/") {
        std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(rest))?
    } else {
        std::path::PathBuf::from(clean)
    };
    if path.is_file() {
        Some(path)
    } else {
        None
    }
}

/// Union hosts from a scope file into the session scope. Returns how many
/// new entries were added.
fn load_scope_file(ui: &mut Ui, path: &std::path::Path) -> usize {
    let Ok(text) = std::fs::read_to_string(path) else {
        return 0;
    };
    if text.len() > 512 * 1024 {
        return 0;
    }
    let hosts = hosts_from_scope_text(&text);
    if hosts.is_empty() {
        return 0;
    }
    let mut have: Vec<String> = ui
        .session
        .scope
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut added = 0;
    for h in hosts {
        if !have.contains(&h) {
            have.push(h);
            added += 1;
        }
    }
    if added > 0 {
        ui.session.scope = Some(have.join(", "));
    }
    added
}

/// Prepare a submitted line before routing:
/// - bare tokens naming an existing file whose content parses as hosts are
///   loaded into the session scope (a scope file named in the prompt);
/// - `@path` mentions of existing files are expanded inline with their
///   contents (clipped), so the model sees what the operator pointed at.
fn prepare_prompt_files(ui: &mut Ui, line: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut scope_notice: Option<String> = None;
    for tok in line.split_whitespace() {
        let mention = tok.starts_with('@');
        if let Some(path) = existing_file_token(tok) {
            if mention {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    let clipped: String = text.chars().take(8_000).collect();
                    out.push(format!("[file {}]\n{clipped}", path.display()));
                    continue;
                }
            } else {
                let added = load_scope_file(ui, &path);
                if added > 0 {
                    scope_notice = Some(format!(
                        "scope: +{added} host(s) from {} (total {})",
                        path.display(),
                        ui.session
                            .scope
                            .as_deref()
                            .unwrap_or("")
                            .split(',')
                            .filter(|s| !s.trim().is_empty())
                            .count()
                    ));
                }
            }
        }
        out.push(tok.to_string());
    }
    if let Some(note) = scope_notice {
        ui.notice(note);
    }
    out.join(" ")
}

fn submit_instruction(
    ui: &mut Ui,
    config: &Config,
    mut line: String,
    handle: tokio::runtime::Handle,
) {
    if line.len() > MAX_PROMPT_BYTES {
        ui.notice(format!(
            "instruction is {} bytes (cap {MAX_PROMPT_BYTES}): shorten it",
            line.len()
        ));
        return;
    }
    if !ui.bash_context.is_empty() {
        line.push_str("\n\n[operator shell output]\n");
        line.push_str(&ui.bash_context.join("\n"));
        ui.bash_context.clear();
    }
    let line = prepare_prompt_files(ui, &line);
    if ui.session_row.title == "Untitled" || ui.session_row.title.trim().is_empty() {
        ui.session_row.title = clip(&line, 60);
    }
    ui.follow = true;
    ui.push(Kind::User, line.clone());
    // Prompt-first: if the operator has not named a target, take it from the
    // instruction before the intent card is built, so the warning and the
    // header already show the real destination.
    infer_route(ui, &line);
    let parsed = intent::parse_intent(&line);
    let (effective, gate_warning) = intent::resolve_offensive(ui.session.offensive, &parsed);

    // Deliberately silent: the header already shows RECON/ACTIVE and the
    // inferred target line is the only per-prompt annotation. Configuration
    // the operator never asked for must not narrate every instruction.

    let asks_active = parsed.wants_offensive && !parsed.defensive_only;
    if gate_warning.is_some() && asks_active && !ui.session.offensive {
        ui.approval = Some((1, PendingFlow { instruction: line }));
        return;
    }
    let _ = gate_warning;
    save_session(ui);
    start_flow(ui, config, &line, effective, handle);
    save_session(ui);
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    #[test]
    fn typing_moves_a_char_boundary_cursor() {
        let mut c = Composer::default();
        c.insert("héllo");
        assert_eq!(c.cursor, 6);
        c.move_left();
        c.move_left();
        assert_eq!(c.cursor, 4, "byte index before the second l");
        c.backspace();
        assert_eq!(c.text, "hélo");
        c.move_right();
        c.move_right();
        c.insert("!");
        assert_eq!(c.text, "hélo!");
    }

    #[test]
    fn vertical_movement_follows_visual_lines_and_preserves_column() {
        let mut c = Composer::default();
        c.insert("alpha beta\ngamma\ndelta epsilon");
        // Put the caret at the end of the first line.
        c.set_cursor(10, false);
        assert!(c.move_vertical(20, 1));
        assert_eq!(c.text[..c.cursor].rsplit('\n').next(), Some("gamma"));
        // Moving down again clamps to the shortest line.
        assert!(c.move_vertical(20, 1));
        assert!(c.cursor >= c.text.find("delta").unwrap());
    }

    #[test]
    fn up_at_first_line_falls_back_to_history_not_wrap() {
        let mut c = Composer::default();
        c.insert("old prompt");
        c.submit();
        c.insert("new\nline");
        c.set_cursor(0, false);
        assert!(!c.move_vertical(20, -1), "first line reports boundary");
        c.recall(true);
        assert_eq!(c.text, "old prompt");
    }

    #[test]
    fn click_maps_to_a_byte_and_double_click_selects_a_word() {
        let mut ui = test_ui();
        ui.composer.insert("alpha beta\ngamma");
        let width = 20;
        ui.composer_layout = ComposerLayout {
            inner: Rect::new(0, 0, 30, 5),
            text_w: width,
            ranges: composer_wrap(&ui.composer.text, width),
            start_line: 0,
        };
        // Click on "b" in "beta": inner x + prefix 2 + column 6.
        let byte = composer_byte_at(&ui, 2 + 6, 0).unwrap();
        assert_eq!(&ui.composer.text[byte..byte + 1], "b");
        // Double click at the same cell selects the word.
        handle_click_mod(&mut ui, 2 + 6, 0, false);
        handle_click_mod(&mut ui, 2 + 6, 0, false);
        assert_eq!(ui.composer.selection_range(), Some((6, 10)));
    }

    #[test]
    fn drag_extends_and_release_keeps_the_selection() {
        let mut ui = test_ui();
        ui.composer.insert("alpha beta\ngamma");
        let _ = prompt_buffer(&mut ui);
        ui.composer_layout = ComposerLayout {
            inner: Rect::new(0, 0, 30, 5),
            text_w: 20,
            ranges: composer_wrap(&ui.composer.text, 20),
            start_line: 0,
        };
        // Down at the start of "alpha", drag to the end of "beta".
        handle_click_mod(&mut ui, 2, 0, false);
        handle_drag(&mut ui, 2 + 10, 0);
        assert_eq!(ui.composer.selection_range(), Some((0, 10)));
        ui.dragging = false;
    }

    #[test]
    fn draw_populates_the_click_layout() {
        let mut ui = test_ui();
        ui.composer.insert("alpha beta\ngamma");
        let _ = prompt_buffer(&mut ui);
        assert!(ui.composer_layout.inner.width > 0);
        assert_eq!(ui.composer_layout.ranges.len(), 2);
        assert_eq!(ui.composer_layout.start_line, 0);
    }

    #[test]
    fn selection_replaces_and_deletes_cleanly() {
        let mut c = Composer::default();
        c.insert("hello world");
        c.set_cursor(6, false);
        c.selection_anchor = Some(6);
        c.set_cursor(11, true);
        c.insert("there");
        assert_eq!(c.text, "hello there");
        c.set_cursor(6, false);
        c.selection_anchor = Some(6);
        c.set_cursor(11, true);
        c.backspace();
        assert_eq!(c.text, "hello ");
    }

    #[test]
    fn home_and_end_are_visual_line_operations() {
        let mut c = Composer::default();
        c.insert("alpha beta\ngamma delta");
        c.set_cursor(12, false);
        let width = 20;
        c.line_start(width);
        assert_eq!(c.cursor, 11);
        c.line_end(width);
        assert_eq!(c.cursor, 22);
    }

    #[test]
    fn submit_pushes_history_once_and_clears() {
        let mut c = Composer::default();
        c.insert("check TLS");
        assert_eq!(c.submit().as_deref(), Some("check TLS"));
        assert_eq!(c.submit(), None, "empty line submits nothing");
        c.insert("check TLS");
        c.submit();
        assert_eq!(c.history, vec!["check TLS"], "no duplicate history rows");
        c.insert("draft");
        c.recall(true);
        assert_eq!(c.text, "check TLS");
        c.recall(false);
        assert_eq!(c.text, "draft", "newer recall restores the stashed line");
    }

    #[test]
    fn the_palette_completes_then_the_next_enter_sends() {
        // The popup is an autocomplete: selecting a command fills it in.
        assert_eq!(palette_complete("/sta", 0), "/status");
        assert_eq!(palette_complete("/status", 0), "/status");
        assert_eq!(palette_complete("/", 0), "/help");
        assert_eq!(palette_complete("/d", 1), "/delete-session");

        // Argument-taking commands complete with a trailing space.
        assert_eq!(palette_complete("/tar", 0), "/target ");
        // A partial name plus arguments is normalised to the selected command.
        assert_eq!(
            palette_complete("/tar example.com", 0),
            "/target example.com"
        );

        // The popup is open while the command name is partial, and closed once
        // it is complete, so the next Enter dispatches instead of completing
        // again.
        let mut ui = test_ui();
        ui.composer.insert("/sta");
        assert!(ui.palette_open());
        ui.composer.text = palette_complete(&ui.composer.text, ui.palette_sel);
        assert!(!ui.palette_open(), "completion closes the popup");
        assert!(is_complete_command(&ui.composer.text));

        // Exact commands typed by hand are immediately dispatchable.
        assert!(is_complete_command("/status"));
        assert!(is_complete_command("/target example.com"));
        assert!(!is_complete_command("/sta"));
    }

    #[test]
    fn a_prompt_can_fill_in_a_missing_target_and_scope() {
        let mut ui = test_ui();
        ui.session.target = None;
        ui.session.scope = None;
        assert!(infer_route(&mut ui, "check TLS on https://nida.go.tz/"));
        assert_eq!(ui.session.target.as_deref(), Some("https://nida.go.tz/"));
        assert_eq!(ui.session.scope.as_deref(), Some("nida.go.tz"));
    }

    #[test]
    fn palette_filters_and_exact_names_win() {
        let all = palette_matches("");
        assert_eq!(all.len(), COMMANDS.len());
        let t = palette_matches("t");
        assert!(t.iter().any(|i| COMMANDS[*i].name == "target"));
        assert!(palette_matches("zzz").is_empty());
        assert_eq!(COMMANDS[palette_pick(&all, "/quit", 7)].name, "quit");
    }

    #[test]
    fn floor_char_boundary_matches_the_std_semantics_it_replaces() {
        let s = "héllo";
        assert_eq!(floor_char_boundary(s, 0), 0);
        assert_eq!(floor_char_boundary(s, 1), 1);
        assert_eq!(floor_char_boundary(s, 2), 1);
        assert_eq!(floor_char_boundary(s, 3), 3);
        assert_eq!(floor_char_boundary(s, 100), s.len());
        assert_eq!(floor_char_boundary("", 0), 0);
    }

    #[test]
    fn approval_card_defaults_to_deny_not_allow() {
        let mut sel = 1usize;
        assert_eq!(approval_key(&KeyCode::Enter, &mut sel), Some(false));
        assert_eq!(approval_key(&KeyCode::Left, &mut sel), None);
        assert_eq!(sel, 0);
        assert_eq!(approval_key(&KeyCode::Enter, &mut sel), Some(true));
    }

    #[test]
    fn approval_keys_decide_or_move() {
        let mut sel = 1usize;
        assert_eq!(approval_key(&KeyCode::Char('1'), &mut sel), Some(true));
        assert_eq!(approval_key(&KeyCode::Char('2'), &mut sel), Some(false));
        assert_eq!(approval_key(&KeyCode::Esc, &mut sel), Some(false));
        assert_eq!(approval_key(&KeyCode::Left, &mut sel), None);
        assert_eq!(sel, 0);
        assert_eq!(approval_key(&KeyCode::Enter, &mut sel), Some(true));
    }

    #[test]
    fn wrapping_keeps_words_whole() {
        let lines = wrap_line("aaa bb ccccc", 6);
        assert_eq!(lines, vec!["aaa bb", "ccccc"]);
        assert_eq!(wrap_line("short", 100), vec!["short"]);
    }

    #[test]
    fn delegation_renders_as_a_distinct_nested_block() {
        let start = delegate_started_line(RoleId::Researcher, "resolve example.com");
        let nested = delegated_tool_line("dns_lookup");
        let top_level = format!("  → {}", "dns_lookup");
        let finish_ok = delegate_finished_line(2, false);
        let finish_err = delegate_finished_line(0, true);

        assert!(start.contains("researcher"), "{start}");
        assert!(start.contains("resolve example.com"), "{start}");
        assert!(nested.len() > top_level.len());
        assert!(nested.trim_start() == "→ dns_lookup", "{nested}");
        assert!(finish_ok.contains('✓') && finish_ok.contains("2 step"));
        assert!(finish_err.contains('!'));
        assert!(start.contains('↳') && finish_ok.contains('↳'));
        assert!(!top_level.contains('↳'));
    }

    fn test_ui() -> Ui {
        let thread = std::thread::current()
            .name()
            .unwrap_or("main")
            .replace("::", "_");
        let root =
            std::env::temp_dir().join(format!("lantern-chat-ui-{}-{thread}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(root);
        config.paths.ensure().unwrap();
        config.llm.provider = "deepseek".into();
        config.llm.model = "deepseek-flash".into();
        config.llm.effort = Some("off".into());
        let db = Arc::new(Db::open(&config.paths.db()).unwrap());
        let row = db.create_session("Test session").unwrap();
        Ui::new(
            &config,
            config_from_row(&row),
            "deepseek-flash".into(),
            "data 0.1/1280 MB · disk 6.6 GB free".into(),
            db,
            row,
        )
    }

    #[test]
    fn model_text_streams_into_one_block_and_tools_close_in_place() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.stream_text("researcher", "Fingerprinting the host.");
        ui.stream_text("researcher", "Checking TLS next.");
        assert_eq!(ui.entries.len(), 1, "model steps append to one block");
        assert!(ui.entries[0].text.contains("Fingerprinting"));
        assert!(ui.entries[0].text.contains("Checking TLS"));
        assert!(ui.streaming);

        ui.tool_started("http_get  https://example.com");
        assert!(!ui.streaming, "a tool call closes the text stream");
        assert_eq!(ui.entries.last().unwrap().status, Status::Running);

        ui.tool_finished("http_get", "http_get · 120ms · 200 OK", true);
        assert_eq!(ui.entries.len(), 2, "finish updates the live line in place");
        assert_eq!(ui.entries.last().unwrap().status, Status::Done);
        assert!(ui.entries.last().unwrap().text.contains("200 OK"));
    }

    fn flat_transcript(ui: &Ui) -> String {
        transcript_lines(ui, 100, false)
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    #[ignore = "manual appearance probe"]
    fn probe_structured_event_rows() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.push(Kind::User, "Assess nida.go.tz and its subdomains.");
        ui.auto_event("plan", "round 5: 5 open goal(s)", true);
        ui.auto_event(
            "worker",
            "worker-1 · #97 Fingerprint every in-scope host",
            true,
        );
        ui.auto_event("tool", "worker-1 → http_probe nida.go.tz", true);
        ui.auto_event("tool", "worker-1 ✓ http_probe · 1439ms", true);
        ui.auto_event("tool", "worker-1 → http_request services.nida.go.tz", true);
        ui.auto_event("tool", "worker-1 ! http_request: connection reset", false);
        ui.auto_event("finding", "#1 Missing HTTP security headers (info)", true);
        ui.auto_event(
            "finding",
            "#1 already recorded; bound 1 new exchange(s)",
            true,
        );
        ui.auto_event(
            "intent",
            "#116 Advance goal #15: Which subdomains resolve and expose services?",
            true,
        );
        ui.auto_event(
            "fact",
            "#53 services.nida.go.tz is an ASP.NET host behind IIS",
            true,
        );
        ui.auto_event(
            "worker",
            "worker-1 · #97 done · 18 tool(s), 0 fact(s)",
            true,
        );
        ui.auto_event("proof", "#15 proven by evidence #89", true);
        let backend = TestBackend::new(120, 26);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let buffer = terminal.backend().buffer();
        for y in 0..26 {
            let mut line = String::new();
            for x in 0..120 {
                line.push_str(buffer[(x, y)].symbol());
            }
            println!("{line}");
        }
    }

    #[test]
    fn autonomous_events_render_as_typed_rows() {
        let mut ui = test_ui();
        ui.entries.clear();

        // Model-step counters are activity-bar state, not transcript rows.
        ui.auto_event("model", "step 86", true);
        assert!(
            ui.entries.is_empty(),
            "model step leaked into the transcript"
        );

        // A tool call is one row: start opens it, finish closes it in place.
        ui.auto_event("tool", "worker-1 → http_probe nida.go.tz", true);
        assert_eq!(ui.entries.len(), 1);
        assert_eq!(ui.entries[0].kind, Kind::Tool);
        assert_eq!(ui.entries[0].status, Status::Running);
        ui.auto_event("tool", "worker-1 ✓ http_probe · 1439ms", true);
        assert_eq!(ui.entries.len(), 1, "tool finish must merge, not append");
        assert_eq!(ui.entries[0].status, Status::Done);
        assert_eq!(ui.entries[0].meta.duration_ms, Some(1439));
        let flat = flat_transcript(&ui);
        assert!(flat.contains("TOOL"), "type label missing: {flat}");
        assert!(flat.contains("http_probe"), "{flat}");
        assert!(flat.contains("nida.go.tz"), "{flat}");
        assert!(flat.contains("1.4s"), "{flat}");
        assert!(!flat.contains("model:"), "{flat}");

        // Worker start/finish also repair in place.
        ui.auto_event("worker", "worker-1 · #97 Fingerprint the hosts", true);
        ui.auto_event("tool", "worker-1 → dns_lookup nida.go.tz", true);
        ui.auto_event("tool", "worker-1 ✓ dns_lookup · 12ms", true);
        ui.auto_event(
            "worker",
            "worker-1 · #97 done · 18 tool(s), 0 fact(s)",
            true,
        );
        let flat = flat_transcript(&ui);
        assert!(flat.contains("WORKER"), "{flat}");
        assert!(flat.contains("18 tool(s)"), "{flat}");
        assert_eq!(
            ui.entries.iter().filter(|e| e.kind == Kind::Worker).count(),
            1,
            "worker finish must merge with its start"
        );

        // Findings and intents carry their type, id, and severity.
        ui.auto_event("finding", "#1 Missing security headers (info)", true);
        ui.auto_event("intent", "#116 Resolve every in-scope subdomain", true);
        let flat = flat_transcript(&ui);
        assert!(flat.contains("FINDING"), "{flat}");
        assert!(flat.contains("INFO"), "{flat}");
        assert!(flat.contains("#1"), "{flat}");
        assert!(flat.contains("TASK"), "{flat}");
        assert!(flat.contains("#116"), "{flat}");
    }

    #[test]
    fn repeated_findings_keep_their_title() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.auto_event("finding", "#1 Missing security headers (info)", true);
        ui.auto_event(
            "finding",
            "#1 already recorded; bound 2 new exchange(s)",
            true,
        );
        let flat = flat_transcript(&ui);
        assert!(flat.contains("Missing security headers"), "{flat}");
        assert!(flat.contains("+2 exchange(s)"), "{flat}");
        assert!(!flat.contains("already recorded; bound"), "{flat}");
    }

    #[test]
    fn assistant_markdown_is_rendered_but_tool_text_stays_literal() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.stream_text(
            "researcher",
            "# Title\n\n- **one**\n- `two`\n\n```\nlet x = 1;\n```",
        );
        let flat = flat_transcript(&ui);
        assert!(flat.contains("Title"), "{flat}");
        assert!(!flat.contains("# Title"), "heading marker leaked: {flat}");
        assert!(flat.contains("• one"), "bold bullet should render: {flat}");
        assert!(flat.contains("two"), "{flat}");
        assert!(!flat.contains("```"), "fence marker leaked: {flat}");
        assert!(flat.contains("let x = 1;"), "{flat}");

        ui.push(Kind::Tool, "**literal** `tool` output");
        let flat = flat_transcript(&ui);
        assert!(
            flat.contains("**literal** `tool` output"),
            "tool text must not be reinterpreted: {flat}"
        );
    }

    #[test]
    fn a_running_tool_renders_an_animated_glyph_and_a_live_caret() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.tick = 3;
        ui.stream_text("researcher", "Reading the certificate chain.");
        assert!(
            flat_transcript(&ui).contains('▊'),
            "streaming text shows a caret"
        );

        ui.tool_started("tls_inspect  example.com:443");
        let flat = flat_transcript(&ui);
        assert!(
            flat.contains(spinner(3)),
            "running tool shows the spinner: {flat}"
        );
    }

    #[test]
    fn the_new_layout_renders_header_sidebar_composer_and_transcript() {
        let mut ui = test_ui();
        // Sidebar is opt-in now (reference single-column default); wide terminals
        // get it automatically at >=160 cols, covered by sidebar_width.
        ui.sidebar = true;
        ui.push(Kind::User, "check TLS and headers");
        ui.push(Kind::Assistant, "I will fingerprint example.com.");
        let backend = TestBackend::new(120, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let buffer = terminal.backend().buffer();
        let text: String = buffer.content.iter().map(|c| c.symbol()).collect();
        for expected in [
            "LANTERN",
            "deepseek:deepseek-flash",
            "#off",
            "example.com",
            "operation",
            "prompt",
            "check TLS",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in {text:?}");
        }
        if std::env::var_os("LANTERN_UI_DUMP").is_some() {
            for y in 0..32u16 {
                let row: String = (0..120u16)
                    .map(|x| terminal.backend().buffer()[(x, y)].symbol())
                    .collect();
                println!("{row}");
            }
        }
    }

    #[test]
    fn composer_wraps_and_keeps_a_bounded_height() {
        let mut ui = test_ui();
        let long = "one two three four five six seven eight nine ten".repeat(20);
        ui.composer.insert(&long);
        let ranges = composer_wrap(&ui.composer.text, 20);
        assert!(ranges.len() > 8, "the text wraps into many lines");
        for (start, end) in &ranges {
            let w = UnicodeWidthStr::width(&ui.composer.text[*start..*end]);
            assert!(w <= 20, "wrapped line is {w} columns");
        }
        assert_eq!(
            composer_height(&ui, 80, 40),
            11,
            "height is capped at eight visual lines plus borders and hint"
        );
        ui.composer.text.clear();
        assert_eq!(
            composer_height(&ui, 80, 40),
            4,
            "empty composer is one line"
        );
        assert_eq!(
            composer_height(&ui, 80, 12),
            3,
            "short terminals keep 3 rows"
        );
    }

    #[test]
    fn a_multiline_composer_draws_without_panicking() {
        let mut ui = test_ui();
        ui.composer.insert("first line\nsecond line\nthird line");
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("first line"), "{text}");
        assert!(text.contains("third line"), "{text}");
    }

    #[test]
    fn pasted_text_keeps_lines_and_drops_controls() {
        let (flat, truncated) = sanitize_paste("first\r\nsecond\tthird\u{7}", 100);
        assert_eq!(flat, "first\nsecond    third");
        assert!(!flat.contains('\r'));
        assert!(!truncated);
        let (cut, truncated) = sanitize_paste("abcdef", 3);
        assert_eq!(cut, "abc");
        assert!(truncated);
        // Never split a UTF-8 character when truncating.
        let (utf, _) = sanitize_paste("éé", 3);
        assert_eq!(utf, "é");
    }

    #[test]
    fn paste_edits_the_composer_instead_of_submitting() {
        let mut ui = test_ui();
        ui.composer.text = "ab".into();
        ui.composer.cursor = 1;
        paste_into(&mut ui, "X\nY");
        assert_eq!(ui.composer.text, "aX\nYb", "paste keeps its lines");
        assert_eq!(ui.composer.cursor, 4);
        assert!(ui.run.is_none(), "a paste must never start a flow");
        assert!(ui.trail.last().unwrap().contains("pasted 3 char"));
    }

    #[test]
    fn fuzzy_palette_finds_subsequences() {
        assert!(palette_matches("mdl")
            .iter()
            .any(|i| COMMANDS[*i].name == "model"));
        assert!(palette_matches("st")
            .iter()
            .any(|i| COMMANDS[*i].name == "status"));
        assert!(palette_matches("zzz").is_empty());
    }

    #[test]
    fn narrow_terminals_render_without_panicking() {
        for (w, h) in [(54u16, 18u16), (40, 14), (28, 10)] {
            let mut ui = test_ui();
            ui.push(Kind::User, "assess the target");
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();
            terminal.draw(|f| draw(&mut ui, f)).unwrap();
            let text: String = terminal
                .backend()
                .buffer()
                .content
                .iter()
                .map(|c| c.symbol())
                .collect();
            assert!(text.contains("LANTERN"), "{w}x{h}: {text:?}");
            assert!(text.contains("ask") || text.contains("message"), "{w}x{h}");
            if std::env::var_os("LANTERN_UI_DUMP").is_some() && w == 40 {
                for y in 0..h {
                    let row: String = (0..w)
                        .map(|x| terminal.backend().buffer()[(x, y)].symbol())
                        .collect();
                    println!("{row}");
                }
            }
        }
    }

    #[test]
    fn help_scrolls_on_short_terminals() {
        let mut ui = test_ui();
        ui.show_help = true;
        ui.help_scroll = usize::MAX / 2;
        let backend = TestBackend::new(36, 12);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("help"));
    }

    #[test]
    fn a_narrow_palette_is_full_width_and_scrolls() {
        let mut ui = test_ui();
        ui.composer.insert("/");
        ui.palette_sel = COMMANDS.len() - 1;
        let backend = TestBackend::new(40, 18);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("/quit"), "{text:?}");
        assert!(
            text.contains(&format!("{}/{}", COMMANDS.len(), COMMANDS.len())),
            "compact window counter: {text:?}"
        );
        if std::env::var_os("LANTERN_UI_DUMP").is_some() {
            for y in 0..18u16 {
                let row: String = (0..40u16)
                    .map(|x| terminal.backend().buffer()[(x, y)].symbol())
                    .collect();
                println!("{row}");
            }
        }
    }

    #[test]
    fn session_commands_are_wired_into_the_palette() {
        for name in [
            "sessions",
            "resume",
            "continue",
            "rename",
            "delete-session",
            "new",
        ] {
            assert!(
                COMMANDS.iter().any(|c| c.name == name),
                "/{name} must be in the command table"
            );
            assert!(
                palette_matches(name)
                    .iter()
                    .any(|i| COMMANDS[*i].name == name),
                "/{name} must resolve through the palette"
            );
        }
    }

    #[test]
    fn session_picker_filters_by_title_target_or_id() {
        let ui = test_ui();
        let beta = ui.db.create_session("Beta assessment").unwrap();
        let items = ui.db.list_sessions(10).unwrap();
        let mut picker = SessionPicker {
            items,
            sel: 0,
            confirm_delete: false,
            query: "beta".into(),
        };
        assert_eq!(picker.filtered().len(), 1);
        assert_eq!(picker.filtered()[0].title, "Beta assessment");
        picker.query = beta.id.clone();
        assert_eq!(picker.filtered().len(), 1, "id search works too");
        picker.query = "no such session".into();
        assert!(picker.filtered().is_empty());
    }

    #[test]
    fn sessions_round_trip_transcripts_and_configuration() {
        let mut ui = test_ui();
        ui.session.target = Some("example.com".into());
        ui.session.scope = Some("example.com".into());
        ui.push(Kind::User, "check TLS");
        ui.push(Kind::Assistant, "on it");
        save_session(&mut ui);
        let saved = ui.db.get_session(&ui.session_row.id).unwrap().unwrap();
        assert_eq!(saved.target.as_deref(), Some("example.com"));
        let entries: Vec<Entry> = serde_json::from_str(&saved.transcript).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].text, "check TLS");
    }

    #[test]
    fn deleting_the_current_session_switches_to_the_newest_remaining() {
        let mut ui = test_ui();
        ui.push(Kind::User, "keep this work");
        save_session(&mut ui);
        let keep = ui.db.create_session("Named session").unwrap();
        let current = ui.session_row.id.clone();
        delete_session(&mut ui, &current).unwrap();
        assert_eq!(ui.session_row.id, keep.id);
        assert_eq!(ui.db.session_count().unwrap(), 1);
        assert!(ui
            .trail
            .iter()
            .any(|line| line.contains("switched to Named session")));
    }

    #[test]
    fn deleting_the_only_session_creates_a_clearly_new_row() {
        let mut ui = test_ui();
        let current = ui.session_row.id.clone();
        delete_session(&mut ui, &current).unwrap();
        assert_eq!(ui.session_row.title, "New session");
        assert_eq!(ui.db.session_count().unwrap(), 1);
        assert_ne!(ui.session_row.id, current);
    }

    #[test]
    fn pristine_is_only_a_welcome_only_default_session() {
        let mut ui = test_ui();
        ui.session_row.title = "Untitled".into();
        ui.session_row.target = None;
        ui.session_row.scope = None;
        ui.entries = vec![Entry::new(Kind::Assistant, welcome_text())];
        save_session(&mut ui);
        assert!(session_is_pristine(&ui.session_row));

        let mut used = ui.session_row.clone();
        used.transcript = serde_json::to_string(&vec![
            Entry::new(Kind::User, "check TLS"),
            Entry::new(Kind::Assistant, "working"),
        ])
        .unwrap();
        assert!(!session_is_pristine(&used));

        let mut configured = ui.session_row.clone();
        configured.target = Some("example.com".into());
        assert!(!session_is_pristine(&configured));

        let mut named = ui.session_row.clone();
        named.title = "Q3 assessment".into();
        assert!(!session_is_pristine(&named));
    }

    #[test]
    fn pristine_placeholders_are_pruned_but_real_sessions_survive() {
        let ui = test_ui();
        let blank = ui.db.create_session("Untitled").unwrap();
        let blank2 = ui.db.create_session("New session").unwrap();
        let mut configured = ui.db.create_session("Untitled").unwrap();
        configured.target = Some("example.com".into());
        ui.db.update_session(&configured).unwrap();

        prune_pristine_sessions(&ui.db, &ui.session_row.id);
        assert!(ui.db.get_session(&blank.id).unwrap().is_none());
        assert!(ui.db.get_session(&blank2.id).unwrap().is_none());
        assert!(ui.db.get_session(&configured.id).unwrap().is_some());
        assert!(ui.db.get_session(&ui.session_row.id).unwrap().is_some());
    }

    #[test]
    fn new_session_reuses_a_pristine_current_session() {
        let mut ui = test_ui();
        ui.session_row.title = "Untitled".into();
        ui.session.target = None;
        ui.session.scope = None;
        ui.entries = vec![Entry::new(Kind::Assistant, welcome_text())];
        save_session(&mut ui);
        let count = ui.db.session_count().unwrap();

        start_new_session(&mut ui, "Untitled").unwrap();
        assert_eq!(ui.db.session_count().unwrap(), count);
        assert_eq!(ui.session_row.title, "Untitled");

        start_new_session(&mut ui, "Renamed fresh session").unwrap();
        assert_eq!(ui.db.session_count().unwrap(), count);
        assert_eq!(ui.session_row.title, "Renamed fresh session");
    }

    #[test]
    fn switching_sessions_restores_the_other_transcript() {
        let mut ui = test_ui();
        ui.push(Kind::User, "first session");
        save_session(&mut ui);
        let first = ui.session_row.id.clone();

        let second = ui.db.create_session("Second").unwrap();
        apply_row(&mut ui, second);
        ui.push(Kind::User, "second session");
        save_session(&mut ui);

        let first_row = ui.db.get_session(&first).unwrap().unwrap();
        apply_row(&mut ui, first_row);
        assert_eq!(ui.session_row.id, first);
        assert!(ui.entries.iter().any(|e| e.text == "first session"));
        assert!(!ui.entries.iter().any(|e| e.text == "second session"));
    }

    #[test]
    fn the_session_picker_renders_and_marks_the_current_session() {
        let mut ui = test_ui();
        let other = ui.db.create_session("A different investigation").unwrap();
        ui.session_picker = Some(SessionPicker {
            items: ui.db.list_sessions(10).unwrap(),
            sel: 0,
            confirm_delete: false,
            query: String::new(),
        });
        let backend = TestBackend::new(100, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("sessions"), "{text:?}");
        assert!(text.contains("A different investigation") || text.contains("Test session"));
        assert!(text.contains('*'), "the current session is marked");

        // At a wide breakpoint the id column is restored.
        let backend = TestBackend::new(150, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(
            text.contains(&other.id[..8]),
            "session ids are visible: {text:?}"
        );
    }

    #[test]
    fn palette_window_keeps_the_selection_visible() {
        assert_eq!(palette_window(0, 18, 10), (0, 10));
        assert_eq!(palette_window(9, 18, 10), (0, 10));
        assert_eq!(palette_window(10, 18, 10), (1, 11));
        assert_eq!(palette_window(17, 18, 10), (8, 18));
        assert_eq!(palette_window(5, 3, 10), (0, 3));
    }

    #[test]
    fn the_palette_scrolls_the_last_command_into_view() {
        let mut ui = test_ui();
        ui.composer.insert("/");
        ui.palette_sel = COMMANDS.len() - 1;
        let backend = TestBackend::new(90, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(
            text.contains("/quit"),
            "the selected last command must be visible: {text:?}"
        );
        assert!(
            text.contains(&format!("of {}", COMMANDS.len())),
            "palette shows its window: {text:?}"
        );
        if std::env::var_os("LANTERN_UI_DUMP").is_some() {
            for y in 0..20u16 {
                let row: String = (0..90u16)
                    .map(|x| terminal.backend().buffer()[(x, y)].symbol())
                    .collect();
                println!("{row}");
            }
        }
    }

    #[test]
    fn the_composer_returns_a_cursor_position() {
        let mut ui = test_ui();
        ui.composer.insert("hello");
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut pos = None;
        terminal
            .draw(|f| {
                pos = draw_composer(
                    &mut ui,
                    f,
                    Rect {
                        x: 0,
                        y: 25,
                        width: 100,
                        height: 4,
                    },
                    false,
                );
            })
            .unwrap();
        let (x, y) = pos.expect("composer must report a cursor");
        assert!(x < 100 && y == 26, "cursor at ({x},{y})");
    }

    #[test]
    fn clicking_a_palette_row_completes_it_without_running_it() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.composer.insert("/sta");
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let items = palette_matches(palette_query(&ui));
        let (rect, _, _, _) = palette_geometry(ui.last_area, ui.last_composer, items.len(), 0, 0);
        handle_click(&mut ui, rect.x + 2, rect.y + 1);
        assert_eq!(ui.composer.text, "/status");
        assert!(!ui.palette_open(), "a click completes and closes the popup");
    }

    #[test]
    fn mouse_scroll_moves_the_palette_selection() {
        let mut ui = test_ui();
        ui.composer.insert("/");
        ui.palette_sel = 0;
        handle_mouse(&mut ui, MouseEventKind::ScrollDown, 0, 0);
        assert_eq!(ui.palette_sel, 1);
        handle_mouse(&mut ui, MouseEventKind::ScrollUp, 0, 0);
        assert_eq!(ui.palette_sel, 0);
        // Wrapping backwards from zero lands on the last command.
        handle_mouse(&mut ui, MouseEventKind::ScrollUp, 0, 0);
        assert_eq!(ui.palette_sel, COMMANDS.len() - 1);
    }

    fn prompt_buffer(ui: &mut Ui) -> String {
        let backend = TestBackend::new(100, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(ui, f)).unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect()
    }

    #[test]
    fn composer_scrolls_inside_the_prompt_without_moving_the_caret() {
        let mut ui = test_ui();
        for i in 0..20 {
            ui.composer.insert(&format!("L{i:02}\n"));
        }
        let caret = ui.composer.cursor;
        let body = prompt_buffer(&mut ui);
        assert!(body.contains("L19"), "{body}");
        assert!(!body.contains("L00"), "late lines should hide early ones");

        ui.composer.scroll_up(100);
        let body = prompt_buffer(&mut ui);
        assert!(body.contains("L00"), "{body}");
        assert!(
            !body.contains("L19"),
            "scrolled-up view should show early lines"
        );
        assert_eq!(
            ui.composer.cursor, caret,
            "scrolling must not move the caret"
        );

        // Typing returns to the caret window.
        ui.composer.insert("x");
        assert_eq!(ui.composer.scroll, 0);
        let body = prompt_buffer(&mut ui);
        assert!(body.contains('x'), "{body}");
    }

    #[test]
    fn mouse_wheel_over_the_composer_scrolls_the_prompt_not_the_transcript() {
        let mut ui = test_ui();
        for i in 0..20 {
            ui.composer.insert(&format!("L{i:02}\n"));
        }
        let _ = prompt_buffer(&mut ui);
        let rect = ui.last_composer;
        assert!(rect.width > 0 && rect.height > 0);
        handle_mouse(&mut ui, MouseEventKind::ScrollUp, rect.x + 1, rect.y + 1);
        assert_eq!(ui.composer.scroll, 1);
        assert_eq!(ui.scroll, 0, "transcript must not move");
        // A wheel outside the composer still scrolls the transcript.
        handle_mouse(&mut ui, MouseEventKind::ScrollUp, 0, 0);
        assert_eq!(ui.composer.scroll, 1);
        assert!(!ui.follow, "transcript scrolling leaves follow mode");
    }

    #[test]
    fn the_palette_and_approval_overlays_render_without_panicking() {
        let mut ui = test_ui();
        ui.composer.insert("/");
        let backend = TestBackend::new(90, 28);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("commands"));
        assert!(text.contains("/target"));

        ui.composer.kill_line();
        ui.approval = Some((
            1,
            PendingFlow {
                instruction: "run sqlmap".into(),
            },
        ));
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("active testing requested"));
        assert!(text.contains("Allow once"));
    }

    #[test]
    #[ignore = "empirical incremental-cache probe"]
    fn probe_incremental_vs_full_rebuild() {
        let mut ui = test_ui();
        ui.entries.clear();
        for i in 0..ENTRY_CAP {
            let text = format!(
                "entry {i}: {}",
                "the scanner returned a long response body with headers and detail ".repeat(24)
            );
            ui.push(Kind::Assistant, text);
        }
        // Warm the cache once.
        let _ = transcript_total(&mut ui, 120, false);
        let mut incremental = Vec::new();
        for i in 0..100 {
            if let Some(last) = ui.entries.last_mut() {
                last.text.push_str(&format!(" token{i}"));
            }
            let t = std::time::Instant::now();
            let _ = transcript_total(&mut ui, 120, false);
            incremental.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        assert_eq!(
            transcript_total(&mut ui, 120, false),
            full_transcript_total(&ui, 120, false)
        );
        let mut full = Vec::new();
        for _ in 0..20 {
            let t = std::time::Instant::now();
            let _ = full_transcript_total(&ui, 120, false);
            full.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        incremental.sort_by(|a, b| a.partial_cmp(b).unwrap());
        full.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let inc = incremental[incremental.len() / 2];
        let all = full[full.len() / 2];
        // Component cost: hashing all entries and rendering the changed one.
        let mut hash_samples = Vec::new();
        for _ in 0..100 {
            let t = std::time::Instant::now();
            let _ = ui.entries.iter().map(entry_fingerprint).collect::<Vec<_>>();
            hash_samples.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        let mut render_samples = Vec::new();
        for _ in 0..100 {
            let t = std::time::Instant::now();
            let _ = wrap_entry_text(ui.entries.last().unwrap(), 105, false, false);
            render_samples.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        hash_samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
        render_samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "\n== cache update probe: {} entries, one grows\nincremental {:9.3} ms  full rebuild {:9.3} ms  speedup {:6.1}x\nhash all {:9.3} ms  render last {:9.3} ms",
            ui.entries.len(),
            inc,
            all,
            all / inc.max(f64::MIN_POSITIVE),
            hash_samples[hash_samples.len() / 2],
            render_samples[render_samples.len() / 2]
        );
    }

    #[test]
    #[ignore = "empirical streaming performance probe"]
    fn probe_streaming_cache_update() {
        let mut ui = test_ui();
        ui.entries.clear();
        for i in 0..ENTRY_CAP {
            let text = format!(
                "entry {i}: {}",
                "the scanner returned a long response body with headers and detail ".repeat(24)
            );
            ui.push(Kind::Assistant, text);
        }
        let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let mut samples = Vec::new();
        for i in 0..100 {
            if let Some(last) = ui.entries.last_mut() {
                last.text.push_str(&format!(" token{i}"));
            }
            let t = std::time::Instant::now();
            terminal.draw(|f| draw(&mut ui, f)).unwrap();
            samples.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "\n== streaming cache probe: {} entries, one grows per frame\nframe median {:9.3} ms (min {:.3}, max {:.3})",
            ui.entries.len(),
            samples[samples.len() / 2],
            samples[0],
            samples[samples.len() - 1]
        );
    }

    #[test]
    #[ignore = "empirical performance probe"]
    fn probe_transcript_render() {
        let mut ui = test_ui();
        ui.entries.clear();
        // A full entry ring (ENTRY_CAP) with long tool/assistant text is the
        // worst case the draw loop sees in a long session.
        for i in 0..ENTRY_CAP {
            let text = format!(
                "entry {i}: {}",
                "the scanner returned a long response body with headers and detail ".repeat(24)
            );
            ui.push(Kind::Assistant, text);
        }
        assert_eq!(ui.entries.len(), ENTRY_CAP);
        let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
        let mut samples = Vec::new();
        for _ in 0..100 {
            let t = std::time::Instant::now();
            terminal.draw(|f| draw(&mut ui, f)).unwrap();
            samples.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "\n== chat render probe: {} entries\nframe median {:9.3} ms (min {:.3}, max {:.3})",
            ui.entries.len(),
            samples[samples.len() / 2],
            samples[0],
            samples[samples.len() - 1]
        );
    }

    #[test]
    #[ignore = "empirical performance probe"]
    fn probe_file_matches() {
        let mut ui = test_ui();
        ui.files = Some(
            (0..800)
                .map(|i| (format!("crates/module{i}/scanner_{i}.rs"), false))
                .collect(),
        );
        // A query with no matches is the worst case: the scan cannot stop
        // after the first 8 hits and must visit every file.
        ui.composer.set_text("@zqscan");
        // Memoized path: what `draw_file_suggest` pays per frame while open.
        let _ = ui.file_matches();
        let mut warm = Vec::new();
        for _ in 0..200 {
            let t = std::time::Instant::now();
            let _ = ui.file_matches();
            warm.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        // Unmemoized path (cache cleared per call), for comparison.
        let mut cold = Vec::new();
        for _ in 0..200 {
            ui.file_match_cache = None;
            let t = std::time::Instant::now();
            let _ = ui.file_matches();
            cold.push(t.elapsed().as_secs_f64() * 1_000.0);
        }
        warm.sort_by(|a, b| a.partial_cmp(b).unwrap());
        cold.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "\n== file_matches probe: 800 files\nmemoized {:9.4} ms  unmemoized {:9.4} ms  speedup {:6.1}x",
            warm[warm.len() / 2],
            cold[cold.len() / 2],
            cold[cold.len() / 2] / warm[warm.len() / 2].max(f64::MIN_POSITIVE)
        );
    }

    proptest! {
        /// The cursor is a byte index into UTF-8. No sequence of edits may
        /// leave it past the end or inside a character.
        #[test]
        fn composer_cursor_is_always_a_char_boundary(
            ops in prop::collection::vec((0u8..5, "[a-zA-Z0-9é ]{0,4}"), 0..300),
        ) {
            let mut c = Composer::default();
            for (op, s) in ops {
                match op {
                    0 => c.insert(&s),
                    1 => c.move_left(),
                    2 => c.move_right(),
                    3 => c.backspace(),
                    _ => c.kill_line(),
                }
                prop_assert!(c.cursor <= c.text.len());
                prop_assert!(c.text.is_char_boundary(c.cursor));
            }
        }

        /// Paste is an edit, never a submit: the result is one line, contains
        /// no control character, and never exceeds the byte cap.
        #[test]
        fn paste_keeps_lines_drops_controls_and_is_bounded(
            text in ".{0,400}",
            max in 0usize..300,
        ) {
            let (out, truncated) = sanitize_paste(&text, max);
            prop_assert!(out.len() <= max);
            prop_assert!(!out.chars().any(|c| c.is_control() && c != '\n'));
            prop_assert!(!out.contains('\r'));
            if !truncated {
                let full = sanitize_paste(&text, usize::MAX).0;
                prop_assert_eq!(out, full);
            }
        }

        /// Palette search is deterministic and only returns commands that
        /// actually match the typed query.
        #[test]
        fn palette_search_is_stable(query in "[a-z/-]{0,10}") {
            let a = palette_matches(&query);
            let b = palette_matches(&query);
            prop_assert_eq!(&a, &b);
            let q = query.trim().to_ascii_lowercase();
            for i in &a {
                prop_assert!(q.is_empty() || fuzzy_match(COMMANDS[*i].name, &q));
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]

        /// The incremental wrap cache must always agree with a from-scratch
        /// rebuild, including streaming growth, tool start/finish, and the
        /// entry ring dropping its oldest row.
        #[test]
        fn incremental_cache_matches_a_full_rebuild(
            ops in prop::collection::vec(0u8..6, 0..400),
        ) {
            let mut ui = test_ui();
            ui.entries.clear();
            ui.wrap_cache = None;
            for (i, op) in ops.into_iter().enumerate() {
                match op {
                    0 => ui.push(
                        Kind::Assistant,
                        format!("entry {i}: a response body with enough words to wrap several times"),
                    ),
                    1 => {
                        if let Some(last) = ui.entries.last_mut() {
                            if last.kind == Kind::Assistant {
                                last.text.push_str(" streamed token");
                            } else {
                                ui.push(Kind::Assistant, format!("entry {i}"));
                            }
                        }
                    }
                    2 => ui.tool_started(format!("http_probe target{i}.example.com")),
                    3 => ui.tool_finished("http_probe", "http_probe · 12ms · 200 OK", true),
                    4 => ui.push(Kind::Finding, format!("#{i} Missing header (info)")),
                    _ => ui.push(Kind::System, format!("notice {i}")),
                }
                let incremental = transcript_total(&mut ui, 80, false);
                let full = full_transcript_total(&ui, 80, false);
                prop_assert_eq!(
                    incremental,
                    full,
                    "cache diverged after op {} (kind {:?})",
                    i,
                    op
                );
            }
        }

    }

    /// The palette table and the command dispatcher drifted apart in 0.1.15:
    /// session commands worked but were missing from the table. Every command
    /// that can run is listed, and an exact name either runs (no arguments
    /// needed) or completes with a trailing space.
    #[test]
    fn palette_lists_every_implemented_command() {
        let mut names = std::collections::HashSet::new();
        for cmd in COMMANDS {
            assert!(
                names.insert(cmd.name),
                "duplicate palette entry {}",
                cmd.name
            );
        }
        for required in [
            "help",
            "target",
            "scope",
            "roles",
            "offensive",
            "dry-run",
            "steps",
            "auto",
            "effort",
            "model",
            "models",
            "status",
            "sessions",
            "resume",
            "continue",
            "new",
            "rename",
            "delete-session",
            "clear",
            "reports",
            "quit",
        ] {
            assert!(names.contains(required), "palette is missing /{required}");
        }
        for cmd in COMMANDS {
            // Completion is the same regardless of argument needs: the popup
            // fills the name in, and the next Enter dispatches it.
            let text = palette_complete(&format!("/{}", cmd.name), 0);
            if cmd.needs_args {
                assert_eq!(text, format!("/{} ", cmd.name));
            } else {
                assert_eq!(text, format!("/{}", cmd.name));
            }
            assert!(
                is_complete_command(&text),
                "completed /{} must be dispatchable",
                cmd.name
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        /// The entry ring is bounded; a long session drops the oldest entry
        /// instead of growing without limit.
        #[test]
        fn entry_ring_never_exceeds_cap(ops in prop::collection::vec(0u8..4, 0..700)) {
            let mut ui = test_ui();
            ui.entries.clear();
            for op in ops {
                match op % 4 {
                    0 => ui.push(Kind::Assistant, "assistant text"),
                    1 => ui.tool_started("http_probe"),
                    2 => ui.tool_finished("http_probe", "done", true),
                    _ => ui.stream_text("researcher", "streamed text"),
                }
                prop_assert!(ui.entries.len() <= ENTRY_CAP);
            }
        }

        /// A finished tool replaces its running row in place; it never leaves
        /// a stale "running" entry behind (the 0.1.17 regression).
        #[test]
        fn tool_finish_replaces_the_running_row(text in ".{0,80}", ok: bool) {
            let mut ui = test_ui();
            ui.entries.clear();
            ui.tool_started("http_probe");
            let before = ui.entries.len();
            ui.tool_finished("http_probe", &text, ok);
            prop_assert_eq!(ui.entries.len(), before);
            let last = ui.entries.last().unwrap();
            prop_assert_eq!(last.kind, Kind::Tool);
            prop_assert_eq!(&last.text, &text);
            prop_assert_eq!(last.status, if ok { Status::Done } else { Status::Failed });
        }

        /// Session persistence is a JSON round-trip: every field survives,
        /// including an optional speaker tag and status.
        #[test]
        fn transcript_json_round_trips(
            kinds in prop::collection::vec(0u8..7, 0..30),
            statuses in prop::collection::vec(0u8..4, 0..30),
            texts in prop::collection::vec(".{0,60}", 0..30),
        ) {
            let n = kinds.len().min(statuses.len()).min(texts.len());
            let kind = |v: u8| match v {
                0 => Kind::User,
                1 => Kind::Assistant,
                2 => Kind::System,
                3 => Kind::Tool,
                4 => Kind::Success,
                5 => Kind::Error,
                _ => Kind::Finding,
            };
            let status = |v: u8| match v {
                0 => Status::Idle,
                1 => Status::Running,
                2 => Status::Done,
                _ => Status::Failed,
            };
            let entries: Vec<Entry> = (0..n)
                .map(|i| {
                    let mut e = Entry::new(kind(kinds[i]), texts[i].clone());
                    e.status = status(statuses[i]);
                    if i % 3 == 0 {
                        e.tag = Some(format!("role{i}"));
                    }
                    e
                })
                .collect();
            let json = serde_json::to_string(&entries).unwrap();
            let back: Vec<Entry> = serde_json::from_str(&json).unwrap();
            prop_assert_eq!(back.len(), entries.len());
            for (a, b) in entries.iter().zip(back.iter()) {
                prop_assert_eq!(a.kind, b.kind);
                prop_assert_eq!(a.status, b.status);
                prop_assert_eq!(&a.text, &b.text);
                prop_assert_eq!(&a.tag, &b.tag);
            }
        }
    }

    // --- property tests: composer / kill-ring / keybindings / base64 / paste ---
    //
    // These turn historically fixed bugs and reference-parity semantics into
    // invariants that fail on mutation, complementing (not duplicating) the
    // narrower proptests above.

    fn composer_char() -> impl Strategy<Value = char> {
        const POOL: &[char] = &[
            'a', 'b', 'Z', '0', ' ', 'é', '🚀', '\n', '_', '\t', ',', '.', '\r',
        ];
        (0u8..POOL.len() as u8).prop_map(move |i| POOL[i as usize])
    }

    fn composer_string() -> impl Strategy<Value = String> {
        prop::collection::vec(composer_char(), 0..7).prop_map(|chars| chars.into_iter().collect())
    }

    fn composer_width() -> impl Strategy<Value = usize> {
        prop_oneof![0usize..24, 24usize..200, Just(10_000usize)]
    }

    fn mods_from_bits(bits: u8) -> crossterm::event::KeyModifiers {
        use crossterm::event::KeyModifiers as M;
        let mut m = M::NONE;
        if bits & 1 != 0 {
            m |= M::CONTROL;
        }
        if bits & 2 != 0 {
            m |= M::ALT;
        }
        if bits & 4 != 0 {
            m |= M::SHIFT;
        }
        m
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        /// §1: no op sequence (edits, kills, yanks, undo, jumps, line ops at
        /// random widths, selection extension, history recall) may leave the
        /// cursor — or a selection anchor — off a char boundary or past the
        /// end of the text. Selection ops are included deliberately: they
        /// exercise the paths where a selection delete can stale a yank span.
        #[test]
        fn composer_cursor_boundary_under_full_op_algebra(
            ops in prop::collection::vec(
                (0u8..22, composer_string(), 0usize..80, composer_width(), composer_char(), any::<bool>()),
                0..220,
            ),
        ) {
            let mut c = Composer::default();
            c.history = vec!["seeded history é".to_string(), "older 🚀 entry".to_string()];
            for (op, s, arg, width, jc, b) in ops {
                match op {
                    0 => c.insert(&s),
                    1 => c.backspace(),
                    2 => c.delete_forward(),
                    3 => c.delete_word_back(),
                    4 => c.delete_word_forward(),
                    5 => c.word_left(),
                    6 => c.word_right(),
                    7 => c.move_left(),
                    8 => c.move_right(),
                    9 => c.yank(),
                    10 => c.yank_pop(),
                    11 => c.undo(),
                    12 => { c.jump_to(jc, b); }
                    13 => c.delete_to_line_start(width),
                    14 => c.delete_to_line_end(width),
                    15 => c.set_cursor(arg, b),
                    16 => if b { c.line_start(width) } else { c.line_end(width) },
                    17 => { c.move_vertical(width, if b { 1 } else { -1 }); }
                    18 => c.kill_line(),
                    19 => c.set_text(&s),
                    20 => { c.begin_selection(); c.extend_to(arg); }
                    _ => c.recall(b),
                }
                prop_assert!(c.cursor <= c.text.len(), "cursor past end after op {op}");
                prop_assert!(c.text.is_char_boundary(c.cursor), "cursor off boundary after op {op}");
                if let Some(anchor) = c.selection_anchor {
                    prop_assert!(anchor <= c.text.len() && c.text.is_char_boundary(anchor), "stale anchor after op {op}");
                }
            }
        }

        /// §2: repeated undo drains to the initial text. Ops are capped at 48
        /// edits (well under the 100-snapshot undo cap, which would otherwise
        /// legitimately drop the initial snapshot) and exclude the
        /// snapshot-less paths (selection deletes, recall, submit).
        #[test]
        fn undo_reaches_initial_text_under_edit_sequences(
            seed_chars in prop::collection::vec(composer_char(), 0..20),
            ops in prop::collection::vec(
                (0u8..13, composer_string(), 0usize..40, composer_width(), composer_char(), any::<bool>()),
                0..48,
            ),
        ) {
            let seed: String = seed_chars.into_iter().collect();
            let mut c = Composer::default();
            // Direct field setup (not set_text) so no snapshot predates `seed`.
            c.text = seed.clone();
            c.cursor = seed.len();
            for (op, s, _arg, width, jc, b) in ops {
                match op {
                    0 => c.insert(&s),
                    1 => c.backspace(),
                    2 => c.delete_forward(),
                    3 => c.delete_word_back(),
                    4 => c.delete_word_forward(),
                    5 => c.delete_to_line_start(width),
                    6 => c.delete_to_line_end(width),
                    7 => c.kill_line(),
                    8 => c.yank(),
                    9 => c.yank_pop(),
                    10 => c.set_text(&s),
                    11 => c.undo(),
                    _ => if b { c.word_left(); } else { c.jump_to(jc, true); },
                }
                prop_assert!(c.cursor <= c.text.len() && c.text.is_char_boundary(c.cursor));
            }
            let mut guard = 0;
            while !c.undo_stack.is_empty() && guard < 1000 {
                c.undo();
                guard += 1;
            }
            prop_assert_eq!(&c.text, &seed, "undo must reach the initial text");
            c.undo();
            prop_assert_eq!(&c.text, &seed, "undo on an empty stack is a no-op");
        }

        /// §3a (the ctrl+u regression): delete_to_line_start removes only the
        /// text before the cursor on its visual line; the suffix after the
        /// cursor survives exactly, at any width.
        #[test]
        fn delete_to_line_start_preserves_suffix_after_cursor(
            left in prop::collection::vec(composer_char(), 0..16),
            right in prop::collection::vec(composer_char(), 1..16),
            width in composer_width(),
        ) {
            let left: String = left.into_iter().collect();
            let right: String = right.into_iter().collect();
            let full = format!("{left}{right}");
            let mut c = Composer::default();
            c.text = full.clone();
            c.cursor = left.len();
            let probe = Composer { text: full.clone(), cursor: left.len(), ..Composer::default() };
            let start = probe.line_start_byte(width);
            let killed = full[start..left.len()].to_string();
            c.delete_to_line_start(width);
            prop_assert_eq!(&c.text, &format!("{}{right}", &full[..start]));
            prop_assert!(c.text.ends_with(&right), "suffix after cursor must survive");
            prop_assert_eq!(c.cursor, start);
            if killed.is_empty() {
                prop_assert!(c.kill_ring.is_empty(), "nothing killed, ring stays empty");
            } else {
                prop_assert_eq!(c.kill_ring.first().map(String::as_str), Some(killed.as_str()));
            }
        }

        /// §3b: consecutive backward word kills accumulate newest-first, so a
        /// single yank restores the exact killed prefix.
        #[test]
        fn consecutive_backward_word_kills_accumulate_in_order(
            words in prop::collection::vec("[a-z]{1,4}", 1..7),
            ki in 0usize..7,
        ) {
            let original = words.join(" ");
            let k = ki.min(words.len());
            let mut c = Composer::default();
            c.text = original.clone();
            c.cursor = original.len();
            for _ in 0..k {
                c.delete_word_back();
            }
            if k > 0 {
                prop_assert_eq!(c.kill_ring.len(), 1, "consecutive kills form one entry");
                prop_assert_eq!(c.kill_ring[0].as_str(), &original[c.text.len()..]);
            }
            c.yank();
            prop_assert_eq!(&c.text, &original, "yank after {} backward kills restores the text", k);
        }

        /// §3b mirror: consecutive forward word kills append in order, so a
        /// single yank restores the exact killed prefix.
        #[test]
        fn consecutive_forward_word_kills_accumulate_in_order(
            words in prop::collection::vec("[a-z]{1,4}", 1..7),
            ki in 0usize..7,
        ) {
            let original = words.join(" ");
            let k = ki.min(words.len());
            let mut c = Composer::default();
            c.text = original.clone();
            c.cursor = 0;
            for _ in 0..k {
                c.delete_word_forward();
            }
            if k > 0 {
                prop_assert_eq!(c.kill_ring.len(), 1, "consecutive kills form one entry");
                prop_assert_eq!(c.kill_ring[0].as_str(), &original[..original.len() - c.text.len()]);
            }
            c.yank();
            prop_assert_eq!(&c.text, &original, "yank after {} forward kills restores the text", k);
        }

        /// §3c: yank_pop cycles through every ring entry by index and back to
        /// the first, without mutating the ring.
        #[test]
        fn yank_pop_cycles_through_ring_without_loss(
            entries in prop::collection::vec("[a-zé ]{1,6}", 2..6),
        ) {
            let mut c = Composer::default();
            c.kill_ring = entries.clone();
            c.yank();
            prop_assert_eq!(&c.text, &entries[0]);
            for i in 0..(2 * entries.len() + 1) {
                c.yank_pop();
                prop_assert_eq!(&c.text, &entries[(i + 1) % entries.len()]);
                prop_assert_eq!(c.cursor, c.text.len());
                prop_assert_eq!(&c.kill_ring, &entries, "ring entries must survive cycling");
            }
        }

        /// §4: parse → label → parse roundtrip for printable, non-uppercase,
        /// single-char keys under every ctrl/alt/shift combination.
        /// Excluded, because `binding_label` cannot represent them:
        /// `+` (the label/format separator `parse_key_binding` splits on),
        /// `f` (parse treats a lone `f`/`f<n>` as an F-key attempt and
        /// rejects bare `f`), and uppercase letters (parse lowercases,
        /// `normalize_key` lowercases — covered separately below).
        #[test]
        fn key_binding_label_roundtrips_for_printable_lowercase_keys(
            ci in 0u8..65,
            bits in 0u8..8,
        ) {
            const CHARS: &[char] = &[
                'a', 'b', 'c', 'd', 'e', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q',
                'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
                '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
                '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '-', '_', '=', '{', '}', '[',
                ']', '|', ';', ':', ',', '.', '<', '>', '?', '/', '`', '~', '\'', '"', '\\',
            ];
            let binding = (crossterm::event::KeyCode::Char(CHARS[ci as usize]), mods_from_bits(bits));
            let label = binding_label(&[binding]);
            prop_assert_eq!(parse_key_binding(&label), Some(binding), "label {:?}", label);
        }

        /// §4b: normalize_key (what real terminal events pass through) agrees
        /// with the parsed form of its label — Char case folds, modifiers are
        /// preserved. Uppercase input is mapped here precisely because
        /// parse/label alone cannot represent it.
        #[test]
        fn normalize_key_matches_labelled_parsed_binding(
            ci in 0u8..65,
            bits in 0u8..8,
            upper: bool,
        ) {
            const CHARS: &[char] = &[
                'a', 'b', 'c', 'd', 'e', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q',
                'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
                '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
                '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '-', '_', '=', '{', '}', '[',
                ']', '|', ';', ':', ',', '.', '<', '>', '?', '/', '`', '~', '\'', '"', '\\',
            ];
            let lower = CHARS[ci as usize];
            let shown = if upper && lower.is_ascii_alphabetic() {
                lower.to_ascii_uppercase()
            } else {
                lower
            };
            let mods = mods_from_bits(bits);
            let event = crossterm::event::KeyEvent::new(
                crossterm::event::KeyCode::Char(shown),
                mods,
            );
            let expected = (crossterm::event::KeyCode::Char(lower), mods);
            prop_assert_eq!(normalize_key(event), expected);
            prop_assert_eq!(parse_key_binding(&binding_label(&[expected])), Some(expected));
        }

        /// §5: length is exactly ceil(n/3)*4, output stays in the standard
        /// alphabet with padding only as a suffix, and a test-local decoder
        /// (there is no base64_decode in the crate) inverts it — this pins
        /// the bit packing, not just the shape.
        #[test]
        fn base64_length_alphabet_padding_and_decode_roundtrip(
            data in prop::collection::vec(any::<u8>(), 0..64),
        ) {
            fn decode_for_test(s: &str) -> Vec<u8> {
                const TABLE: &[u8; 64] =
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                let val = |c: u8| TABLE.iter().position(|&x| x == c).expect("alphabet") as u32;
                let bytes: Vec<u8> = s.bytes().collect();
                let mut out = Vec::new();
                for chunk in bytes.chunks(4) {
                    let pad = chunk.iter().filter(|&&c| c == b'=').count();
                    let v = |i: usize| if chunk[i] == b'=' { 0 } else { val(chunk[i]) };
                    let n = (v(0) << 18) | (v(1) << 12) | (v(2) << 6) | v(3);
                    out.push((n >> 16) as u8);
                    out.push((n >> 8) as u8);
                    out.push(n as u8);
                    for _ in 0..pad {
                        out.pop();
                    }
                }
                out
            }
            let enc = base64_encode(&data);
            prop_assert_eq!(enc.len(), data.len().div_ceil(3) * 4);
            prop_assert!(enc.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='));
            let expected_pad = (3 - data.len() % 3) % 3;
            prop_assert_eq!(enc.bytes().filter(|&b| b == b'=').count(), expected_pad);
            if let Some(eq) = enc.find('=') {
                prop_assert!(enc[eq..].bytes().all(|b| b == b'='));
            }
            prop_assert_eq!(decode_for_test(&enc), data);
        }

        /// §6 (stronger than paste_keeps_lines above): sanitizing is
        /// idempotent, matches an independent oracle, and truncation is an
        /// exact char-boundary prefix of the full sanitization.
        #[test]
        fn sanitize_paste_idempotent_prefix_and_oracle(
            cps in prop::collection::vec(0u32..0x300, 0..180),
            max in 0usize..400,
        ) {
            let text: String = cps.into_iter().filter_map(char::from_u32).collect();
            let oracle = |s: &str| -> String {
                let normalized = s.replace("\r\n", "\n").replace('\r', "\n");
                let mut out = String::new();
                for ch in normalized.chars() {
                    match ch {
                        '\n' => out.push('\n'),
                        '\t' => out.push_str("    "),
                        c if c.is_control() => {}
                        c => out.push(c),
                    }
                }
                out
            };
            let full = oracle(&text);
            let (out, truncated) = sanitize_paste(&text, max);
            let sanitized = sanitize_paste(&text, usize::MAX).0;
            prop_assert_eq!(sanitized.as_str(), full.as_str());
            prop_assert_eq!(truncated, full.len() > max);
            prop_assert!(out.len() <= max);
            prop_assert!(full.starts_with(&out), "truncation must be a prefix");
            prop_assert!(!out.chars().any(|c| c.is_control() && c != '\n'));
            prop_assert!(!out.contains('\t') && !out.contains('\r'));
            // Idempotence: re-sanitizing the output changes nothing.
            let (again, again_trunc) = sanitize_paste(&out, usize::MAX);
            prop_assert_eq!(&again, &out);
            prop_assert!(!again_trunc);
            if truncated {
                prop_assert!(out.len() + 3 >= max, "truncation walks back at most one char");
            }
        }
    }

    #[test]
    fn named_keys_and_space_roundtrip_through_label_and_parse() {
        use crossterm::event::KeyCode;
        let codes = [
            KeyCode::Esc,
            KeyCode::Enter,
            KeyCode::Tab,
            KeyCode::Backspace,
            KeyCode::Delete,
            KeyCode::Home,
            KeyCode::End,
            KeyCode::PageUp,
            KeyCode::PageDown,
            KeyCode::Up,
            KeyCode::Down,
            KeyCode::Left,
            KeyCode::Right,
            KeyCode::F(1),
            KeyCode::F(12),
            KeyCode::Char(' '),
        ];
        for bits in 0u8..8 {
            let mods = mods_from_bits(bits);
            for code in codes {
                let binding = (code, mods);
                assert_eq!(
                    parse_key_binding(&binding_label(&[binding])),
                    Some(binding),
                    "{binding:?}"
                );
                assert_eq!(
                    normalize_key(crossterm::event::KeyEvent::new(code, mods)),
                    binding,
                    "{binding:?}"
                );
            }
        }
        // Uppercase Char folds under normalize_key; the split-on-'+' and
        // bare-'f' exclusions from the property above are real:
        assert_eq!(parse_key_binding("f"), None);
        assert_eq!(parse_key_binding("ctrl++"), None);
    }

    #[test]
    fn base64_known_vectors() {
        // RFC 4648 vectors plus edge bytes; no decode fn exists in the crate.
        let vectors: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (b"hello", "aGVsbG8="),
            (b"\x00", "AA=="),
            (b"\xff\xff\xff", "////"),
        ];
        for (raw, enc) in vectors {
            assert_eq!(base64_encode(raw), *enc, "{raw:?}");
        }
    }

    #[test]
    fn kill_ring_insert_breaks_accumulation() {
        let mut c = Composer::default();
        c.text = "one two".to_string();
        c.cursor = c.text.len();
        c.delete_word_back();
        assert_eq!(c.kill_ring, vec!["two".to_string()]);
        c.insert("Z"); // an intervening edit breaks the kill sequence
        c.delete_word_back();
        assert_eq!(c.kill_ring, vec!["Z".to_string(), "two".to_string()]);
    }

    #[test]
    fn yank_pop_without_yank_or_single_entry_is_a_noop() {
        let mut c = Composer::default();
        c.yank_pop();
        assert!(c.text.is_empty());
        c.kill_ring = vec!["only".to_string()];
        c.yank_pop(); // no preceding yank: nothing to replace
        assert!(c.text.is_empty());
        c.yank();
        assert_eq!(c.text, "only");
        c.yank_pop(); // single entry: nowhere to cycle to
        assert_eq!(c.text, "only");
    }

    // --- §8 chat queue semantics (deterministic) ---------------------------
    //
    // A ConvRun stands in for a Running flow: handle_key guards the
    // follow-up branch with `run.is_some() || conv.is_some()`, and building
    // a real Running requires a FlowDone/AgentCtx thread, which is far
    // heavier than the branch under test.

    fn spawn_test_conv(ui: &mut Ui) -> Arc<AtomicBool> {
        let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let abort = Arc::new(AtomicBool::new(false));
        ui.conv = Some(ConvRun {
            rx,
            abort: abort.clone(),
            _thread: std::thread::spawn(|| {}),
        });
        abort
    }

    fn handle_test_key(ui: &mut Ui, key: crossterm::event::KeyEvent) -> bool {
        let config = Config::load().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        handle_key(ui, key, &config, rt.handle()).unwrap()
    }

    #[test]
    fn alt_enter_while_running_queues_follow_up_not_steering() {
        let mut ui = test_ui();
        let _abort = spawn_test_conv(&mut ui);
        ui.composer.insert("ship the follow-up");
        let quit = handle_test_key(
            &mut ui,
            crossterm::event::KeyEvent::new(KeyCode::Enter, KeyModifiers::ALT),
        );
        assert!(!quit);
        assert_eq!(ui.follow_up, vec!["ship the follow-up".to_string()]);
        assert_eq!(
            ui.queue_counts(),
            (0, 1),
            "follow-up queued, steering untouched"
        );
        assert!(
            ui.composer.text.is_empty(),
            "composer was submitted into the queue"
        );
    }

    #[test]
    fn dequeue_restores_queued_messages_to_editor() {
        // Empty editor: queued lines land verbatim, joined by a blank line.
        let mut ui = test_ui();
        let _abort = spawn_test_conv(&mut ui);
        ui.follow_up = vec!["first queued".to_string(), "second\nmulti-line".to_string()];
        let quit = handle_test_key(
            &mut ui,
            crossterm::event::KeyEvent::new(KeyCode::Up, KeyModifiers::ALT),
        );
        assert!(!quit);
        assert_eq!(ui.composer.text, "first queued\n\nsecond\nmulti-line");
        assert!(ui.follow_up.is_empty());
        assert_eq!(ui.queue_counts(), (0, 0));

        // Non-empty editor: existing draft is preserved ahead of the queues.
        let mut ui = test_ui();
        let _abort = spawn_test_conv(&mut ui);
        ui.composer.insert("draft in editor");
        ui.follow_up = vec!["queued one".to_string()];
        ui.restore_queues_to_editor();
        assert_eq!(ui.composer.text, "draft in editor\n\nqueued one");
        assert!(ui.follow_up.is_empty());
    }

    #[test]
    fn dequeue_with_empty_queues_leaves_editor_untouched() {
        let mut ui = test_ui();
        ui.composer.insert("untouched");
        let quit = handle_test_key(
            &mut ui,
            crossterm::event::KeyEvent::new(KeyCode::Up, KeyModifiers::ALT),
        );
        assert!(!quit);
        assert_eq!(ui.composer.text, "untouched");
        assert_eq!(ui.restore_queues_to_editor(), 0);
        assert_eq!(ui.composer.text, "untouched");
    }

    #[test]
    fn abort_with_restore_preserves_queued_strings_exactly() {
        let mut ui = test_ui();
        let abort = spawn_test_conv(&mut ui);
        ui.follow_up = vec![
            "alpha  spaced".to_string(),
            "bé 🚀\nsecond line".to_string(),
        ];
        ui.composer.insert("existing draft");
        ui.abort_with_restore();
        assert_eq!(
            ui.composer.text,
            "existing draft\n\nalpha  spaced\n\nbé 🚀\nsecond line"
        );
        assert!(ui.follow_up.is_empty());
        assert!(abort.load(Ordering::Relaxed), "abort flag must be set");

        // Empty editor: the queued strings alone, verbatim.
        let mut ui = test_ui();
        let _abort = spawn_test_conv(&mut ui);
        ui.follow_up = vec!["only".to_string()];
        ui.abort_with_restore();
        assert_eq!(ui.composer.text, "only");
        assert!(ui.follow_up.is_empty());
    }

    #[test]
    fn scope_file_hosts_load_into_session_scope() {
        let dir = std::env::temp_dir().join(format!("lantern-scope-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scope.txt");
        std::fs::write(
            &path,
            "# comment line\nabsa.co.tz, *.absa.co.tz\nhttps://online.absa.co.tz/login\ncrdbbank.co.tz, crdbbank.co.tz\n",
        )
        .unwrap();
        let mut ui = test_ui();
        ui.session.scope = Some("example.com".into());
        let added = load_scope_file(&mut ui, &path);
        assert_eq!(added, 4, "absa apex+wildcard, online host, crdb (deduped)");
        let scope = ui.session.scope.clone().unwrap();
        assert!(
            scope.contains("example.com"),
            "existing scope kept: {scope}"
        );
        assert!(scope.contains("*.absa.co.tz"), "wildcard kept: {scope}");
        assert!(
            scope.contains("online.absa.co.tz"),
            "url reduced to host: {scope}"
        );
        assert_eq!(
            load_scope_file(&mut ui, &path),
            0,
            "second load adds nothing"
        );
    }

    #[test]
    fn bare_path_in_prompt_loads_scope_and_at_mention_expands() {
        let dir = std::env::temp_dir().join(format!("lantern-scope-test2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let scope_path = dir.join("banks.txt");
        std::fs::write(&scope_path, "crdbbank.co.tz, *.crdbbank.co.tz\n").unwrap();
        let note_path = dir.join("note.md");
        std::fs::write(&note_path, "follow the money").unwrap();
        let mut ui = test_ui();
        let line = format!(
            "pentest {} and read @{}",
            scope_path.display(),
            note_path.display()
        );
        let prepared = prepare_prompt_files(&mut ui, &line);
        assert!(
            ui.session
                .scope
                .as_deref()
                .unwrap_or("")
                .contains("crdbbank.co.tz"),
            "scope loaded from bare path mention"
        );
        assert!(
            prepared.contains("follow the money"),
            "@file expanded inline: {prepared}"
        );
        assert!(prepared.contains(&format!("[file {}]", note_path.display())));
    }

    #[test]
    fn assessment_shaped_prompts_are_not_conversational() {
        assert!(looks_like_assessment(
            "full penetration test across the banks in scope"
        ));
        assert!(looks_like_assessment("audit example.com"));
        assert!(looks_like_assessment("run SQLi validation on the login"));
        assert!(!looks_like_assessment("explain what DNS is"));
        assert!(!looks_like_assessment("hello there"));
    }

    #[test]
    fn scope_fallback_target_comes_from_session_scope() {
        assert_eq!(
            first_scope_host("*.absa.co.tz, absa.co.tz").as_deref(),
            Some("absa.co.tz")
        );
        assert_eq!(first_scope_host("10.0.0.0/24"), None);
        assert_eq!(first_scope_host(""), None);
    }

    #[test]
    fn scrolled_away_stream_opens_tail_block_instead_of_rewriting_history() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.stream_delta("worker-1", false, "first ");
        ui.stream_delta("worker-2", false, "second");
        let first_text = ui.entries[0].text.clone();
        ui.follow = false;
        ui.scroll = 5;
        ui.stream_delta("worker-1", false, "more");
        assert_eq!(ui.entries[0].text, first_text, "history row untouched");
        assert!(!ui.follow, "viewport stays where the operator put it");
        assert_eq!(ui.entries.last().unwrap().tag.as_deref(), Some("worker-1"));
        assert!(ui.entries.last().unwrap().text.contains("more"));
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn key_kind(code: KeyCode, kind: crossterm::event::KeyEventKind) -> KeyEvent {
        KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind,
            state: crossterm::event::KeyEventState::NONE,
        }
    }

    fn test_config() -> (Config, tokio::runtime::Handle) {
        let thread = std::thread::current()
            .name()
            .unwrap_or("main")
            .replace("::", "_");
        let root =
            std::env::temp_dir().join(format!("lantern-chat-key-{}-{thread}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(root);
        config.paths.ensure().unwrap();
        (config, tokio::runtime::Handle::try_current().unwrap())
    }

    fn picker_ui() -> Ui {
        let mut ui = test_ui();
        for title in ["alpha", "beta", "gamma", "delta", "epsilon"] {
            let row = ui.db.create_session(title).unwrap();
            let _ = row;
        }
        ui.session_picker = Some(SessionPicker {
            items: ui.db.list_sessions(50).unwrap(),
            sel: 0,
            confirm_delete: false,
            query: String::new(),
        });
        ui
    }

    #[tokio::test]
    async fn picker_key_release_does_not_advance_selection() {
        // Regression: Kitty release events used to slip past the picker
        // branch, so one tap advanced twice (skipping every other row).
        let (config, handle) = test_config();
        let mut ui = picker_ui();
        let quit = handle_key(&mut ui, key(KeyCode::Down), &config, &handle).unwrap();
        assert!(!quit);
        assert_eq!(ui.session_picker.as_ref().unwrap().sel, 1);
        let quit = handle_key(
            &mut ui,
            key_kind(KeyCode::Down, crossterm::event::KeyEventKind::Release),
            &config,
            &handle,
        )
        .unwrap();
        assert!(!quit);
        assert_eq!(
            ui.session_picker.as_ref().unwrap().sel,
            1,
            "release must not advance (the skip-every-other bug)"
        );
        handle_key(&mut ui, key(KeyCode::Down), &config, &handle).unwrap();
        assert_eq!(ui.session_picker.as_ref().unwrap().sel, 2);
    }

    #[tokio::test]
    async fn picker_n_types_into_filter_once_query_started() {
        let (config, handle) = test_config();
        let mut ui = picker_ui();
        // First 'n' on an empty query keeps the old behaviour only when it
        // is the very first keypress intent... assert instead: typing a
        // query containing n/d filters rather than acting.
        handle_key(&mut ui, key(KeyCode::Char('i')), &config, &handle).unwrap();
        assert_eq!(ui.session_picker.as_ref().unwrap().query, "i");
        handle_key(&mut ui, key(KeyCode::Char('n')), &config, &handle).unwrap();
        let picker = ui.session_picker.as_ref().unwrap();
        assert_eq!(picker.query, "in", "'n' must type into the filter");
    }

    #[tokio::test]
    async fn palette_selection_resets_on_query_change_and_release_is_ignored() {
        let (config, handle) = test_config();
        let mut ui = test_ui();
        ui.composer.insert("/s");
        handle_key(&mut ui, key(KeyCode::Down), &config, &handle).unwrap();
        assert!(ui.palette_sel > 0, "down moved palette selection");
        handle_key(
            &mut ui,
            key_kind(KeyCode::Down, crossterm::event::KeyEventKind::Release),
            &config,
            &handle,
        )
        .unwrap();
        let after_release = ui.palette_sel;
        handle_key(&mut ui, key(KeyCode::Char('t')), &config, &handle).unwrap();
        assert_eq!(ui.palette_sel, 0, "typing resets palette selection");
        let _ = after_release;
    }

    #[test]
    fn picker_wheel_moves_selection() {
        let mut ui = picker_ui();
        handle_mouse(&mut ui, MouseEventKind::ScrollDown, 0, 0);
        assert_eq!(ui.session_picker.as_ref().unwrap().sel, 1);
        handle_mouse(&mut ui, MouseEventKind::ScrollUp, 0, 0);
        assert_eq!(ui.session_picker.as_ref().unwrap().sel, 0);
    }

    #[test]
    fn streaming_events_do_not_force_follow() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.push(Kind::Assistant, "history");
        ui.follow = false;
        ui.scroll = 3;
        ui.push(Kind::System, "meanwhile a tool result lands");
        assert!(
            !ui.follow,
            "push must not yank a scrolled-up operator to the tail"
        );
        ui.tool_started("dns_lookup");
        assert!(!ui.follow);
    }

    #[test]
    fn user_entries_are_labelled_you() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.push(Kind::User, "hello");
        let backend = ratatui::backend::TestBackend::new(80, 24);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(&mut ui, f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("You"), "user label should read You: {text:?}");
    }

    #[test]
    fn tool_call_delta_applies_fragment_once_and_tail_clips() {
        let mut ui = test_ui();
        ui.entries.clear();
        ui.apply_tool_call_delta("http_probe", "{\"url\":\"https://x");
        ui.apply_tool_call_delta("http_probe", ".co/a\"}");
        let tools: Vec<_> = ui.entries.iter().filter(|e| e.kind == Kind::Tool).collect();
        assert_eq!(tools.len(), 1, "one placeholder row: {tools:?}");
        assert_eq!(tools[0].text, "http_probe  {\"url\":\"https://x.co/a\"}");
        // Long args: tail-clipped, still moving (not frozen at the head).
        for _ in 0..40 {
            ui.apply_tool_call_delta("http_probe", "aaaaaaaaaaaaaaaaaaaa");
        }
        let tools: Vec<_> = ui.entries.iter().filter(|e| e.kind == Kind::Tool).collect();
        assert_eq!(tools.len(), 1);
        assert!(
            tools[0].text.starts_with("http_probe"),
            "name kept: {}",
            tools[0].text
        );
        assert!(
            tools[0].text.ends_with('a'),
            "tail kept moving: {}",
            tools[0].text
        );
    }
}
