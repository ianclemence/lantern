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
use std::io::IsTerminal as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyModifiers,
    MouseButton, MouseEventKind,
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

    fn insert(&mut self, s: &str) {
        self.floor();
        self.delete_selection();
        let clean = s.replace("\r\n", "\n").replace('\r', "\n");
        self.text.insert_str(self.cursor, &clean);
        self.cursor += clean.len();
        self.hist_pos = None;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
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
        if self.delete_selection() {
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
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
    }

    fn kill_line(&mut self) {
        self.text.clear();
        self.cursor = 0;
        self.hist_pos = None;
        self.scroll = 0;
        self.selection_anchor = None;
        self.preferred_col = None;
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
        self.scroll = 0;
        self.preferred_col = None;
        true
    }

    fn delete_forward(&mut self) {
        self.floor();
        if self.delete_selection() {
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
            return;
        }
        let start = self.cursor;
        self.word_right();
        let end = self.cursor;
        self.cursor = start;
        self.text.drain(start..end);
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
    }

    fn delete_word_back(&mut self) {
        if self.delete_selection() {
            return;
        }
        let end = self.cursor;
        self.word_left();
        let start = self.cursor;
        self.text.drain(start..end);
        self.cursor = start;
        self.hist_pos = None;
        self.scroll = 0;
        self.preferred_col = None;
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
}

impl Entry {
    fn new(kind: Kind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
            status: Status::Idle,
            tag: None,
            meta: EntryMeta::default(),
        }
    }

    fn running(kind: Kind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
            status: Status::Running,
            tag: None,
            meta: EntryMeta::default(),
        }
    }

    fn glyph(&self) -> (&'static str, Color, &'static str) {
        match self.kind {
            Kind::User => ("❯", ACCENT, "YOU"),
            Kind::Assistant => ("◆", GREEN, "LANTERN"),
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
            && self.run.is_none()
            && self.composer.text.starts_with('/')
            && !is_complete_command(&self.composer.text)
    }

    fn push(&mut self, kind: Kind, text: impl Into<String>) {
        self.entries.push(Entry::new(kind, text));
        while self.entries.len() > ENTRY_CAP {
            self.entries.remove(0);
        }
        self.follow = true;
    }

    fn notice(&mut self, text: impl Into<String>) {
        self.push(Kind::System, text);
    }

    fn seal_stream(&mut self) {
        self.streaming = false;
    }

    /// Append a model step's text to the current assistant block, starting one
    /// when there is no open block. This is the transcript's streaming seam.
    fn stream_text(&mut self, role: &str, text: &str) {
        let text = text.trim();
        if text.is_empty() {
            return;
        }
        if self.streaming {
            if let Some(last) = self.entries.last_mut() {
                if last.kind == Kind::Assistant {
                    if !last.text.is_empty() {
                        last.text.push('\n');
                    }
                    last.text.push_str(text);
                    self.follow = true;
                    return;
                }
            }
        }
        self.push(Kind::Assistant, text);
        if let Some(entry) = self.entries.last_mut() {
            entry.tag = Some(role.to_string());
        }
        self.streaming = true;
    }

    fn tool_started(&mut self, text: impl Into<String>) {
        self.seal_stream();
        self.entries.push(Entry::running(Kind::Tool, text));
        while self.entries.len() > ENTRY_CAP {
            self.entries.remove(0);
        }
        self.follow = true;
    }

    /// Close the running tool line in place. Falling back to a new entry keeps
    /// the stream correct if another event slipped between start and finish.
    fn tool_finished(&mut self, name: &str, text: impl Into<String>, ok: bool) {
        let text = text.into();
        if let Some(last) = self.entries.last_mut() {
            if last.kind == Kind::Tool && last.status == Status::Running {
                last.text = text;
                last.status = if ok { Status::Done } else { Status::Failed };
                self.follow = true;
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
        self.follow = true;
    }

    fn push_entry(&mut self, entry: Entry) {
        self.entries.push(entry);
        while self.entries.len() > ENTRY_CAP {
            self.entries.remove(0);
        }
        self.follow = true;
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
                let summary = clip(summary.trim(), 160);
                let line = if summary.is_empty() {
                    format!("{name} · {}", duration(duration_ms))
                } else {
                    format!("{name} · {} · {summary}", duration(duration_ms))
                };
                self.tool_finished(&name, line, ok);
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
        "lantern chat v{}\nJust say what you want (e.g. \"assess example.com\") - I infer the target and scope. `/` commands · `?` keys · `/sessions` switches conversations.",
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

struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = execute!(
            std::io::stdout(),
            DisableBracketedPaste,
            event::DisableMouseCapture
        );
        ratatui::restore();
    }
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
    let show_sidebar = area.width >= 92 && area.height >= 18;
    let sidebar_w = if !show_sidebar {
        0
    } else if area.width >= 128 {
        38
    } else {
        32
    };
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
    // Text only grows (streaming) or is replaced together with a status/metadata
    // change (tool finish), so the length is the content signal. Hashing the
    // body on every tick cost more than the wrapping it protected.
    fnv1a(&mut h, &(entry.text.len() as u64).to_le_bytes());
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
        let entry_pieces = wrap_entry_text(entry, body_w, compact);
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
            let pieces = wrap_entry_text(entry, body_w, compact);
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
            let pieces = wrap_entry_text(entry, body_w, compact);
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
                cache.pieces[idx] = wrap_entry_text(entry, body_w, compact);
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
            if let Some(total) = refresh_cache(cache, &ui.entries, body_w, compact, &hashes) {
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
        _ => {}
    }
    out
}

fn wrap_entry_text(entry: &Entry, body_w: usize, _compact: bool) -> Vec<StyledLine> {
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

fn append_caret(line: &mut Line<'static>) {
    line.spans.push(Span::styled(
        "▊",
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
                    && entry.kind == Kind::Assistant
                    && tick % 10 < 6
                {
                    append_caret(&mut line);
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
        let pieces = wrap_entry_text(entry, body_w, compact);
        let n = pieces.len();
        for (i, piece) in pieces.iter().enumerate() {
            let mut line = build_entry_line(ui, entry, piece, i == 0, body_w, compact);
            if i + 1 == n
                && idx == last_idx
                && ui.streaming
                && entry.kind == Kind::Assistant
                && ui.tick % 10 < 6
            {
                append_caret(&mut line);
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
) -> (Rect, usize, usize, usize) {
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

fn draw_palette(ui: &Ui, frame: &mut Frame, area: Rect, composer: Rect) {
    let items = palette_matches(palette_query(ui));
    let n = items.len();
    let sel = ui.palette_sel.min(n.saturating_sub(1));
    let narrow = area.width < 72;
    let (rect, offset, end, _inner_h) = palette_geometry(area, composer, n, sel);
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
        " ↑↓ choose · Tab/Enter complete · Enter again run "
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
        plain("   Enter send / steer · Esc abort / close · Tab complete"),
        plain("   ↑↓ history / palette · PgUp PgDn scroll · End follow"),
        plain("   ^C abort or quit · ? / F1 this help"),
        plain("   Paste inserts at the cursor; multi-line paste is flattened"),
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
            ui.notice(format!(
                "target inferred: {}  ·  scope {} (from your instruction; /target and /scope override)",
                t.target, t.scope
            ));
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
        ui.notice("I couldn't find a target in that instruction. Name one (e.g. 'assess example.com') or use /target.");
        return;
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
    if let Some(w) = crate::ask::target_warning(&target, &parsed.contract.target_list()) {
        ui.notice(format!("note: {w}"));
    }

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
        "clear" => {
            ui.entries.clear();
            ui.scroll = 0;
            ui.follow = true;
            save_session(ui);
        }
        "quit" => return Ok(true),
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
                KeyCode::Char('n') if key.modifiers.is_empty() => action = Some(PickerAction::New),
                KeyCode::Char('d') if key.modifiers.is_empty() => {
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

    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match (&key.code, ctrl) {
        (KeyCode::Char('c'), true) | (KeyCode::Char('d'), true) => {
            let abort = ui.run.as_ref().map(|running| running.abort.clone());
            match abort {
                Some(flag) => {
                    // Only report the first press: a second Esc while the
                    // cancellation is propagating should not spam the view.
                    if !flag.swap(true, Ordering::Relaxed) {
                        ui.trail.push("■ aborting…".into());
                        ui.push(Kind::System, "aborting the running flow…".to_string());
                    }
                }
                None => return Ok(true),
            }
        }
        (KeyCode::Esc, _) => {
            if ui.palette_open() {
                ui.composer.kill_line();
            } else if let Some(flag) = ui.run.as_ref().map(|running| running.abort.clone()) {
                if !flag.swap(true, Ordering::Relaxed) {
                    ui.trail.push("■ aborting…".into());
                    ui.push(Kind::System, "aborting the running flow…".to_string());
                }
            } else if ui.composer.text.is_empty() {
                return Ok(true);
            } else {
                ui.composer.kill_line();
            }
        }
        (KeyCode::Enter, _) if key.modifiers.contains(KeyModifiers::SHIFT) => {
            ui.composer.insert("\n");
        }
        (KeyCode::Enter, _) => {
            if ui.palette_open() {
                let query = ui.composer.text.clone();
                let q = first_word(query.trim_start_matches('/'));
                let items = palette_matches(q);
                if items.is_empty() {
                    ui.composer.kill_line();
                    ui.notice("no matching command (try /help)");
                    return Ok(false);
                }
                let next = palette_complete(&ui.composer.text, ui.palette_sel);
                ui.composer.text = next;
                ui.composer.cursor = ui.composer.text.len();
                ui.palette_sel = 0;
                return Ok(false);
            }
            let Some(line) = ui.composer.submit() else {
                return Ok(false);
            };
            // A completed slash command is dispatched here, after the popup
            // has closed. This is the second Enter in the complete-then-send
            // flow; it also makes a manually typed full command run directly.
            if line.starts_with('/') {
                let quit = run_command(ui, config, &line, handle)?;
                save_session(ui);
                return Ok(quit);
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
                ui.push(Kind::User, line);
                return Ok(false);
            }
            submit_instruction(ui, config, line, handle.clone());
        }
        (KeyCode::Tab, _) => {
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
            }
        }
        (KeyCode::Up, _) if key.modifiers.contains(KeyModifiers::CONTROL) => {
            ui.composer.scroll_up(1);
        }
        (KeyCode::Down, _) if key.modifiers.contains(KeyModifiers::CONTROL) => {
            ui.composer.scroll_down(1);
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
            if ui.palette_open() {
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
            if ui.palette_open() {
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
        (KeyCode::Backspace, _) => ui.composer.backspace(),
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
        (KeyCode::Char('u'), true) => ui.composer.kill_line(),
        (KeyCode::Char(c), false) => ui.composer.insert(&c.to_string()),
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
    let mut terminal: DefaultTerminal = ratatui::init();
    if let Err(e) = execute!(
        std::io::stdout(),
        event::EnableMouseCapture,
        EnableBracketedPaste
    ) {
        ratatui::restore();
        return Err(e.into());
    }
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

    while !quit {
        ui.tick = ui.tick.wrapping_add(1);
        // Drain progress and collect a finished flow.
        if ui.run.is_some() {
            let mut events = Vec::new();
            if let Some(running) = &mut ui.run {
                while let Ok(ev) = running.progress_rx.try_recv() {
                    events.push(ev);
                }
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
                let joined = running.handle.join();
                let Ok(FlowDone { agent, result }) = joined else {
                    ui.push(Kind::Error, "flow worker stopped unexpectedly");
                    ui.trail.clear();
                    continue;
                };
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

        // Draw after progress is applied so a tool call appears in the same
        // frame the agent reports it, not one tick later.
        terminal.draw(|f| draw(&mut ui, f))?;

        if !event::poll(Duration::from_millis(50))? {
            continue;
        }
        let key = match event::read()? {
            Event::Key(key) => key,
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
                continue;
            }
            Event::Paste(text) => {
                paste_into(&mut ui, &text);
                continue;
            }
            _ => continue,
        };
        if handle_key(&mut ui, key, &config, &handle)? {
            quit = true;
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
            if ui.palette_open() {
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
            if ui.palette_open() {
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
/// dispatches: the next Enter sends the completed line, matching the keyboard
/// complete-then-send flow.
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
    let (rect, offset, _end, inner_h) = palette_geometry(ui.last_area, ui.last_composer, n, sel);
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

fn submit_instruction(ui: &mut Ui, config: &Config, line: String, handle: tokio::runtime::Handle) {
    if line.len() > MAX_PROMPT_BYTES {
        ui.notice(format!(
            "instruction is {} bytes (cap {MAX_PROMPT_BYTES}): shorten it or use `lantern ask --file`",
            line.len()
        ));
        return;
    }
    if ui.session_row.title == "Untitled" || ui.session_row.title.trim().is_empty() {
        ui.session_row.title = clip(&line, 60);
    }
    ui.push(Kind::User, line.clone());
    // Prompt-first: if the operator has not named a target, take it from the
    // instruction before the intent card is built, so the warning and the
    // header already show the real destination.
    infer_route(ui, &line);
    let parsed = intent::parse_intent(&line);
    let (effective, gate_warning) = intent::resolve_offensive(ui.session.offensive, &parsed);

    // Quiet by default: the header already says RECON or ACTIVE. Only say it
    // when the instruction itself changed the reading, or detected a profile.
    if parsed.defensive_only {
        ui.notice("intent: reconnaissance only (the prompt restrains it)");
    } else if parsed.wants_offensive {
        ui.notice("intent: active testing requested");
    }
    if parsed.engagement_profile != intent::EngagementProfile::General {
        ui.notice(format!("profile: {:?}", parsed.engagement_profile));
    }
    if let Some(w) = crate::ask::target_warning(
        ui.session.target.as_deref().unwrap_or(""),
        &parsed.contract.target_list(),
    ) {
        ui.notice(format!("note: {w}"));
    }

    let asks_active = parsed.wants_offensive && !parsed.defensive_only;
    if gate_warning.is_some() && asks_active && !ui.session.offensive {
        ui.approval = Some((1, PendingFlow { instruction: line }));
        return;
    }
    if let Some(w) = gate_warning {
        ui.notice(format!("note: {w}"));
    }
    if effective {
        ui.notice("offensive: allowed for this flow");
    }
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
        let (rect, _, _, _) = palette_geometry(ui.last_area, ui.last_composer, items.len(), 0);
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
            let _ = wrap_entry_text(ui.entries.last().unwrap(), 105, false);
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
}
