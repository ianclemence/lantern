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
    MouseEventKind,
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

#[derive(Debug, Default)]
struct Composer {
    text: String,
    /// Byte index, always a char boundary.
    cursor: usize,
    history: Vec<String>,
    hist_pos: Option<usize>,
    saved: String,
}

/// Largest byte index `<= i` that lands on a `char` boundary.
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
        let clean: String = s.chars().map(|c| if c == '\n' { ' ' } else { c }).collect();
        self.text.insert_str(self.cursor, &clean);
        self.cursor += clean.len();
        self.hist_pos = None;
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
    }

    fn backspace(&mut self) {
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
        self.text.drain(prev..self.cursor);
        self.cursor = prev;
        self.hist_pos = None;
    }

    fn kill_line(&mut self) {
        self.text.clear();
        self.cursor = 0;
        self.hist_pos = None;
    }

    fn submit(&mut self) -> Option<String> {
        let line = self.text.trim().to_string();
        self.text.clear();
        self.cursor = 0;
        self.hist_pos = None;
        self.saved.clear();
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
    }

    fn cursor_width(&self) -> usize {
        let end = floor_char_boundary(&self.text, self.cursor).min(self.text.len());
        UnicodeWidthStr::width(&self.text[..end])
    }
}

/// Normalize pasted text for a single-line composer: CRLF/CR become spaces,
/// tabs become four spaces, other control characters are dropped, and the
/// result is truncated at a character boundary if it would exceed `max`.
fn sanitize_paste(text: &str, max: usize) -> (String, bool) {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut flat = String::new();
    for (i, line) in normalized.split('\n').enumerate() {
        if i > 0 {
            flat.push(' ');
        }
        for c in line.chars() {
            match c {
                '\t' => flat.push_str("    "),
                c if c.is_control() => {}
                c => flat.push(c),
            }
        }
    }
    if flat.len() <= max {
        return (flat, false);
    }
    let mut end = max.min(flat.len());
    while end > 0 && !flat.is_char_boundary(end) {
        end -= 1;
    }
    flat.truncate(end);
    (flat, true)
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

/// What Enter on the palette should do. A partially typed command is
/// *completed*, never executed: the first Enter puts `/name ` in the composer,
/// and only an exact command name (or one with arguments) runs.
fn palette_enter(text: &str, sel: usize) -> (String, bool) {
    let query = text.trim_start_matches('/');
    let q = first_word(query).to_ascii_lowercase();
    let items = palette_matches(&q);
    if items.is_empty() {
        return (text.to_string(), false);
    }
    let picked = palette_pick(&items, text, sel);
    let cmd = &COMMANDS[picked];
    let exact = cmd.name.eq_ignore_ascii_case(&q);
    let has_args = text.split_whitespace().count() > 1;
    if exact && (!cmd.needs_args || has_args) {
        (text.to_string(), true)
    } else {
        (format!("/{} ", cmd.name), false)
    }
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
    Success,
    Error,
    Finding,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Entry {
    kind: Kind,
    text: String,
}

impl Entry {
    fn new(kind: Kind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
        }
    }

    fn glyph(&self) -> (&'static str, Color, &'static str) {
        match self.kind {
            Kind::User => ("❯", ACCENT, "you"),
            Kind::Assistant => ("◆", GREEN, "lantern"),
            Kind::System => ("·", MUTED, "system"),
            Kind::Success => ("✓", GREEN, "done"),
            Kind::Error => ("!", RED, "error"),
            Kind::Finding => ("▲", RED, "finding"),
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
    steps: usize,
    tools: usize,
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
    startup: String,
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
            startup,
        }
    }

    fn palette_open(&self) -> bool {
        self.approval.is_none() && self.run.is_none() && self.composer.text.starts_with('/')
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

    /// Apply one progress event: transcript milestones, sidebar detail.
    fn on_progress(&mut self, ev: ProgressEvent) {
        let Some(run) = &mut self.run else { return };
        match ev {
            ProgressEvent::PlanStarted => {
                run.role = "planning".into();
                self.trail.push("◇ plan".into());
            }
            ProgressEvent::RoleStarted(id) => {
                run.role = id.as_str().to_string();
                self.trail.push(format!("◆ {}", id.as_str()));
                self.push(Kind::System, format!("role started — {}", id.as_str()));
            }
            ProgressEvent::ToolCalled(name) => {
                run.tools += 1;
                self.trail.push(format!("  → {name}"));
            }
            ProgressEvent::RoleFinished { role, steps, error } => {
                run.steps += steps;
                let mark = if error { "!" } else { "✓" };
                self.trail
                    .push(format!("{mark} {} · {steps} steps", role.as_str()));
            }
            ProgressEvent::DelegateStarted { parent, objective } => {
                self.trail.push(delegate_started_line(parent, &objective));
            }
            ProgressEvent::DelegatedToolCalled(name) => {
                run.tools += 1;
                self.trail.push(delegated_tool_line(&name));
            }
            ProgressEvent::DelegateFinished { steps, error } => {
                self.trail.push(delegate_finished_line(steps, error));
            }
        }
        while self.trail.len() > TRAIL_CAP {
            self.trail.remove(0);
        }
    }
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

fn n_gt_zero(n: usize) -> bool {
    n > 0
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

/// Load a session row into the live UI state.
fn apply_row(ui: &mut Ui, row: SessionRow) {
    ui.session = config_from_row(&row);
    ui.entries = serde_json::from_str(&row.transcript).unwrap_or_default();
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
    let row = ui.db.create_session(title)?;
    ui.session = Session::default();
    apply_row(ui, row);
    ui.entries.clear();
    ui.push(Kind::Assistant, welcome_text());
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
        let row = ui.db.create_session("Untitled")?;
        ui.session = Session::default();
        apply_row(ui, row);
        ui.entries.clear();
        ui.push(Kind::Assistant, welcome_text());
        save_session(ui);
    } else {
        ui.notice(format!("deleted session {id}"));
    }
    Ok(())
}

fn delegate_started_line(parent: RoleId, objective: &str) -> String {
    format!("  ↳ {} delegates: \"{objective}\"", parent.as_str())
}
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
    const FRAMES: [&str; 8] = ["◐", "◓", "◑", "◒", "◐", "◓", "◑", "◒"];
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
    let composer_h = if area.height >= 16 { 4 } else { 3 };

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(header_h),
            Constraint::Fill(1),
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

    let cursor = draw_composer(ui, frame, rows[2], compact);

    if ui.show_help {
        draw_help(ui, frame, area);
    } else if ui.approval.is_some() {
        draw_approval(ui, frame, area);
    } else if ui.session_picker.is_some() {
        draw_session_picker(ui, frame, area, rows[2]);
    } else if ui.palette_open() {
        draw_palette(ui, frame, area, rows[2]);
    }

    // Paint the cursor last, after every overlay, so it cannot be hidden by a
    // widget drawn on top of the composer.
    if !ui.show_help && ui.approval.is_none() {
        if let Some((x, y)) = cursor {
            frame.set_cursor_position((x, y));
        }
    }
}

fn draw_header(ui: &Ui, frame: &mut Frame, area: Rect, compact: bool) {
    if compact {
        let mut spans = vec![
            Span::styled("◆ ", Style::default().fg(ACCENT)),
            Span::styled(
                "LANTERN",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            mode_badge(ui),
            Span::raw(" "),
        ];
        // On a phone-width terminal the target is more useful than the model;
        // /status still shows the full model and effort.
        if area.width < 54 {
            if let Some(target) = &ui.session.target {
                spans.push(Span::styled(clip(target, 28), Style::default().fg(ACCENT)));
            } else {
                spans.push(Span::styled(
                    format!(
                        "{}#{}",
                        clip(&ui.model, 16),
                        ui.effort
                            .map(|e| e.to_string())
                            .unwrap_or_else(|| "default".into())
                    ),
                    Style::default().fg(Color::White),
                ));
            }
        } else {
            spans.push(Span::styled(
                clip(&ui.model, 20),
                Style::default().fg(Color::White),
            ));
            spans.push(Span::styled(
                format!(
                    "#{}",
                    ui.effort
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "default".into())
                ),
                Style::default().fg(AMBER),
            ));
            if let Some(target) = &ui.session.target {
                spans.push(Span::styled(
                    format!("  {target}"),
                    Style::default().fg(ACCENT),
                ));
            }
        }
        if let Some(run) = &ui.run {
            spans.push(Span::styled(
                format!("  {} {}", spinner(ui.tick), run.role),
                Style::default().fg(AMBER),
            ));
        }
        frame.render_widget(
            Paragraph::new(Line::from(spans)),
            Rect {
                x: area.x,
                y: area.y,
                width: area.width,
                height: 1,
            },
        );
        return;
    }

    let left = Line::from(vec![
        Span::styled(
            "◆ LANTERN",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("  v{}", env!("CARGO_PKG_VERSION")),
            Style::default().fg(DIM),
        ),
        Span::raw("   "),
        Span::styled(
            format!("{}:{}", ui.provider, ui.model),
            Style::default().fg(Color::White),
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
    ]);
    let mut right_spans = vec![mode_badge(ui)];
    if ui.session.offensive && !ui.session.dry_run {
        right_spans.push(Span::styled(
            "  gated tools allowed",
            Style::default().fg(RED),
        ));
    }
    let status = if let Some(run) = &ui.run {
        let secs = run.started.elapsed().as_secs();
        Span::styled(
            format!(
                "  {} {} · {} steps · {} tools · {:02}:{:02}",
                spinner(ui.tick),
                run.role,
                run.steps,
                run.tools,
                secs / 60,
                secs % 60
            ),
            Style::default().fg(AMBER),
        )
    } else {
        Span::styled("  idle", Style::default().fg(MUTED))
    };
    right_spans.push(status);
    let right = Line::from(right_spans).alignment(Alignment::Right);
    let split = area.width * 2 / 3;
    frame.render_widget(
        Paragraph::new(left),
        Rect {
            x: area.x,
            y: area.y,
            width: split,
            height: 1,
        },
    );
    frame.render_widget(
        Paragraph::new(right),
        Rect {
            x: area.x + split,
            y: area.y,
            width: area.width - split,
            height: 1,
        },
    );

    let target = ui
        .session
        .target
        .clone()
        .unwrap_or_else(|| "no target".into());
    let scope = ui
        .session
        .scope
        .clone()
        .unwrap_or_else(|| "no scope".into());
    let roles = ui
        .session
        .roles
        .clone()
        .unwrap_or_else(|| "full pipeline".into());
    let steps = ui
        .session
        .steps
        .map(|s| format!("≤{s}/role"))
        .unwrap_or_else(|| "role defaults".into());
    let line2 = Line::from(vec![
        Span::styled(" target ", Style::default().fg(DIM)),
        Span::styled(clip(&target, 46), Style::default().fg(ACCENT)),
        Span::styled("  scope ", Style::default().fg(DIM)),
        Span::styled(clip(&scope, 46), Style::default().fg(Color::White)),
        Span::styled("  roles ", Style::default().fg(DIM)),
        Span::styled(clip(&roles, 40), Style::default().fg(MUTED)),
        Span::styled("  ", Style::default()),
        Span::styled(" steps ", Style::default().fg(DIM)),
        Span::styled(steps, Style::default().fg(MUTED)),
    ]);
    frame.render_widget(
        Paragraph::new(line2),
        Rect {
            x: area.x,
            y: area.y + 1,
            width: area.width,
            height: 1,
        },
    );
}

fn transcript_lines(ui: &Ui, width: usize, compact: bool) -> Vec<Line<'static>> {
    let width = width.max(12);
    let body_w = width.saturating_sub(if compact { 4 } else { 14 });
    let mut lines: Vec<Line<'static>> = Vec::new();
    for entry in &ui.entries {
        let (glyph, color, label) = entry.glyph();
        let mut first = true;
        for raw in entry.text.lines() {
            for piece in wrap_line(raw, body_w) {
                if compact {
                    let prefix = if first {
                        format!(" {glyph} ")
                    } else {
                        "   ".into()
                    };
                    lines.push(Line::from(vec![
                        Span::styled(prefix, Style::default().fg(color)),
                        Span::styled(piece, Style::default().fg(Color::Rgb(220, 226, 234))),
                    ]));
                } else if first {
                    lines.push(Line::from(vec![
                        Span::styled(format!(" {glyph} "), Style::default().fg(color)),
                        Span::styled(
                            format!("{label:<9}"),
                            Style::default().fg(color).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(piece, Style::default().fg(Color::Rgb(220, 226, 234))),
                    ]));
                } else {
                    lines.push(Line::from(vec![
                        Span::raw("   "),
                        Span::raw("         "),
                        Span::styled(piece, Style::default().fg(Color::Rgb(200, 208, 218))),
                    ]));
                }
                first = false;
            }
        }
        if entry.text.is_empty() {
            lines.push(Line::default());
        }
        lines.push(Line::default());
    }
    lines
}

fn draw_transcript(ui: &mut Ui, frame: &mut Frame, area: Rect, compact: bool) {
    if area.height == 0 || area.width == 0 {
        return;
    }
    let lines = transcript_lines(ui, area.width as usize, compact);
    let total = lines.len();
    let view = area.height as usize;
    let max_scroll = total.saturating_sub(view);
    if ui.follow {
        ui.scroll = max_scroll;
    } else {
        ui.scroll = ui.scroll.min(max_scroll);
    }
    let show_bar = total > view && area.width > 2;
    let text_area = Rect {
        x: area.x,
        y: area.y,
        width: area.width.saturating_sub(u16::from(show_bar)),
        height: area.height,
    };
    let paragraph = Paragraph::new(lines)
        .style(Style::default().bg(PANEL_BG))
        .scroll((ui.scroll.min(u16::MAX as usize) as u16, 0));
    frame.render_widget(paragraph, text_area);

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
        lines.push(Line::from(Span::styled(
            format!(" {title}"),
            Style::default().fg(DIM).add_modifier(Modifier::BOLD),
        )));
    };

    section(&mut lines, "TARGET");
    for l in wrap_line(
        &ui.session
            .target
            .clone()
            .unwrap_or_else(|| "not set".into()),
        width,
    )
    .into_iter()
    .take(3)
    {
        lines.push(Line::from(Span::styled(l, Style::default().fg(ACCENT))));
    }
    section(&mut lines, "SCOPE");
    for l in wrap_line(
        &ui.session.scope.clone().unwrap_or_else(|| "not set".into()),
        width,
    )
    .into_iter()
    .take(3)
    {
        lines.push(Line::from(Span::styled(
            l,
            Style::default().fg(Color::White),
        )));
    }

    section(&mut lines, "ACTIVITY");
    if ui.trail.is_empty() {
        lines.push(Line::from(Span::styled(
            " waiting for an instruction",
            Style::default().fg(MUTED),
        )));
    }
    for t in ui.trail.iter().rev().take(8).rev() {
        lines.push(Line::from(Span::styled(
            clip(t, width),
            Style::default().fg(MUTED),
        )));
    }

    if let Some(u) = &ui.usage {
        section(&mut lines, "LAST RUN");
        lines.push(Line::from(Span::styled(
            format!(" {} findings · {} steps", u.findings, u.steps),
            Style::default().fg(if u.findings > 0 { RED } else { GREEN }),
        )));
        lines.push(Line::from(Span::styled(
            format!(" {} tools · {:.1}s", u.tools, u.elapsed_ms as f64 / 1000.0),
            Style::default().fg(MUTED),
        )));
        lines.push(Line::from(Span::styled(
            format!(
                " {} in / {} out · ctx {}",
                u.input, u.output, u.peak_context
            ),
            Style::default().fg(MUTED),
        )));
        if let Some(path) = &u.report {
            lines.push(Line::from(Span::styled(
                clip(path, width),
                Style::default().fg(DIM),
            )));
        }
    }

    section(&mut lines, "BUDGET");
    for l in wrap_line(&ui.startup, width).into_iter().take(2) {
        lines.push(Line::from(Span::styled(l, Style::default().fg(DIM))));
    }

    section(&mut lines, "KEYS");
    for k in [
        "Enter  send / steer",
        "Esc    abort / clear",
        "PgUp↓  scroll transcript",
        "End    follow output",
        "/      command palette",
        "? / F1 keys",
        "^C     quit",
    ] {
        lines.push(Line::from(Span::styled(k, Style::default().fg(DIM))));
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

fn draw_composer(ui: &mut Ui, frame: &mut Frame, area: Rect, compact: bool) -> Option<(u16, u16)> {
    // A 3-row composer is border + input + border; the hint is only added
    // when the terminal can spare a fourth row. Never let a fixed split steal
    // the input line on a short mobile terminal.
    if area.height < 3 {
        let input = Rect {
            x: area.x,
            y: area.y,
            width: area.width,
            height: 1,
        };
        let visible = ui.composer.text.as_str();
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled("❯ ", Style::default().fg(ACCENT)),
                Span::styled(visible.to_string(), Style::default().fg(Color::White)),
            ])),
            input,
        );
        return Some((area.x + 2 + ui.composer.cursor_width() as u16, area.y));
    }
    let block_h = 3.min(area.height);
    let hint_h = area.height.saturating_sub(block_h);
    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(block_h), Constraint::Length(hint_h)])
        .split(area);
    let block = panel("message");
    let inner = block.inner(parts[0]);
    frame.render_widget(block, parts[0]);
    if inner.height == 0 {
        return None;
    }
    let input_area = Rect {
        x: inner.x + 1,
        y: inner.y,
        width: inner.width.saturating_sub(1),
        height: 1,
    };

    let prompt_w = 2usize;
    let avail = input_area.width as usize;
    let full_w = ui.composer.cursor_width();
    let inner_w = avail.saturating_sub(prompt_w).max(1);
    let skip_w = full_w.saturating_sub(inner_w.saturating_sub(1));
    let mut acc = 0usize;
    let mut start = ui.composer.text.len();
    for (i, c) in ui.composer.text.char_indices() {
        let cw = unicode_width::UnicodeWidthChar::width(c).unwrap_or(1);
        if acc + cw > skip_w {
            start = i;
            break;
        }
        acc += cw;
    }
    let visible = if skip_w == 0 {
        ui.composer.text.as_str()
    } else {
        &ui.composer.text[start..]
    };
    let cursor_x = (prompt_w + full_w.saturating_sub(acc)) as u16;

    let body = if visible.is_empty() {
        Span::styled(
            if compact {
                "ask anything…"
            } else {
                "ask anything — / commands · ? keys"
            },
            Style::default().fg(DIM),
        )
    } else {
        Span::styled(
            visible.to_string(),
            Style::default().fg(Color::Rgb(235, 238, 244)),
        )
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                "❯ ",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            body,
        ])),
        input_area,
    );

    let hint = if compact {
        if ui.run.is_some() {
            " Enter steer · Esc abort · ^C"
        } else {
            " Enter send · / cmds · ? help"
        }
    } else if ui.run.is_some() {
        " Enter steer · Esc abort · PgUp scroll · ^C abort"
    } else if ui.composer.text.starts_with('/') {
        " ↑↓ choose · Tab complete · Enter run · Esc close"
    } else {
        " Enter send · / commands · ? help · Esc quit"
    };
    if parts[1].height > 0 {
        frame.render_widget(
            Paragraph::new(Span::styled(hint, Style::default().fg(DIM))),
            Rect {
                x: parts[1].x + 1,
                y: parts[1].y,
                width: parts[1].width.saturating_sub(2),
                height: 1,
            },
        );
    }

    Some((
        input_area.x + cursor_x.min(input_area.width.saturating_sub(1)),
        input_area.y,
    ))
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

fn draw_palette(ui: &Ui, frame: &mut Frame, area: Rect, composer: Rect) {
    let items = palette_matches(palette_query(ui));
    let n = items.len();
    let sel = ui.palette_sel.min(n.saturating_sub(1));
    let narrow = area.width < 72;

    // Use the space above the composer, not a fixed twelve rows: the palette
    // should show as much of the list as the terminal can afford, and scroll
    // when it cannot. On mobile-width terminals it uses the full width.
    let max_h = area
        .height
        .saturating_sub(if narrow { 5 } else { 9 })
        .max(4);
    let h = ((n as u16).saturating_add(2)).clamp(4, max_h);
    let width = if narrow {
        area.width.saturating_sub(2)
    } else {
        composer.width.saturating_sub(2).min(88)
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
    let title = if n == 0 {
        "commands · no matches".to_string()
    } else if narrow {
        format!("commands {}/{}", sel + 1, n)
    } else {
        format!("commands · {}-{} of {n}", offset + 1, end)
    };
    let hint = if narrow {
        " ↑↓ · PgUp/Dn · Enter "
    } else {
        " ↑↓ choose · PgUp/PgDn jump · Tab complete · Enter run "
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
                    Span::styled(format!(" /{:<12}", c.name), Style::default().fg(ACCENT)),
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
                .bg(ACCENT)
                .fg(Color::Black)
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
    let width = if narrow {
        area.width.saturating_sub(2)
    } else {
        composer.width.saturating_sub(2).min(96)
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
    } else {
        format!("sessions · {}/{}", sel + 1, n)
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
            let date = lantern_core::timeutil::rfc3339(s.updated_at);
            if narrow {
                ListItem::new(Line::from(Span::styled(
                    format!("{current} {}", clip(&s.title, 30)),
                    Style::default().fg(ACCENT),
                )))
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
                .bg(ACCENT)
                .fg(Color::Black)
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
    let rect = centered(area, 68, if narrow { 12 } else { 10 });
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
    let rect = centered(area, 82, 24);
    frame.render_widget(Clear, rect);
    let block = panel("help").title_bottom(Span::styled(
        " ↑↓ / PgUp·PgDn scroll · Esc close ",
        Style::default().fg(DIM),
    ));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    let lines = vec![
        Line::from(Span::styled(
            "SESSION",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )),
        Line::from("  /target <host>        set the target"),
        Line::from("  /scope <spec>         hosts, CIDRs, domains (comma separated)"),
        Line::from("  /roles <list>         researcher,pentester,coder,reflector"),
        Line::from("  /offensive on|off     gated tools for this session"),
        Line::from("  /dry-run on|off       scripted provider, nothing spent"),
        Line::from("  /steps <n>            cap steps per role"),
        Line::from("  /new [title]          start a fresh session (history is kept)"),
        Line::from("  /sessions             switch sessions (aliases /resume, /continue)"),
        Line::from("  /rename <title>       rename the current session"),
        Line::from("  /delete-session [id]  delete a session transcript"),
        Line::default(),
        Line::from(Span::styled(
            "MODEL",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )),
        Line::from("  /model [provider:model]   show or switch"),
        Line::from("  /models                   live provider model lists"),
        Line::from("  /effort [level]           off…max, or default"),
        Line::default(),
        Line::from(Span::styled(
            "DATA",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )),
        Line::from("  /flows  /memory  /skills  /status  /delete  /clear"),
        Line::from("  /sessions  /new  /rename  /delete-session"),
        Line::default(),
        Line::from(Span::styled(
            "KEYS",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )),
        Line::from("  Enter send/steer · Esc abort/close · Tab complete"),
        Line::from("  ↑↓ history/palette · PgUp/PgDn scroll · End follow"),
        Line::from("  ^C abort or quit · ?/F1 this help"),
        Line::from("  Paste inserts at the cursor; multi-line paste is flattened"),
        Line::default(),
        Line::from(Span::styled(
            "  press Esc or Enter to close",
            Style::default().fg(DIM),
        )),
    ];
    let view = inner.height as usize;
    let max_scroll = lines.len().saturating_sub(view);
    let scroll = ui.help_scroll.min(max_scroll);
    frame.render_widget(
        Paragraph::new(lines)
            .scroll((scroll.min(u16::MAX as usize) as u16, 0))
            .wrap(Wrap { trim: true }),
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
    let roles = match crate::run::parse_roles(ui.session.roles.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            ui.notice(format!("roles rejected: {e:#} (/roles to fix)"));
            return;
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
        .roles(roles);
    opts.max_steps = ui.session.steps;
    opts.session_id = Some(ui.session_row.id.clone());
    opts.extra_steps = parsed.step_boosts();
    opts.engagement_profile = parsed.engagement_profile;
    opts.directive = Some(instruction.to_string());

    let (progress_tx, progress_rx) = tokio::sync::mpsc::unbounded_channel();
    opts.progress = Some(Arc::new(move |ev| {
        let _ = progress_tx.send(ev);
    }));
    let abort = Arc::new(AtomicBool::new(false));
    opts.abort = Some(abort.clone());
    let steering = Arc::new(std::sync::Mutex::new(Vec::new()));
    opts.steering = Some(steering.clone());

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
        steps: 0,
        tools: 0,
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
                    text.push_str(&format!("{:<26} {:<10} {}\n", f.id, f.status, f.target));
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
            text.push_str(&format!(
                "… and {} ported playbooks (lantern skills list)",
                lantern_skills::ported().len()
            ));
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
                start_flow(ui, &config, &pending.instruction, allow, handle.clone());
            }
            None => {
                ui.approval = Some((sel, pending));
            }
        }
        return Ok(false);
    }

    // Session picker owns the keyboard while it is up. Typing filters the
    // list (OpenCode-style), so the input never feels dead; every action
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
            if let Some(running) = &ui.run {
                running.abort.store(true, Ordering::Relaxed);
                ui.trail.push("■ aborting…".into());
            } else {
                return Ok(true);
            }
        }
        (KeyCode::Esc, _) => {
            if ui.palette_open() {
                ui.composer.kill_line();
            } else if let Some(running) = &ui.run {
                running.abort.store(true, Ordering::Relaxed);
                ui.trail.push("■ aborting…".into());
            } else if ui.composer.text.is_empty() {
                return Ok(true);
            } else {
                ui.composer.kill_line();
            }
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
                let (next, run) = palette_enter(&ui.composer.text, ui.palette_sel);
                if !run {
                    ui.composer.text = next;
                    ui.composer.cursor = ui.composer.text.len();
                    ui.palette_sel = 0;
                    return Ok(false);
                }
                let line = ui.composer.submit().unwrap_or_default();
                ui.palette_sel = 0;
                let quit = run_command(ui, config, &line, handle)?;
                save_session(ui);
                if quit {
                    return Ok(true);
                }
                return Ok(false);
            }
            let Some(line) = ui.composer.submit() else {
                return Ok(false);
            };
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
        (KeyCode::Up, _) => {
            if ui.palette_open() {
                let n = palette_matches(palette_query(&ui)).len();
                if n > 0 {
                    ui.palette_sel = (ui.palette_sel + n - 1) % n;
                }
            } else {
                ui.composer.recall(true);
            }
        }
        (KeyCode::Down, _) => {
            if ui.palette_open() {
                let n = palette_matches(palette_query(&ui)).len();
                if n > 0 {
                    ui.palette_sel = (ui.palette_sel + 1) % n;
                }
            } else {
                ui.composer.recall(false);
            }
        }
        (KeyCode::PageUp, _) => {
            if ui.palette_open() {
                let n = palette_matches(palette_query(&ui)).len();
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
                let n = palette_matches(palette_query(&ui)).len();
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
            } else {
                ui.composer.cursor = ui.composer.text.len();
            }
        }
        (KeyCode::Home, _) => {
            if ui.composer.text.is_empty() {
                ui.follow = false;
                ui.scroll = 0;
            } else {
                ui.composer.cursor = 0;
            }
        }
        (KeyCode::F(1), _) => ui.show_help = true,
        (KeyCode::Char('?'), false) if ui.composer.text.is_empty() => ui.show_help = true,
        (KeyCode::Left, _) => ui.composer.move_left(),
        (KeyCode::Right, _) => ui.composer.move_right(),
        (KeyCode::Backspace, _) => ui.composer.backspace(),
        (KeyCode::Delete, _) => {
            ui.composer.move_right();
            ui.composer.backspace();
        }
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
    let selected = match session_id {
        Some(id) => Some(db.get_session(&id)?.ok_or_else(|| {
            anyhow::anyhow!("no such session: {id} (see `lantern session list`)")
        })?),
        None if continue_session => db.latest_session()?,
        None => None,
    };
    let row = match selected {
        Some(mut row) => {
            // Explicit CLI flags override the saved session configuration.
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
        None => {
            let mut row = db.create_session("Untitled")?;
            row.target = session.target.clone();
            row.scope = session.scope.clone();
            row.roles = session.roles.clone();
            row.offensive = session.offensive;
            row.dry_run = session.dry_run;
            row.steps = session.steps;
            row
        }
    };
    let mut ui = Ui::new(&config, config_from_row(&row), model, startup, db, row);
    ui.entries = serde_json::from_str(&ui.session_row.transcript).unwrap_or_default();
    if ui.entries.is_empty() {
        ui.push(Kind::Assistant, welcome_text());
    }
    save_session(&mut ui);

    let handle = tokio::runtime::Handle::try_current()?;
    let mut quit = false;

    while !quit {
        ui.tick = ui.tick.wrapping_add(1);
        terminal.draw(|f| draw(&mut ui, f))?;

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
                        ui.push(Kind::Assistant, text);
                        if out.findings > 0 {
                            ui.push(
                                Kind::Finding,
                                format!("{} finding(s) recorded for this flow", out.findings),
                            );
                        }
                    }
                    Err(e) => ui.push(Kind::Error, format!("flow failed: {e:#}")),
                }
                save_session(&mut ui);
                ui.trail.clear();
            }
        }

        if !event::poll(Duration::from_millis(50))? {
            continue;
        }
        let key = match event::read()? {
            Event::Key(key) => key,
            Event::Mouse(m) => {
                handle_mouse(&mut ui, m.kind);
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
fn handle_mouse(ui: &mut Ui, kind: MouseEventKind) {
    match kind {
        MouseEventKind::ScrollUp => {
            if ui.palette_open() {
                let n = palette_matches(palette_query(ui)).len();
                if n > 0 {
                    ui.palette_sel = (ui.palette_sel + n - 1) % n;
                }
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
            } else {
                ui.scroll = ui.scroll.saturating_add(3);
            }
        }
        _ => {}
    }
}

fn submit_instruction(ui: &mut Ui, config: &Config, line: String, handle: tokio::runtime::Handle) {
    if line.len() > MAX_PROMPT_BYTES {
        ui.notice(format!(
            "instruction is {} bytes (cap {MAX_PROMPT_BYTES}): shorten it or use `lantern ask --file`",
            line.len()
        ));
        return;
    }
    // Prompt-first: if the operator has not named a target, take it from the
    // instruction before the intent card is built, so the warning and the
    // header already show the real destination.
    infer_route(ui, &line);
    let parsed = intent::parse_intent(&line);
    let (effective, gate_warning) = intent::resolve_offensive(ui.session.offensive, &parsed);

    if ui.session_row.title == "Untitled" || ui.session_row.title.trim().is_empty() {
        ui.session_row.title = clip(&line, 60);
    }
    ui.push(Kind::User, line.clone());
    let intent_line = if parsed.defensive_only {
        "reconnaissance only (the prompt restrains it)"
    } else if parsed.wants_offensive {
        "active testing requested"
    } else {
        "as instructed"
    };
    ui.notice(format!("intent: {intent_line}"));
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
    ui.notice(format!(
        "offensive: {}",
        if effective {
            "allowed for this flow"
        } else {
            "disabled — reconnaissance only"
        }
    ));
    save_session(ui);
    start_flow(ui, config, &line, effective, handle);
    save_session(ui);
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn enter_completes_partial_commands_instead_of_running_them() {
        let (text, run) = palette_enter("/sta", 0);
        assert_eq!(text, "/status ");
        assert!(!run, "a partial command must only be completed");

        let (text, run) = palette_enter("/tar", 0);
        assert_eq!(text, "/target ");
        assert!(!run);

        let (text, run) = palette_enter("/status", 0);
        assert_eq!(text, "/status");
        assert!(run, "an exact no-argument command runs");

        let (text, run) = palette_enter("/target example.com", 0);
        assert_eq!(text, "/target example.com");
        assert!(run, "a command with its argument runs");

        let (text, run) = palette_enter("/", 0);
        assert_eq!(text, "/help ");
        assert!(!run, "an empty query completes the highlighted command");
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
            "message",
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
    fn pasted_text_is_flattened_bounded_and_control_free() {
        let (flat, truncated) = sanitize_paste("first\r\nsecond\tthird\u{7}", 100);
        assert_eq!(flat, "first second    third");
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
        assert_eq!(ui.composer.text, "aX Yb");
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
        let mut ui = test_ui();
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
        assert!(text.contains(&other.id[..8]), "session ids are visible");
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
    fn mouse_scroll_moves_the_palette_selection() {
        let mut ui = test_ui();
        ui.composer.insert("/");
        ui.palette_sel = 0;
        handle_mouse(&mut ui, MouseEventKind::ScrollDown);
        assert_eq!(ui.palette_sel, 1);
        handle_mouse(&mut ui, MouseEventKind::ScrollUp);
        assert_eq!(ui.palette_sel, 0);
        // Wrapping backwards from zero lands on the last command.
        handle_mouse(&mut ui, MouseEventKind::ScrollUp);
        assert_eq!(ui.palette_sel, COMMANDS.len() - 1);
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
}
