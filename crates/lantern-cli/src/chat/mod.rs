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
use crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyModifiers, KeyboardEnhancementFlags, MouseButton, MouseEventKind, PopKeyboardEnhancementFlags, PushKeyboardEnhancementFlags};
use crossterm::execute;
use ratatui::layout::Rect;
use ratatui::style::Color;
use ratatui::DefaultTerminal;
use tokio::sync::mpsc::UnboundedReceiver;

mod composer;
mod overlays;
mod render;
mod sessions;
#[cfg(test)]
mod tests;

pub(crate) use composer::*;
pub(crate) use overlays::*;
pub(crate) use render::*;
pub(crate) use sessions::*;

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

pub(crate) const TRAIL_CAP: usize = 14;

pub(crate) const ENTRY_CAP: usize = 400;

pub(crate) const ARCHIVE_CAP: usize = 2_000;

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct TranscriptFile {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) archived: Vec<Entry>,
    #[serde(default)]
    pub(crate) entries: Vec<Entry>,
}

pub(crate) const MAX_PROMPT_BYTES: usize = 128 * 1024;

pub(crate) const ACCENT: Color = Color::Rgb(64, 208, 255);

pub(crate) const AMBER: Color = Color::Rgb(255, 183, 77);

pub(crate) const GREEN: Color = Color::Rgb(126, 217, 87);

pub(crate) const RED: Color = Color::Rgb(255, 99, 99);

pub(crate) const MUTED: Color = Color::Rgb(120, 132, 148);

pub(crate) const DIM: Color = Color::Rgb(70, 80, 94);

pub(crate) const PANEL_BG: Color = Color::Rgb(18, 22, 28);

pub(crate) const BUBBLE: Color = Color::Rgb(27, 37, 47);

pub(crate) const KEY_BG: Color = Color::Rgb(34, 44, 56);

pub(crate) const TEXT: Color = Color::Rgb(220, 228, 238);

pub(crate) const CODE_BG: Color = Color::Rgb(24, 30, 38);

pub(crate) const LINK: Color = Color::Rgb(130, 200, 255);

#[derive(Debug, Default)]
pub(crate) struct Session {
    pub(crate) target: Option<String>,
    pub(crate) scope: Option<String>,
    pub(crate) roles: Option<String>,
    pub(crate) offensive: bool,
    pub(crate) dry_run: bool,
    pub(crate) steps: Option<usize>,
}

pub(crate) struct PaletteCmd {
    pub(crate) name: &'static str,
    pub(crate) desc: &'static str,
    pub(crate) needs_args: bool,
}

pub(crate) const COMMANDS: &[PaletteCmd] = &[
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

pub(crate) fn fuzzy_match(name: &str, query: &str) -> bool {
    let mut chars = name.chars();
    query.chars().all(|q| chars.any(|c| c == q))
}

pub(crate) fn palette_matches(query: &str) -> Vec<usize> {
    let q = query.trim().to_ascii_lowercase();
    let mut out: Vec<usize> = COMMANDS
        .iter()
        .enumerate()
        .filter(|(_, c)| q.is_empty() || fuzzy_match(c.name, &q))
        .map(|(i, _)| i)
        .collect();
    
    out.sort_by_key(|i| !COMMANDS[*i].name.starts_with(&q));
    out
}

pub(crate) fn palette_complete(text: &str, sel: usize) -> String {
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

pub(crate) fn is_complete_command(line: &str) -> bool {
    let name = first_word(line.trim_start_matches('/')).to_ascii_lowercase();
    COMMANDS.iter().any(|cmd| cmd.name == name)
}

pub(crate) fn palette_pick(items: &[usize], typed: &str, sel: usize) -> usize {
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

pub(crate) fn palette_query(ui: &Ui) -> &str {
    first_word(ui.composer.text.trim_start_matches('/'))
}

pub(crate) fn approval_key(code: &KeyCode, sel: &mut usize) -> Option<bool> {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    User,
    Assistant,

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
pub(crate) enum Status {
    #[default]
    Idle,
    Running,
    Done,
    Failed,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct EntryMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) worker: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) worker_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) detail: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct Entry {
    pub(crate) kind: Kind,
    pub(crate) text: String,
    #[serde(default)]
    pub(crate) status: Status,

    #[serde(default)]
    pub(crate) runs: u32,
    
    #[serde(default)]
    pub(crate) tag: Option<String>,
    #[serde(default)]
    pub(crate) meta: EntryMeta,
    
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) full: Option<String>,
}

impl Entry {
    pub(crate) fn new(kind: Kind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
            status: Status::Idle,
            runs: 1,
            tag: None,
            meta: EntryMeta::default(),
            full: None,
        }
    }

    pub(crate) fn running(kind: Kind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
            status: Status::Running,
            runs: 1,
            tag: None,
            meta: EntryMeta::default(),
            full: None,
        }
    }

    pub(crate) fn glyph(&self) -> (&'static str, Color, &'static str) {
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

pub(crate) struct Running {
    pub(crate) handle: std::thread::JoinHandle<FlowDone>,
    pub(crate) progress_rx: UnboundedReceiver<ProgressEvent>,
    pub(crate) abort: Arc<AtomicBool>,
    pub(crate) steering: Arc<std::sync::Mutex<Vec<String>>>,
    pub(crate) started: Instant,
    pub(crate) role: String,
    
    pub(crate) last_action: String,
    pub(crate) steps: usize,
    pub(crate) tools: usize,
    pub(crate) tokens_in: u64,
    pub(crate) tokens_out: u64,
}

pub(crate) struct FlowDone {
    pub(crate) agent: AgentCtx,
    pub(crate) result: anyhow::Result<lantern_agent::FlowOutcome>,
}

pub(crate) struct PendingFlow {
    pub(crate) instruction: String,
}

#[derive(Clone, Default)]
pub(crate) struct UsageSummary {
    pub(crate) findings: usize,
    pub(crate) steps: usize,
    pub(crate) tools: usize,
    pub(crate) input: u64,
    pub(crate) output: u64,
    pub(crate) peak_context: usize,
    pub(crate) elapsed_ms: u64,
    pub(crate) report: Option<String>,
}

pub(crate) type KeyBinding = (crossterm::event::KeyCode, crossterm::event::KeyModifiers);

#[derive(Debug, Clone)]
pub(crate) struct Keybindings {
    pub(crate) map: std::collections::HashMap<&'static str, Vec<KeyBinding>>,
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

pub(crate) fn parse_key_binding(text: &str) -> Option<KeyBinding> {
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

pub(crate) fn normalize_key(key: crossterm::event::KeyEvent) -> KeyBinding {
    use crossterm::event::KeyCode;
    let mut code = key.code;
    let modifiers = key.modifiers;
    if let KeyCode::Char(c) = code {
        if c.is_ascii_uppercase() {
            code = KeyCode::Char(c.to_ascii_lowercase());

        }
    }
    (code, modifiers)
}

impl Keybindings {
    pub(crate) fn defaults() -> Self {
        let mut map = std::collections::HashMap::new();
        for (action, keys) in ACTION_DEFAULTS {
            map.insert(
                *action,
                keys.iter().filter_map(|k| parse_key_binding(k)).collect(),
            );
        }
        Self { map }
    }

    pub(crate) fn load(root: &std::path::Path) -> Self {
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

    pub(crate) fn matches(&self, action: &str, key: crossterm::event::KeyEvent) -> bool {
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

    pub(crate) fn describe(&self) -> String {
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

pub(crate) fn binding_label(bindings: &[KeyBinding]) -> String {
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

pub(crate) struct Ui {
    pub(crate) db: Arc<Db>,
    pub(crate) session_row: SessionRow,
    pub(crate) session_picker: Option<SessionPicker>,
    pub(crate) session: Session,
    pub(crate) composer: Composer,
    pub(crate) palette_sel: usize,
    pub(crate) entries: Vec<Entry>,
    pub(crate) archived: Vec<Entry>,
    pub(crate) trail: Vec<String>,
    pub(crate) scroll: usize,
    pub(crate) follow: bool,
    pub(crate) run: Option<Running>,
    pub(crate) approval: Option<(usize, PendingFlow)>,
    pub(crate) show_help: bool,
    pub(crate) help_scroll: usize,
    pub(crate) model: String,
    pub(crate) provider: String,
    pub(crate) base_url: String,
    pub(crate) effort: Option<lantern_llm::provider::Effort>,
    pub(crate) flows: usize,
    pub(crate) usage: Option<UsageSummary>,
    pub(crate) tick: usize,
    
    pub(crate) autonomous: bool,

    pub(crate) streaming: bool,
    pub(crate) startup: String,

    pub(crate) wrap_cache: Option<WrapCache>,

    pub(crate) finding_titles: Vec<(i64, String)>,

    pub(crate) worker_names: Vec<(String, String)>,

    pub(crate) last_area: Rect,
    pub(crate) last_composer: Rect,
    pub(crate) composer_layout: ComposerLayout,
    pub(crate) last_click: Option<(Instant, u16, u16)>,

    pub(crate) visible_rows: Vec<Vec<(u16, String)>>,
    pub(crate) last_transcript: Rect,
    pub(crate) dragging: bool,
    pub(crate) canary: Option<String>,
    pub(crate) test_accounts: Vec<String>,
    pub(crate) tenants: Vec<String>,

    pub(crate) keybindings: Keybindings,

    pub(crate) follow_up: Vec<String>,
    
    pub(crate) bash: Option<RunningBash>,

    pub(crate) bash_context: Vec<String>,
    
    pub(crate) conv: Option<ConvRun>,
    
    pub(crate) search: Option<SearchState>,
    
    pub(crate) tools_expanded: bool,
    pub(crate) thinking_expanded: bool,

    pub(crate) sidebar: bool,
    pub(crate) last_ctrl_c: Option<Instant>,
    pub(crate) last_escape: Option<Instant>,

    pub(crate) pending_external: bool,
    pub(crate) pending_suspend: bool,
    
    pub(crate) streaming_thinking: bool,

    pub(crate) stream_blocks: std::collections::HashMap<String, usize>,
    
    pub(crate) history_root: std::path::PathBuf,
    
    pub(crate) files: Option<Vec<(String, bool)>>,

    pub(crate) file_match_cache: Option<(String, Vec<(String, bool)>)>,
    pub(crate) file_sel: usize,
    pub(crate) file_dismissed: bool,
}

pub(crate) struct RunningBash {
    pub(crate) cmd: String,
    pub(crate) exclude: bool,
    pub(crate) abort: Arc<AtomicBool>,
    pub(crate) rx: std::sync::mpsc::Receiver<(Option<i32>, String, bool)>,
    pub(crate) _thread: std::thread::JoinHandle<()>,
}

pub(crate) struct ConvRun {
    pub(crate) rx: UnboundedReceiver<ProgressEvent>,
    pub(crate) abort: Arc<AtomicBool>,
    pub(crate) _thread: std::thread::JoinHandle<()>,
}

#[derive(Default)]
pub(crate) struct SearchState {
    pub(crate) query: String,
    pub(crate) matches: Vec<usize>,
    pub(crate) cur: usize,
}

impl Ui {
    pub(crate) fn new(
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
            archived: Vec::new(),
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
            worker_names: Vec::new(),
            last_area: Rect::new(0, 0, 0, 0),
            last_composer: Rect::new(0, 0, 0, 0),
            composer_layout: ComposerLayout::default(),
            last_click: None,
            visible_rows: Vec::new(),
            last_transcript: Rect::default(),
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

    pub(crate) fn composer_text_width(&self) -> usize {
        if self.composer_layout.text_w > 0 {
            self.composer_layout.text_w
        } else {
            self.last_composer.width.saturating_sub(4).max(1) as usize
        }
    }

    pub(crate) fn palette_open(&self) -> bool {
        self.approval.is_none()
            && self.composer.text.starts_with('/')
            && !is_complete_command(&self.composer.text)
    }

    pub(crate) fn push(&mut self, kind: Kind, text: impl Into<String>) {
        self.entries.push(Entry::new(kind, text));
        self.trim_entries();
    }

    pub(crate) fn trim_entries(&mut self) {
        while self.entries.len() > ENTRY_CAP {
            let evicted = self.entries.remove(0);
            self.archived.push(evicted);
            while self.archived.len() > ARCHIVE_CAP {
                self.archived.remove(0);
            }
        }
    }

    pub(crate) fn notice(&mut self, text: impl Into<String>) {
        self.push(Kind::System, text);
    }

    pub(crate) fn seal_stream(&mut self) {
        self.streaming = false;
        self.streaming_thinking = false;
        self.stream_blocks.clear();
    }

    pub(crate) fn stream_block_index(&mut self, tag: &str, thinking: bool, kind: Kind) -> usize {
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

    pub(crate) fn push_stream_entry(&mut self, kind: Kind, text: String) {
        self.entries.push(Entry::new(kind, text));
        self.trim_entries();
    }

    pub(crate) fn stream_text(&mut self, role: &str, text: &str) {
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
        
        self.stream_blocks
            .insert(format!("{role}|0"), self.entries.len() - 1);
        self.streaming = true;
    }

    pub(crate) fn stream_delta(&mut self, tag: &str, thinking: bool, delta: &str) {
        if delta.is_empty() {
            return;
        }
        if !self.follow {

            let last = self.entries.len().saturating_sub(1);
            self.stream_blocks.retain(|_, &mut idx| idx == last);
        }
        if thinking && !self.thinking_expanded {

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

    pub(crate) fn close_delta_placeholder(&mut self) {
        if let Some(entry) = self.entries.iter_mut().rev().find(|e| {
            e.kind == Kind::Tool && e.status == Status::Running && e.tag.as_deref() == Some("delta")
        }) {
            entry.status = Status::Done;
            entry.tag = None;
        }
    }

    pub(crate) fn queue_counts(&self) -> (usize, usize) {
        let steering = self
            .run
            .as_ref()
            .and_then(|r| r.steering.lock().ok().map(|q| q.len()))
            .unwrap_or(0);
        (steering, self.follow_up.len())
    }

    pub(crate) fn restore_queues_to_editor(&mut self) -> usize {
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

    pub(crate) fn abort_with_restore(&mut self) {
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

    pub(crate) fn file_token(&self) -> Option<(usize, String)> {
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

    pub(crate) fn file_matches(&mut self) -> Vec<(String, bool)> {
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

    pub(crate) fn file_suggestion_open(&self) -> bool {
        !self.file_dismissed && self.file_token().is_some()
    }

    pub(crate) fn apply_file_suggestion(&mut self) -> bool {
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

    pub(crate) fn search_recompute(&mut self) {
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

    pub(crate) fn search_jump(&mut self, next: bool) {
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

        let from_end: usize = self.entries.len().saturating_sub(entry_idx);
        self.scroll = from_end.saturating_sub(2);
    }

    pub(crate) fn copy_last_assistant(&mut self) {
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

    pub(crate) fn cycle_model(&mut self, config: &Config, forward: bool, handle: &tokio::runtime::Handle) {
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

    pub(crate) fn apply_tool_call_delta(&mut self, name: &str, args_fragment: &str) {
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
                self.trim_entries();
            }
        }
    }

    pub(crate) fn tool_started(&mut self, text: impl Into<String>) {
        self.seal_stream();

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
        self.trim_entries();
    }

    pub(crate) fn tool_finished(&mut self, name: &str, text: impl Into<String>, ok: bool) {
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
        self.trim_entries();
    }

    pub(crate) fn push_entry(&mut self, entry: Entry) {
        self.entries.push(entry);
        self.trim_entries();
    }

    pub(crate) fn auto_event(&mut self, label: &str, text: &str, ok: bool) {
        match label {

            "model" => {}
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

    pub(crate) fn auto_plain(&mut self, kind: Kind, text: &str) {
        self.seal_stream();
        self.trail.push(format!("· {}", clip(text, 48)));
        self.push(kind, text.to_string());
    }

    pub(crate) fn auto_row(&mut self, kind: Kind, text: &str) {
        self.seal_stream();
        let (id, body) = parse_event_id(text);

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

    pub(crate) fn worker_tool_started(&mut self, worker: &str, tool: &str, target: Option<&str>) {
        self.close_delta_placeholder();
        self.seal_stream();

        let worker_label = self.worker_names.iter().rev().find(|(w, _)| *w == worker).map(|(_, l)| l.clone());
        if let Some(entry) = self.entries.iter_mut().rev().take(8).find(|e| {
            e.kind == Kind::Tool
                && e.status != Status::Running
                && e.meta.worker.as_deref() == Some(worker)
                && e.meta.tool.as_deref() == Some(tool)
                && e.meta.target.as_deref() == target
        }) {
            entry.runs = entry.runs.max(1) + 1;
            entry.status = Status::Running;
            self.trail.push(format!("→ {tool} (re-run {})", entry.runs));
            return;
        }
        let mut entry = Entry::running(Kind::Tool, String::new());
        entry.tag = Some(worker.to_string());
        entry.meta.worker = Some(worker.to_string());
        entry.meta.worker_label = worker_label;
        entry.meta.tool = Some(tool.to_string());
        entry.meta.target = target.map(str::to_string);
        self.trail.push(format!("→ {tool}"));
        self.push_entry(entry);
    }

    pub(crate) fn worker_tool_finished(
        &mut self,
        worker: &str,
        tool: &str,
        target: Option<&str>,
        duration_ms: Option<u64>,
        detail: Option<&str>,
        ok: bool,
    ) {
        let found = self.entries.iter_mut().rev().find(|e| {
            e.kind == Kind::Tool
                && e.status == Status::Running
                && e.meta.worker.as_deref() == Some(worker)
                && e.meta.tool.as_deref() == Some(tool)
                && e.meta.target.as_deref() == target
        });
        if let Some(entry) = found {
            entry.status = if ok { Status::Done } else { Status::Failed };
            entry.meta.duration_ms = duration_ms;
            if !ok {
                entry.text = detail.unwrap_or_default().to_string();
            }
        } else {
            let mut entry = Entry::new(
                Kind::Tool,
                if ok {
                    String::new()
                } else {
                    detail.unwrap_or_default().to_string()
                },
            );
            entry.status = if ok { Status::Done } else { Status::Failed };
            entry.tag = Some(worker.to_string());
            entry.meta.worker = Some(worker.to_string());
            entry.meta.tool = Some(tool.to_string());
            entry.meta.target = target.map(str::to_string);
            entry.meta.duration_ms = duration_ms;
            self.push_entry(entry);
        }
        let mark = if ok { "✓" } else { "!" };
        self.trail
            .push(format!("{mark} {tool}{}", duration_suffix(duration_ms)));
    }

    pub(crate) fn worker_intent_started(&mut self, worker: &str, intent_id: i64, title: &str) {
        self.seal_stream();

        let label: String = title
            .to_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .take(3)
            .collect::<Vec<_>>()
            .join("-");
        let label = if label.is_empty() {
            "worker".to_string()
        } else {
            label
        };
        self.worker_names.push((worker.to_string(), label.clone()));
        if self.worker_names.len() > 32 {
            self.worker_names.remove(0);
        }
        let mut entry = Entry::running(Kind::Worker, clip(title, 160));
        entry.tag = Some(worker.to_string());
        entry.meta.worker = Some(worker.to_string());
        entry.meta.worker_label = Some(label.clone());
        entry.meta.id = Some(intent_id);
        self.trail.push(format!("┌ {label} · intent #{intent_id}"));
        self.push_entry(entry);
    }

    pub(crate) fn worker_intent_finished(&mut self, worker: &str, intent_id: i64, detail: &str, ok: bool) {
        let found = self.entries.iter_mut().rev().find(|e| {
            e.kind == Kind::Worker
                && e.status == Status::Running
                && e.meta.worker.as_deref() == Some(worker)
        });
        if let Some(entry) = found {
            entry.status = if ok { Status::Done } else { Status::Failed };
            entry.meta.id = Some(intent_id);
            entry.meta.detail = Some(detail.to_string());
        } else {
            let mut entry = Entry::new(
                Kind::Worker,
                if ok { "done" } else { "blocked" }.to_string(),
            );
            entry.status = if ok { Status::Done } else { Status::Failed };
            entry.meta.worker = Some(worker.to_string());
            entry.meta.worker_label = self
                .worker_names
                .iter()
                .rev()
                .find(|(w, _)| *w == worker)
                .map(|(_, l)| l.clone());
            entry.meta.id = Some(intent_id);
            entry.meta.detail = Some(detail.to_string());
            entry.tag = Some(worker.to_string());
            self.push_entry(entry);
        }
        self.trail
            .push(format!("{} worker finished", if ok { "✓" } else { "!" }));
    }

    pub(crate) fn auto_finding(&mut self, text: &str, ok: bool) {
        self.seal_stream();
        let (id, body) = parse_event_id(text);
        let mut entry = Entry::new(Kind::Finding, body.to_string());
        entry.status = if ok { Status::Done } else { Status::Failed };
        entry.meta.id = id;
        if body.contains("already recorded") {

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

    pub(crate) fn on_progress(&mut self, ev: ProgressEvent) {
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
                ProgressEvent::WorkerIntentStarted {
                    worker,
                    intent_id,
                    title,
                } => {
                    run.role = worker.clone();
                    run.last_action = format!("#{intent_id} {title}");
                }
                ProgressEvent::WorkerIntentFinished {
                    worker, intent_id, ok, ..
                } => {
                    run.role = worker.clone();
                    run.last_action =
                        format!("#{intent_id} {}", if *ok { "done" } else { "blocked" });
                }
                ProgressEvent::WorkerToolStarted {
                    worker,
                    tool,
                    target,
                } => {
                    run.role = worker.clone();
                    run.last_action = match target {
                        Some(t) if !t.is_empty() => format!("{tool} · {t}"),
                        _ => tool.clone(),
                    };
                }
                ProgressEvent::WorkerToolFinished {
                    worker, tool, ok, ..
                } => {
                    run.role = worker.clone();
                    run.last_action = if *ok {
                        format!("{tool} finished")
                    } else {
                        format!("{tool} failed")
                    };
                }
                ProgressEvent::Auto { label, text, .. } => {

                    match label.as_str() {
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
                    self.trim_entries();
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
                    let grouped = last.runs > 1;
                    match (&last.full, grouped) {
                        (Some(prev), true) => {
                            let merged =
                                format!("{prev}\n· · ·\n{full_line}");
                            last.full = Some(merged);
                        }
                        _ => {
                            if last.full.is_none() {
                                last.full = Some(full_line);
                            }
                        }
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
            ProgressEvent::WorkerIntentStarted {
                worker,
                intent_id,
                title,
            } => {
                self.worker_intent_started(&worker, intent_id, &title);
            }
            ProgressEvent::WorkerIntentFinished {
                worker,
                intent_id,
                detail,
                ok,
            } => {
                self.worker_intent_finished(&worker, intent_id, &detail, ok);
            }
            ProgressEvent::WorkerToolStarted {
                worker,
                tool,
                target,
            } => {
                self.worker_tool_started(&worker, &tool, target.as_deref());
            }
            ProgressEvent::WorkerToolFinished {
                worker,
                tool,
                target,
                duration_ms,
                detail,
                ok,
            } => {
                self.worker_tool_finished(
                    &worker,
                    &tool,
                    target.as_deref(),
                    duration_ms,
                    detail.as_deref(),
                    ok,
                );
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

pub(crate) fn base64_encode(data: &[u8]) -> String {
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

pub(crate) fn scan_workdir_files() -> Vec<(String, bool)> {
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

pub(crate) fn start_bash(ui: &mut Ui, raw: &str) {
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

pub(crate) fn poll_bash(ui: &mut Ui) -> bool {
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

pub(crate) fn start_conv(ui: &mut Ui, config: &Config, instruction: &str, handle: tokio::runtime::Handle) {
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

pub(crate) fn poll_conv(ui: &mut Ui) -> bool {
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
                    
                    ui.seal_stream();
                } else if !text.trim().is_empty() {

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

pub(crate) fn paste_into(ui: &mut Ui, text: &str) {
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

pub(crate) fn duration(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms}ms")
    } else {
        format!("{:.1}s", ms as f64 / 1000.0)
    }
}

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

pub(crate) fn delegate_started_line(parent: RoleId, objective: &str) -> String {
    format!("  ↳ {} delegates: \"{objective}\"", parent.as_str())
}

#[cfg(test)]
pub(crate) fn delegated_tool_line(name: &str) -> String {
    format!("      → {name}")
}

pub(crate) fn delegate_finished_line(steps: usize, error: bool) -> String {
    let mark = if error { "!" } else { "✓" };
    format!("  ↳ {mark} sub-task done · {steps} step(s)")
}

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

fn clip_tail(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_string();
    }
    let skip = count - max.saturating_sub(1);
    format!("…{}", text.chars().skip(skip).collect::<String>())
}

pub(crate) fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        format!(
            "{}…",
            text.chars().take(max.saturating_sub(1)).collect::<String>()
        )
    }
}

pub(crate) fn infer_route(ui: &mut Ui, instruction: &str) -> bool {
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

        if looks_like_assessment(instruction) {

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

pub(crate) fn run_command(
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

pub(crate) fn handle_key(
    ui: &mut Ui,
    key: KeyEvent,
    config: &Config,
    handle: &tokio::runtime::Handle,
) -> anyhow::Result<bool> {

    if key.kind == crossterm::event::KeyEventKind::Release {
        return Ok(false);
    }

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
            
            _ => {
                ui.show_help = false;
                ui.help_scroll = 0;
            }
        }
        return Ok(false);
    }

    if key.kind == crossterm::event::KeyEventKind::Release {
        return Ok(false);
    }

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

                } else {
                    let next = palette_complete(&ui.composer.text, ui.palette_sel);
                    ui.composer.text = next.clone();
                    ui.composer.cursor = ui.composer.text.len();
                    ui.palette_sel = 0;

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
                } 
                  
            }
            let Some(line) = ui.composer.submit() else {
                return Ok(false);
            };
            if line.starts_with('!') {
                start_bash(ui, &line);
                return Ok(false);
            }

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

pub(crate) fn ui_loop(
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
        
        Some(row) => session_with_overrides(row, &session),
        None => {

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
    let parsed: Result<TranscriptFile, _> = serde_json::from_str(&ui.session_row.transcript);
    let (archived, entries) = match parsed {
        Ok(tf) => (tf.archived, tf.entries),
        Err(_) => (
            Vec::new(),
            serde_json::from_str::<Vec<Entry>>(&ui.session_row.transcript).unwrap_or_default(),
        ),
    };
    ui.archived = archived;
    ui.entries = entries;
    ui.trim_entries();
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

        if ui.run.is_none() && ui.conv.is_none() && !ui.follow_up.is_empty() {
            let next = ui.follow_up.remove(0);
            submit_instruction(&mut ui, &config, next, handle.clone());
            progressed = true;
        }

        let busy = ui.run.is_some() || ui.conv.is_some();
        if busy {
            ui.tick = ui.tick.wrapping_add(1);
        }
        if need_draw || progressed || busy {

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

pub(crate) fn handle_mouse(ui: &mut Ui, kind: MouseEventKind, column: u16, row: u16) {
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

pub(crate) fn composer_byte_at(ui: &Ui, column: u16, row: u16) -> Option<usize> {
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

pub(crate) fn transcript_link_at(ui: &Ui, column: u16, row: u16) -> Option<String> {
    let area = ui.last_transcript;
    if area.width == 0 || row < area.y || column < area.x {
        return None;
    }
    let idx = (row - area.y) as usize;
    let spans = ui.visible_rows.get(idx)?;

    let mut flat = String::new();
    let mut col_of_char: Vec<u16> = Vec::new();
    for (start, text) in spans {
        for (i, ch) in text.char_indices() {
            let _ = i;
            col_of_char.push(*start);
            flat.push(ch);
        }
    }
    let bytes_to_col = |byte: usize| -> u16 {
        col_of_char
            .get(byte)
            .copied()
            .unwrap_or_else(|| *col_of_char.last().unwrap_or(&0))
    };
    let mut best: Option<(usize, usize)> = None;
    let mut search = 0usize;
    while let Some(pos) = flat[search..].find("http://").or_else(|| flat[search..].find("https://")) {
        let start = search + pos;
        let mut end = flat[start..]
            .find(|c: char| c.is_whitespace() || matches!(c, ')' | ']' | '>' | ',' | ';'))
            .map(|e| start + e)
            .unwrap_or(flat.len());
        while end > start + 8
            && matches!(flat.as_bytes()[end - 1], b'.' | b'!' | b'?' | b':' | b';')
        {
            end -= 1;
        }
        let s_col = bytes_to_col(start);
        let e_col = bytes_to_col(end);
        if column >= s_col && column <= e_col {
            best = Some((start, end));
            break;
        }
        search = end.max(start + 1);
    }
    let (start, end) = best?;
    Some(flat[start..end].to_string())
}

fn open_url(url: &str) {
    #[cfg(target_os = "linux")]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(windows)]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/c", "start", "", url]);
        c
    };
    use std::process::Stdio;
    let _ = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

pub(crate) fn handle_click_mod(ui: &mut Ui, column: u16, row: u16, shift: bool) {
    if ui.palette_open() {
        handle_palette_click(ui, column, row);
        return;
    }

    if let Some(url) = transcript_link_at(ui, column, row) {
        open_url(&url);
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

pub(crate) fn handle_drag(ui: &mut Ui, column: u16, row: u16) {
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

pub(crate) fn looks_like_assessment(line: &str) -> bool {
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

pub(crate) fn first_scope_host(scope: &str) -> Option<String> {
    for part in scope.split(',') {
        let raw = part.trim();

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

pub(crate) fn load_scope_file(ui: &mut Ui, path: &std::path::Path) -> usize {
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

pub(crate) fn prepare_prompt_files(ui: &mut Ui, line: &str) -> String {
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

    infer_route(ui, &line);
    let parsed = intent::parse_intent(&line);
    let (effective, gate_warning) = intent::resolve_offensive(ui.session.offensive, &parsed);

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
