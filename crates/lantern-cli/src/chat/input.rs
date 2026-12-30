use super::*;

use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyModifiers,
    KeyboardEnhancementFlags, MouseButton, MouseEventKind, PopKeyboardEnhancementFlags,
    PushKeyboardEnhancementFlags,
};
use crossterm::execute;
use lantern_agent::{AgentCtx, FlowOptions, intent, run_flow};
use lantern_core::config::Config;
use lantern_core::storage::Db;
use ratatui::DefaultTerminal;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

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

pub(crate) fn handle_key(
    ui: &mut Ui,
    key: KeyEvent,
    config: &Config,
    handle: &tokio::runtime::Handle,
) -> anyhow::Result<bool> {
    if key.kind == crossterm::event::KeyEventKind::Release {
        return Ok(false);
    }

    if ui.worker_view.is_some() && key.code == KeyCode::Esc && !ui.palette_open() && ui.approval.is_none() {
        ui.worker_view = None;
        ui.scroll = 0;
        ui.follow = true;
        ui.push(Kind::System, "returned to the main session view");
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
        (KeyCode::Tab, true) if !ui.palette_open() && !ui.file_suggestion_open() => {
            let team = super::render::team_rows(ui);
            let names: Vec<String> = team.iter().map(|(_, _, _, r)| r.clone()).collect();
            if names.is_empty() {
                return Ok(false);
            }
            let next = match &ui.worker_view {
                None => names[0].clone(),
                Some(current) => {
                    let idx = names.iter().position(|n| n == current).map(|i| (i + 1) % names.len()).unwrap_or(0);
                    names[idx].clone()
                }
            };
            ui.worker_view = Some(next.clone());
            ui.scroll = 0;
            ui.follow = true;
            ui.push(Kind::System, format!("viewing {next} — Esc returns to the main session"));
        }
        (KeyCode::Tab, _) => {
            if ui.file_suggestion_open() && ui.apply_file_suggestion() {
                return Ok(false);
            }
            if ui.palette_open() {                let query = ui.composer.text.clone();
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
    while let Some(pos) = flat[search..]
        .find("http://")
        .or_else(|| flat[search..].find("https://"))
    {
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

    let sidebar_hit = ui
        .last_sidebar_rows
        .iter()
        .find(|(rect, _)| row >= rect.y && row < rect.y + rect.height)
        .map(|(_, name)| name.clone());
    if let Some(name) = sidebar_hit {
        if ui.worker_view.as_deref() == Some(name.as_str()) {
            ui.worker_view = None;
            ui.push(Kind::System, "returned to the main session view");
        } else {
            ui.worker_view = Some(name.clone());
            ui.scroll = 0;
            ui.follow = true;
            ui.push(
                Kind::System,
                format!("viewing {name} — Esc or click again returns to the main session"),
            );
        }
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
    if path.is_file() { Some(path) } else { None }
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
