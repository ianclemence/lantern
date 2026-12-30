use super::*;

use crossterm::execute;
use lantern_agent::{ProgressEvent, RoleId};
use lantern_core::config::Config;
use lantern_core::storage::Db;
use lantern_core::storage::models::SessionRow;
use lantern_llm::provider::ChatReply;
use ratatui::layout::Rect;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedReceiver;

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
    pub(crate) worker_view: Option<String>,
    pub(crate) last_sidebar_rows: Vec<(Rect, String)>,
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
    exclude: bool,
    pub(crate) abort: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<(Option<i32>, String, bool)>,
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
            worker_view: None,
            last_sidebar_rows: Vec::new(),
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

    fn push_stream_entry(&mut self, kind: Kind, text: String) {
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

    fn close_delta_placeholder(&mut self) {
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

    pub(crate) fn cycle_model(
        &mut self,
        config: &Config,
        forward: bool,
        handle: &tokio::runtime::Handle,
    ) {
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

    fn push_entry(&mut self, entry: Entry) {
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

    fn auto_plain(&mut self, kind: Kind, text: &str) {
        self.seal_stream();
        self.trail.push(format!("· {}", clip(text, 48)));
        self.push(kind, text.to_string());
    }

    fn auto_row(&mut self, kind: Kind, text: &str) {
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

        let worker_label = self
            .worker_names
            .iter()
            .rev()
            .find(|(w, _)| *w == worker)
            .map(|(_, l)| l.clone());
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

    pub(crate) fn worker_intent_finished(
        &mut self,
        worker: &str,
        intent_id: i64,
        detail: &str,
        ok: bool,
    ) {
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

    fn auto_finding(&mut self, text: &str, ok: bool) {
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
                    worker,
                    intent_id,
                    ok,
                    ..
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
                ProgressEvent::Auto { label, text, .. } => match label.as_str() {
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
                },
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
                            let merged = format!("{prev}\n· · ·\n{full_line}");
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

pub(crate) fn start_conv(
    ui: &mut Ui,
    config: &Config,
    instruction: &str,
    handle: tokio::runtime::Handle,
) {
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

fn clip_tail(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_string();
    }
    let skip = count - max.saturating_sub(1);
    format!("…{}", text.chars().skip(skip).collect::<String>())
}
