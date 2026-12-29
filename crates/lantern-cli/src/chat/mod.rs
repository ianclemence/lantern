use lantern_agent::{AgentCtx, ProgressEvent};
use lantern_core::budget::{dir_size, Budget};
use lantern_core::config::Config;
use lantern_core::retention;
use std::io::IsTerminal as _;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;
use ratatui::style::Color;
use tokio::sync::mpsc::UnboundedReceiver;

mod composer;
mod input;
mod overlays;
mod render;
mod sessions;
mod ui;
#[cfg(test)]
mod tests;

pub(crate) use composer::*;
pub(crate) use input::*;
pub(crate) use overlays::*;
pub(crate) use render::*;
pub(crate) use sessions::*;
pub(crate) use ui::*;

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

pub(crate) fn duration(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms}ms")
    } else {
        format!("{:.1}s", ms as f64 / 1000.0)
    }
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
