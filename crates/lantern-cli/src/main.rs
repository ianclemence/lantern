//! `lantern`: security assessment from the command line.

mod ask;
mod chat;
mod daemon;
mod diagnose;
mod doctor;
mod engagement;
mod extras;
mod hunt;
mod markdown;
mod misc;
mod prefs;
mod probe;
mod run;
mod setup;
mod trace;
mod update;
mod wizard;

use anyhow::Context as _;
use clap::{CommandFactory, Parser, Subcommand};
use lantern_core::config::Config;
use lantern_core::retention;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "lantern",
    version,
    about = "Evidence-first security assessment agent",
    long_about = "Lantern plans and runs authorized, scope-gated security assessments \
from the terminal. Tools run in-process or as allowlisted host binaries with a \
cleared environment, restricted PATH, resource limits, timeouts, output caps, and \
per-flow working directories. It uses no shell and exposes no web interface. \
`lantern daemon` is the only optional background process; it polls the same SQLite \
queue and runs jobs through the same path as `lantern run`, without opening a \
listening socket.\n\n\
SAFETY: assess only systems you are authorized to test. Targets outside --scope are \
refused. Active testing (sqlmap, hydra, nuclei, msfconsole, and john) also requires \
--offensive, and every invocation is recorded in SQLite and in a trace file."
)]
struct Cli {
    /// More log output: -v debug, -vv trace
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check the host, storage budget, and integrations
    Doctor,
    /// Install and configure host tools
    Setup,
    /// Run an assessment flow against an in-scope target
    Run {
        /// Target host, IP or URL
        #[arg(long)]
        target: String,
        /// Comma-separated hosts, IPs and CIDRs this flow may touch
        #[arg(long)]
        scope: String,
        /// Roles to run, e.g. "researcher,pentester" (default: full pipeline)
        #[arg(long)]
        roles: Option<String>,
        /// Enable active testing (sqlmap, hydra, nuclei, msfconsole, john).
        /// Audit-logged and scope-gated.
        #[arg(long)]
        offensive: bool,
        /// Scripted run: no model calls and no API usage
        #[arg(long)]
        dry_run: bool,
        /// Cap model steps per role (can only lower a role's own cap)
        #[arg(long)]
        steps: Option<usize>,
        /// Let roles stop and ask you a question before deciding. Without a
        /// terminal, set LANTERN_OPERATOR_ANSWER to reply unattended.
        #[arg(long)]
        interactive: bool,
        /// Run the autonomous goal/intent graph instead of the fixed pipeline
        #[arg(long)]
        autonomous: bool,
        /// Concurrent intent workers in autonomous mode
        #[arg(long, default_value_t = 2)]
        workers: usize,
        /// Planner rounds in autonomous mode
        #[arg(long, default_value_t = 6)]
        rounds: usize,
        /// Model turns allowed for one intent
        #[arg(long, default_value_t = 8)]
        intent_turns: usize,
        /// Minimum spacing between tool calls to one host, in milliseconds
        #[arg(long, default_value_t = 200)]
        noise_ms: u64,
        /// Canary marker proving data access without reading a real record
        #[arg(long)]
        canary: Option<String>,
        /// Test-account label (repeatable). Never a password.
        #[arg(long = "test-account")]
        test_accounts: Vec<String>,
        /// Test tenant label (repeatable)
        #[arg(long)]
        tenants: Vec<String>,
        /// Hard ceiling on HTTP requests to one host (0 = unlimited)
        #[arg(long, default_value_t = 0)]
        max_requests_per_host: u32,
        /// Hard ceiling on total network operations in the flow (0 = unlimited)
        #[arg(long, default_value_t = 0)]
        max_total_requests: u32,
        /// Downgrade an open finding with no bound traffic to needs-review
        /// before the report renders
        #[arg(long)]
        strict_evidence: bool,
        /// Replay each finding's bound request twice; downgrade it unless both
        /// replays match the captured response
        #[arg(long)]
        verify_findings: bool,
        /// Stream progress events as JSON lines (reference JSON mode)
        #[arg(long)]
        events: bool,
    },
    /// Resume a flow from its last completed supervisor phase
    Resume {
        /// Flow id (see `lantern flows`)
        flow: String,
    },
    /// Conversational terminal over the assessment flow
    Chat {
        /// Resume a specific session id (see `lantern session list`)
        #[arg(long)]
        session: Option<String>,
        /// Resume the most recently active session
        #[arg(long = "continue", short = 'c')]
        continue_session: bool,
        /// Starting target (change it later with /target)
        #[arg(long)]
        target: Option<String>,
        /// Starting scope (change it later with /scope)
        #[arg(long)]
        scope: Option<String>,
        /// Roles to run, e.g. "researcher,pentester" (default: full pipeline)
        #[arg(long)]
        roles: Option<String>,
        /// Enable active testing for the session. A prompt can still restrain
        /// any single flow, never grant it
        #[arg(long)]
        offensive: bool,
        /// Scripted runs: no model calls and no API usage
        #[arg(long)]
        dry_run: bool,
        /// Cap model steps per role (can only lower a role's own cap)
        #[arg(long)]
        steps: Option<usize>,
        /// Canary marker for data-access proof
        #[arg(long)]
        canary: Option<String>,
        /// Test-account label (repeatable)
        #[arg(long = "test-account")]
        test_accounts: Vec<String>,
        /// Test tenant label (repeatable)
        #[arg(long)]
        tenants: Vec<String>,
    },
    /// Show the asset and exploration graphs for one flow
    Graph { flow_id: String },
    /// List or inspect captured HTTP exchanges linked to findings
    Evidence {
        flow_id: String,
        /// Show one captured exchange in full
        #[arg(long)]
        id: Option<i64>,
    },
    /// List recorded flows
    Flows {
        /// How many flows to show
        #[arg(long, default_value_t = 20)]
        limit: i64,
    },
    /// List published reports (./reports in a checkout, else ~/lantern-reports)
    Reports {
        /// Open the reports folder in the desktop file manager
        #[arg(long)]
        open: bool,
    },
    /// Render a stored report (stdout, or a file with --out)
    Report {
        flow_id: String,
        /// Write the markdown to this path instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Permanently remove a flow and all associated data
    Delete {
        flow_id: String,
        /// Required: deletion is immediate and has no retention period
        #[arg(long)]
        yes: bool,
    },
    /// List every tool this build can use
    Tools,
    /// Enforce retention: compress old artifacts, prune, vacuum
    Gc,
    /// Manage the unattended work queue `lantern daemon` runs
    Queue {
        #[command(subcommand)]
        action: QueueCmd,
    },
    /// Poll the queue and run jobs unattended (SIGINT/SIGTERM stop cleanly
    /// after the current job finishes)
    Daemon {
        /// Seconds between polls when the queue is empty
        #[arg(long, default_value_t = 30)]
        interval: u64,
    },
    /// Deploy the latest published release over this install, verified
    /// against the key this binary trusts
    Update {
        /// Only report the installed and available versions
        #[arg(long)]
        check: bool,
        /// Print the changelog bundled with this build and exit
        #[arg(long)]
        notes: bool,
        /// Show what would be installed without touching the binary
        #[arg(long)]
        dry_run: bool,
        /// Install even when this install is not older than the release
        #[arg(long)]
        force: bool,
        /// Deploy a specific tag (e.g. v0.1.7) instead of the latest release
        #[arg(long)]
        version: Option<String>,
    },
    /// Print build, provider and storage detail
    Version,
    /// Readiness, budget, and activity summary
    Status,
    /// Verify that the running binary matches its signed release
    Verify,
    /// Run a focused hunt for one vulnerability class (or `auto`)
    Hunt {
        /// Vulnerability class, e.g. sqli, ssrf, idor, auth-bypass, llm-ai, or `auto`
        class: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        scope: String,
        #[arg(long)]
        offensive: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        steps: Option<usize>,
    },
    /// Diagnose whether a site is down at DNS, TCP, TLS, or HTTP and capture evidence
    Diagnose {
        /// URL or host to diagnose
        target: String,
        /// Comma-separated scope; defaults to the target host
        #[arg(long)]
        scope: Option<String>,
        /// Record an availability finding with this title
        #[arg(long)]
        finding_title: Option<String>,
        #[arg(long)]
        severity: Option<String>,
        #[arg(long)]
        impact: Option<String>,
        #[arg(long)]
        remediation: Option<String>,
    },
    /// Run one audited, scope-gated probe and print its traffic id
    Probe {
        /// http, http-request, tls, tls-versions, tcp, ports, subdomains, sqli, idor, postgres, mysql, redis, ssh, docker, kubelet, ldap, rdp, or smtp
        kind: String,
        /// URL or host (may include :port)
        target: String,
        /// Port override for non-HTTP probes
        #[arg(long)]
        port: Option<u16>,
        /// Port range for `probe ports`, e.g. 1-65535 or 1-1024,443
        #[arg(long)]
        ports: Option<String>,
        /// Comma-separated scope; defaults to the target host
        #[arg(long)]
        scope: Option<String>,
        /// Allow active probes (SMTP relay check, state-changing HTTP)
        #[arg(long)]
        offensive: bool,
        /// Bytes to send for tcp probes (supports \r\n, \xNN)
        #[arg(long)]
        send: Option<String>,
        /// Path for HTTP probes
        #[arg(long)]
        path: Option<String>,
        /// PostgreSQL user to announce
        #[arg(long)]
        user: Option<String>,
        /// PostgreSQL database to announce
        #[arg(long)]
        database: Option<String>,
        /// SMTP relay check (needs --offensive, --mail-from and --rcpt-to)
        #[arg(long)]
        relay: bool,
        /// Use implicit TLS (SMTPS, normally port 465)
        #[arg(long)]
        implicit_tls: bool,
        #[arg(long)]
        mail_from: Option<String>,
        #[arg(long)]
        rcpt_to: Option<String>,
        /// Canary marker for data-access proof
        #[arg(long)]
        canary: Option<String>,
        /// Victim session cookie for `probe idor`
        #[arg(long)]
        victim_cookie: Option<String>,
        /// Attacker session cookie for `probe idor`
        #[arg(long)]
        attacker_cookie: Option<String>,
        /// Record a finding bound to this probe's traffic
        #[arg(long)]
        finding_title: Option<String>,
        /// Finding severity: info, low, medium, high, critical
        #[arg(long)]
        severity: Option<String>,
        /// Finding impact text
        #[arg(long)]
        impact: Option<String>,
        /// Finding remediation text
        #[arg(long)]
        remediation: Option<String>,
        /// Hard ceiling on total network operations in the probe flow
        #[arg(long, default_value_t = 0)]
        max_requests: u32,
    },
    /// Apply the seven-question gate to a candidate finding (JSON file or stdin)
    Triage {
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Rank an attack-surface inventory (JSON file)
    Surface {
        #[arg(long)]
        file: PathBuf,
    },
    /// Compare two recon snapshots
    Diff {
        #[arg(long)]
        old: PathBuf,
        #[arg(long)]
        new: PathBuf,
    },
    /// Map an asset or URL to applicable test classes
    Classify { asset: String },
    /// Persistent engagement state (init, list, show)
    Engagement {
        #[command(subcommand)]
        action: EngagementCmd,
    },
    /// Normalize a scope document into lantern's allowlist
    Scope {
        #[command(subcommand)]
        action: ScopeCmd,
    },
    /// Build an attack-surface inventory from a manifest (bounded live probe optional)
    Recon {
        /// Engagement name
        name: String,
        /// Manifest JSON (array, or {assets:[...]})
        #[arg(long)]
        manifest: PathBuf,
        /// One bounded HTTP GET per URL
        #[arg(long)]
        live: bool,
    },
    /// Write an engagement report draft from recorded findings
    Draft { name: String },
    /// Verify findings against the seven-question gate and scope
    VerifyFindings {
        #[arg(long)]
        file: PathBuf,
        /// Scope to check assets against
        #[arg(long)]
        scope: Option<String>,
        /// Use an engagement's scope and write into its folder
        #[arg(long)]
        engagement: Option<String>,
    },
    /// Engagement coverage and finding metrics
    Metrics { name: String },
    /// Run the offline evaluation fixtures
    Eval {
        /// Emit one machine-readable JSON object (for CI)
        #[arg(long)]
        json: bool,
    },
    /// Export or replay a flow's trace
    Trace {
        #[command(subcommand)]
        action: TraceCmd,
    },
    /// Scan a text file for credential-shaped strings (values redacted)
    TokenScan { file: PathBuf },
    /// Order findings into a chain by severity and dependency
    Chain { file: PathBuf },
    /// Program scope and local duplicate-pattern search
    Intel {
        #[command(subcommand)]
        action: IntelCmd,
    },
    /// Run an auto-classified hunt for one target
    Autopilot {
        #[arg(long)]
        target: String,
        #[arg(long)]
        scope: String,
        #[arg(long)]
        offensive: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        steps: Option<usize>,
    },
    /// Inspect or switch the model, and set reasoning effort
    Model {
        #[command(subcommand)]
        action: Option<ModelCmd>,
    },
    /// Inspect, search or consolidate layered memory
    Memory {
        #[command(subcommand)]
        action: MemoryCmd,
    },
    /// List or read the built-in skills
    Skills {
        #[command(subcommand)]
        action: SkillsCmd,
    },
    /// Validate audit artifacts produced by the security-audit skill
    Audit {
        #[command(subcommand)]
        action: AuditCmd,
    },
    /// Export or import flows, findings and memory as one document
    State {
        #[command(subcommand)]
        action: StateCmd,
    },
    /// Manage conversational sessions (list, new, show, rename, delete, export)
    Session {
        #[command(subcommand)]
        action: SessionCmd,
    },
}

#[derive(Subcommand)]
enum ModelCmd {
    /// Discover the models served by each configured provider
    List {
        /// Only this provider id
        provider: Option<String>,
        /// Ignore the six-hour cache
        #[arg(long)]
        refresh: bool,
    },
    /// Switch to provider:model, or to a model on the current provider
    Use { target: String },
    /// Show or set the reasoning effort
    Effort {
        /// off|minimal|low|medium|high|xhigh|max, or `default`
        level: Option<String>,
    },
}

#[derive(Subcommand)]
enum MemoryCmd {
    /// List recently updated memories
    List {
        #[arg(long, default_value_t = 20)]
        limit: i64,
    },
    /// Search by keyword and vector similarity
    Search {
        query: String,
        /// Memory namespace (default: `global`)
        #[arg(long, default_value = "global")]
        scope: String,
        #[arg(long, default_value_t = 10)]
        limit: i64,
    },
    /// Show counts by memory layer and kind
    Stats,
    /// Consolidate new L0 observations into L1/L2/L3 (requires a model key)
    Consolidate {
        /// Scope/namespace to consolidate
        scope: String,
    },
    /// Remove every memory layer in one scope
    Forget {
        scope: String,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum SkillsCmd {
    /// Every built-in skill and its files
    List {
        /// Include companion file names
        #[arg(long)]
        files: bool,
    },
    /// Print one skill (SKILL.md by default)
    Show {
        name: String,
        #[arg(long)]
        file: Option<String>,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Validate findings.json against the report schema
    ValidateFindings { file: PathBuf },
    /// Validate coverage-ledger.json identity and state invariants
    ValidateLedger { file: PathBuf },
}

#[derive(Subcommand)]
enum EngagementCmd {
    /// Create an engagement with a scope document or inline scope
    Init {
        name: String,
        /// Scope text: a file path, or an inline list (hosts/CIDRs/domains)
        #[arg(long)]
        scope: String,
    },
    /// List engagements
    List,
    /// Show one engagement's inventory and classes
    Show { name: String },
}

#[derive(Subcommand)]
enum ScopeCmd {
    /// Import a JSON or text scope document
    Import {
        #[arg(long)]
        file: PathBuf,
        /// Also create/update this engagement
        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Subcommand)]
enum IntelCmd {
    /// HackerOne structured scope (needs HACKERONE_API_USERNAME/TOKEN)
    Program { program: String },
    /// Search the embedded corpus for a duplicate pattern
    Duplicates { query: String },
}

#[derive(Subcommand)]
enum TraceCmd {
    /// Export one flow's trace as JSON
    Export {
        flow: String,
        /// Write to a file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Print one flow's event timeline
    Replay { flow: String },
}

#[derive(Subcommand)]
enum SessionCmd {
    /// List sessions, newest first
    List {
        #[arg(long, default_value_t = 20)]
        limit: i64,
    },
    /// Create a session and print its ID
    New {
        #[arg(long)]
        title: Option<String>,
    },
    /// Show one session and its transcript
    Show { id: String },
    /// Rename a session
    Rename { id: String, title: String },
    /// Delete a session
    Delete {
        id: String,
        #[arg(long)]
        yes: bool,
    },
    /// Export a session transcript as Markdown
    Export {
        id: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum StateCmd {
    /// Write flows, findings, events and memory as JSON
    Export {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Merge a state document into this data root
    Import {
        file: PathBuf,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum QueueCmd {
    /// Schedule a flow to run the next time `lantern daemon` polls
    Add {
        #[arg(long)]
        target: String,
        #[arg(long)]
        scope: String,
        #[arg(long)]
        roles: Option<String>,
        #[arg(long)]
        offensive: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        steps: Option<usize>,
    },
    /// List queued jobs
    List {
        /// Filter to one status: pending, running, done, failed
        #[arg(long)]
        status: Option<String>,
    },
    /// Remove a pending or finished job (a running one must finish first)
    Remove { id: i64 },
}

#[tokio::main]
async fn main() {
    // Piping output to `head`/`less` should end the process quietly, not
    // panic on a broken stdout pipe.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    if let Err(e) = real_main().await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

const HELP: &str = concat!(
    "Lantern: an evidence-first security assessment agent for your terminal\n\n",
    "Usage: lantern [command] [args]\n",
    "       lantern \"assess example.com\"   # prompt-first, target inferred\n\n",
    "Assess\n",
    "  run         Run an assessment flow against an in-scope target\n",
    "  \"…\"         Prompt-first assessment; target inferred\n",
    "  chat        Conversational terminal (the default with no command)\n",
    "  tools       List every tool this build can use\n",
    "  skills      Built-in skill library (list or show)\n",
    "  hunt        Focused hunt for one vulnerability class\n",
    "  triage      Apply the seven-question gate to a candidate\n",
    "  surface     Rank an attack-surface inventory\n",
    "  diff        Compare two recon snapshots\n",
    "  classify    Map an asset to applicable test classes\n",
    "  engagement  Persistent state: init, list, show\n",
    "  scope       Import and normalize a scope document\n",
    "  recon       Build a ranked attack-surface inventory\n",
    "  draft       Write a report draft from an engagement\n",
    "  verify-findings  Verify findings against the seven-question gate\n",
    "  metrics     Coverage and finding metrics\n",
    "  token-scan  Credential-shaped string scan\n",
    "  chain       Order findings by severity and dependency\n",
    "  intel       Program scope and duplicate-pattern search\n",
    "  eval        Offline evaluation fixtures\n",
    "  autopilot   Run an auto-classified hunt\n",
    "\nConfigure\n",
    "  setup       Install and configure host tools\n",
    "  model       View or switch models and set reasoning effort\n",
    "  doctor      Check the host, budget, and integrations\n",
    "\nObserve\n",
    "  status      Readiness, budget, and activity summary\n",
    "  verify      Verify that the binary matches its signed release\n",
    "  flows       List recorded flows\n",
    "  graph       Asset and exploration graphs for one flow\n",
    "  evidence    Captured HTTP exchanges linked to findings\n",
    "  reports     List published reports (./reports or ~/lantern-reports)\n",
    "  report      Render a stored report\n",
    "  memory      Inspect, search, or consolidate layered memory\n",
    "  audit       Validate audit artifacts (findings, coverage ledger)\n",
    "\nData\n",
    "  state       Export or import flows, findings, and memory\n",
    "  session     List, create, rename or delete chat sessions\n",
    "  gc          Apply retention: compress, prune, and vacuum\n",
    "  delete      Permanently remove a flow\n",
    "\nRun unattended\n",
    "  queue       Schedule, list or remove daemon jobs\n",
    "  daemon      Poll the queue and run jobs\n",
    "\nDeploy\n",
    "  update      Install a verified release (--check, --notes, --dry-run)\n",
    "\nOther\n",
    "  version     Show build, provider, and storage details\n",
    "  help        Show this help (also: lantern <command> --help)\n",
);

fn wants_top_level_help(args: &[String]) -> bool {
    matches!(
        args.get(1).map(String::as_str),
        Some("help") | Some("--help") | Some("-h")
    )
}

fn print_help() {
    println!("Lantern {}", env!("CARGO_PKG_VERSION"));
    print!("{HELP}");
}

struct PromptInvocation {
    prompt: Option<String>,
    file: Option<PathBuf>,
    target: Option<String>,
    scope: Option<String>,
    roles: Option<String>,
    offensive: bool,
    dry_run: bool,
    steps: Option<usize>,
    interactive: bool,
    autonomous: bool,
    workers: usize,
    rounds: usize,
    intent_turns: usize,
    noise_ms: u64,
    canary: Option<String>,
    test_accounts: Vec<String>,
    tenants: Vec<String>,
}

/// Parse `lantern <instruction> [flags]`. The instruction is every bare word
/// before the first flag, so both `lantern "assess example.com"` and
/// `lantern assess example.com --dry-run` work. A known subcommand still
/// routes through clap.
fn prompt_invocation(argv: &[String]) -> Option<PromptInvocation> {
    if argv.len() < 2 || argv[1].starts_with('-') {
        return None;
    }
    let known = Cli::command()
        .get_subcommands()
        .any(|c| c.get_name() == argv[1]);
    if known {
        return None;
    }
    let mut inv = PromptInvocation {
        prompt: None,
        file: None,
        target: None,
        scope: None,
        roles: None,
        offensive: false,
        dry_run: false,
        steps: None,
        interactive: false,
        autonomous: true,
        workers: 2,
        rounds: 6,
        intent_turns: 8,
        noise_ms: 200,
        canary: None,
        test_accounts: Vec::new(),
        tenants: Vec::new(),
    };
    let mut words = Vec::new();
    let mut i = 1;
    while i < argv.len() && !argv[i].starts_with('-') {
        words.push(argv[i].clone());
        i += 1;
    }
    if !words.is_empty() {
        inv.prompt = Some(words.join(" "));
    }
    while i < argv.len() {
        let flag = argv[i].as_str();
        let mut value = |name: &str| -> Option<String> {
            if i + 1 >= argv.len() {
                eprintln!("error: {name} needs a value");
                return None;
            }
            i += 1;
            Some(argv[i].clone())
        };
        match flag {
            "--dry-run" => inv.dry_run = true,
            "--offensive" => inv.offensive = true,
            "--interactive" => inv.interactive = true,
            "--autonomous" => inv.autonomous = true,
            "--pipeline" => inv.autonomous = false,
            "--workers" => {
                inv.workers = value("--workers").and_then(|v| v.parse().ok()).unwrap_or(2)
            }
            "--rounds" => inv.rounds = value("--rounds").and_then(|v| v.parse().ok()).unwrap_or(6),
            "--intent-turns" => {
                inv.intent_turns = value("--intent-turns")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(8)
            }
            "--noise-ms" => {
                inv.noise_ms = value("--noise-ms")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(200)
            }
            "--canary" => inv.canary = value("--canary"),
            "--test-account" => {
                if let Some(v) = value("--test-account") {
                    inv.test_accounts.push(v);
                }
            }
            "--tenant" | "--tenants" => {
                if let Some(v) = value(flag) {
                    inv.tenants.push(v);
                }
            }
            "--file" => inv.file = value("--file").map(PathBuf::from),
            "--target" => inv.target = value("--target"),
            "--scope" => inv.scope = value("--scope"),
            "--roles" => inv.roles = value("--roles"),
            "--steps" => inv.steps = value("--steps").and_then(|v| v.parse().ok()),
            other => {
                eprintln!("error: unknown option `{other}` for a prompt-first run");
                return None;
            }
        }
        i += 1;
    }
    if inv.prompt.is_none() && inv.file.is_none() {
        return None;
    }
    Some(inv)
}

async fn real_main() -> anyhow::Result<()> {
    let argv: Vec<String> = std::env::args().collect();
    if wants_top_level_help(&argv) {
        print_help();
        return Ok(());
    }
    let prompt_first = prompt_invocation(&argv);
    let cli = if prompt_first.is_some() {
        None
    } else {
        Some(Cli::parse())
    };
    if let Some(verbose) = cli.as_ref().map(|c| c.verbose) {
        match verbose {
            0 => {}
            1 => std::env::set_var("RUST_LOG", "lantern=debug,warn"),
            _ => std::env::set_var("RUST_LOG", "trace"),
        }
    }

    let mut config = Config::load().context("loading configuration")?;
    // Layer the wizard's preferences and credentials over the environment.
    prefs::apply(&mut config);
    config.init_dirs().context("creating the data root")?;
    // The TUI owns the alternate screen; stderr logs would corrupt it. Keep
    // the file log, silence the console only for the conversational surfaces.
    let console_logs = match (&prompt_first, cli.as_ref()) {
        (Some(_), _) => false,
        (None, Some(c)) => !matches!(c.cmd, None | Some(Cmd::Chat { .. })),
        (None, None) => true,
    };
    // Keeps the guard alive for the whole run.
    let _log =
        lantern_core::logging::init_with(&config, console_logs).context("initialising logging")?;

    // `lantern "assess example.com"` - the prompt-first path. There is no
    // separate `ask` command: this is the single conversational entry point,
    // like starting a conversation with a sentence.
    if let Some(inv) = prompt_first {
        return ask::run(
            config,
            ask::Args {
                prompt: inv.prompt,
                file: inv.file,
                target: inv.target,
                scope: inv.scope,
                roles: inv.roles,
                offensive: inv.offensive,
                dry_run: inv.dry_run,
                steps: inv.steps,
                interactive: inv.interactive,
                autonomous: inv.autonomous,
                workers: inv.workers,
                rounds: inv.rounds,
                intent_turns: inv.intent_turns,
                noise_ms: inv.noise_ms,
                canary: inv.canary,
                test_accounts: inv.test_accounts,
                tenants: inv.tenants,
            },
        )
        .await;
    }
    let cli = cli.expect("not prompt-first, so clap ran");

    let Some(command) = cli.cmd else {
        // No subcommand opens the conversational terminal.
        return chat::run(
            config,
            chat::Args {
                session: None,
                continue_session: false,
                target: None,
                scope: None,
                roles: None,
                offensive: false,
                dry_run: false,
                steps: None,
                canary: None,
                test_accounts: Vec::new(),
                tenants: Vec::new(),
            },
        )
        .await;
    };
    match command {
        Cmd::Doctor => doctor::run(&config).await?,
        Cmd::Gc => misc::gc(&config)?,
        // Updating replaces the binary on disk; it takes no configuration
        // and no target, so it sits outside the assessment commands.
        Cmd::Update {
            check,
            notes,
            dry_run,
            force,
            version,
        } => {
            update::run(update::Args {
                check,
                notes,
                dry_run,
                force,
                version,
            })
            .await?
        }
        Cmd::Version => extras::version(&config)?,
        Cmd::Status => extras::status(&config)?,
        Cmd::Verify => update::verify_install().await?,
        Cmd::Hunt {
            class,
            target,
            scope,
            offensive,
            dry_run,
            steps,
        } => {
            hunt::hunt(
                config.clone(),
                &class,
                &target,
                &scope,
                offensive,
                steps,
                dry_run,
            )
            .await?
        }
        Cmd::Diagnose {
            target,
            scope,
            finding_title,
            severity,
            impact,
            remediation,
        } => {
            diagnose::run(
                config.clone(),
                diagnose::Args {
                    target,
                    scope,
                    finding_title,
                    severity,
                    impact,
                    remediation,
                },
            )
            .await?
        }
        Cmd::Probe {
            kind,
            target,
            port,
            ports,
            scope,
            offensive,
            send,
            path,
            user,
            database,
            relay,
            implicit_tls,
            mail_from,
            rcpt_to,
            canary,
            victim_cookie,
            attacker_cookie,
            finding_title,
            severity,
            impact,
            remediation,
            max_requests,
        } => {
            probe::run(
                config.clone(),
                probe::Args {
                    kind,
                    target,
                    port,
                    ports,
                    scope,
                    offensive,
                    send,
                    path,
                    user,
                    database,
                    relay,
                    implicit_tls,
                    mail_from,
                    rcpt_to,
                    canary,
                    victim_cookie,
                    attacker_cookie,
                    finding_title,
                    severity,
                    impact,
                    remediation,
                    max_requests,
                },
            )
            .await?
        }
        Cmd::Triage { file } => hunt::run_triage(file.as_deref())?,
        Cmd::Surface { file } => {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            let value: serde_json::Value =
                serde_json::from_str(&text).context("parsing the surface inventory as JSON")?;
            hunt::print_rank(&value)?;
        }
        Cmd::Diff { old, new } => {
            let old: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(&old)
                    .with_context(|| format!("reading {}", old.display()))?,
            )
            .context("parsing the old snapshot")?;
            let new: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(&new)
                    .with_context(|| format!("reading {}", new.display()))?,
            )
            .context("parsing the new snapshot")?;
            let (added, removed) = hunt::diff(&old, &new)?;
            println!("added ({}):", added.len());
            for a in &added {
                println!("  + {a}");
            }
            println!("removed ({}):", removed.len());
            for r in &removed {
                println!("  - {r}");
            }
        }
        Cmd::Classify { asset } => {
            let classes = hunt::classify(&asset);
            println!("{}", classes.join(", "));
            println!(
                "playbook: offensive-testing / {}",
                hunt::class_file(&classes[0])
            );
        }
        Cmd::Engagement { action } => match action {
            EngagementCmd::Init { name, scope } => {
                let text = if Path::new(&scope).is_file() {
                    std::fs::read_to_string(&scope)?
                } else {
                    scope
                };
                engagement::init(&config, &name, &text)?
            }
            EngagementCmd::List => engagement::list(&config)?,
            EngagementCmd::Show { name } => engagement::show(&config, &name)?,
        },
        Cmd::Scope { action } => match action {
            ScopeCmd::Import { file, name } => {
                engagement::scope_import(&config, &file, name.as_deref())?
            }
        },
        Cmd::Recon {
            name,
            manifest,
            live,
        } => engagement::recon(&config, &name, &manifest, live).await?,
        Cmd::Draft { name } => engagement::report_draft(&config, &name)?,
        Cmd::VerifyFindings {
            file,
            scope,
            engagement,
        } => engagement::verify_findings(&config, &file, scope.as_deref(), engagement.as_deref())?,
        Cmd::Metrics { name } => engagement::metrics(&config, &name)?,
        Cmd::Eval { json } => engagement::eval(json)?,
        Cmd::TokenScan { file } => engagement::token_scan(&file)?,
        Cmd::Chain { file } => engagement::chain(&file)?,
        Cmd::Intel { action } => match action {
            IntelCmd::Program { program } => engagement::intel_program(&program).await?,
            IntelCmd::Duplicates { query } => engagement::intel_duplicates(&query)?,
        },
        Cmd::Autopilot {
            target,
            scope,
            offensive,
            dry_run,
            steps,
        } => {
            hunt::hunt(
                config.clone(),
                "auto",
                &target,
                &scope,
                offensive,
                steps,
                dry_run,
            )
            .await?
        }
        Cmd::Model { action } => match action {
            None => extras::model_show(&config)?,
            Some(ModelCmd::List { provider, refresh }) => {
                extras::model_list(&config, provider.as_deref(), refresh).await?
            }
            Some(ModelCmd::Use { target }) => extras::model_use(&config, &target)?,
            Some(ModelCmd::Effort { level }) => extras::model_effort(&config, level.as_deref())?,
        },
        Cmd::Memory { action } => match action {
            MemoryCmd::List { limit } => extras::memory_list(&config, limit)?,
            MemoryCmd::Search {
                query,
                scope,
                limit,
            } => extras::memory_search(&config, &query, &scope, limit)?,
            MemoryCmd::Stats => extras::memory_stats(&config)?,
            MemoryCmd::Consolidate { scope } => extras::memory_consolidate(&config, &scope).await?,
            MemoryCmd::Forget { scope, yes } => extras::memory_forget(&config, &scope, yes)?,
        },
        Cmd::Skills { action } => match action {
            SkillsCmd::List { files } => extras::skills_list(files)?,
            SkillsCmd::Show { name, file } => extras::skills_show(&name, file.as_deref())?,
        },
        Cmd::Audit { action } => match action {
            AuditCmd::ValidateFindings { file } => extras::audit_validate("findings", &file)?,
            AuditCmd::ValidateLedger { file } => extras::audit_validate("ledger", &file)?,
        },
        Cmd::State { action } => match action {
            StateCmd::Export { out } => extras::state_export(&config, out)?,
            StateCmd::Import { file, yes } => extras::state_import(&config, &file, yes)?,
        },
        Cmd::Session { action } => match action {
            SessionCmd::List { limit } => extras::session_list(&config, limit)?,
            SessionCmd::New { title } => extras::session_new(&config, title.as_deref())?,
            SessionCmd::Show { id } => extras::session_show(&config, &id)?,
            SessionCmd::Rename { id, title } => extras::session_rename(&config, &id, &title)?,
            SessionCmd::Delete { id, yes } => extras::session_delete(&config, &id, yes)?,
            SessionCmd::Export { id, out } => extras::session_export(&config, &id, out)?,
        },
        cmd => {
            match cmd {
                Cmd::Probe { .. } => {
                    unreachable!("probe is dispatched before the fallback match")
                }
                Cmd::Diagnose { .. } => {
                    unreachable!("diagnose is dispatched before the fallback match")
                }
                Cmd::Resume { flow } => {
                    let db = lantern_core::storage::Db::open(&config.paths.db())?;
                    let stored = db
                        .get_flow(&flow)?
                        .ok_or_else(|| anyhow::anyhow!("no such flow `{flow}`"))?;
                    let opt = &stored.options;
                    let flag = |key: &str| opt.get(key).and_then(|v| v.as_bool()).unwrap_or(false);
                    let num = |key: &str, default: u64| {
                        opt.get(key).and_then(|v| v.as_u64()).unwrap_or(default)
                    };
                    let offensive = flag("offensive");
                    let dry_run = flag("dry_run");
                    config.offensive = config.offensive || offensive;
                    run::run(
                        config,
                        run::Args {
                            target: stored.target.clone(),
                            scope: stored.scope.clone(),
                            resume_of: Some(flow.clone()),
                            roles: None,
                            offensive,
                            dry_run,
                            steps: None,
                            interactive: false,
                            autonomous: flag("autonomous"),
                            workers: num("workers", 2) as usize,
                            rounds: num("rounds", 6) as usize,
                            intent_turns: num("intent_turns", 8) as usize,
                            noise_ms: num("noise_ms", 200),
                            canary: None,
                            test_accounts: Vec::new(),
                            tenants: Vec::new(),
                            max_requests_per_host: 0,
                            max_total_requests: 0,
                            strict_evidence: flag("strict_evidence"),
                            verify_findings: flag("verify_findings"),
                            events: false,
                        },
                    )
                    .await?;
                }
                Cmd::Run {
                    target,
                    scope,
                    roles,
                    offensive,
                    dry_run,
                    steps,
                    interactive,
                    autonomous,
                    workers,
                    rounds,
                    intent_turns,
                    noise_ms,
                    canary,
                    test_accounts,
                    tenants,
                    max_requests_per_host,
                    max_total_requests,
                    strict_evidence,
                    verify_findings,
                    events,
                } => {
                    config.offensive = config.offensive || offensive;
                    run::run(
                        config,
                        run::Args {
                            target,
                            scope,
                            resume_of: None,
                            roles,
                            offensive,
                            dry_run,
                            steps,
                            interactive,
                            autonomous,
                            workers,
                            rounds,
                            intent_turns,
                            noise_ms,
                            canary,
                            test_accounts,
                            tenants,
                            max_requests_per_host,
                            max_total_requests,
                            strict_evidence,
                            verify_findings,
                            events,
                        },
                    )
                    .await?;
                }
                // Setup is the one command that downloads and builds gigabytes
                // (packages, john from source, template clones), so it is the
                // only place the free-space floor refuses. Everything else is
                // bounded by the data-root and log caps, and an already
                // configured machine must not be blocked from working.
                Cmd::Setup => {
                    retention::check_floor(&config)?;
                    setup::run(config).await?
                }
                Cmd::Chat {
                    session,
                    continue_session,
                    target,
                    scope,
                    roles,
                    offensive,
                    dry_run,
                    steps,
                    canary,
                    test_accounts,
                    tenants,
                } => {
                    config.offensive = config.offensive || offensive;
                    chat::run(
                        config,
                        chat::Args {
                            session,
                            continue_session,
                            target,
                            scope,
                            roles,
                            offensive,
                            dry_run,
                            steps,
                            canary,
                            test_accounts,
                            tenants,
                        },
                    )
                    .await?;
                }
                Cmd::Graph { flow_id } => misc::graph(&config, &flow_id)?,
                Cmd::Evidence { flow_id, id } => misc::evidence(&config, &flow_id, id)?,
                Cmd::Flows { limit } => misc::flows(&config, limit)?,
                Cmd::Reports { open } => misc::reports(&config, open)?,
                Cmd::Report { flow_id, out } => misc::report(&config, &flow_id, out)?,
                Cmd::Delete { flow_id, yes } => {
                    println!("{}", misc::delete_flow(&config, &flow_id, yes)?)
                }
                Cmd::Trace { action } => match action {
                    TraceCmd::Export { flow, out } => trace::export(&config, &flow, out)?,
                    TraceCmd::Replay { flow } => trace::replay(&config, &flow)?,
                },
                Cmd::Tools => misc::tools(&config)?,
                Cmd::Queue { action } => match action {
                    QueueCmd::Add {
                        target,
                        scope,
                        roles,
                        offensive,
                        dry_run,
                        steps,
                    } => {
                        daemon::queue_add(&config, target, scope, roles, offensive, dry_run, steps)?
                    }
                    QueueCmd::List { status } => daemon::queue_list(&config, status)?,
                    QueueCmd::Remove { id } => daemon::queue_remove(&config, id)?,
                },
                Cmd::Daemon { interval } => daemon::run_daemon(config, interval).await?,
                Cmd::Doctor
                | Cmd::Gc
                | Cmd::Update { .. }
                | Cmd::Version
                | Cmd::Status
                | Cmd::Verify
                | Cmd::Hunt { .. }
                | Cmd::Triage { .. }
                | Cmd::Surface { .. }
                | Cmd::Diff { .. }
                | Cmd::Classify { .. }
                | Cmd::Engagement { .. }
                | Cmd::Scope { .. }
                | Cmd::Recon { .. }
                | Cmd::Draft { .. }
                | Cmd::VerifyFindings { .. }
                | Cmd::Metrics { .. }
                | Cmd::Eval { .. }
                | Cmd::Trace { .. }
                | Cmd::TokenScan { .. }
                | Cmd::Chain { .. }
                | Cmd::Intel { .. }
                | Cmd::Autopilot { .. }
                | Cmd::Model { .. }
                | Cmd::Memory { .. }
                | Cmd::Skills { .. }
                | Cmd::Audit { .. }
                | Cmd::State { .. }
                | Cmd::Session { .. } => unreachable!("handled above"),
            }
        }
    }
    Ok(())
}
