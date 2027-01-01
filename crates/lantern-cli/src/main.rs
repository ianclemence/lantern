mod ask;
mod chat;
mod daemon;
mod diagnose;
mod doctor;
mod engagement;
mod eval;
mod extras;
mod fleet;
mod hunt;
mod markdown;
mod misc;
mod prefs;
mod probe;
mod range;
mod run;
mod setup;
mod trace;
mod update;
mod wizard;
mod workspace;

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
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    Doctor,

    Setup,

    Run {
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

        #[arg(long)]
        interactive: bool,

        #[arg(long)]
        autonomous: bool,

        #[arg(long, default_value_t = 2)]
        workers: usize,

        #[arg(long, default_value_t = 6)]
        rounds: usize,

        #[arg(long, default_value_t = 8)]
        intent_turns: usize,

        #[arg(long, default_value_t = 200)]
        noise_ms: u64,

        #[arg(long)]
        canary: Option<String>,

        #[arg(long = "test-account")]
        test_accounts: Vec<String>,

        #[arg(long)]
        tenants: Vec<String>,

        #[arg(long, default_value_t = 0)]
        max_requests_per_host: u32,

        #[arg(long, default_value_t = 0)]
        max_total_requests: u32,

        #[arg(long)]
        strict_evidence: bool,

        #[arg(long)]
        verify_findings: bool,

        #[arg(long)]
        events: bool,
    },

    Resume {
        flow: String,
    },

    Chat {
        #[arg(long)]
        session: Option<String>,

        #[arg(long = "continue", short = 'c')]
        continue_session: bool,

        #[arg(long)]
        target: Option<String>,

        #[arg(long)]
        scope: Option<String>,

        #[arg(long)]
        roles: Option<String>,

        #[arg(long)]
        offensive: bool,

        #[arg(long)]
        dry_run: bool,

        #[arg(long)]
        steps: Option<usize>,

        #[arg(long)]
        canary: Option<String>,

        #[arg(long = "test-account")]
        test_accounts: Vec<String>,

        #[arg(long)]
        tenants: Vec<String>,
    },

    Graph {
        flow_id: String,
    },

    Evidence {
        flow_id: String,

        #[arg(long)]
        id: Option<i64>,
    },

    Flows {
        #[arg(long, default_value_t = 20)]
        limit: i64,
    },

    Reports {
        #[arg(long)]
        open: bool,
    },

    Report {
        flow_id: String,

        #[arg(long)]
        out: Option<PathBuf>,
    },

    Delete {
        flow_id: String,

        #[arg(long)]
        yes: bool,
    },

    Tools,

    Gc,

    Queue {
        #[command(subcommand)]
        action: QueueCmd,
    },

    Daemon {
        #[arg(long, default_value_t = 30)]
        interval: u64,
    },

    Update {
        #[arg(long)]
        check: bool,

        #[arg(long)]
        notes: bool,

        #[arg(long)]
        dry_run: bool,

        #[arg(long)]
        force: bool,

        #[arg(long)]
        version: Option<String>,
    },

    Version,

    Status,

    Verify,

    Hunt {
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

    Diagnose {
        target: String,

        #[arg(long)]
        scope: Option<String>,

        #[arg(long)]
        finding_title: Option<String>,

        #[arg(long)]
        severity: Option<String>,
        #[arg(long)]
        impact: Option<String>,
        #[arg(long)]
        remediation: Option<String>,
    },

    Probe {
        kind: String,

        target: String,

        #[arg(long)]
        port: Option<u16>,

        #[arg(long)]
        ports: Option<String>,

        #[arg(long)]
        scope: Option<String>,

        #[arg(long)]
        offensive: bool,

        #[arg(long)]
        send: Option<String>,

        #[arg(long)]
        path: Option<String>,

        #[arg(long)]
        user: Option<String>,

        #[arg(long)]
        database: Option<String>,

        #[arg(long)]
        relay: bool,

        #[arg(long)]
        implicit_tls: bool,
        #[arg(long)]
        mail_from: Option<String>,
        #[arg(long)]
        rcpt_to: Option<String>,

        #[arg(long)]
        canary: Option<String>,

        #[arg(long)]
        victim_cookie: Option<String>,

        #[arg(long)]
        attacker_cookie: Option<String>,

        #[arg(long)]
        finding_title: Option<String>,

        #[arg(long)]
        severity: Option<String>,

        #[arg(long)]
        impact: Option<String>,

        #[arg(long)]
        remediation: Option<String>,

        #[arg(long, value_delimiter = ',')]
        banner: Option<Vec<String>>,

        #[arg(long, default_value_t = 0)]
        max_requests: u32,
    },

    Triage {
        #[arg(long)]
        file: Option<PathBuf>,
    },

    Surface {
        #[arg(long)]
        file: PathBuf,
    },

    Diff {
        #[arg(long)]
        old: PathBuf,
        #[arg(long)]
        new: PathBuf,
    },

    Classify {
        asset: String,
    },

    Engagement {
        #[command(subcommand)]
        action: EngagementCmd,
    },

    Scope {
        #[command(subcommand)]
        action: ScopeCmd,
    },

    Recon {
        name: String,

        #[arg(long)]
        manifest: PathBuf,

        #[arg(long)]
        live: bool,
    },

    Draft {
        name: String,
    },

    VerifyFindings {
        #[arg(long)]
        file: PathBuf,

        #[arg(long)]
        scope: Option<String>,

        #[arg(long)]
        engagement: Option<String>,
    },

    Metrics {
        name: String,
    },

    Eval {
        #[arg(long)]
        json: bool,

        #[arg(long)]
        scenario: Option<String>,

        #[arg(long)]
        all: bool,

        #[arg(long)]
        dir: Option<String>,

        #[arg(long)]
        persona_compare: Option<String>,
    },

    Trace {
        #[command(subcommand)]
        action: TraceCmd,
    },

    TokenScan {
        file: PathBuf,
    },

    Chain {
        file: PathBuf,
    },

    Intel {
        #[command(subcommand)]
        action: IntelCmd,
    },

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

    Model {
        #[command(subcommand)]
        action: Option<ModelCmd>,
    },

    Memory {
        #[command(subcommand)]
        action: MemoryCmd,
    },

    Skills {
        #[command(subcommand)]
        action: SkillsCmd,
    },

    Audit {
        #[command(subcommand)]
        action: AuditCmd,
    },

    State {
        #[command(subcommand)]
        action: StateCmd,
    },

    Workspace {
        #[command(subcommand)]
        action: WorkspaceCmd,
    },

    Session {
        #[command(subcommand)]
        action: SessionCmd,
    },

    Fleet {
        #[command(subcommand)]
        action: FleetCmd,
    },

    BenchCrypto {
        #[arg(long)]
        model: Option<String>,

        #[arg(long, default_value_t = 3)]
        epochs: usize,

        #[arg(long)]
        domain: Option<String>,

        #[arg(long)]
        filter: Option<String>,

        #[arg(long, default_value_t = 2)]
        concurrency: usize,

        #[arg(long)]
        limit: Option<usize>,

        #[arg(long)]
        dry_run: bool,
    },

    Range {
        #[command(subcommand)]
        action: RangeCmd,
    },
}

#[derive(Subcommand)]
enum RangeCmd {
    Up {
        #[arg(long)]
        services: Option<String>,
    },

    Down,

    Status,
}

#[derive(Subcommand)]
enum FleetCmd {
    New {
        name: String,

        #[arg(long = "targets")]
        targets: String,

        #[arg(long)]
        scope: String,

        #[arg(long)]
        offensive: bool,

        #[arg(long)]
        dry_run: bool,

        #[arg(long, default_value_t = 2)]
        workers: usize,

        #[arg(long, default_value_t = 1)]
        rounds: usize,

        #[arg(long, default_value_t = 8)]
        intent_turns: usize,

        #[arg(long, default_value_t = 100)]
        max_total_requests: u32,
    },

    Run {
        name: String,

        #[arg(long, default_value_t = 2)]
        parallel: usize,
    },

    Status {
        name: String,
    },

    List,

    Report {
        name: String,
    },
}

#[derive(Subcommand)]
enum ModelCmd {
    List {
        provider: Option<String>,

        #[arg(long)]
        refresh: bool,
    },

    Use {
        target: String,
    },

    Effort {
        level: Option<String>,
    },
}

#[derive(Subcommand)]
enum MemoryCmd {
    List {
        #[arg(long, default_value_t = 20)]
        limit: i64,
    },

    Search {
        query: String,

        #[arg(long, default_value = "global")]
        scope: String,
        #[arg(long, default_value_t = 10)]
        limit: i64,
    },

    Stats,

    Consolidate {
        scope: String,
    },

    Forget {
        scope: String,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum SkillsCmd {
    List {
        #[arg(long)]
        files: bool,
    },

    Show {
        name: String,
        #[arg(long)]
        file: Option<String>,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    ValidateFindings { file: PathBuf },

    ValidateLedger { file: PathBuf },
}

#[derive(Subcommand)]
enum EngagementCmd {
    Init {
        name: String,

        #[arg(long)]
        scope: String,
    },

    List,

    Show {
        name: String,
    },
}

#[derive(Subcommand)]
enum ScopeCmd {
    Import {
        #[arg(long)]
        file: PathBuf,

        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Subcommand)]
enum IntelCmd {
    Program { program: String },

    Duplicates { query: String },
}

#[derive(Subcommand)]
enum TraceCmd {
    Export {
        flow: String,

        #[arg(long)]
        out: Option<PathBuf>,
    },

    Replay {
        flow: String,
    },
}

#[derive(Subcommand)]
enum SessionCmd {
    List {
        #[arg(long, default_value_t = 20)]
        limit: i64,
    },

    New {
        #[arg(long)]
        title: Option<String>,
    },

    Show {
        id: String,
    },

    Rename {
        id: String,
        title: String,
    },

    Delete {
        id: String,
        #[arg(long)]
        yes: bool,
    },

    Export {
        id: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum StateCmd {
    Export {
        #[arg(long)]
        out: Option<PathBuf>,
    },

    Import {
        file: PathBuf,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum WorkspaceCmd {
    Init {
        path: Option<PathBuf>,
    },

    Path,

    Status,

    Target {
        #[command(subcommand)]
        action: WorkspaceTargetCmd,
    },

    Evidence {
        #[command(subcommand)]
        action: WorkspaceEvidenceCmd,
    },

    Worker {
        #[command(subcommand)]
        action: WorkspaceWorkerCmd,
    },
}

#[derive(Subcommand)]
enum WorkspaceTargetCmd {
    Set {
        slug: String,
        #[arg(long)]
        json: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
    },

    Show {
        slug: String,
    },

    List,
}

#[derive(Subcommand)]
enum WorkspaceEvidenceCmd {
    Add {
        file: PathBuf,
        #[arg(long)]
        target: String,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        note: Option<String>,
    },

    List {
        #[arg(long)]
        target: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum WorkspaceWorkerCmd {
    Start {
        name: String,
        #[arg(long)]
        target: String,
        #[arg(long, default_value_t = 5)]
        max_active: usize,
        #[arg(long)]
        force: bool,
    },

    Stop {
        name: String,
        #[arg(long, default_value = "done")]
        status: String,
        #[arg(long)]
        reason: Option<String>,
    },

    List,

    Prune {
        #[arg(long)]
        stale_secs: Option<u64>,
    },
}

#[derive(Subcommand)]
enum QueueCmd {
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
        #[arg(long)]
        autonomous: bool,
        #[arg(long, default_value_t = 2)]
        workers: usize,
        #[arg(long, default_value_t = 6)]
        rounds: usize,
        #[arg(long, default_value_t = 8)]
        intent_turns: usize,
        #[arg(long, default_value_t = 0)]
        max_requests_per_host: u32,
        #[arg(long, default_value_t = 0)]
        max_total_requests: u32,
    },

    List {
        #[arg(long)]
        status: Option<String>,
    },

    Remove {
        id: i64,
    },
}

#[tokio::main]
async fn main() {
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
    "  bench-crypto  Offline cryptography bug benchmark\n",
    "  autopilot   Run an auto-classified hunt\n",
    "\nLocal range\n",
    "  range       Replica range services: up [--services a,b,c], down, status\n",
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
    "  workspace   Persistent target memory, evidence index, and worker registry\n",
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

    prefs::apply(&mut config);
    config.init_dirs().context("creating the data root")?;

    let console_logs = match (&prompt_first, cli.as_ref()) {
        (Some(_), _) => false,
        (None, Some(c)) => !matches!(c.cmd, None | Some(Cmd::Chat { .. })),
        (None, None) => true,
    };

    let _log =
        lantern_core::logging::init_with(&config, console_logs).context("initialising logging")?;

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
            banner,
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
                    banner,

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
        Cmd::Eval {
            json,
            scenario,
            all,
            dir,
            persona_compare,
        } => {
            if let Some(path) = persona_compare {
                let sc = eval::load_scenario(&path)?;
                let report = eval::run_persona_compare(&config, sc).await?;
                eval::print_report(&report);
                std::process::exit(i32::from(report.failed > 0));
            }
            if all {
                let failed = eval::run_all(&config, dir.as_deref().unwrap_or("evals")).await?;
                std::process::exit(i32::from(failed));
            }
            match scenario {
                Some(path) => {
                    let sc = eval::load_scenario(&path)?;
                    let report = eval::run_scenario(&config, sc).await?;
                    eval::print_report(&report);
                    std::process::exit(i32::from(report.failed > 0));
                }
                None => engagement::eval(json)?,
            }
        }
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
        Cmd::Workspace { action } => match action {
            WorkspaceCmd::Init { path } => workspace::init(path)?,
            WorkspaceCmd::Path => workspace::show_path()?,
            WorkspaceCmd::Status => workspace::status()?,
            WorkspaceCmd::Target { action } => match action {
                WorkspaceTargetCmd::Set { slug, json, file } => {
                    workspace::target_set(&slug, json.as_deref(), file.as_deref())?
                }
                WorkspaceTargetCmd::Show { slug } => workspace::target_show(&slug)?,
                WorkspaceTargetCmd::List => workspace::target_list()?,
            },
            WorkspaceCmd::Evidence { action } => match action {
                WorkspaceEvidenceCmd::Add {
                    file,
                    target,
                    kind,
                    source,
                    note,
                } => workspace::evidence_add(
                    &file,
                    &target,
                    kind.as_deref(),
                    source.as_deref(),
                    note.as_deref(),
                )?,
                WorkspaceEvidenceCmd::List { target, limit } => {
                    workspace::evidence_list(target.as_deref(), limit)?
                }
            },
            WorkspaceCmd::Worker { action } => match action {
                WorkspaceWorkerCmd::Start {
                    name,
                    target,
                    max_active,
                    force,
                } => workspace::worker_start(&name, &target, max_active, force)?,
                WorkspaceWorkerCmd::Stop {
                    name,
                    status,
                    reason,
                } => workspace::worker_stop(&name, &status, reason.as_deref())?,
                WorkspaceWorkerCmd::List => workspace::worker_list()?,
                WorkspaceWorkerCmd::Prune { stale_secs } => workspace::worker_prune(stale_secs)?,
            },
        },
        Cmd::Session { action } => match action {
            SessionCmd::List { limit } => extras::session_list(&config, limit)?,
            SessionCmd::New { title } => extras::session_new(&config, title.as_deref())?,
            SessionCmd::Show { id } => extras::session_show(&config, &id)?,
            SessionCmd::Rename { id, title } => extras::session_rename(&config, &id, &title)?,
            SessionCmd::Delete { id, yes } => extras::session_delete(&config, &id, yes)?,
            SessionCmd::Export { id, out } => extras::session_export(&config, &id, out)?,
        },
        Cmd::BenchCrypto {
            model,
            epochs,
            domain,
            filter,
            concurrency,
            limit,
            dry_run,
        } => {
            lantern_cli::bench_crypto::run(
                config,
                lantern_cli::bench_crypto::BenchArgs {
                    model,
                    epochs,
                    domain,
                    filter,
                    concurrency,
                    limit,
                    dry_run,
                },
            )
            .await?
        }
        Cmd::Fleet { action } => match action {
            FleetCmd::New {
                name,
                targets,
                scope,
                offensive,
                dry_run,
                workers,
                rounds,
                intent_turns,
                max_total_requests,
            } => fleet::new(
                &config,
                &name,
                &targets,
                &scope,
                fleet::NewOpts {
                    offensive,
                    dry_run,
                    workers,
                    rounds,
                    intent_turns,
                    max_total_requests,
                },
            )?,
            FleetCmd::Run { name, parallel } => fleet::run(&config, &name, parallel).await?,
            FleetCmd::Status { name } => fleet::status(&config, &name)?,
            FleetCmd::List => fleet::list(&config)?,
            FleetCmd::Report { name } => fleet::report(&config, &name)?,
        },
        Cmd::Range { action } => match action {
            RangeCmd::Up { services } => range::up(services.as_deref())?,
            RangeCmd::Down => range::down()?,
            RangeCmd::Status => range::status()?,
        },
        cmd => match cmd {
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
                    autonomous,
                    workers,
                    rounds,
                    intent_turns,
                    max_requests_per_host,
                    max_total_requests,
                } => daemon::queue_add(
                    &config,
                    target,
                    scope,
                    roles,
                    offensive,
                    dry_run,
                    steps,
                    autonomous,
                    workers,
                    rounds,
                    intent_turns,
                    max_requests_per_host,
                    max_total_requests,
                )?,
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
            | Cmd::TokenScan { .. }
            | Cmd::Chain { .. }
            | Cmd::Intel { .. }
            | Cmd::Autopilot { .. }
            | Cmd::Model { .. }
            | Cmd::Memory { .. }
            | Cmd::Skills { .. }
            | Cmd::Audit { .. }
            | Cmd::State { .. }
            | Cmd::Session { .. }
            | Cmd::Workspace { .. }
            | Cmd::Fleet { .. }
            | Cmd::Range { .. }
            | Cmd::BenchCrypto { .. } => unreachable!("handled above"),
        },
    }
    Ok(())
}
