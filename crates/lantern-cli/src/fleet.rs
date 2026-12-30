use anyhow::{Context, Result, bail};
use lantern_core::config::Config;
use lantern_core::storage::Db;
use lantern_core::storage::models::{Finding, L0Row, Severity};
use lantern_core::timeutil;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use tokio::task::JoinSet;

use crate::run;

const MAX_PARALLEL: usize = 4;
const MAX_ATTEMPTS: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetStatus {
    Queued,
    Running,
    Done,
    Failed,
}

impl TargetStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Done => "done",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaveOpts {
    #[serde(default)]
    pub offensive: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default = "default_workers")]
    pub workers: usize,
    #[serde(default = "default_rounds")]
    pub rounds: usize,
    #[serde(default = "default_intent_turns")]
    pub intent_turns: usize,
    #[serde(default = "default_max_total_requests")]
    pub max_total_requests: u32,
}

fn default_workers() -> usize {
    2
}

fn default_rounds() -> usize {
    1
}

fn default_intent_turns() -> usize {
    8
}

fn default_max_total_requests() -> u32 {
    100
}

impl Default for WaveOpts {
    fn default() -> Self {
        Self {
            offensive: false,
            dry_run: false,
            workers: default_workers(),
            rounds: default_rounds(),
            intent_turns: default_intent_turns(),
            max_total_requests: default_max_total_requests(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetTarget {
    pub target: String,
    pub scope: String,
    pub status: TargetStatus,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub flow_id: Option<String>,
    #[serde(default)]
    pub findings: usize,
    #[serde(default)]
    pub report: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fleet {
    pub name: String,
    pub created: i64,
    pub targets: Vec<FleetTarget>,
    pub wave_opts: WaveOpts,
}

impl Fleet {
    pub fn counts(&self) -> BTreeMap<TargetStatus, usize> {
        let mut out = BTreeMap::new();
        for t in &self.targets {
            *out.entry(t.status).or_insert(0) += 1;
        }
        out
    }
}

pub struct NewOpts {
    pub offensive: bool,
    pub dry_run: bool,
    pub workers: usize,
    pub rounds: usize,
    pub intent_turns: usize,
    pub max_total_requests: u32,
}

fn fleets_root(config: &Config) -> PathBuf {
    config.paths.root.join("fleets")
}

fn safe_name(name: &str) -> Result<String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !ok {
        bail!("fleet name must be 1-64 chars of letters, digits, '-' or '_'");
    }
    Ok(name.to_string())
}

fn fleet_path(config: &Config, name: &str) -> Result<PathBuf> {
    Ok(fleets_root(config).join(format!("{}.json", safe_name(name)?)))
}

fn save(config: &Config, fleet: &Fleet) -> Result<PathBuf> {
    let path = fleet_path(config, &fleet.name)?;
    std::fs::create_dir_all(fleets_root(config))?;
    std::fs::write(&path, serde_json::to_string_pretty(fleet)?)?;
    Ok(path)
}

pub fn load(config: &Config, name: &str) -> Result<Fleet> {
    let path = fleet_path(config, name)?;
    let text = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "reading {} (run `lantern fleet new {name} ...`)",
            path.display()
        )
    })?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

fn split_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn new(
    config: &Config,
    name: &str,
    targets_csv: &str,
    scope_csv: &str,
    opts: NewOpts,
) -> Result<()> {
    let name = safe_name(name)?;
    if fleet_path(config, &name).is_ok_and(|p| p.exists()) {
        bail!("fleet `{name}` already exists");
    }
    let targets = split_list(targets_csv);
    if targets.is_empty() {
        bail!("--targets parsed to nothing");
    }
    let scopes = split_list(scope_csv);
    if scopes.is_empty() {
        bail!("--scope parsed to nothing");
    }
    let paired = scopes.len() == targets.len();
    let rows = targets
        .iter()
        .enumerate()
        .map(|(i, target)| FleetTarget {
            target: target.clone(),
            scope: if paired {
                scopes[i].clone()
            } else {
                scopes.join(", ")
            },
            status: TargetStatus::Queued,
            attempts: 0,
            flow_id: None,
            findings: 0,
            report: None,
            error: None,
        })
        .collect();
    let fleet = Fleet {
        name,
        created: timeutil::now(),
        targets: rows,
        wave_opts: WaveOpts {
            offensive: opts.offensive,
            dry_run: opts.dry_run,
            workers: opts.workers,
            rounds: opts.rounds,
            intent_turns: opts.intent_turns,
            max_total_requests: opts.max_total_requests,
        },
    };
    let path = save(config, &fleet)?;
    println!(
        "fleet {} queued {} target(s), state at {}",
        fleet.name,
        fleet.targets.len(),
        path.display()
    );
    println!("{}", wave_table(&fleet));
    Ok(())
}

fn args_for_target(t: &FleetTarget, opts: &WaveOpts) -> run::Args {
    run::Args {
        target: t.target.clone(),
        scope: t.scope.clone(),
        resume_of: None,
        roles: None,
        offensive: opts.offensive,
        dry_run: opts.dry_run,
        steps: None,
        interactive: false,
        autonomous: true,
        workers: opts.workers.max(1),
        rounds: opts.rounds.max(1),
        intent_turns: opts.intent_turns.max(1),
        noise_ms: 200,
        canary: None,
        test_accounts: Vec::new(),
        tenants: Vec::new(),
        max_requests_per_host: 0,
        max_total_requests: opts.max_total_requests,
        strict_evidence: false,
        verify_findings: false,
        events: false,
    }
}

pub async fn run(config: &Config, name: &str, parallel: usize) -> Result<()> {
    let mut fleet = load(config, name)?;
    let parallel = parallel.clamp(1, MAX_PARALLEL);
    let mut wave: usize = 1;
    loop {
        let batch: Vec<usize> = (0..fleet.targets.len())
            .filter(|&i| fleet.targets[i].status == TargetStatus::Queued)
            .take(parallel)
            .collect();
        if batch.is_empty() {
            break;
        }
        println!(
            "fleet {}: wave {wave} launching {} target(s) at concurrency {parallel}",
            fleet.name,
            batch.len()
        );
        for &i in &batch {
            fleet.targets[i].status = TargetStatus::Running;
        }
        save(config, &fleet)?;
        println!("{}", wave_table(&fleet));

        let mut set: JoinSet<(usize, Result<lantern_agent::FlowOutcome>)> = JoinSet::new();
        for &i in &batch {
            let t = fleet.targets[i].clone();
            let opts = fleet.wave_opts.clone();
            let mut cfg = config.clone();
            cfg.offensive = cfg.offensive || opts.offensive;
            let args = args_for_target(&t, &opts);
            set.spawn(async move { (i, run::run(cfg, args).await) });
        }
        while let Some(joined) = set.join_next().await {
            let (i, outcome) = joined.context("a fleet campaign task crashed")?;
            let t = &mut fleet.targets[i];
            match outcome {
                Ok(out) => {
                    t.status = TargetStatus::Done;
                    t.flow_id = Some(out.flow_id);
                    t.findings = out.findings;
                    t.report = out.report.map(|p| p.display().to_string());
                    t.error = None;
                }
                Err(e) => {
                    t.attempts += 1;
                    if t.attempts >= MAX_ATTEMPTS {
                        t.status = TargetStatus::Failed;
                        t.error = Some(format!("{e:#}"));
                    } else {
                        t.status = TargetStatus::Queued;
                        t.error = Some(format!("attempt {}: {e:#}", t.attempts));
                    }
                }
            }
            save(config, &fleet)?;
            println!("{}", wave_table(&fleet));
        }
        wave += 1;
    }
    let counts = fleet.counts();
    let done = counts.get(&TargetStatus::Done).copied().unwrap_or(0);
    let failed = counts.get(&TargetStatus::Failed).copied().unwrap_or(0);
    let findings: usize = fleet.targets.iter().map(|t| t.findings).sum();
    println!(
        "fleet {} finished: {done} done, {failed} failed, {findings} finding(s)",
        fleet.name
    );
    if failed > 0 {
        println!("re-run `lantern fleet run {name}` to retry failed targets");
    }
    Ok(())
}

pub fn status(config: &Config, name: &str) -> Result<()> {
    let fleet = load(config, name)?;
    println!(
        "fleet {} (created {})",
        fleet.name,
        timeutil::rfc3339(fleet.created)
    );
    println!("{}", wave_table(&fleet));
    Ok(())
}

pub fn list(config: &Config) -> Result<()> {
    let root = fleets_root(config);
    let mut names: Vec<String> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&root) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "json") {
                if let Some(stem) = p.file_stem() {
                    names.push(stem.to_string_lossy().to_string());
                }
            }
        }
    }
    names.sort();
    if names.is_empty() {
        println!(
            "no fleets (create one with `lantern fleet new <name> --targets ... --scope ...`)"
        );
        return Ok(());
    }
    for name in names {
        match load(config, &name) {
            Ok(f) => {
                let c = f.counts();
                let g = |s: TargetStatus| c.get(&s).copied().unwrap_or(0);
                println!(
                    "{:<20} {:>3} target(s), {} done, {} failed, {} queued",
                    f.name,
                    f.targets.len(),
                    g(TargetStatus::Done),
                    g(TargetStatus::Failed),
                    g(TargetStatus::Queued)
                );
            }
            Err(e) => println!("{name}: {e:#}"),
        }
    }
    Ok(())
}

fn cell(text: &str, width: usize) -> String {
    format!("{:<width$}", text, width = width)
}

fn render_table(headers: [&str; 4], rows: &[[String; 4]]) -> String {
    let mut widths = [0usize; 4];
    for (i, h) in headers.iter().enumerate() {
        widths[i] = h.len();
    }
    for row in rows {
        for (i, c) in row.iter().enumerate() {
            widths[i] = widths[i].max(c.chars().count());
        }
    }
    let head: [String; 4] = headers.map(|h| h.to_string());
    let mut out = String::new();
    out.push_str(&row_of(&head, &widths));
    out.push('\n');
    out.push_str(&format!(
        "{}|{}|{}|{}\n",
        "-".repeat(widths[0] + 2),
        "-".repeat(widths[1] + 2),
        "-".repeat(widths[2] + 2),
        "-".repeat(widths[3] + 2)
    ));
    for row in rows {
        out.push_str(&row_of(row, &widths));
        out.push('\n');
    }
    out
}

fn row_of(cells: &[String; 4], widths: &[usize; 4]) -> String {
    let mut out = String::new();
    for (i, c) in cells.iter().enumerate() {
        if i > 0 {
            out.push_str(" | ");
        }
        out.push_str(&cell(c, widths[i]));
    }
    out
}

fn report_cell(t: &FleetTarget) -> String {
    match &t.report {
        Some(p) => std::path::Path::new(p)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| p.clone()),
        None => "-".to_string(),
    }
}

pub(crate) fn wave_table(fleet: &Fleet) -> String {
    let rows: Vec<[String; 4]> = fleet
        .targets
        .iter()
        .map(|t| {
            [
                t.target.clone(),
                t.status.as_str().to_string(),
                t.findings.to_string(),
                report_cell(t),
            ]
        })
        .collect();
    render_table(["target", "status", "findings", "report"], &rows)
}

fn severity_counts(findings: &[Finding]) -> BTreeMap<&'static str, usize> {
    let mut out = BTreeMap::new();
    for f in findings {
        *out.entry(f.severity.as_str()).or_insert(0) += 1;
    }
    out
}

fn one_click_targets(per_target: &[(String, Vec<Finding>)]) -> Vec<String> {
    per_target
        .iter()
        .filter(|(_, fs)| {
            fs.iter()
                .any(|f| matches!(f.severity, Severity::Critical | Severity::High))
        })
        .map(|(t, _)| t.clone())
        .collect()
}

fn spoof_verdicts(rows: &[L0Row]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for row in rows {
        let Some(pos) = row.text.rfind("spoof_audit ") else {
            continue;
        };
        let rest = row.text[pos + "spoof_audit ".len()..].trim();
        let Some((domain, verdict)) = rest.split_once(':') else {
            continue;
        };
        let domain = domain.trim();
        if domain.is_empty() || domain.contains(' ') {
            continue;
        }
        out.push((domain.to_string(), verdict.trim().to_string()));
    }
    out
}

pub(crate) fn executive_summary(
    fleet: &Fleet,
    per_target: &[(String, Vec<Finding>)],
    identity: &[(String, String)],
) -> String {
    let all: Vec<&Finding> = per_target.iter().flat_map(|(_, fs)| fs.iter()).collect();
    let total = all.len();
    let counts = severity_counts(&all.iter().map(|f| (*f).clone()).collect::<Vec<_>>());
    let g = |s: &str| counts.get(s).copied().unwrap_or(0);
    let done = fleet
        .targets
        .iter()
        .filter(|t| t.status == TargetStatus::Done)
        .count();
    let failed = fleet
        .targets
        .iter()
        .filter(|t| t.status == TargetStatus::Failed)
        .count();

    let mut s = format!(
        "Campaign {} engaged {} target(s): {} completed, {} failed, {} finding(s) \
         ({} critical, {} high, {} medium, {} low, {} info).",
        fleet.name,
        fleet.targets.len(),
        done,
        failed,
        total,
        g("critical"),
        g("high"),
        g("medium"),
        g("low"),
        g("info"),
    );
    if let Some((target, worst)) = all
        .iter()
        .map(|f| f)
        .min_by_key(|f| (f.severity.rank(), f.id))
        .map(|f| {
            let t = per_target
                .iter()
                .find(|(_, fs)| fs.iter().any(|x| x.id == f.id))
                .map(|(t, _)| t.clone())
                .unwrap_or_default();
            (t, f)
        })
    {
        s.push_str(&format!(
            " Worst finding: [{}] {} on {target}.",
            worst.severity, worst.title
        ));
    }
    let hot = one_click_targets(per_target);
    if hot.is_empty() {
        s.push_str(" No target is one click from breach.");
    } else {
        s.push_str(&format!(
            " One click from breach: {} (critical or high findings present).",
            hot.join(", ")
        ));
    }
    if !identity.is_empty() {
        let spoofable = identity
            .iter()
            .filter(|(_, v)| v.contains("spoofable") || v.contains("weak"))
            .count();
        s.push_str(&format!(
            " Identity: {spoofable} of {} audited domain(s) are spoofable or weak.",
            identity.len()
        ));
    }
    s
}

fn report_path(config: &Config, name: &str) -> Result<PathBuf> {
    Ok(config
        .paths
        .reports()
        .join("fleets")
        .join(format!("{}.md", safe_name(name)?)))
}

pub fn report(config: &Config, name: &str) -> Result<()> {
    let fleet = load(config, name)?;
    let db = Db::open(&config.paths.db())?;
    let mut per_target: Vec<(String, Vec<Finding>)> = Vec::new();
    let mut identity: Vec<(String, String)> = Vec::new();
    for t in fleet
        .targets
        .iter()
        .filter(|t| t.status == TargetStatus::Done)
    {
        let Some(flow) = &t.flow_id else {
            continue;
        };
        let findings = db.findings_for_flow(flow)?;
        identity.extend(spoof_verdicts(&db.memory_l0_for_flow(flow)?));
        per_target.push((t.target.clone(), findings));
    }

    let mut md = format!("# Fleet report: {}\n\n", fleet.name);
    md.push_str(&format!(
        "Generated {} from {} target(s).\n\n",
        timeutil::rfc3339_now(),
        fleet.targets.len()
    ));
    md.push_str(&executive_summary(&fleet, &per_target, &identity));
    md.push_str("\n\n## Targets\n\n");
    let rows: Vec<[String; 4]> = fleet
        .targets
        .iter()
        .map(|t| {
            [
                t.target.clone(),
                t.status.as_str().to_string(),
                t.findings.to_string(),
                report_cell(t),
            ]
        })
        .collect();
    md.push_str(&render_table(
        ["target", "status", "findings", "report"],
        &rows,
    ));
    md.push('\n');

    md.push_str("## Findings by target\n\n");
    if per_target.is_empty() {
        md.push_str("No completed target has a flow yet.\n\n");
    }
    for (target, findings) in &per_target {
        md.push_str(&format!("### {target}\n\n"));
        if findings.is_empty() {
            md.push_str("No findings recorded yet.\n\n");
            continue;
        }
        for f in findings {
            md.push_str(&format!(
                "- **[{}] {}** — asset `{}`\n",
                f.severity, f.title, f.asset
            ));
            if !f.description.is_empty() {
                md.push_str(&format!("  {}\n", f.description.replace('\n', " ")));
            }
            if let Some(r) = &f.remediation {
                md.push_str(&format!("  *Fix:* {}\n", r.replace('\n', " ")));
            }
        }
        md.push('\n');
    }

    if !identity.is_empty() {
        md.push_str("## Identity matrix\n\n");
        md.push_str("| domain | verdict |\n|---|---|\n");
        for (domain, verdict) in &identity {
            md.push_str(&format!("| {domain} | {verdict} |\n"));
        }
        md.push('\n');
    }

    let path = report_path(config, name)?;
    std::fs::create_dir_all(path.parent().expect("fleets report dir"))?;
    std::fs::write(&path, &md)?;
    println!("fleet report written to {}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config(tag: &str) -> Config {
        let root = std::env::temp_dir().join(format!("lantern-fleet-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut c = Config::load().expect("config loads");
        c.paths = lantern_core::config::Paths::new(root.clone());
        c.paths
            .set_published_reports(root.join("published-reports"));
        c
    }

    fn opts() -> NewOpts {
        NewOpts {
            offensive: true,
            dry_run: false,
            workers: 2,
            rounds: 1,
            intent_turns: 8,
            max_total_requests: 100,
        }
    }

    #[test]
    fn fleet_json_round_trips() {
        let config = test_config("roundtrip");
        new(
            &config,
            "roundtrip",
            "a.com, b.com",
            "*.a.com, a.com",
            opts(),
        )
        .expect("fleet created");
        let loaded = load(&config, "roundtrip").expect("fleet loads");
        assert_eq!(loaded.name, "roundtrip");
        assert_eq!(loaded.targets.len(), 2);
        assert_eq!(loaded.targets[0].target, "a.com");
        assert_eq!(loaded.targets[0].scope, "*.a.com");
        assert_eq!(loaded.targets[1].scope, "a.com");
        assert_eq!(loaded.targets[0].status, TargetStatus::Queued);
        assert!(loaded.wave_opts.offensive);
        assert_eq!(loaded.wave_opts.max_total_requests, 100);

        let text = std::fs::read_to_string(fleet_path(&config, "roundtrip").unwrap()).unwrap();
        let parsed: Fleet = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed.targets[1].target, "b.com");
    }

    #[test]
    fn fleet_names_are_sanitized_and_dupes_rejected() {
        let config = test_config("names");
        assert!(safe_name("ok-name_1").is_ok());
        assert!(safe_name("../evil").is_err());
        assert!(safe_name("").is_err());
        new(&config, "dup", "a.com", "a.com", opts()).unwrap();
        assert!(new(&config, "dup", "b.com", "b.com", opts()).is_err());
    }

    #[test]
    fn the_wave_table_renders_every_target_row() {
        let fleet = Fleet {
            name: "sector7".into(),
            created: 1_700_000_000,
            wave_opts: WaveOpts::default(),
            targets: vec![
                FleetTarget {
                    target: "ikulu.go.tz".into(),
                    scope: "*.ikulu.go.tz".into(),
                    status: TargetStatus::Done,
                    attempts: 1,
                    flow_id: Some("flw_1".into()),
                    findings: 4,
                    report: Some("/x/reports/ikulu.go.tz/2026-12-01_1.md".into()),
                    error: None,
                },
                FleetTarget {
                    target: "nida.go.tz".into(),
                    scope: "nida.go.tz".into(),
                    status: TargetStatus::Failed,
                    attempts: 2,
                    flow_id: None,
                    findings: 0,
                    report: None,
                    error: Some("attempt 1: no key".into()),
                },
                FleetTarget {
                    target: "moe.go.tz".into(),
                    scope: "moe.go.tz".into(),
                    status: TargetStatus::Queued,
                    attempts: 0,
                    flow_id: None,
                    findings: 0,
                    report: None,
                    error: None,
                },
            ],
        };
        let table = wave_table(&fleet);
        assert!(table.contains("target"), "{table}");
        assert!(table.contains("ikulu.go.tz"), "{table}");
        assert!(table.contains("done"), "{table}");
        assert!(table.contains("4"), "{table}");
        assert!(table.contains("2026-12-01_1.md"), "{table}");
        assert!(table.contains("nida.go.tz"), "{table}");
        assert!(table.contains("failed"), "{table}");
        assert!(table.contains("queued"), "{table}");
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 1 + 1 + fleet.targets.len(), "{table}");
        assert!(lines[2].starts_with("ikulu.go.tz"), "{table}");
    }

    #[test]
    fn spoof_rows_parse_into_an_identity_matrix() {
        let rows = vec![
            L0Row {
                id: 1,
                scope: "example.com".into(),
                flow_id: Some("flw_1".into()),
                role: "tool".into(),
                text: "spoof_audit: spoof_audit example.com: spoofable: identity effectively undefended".into(),
                created_at: 1,
            },
            L0Row {
                id: 2,
                scope: "pair.test".into(),
                flow_id: Some("flw_1".into()),
                role: "tool".into(),
                text: "port_scan: 22 open".into(),
                created_at: 2,
            },
            L0Row {
                id: 3,
                scope: "pair.test".into(),
                flow_id: Some("flw_1".into()),
                role: "tool".into(),
                text: "spoof_audit: spoof_audit pair.test: hardened: spoofing is constrained".into(),
                created_at: 3,
            },
        ];
        let verdicts = spoof_verdicts(&rows);
        assert_eq!(verdicts.len(), 2, "{verdicts:?}");
        assert_eq!(verdicts[0].0, "example.com");
        assert!(verdicts[0].1.contains("spoofable"), "{verdicts:?}");
        assert_eq!(verdicts[1].0, "pair.test");
        assert!(verdicts[1].1.contains("hardened"), "{verdicts:?}");
    }

    fn finding(id: i64, severity: Severity, title: &str) -> Finding {
        Finding {
            id,
            flow_id: "flw_1".into(),
            ts: 1,
            title: title.into(),
            severity,
            asset: "a.com".into(),
            port: Some(443),
            proto: Some("tcp".into()),
            description: "d".into(),
            evidence: None,
            remediation: None,
            confidence: None,
            judge: None,
            status: "open".into(),
        }
    }

    #[test]
    fn the_summary_names_totals_worst_and_one_click_targets() {
        let fleet = Fleet {
            name: "sector7".into(),
            created: 0,
            wave_opts: WaveOpts::default(),
            targets: vec![
                FleetTarget {
                    target: "a.com".into(),
                    scope: "a.com".into(),
                    status: TargetStatus::Done,
                    attempts: 1,
                    flow_id: Some("flw_a".into()),
                    findings: 2,
                    report: None,
                    error: None,
                },
                FleetTarget {
                    target: "b.com".into(),
                    scope: "b.com".into(),
                    status: TargetStatus::Failed,
                    attempts: 2,
                    flow_id: None,
                    findings: 0,
                    report: None,
                    error: None,
                },
                FleetTarget {
                    target: "c.com".into(),
                    scope: "c.com".into(),
                    status: TargetStatus::Done,
                    attempts: 1,
                    flow_id: Some("flw_c".into()),
                    findings: 1,
                    report: None,
                    error: None,
                },
            ],
        };
        let per_target = vec![
            (
                "a.com".into(),
                vec![
                    finding(1, Severity::Critical, "Unauthenticated admin panel"),
                    finding(2, Severity::Low, "Slow TLS"),
                ],
            ),
            ("c.com".into(), vec![finding(3, Severity::Info, "Banner")]),
        ];
        let identity = vec![("a.com".into(), "spoofable: undefended".into())];
        let s = executive_summary(&fleet, &per_target, &identity);
        assert!(s.contains("3 target(s)"), "{s}");
        assert!(s.contains("2 completed, 1 failed"), "{s}");
        assert!(s.contains("3 finding(s)"), "{s}");
        assert!(s.contains("1 critical"), "{s}");
        assert!(s.contains("Unauthenticated admin panel"), "{s}");
        assert!(s.contains("One click from breach: a.com"), "{s}");
        assert!(s.contains("1 of 1 audited domain(s)"), "{s}");

        let mild = vec![("c.com".into(), vec![finding(3, Severity::Info, "Banner")])];
        let cold = executive_summary(&fleet, &mild, &[]);
        assert!(
            cold.contains("No target is one click from breach"),
            "{cold}"
        );
    }

    #[tokio::test]
    async fn dry_run_fleet_runs_end_to_end_and_reports() {
        let config = test_config("e2e");
        new(
            &config,
            "e2e",
            "127.0.0.1, 127.0.0.2, 127.0.0.3",
            "127.0.0.0/8",
            NewOpts {
                dry_run: true,
                offensive: false,
                workers: 2,
                rounds: 1,
                intent_turns: 8,
                max_total_requests: 100,
            },
        )
        .expect("fleet created");

        let fleet = load(&config, "e2e").unwrap();
        assert!(
            fleet
                .targets
                .iter()
                .all(|t| t.status == TargetStatus::Queued)
        );

        run(&config, "e2e", 2).await.expect("fleet run");

        let fleet = load(&config, "e2e").unwrap();
        for t in &fleet.targets {
            assert_eq!(
                t.status,
                TargetStatus::Done,
                "target {} -> {:?}",
                t.target,
                t.error
            );
            assert!(t.flow_id.is_some(), "{} has a flow", t.target);
        }
        assert_eq!(fleet.counts().get(&TargetStatus::Done), Some(&3));

        report(&config, "e2e").expect("fleet report");
        let md = std::fs::read_to_string(report_path(&config, "e2e").expect("report path"))
            .expect("report file");
        assert!(md.contains("# Fleet report: e2e"), "{md}");
        assert!(md.contains("## Findings by target"), "{md}");
        assert!(md.contains("### 127.0.0.1"), "{md}");
        assert!(md.contains("### 127.0.0.2"), "{md}");
        assert!(md.contains("### 127.0.0.3"), "{md}");
        assert!(md.contains("3 completed, 0 failed"), "{md}");
    }
}
