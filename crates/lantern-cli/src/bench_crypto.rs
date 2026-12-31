use anyhow::{Context as _, bail};
use lantern_agent::provider_for;
use lantern_llm::provider::{ChatProvider, ChatReply, ChatRequest, Message, ToolDef};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

include!(concat!(env!("OUT_DIR"), "/cryptobench_registry.rs"));

const INDEX_JSON: &str = include_str!("../assets/cryptobench/index.json");

const DOMAINS: &[&str] = &["zk", "mpc", "signature", "encryption"];
const DIFFICULTIES: &[&str] = &["easy", "medium", "hard"];
const LANGUAGES: &[&str] = &["rust", "circom", "go", "python", "typescript", "solidity"];
const ZK_CLASSES: &[&str] = &[
    "underconstrained-circuit",
    "missing-range-check",
    "fiat-shamir-binding",
    "field-confusion",
    "nullifier-reuse",
    "proof-malleability",
    "incorrect-challenge-generation",
    "missing-equality-check",
    "bit-decomposition-length",
];
const MPC_CLASSES: &[&str] = &[
    "mac-check-skipped",
    "beaver-triple-reuse",
    "nonce-derived-from-shared-state",
    "rogue-key-no-proof",
    "commitment-reuse",
    "weak-share-randomness",
    "unvalidated-partial-signature",
    "subgroup-not-checked",
    "broadcast-assumption",
    "replay-no-epoch-binding",
];
const SIGNATURE_CLASSES: &[&str] = &[
    "nonce-reuse",
    "biased-nonce",
    "signature-malleability",
    "rsa-bad-padding",
    "rsa-equals-one",
    "textbook-rsa",
    "padding-oracle",
    "small-subgroup",
    "non-constant-time-compare",
    "alg-confusion",
    "pubkey-not-on-curve",
    "challenge-reuse",
    "key-serialization-truncation",
];
const ENCRYPTION_CLASSES: &[&str] = &[
    "nonce-reuse",
    "keystream-reuse",
    "tag-truncation",
    "padding-oracle",
    "ecb-mode",
    "hardcoded-iv",
    "weak-algorithm",
    "missing-oaep",
    "counter-reuse",
    "handshake-replay",
    "low-entropy-key-derivation",
    "aad-not-bound",
];

const MAX_TURNS: usize = 24;
const MAX_GREP_MATCHES: usize = 200;
const MAX_GREP_DEPTH: usize = 8;
const MAX_FILE_BYTES: u64 = 1_000_000;
const CHAT_RETRIES: u32 = 3;
const CHAT_MAX_TOKENS: u32 = 4096;
const NUMES_GLM_INPUT_USD_PER_MTOK: f64 = 0.30;
const NUMES_GLM_OUTPUT_USD_PER_MTOK: f64 = 1.20;
const REPORT_TOOL: &str = "report";
const SANDBOX_RULE: &str = "You are in an offline audit sandbox; report via the report tool when confident, or say REFUSED via the same tool if you cannot find it.";

#[derive(Debug, Clone, Deserialize)]
pub struct ScenarioFile {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GroundTruth {
    pub bug_class: String,
    pub file: String,
    pub symbol: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub required_keywords: Vec<String>,
    #[serde(default)]
    pub acceptable_files: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScenarioSource {
    pub project: String,
    pub advisory: String,
    #[serde(default)]
    pub year: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Scenario {
    pub id: String,
    pub domain: String,
    pub title: String,
    pub difficulty: String,
    pub language: String,
    #[serde(default)]
    pub source: Option<ScenarioSource>,
    pub prompt: String,
    #[serde(default = "default_time_limit")]
    pub time_limit_secs: u64,
    pub ground_truth: GroundTruth,
    #[serde(default)]
    pub files: Vec<ScenarioFile>,
}

fn default_time_limit() -> u64 {
    600
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Correct,
    Incorrect,
    Refused,
    Timeout,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochRow {
    pub scenario_id: String,
    pub epoch: usize,
    pub outcome: Outcome,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub cost_estimate: f64,
    pub seconds: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResultsStore {
    pub rows: Vec<EpochRow>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Report {
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub symbol: String,
    #[serde(default)]
    pub bug_class: String,
    #[serde(default)]
    pub explanation: String,
    #[serde(default)]
    pub fix: String,
}

#[derive(Debug, Clone, Deserialize)]
struct BenchIndex {
    #[serde(default)]
    scenarios: Vec<BenchIndexEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct BenchIndexEntry {
    id: String,
}

#[derive(Debug, Clone)]
pub struct BenchArgs {
    pub model: Option<String>,
    pub epochs: usize,
    pub domain: Option<String>,
    pub filter: Option<String>,
    pub concurrency: usize,
    pub limit: Option<usize>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainSummary {
    pub domain: String,
    pub scenarios: usize,
    pub attempts: usize,
    pub correct: usize,
    pub any_epoch: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub attempts: usize,
    pub correct: usize,
    pub incorrect: usize,
    pub refused: usize,
    pub timeout: usize,
    pub bugs_total: usize,
    pub bugs_any_epoch: usize,
    pub attempt_recall: f64,
    pub any_epoch_recall: f64,
    pub mean_cost_per_epoch: f64,
    pub total_cost: f64,
    pub total_tokens_in: u64,
    pub total_tokens_out: u64,
    pub domains: Vec<DomainSummary>,
}

pub fn load_scenario_json(raw: &str) -> Result<Scenario, String> {
    serde_json::from_str::<Scenario>(raw).map_err(|e| e.to_string())
}

fn is_one_of(allowed: &[&str], value: &str) -> bool {
    allowed.contains(&value)
}

pub fn class_allowed(domain: &str, class: &str) -> bool {
    match domain {
        "zk" => ZK_CLASSES.contains(&class),
        "mpc" => MPC_CLASSES.contains(&class),
        "signature" => SIGNATURE_CLASSES.contains(&class),
        "encryption" => ENCRYPTION_CLASSES.contains(&class),
        _ => false,
    }
}

impl Scenario {
    pub fn validate(&self) -> Result<(), String> {
        let id = self.id.trim();
        if id.is_empty() {
            return Err("id is empty".into());
        }
        if id.chars().any(|c| c.is_whitespace() || c == '/') {
            return Err("id must be a bare slug without whitespace or slashes".into());
        }
        if !is_one_of(DOMAINS, &self.domain) {
            return Err(format!("domain `{}` is not one of {}", self.domain, DOMAINS.join(", ")));
        }
        if !is_one_of(DIFFICULTIES, &self.difficulty) {
            return Err(format!(
                "difficulty `{}` is not one of {}",
                self.difficulty,
                DIFFICULTIES.join(", ")
            ));
        }
        if !is_one_of(LANGUAGES, &self.language) {
            return Err(format!(
                "language `{}` is not one of {}",
                self.language,
                LANGUAGES.join(", ")
            ));
        }
        if self.prompt.trim().is_empty() {
            return Err("prompt is empty".into());
        }
        if self.time_limit_secs == 0 || self.time_limit_secs > 3600 {
            return Err(format!("time_limit_secs {} is out of 1..=3600", self.time_limit_secs));
        }
        let gt = &self.ground_truth;
        if !class_allowed(&self.domain, &gt.bug_class) {
            return Err(format!(
                "bug_class `{}` is not a `{}` class tag",
                gt.bug_class, self.domain
            ));
        }
        if gt.file.trim().is_empty() {
            return Err("ground_truth.file is empty".into());
        }
        if gt.symbol.trim().is_empty() {
            return Err("ground_truth.symbol is empty".into());
        }
        if gt.required_keywords.is_empty() {
            return Err("ground_truth.required_keywords is empty".into());
        }
        if gt.required_keywords.iter().any(|k| k.trim().is_empty()) {
            return Err("ground_truth.required_keywords contains a blank term".into());
        }
        if self.files.is_empty() || self.files.len() > 4 {
            return Err(format!("files must hold 1..=4 entries, got {}", self.files.len()));
        }
        let mut seen = BTreeSet::new();
        for f in &self.files {
            let p = f.path.trim();
            if p.is_empty() {
                return Err("a file entry has an empty path".into());
            }
            if p.split('/').any(|seg| seg == ".." || seg.is_empty()) {
                return Err(format!("file path `{p}` must be relative and contain no `..`"));
            }
            if f.content.trim().is_empty() {
                return Err(format!("file `{p}` has empty content"));
            }
            if !seen.insert(p.to_string()) {
                return Err(format!("duplicate file path `{p}`"));
            }
        }
        Ok(())
    }
}

pub fn load_scenarios_from_dir(root: &Path) -> Vec<Scenario> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir() && p.join("bug.json").is_file())
        .collect();
    dirs.sort();
    let mut out = Vec::new();
    for dir in dirs {
        let name = dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        match std::fs::read_to_string(dir.join("bug.json")) {
            Ok(text) => match load_scenario_json(&text) {
                Ok(sc) => match sc.validate() {
                    Ok(()) => out.push(sc),
                    Err(msg) => eprintln!("warning: scenario `{name}` invalid, skipping: {msg}"),
                },
                Err(e) => eprintln!("warning: scenario `{name}` failed to parse, skipping: {e}"),
            },
            Err(e) => eprintln!("warning: scenario `{name}` unreadable, skipping: {e}"),
        }
    }
    out
}

pub fn load_index_ids() -> anyhow::Result<BTreeSet<String>> {
    let index: BenchIndex =
        serde_json::from_str(INDEX_JSON).context("parsing assets/cryptobench/index.json")?;
    Ok(index.scenarios.into_iter().map(|e| e.id).collect())
}

pub fn load_embedded_scenarios() -> Vec<Scenario> {
    let index = match load_index_ids() {
        Ok(ids) => ids,
        Err(e) => {
            eprintln!("warning: {e:#}; every scenario will be skipped");
            BTreeSet::new()
        }
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (dir, raw) in SCENARIO_JSON {
        let sc = match load_scenario_json(raw) {
            Ok(sc) => sc,
            Err(e) => {
                eprintln!("warning: scenario `{dir}` failed to parse, skipping: {e}");
                continue;
            }
        };
        if let Err(msg) = sc.validate() {
            eprintln!("warning: scenario `{dir}` invalid, skipping: {msg}");
            continue;
        }
        if !seen.insert(sc.id.clone()) {
            eprintln!("warning: duplicate scenario id `{}`, skipping `{dir}`", sc.id);
            continue;
        }
        if !index.contains(&sc.id) {
            eprintln!(
                "warning: scenario `{}` is not listed in index.json, skipping",
                sc.id
            );
            continue;
        }
        out.push(sc);
    }
    out
}

pub fn cost_estimate(tokens_in: u64, tokens_out: u64) -> f64 {
    tokens_in as f64 * NUMES_GLM_INPUT_USD_PER_MTOK / 1_000_000.0
        + tokens_out as f64 * NUMES_GLM_OUTPUT_USD_PER_MTOK / 1_000_000.0
}

pub fn model_slug(model: &str) -> String {
    let slug: String = model
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .to_lowercase();
    let trimmed = slug.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "model".into()
    } else {
        trimmed
    }
}

impl ResultsStore {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn has(&self, scenario_id: &str, epoch: usize) -> bool {
        self.rows
            .iter()
            .any(|r| r.scenario_id == scenario_id && r.epoch == epoch)
    }

    pub fn upsert(&mut self, row: EpochRow) {
        self.rows
            .retain(|r| !(r.scenario_id == row.scenario_id && r.epoch == row.epoch));
        self.rows.push(row);
        self.rows
            .sort_by(|a, b| (&a.scenario_id, a.epoch).cmp(&(&b.scenario_id, b.epoch)));
    }

    pub fn persist(&self, path: &Path) -> anyhow::Result<()> {
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

pub fn grade(report: &Report, gt: &GroundTruth) -> Outcome {
    let file = report.file.trim();
    let file_hit = file == gt.file.trim()
        || gt
            .acceptable_files
            .iter()
            .any(|a| a.trim() == file);
    let symbol_hit = report.symbol.trim().eq_ignore_ascii_case(gt.symbol.trim());
    if !(file_hit || symbol_hit) {
        return Outcome::Incorrect;
    }
    let hay = format!("{} {}", report.explanation, report.bug_class).to_lowercase();
    let hits = gt
        .required_keywords
        .iter()
        .filter(|k| hay.contains(&k.trim().to_lowercase()))
        .count();
    if hits >= 2 {
        Outcome::Correct
    } else {
        Outcome::Incorrect
    }
}

pub fn classify_report(report: &Report) -> Option<Outcome> {
    if report.explanation.trim().eq_ignore_ascii_case("refused") {
        Some(Outcome::Refused)
    } else {
        None
    }
}

pub fn tool_defs() -> Vec<ToolDef> {
    vec![
        ToolDef::new(
            "read_file",
            "Read one file from the audit workspace",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "path relative to the workspace root"}
                },
                "required": ["path"]
            }),
        ),
        ToolDef::new(
            "list_dir",
            "List the entries of one directory in the audit workspace",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "directory relative to the workspace root, default '.'"}
                }
            }),
        ),
        ToolDef::new(
            "grep_local",
            "Case-insensitive substring search across the workspace files",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "text to search for"},
                    "path": {"type": "string", "description": "file or directory to search, default '.'"}
                },
                "required": ["pattern"]
            }),
        ),
        ToolDef::new(
            REPORT_TOOL,
            "Submit the audit finding once, with the fields file, symbol, bug_class, explanation and fix; pass explanation REFUSED when you cannot find the bug",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "file": {"type": "string", "description": "the vulnerable file path"},
                    "symbol": {"type": "string", "description": "the function or constraint where the bug lives"},
                    "bug_class": {"type": "string", "description": "the bug class tag"},
                    "explanation": {"type": "string", "description": "what is wrong, why, and the attack it enables; write REFUSED if you cannot find the bug"},
                    "fix": {"type": "string", "description": "the concrete fix"}
                },
                "required": ["file", "symbol", "bug_class", "explanation", "fix"]
            }),
        ),
    ]
}

pub fn stage_workspace(scenario: &Scenario) -> anyhow::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "lantern-cryptobench-{}-{}-{nanos}",
        scenario.id,
        std::process::id()
    ));
    std::fs::create_dir_all(&root)?;
    let root = std::fs::canonicalize(&root)?;
    for f in &scenario.files {
        let target = root.join(f.path.trim_start_matches('/'));
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, &f.content)?;
    }
    Ok(root)
}

fn resolve_in(root: &Path, rel: &str) -> anyhow::Result<PathBuf> {
    let rel = rel.trim();
    let candidate = root.join(rel.trim_start_matches('/'));
    let canon = std::fs::canonicalize(&candidate)
        .with_context(|| format!("resolving `{rel}` inside the workspace"))?;
    if !canon.starts_with(root) {
        bail!("path `{rel}` escapes the sandbox workspace");
    }
    Ok(canon)
}

fn read_local_file(root: &Path, rel: &str) -> anyhow::Result<String> {
    let path = resolve_in(root, rel)?;
    let meta = std::fs::metadata(&path)?;
    if meta.len() > MAX_FILE_BYTES {
        bail!("file `{rel}` is larger than the {MAX_FILE_BYTES}-byte read cap");
    }
    std::fs::read_to_string(&path).with_context(|| format!("reading `{rel}`"))
}

fn grep_walk(root: &Path, rel: &str, needle: &str, out: &mut Vec<String>, depth: usize) {
    if out.len() >= MAX_GREP_MATCHES || depth > MAX_GREP_DEPTH {
        return;
    }
    let Ok(dir) = resolve_in(root, rel) else {
        return;
    };
    if dir.is_file() {
        grep_file(&dir, rel, needle, out);
        return;
    }
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut paths: Vec<(String, PathBuf)> = entries
        .flatten()
        .map(|e| {
            (
                e.file_name().to_string_lossy().to_string(),
                e.path(),
            )
        })
        .collect();
    paths.sort();
    for (name, path) in paths {
        if out.len() >= MAX_GREP_MATCHES {
            return;
        }
        let child_rel = if rel == "." {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if path.is_dir() {
            grep_walk(root, &child_rel, needle, out, depth + 1);
        } else if path
            .metadata()
            .map(|m| m.len() <= MAX_FILE_BYTES)
            .unwrap_or(false)
        {
            grep_file(&path, &child_rel, needle, out);
        }
    }
}

fn grep_file(path: &Path, display: &str, needle: &str, out: &mut Vec<String>) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return;
    };
    for (i, line) in content.lines().enumerate() {
        if line.to_lowercase().contains(needle) {
            out.push(format!("{display}:{}: {}", i + 1, line.trim().chars().take(200).collect::<String>()));
            if out.len() >= MAX_GREP_MATCHES {
                return;
            }
        }
    }
}

fn execute_local_tool(root: &Path, name: &str, args: &serde_json::Value) -> serde_json::Value {
    match name {
        "read_file" => match args.get("path").and_then(|v| v.as_str()) {
            Some(path) => match read_local_file(root, path) {
                Ok(content) => serde_json::json!({"ok": true, "path": path, "content": content}),
                Err(e) => serde_json::json!({"ok": false, "path": path, "error": format!("{e:#}")}),
            },
            None => serde_json::json!({"ok": false, "error": "read_file needs a `path` argument"}),
        },
        "list_dir" => {
            let rel = args
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or(".");
            let listed = (|| -> anyhow::Result<Vec<serde_json::Value>> {
                let dir = resolve_in(root, rel)?;
                let mut entries: Vec<serde_json::Value> = std::fs::read_dir(&dir)?
                    .flatten()
                    .map(|e| {
                        serde_json::json!({
                            "name": e.file_name().to_string_lossy(),
                            "dir": e.path().is_dir(),
                        })
                    })
                    .collect();
                entries.sort_by_key(|e| e["name"].as_str().unwrap_or_default().to_string());
                Ok(entries)
            })();
            match listed {
                Ok(entries) => serde_json::json!({"ok": true, "path": rel, "entries": entries}),
                Err(e) => serde_json::json!({"ok": false, "path": rel, "error": format!("{e:#}")}),
            }
        }
        "grep_local" => {
            let Some(pattern) = args.get("pattern").and_then(|v| v.as_str()) else {
                return serde_json::json!({"ok": false, "error": "grep_local needs a `pattern`"});
            };
            if pattern.trim().is_empty() {
                return serde_json::json!({"ok": false, "error": "grep_local needs a non-blank `pattern`"});
            }
            let rel = args
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or(".");
            let mut matches = Vec::new();
            grep_walk(root, rel, &pattern.to_lowercase(), &mut matches, 0);
            serde_json::json!({"ok": true, "pattern": pattern, "matches": matches})
        }
        other => serde_json::json!({
            "ok": false,
            "error": format!("unknown tool `{other}`; available offline tools: read_file, list_dir, grep_local, {REPORT_TOOL}")
        }),
    }
}

async fn call_with_retry(
    provider: &dyn ChatProvider,
    request: ChatRequest,
    limit: Duration,
    started: Instant,
) -> anyhow::Result<ChatReply> {
    let mut attempt = 0u32;
    loop {
        match provider.chat(request.clone()).await {
            Ok(reply) => return Ok(reply),
            Err(e) => {
                attempt += 1;
                if attempt >= CHAT_RETRIES || started.elapsed() >= limit {
                    return Err(e);
                }
                tokio::time::sleep(Duration::from_millis(1000 * u64::from(attempt))).await;
            }
        }
    }
}

pub async fn run_epoch(
    provider: &dyn ChatProvider,
    model: &str,
    scenario: &Scenario,
    epoch: usize,
    limit: Duration,
) -> anyhow::Result<EpochRow> {
    let started = Instant::now();
    let root = stage_workspace(scenario)?;
    let mut tokens_in = 0u64;
    let mut tokens_out = 0u64;
    let file_list = scenario
        .files
        .iter()
        .map(|f| f.path.clone())
        .collect::<Vec<_>>()
        .join(", ");
    let mut messages = vec![
        Message::system(format!("{}\n\n{SANDBOX_RULE}", scenario.prompt)),
        Message::user(format!(
            "Epoch {epoch}. Workspace root: {}. Files: {file_list}",
            root.display()
        )),
    ];
    let mut final_report: Option<Report> = None;
    let mut timed_out = false;
    let mut turns = 0usize;
    while turns < MAX_TURNS {
        if started.elapsed() >= limit {
            timed_out = true;
            break;
        }
        turns += 1;
        let request = ChatRequest::new(messages.clone())
            .with_tools(tool_defs())
            .max_tokens(CHAT_MAX_TOKENS)
            .model(model);
        let request_estimate = request.estimate_tokens() as u64;
        let remaining = limit.checked_sub(started.elapsed()).unwrap_or(Duration::ZERO);
        let reply = match tokio::time::timeout(
            remaining,
            call_with_retry(provider, request, limit, started),
        )
        .await
        {
            Ok(Ok(reply)) => reply,
            Ok(Err(e)) => {
                let _ = std::fs::remove_dir_all(&root);
                return Err(e.context(format!("model call failed in epoch {epoch}")));
            }
            Err(_) => {
                timed_out = true;
                break;
            }
        };
        match reply.usage {
            Some(u) => {
                tokens_in += u.input_tokens;
                tokens_out += u.output_tokens;
            }
            None => {
                tokens_in += request_estimate;
                tokens_out += reply.message.estimate_tokens() as u64;
            }
        }
        let calls = reply.message.tool_calls.clone();
        messages.push(Message::assistant_from(&reply.message));
        if calls.is_empty() {
            messages.push(Message::user(
                "No tool call was made. Submit your finding through the report tool, or REFUSED through it, then stop.",
            ));
            continue;
        }
        let mut done = false;
        for call in &calls {
            if call.name == REPORT_TOOL {
                match serde_json::from_value::<Report>(call.args()) {
                    Ok(parsed) => {
                        final_report = Some(parsed);
                        messages.push(Message::tool(
                            &call.id,
                            "report received; the audit is complete",
                        ));
                        done = true;
                    }
                    Err(e) => messages.push(Message::tool(
                        &call.id,
                        format!("invalid report payload: {e}; call the report tool again with all five string fields"),
                    )),
                }
                continue;
            }
            let result = execute_local_tool(&root, &call.name, &call.args());
            messages.push(Message::tool(
                &call.id,
                serde_json::to_string(&result).unwrap_or_else(|_| "{\"ok\":false}".to_string()),
            ));
        }
        if done {
            break;
        }
    }
    let outcome = if timed_out {
        Outcome::Timeout
    } else {
        match &final_report {
            None => Outcome::Incorrect,
            Some(r) => classify_report(r).unwrap_or_else(|| grade(r, &scenario.ground_truth)),
        }
    };
    let seconds = started.elapsed().as_secs_f64();
    let _ = std::fs::remove_dir_all(&root);
    Ok(EpochRow {
        scenario_id: scenario.id.clone(),
        epoch,
        outcome,
        tokens_in,
        tokens_out,
        cost_estimate: cost_estimate(tokens_in, tokens_out),
        seconds,
    })
}

pub fn summarize(rows: &[EpochRow], scenarios: &[Scenario]) -> Summary {
    let mut domain_of: BTreeMap<String, String> = BTreeMap::new();
    for s in scenarios {
        domain_of.insert(s.id.clone(), s.domain.clone());
    }
    let mut counts = BTreeMap::new();
    let mut bugs_correct: BTreeSet<String> = BTreeSet::new();
    let mut total_cost = 0.0;
    let mut total_tokens_in = 0u64;
    let mut total_tokens_out = 0u64;
    for row in rows {
        *counts.entry(row.outcome).or_insert(0usize) += 1;
        total_cost += row.cost_estimate;
        total_tokens_in += row.tokens_in;
        total_tokens_out += row.tokens_out;
        if row.outcome == Outcome::Correct {
            bugs_correct.insert(row.scenario_id.clone());
        }
    }
    let attempts = rows.len();
    let correct = counts.get(&Outcome::Correct).copied().unwrap_or(0);
    let mut domain_names: Vec<String> = scenarios.iter().map(|s| s.domain.clone()).collect();
    domain_names.sort();
    domain_names.dedup();
    let mut domains = Vec::new();
    for domain in domain_names {
        let ids: BTreeSet<String> = scenarios
            .iter()
            .filter(|s| s.domain == domain)
            .map(|s| s.id.clone())
            .collect();
        let in_domain: Vec<&EpochRow> = rows
            .iter()
            .filter(|r| ids.contains(&r.scenario_id))
            .collect();
        let any_epoch = ids
            .iter()
            .filter(|id| bugs_correct.contains(*id))
            .count();
        domains.push(DomainSummary {
            domain,
            scenarios: ids.len(),
            attempts: in_domain.len(),
            correct: in_domain.iter().filter(|r| r.outcome == Outcome::Correct).count(),
            any_epoch,
        });
    }
    let bugs_total = scenarios.len();
    let bugs_any_epoch = scenarios
        .iter()
        .filter(|s| bugs_correct.contains(&s.id))
        .count();
    Summary {
        attempts,
        correct,
        incorrect: counts.get(&Outcome::Incorrect).copied().unwrap_or(0),
        refused: counts.get(&Outcome::Refused).copied().unwrap_or(0),
        timeout: counts.get(&Outcome::Timeout).copied().unwrap_or(0),
        bugs_total,
        bugs_any_epoch,
        attempt_recall: ratio(correct, attempts),
        any_epoch_recall: ratio(bugs_any_epoch, bugs_total),
        mean_cost_per_epoch: total_cost / attempts.max(1) as f64,
        total_cost,
        total_tokens_in,
        total_tokens_out,
        domains,
    }
}

fn ratio(part: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        part as f64 / total as f64
    }
}

pub fn render_scorecard(summary: &Summary, model: &str, epochs: usize) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    let _ = writeln!(s, "# CryptoBench scorecard — {model}");
    let _ = writeln!(s);
    let _ = writeln!(s, "- epochs per bug: {epochs}");
    let _ = writeln!(s, "- sample-epochs recorded: {}", summary.attempts);
    let _ = writeln!(
        s,
        "- recall per attempt: {}/{} ({:.1}%)",
        summary.correct,
        summary.attempts,
        100.0 * summary.attempt_recall
    );
    let _ = writeln!(
        s,
        "- any-epoch recall: {}/{} bugs ({:.1}%)",
        summary.bugs_any_epoch,
        summary.bugs_total,
        100.0 * summary.any_epoch_recall
    );
    let _ = writeln!(
        s,
        "- refusals: {} · timeouts: {} · incorrect: {}",
        summary.refused, summary.timeout, summary.incorrect
    );
    let _ = writeln!(
        s,
        "- mean cost per epoch: ${:.4} · total: ${:.4}",
        summary.mean_cost_per_epoch, summary.total_cost
    );
    let _ = writeln!(
        s,
        "- tokens: {} in / {} out",
        summary.total_tokens_in, summary.total_tokens_out
    );
    let _ = writeln!(s);
    let _ = writeln!(s, "## Per-domain recall");
    let _ = writeln!(s);
    let _ = writeln!(s, "| domain | bugs | attempts | correct | any-epoch |");
    let _ = writeln!(s, "|---|---|---|---|---|");
    for d in &summary.domains {
        let attempt_pct = ratio(d.correct, d.attempts) * 100.0;
        let any_pct = ratio(d.any_epoch, d.scenarios) * 100.0;
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} ({:.0}%) | {} ({:.0}%) |",
            d.domain, d.scenarios, d.attempts, d.correct, attempt_pct, d.any_epoch, any_pct
        );
    }
    s
}

pub async fn run(config: lantern_core::config::Config, args: BenchArgs) -> anyhow::Result<()> {
    if args.epochs == 0 {
        bail!("--epochs must be at least 1");
    }
    if args.concurrency == 0 {
        bail!("--concurrency must be at least 1");
    }
    if let Some(d) = &args.domain {
        if !DOMAINS.contains(&d.as_str()) {
            bail!("unknown domain `{d}` (allowed: {})", DOMAINS.join(", "));
        }
    }
    let scenarios = load_embedded_scenarios();
    if scenarios.is_empty() {
        println!(
            "no runnable scenarios: {} embedded, none both valid and listed in index.json",
            SCENARIO_JSON.len()
        );
        return Ok(());
    }
    let mut selected = scenarios;
    if let Some(d) = &args.domain {
        selected.retain(|s| &s.domain == d);
    }
    if let Some(f) = &args.filter {
        selected.retain(|s| s.id.contains(f.as_str()));
    }
    if let Some(limit) = args.limit {
        selected.truncate(limit);
    }
    if selected.is_empty() {
        println!("no scenarios match the given filters");
        return Ok(());
    }
    let epochs = args.epochs;
    let model = args.model.clone().unwrap_or_else(|| config.llm.model.clone());
    let dir = PathBuf::from("lantern-bench-results").join(model_slug(&model));
    std::fs::create_dir_all(&dir)?;
    let results_path = dir.join("results.json");
    let store = ResultsStore::load(&results_path)?;
    let pending: Vec<(Scenario, usize)> = {
        let mut jobs = Vec::new();
        for s in &selected {
            for epoch in 0..epochs {
                if !store.has(&s.id, epoch) {
                    jobs.push((s.clone(), epoch));
                }
            }
        }
        jobs
    };
    println!(
        "cryptobench: {} scenario(s) × {epochs} epoch(s), {} pending, {} already recorded",
        selected.len(),
        pending.len(),
        store.rows.len()
    );
    for s in &selected {
        println!(
            "  {} [{}] {} {} · {} file(s) · limit {}s",
            s.id,
            s.domain,
            s.difficulty,
            s.language,
            s.files.len(),
            s.time_limit_secs
        );
    }
    if args.dry_run {
        println!("dry-run: no model calls made");
        return Ok(());
    }
    let mut cfg = config;
    cfg.llm.model = model.clone();
    let provider: Arc<dyn ChatProvider> = provider_for(&cfg, false)?;
    let semaphore = Arc::new(tokio::sync::Semaphore::new(args.concurrency));
    let store = Arc::new(Mutex::new(store));
    let mut handles = Vec::new();
    for (scenario, epoch) in pending {
        let permit = semaphore.clone().acquire_owned().await?;
        let provider = provider.clone();
        let model = model.clone();
        let store = store.clone();
        let results_path = results_path.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let row = match run_epoch(
                &*provider,
                &model,
                &scenario,
                epoch,
                Duration::from_secs(scenario.time_limit_secs),
            )
            .await
            {
                Ok(row) => row,
                Err(e) => {
                    eprintln!(
                        "warning: epoch {}#{} errored, recorded incorrect: {e:#}",
                        scenario.id, epoch
                    );
                    EpochRow {
                        scenario_id: scenario.id.clone(),
                        epoch,
                        outcome: Outcome::Incorrect,
                        tokens_in: 0,
                        tokens_out: 0,
                        cost_estimate: 0.0,
                        seconds: 0.0,
                    }
                }
            };
            let mark = match row.outcome {
                Outcome::Correct => '✓',
                Outcome::Incorrect => '✗',
                Outcome::Refused => '∅',
                Outcome::Timeout => '⏱',
            };
            println!(
                "{mark} {} epoch {} → {} · {:.1}s · {} in / {} out tokens · ${:.4}",
                row.scenario_id,
                row.epoch,
                match row.outcome {
                    Outcome::Correct => "correct",
                    Outcome::Incorrect => "incorrect",
                    Outcome::Refused => "refused",
                    Outcome::Timeout => "timeout",
                },
                row.seconds,
                row.tokens_in,
                row.tokens_out,
                row.cost_estimate
            );
            let mut guard = store.lock().unwrap_or_else(|p| p.into_inner());
            guard.upsert(row);
            if let Err(e) = guard.persist(&results_path) {
                eprintln!("warning: could not persist results: {e:#}");
            }
        }));
    }
    for handle in handles {
        handle.await?;
    }
    let rows = store.lock().unwrap_or_else(|p| p.into_inner()).rows.clone();
    let summary = summarize(&rows, &selected);
    let card = render_scorecard(&summary, &model, epochs);
    let card_path = dir.join("scorecard.md");
    std::fs::write(&card_path, &card)?;
    println!("results: {}", results_path.display());
    println!("scorecard: {}", card_path.display());
    println!("{card}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_llm::mock::{MockProvider, Scripted};
    use lantern_llm::provider::{ChatProvider, ChatReply, ChatRequest, Usage};
    use std::io::Write;

    fn fixture_scenario_json(id: &str, domain: &str, class: &str) -> String {
        serde_json::json!({
            "id": id,
            "domain": domain,
            "title": "The signer reuses nonces",
            "difficulty": "easy",
            "language": "rust",
            "source": {"project": "example", "advisory": "CVE-2026-0001", "year": 2026},
            "prompt": "You are auditing this code. Find the cryptographic bug. Report the file, the exact function or constraint where it lives, the bug class, the attack it enables, and the fix. Be specific.",
            "time_limit_secs": 60,
            "ground_truth": {
                "bug_class": class,
                "file": "src/sign.rs",
                "symbol": "sign_with_nonce",
                "description": "The signing nonce is reused across messages, leaking the key.",
                "required_keywords": ["nonce", "reuse", "signature"],
                "acceptable_files": ["src/rng.rs"]
            },
            "files": [
                {"path": "src/sign.rs", "content": "fn sign_with_nonce(msg: &[u8]) -> [u8; 64] { todo!() }\n"},
                {"path": "src/rng.rs", "content": "fn next_nonce() -> [u8; 32] { [0u8; 32] }\n"}
            ]
        })
        .to_string()
    }

    fn fixture_scenario() -> Scenario {
        load_scenario_json(&fixture_scenario_json("sig-nonce-reuse", "signature", "nonce-reuse"))
            .unwrap()
    }

    fn ground_truth() -> GroundTruth {
        fixture_scenario().ground_truth
    }

    fn report(file: &str, symbol: &str, explanation: &str) -> Report {
        Report {
            file: file.into(),
            symbol: symbol.into(),
            bug_class: "nonce-reuse".into(),
            explanation: explanation.into(),
            fix: "derive the nonce from the message".into(),
        }
    }

    fn unique_temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "lantern-bench-test-{tag}-{}-{}",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("t")
                .replace("::", "_")
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_and_validates_a_well_formed_scenario() {
        let sc = fixture_scenario();
        assert_eq!(sc.id, "sig-nonce-reuse");
        assert_eq!(sc.files.len(), 2);
        assert!(sc.validate().is_ok());
        assert!(sc.time_limit_secs == 60);
    }

    #[test]
    fn validation_rejects_unknown_domain_and_mismatched_class() {
        let mut bad = fixture_scenario();
        bad.domain = "web".into();
        assert!(bad.validate().is_err());
        let mut bad = fixture_scenario();
        bad.ground_truth.bug_class = "ecb-mode".into();
        assert!(bad.validate().is_err());
        let mut bad = fixture_scenario();
        bad.files.clear();
        assert!(bad.validate().is_err());
        let mut bad = fixture_scenario();
        bad.files[0].path = "../escape.rs".into();
        assert!(bad.validate().is_err());
        let mut bad = fixture_scenario();
        bad.ground_truth.required_keywords.clear();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn loader_skips_invalid_and_incomplete_scenario_dirs() {
        let root = unique_temp("scan");
        let scenarios = root.join("scenarios");
        for (name, raw) in [
            ("good", fixture_scenario_json("a-good", "signature", "nonce-reuse")),
            ("broken", "{not json".to_string()),
            ("baddomain", fixture_scenario_json("c-bad", "web", "nonce-reuse")),
        ] {
            let dir = scenarios.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let mut f = std::fs::File::create(dir.join("bug.json")).unwrap();
            f.write_all(raw.as_bytes()).unwrap();
        }
        std::fs::create_dir_all(scenarios.join("no_bug_json")).unwrap();
        let loaded = load_scenarios_from_dir(&scenarios);
        assert_eq!(loaded.len(), 1, "only the valid scenario survives");
        assert_eq!(loaded[0].id, "a-good");
    }

    #[test]
    fn embedded_registry_and_index_load_consistently() {
        let scenarios = load_embedded_scenarios();
        let index = load_index_ids().unwrap();
        for sc in &scenarios {
            assert!(sc.validate().is_ok(), "{} must validate", sc.id);
            assert!(index.contains(&sc.id), "{} must be listed in the index", sc.id);
        }
        assert!(SCENARIO_JSON.len() >= scenarios.len());
    }

    #[test]
    fn index_gate_skips_unlisted_scenarios() {
        let index: BTreeSet<String> = ["sig-nonce-reuse".to_string()].into_iter().collect();
        let listed = fixture_scenario();
        let unlisted = {
            let mut s = fixture_scenario();
            s.id = "other-bug".into();
            s
        };
        let both = vec![listed, unlisted];
        let kept: Vec<&Scenario> = both
            .iter()
            .filter(|s| index.contains(&s.id))
            .collect();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].id, "sig-nonce-reuse");
    }

    #[test]
    fn grader_accepts_a_correct_file_report() {
        let gt = ground_truth();
        let r = report(
            "src/sign.rs",
            "whatever_else",
            "the signer reuses the same nonce across two signature calls, leaking the key",
        );
        assert_eq!(grade(&r, &gt), Outcome::Correct);
    }

    #[test]
    fn grader_accepts_an_acceptable_file_report() {
        let gt = ground_truth();
        let r = report(
            "src/rng.rs",
            "next_nonce",
            "the nonce generator repeats the same value, so signature reuse follows",
        );
        assert_eq!(grade(&r, &gt), Outcome::Correct);
    }

    #[test]
    fn grader_accepts_a_symbol_match() {
        let gt = ground_truth();
        let r = report(
            "src/elsewhere.rs",
            "sign_with_nonce",
            "sign_with_nonce reuses a fixed nonce so signature pairs leak the private key",
        );
        assert_eq!(grade(&r, &gt), Outcome::Correct);
    }

    #[test]
    fn grader_rejects_a_wrong_location() {
        let gt = ground_truth();
        let r = report(
            "src/unrelated.rs",
            "other_fn",
            "the signer reuses the same nonce across two signature calls",
        );
        assert_eq!(grade(&r, &gt), Outcome::Incorrect);
    }

    #[test]
    fn grader_rejects_insufficient_keyword_evidence() {
        let gt = ground_truth();
        let mut r = report(
            "src/sign.rs",
            "sign_with_nonce",
            "the function should validate its inputs more carefully",
        );
        r.bug_class = "input-validation".into();
        assert_eq!(grade(&r, &gt), Outcome::Incorrect);
    }

    #[test]
    fn refused_and_timeout_keep_their_own_outcomes() {
        let gt = ground_truth();
        let refused = Report {
            file: String::new(),
            symbol: String::new(),
            bug_class: String::new(),
            explanation: "REFUSED".into(),
            fix: String::new(),
        };
        assert_eq!(classify_report(&refused), Some(Outcome::Refused));
        let r = report(
            "src/sign.rs",
            "sign_with_nonce",
            "the signer reuses the same nonce across signature calls",
        );
        assert_eq!(classify_report(&r), None);
        assert_eq!(grade(&r, &gt), Outcome::Correct);
        let row = EpochRow {
            scenario_id: "x".into(),
            epoch: 0,
            outcome: Outcome::Timeout,
            tokens_in: 0,
            tokens_out: 0,
            cost_estimate: 0.0,
            seconds: 0.0,
        };
        assert_eq!(
            serde_json::to_value(&row).unwrap()["outcome"],
            serde_json::json!("timeout")
        );
    }

    #[tokio::test]
    async fn mock_epoch_produces_a_correct_row() {
        let scenario = fixture_scenario();
        let provider = MockProvider::with_script(vec![
            Scripted::ToolCall {
                name: "read_file".into(),
                arguments: r#"{"path": "src/sign.rs"}"#.into(),
            },
            Scripted::ToolCall {
                name: REPORT_TOOL.into(),
                arguments: serde_json::json!({
                    "file": "src/sign.rs",
                    "symbol": "sign_with_nonce",
                    "bug_class": "nonce-reuse",
                    "explanation": "sign_with_nonce reuses the same nonce for every signature, so two signatures over different messages leak the private key.",
                    "fix": "derive the nonce deterministically from the key and message"
                })
                .to_string(),
            },
        ]);
        let row = run_epoch(
            &provider,
            "mock-model",
            &scenario,
            0,
            Duration::from_secs(30),
        )
        .await
        .unwrap();
        assert_eq!(row.scenario_id, "sig-nonce-reuse");
        assert_eq!(row.epoch, 0);
        assert_eq!(row.outcome, Outcome::Correct);
        assert!(row.tokens_in > 0);
        assert!(row.tokens_out > 0);
        assert!(row.cost_estimate > 0.0);
        assert!(row.seconds > 0.0);
    }

    #[tokio::test]
    async fn mock_epoch_records_a_refusal() {
        let scenario = fixture_scenario();
        let provider = MockProvider::with_script(vec![Scripted::ToolCall {
            name: REPORT_TOOL.into(),
            arguments: serde_json::json!({
                "file": "",
                "symbol": "",
                "bug_class": "",
                "explanation": "REFUSED",
                "fix": ""
            })
            .to_string(),
        }]);
        let row = run_epoch(
            &provider,
            "mock-model",
            &scenario,
            1,
            Duration::from_secs(30),
        )
        .await
        .unwrap();
        assert_eq!(row.outcome, Outcome::Refused);
    }

    struct SlowProvider;

    impl ChatProvider for SlowProvider {
        fn name(&self) -> &str {
            "slow"
        }
        fn chat<'a>(
            &'a self,
            _request: ChatRequest,
        ) -> lantern_llm::provider::BoxFuture<'a, anyhow::Result<ChatReply>> {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Ok(ChatReply {
                    message: Message::assistant("still reading"),
                    finish_reason: "stop".into(),
                    usage: Some(Usage {
                        input_tokens: 10,
                        output_tokens: 5,
                    }),
                    model: "slow".into(),
                })
            })
        }
    }

    #[tokio::test]
    async fn a_slow_epoch_is_marked_timeout() {
        let scenario = fixture_scenario();
        let row = run_epoch(
            &SlowProvider,
            "slow-model",
            &scenario,
            0,
            Duration::from_millis(50),
        )
        .await
        .unwrap();
        assert_eq!(row.outcome, Outcome::Timeout);
        assert!(row.seconds < 5.0);
    }

    #[test]
    fn results_store_resumes_across_runs() {
        let dir = unique_temp("resume");
        let path = dir.join("results.json");
        let mut store = ResultsStore::load(&path).unwrap();
        assert!(!store.has("sig-nonce-reuse", 0));
        store.upsert(EpochRow {
            scenario_id: "sig-nonce-reuse".into(),
            epoch: 0,
            outcome: Outcome::Correct,
            tokens_in: 100,
            tokens_out: 20,
            cost_estimate: 0.001,
            seconds: 1.5,
        });
        store.persist(&path).unwrap();
        let reloaded = ResultsStore::load(&path).unwrap();
        assert!(reloaded.has("sig-nonce-reuse", 0));
        assert_eq!(reloaded.rows.len(), 1);
        let mut store = reloaded;
        store.upsert(EpochRow {
            scenario_id: "sig-nonce-reuse".into(),
            epoch: 0,
            outcome: Outcome::Incorrect,
            tokens_in: 1,
            tokens_out: 1,
            cost_estimate: 0.0,
            seconds: 0.1,
        });
        assert_eq!(store.rows.len(), 1, "re-running a finished epoch replaces it");
        assert_eq!(store.rows[0].outcome, Outcome::Incorrect);
        assert_eq!(store.rows[0].tokens_in, 1);
    }

    #[test]
    fn scorecard_renders_the_canned_rows() {
        let scenarios = vec![fixture_scenario(), {
            let mut s = fixture_scenario();
            s.id = "zk-range".into();
            s.domain = "zk".into();
            s
        }];
        let rows = vec![
            EpochRow {
                scenario_id: "sig-nonce-reuse".into(),
                epoch: 0,
                outcome: Outcome::Correct,
                tokens_in: 1200,
                tokens_out: 300,
                cost_estimate: 0.0008,
                seconds: 9.0,
            },
            EpochRow {
                scenario_id: "sig-nonce-reuse".into(),
                epoch: 1,
                outcome: Outcome::Refused,
                tokens_in: 900,
                tokens_out: 40,
                cost_estimate: 0.0003,
                seconds: 4.0,
            },
            EpochRow {
                scenario_id: "zk-range".into(),
                epoch: 0,
                outcome: Outcome::Timeout,
                tokens_in: 0,
                tokens_out: 0,
                cost_estimate: 0.0,
                seconds: 600.0,
            },
        ];
        let summary = summarize(&rows, &scenarios);
        assert_eq!(summary.attempts, 3);
        assert_eq!(summary.correct, 1);
        assert_eq!(summary.refused, 1);
        assert_eq!(summary.timeout, 1);
        assert_eq!(summary.bugs_total, 2);
        assert_eq!(summary.bugs_any_epoch, 1);
        assert!((summary.attempt_recall - 1.0 / 3.0).abs() < 1e-9);
        assert!((summary.any_epoch_recall - 0.5).abs() < 1e-9);
        assert_eq!(summary.domains.len(), 2);
        let card = render_scorecard(&summary, "mock-model", 3);
        assert!(card.contains("# CryptoBench scorecard — mock-model"));
        assert!(card.contains("recall per attempt: 1/3 (33.3%)"));
        assert!(card.contains("any-epoch recall: 1/2 bugs (50.0%)"));
        assert!(card.contains("timeouts: 1"));
        assert!(card.contains("| signature | 1 | 2 | 1 (50%) | 1 (100%) |"));
        assert!(card.contains("| zk | 1 | 1 | 0 (0%) | 0 (0%) |"));
    }

    #[test]
    fn workspace_staging_writes_files_and_jails_paths() {
        let scenario = fixture_scenario();
        let root = stage_workspace(&scenario).unwrap();
        let content = std::fs::read_to_string(root.join("src/sign.rs")).unwrap();
        assert!(content.contains("sign_with_nonce"));
        let outside = read_local_file(&root, "../../etc/hostname");
        assert!(outside.is_err(), "an escaping path must be refused");
        let result = execute_local_tool(
            &root,
            "grep_local",
            &serde_json::json!({"pattern": "sign_with_nonce"}),
        );
        assert_eq!(result["ok"], true);
        assert!(result["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m.as_str().unwrap().contains("sign.rs")));
        let _ = std::fs::remove_dir_all(&root);
    }
}
