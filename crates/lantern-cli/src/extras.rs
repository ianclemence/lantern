//! Operator-facing commands that are mostly read-only: `version`, `status`,
//! `model`, `memory`, `skills`, `audit`, `state` and `verify`.
//!
//! They live together because they share the same rule: configuration is
//! resolved once, nothing secret is printed, and every command says plainly
//! what it did and did not do.

use anyhow::{bail, Context, Result};
use lantern_core::budget::{dir_size, Budget};
use lantern_core::config::Config;
use lantern_core::providers;
use lantern_core::retention;
use lantern_core::storage::models::NewFinding;
use lantern_core::storage::Db;
use lantern_core::timeutil;
use lantern_llm::models::{self, Endpoint, Kind};
use lantern_llm::provider::Effort;
use lantern_tools::registry::Registry;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// version / status
// ---------------------------------------------------------------------------

pub fn version(config: &Config) -> Result<()> {
    println!("lantern {}", env!("CARGO_PKG_VERSION"));
    println!(
        "target      {}-{}",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    println!(
        "provider    {}{}",
        config.llm.provider,
        if config.llm.model.is_empty() {
            String::new()
        } else {
            format!(":{}", config.llm.model)
        }
    );
    println!(
        "effort      {}",
        config.llm.effort.as_deref().unwrap_or("provider default")
    );
    println!("data root   {}", config.paths.root.display());
    println!("config      {}", crate::prefs::dir().display());
    println!("database    {}", config.paths.db().display());
    println!(
        "build       {}",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
    Ok(())
}

pub fn status(config: &Config) -> Result<()> {
    let db = Db::open(&config.paths.db())?;
    let stats = db.stats()?;
    let root_used = dir_size(&config.paths.root);
    let budget = Budget::new(config.data_cap_bytes, root_used);
    let fs = retention::check_floor(config).ok();
    let registry = Registry::new(config)?;
    let mem = db.memory_stats()?;

    println!("lantern {}", env!("CARGO_PKG_VERSION"));
    println!();
    println!("configuration");
    println!("  provider      {}", config.llm.provider);
    println!(
        "  model         {}",
        if config.llm.model.is_empty() {
            "(none)"
        } else {
            &config.llm.model
        }
    );
    println!(
        "  effort        {}",
        config.llm.effort.as_deref().unwrap_or("provider default")
    );
    println!("  key           {}", crate::prefs::key_source(config));
    println!(
        "  embeddings    {}",
        if config.embed.mode == lantern_core::config::EmbedMode::Ollama {
            format!("{} at {}", config.embed.model, config.embed.url)
        } else {
            "disabled (keyword memory only)".to_string()
        }
    );
    println!();
    println!("storage");
    println!(
        "  data root     {} ({:.1} MB used, cap {:.1} MB)",
        config.paths.root.display(),
        root_used as f64 / 1_048_576.0,
        config.data_cap_bytes as f64 / 1_048_576.0
    );
    println!(
        "  budget        {:.1} MB left",
        budget.remaining_bytes() as f64 / 1_048_576.0
    );
    match fs {
        Some(f) => println!(
            "  disk          {:.1} GB free of {:.1} GB ({:.0}% used); floor {}%{}",
            f.free_bytes as f64 / 1e9,
            f.total_bytes as f64 / 1e9,
            if f.total_bytes == 0 {
                0.0
            } else {
                100.0 * (f.total_bytes - f.free_bytes) as f64 / f.total_bytes as f64
            },
            config.floor_percent,
            if config.floor_percent == 0 {
                " (floor disabled)"
            } else {
                ""
            }
        ),
        None => println!("  disk          unavailable"),
    }
    println!();
    println!("activity");
    println!(
        "  flows {} ({} running), findings {} ({} open), commands {}, events {}, artifacts {}",
        stats.flows,
        stats.running_flows,
        stats.findings,
        stats.open_findings,
        stats.commands,
        stats.events,
        stats.artifacts
    );
    println!(
        "  memory L0 {} / L1 {} / scenes {} / personas {} ({} embedded)",
        mem.l0, mem.l1, mem.scenes, mem.personas, mem.embedded
    );
    println!("  sessions {}", db.session_count()?);
    if let Some(flow) = db.list_flows(1)?.into_iter().next() {
        println!(
            "  last flow     {} {} ({})",
            flow.id,
            flow.target,
            timeutil::rfc3339(flow.created_at)
        );
    }
    println!();
    println!(
        "tools         {} registered ({} host) - `lantern tools` for the list",
        registry.tools().len(),
        registry
            .tools()
            .iter()
            .filter(|t| t.name().starts_with("host_"))
            .count()
    );
    println!(
        "skills        {} built-in - `lantern skills list` for the list",
        lantern_skills::all().len()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// model discovery and selection
// ---------------------------------------------------------------------------

pub fn model_show(config: &Config) -> Result<()> {
    println!(
        "provider  {}",
        providers::by_id(&config.llm.provider)
            .map(|p| format!("{} ({})", p.name, p.id))
            .unwrap_or_else(|| config.llm.provider.clone())
    );
    println!(
        "model     {}",
        if config.llm.model.is_empty() {
            "(none)"
        } else {
            &config.llm.model
        }
    );
    println!("endpoint  {}", config.llm.base_url);
    println!("key       {}", crate::prefs::key_source(config));
    println!(
        "effort    {} (levels: {})",
        config.llm.effort.as_deref().unwrap_or("provider default"),
        Effort::ALL
            .iter()
            .map(|e| e.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!();
    println!("providers:");
    for p in providers::PROVIDERS {
        let key = if p.key_env.is_some() { "key" } else { "no key" };
        let mark = if p.id == config.llm.provider {
            "*"
        } else {
            " "
        };
        println!(
            " {mark} {:<13} {:<22} {}  [{}]",
            p.id, p.name, p.default_model, key
        );
    }
    println!("\nswitch with `lantern model use provider:model`; list live models with `lantern model list`.");
    Ok(())
}

pub fn endpoints(config: &Config) -> Vec<Endpoint> {
    let creds = crate::prefs::read_credentials();
    let mut out = Vec::new();
    for p in providers::PROVIDERS {
        let (base, kind) = match p.id {
            "ollama" | "custom" | "vllm" => {
                let base = if p.id == config.llm.provider && !config.llm.base_url.is_empty() {
                    config.llm.base_url.clone()
                } else {
                    p.base_url.to_string()
                };
                (
                    base,
                    if p.id == "ollama" {
                        Kind::Ollama
                    } else {
                        Kind::OpenAi
                    },
                )
            }
            _ => (
                p.base_url.to_string(),
                if p.wire == providers::Wire::Anthropic {
                    Kind::Anthropic
                } else {
                    Kind::OpenAi
                },
            ),
        };
        if base.is_empty() {
            continue;
        }
        let key = if p.id == config.llm.provider {
            config.llm.api_key.clone()
        } else {
            p.key_env
                .and_then(|e| std::env::var(e).ok())
                .or_else(|| {
                    p.key_env
                        .and_then(|e| creds.get(e))
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                })
                .unwrap_or_default()
        };
        // Local/no-key endpoints are always queried; cloud providers only
        // when a credential exists.
        if key.is_empty() && p.id != "ollama" {
            continue;
        }
        out.push(Endpoint {
            provider: p.id.to_string(),
            base_url: base,
            api_key: key,
            kind,
        });
    }
    out
}

pub fn models_cache_path() -> PathBuf {
    crate::prefs::dir().join("models.json")
}

pub async fn model_list(config: &Config, only: Option<&str>, refresh: bool) -> Result<()> {
    let eps = endpoints(config);
    if eps.is_empty() {
        bail!("no provider is configured: run `lantern setup` or set an API key");
    }
    let mut results = models::discover(&eps, &models_cache_path(), refresh).await;
    if let Some(only) = only {
        results.retain(|r| r.provider == only);
        if results.is_empty() {
            bail!("provider `{only}` is not configured (no key or no endpoint)");
        }
    }
    for r in &results {
        let mark = if r.provider == config.llm.provider {
            "*"
        } else {
            " "
        };
        println!(
            "{mark} {:<13} {:<8} {}",
            r.provider,
            r.source,
            r.error.clone().unwrap_or_default()
        );
        for m in &r.models {
            let current = r.provider == config.llm.provider && *m == config.llm.model;
            println!("    {}{m}", if current { "* " } else { "  " });
        }
    }
    // Configured providers were queried; show what the unconfigured ones
    // would offer from the built-in catalog, clearly marked.
    let seen: Vec<&str> = results.iter().map(|r| r.provider.as_str()).collect();
    let unconfigured: Vec<&str> = providers::PROVIDERS
        .iter()
        .filter(|p| !seen.contains(&p.id) && !p.default_model.is_empty())
        .map(|p| p.id)
        .collect();
    if !unconfigured.is_empty() && only.is_none() {
        println!("\nnot configured (catalog defaults):");
        for id in unconfigured {
            if let Some(p) = providers::by_id(id) {
                println!("    {:<13} {}:{}", id, id, p.default_model);
            }
        }
    }
    Ok(())
}

pub fn model_use(config: &Config, target: &str) -> Result<()> {
    let (provider, model) = models::parse_target(target, &config.llm.provider);
    let Some(preset) = providers::by_id(&provider) else {
        bail!("unknown provider `{provider}`; see `lantern model`");
    };
    let base = if provider == config.llm.provider && !config.llm.base_url.is_empty() {
        config.llm.base_url.clone()
    } else {
        preset.base_url.to_string()
    };
    if base.is_empty() {
        bail!("provider `{provider}` needs LANTERN_LLM_BASE_URL");
    }
    let path = crate::prefs::save_prefs(&provider, &model, &base)?;
    println!("saved {provider}:{model} to {}", path.display());
    if std::env::var_os("LANTERN_LLM_PROVIDER").is_some()
        || std::env::var_os("LANTERN_LLM_MODEL").is_some()
    {
        println!("note: LANTERN_LLM_PROVIDER/LANTERN_LLM_MODEL are set and take precedence in this shell");
    }
    Ok(())
}

pub fn model_effort(config: &Config, level: Option<&str>) -> Result<()> {
    match level {
        None => {
            println!(
                "current effort: {}",
                config.llm.effort.as_deref().unwrap_or("provider default")
            );
            println!(
                "levels: {}",
                Effort::ALL
                    .iter()
                    .map(|e| e.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            println!("set with `lantern model effort high`; `default` clears it.");
        }
        Some(level) => {
            let normalized = level.trim().to_ascii_lowercase();
            let stored = if matches!(normalized.as_str(), "default" | "reset" | "auto") {
                None
            } else if Effort::parse(&normalized).is_some() {
                Some(normalized.as_str())
            } else {
                bail!(
                    "unknown effort `{level}`; use one of: {}, or `default`",
                    Effort::ALL
                        .iter()
                        .map(|e| e.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            let path = crate::prefs::save_effort(stored)?;
            println!(
                "effort set to {} ({})",
                stored.unwrap_or("provider default"),
                path.display()
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// memory
// ---------------------------------------------------------------------------

pub fn memory_list(config: &Config, limit: i64) -> Result<()> {
    let db = Db::open(&config.paths.db())?;
    let rows = db.memory_all(limit)?;
    if rows.is_empty() {
        println!("no memory yet");
        return Ok(());
    }
    for r in rows {
        println!(
            "{:<13} {:<4} {:<24} {}",
            r.kind,
            r.priority,
            clip(&r.scope, 24),
            clip(&r.text, 100)
        );
    }
    Ok(())
}

pub fn memory_search(config: &Config, query: &str, scope: &str, limit: i64) -> Result<()> {
    let db = Db::open(&config.paths.db())?;
    let rows = db.memory_search(scope, query, None, limit)?;
    if rows.is_empty() {
        println!("nothing matched");
        return Ok(());
    }
    for r in rows {
        println!("[{}] {:<13} {:<4} {}", r.scope, r.kind, r.priority, r.text);
    }
    Ok(())
}

pub fn memory_stats(config: &Config) -> Result<()> {
    let db = Db::open(&config.paths.db())?;
    let s = db.memory_stats()?;
    println!("L0 observations {}\nL1 memories    {}\nscenes         {}\npersonas       {}\nembedded       {}", s.l0, s.l1, s.scenes, s.personas, s.embedded);
    if !s.by_kind.is_empty() {
        println!("\nby kind:");
        for (kind, n) in s.by_kind {
            println!("  {kind:<14} {n}");
        }
    }
    Ok(())
}

pub async fn memory_consolidate(config: &Config, scope: &str) -> Result<()> {
    let mut config = config.clone();
    config.offline = false;
    let agent = lantern_agent::AgentCtx::new(config, scope, false)
        .context("building the consolidation context (a generation key is required)")?;
    let report = lantern_agent::memory_extract::consolidate(&agent, scope, "cli").await?;
    println!(
        "read {} L0 row(s): {} atom(s), {} duplicate(s), {} dropped, {} scene(s){}",
        report.l0_read,
        report.atoms_stored,
        report.duplicates,
        report.dropped,
        report.scenes,
        if report.persona {
            ", persona refreshed"
        } else {
            ""
        }
    );
    Ok(())
}

pub fn memory_forget(config: &Config, scope: &str, yes: bool) -> Result<()> {
    if !yes {
        bail!("this removes every L1/L2/L3 memory in scope `{scope}`; confirm with --yes");
    }
    let db = Db::open(&config.paths.db())?;
    let removed = db.memory_forget(scope)?;
    println!("removed {removed} memory row(s) from scope `{scope}`");
    Ok(())
}

// ---------------------------------------------------------------------------
// skills / audit
// ---------------------------------------------------------------------------

pub fn skills_list(verbose: bool) -> Result<()> {
    println!("built-in skills ({}):", lantern_skills::all().len());
    for s in lantern_skills::all() {
        println!("  {:<20} {}", s.name, clip(s.description, 96));
        if verbose {
            println!(
                "  {:<20} files: {}",
                "",
                s.files
                    .iter()
                    .map(|f| f.name)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    println!(
        "\ncommand playbooks ({}):",
        lantern_skills::commands().len()
    );
    for c in lantern_skills::commands() {
        println!("  {:<28} {}", c.name, clip(c.description, 80));
    }
    Ok(())
}

pub fn skills_show(name: &str, file: Option<&str>) -> Result<()> {
    if let Some(command) = lantern_skills::commands()
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(name))
    {
        println!("{}", command.text);
        return Ok(());
    }
    let skill = lantern_skills::get(name)
        .with_context(|| format!("unknown skill `{name}` (try `lantern skills list`)"))?;
    let file = file.unwrap_or("SKILL.md");
    let text = skill
        .file(file)
        .with_context(|| format!("skill `{}` has no file `{file}`", skill.name))?;
    println!("{text}");
    Ok(())
}

pub fn audit_validate(kind: &str, path: &Path) -> Result<()> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let result = match kind {
        "findings" => lantern_skills::validate::validate_findings(&text),
        "ledger" => lantern_skills::validate::validate_ledger(&text),
        other => bail!("unknown artifact `{other}`"),
    };
    match result {
        Ok(n) => {
            println!("PASS: {n} record(s) valid ({})", path.display());
            Ok(())
        }
        Err(errors) => {
            for e in &errors {
                eprintln!("ERROR: {e}");
            }
            bail!("FAIL: {} validation error(s)", errors.len())
        }
    }
}

// ---------------------------------------------------------------------------
// sessions
// ---------------------------------------------------------------------------

fn session_open(config: &Config) -> Result<Db> {
    Ok(Db::open(&config.paths.db())?)
}

/// One session-list row. The id column is 46 characters so a full session id
/// is never truncated; the title is clipped and the target is the last field.
fn session_line(s: &lantern_core::storage::models::SessionRow) -> String {
    format!(
        "{:<46} {:<20} {:<40} {}",
        s.id,
        timeutil::rfc3339(s.updated_at),
        clip(&s.title, 40),
        s.target.clone().unwrap_or_else(|| "-".into())
    )
}

pub fn session_list(config: &Config, limit: i64) -> Result<()> {
    let db = session_open(config)?;
    let rows = db.list_sessions(limit)?;
    if rows.is_empty() {
        println!("no sessions yet (lantern chat creates one automatically)");
        return Ok(());
    }
    for s in rows {
        println!("{}", session_line(&s));
    }
    Ok(())
}

pub fn session_new(config: &Config, title: Option<&str>) -> Result<()> {
    let db = session_open(config)?;
    let s = db.create_session(title.unwrap_or("Untitled"))?;
    println!("{}", s.id);
    Ok(())
}

pub fn session_show(config: &Config, id: &str) -> Result<()> {
    let db = session_open(config)?;
    let Some(s) = db.get_session(id)? else {
        bail!("no such session: {id}");
    };
    println!("session   {}", s.id);
    println!("title     {}", s.title);
    println!("updated   {}", timeutil::rfc3339(s.updated_at));
    println!("target    {}", s.target.as_deref().unwrap_or("-"));
    println!("scope     {}", s.scope.as_deref().unwrap_or("-"));
    println!(
        "roles     {}",
        s.roles.as_deref().unwrap_or("full pipeline")
    );
    println!(
        "mode      {}{}",
        if s.offensive { "offensive" } else { "recon" },
        if s.dry_run { " + dry-run" } else { "" }
    );
    println!();
    for (kind, text) in transcript_lines(&s.transcript) {
        println!("[{kind}] {text}");
    }
    Ok(())
}

pub fn session_rename(config: &Config, id: &str, title: &str) -> Result<()> {
    let db = session_open(config)?;
    if !db.rename_session(id, title)? {
        bail!("no such session: {id}");
    }
    println!("renamed {id} to {title}");
    Ok(())
}

pub fn session_delete(config: &Config, id: &str, yes: bool) -> Result<()> {
    if !yes {
        bail!("deleting a session removes its transcript; confirm with --yes");
    }
    let db = session_open(config)?;
    if !db.delete_session(id)? {
        bail!("no such session: {id}");
    }
    println!("deleted {id}");
    Ok(())
}

pub fn session_export(config: &Config, id: &str, out: Option<PathBuf>) -> Result<()> {
    let db = session_open(config)?;
    let Some(s) = db.get_session(id)? else {
        bail!("no such session: {id}");
    };
    let mut md = format!("# {}\n\n", s.title);
    md.push_str(&format!(
        "- session: `{}`\n- updated: {}\n- target: {}\n- scope: {}\n- mode: {}{}\n\n---\n\n",
        s.id,
        timeutil::rfc3339(s.updated_at),
        s.target.as_deref().unwrap_or("-"),
        s.scope.as_deref().unwrap_or("-"),
        if s.offensive { "offensive" } else { "recon" },
        if s.dry_run { " + dry-run" } else { "" }
    ));
    for (kind, text) in transcript_lines(&s.transcript) {
        md.push_str(&format!("**{kind}**\n\n{text}\n\n"));
    }
    match out {
        Some(path) => {
            std::fs::write(&path, md)?;
            println!("wrote {}", path.display());
        }
        None => print!("{md}"),
    }
    Ok(())
}

fn transcript_lines(transcript: &str) -> Vec<(String, String)> {
    let value: Value = serde_json::from_str(transcript).unwrap_or_else(|_| json!([]));
    value
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|r| {
                    (
                        r.get("kind")
                            .and_then(Value::as_str)
                            .unwrap_or("system")
                            .to_string(),
                        r.get("text")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// state export / import
// ---------------------------------------------------------------------------

pub fn state_export(config: &Config, out: Option<PathBuf>) -> Result<()> {
    let db = Db::open(&config.paths.db())?;
    let flows = db.list_flows(10_000)?;
    let mut flow_docs = Vec::new();
    for f in &flows {
        flow_docs.push(json!({
            "flow": f,
            "findings": db.findings_for_flow(&f.id)?,
            "events": db.events_for_flow(&f.id)?,
        }));
    }
    let memory = db.memory_all(100_000)?;
    let doc = json!({
        "format": "lantern-state/1",
        "exported_at": timeutil::now(),
        "lantern_version": env!("CARGO_PKG_VERSION"),
        "flows": flow_docs,
        "memory": memory,
    });
    let text = serde_json::to_string_pretty(&doc)?;
    match out {
        Some(path) => {
            std::fs::write(&path, text)?;
            println!("wrote {}", path.display());
        }
        None => println!("{text}"),
    }
    Ok(())
}

pub fn state_import(config: &Config, file: &Path, yes: bool) -> Result<()> {
    if !yes {
        bail!("importing merges flows and memory into this data root; confirm with --yes");
    }
    let text =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let doc: serde_json::Value = serde_json::from_str(&text).context("parsing the state file")?;
    if doc.get("format").and_then(|v| v.as_str()) != Some("lantern-state/1") {
        bail!("not a lantern-state/1 document");
    }
    let db = Db::open(&config.paths.db())?;
    let mut flows = 0usize;
    let mut findings = 0usize;
    for entry in doc
        .get("flows")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
    {
        let Some(f) = entry.get("flow") else { continue };
        let id = f.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let target = f.get("target").and_then(|v| v.as_str()).unwrap_or("");
        let scope = f.get("scope").and_then(|v| v.as_str()).unwrap_or("");
        if id.is_empty() || target.is_empty() || db.get_flow(id)?.is_some() {
            continue;
        }
        let options = f.get("options").cloned().unwrap_or(json!({}));
        db.create_flow(id, target, scope, &options)?;
        if let Some(status) = f.get("status").and_then(|v| v.as_str()) {
            db.set_flow_status(id, status)?;
        }
        flows += 1;
        for finding in entry
            .get("findings")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
        {
            let Ok(f) = serde_json::from_value::<lantern_core::storage::models::Finding>(finding)
            else {
                continue;
            };
            db.add_finding(
                id,
                &NewFinding {
                    title: f.title,
                    severity: f.severity,
                    asset: f.asset,
                    port: f.port,
                    proto: f.proto,
                    description: f.description,
                    evidence: f.evidence,
                    remediation: f.remediation,
                    confidence: f.confidence,
                    judge: f.judge,
                },
            )?;
            findings += 1;
        }
    }
    let mut memories = 0usize;
    for row in doc
        .get("memory")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
    {
        let scope = row
            .get("scope")
            .and_then(|v| v.as_str())
            .unwrap_or("global");
        let kind = row.get("kind").and_then(|v| v.as_str()).unwrap_or("note");
        let text = row.get("text").and_then(|v| v.as_str()).unwrap_or("");
        if text.is_empty() {
            continue;
        }
        db.memory_add_full(
            scope,
            kind,
            text,
            None,
            row.get("priority").and_then(|v| v.as_i64()).unwrap_or(50),
            row.get("scene").and_then(|v| v.as_str()).unwrap_or(""),
            "",
            "{}",
        )?;
        memories += 1;
    }
    println!("imported {flows} flow(s), {findings} finding(s), {memories} memory row(s)");
    Ok(())
}

fn clip(text: &str, max: usize) -> String {
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        flat
    } else {
        let cut: String = flat.chars().take(max.saturating_sub(1)).collect();
        format!("{cut}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_core::storage::models::SessionRow;
    use proptest::prelude::*;

    proptest! {
        /// A full 46-character session id survives the list format, and the
        /// title is clipped rather than pushing the target off the row.
        #[test]
        fn session_rows_keep_the_full_id_and_clip_the_title(
            id in "[A-Za-z0-9_]{1,64}",
            title in "[A-Za-z0-9 ,.:-]{0,120}",
            target in "[A-Za-z0-9 .:/-]{0,80}",
        ) {
            let row = SessionRow {
                id,
                title,
                created_at: 1_700_000_000,
                updated_at: 1_700_000_000,
                target: if target.is_empty() { None } else { Some(target) },
                scope: None,
                roles: None,
                offensive: false,
                dry_run: false,
                steps: None,
                transcript: "[]".into(),
            };
            let line = session_line(&row);
            prop_assert!(line.starts_with(&row.id), "{line:?}");
            prop_assert!(!line.contains('\n'));
            assert!(line.chars().count() >= 46);
        }
    }
}
