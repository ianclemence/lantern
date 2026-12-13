//! Engagement state, scope import, recon inventory, report drafts, finding
//! verification, metrics and the offline evaluation harness.
//!
//! This is the Rust port of the reference bundle's decision-support engine:
//! deterministic, resumable, scope-aware, and usable without a model call.
//! Active hunting stays in `lantern hunt`; everything here is safe to run on
//! a laptop with no budget.

use anyhow::{bail, Context, Result};
use lantern_core::config::Config;
use lantern_core::scope::Scope;
use lantern_core::timeutil;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::hunt;

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Asset {
    pub url: String,
    #[serde(default)]
    pub tech: String,
    #[serde(default)]
    pub params: Vec<String>,
    #[serde(default)]
    pub secrets: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Engagement {
    pub name: String,
    pub scope: String,
    #[serde(default)]
    pub out_of_scope: Vec<String>,
    pub created: i64,
    #[serde(default)]
    pub assets: Vec<Asset>,
    #[serde(default)]
    pub findings: Vec<Value>,
    #[serde(default)]
    pub notes: Vec<String>,
}

fn engagements_root(config: &Config) -> PathBuf {
    config.paths.root.join("engagements")
}

fn safe_name(name: &str) -> Result<String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !ok {
        bail!("engagement name must be 1-64 chars of letters, digits, '-' or '_'");
    }
    Ok(name.to_string())
}

fn dir(config: &Config, name: &str) -> Result<PathBuf> {
    Ok(engagements_root(config).join(safe_name(name)?))
}

fn state_path(config: &Config, name: &str) -> Result<PathBuf> {
    Ok(dir(config, name)?.join("state.json"))
}

pub fn load(config: &Config, name: &str) -> Result<Engagement> {
    let path = state_path(config, name)?;
    let text = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "reading {} (run `lantern engagement init {name}`)",
            path.display()
        )
    })?;
    serde_json::from_str(&text).context("parsing engagement state")
}

fn save(config: &Config, state: &Engagement) -> Result<PathBuf> {
    let d = dir(config, &state.name)?;
    std::fs::create_dir_all(d.join("evidence"))?;
    let path = d.join("state.json");
    std::fs::write(&path, serde_json::to_string_pretty(state)?)?;
    Ok(path)
}

pub fn init(config: &Config, name: &str, scope_text: &str) -> Result<()> {
    let (scope, out) = parse_scope(scope_text)?;
    if scope.is_empty() {
        bail!("the scope is empty");
    }
    let state = Engagement {
        name: safe_name(name)?,
        scope,
        out_of_scope: out,
        created: timeutil::now(),
        ..Default::default()
    };
    // Fail closed on every declared asset.
    let parsed = Scope::parse(&state.scope)?;
    for asset in &state.assets {
        if !parsed.allows(&asset.url) {
            bail!("{} is outside the declared scope", asset.url);
        }
    }
    let path = save(config, &state)?;
    let d = dir(config, name)?;
    std::fs::create_dir_all(d.join("evidence"))?;
    println!("engagement `{name}` at {}", d.display());
    println!("scope: {}", state.scope);
    println!("state: {}", path.display());
    Ok(())
}

pub fn list(config: &Config) -> Result<()> {
    let root = engagements_root(config);
    let mut names = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&root) {
        for e in rd.filter_map(|e| e.ok()) {
            if e.path().is_dir() {
                names.push(e.file_name().to_string_lossy().to_string());
            }
        }
    }
    names.sort();
    if names.is_empty() {
        println!("no engagements yet (lantern engagement init NAME --scope \"...\")");
        return Ok(());
    }
    for name in names {
        match load(config, &name) {
            Ok(s) => println!(
                "{:<24} assets {:>4}  findings {:>3}  scope {}",
                s.name,
                s.assets.len(),
                s.findings.len(),
                clip(&s.scope, 60)
            ),
            Err(_) => println!("{name} (unreadable state)"),
        }
    }
    Ok(())
}

pub fn show(config: &Config, name: &str) -> Result<()> {
    let s = load(config, name)?;
    println!(
        "engagement {} (created {})",
        s.name,
        timeutil::rfc3339(s.created)
    );
    println!("scope: {}", s.scope);
    if !s.out_of_scope.is_empty() {
        println!("out of scope: {}", s.out_of_scope.join(", "));
    }
    println!("assets: {}", s.assets.len());
    let mut classes = BTreeSet::new();
    for a in &s.assets {
        for c in hunt::classify(&a.url) {
            classes.insert(c);
        }
    }
    println!(
        "attack classes in inventory: {}",
        classes.into_iter().collect::<Vec<_>>().join(", ")
    );
    println!("findings: {}", s.findings.len());
    for a in s.assets.iter().take(30) {
        println!(
            "  {:<55} {:<20} {}",
            a.url,
            a.tech,
            a.status
                .map(|x| x.to_string())
                .unwrap_or_else(|| "-".into())
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Scope parsing
// ---------------------------------------------------------------------------

/// Normalize a scope document. JSON arrays/objects and free text are both
/// accepted; anything ambiguous is refused rather than guessed.
pub fn parse_scope(text: &str) -> Result<(String, Vec<String>)> {
    let trimmed = text.trim();
    let (ins, outs) = if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let v: Value = serde_json::from_str(trimmed).context("parsing the scope JSON")?;
        let list = |v: &Value, keys: &[&str]| -> Vec<String> {
            if let Some(a) = v.as_array() {
                return a
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
            }
            for k in keys {
                if let Some(a) = v.get(*k).and_then(Value::as_array) {
                    return a
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect();
                }
            }
            Vec::new()
        };
        (
            list(&v, &["in_scope", "in-scope", "targets", "seeds", "domains"]),
            list(&v, &["out_of_scope", "out-of-scope", "exclude", "excluded"]),
        )
    } else {
        let mut ins = Vec::new();
        let mut outs = Vec::new();
        let mut section_out = false;
        for raw in text.lines() {
            let line = raw.trim().trim_start_matches(['-', '*', '+']).trim();
            if line.is_empty()
                || line.starts_with('#') && !line.to_ascii_lowercase().contains("scope")
            {
                continue;
            }
            let low = line.to_ascii_lowercase();
            if low.contains("out of scope")
                || low.contains("out-of-scope")
                || low.contains("excluded")
            {
                section_out = true;
                continue;
            }
            if low.contains("in scope") || low.contains("in-scope") {
                section_out = false;
                continue;
            }
            if low.ends_with(':') {
                continue;
            }
            for token in line.split(',') {
                let token = token.trim();
                if token.is_empty() {
                    continue;
                }
                if section_out {
                    outs.push(token.to_string());
                } else {
                    ins.push(token.to_string());
                }
            }
        }
        (ins, outs)
    };
    let ins: Vec<String> = ins
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let outs: Vec<String> = outs
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if ins.is_empty() {
        bail!("no in-scope assets found in the scope document");
    }
    for token in &ins {
        let allowed = token.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '.' | '-' | '_' | ':' | '/' | '*' | '[' | ']' | '@' | '+' | '~'
                )
        });
        if !allowed || token.len() > 255 || token.contains("..") {
            bail!("ambiguous or invalid scope entry `{token}`");
        }
    }
    let joined = ins.join(", ");
    let parsed = Scope::parse(&joined).context("the scope contains an invalid host/CIDR/domain")?;
    if parsed.is_empty() {
        bail!("the parsed scope is empty");
    }
    Ok((joined, outs))
}

pub fn scope_import(config: &Config, file: &Path, name: Option<&str>) -> Result<()> {
    let text =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let (scope, out) = parse_scope(&text)?;
    println!("in scope: {scope}");
    if !out.is_empty() {
        println!("out of scope: {}", out.join(", "));
    }
    if let Some(name) = name {
        init(config, name, &text)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Recon inventory
// ---------------------------------------------------------------------------

/// Build an inventory from a manifest. Live mode performs one bounded HTTP
/// GET per URL; there is no crawling, brute force or active testing here.
pub async fn recon(config: &Config, name: &str, manifest: &Path, live: bool) -> Result<()> {
    let text = std::fs::read_to_string(manifest)
        .with_context(|| format!("reading {}", manifest.display()))?;
    let value: Value = serde_json::from_str(&text).context("parsing the recon manifest")?;
    let items = value
        .get("assets")
        .or_else(|| value.get("urls"))
        .or_else(|| value.get("hosts"))
        .unwrap_or(&value);
    let Value::Array(items) = items else {
        bail!("manifest must be an array, or an object with an `assets`/`urls`/`hosts` array");
    };
    let mut state = load(config, name)?;
    let scope = Scope::parse(&state.scope)?;

    let mut assets = Vec::new();
    for item in items {
        let (url, tech, params, secrets) = match item {
            Value::String(s) => (s.clone(), String::new(), Vec::new(), false),
            Value::Object(o) => {
                let url = ["url", "target", "host", "asset"]
                    .iter()
                    .find_map(|k| o.get(*k).and_then(Value::as_str))
                    .unwrap_or("")
                    .to_string();
                let tech = o
                    .get("tech")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let params = match o.get("params") {
                    Some(Value::Array(a)) => a
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect(),
                    Some(Value::String(s)) => s
                        .split(['&', ',', ' '])
                        .filter(|p| !p.is_empty())
                        .map(str::to_string)
                        .collect(),
                    _ => Vec::new(),
                };
                let secrets = o
                    .get("secrets")
                    .map(|v| match v {
                        Value::Bool(b) => *b,
                        Value::Array(a) => !a.is_empty(),
                        Value::Number(n) => n.as_i64().unwrap_or(0) > 0,
                        _ => false,
                    })
                    .unwrap_or(false);
                (url, tech, params, secrets)
            }
            _ => continue,
        };
        if url.is_empty() {
            continue;
        }
        if !scope.allows(&url) {
            bail!("{url} is outside the engagement scope");
        }
        assets.push(Asset {
            url,
            tech,
            params,
            secrets,
            ..Default::default()
        });
    }
    if assets.is_empty() {
        bail!("the manifest produced no assets");
    }

    if live {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(8))
            .connect_timeout(std::time::Duration::from_secs(5))
            .user_agent(format!(
                "lantern/{} (authorised recon)",
                env!("CARGO_PKG_VERSION")
            ))
            .build()?;
        for asset in assets.iter_mut().take(100) {
            let url = if asset.url.contains("://") {
                asset.url.clone()
            } else {
                format!("https://{}", asset.url)
            };
            match client.get(&url).send().await {
                Ok(resp) => {
                    asset.status = Some(resp.status().as_u16());
                    asset.server = resp
                        .headers()
                        .get("server")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let body = resp.text().await.unwrap_or_default();
                    asset.title = extract_title(&body);
                }
                Err(e) => asset.error = Some(format!("{e}")),
            }
        }
    }

    let inventory: Vec<Value> = assets
        .iter()
        .map(|a| json!({"url": a.url, "tech": a.tech, "params": a.params, "secrets": a.secrets}))
        .collect();
    let ranked = hunt::rank(&json!(inventory))?;
    let d = dir(config, name)?;
    std::fs::create_dir_all(&d)?;
    std::fs::write(
        d.join("inventory.json"),
        serde_json::to_string_pretty(&assets)?,
    )?;

    let mut arsenal =
        String::from("# Arsenal map\n\nRanked surface and the classes worth testing.\n\n");
    for r in &ranked {
        arsenal.push_str(&format!(
            "- **{}** (score {})\n  - classes: {}\n  - why: {}\n",
            r.target,
            r.score,
            if r.classes.is_empty() {
                "misc".into()
            } else {
                r.classes.join(", ")
            },
            if r.reasons.is_empty() {
                "-".into()
            } else {
                r.reasons.join("; ")
            }
        ));
    }
    std::fs::write(d.join("arsenal.md"), &arsenal)?;
    state.assets = assets;
    let path = save(config, &state)?;
    println!(
        "inventory: {} asset(s) -> {}",
        state.assets.len(),
        d.join("inventory.json").display()
    );
    println!("arsenal:   {}", d.join("arsenal.md").display());
    println!("state:     {}", path.display());
    Ok(())
}

fn extract_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open = lower[start..].find('>')? + start + 1;
    let end = lower[open..].find("</title>")? + open;
    let title = body[open..end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    (!title.is_empty()).then(|| title.chars().take(120).collect())
}

// ---------------------------------------------------------------------------
// Report draft / verification / metrics
// ---------------------------------------------------------------------------

pub fn report_draft(config: &Config, name: &str) -> Result<()> {
    let s = load(config, name)?;
    let mut classes = BTreeSet::new();
    for a in &s.assets {
        for c in hunt::classify(&a.url) {
            classes.insert(c);
        }
    }
    let mut findings = s.findings.clone();
    findings.sort_by_key(|f| severity_rank(f.get("severity").and_then(Value::as_str)));
    findings.reverse();

    let mut report = format!("# Engagement report: {}\n\n", s.name);
    report.push_str(&format!("Scope: {}\n\n", s.scope));
    report.push_str(&format!("Assets inventoried: {}\n\n", s.assets.len()));
    report.push_str("## Summary\n\n");
    let confirmed = findings
        .iter()
        .filter(|f| f.get("verdict").and_then(Value::as_str) == Some("confirmed"))
        .count();
    let nv = findings
        .iter()
        .filter(|f| f.get("verdict").and_then(Value::as_str) == Some("needs_validation"))
        .count();
    report.push_str(&format!(
        "- Confirmed: {confirmed}\n- Needs validation: {nv}\n- Inventory classes: {}\n\n",
        classes.iter().cloned().collect::<Vec<_>>().join(", ")
    ));
    report.push_str("## Findings\n\n");
    if findings.is_empty() {
        report.push_str("No findings recorded yet.\n\n");
    }
    for f in &findings {
        let title = f
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("(untitled)");
        let severity = f
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("unrated");
        let asset = f.get("asset").and_then(Value::as_str).unwrap_or("-");
        report.push_str(&format!(
            "### {title}\n\n- severity: {severity}\n- asset: {asset}\n"
        ));
        if let Some(d) = f.get("description").and_then(Value::as_str) {
            report.push_str(&format!("\n{d}\n"));
        }
        if let Some(e) = f.get("evidence").and_then(Value::as_str) {
            report.push_str(&format!("\n**Evidence:** {e}\n"));
        }
        if let Some(r) = f.get("remediation").and_then(Value::as_str) {
            report.push_str(&format!("\n**Fix:** {r}\n"));
        }
        report.push('\n');
    }
    let path = dir(config, name)?.join("report.md");
    std::fs::write(&path, report)?;
    println!("wrote {}", path.display());
    Ok(())
}

fn severity_rank(s: Option<&str>) -> u8 {
    match s.unwrap_or("info").to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

/// Adversarial verification of a findings document: the triage gate, scope,
/// evidence quality and duplicate fingerprints, all deterministic.
pub fn verify_findings(
    config: &Config,
    file: &Path,
    scope: Option<&str>,
    name: Option<&str>,
) -> Result<()> {
    let text =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let value: Value = serde_json::from_str(&text).context("parsing findings JSON")?;
    let findings = match &value {
        Value::Array(a) => a.clone(),
        Value::Object(o) => o
            .get("findings")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        _ => bail!("findings must be an array or an object with a `findings` array"),
    };
    let engagement_scope = match name {
        Some(n) => Some(load(config, n)?.scope),
        None => scope.map(str::to_string),
    };
    let scope_parsed = match engagement_scope {
        Some(s) => Some(Scope::parse(&s)?),
        None => None,
    };

    let mut seen = BTreeSet::new();
    let mut verified = Vec::new();
    let mut counts = (0usize, 0usize, 0usize);
    for mut f in findings {
        let gate = lantern_skills::triage::triage(&f);
        let fingerprint = f
            .get("fingerprint")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let asset = f
            .get("asset")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mut reasons: Vec<String> = gate
            .missing
            .iter()
            .map(|m| format!("missing {m}"))
            .collect();
        if fingerprint.is_empty() {
            reasons.push("missing stable fingerprint".into());
        } else if !seen.insert(fingerprint.clone()) {
            reasons.push("duplicate fingerprint".into());
        }
        if let Some(scope) = &scope_parsed {
            if !asset.is_empty() && !scope.allows(&asset) {
                reasons.push("asset is outside the scope".into());
            }
        }
        let severity = f.get("severity").and_then(Value::as_str).unwrap_or("");
        if gate.gate != "pass" && !severity.is_empty() {
            reasons.push("severity on an unvalidated finding".into());
        }
        let verdict = if gate.gate == "pass" && reasons.is_empty() {
            counts.0 += 1;
            "confirmed"
        } else if gate.gate == "hold" || gate.gate == "pass" {
            counts.1 += 1;
            "needs_validation"
        } else {
            counts.2 += 1;
            "rejected"
        };
        f["verdict"] = json!(verdict);
        f["gate"] = json!(gate.gate);
        if !reasons.is_empty() {
            f["verification_issues"] = json!(reasons);
        }
        verified.push(f);
    }
    if let Some(name) = name {
        let mut state = load(config, name)?;
        state.findings = verified.clone();
        save(config, &state)?;
    }
    let out = dir(config, name.unwrap_or("_verify"))?;
    let path = match name {
        Some(_) => {
            std::fs::create_dir_all(&out)?;
            out.join("findings.verified.json")
        }
        None => file.with_extension("verified.json"),
    };
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&json!({
            "verified_at": timeutil::now(),
            "findings": verified,
            "summary": {"confirmed": counts.0, "needs_validation": counts.1, "rejected": counts.2}
        }))?,
    )?;
    println!(
        "confirmed {} · needs_validation {} · rejected {} -> {}",
        counts.0,
        counts.1,
        counts.2,
        path.display()
    );
    Ok(())
}

pub fn metrics(config: &Config, name: &str) -> Result<()> {
    let s = load(config, name)?;
    let mut classes = BTreeSet::new();
    for a in &s.assets {
        for c in hunt::classify(&a.url) {
            classes.insert(c);
        }
    }
    let mut by_sev = std::collections::BTreeMap::new();
    for f in &s.findings {
        let sev = f
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("unrated")
            .to_string();
        *by_sev.entry(sev).or_insert(0usize) += 1;
    }
    println!("engagement {}", s.name);
    println!("assets        {}", s.assets.len());
    println!("classes       {}", classes.len());
    println!("findings      {}", s.findings.len());
    for (sev, n) in by_sev {
        println!("  {sev:<10}  {n}");
    }
    let tested: BTreeSet<String> = s
        .findings
        .iter()
        .filter_map(|f| f.get("class").and_then(Value::as_str).map(str::to_string))
        .collect();
    if !classes.is_empty() {
        println!(
            "coverage      {:.0}% of inventoried classes have a recorded finding",
            100.0 * tested.intersection(&classes).count() as f64 / classes.len() as f64
        );
    }
    println!(
        "evidence      {}",
        dir(config, name)?.join("evidence").display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Secret scanning, chaining and offline evaluation
// ---------------------------------------------------------------------------

const SECRET_MARKERS: &[(&str, &str)] = &[
    ("AWS access key", "AKIA"),
    ("Google API key", "AIza"),
    ("GitHub token", "ghp_"),
    ("GitHub fine-grained token", "github_pat_"),
    ("Slack token", "xoxb-"),
    ("Slack token", "xoxp-"),
    ("Stripe live key", "sk_live_"),
    ("Private key", "-----BEGIN PRIVATE KEY-----"),
    ("JSON Web Token", "eyJhbGci"),
];

pub fn token_scan(file: &Path) -> Result<()> {
    let text =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    if text.len() > 5 * 1024 * 1024 {
        bail!("input is larger than 5 MB");
    }
    let mut hits = 0usize;
    for (lineno, line) in text.lines().enumerate() {
        for (name, marker) in SECRET_MARKERS {
            if let Some(pos) = line.find(marker) {
                let value: String = line[pos..].chars().take(80).collect();
                let redacted = redact(&value);
                println!("{}:{}  {name}  {redacted}", file.display(), lineno + 1);
                hits += 1;
            }
        }
        for key in ["api_key=", "apikey=", "secret=", "password=", "token="] {
            if let Some(pos) = line.to_ascii_lowercase().find(key) {
                let value: String = line[pos + key.len()..].chars().take(60).collect();
                if value.trim().len() > 6 {
                    println!(
                        "{}:{}  credential assignment  {key}{}",
                        file.display(),
                        lineno + 1,
                        redact(&value)
                    );
                    hits += 1;
                }
            }
        }
    }
    println!("{} candidate secret(s); values are redacted", hits);
    Ok(())
}

fn redact(value: &str) -> String {
    let v = value.trim().trim_matches(['"', '\'', ',', ';']);
    if v.len() <= 8 {
        "…".into()
    } else {
        format!("{}…({} chars)", &v[..4], v.chars().count())
    }
}

/// Order findings into a chain by severity, then print each dependency.
pub fn chain(file: &Path) -> Result<()> {
    let text =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let value: Value = serde_json::from_str(&text)?;
    let findings = match value {
        Value::Array(a) => a,
        Value::Object(o) => o
            .get("findings")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        _ => bail!("expected a findings array"),
    };
    let mut sorted = findings;
    sorted.sort_by_key(|f| {
        std::cmp::Reverse(severity_rank(f.get("severity").and_then(Value::as_str)))
    });
    for (i, f) in sorted.iter().enumerate() {
        println!(
            "{}. [{}] {} ({})",
            i + 1,
            f.get("severity")
                .and_then(Value::as_str)
                .unwrap_or("unrated"),
            f.get("title")
                .and_then(Value::as_str)
                .unwrap_or("(untitled)"),
            f.get("fingerprint").and_then(Value::as_str).unwrap_or("-")
        );
        if let Some(req) = f.get("requires").and_then(Value::as_array) {
            println!(
                "   requires: {}",
                req.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    Ok(())
}

/// Deterministic offline evaluation: does the classifier map the known-safe
/// and known-vulnerable fixtures to the right class?
pub fn eval(json: bool) -> Result<()> {
    let cases: Value = serde_json::from_str(lantern_skills::EVAL_FP_CASES)
        .context("parsing the evaluation fixtures")?;
    let Value::Array(cases) = cases else {
        bail!("evaluation fixtures are not an array")
    };
    let mut pass = 0usize;
    let mut fail = 0usize;
    let mut misses: Vec<Value> = Vec::new();
    for case in &cases {
        let path = case.get("path").and_then(Value::as_str).unwrap_or("");
        let class = case.get("class").and_then(Value::as_str).unwrap_or("");
        let ground = case.get("ground").and_then(Value::as_str).unwrap_or("");
        let got = hunt::classify(path);
        let ok = got.iter().any(|c| c == class);
        if ok {
            pass += 1;
        } else {
            fail += 1;
            if !json {
                println!(
                    "MISS {path} ({class}, ground={ground}) -> {}",
                    got.join(", ")
                );
            }
            misses.push(json!({
                "path": path,
                "expected": class,
                "ground": ground,
                "got": got,
            }));
        }
    }
    if !json {
        println!(
            "classification: {pass} matched, {fail} missed of {}",
            pass + fail
        );
    }

    // The gate must fail an empty candidate and pass a complete one.
    let empty = lantern_skills::triage::triage(&json!({}));
    let complete = lantern_skills::triage::triage(&json!({
        "boundary": "anonymous reaches tenant data",
        "preconditions": "any object id",
        "reproduction": "GET /api/orders/42 without auth",
        "observed_result": "another tenant's order returned",
        "impact": "cross-tenant read",
        "evidence": "request/response captured",
        "remediation": "authorize every object read"
    }));
    let gate_ok = empty.gate == "fail" && complete.gate == "pass";
    let ok = fail == 0 && gate_ok;
    if json {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "classification": {"pass": pass, "fail": fail, "total": pass + fail},
                "triage_gate": if gate_ok { "ok" } else { "mismatch" },
                "misses": misses,
                "ok": ok,
            }))?
        );
    } else {
        println!("triage gate: {}", if gate_ok { "ok" } else { "MISMATCH" });
    }
    if !ok {
        bail!("evaluation reported mismatches");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// HackerOne program scope and local duplicate-pattern search
// ---------------------------------------------------------------------------

pub async fn intel_program(program: &str) -> Result<()> {
    let user = std::env::var("HACKERONE_API_USERNAME").unwrap_or_default();
    let token = std::env::var("HACKERONE_API_TOKEN").unwrap_or_default();
    if user.is_empty() || token.is_empty() {
        bail!("set HACKERONE_API_USERNAME and HACKERONE_API_TOKEN (read-only API credentials)");
    }
    let url = format!("https://api.hackerone.com/v1/hackers/programs/{program}/structured_scopes");
    let resp = reqwest::Client::new()
        .get(&url)
        .basic_auth(user, Some(token))
        .header("Accept", "application/json")
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("HackerOne returned {status}");
    }
    let v: Value = serde_json::from_str(&text).context("decoding the scope response")?;
    let data = v
        .get("data")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for item in data {
        let a = item.get("attributes").unwrap_or(&Value::Null);
        println!(
            "{:<45} {:<12} bounty={} max={}",
            a.get("asset_identifier")
                .and_then(Value::as_str)
                .unwrap_or("-"),
            a.get("asset_type").and_then(Value::as_str).unwrap_or("-"),
            a.get("eligible_for_bounty")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            a.get("max_severity").and_then(Value::as_str).unwrap_or("-")
        );
    }
    Ok(())
}

/// Search the embedded skill corpus for a pattern already seen elsewhere.
pub fn intel_duplicates(query: &str) -> Result<()> {
    let q = query.to_ascii_lowercase();
    if q.trim().is_empty() {
        bail!("give a query, e.g. `lantern intel duplicates \"graphql introspection\"`");
    }
    let mut hits = 0usize;
    for skill in lantern_skills::library() {
        let hay = format!("{} {}", skill.name, skill.description).to_ascii_lowercase();
        if hay.contains(&q) {
            println!("{:<28} {}", skill.name, clip(skill.description, 100));
            hits += 1;
        }
    }
    let index: Value = serde_json::from_str(lantern_skills::DATA_SKILL_INDEX)?;
    if let Some(descriptions) = index.get("skills").and_then(Value::as_object) {
        for (name, desc) in descriptions {
            if let Some(desc) = desc.as_str() {
                if desc.to_ascii_lowercase().contains(&q) {
                    println!("corpus {name:<28} {}", clip(desc, 90));
                    hits += 1;
                }
            }
        }
    }
    println!("{hits} matching source(s) in the embedded corpus");
    if hits == 0 {
        println!(
            "no local duplicate pattern; check the program's disclosed reports before submitting"
        );
    }
    Ok(())
}

fn clip(text: &str, max: usize) -> String {
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        flat
    } else {
        format!(
            "{}…",
            flat.chars().take(max.saturating_sub(1)).collect::<String>()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_parses_json_and_text_and_refuses_ambiguity() {
        let (s, o) = parse_scope(
            r#"{"in_scope":["example.com","10.0.0.0/24"],"out_of_scope":["admin.example.com"]}"#,
        )
        .unwrap();
        assert!(s.contains("example.com"));
        assert_eq!(o, vec!["admin.example.com"]);

        let (s, o) = parse_scope(
            "In scope:\n- example.com\n- api.example.com\nOut of scope:\n- staging.example.com\n",
        )
        .unwrap();
        assert!(s.contains("api.example.com"));
        assert_eq!(o, vec!["staging.example.com"]);

        assert!(parse_scope("").is_err());
        assert!(parse_scope("this is not a host!!").is_err());
    }

    #[test]
    fn tokens_are_redacted() {
        assert_eq!(redact("AKIA1234567890"), "AKIA…(14 chars)");
        assert_eq!(redact("x"), "…");
    }

    #[test]
    fn severity_order_puts_critical_first() {
        assert!(severity_rank(Some("critical")) > severity_rank(Some("high")));
        assert!(severity_rank(Some("high")) > severity_rank(None));
    }

    #[test]
    fn title_extraction_is_bounded() {
        assert_eq!(
            extract_title("<html><head><TITLE> Hello   World </TITLE></head>").as_deref(),
            Some("Hello World")
        );
        assert_eq!(extract_title("no title here"), None);
    }
}
