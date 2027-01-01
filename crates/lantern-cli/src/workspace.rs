use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_ACTIVE: usize = 5;

pub fn root() -> PathBuf {
    if let Some(value) = std::env::var_os("LANTERN_WORKSPACE") {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let tmp = std::env::temp_dir();
    if cwd.starts_with(&tmp) || cwd.starts_with("/tmp") {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        return home.join("lantern-workspace");
    }
    cwd.join("lantern-workspace")
}

fn safe_slug(raw: &str) -> Result<String> {
    let slug = raw.trim().to_ascii_lowercase();
    let ok = !slug.is_empty()
        && slug.len() <= 64
        && slug
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !ok {
        bail!("name must be 1-64 chars of letters, digits, '-', '_' or '.'");
    }
    Ok(slug)
}

fn ensure(root: &Path) -> Result<()> {
    for dir in ["targets", "evidence", "reports", "workers"] {
        std::fs::create_dir_all(root.join(dir))
            .with_context(|| format!("creating {}", root.join(dir).display()))?;
    }
    let index = root.join("evidence/index.jsonl");
    if !index.exists() {
        std::fs::write(&index, "")?;
    }
    Ok(())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_iso() -> String {
    lantern_core::timeutil::rfc3339(lantern_core::timeutil::now())
}

pub fn init(path: Option<PathBuf>) -> Result<()> {
    let root = match path {
        Some(path) => {
            std::env::set_var("LANTERN_WORKSPACE", &path);
            path
        }
        None => root(),
    };
    ensure(&root)?;
    println!("workspace {}", root.display());
    println!("targets   {}", root.join("targets").display());
    println!("evidence  {}", root.join("evidence").display());
    println!("reports   {}", root.join("reports").display());
    println!("workers   {}", root.join("workers").display());
    Ok(())
}

pub fn show_path() -> Result<()> {
    println!("{}", root().display());
    Ok(())
}

pub fn status() -> Result<()> {
    let root = root();
    if !root.exists() {
        println!("workspace {} (not initialized)", root.display());
        return Ok(());
    }
    let targets = count_files(&root.join("targets"), "json")?;
    let workers = worker_values(&root)?;
    let active = workers
        .iter()
        .filter(|w| w.get("status").and_then(Value::as_str) == Some("running"))
        .count();
    let evidence = count_lines(&root.join("evidence/index.jsonl"))?;
    let reports = count_files(&root.join("reports"), "md")?;
    println!("workspace {}", root.display());
    println!("targets   {targets}");
    println!("workers   {active} active / {} total", workers.len());
    println!("evidence  {evidence}");
    println!("reports   {reports}");
    Ok(())
}

fn count_files(dir: &Path, ext: &str) -> Result<usize> {
    if !dir.is_dir() {
        return Ok(0);
    }
    let mut count = 0;
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some(ext) {
            count += 1;
        }
    }
    Ok(count)
}

fn count_lines(path: &Path) -> Result<usize> {
    if !path.is_file() {
        return Ok(0);
    }
    Ok(std::fs::read_to_string(path)?
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count())
}

pub fn target_set(slug: &str, json_text: Option<&str>, file: Option<&Path>) -> Result<()> {
    let root = root();
    ensure(&root)?;
    let slug = safe_slug(slug)?;
    let raw = match (json_text, file) {
        (Some(text), None) => text.to_string(),
        (None, Some(path)) => std::fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?,
        (Some(_), Some(_)) => bail!("use either --json or --file, not both"),
        (None, None) => bail!("provide --json or --file"),
    };
    let patch: Value = serde_json::from_str(&raw).context("parsing target JSON")?;
    let Value::Object(patch) = patch else {
        bail!("target JSON must be an object");
    };
    let path = root.join("targets").join(format!("{slug}.json"));
    let mut current = if path.is_file() {
        serde_json::from_str::<Value>(&std::fs::read_to_string(&path)?)
            .unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    if let Some(current_obj) = current.as_object_mut() {
        merge(current_obj, &patch);
        current_obj.insert("updated_at".to_string(), json!(now_iso()));
    } else {
        let mut fresh = Map::new();
        merge(&mut fresh, &patch);
        fresh.insert("updated_at".to_string(), json!(now_iso()));
        current = Value::Object(fresh);
    }
    std::fs::write(&path, serde_json::to_string_pretty(&current)?)?;
    println!("{}", path.display());
    Ok(())
}

fn merge(base: &mut Map<String, Value>, patch: &Map<String, Value>) {
    for (key, value) in patch {
        if let (Some(Value::Object(old)), Value::Object(new)) = (base.get_mut(key), value) {
            merge(old, new);
        } else {
            base.insert(key.clone(), value.clone());
        }
    }
}

pub fn target_show(slug: &str) -> Result<()> {
    let root = root();
    let slug = safe_slug(slug)?;
    let path = root.join("targets").join(format!("{slug}.json"));
    if !path.is_file() {
        bail!("no target memory for `{slug}` (run `lantern workspace target set {slug} --json ...`)");
    }
    let text = std::fs::read_to_string(&path)?;
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
    Ok(())
}

pub fn target_list() -> Result<()> {
    let root = root();
    let dir = root.join("targets");
    if !dir.is_dir() {
        println!("no targets");
        return Ok(());
    }
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    paths.sort();
    if paths.is_empty() {
        println!("no targets");
        return Ok(());
    }
    for path in paths {
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("-");
        let value: Value = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({}));
        let platform = value.get("platform").and_then(Value::as_str).unwrap_or("-");
        let stage = value.get("stage").and_then(Value::as_str).unwrap_or("-");
        println!("{name:<24} {platform:<20} {stage}");
    }
    Ok(())
}

pub fn evidence_add(
    file: &Path,
    target: &str,
    kind: Option<&str>,
    source: Option<&str>,
    note: Option<&str>,
) -> Result<()> {
    let root = root();
    ensure(&root)?;
    let target = safe_slug(target)?;
    let bytes = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let digest = hex::encode(Sha256::digest(&bytes));
    let dir = root.join("evidence").join(&target);
    std::fs::create_dir_all(&dir)?;
    let base = file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("artifact.bin");
    let mut name = format!("{}-{base}", now_secs());
    let mut dest = dir.join(&name);
    let mut n = 1u32;
    while dest.exists() {
        name = format!("{}-{n}-{base}", now_secs());
        dest = dir.join(&name);
        n += 1;
    }
    std::fs::copy(file, &dest).with_context(|| format!("copying to {}", dest.display()))?;
    let rel = dest.strip_prefix(&root).unwrap_or(&dest).to_string_lossy().to_string();
    let id = format!("{}-{}", now_secs(), &digest[..8]);
    let entry = json!({
        "id": id,
        "time": now_secs(),
        "time_iso": now_iso(),
        "target": target,
        "kind": kind.unwrap_or("artifact"),
        "source": source,
        "note": note,
        "path": rel,
        "bytes": bytes.len(),
        "sha256": digest,
    });
    let mut fh = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join("evidence/index.jsonl"))?;
    use std::io::Write;
    writeln!(fh, "{}", serde_json::to_string(&entry)?)?;
    println!("indexed {} {} {}", entry["id"].as_str().unwrap_or(""), digest, rel);
    Ok(())
}

pub fn evidence_list(target: Option<&str>, limit: usize) -> Result<()> {
    let root = root();
    let path = root.join("evidence/index.jsonl");
    if !path.is_file() {
        println!("no evidence indexed");
        return Ok(());
    }
    let target = match target {
        Some(t) => Some(safe_slug(t)?),
        None => None,
    };
    let text = std::fs::read_to_string(path)?;
    let mut rows: Vec<Value> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|row| {
            target.as_deref().is_none_or(|want| {
                row.get("target").and_then(Value::as_str) == Some(want)
            })
        })
        .collect();
    if rows.len() > limit {
        rows = rows.split_off(rows.len() - limit);
    }
    for row in rows {
        println!(
            "{}  {:<16} {:<12} {}  {}",
            row.get("id").and_then(Value::as_str).unwrap_or("-"),
            row.get("target").and_then(Value::as_str).unwrap_or("-"),
            row.get("kind").and_then(Value::as_str).unwrap_or("-"),
            row.get("path").and_then(Value::as_str).unwrap_or("-"),
            row.get("sha256").and_then(Value::as_str).unwrap_or("-")
        );
    }
    Ok(())
}

fn worker_values(root: &Path) -> Result<Vec<Value>> {
    let dir = root.join("workers");
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    paths.sort();
    Ok(paths
        .into_iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .filter_map(|s| serde_json::from_str::<Value>(&s).ok())
        .collect())
}

fn worker_path(root: &Path, name: &str) -> Result<PathBuf> {
    let name = safe_slug(name)?;
    Ok(root.join("workers").join(format!("{name}.json")))
}

pub fn worker_start(name: &str, target: &str, max_active: usize, force: bool) -> Result<()> {
    let root = root();
    ensure(&root)?;
    let name = safe_slug(name)?;
    let target = safe_slug(target)?;
    let workers = worker_values(&root)?;
    let active: Vec<&Value> = workers
        .iter()
        .filter(|w| w.get("status").and_then(Value::as_str) == Some("running"))
        .collect();
    let limit = if max_active == 0 { MAX_ACTIVE } else { max_active };
    if !force && active.len() >= limit {
        bail!("active worker cap reached ({limit}); stop or prune before starting {name}");
    }
    if !force {
        for w in &active {
            if w.get("target").and_then(Value::as_str) == Some(target.as_str())
                && w.get("name").and_then(Value::as_str) != Some(name.as_str())
            {
                bail!("target `{target}` already has running worker `{}`", w.get("name").and_then(Value::as_str).unwrap_or("-"));
            }
        }
    }
    let value = json!({
        "name": name,
        "target": target,
        "status": "running",
        "started_at": now_secs(),
        "updated_at": now_secs(),
        "reason": null,
    });
    std::fs::write(worker_path(&root, &name)?, serde_json::to_string_pretty(&value)?)?;
    println!("worker {name} running target={target}");
    Ok(())
}

pub fn worker_stop(name: &str, status: &str, reason: Option<&str>) -> Result<()> {
    let root = root();
    let path = worker_path(&root, name)?;
    if !path.is_file() {
        bail!("no worker registered as `{name}`");
    }
    let mut value: Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
    let obj = value
        .as_object_mut()
        .context("worker record is not an object")?;
    obj.insert("status".to_string(), json!(status));
    obj.insert("updated_at".to_string(), json!(now_secs()));
    obj.insert("reason".to_string(), json!(reason));
    std::fs::write(&path, serde_json::to_string_pretty(&value)?)?;
    println!("worker {name} {status}");
    Ok(())
}

pub fn worker_list() -> Result<()> {
    let root = root();
    let workers = worker_values(&root)?;
    if workers.is_empty() {
        println!("no workers registered");
        return Ok(());
    }
    for w in workers {
        println!(
            "{:<24} {:<20} {:<8} {}",
            w.get("name").and_then(Value::as_str).unwrap_or("-"),
            w.get("target").and_then(Value::as_str).unwrap_or("-"),
            w.get("status").and_then(Value::as_str).unwrap_or("-"),
            w.get("reason").and_then(Value::as_str).unwrap_or("")
        );
    }
    Ok(())
}

pub fn worker_prune(stale_secs: Option<u64>) -> Result<()> {
    let root = root();
    let dir = root.join("workers");
    if !dir.is_dir() {
        println!("removed 0 workers");
        return Ok(());
    }
    let now = now_secs();
    let mut removed = 0usize;
    for entry in std::fs::read_dir(&dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let value: Value = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({}));
        let status = value.get("status").and_then(Value::as_str).unwrap_or("");
        let updated = value.get("updated_at").and_then(Value::as_u64).unwrap_or(0);
        let stale = stale_secs.is_some_and(|secs| now.saturating_sub(updated) > secs);
        if status != "running" || stale {
            std::fs::remove_file(&path)?;
            removed += 1;
        }
    }
    println!("removed {removed} workers");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn recursive_merge_is_idempotent_and_keeps_untouched_fields(
            base in prop::collection::vec(
                ("[a-z]{1,6}", prop_oneof![Just(Value::String("v".into())), Just(Value::Bool(true)), Just(json!(7))]),
                0..6
            ),
            patch in prop::collection::vec(
                ("[a-z]{1,6}", prop_oneof![Just(Value::String("p".into())), Just(Value::Null), Just(json!([1, 2]))]),
                0..6
            ),
            note in "[a-z0-9 ]{0,20}",
        ) {
            let mut base_map = Map::new();
            for (k, v) in base {
                base_map.insert(k, v);
            }
            base_map.insert("nested".into(), json!({"keep": "yes", "note": note}));
            let mut patch_map = Map::new();
            for (k, v) in patch {
                patch_map.insert(k, v);
            }
            patch_map.insert("nested".into(), json!({"note": "new"}));
            let original_keys: Vec<String> = base_map.keys().cloned().collect();
            merge(&mut base_map, &patch_map);
            let once = Value::Object(base_map.clone());
            for key in original_keys {
                prop_assert!(base_map.contains_key(&key));
            }
            prop_assert_eq!(&base_map["nested"]["keep"], &json!("yes"));
            prop_assert_eq!(&base_map["nested"]["note"], &json!("new"));
            merge(&mut base_map, &patch_map);
            prop_assert_eq!(Value::Object(base_map), once);
        }

        #[test]
        fn safe_slug_is_canonical_or_rejected(raw in ".{0,120}") {
            match safe_slug(&raw) {
                Ok(slug) => {
                    prop_assert!(!slug.is_empty() && slug.len() <= 64);
                    prop_assert!(slug.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')));
                    prop_assert_eq!(slug.clone(), raw.trim().to_ascii_lowercase());
                    prop_assert_eq!(safe_slug(&slug).unwrap(), slug.clone());
                }
                Err(_) => {
                    let slug = raw.trim().to_ascii_lowercase();
                    prop_assert!(
                        slug.is_empty()
                            || slug.len() > 64
                            || slug.chars().any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
                    );
                }
            }
        }
    }

    #[test]
    fn workspace_flow() {
        let root = std::env::temp_dir().join(format!("lantern-workspace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::env::set_var("LANTERN_WORKSPACE", &root);
        ensure(&root).unwrap();
        target_set("acme", Some(r#"{"platform":"Acme","rails":["usdtbsc"]}"#), None).unwrap();
        target_set("acme", Some(r#"{"stage":"drain","rails":["usdtbsc","bnb"]}"#), None).unwrap();
        let value: Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("targets/acme.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(value["platform"], "Acme");
        assert_eq!(value["rails"][1], "bnb");
        let raw = root.join("raw.txt");
        std::fs::write(&raw, b"proof").unwrap();
        evidence_add(&raw, "acme", Some("log"), Some("local"), Some("test")).unwrap();
        let index = std::fs::read_to_string(root.join("evidence/index.jsonl")).unwrap();
        assert!(index.contains("acme"));
        assert!(index.contains("log"));
        for i in 0..5 {
            let name = format!("w{i}");
            worker_start(&name, &format!("t{i}"), 5, false).unwrap();
        }
        assert!(worker_start("w5", "t5", 5, false).is_err());
        worker_stop("w0", "failed", Some("insufficient credits")).unwrap();
        worker_start("w5", "t5", 5, false).unwrap();
        worker_prune(None).unwrap();
        assert!(!root.join("workers/w0.json").exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
