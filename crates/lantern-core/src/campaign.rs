use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CampaignManifest {
    pub id: String,
    pub root: String,
    pub created_at: String,
    pub updated_at: String,
    pub targets: Vec<String>,
    pub flows: Vec<String>,
    pub notes: Vec<String>,
}

pub fn safe_campaign_id(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 64 {
            break;
        }
    }
    let out = out.trim_matches('-').to_string();
    if out.is_empty() {
        "default".to_string()
    } else {
        out
    }
}

pub fn campaign_root(base_workspace: &Path, id: &str) -> PathBuf {
    if let Some(root) = std::env::var_os("LANTERN_CAMPAIGN_ROOT") {
        if !root.is_empty() {
            return PathBuf::from(root);
        }
    }
    let id = safe_campaign_id(id);
    if id == "default" {
        base_workspace.to_path_buf()
    } else {
        base_workspace.join("campaigns").join(id)
    }
}

pub fn manifest_path(root: &Path) -> PathBuf {
    root.join("campaign.json")
}

pub fn ensure_manifest(root: &Path, id: &str) -> std::io::Result<CampaignManifest> {
    for dir in ["targets", "evidence", "reports", "artifacts", "workers"] {
        fs::create_dir_all(root.join(dir))?;
    }
    let path = manifest_path(root);
    let now = crate::timeutil::rfc3339_now();
    let mut manifest = if path.exists() {
        fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<CampaignManifest>(&t).ok())
            .unwrap_or_else(|| CampaignManifest {
                id: safe_campaign_id(id),
                root: root.display().to_string(),
                created_at: now.clone(),
                updated_at: now.clone(),
                targets: Vec::new(),
                flows: Vec::new(),
                notes: Vec::new(),
            })
    } else {
        CampaignManifest {
            id: safe_campaign_id(id),
            root: root.display().to_string(),
            created_at: now.clone(),
            updated_at: now.clone(),
            targets: Vec::new(),
            flows: Vec::new(),
            notes: Vec::new(),
        }
    };
    manifest.root = root.display().to_string();
    manifest.updated_at = now;
    if !manifest.targets.contains(&"target".to_string()) {
        let _ = &manifest.targets;
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    fs::write(&tmp, serde_json::to_string_pretty(&manifest).unwrap_or_default())?;
    fs::rename(tmp, &path)?;
    Ok(manifest)
}

pub fn load_manifest(root: &Path) -> CampaignManifest {
    let id = root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("default");
    ensure_manifest(root, id).unwrap_or_else(|_| CampaignManifest {
        id: safe_campaign_id(id),
        root: root.display().to_string(),
        created_at: crate::timeutil::rfc3339_now(),
        updated_at: crate::timeutil::rfc3339_now(),
        targets: Vec::new(),
        flows: Vec::new(),
        notes: Vec::new(),
    })
}

pub fn note_target(root: &Path, target: &str) -> std::io::Result<CampaignManifest> {
    let mut manifest = load_manifest(root);
    if !manifest.targets.iter().any(|t| t == target) {
        manifest.targets.push(target.to_string());
    }
    manifest.updated_at = crate::timeutil::rfc3339_now();
    let path = manifest_path(root);
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    fs::write(&tmp, serde_json::to_string_pretty(&manifest).unwrap_or_default())?;
    fs::rename(tmp, &path)?;
    Ok(manifest)
}

pub fn reset_campaign(root: &Path, id: &str) -> std::io::Result<CampaignManifest> {
    for dir in ["targets", "evidence", "reports", "artifacts", "workers"] {
        let path = root.join(dir);
        if path.exists() {
            fs::remove_dir_all(&path)?;
        }
        fs::create_dir_all(&path)?;
    }
    let path = manifest_path(root);
    if path.exists() {
        fs::remove_file(path)?;
    }
    ensure_manifest(root, id)
}

pub fn manifest_json(root: &Path) -> Value {
    serde_json::to_value(load_manifest(root)).unwrap_or_else(|_| json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_tracks_targets_and_reset_clears_old_artifacts() {
        let root = std::env::temp_dir().join(format!(
            "lantern-campaign-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("t").replace("::", "_")
        ));
        let _ = fs::remove_dir_all(&root);
        ensure_manifest(&root, "tz-brokers").unwrap();
        note_target(&root, "solomon.co.tz").unwrap();
        fs::write(root.join("targets/solomon-co-tz.json"), "{}").unwrap();
        let manifest = load_manifest(&root);
        assert_eq!(manifest.id, "tz-brokers");
        assert_eq!(manifest.targets, vec!["solomon.co.tz".to_string()]);
        assert!(manifest_path(&root).exists());
        reset_campaign(&root, "tz-brokers").unwrap();
        assert!(!root.join("targets/solomon-co-tz.json").exists());
        assert!(root.join("campaign.json").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn campaign_root_isolates_named_campaigns() {
        let base = Path::new("/tmp/ws");
        assert_eq!(campaign_root(base, "default"), base);
        assert_eq!(campaign_root(base, "TZ Brokers 2027"), base.join("campaigns/tz-brokers-2027"));
    }
}
