

use crate::device::DeviceProfile;
use crate::error::{CoreError, Result};
use crate::providers;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct LlmConfig {

    pub provider: String,
    
    pub base_url: String,
    pub model: String,
    pub api_key: String,
    pub timeout_secs: u64,
    pub max_output_tokens: u32,
    pub temperature: f32,

    pub effort: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmbedMode {
    
    Ollama,
    
    Disabled,
}

#[derive(Debug, Clone)]
pub struct EmbedConfig {
    pub mode: EmbedMode,
    pub url: String,
    pub model: String,
    pub dims: usize,
}

impl EmbedConfig {
    pub fn enabled(&self) -> bool {
        self.mode == EmbedMode::Ollama
    }
}

#[derive(Debug, Clone)]
pub struct Paths {
    pub root: PathBuf,

    published_reports: Option<PathBuf>,
}

fn source_checkout() -> Option<PathBuf> {
    if let Some(repo) = std::env::current_dir()
        .ok()
        .and_then(|dir| checkout_ancestor(&dir))
    {
        return Some(repo);
    }
    let home = std::env::var_os("HOME")?;
    let repo = PathBuf::from(home).join("lantern");
    looks_like_checkout(&repo).then_some(repo)
}

fn looks_like_checkout(dir: &Path) -> bool {
    dir.join("Cargo.toml").is_file() && dir.join("crates/lantern-cli/Cargo.toml").is_file()
}

fn checkout_ancestor(start: &Path) -> Option<PathBuf> {
    let mut dir = Some(start);
    while let Some(current) = dir {
        if looks_like_checkout(current) {
            return Some(current.to_path_buf());
        }
        dir = current.parent();
    }
    None
}

impl Paths {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            published_reports: None,
        }
    }

    pub fn set_published_reports(&mut self, dir: PathBuf) {
        self.published_reports = Some(dir);
    }
    pub fn db(&self) -> PathBuf {
        self.root.join("lantern.db")
    }
    pub fn logs(&self) -> PathBuf {
        self.root.join("logs")
    }
    pub fn artifacts(&self) -> PathBuf {
        self.root.join("artifacts")
    }
    pub fn flows(&self) -> PathBuf {
        self.root.join("flows")
    }
    pub fn reports(&self) -> PathBuf {
        self.root.join("reports")
    }

    pub fn reports_public(&self) -> PathBuf {
        if let Some(dir) = &self.published_reports {
            return dir.clone();
        }
        if let Some(dir) = std::env::var_os("LANTERN_REPORTS_DIR") {
            if !dir.is_empty() {
                return PathBuf::from(dir);
            }
        }
        if let Some(repo) = source_checkout() {
            return repo.join("reports");
        }
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| self.root.clone())
            .join("lantern-reports")
    }

    pub fn report_path(&self, target: &str, created_at: i64, flow_id: &str) -> PathBuf {
        let folder = report_folder(target);
        let stamp = crate::timeutil::filename_stamp(created_at);
        let suffix: String = flow_id
            .chars()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        self.reports_public()
            .join(folder)
            .join(format!("{stamp}_{suffix}.md"))
    }
    pub fn traces(&self) -> PathBuf {
        self.root.join("traces")
    }

    pub fn ensure(&self) -> Result<()> {
        for d in [
            self.root.clone(),
            self.logs(),
            self.artifacts(),
            self.flows(),
            self.reports(),
            self.traces(),
        ] {
            std::fs::create_dir_all(&d).map_err(|e| CoreError::io(d.display().to_string(), e))?;
        }
        Ok(())
    }
}

fn report_folder(target: &str) -> String {
    let trimmed = target.trim();
    let host = if trimmed.contains("://") {
        crate::scope::authority(trimmed)
    } else {
        trimmed.split('?').next().unwrap_or(trimmed).to_string()
    };
    let mut out = String::with_capacity(host.len());
    for c in host.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches(|c| c == '-' || c == '.').to_string();
    if out.is_empty() {
        "target".to_string()
    } else {
        out.chars().take(64).collect()
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub paths: Paths,

    pub tools_dir: PathBuf,
    
    pub nuclei_templates: PathBuf,
    
    pub data_cap_bytes: u64,
    
    pub log_cap_bytes: u64,

    pub floor_percent: u8,
    
    pub concurrency: usize,
    
    pub task_timeout_secs: u64,
    
    pub max_output_bytes: u64,
    
    pub child_as_bytes: u64,
    
    pub child_cpu_secs: u64,
    
    pub restricted_path: String,

    pub python_user_site: String,
    
    pub allowlist: Vec<String>,
    
    pub offensive: bool,
    pub artifact_retention_days: u64,
    pub log_retention_days: u64,
    pub trace_retention_days: u64,
    
    pub vacuum_free_percent: u8,
    
    pub offline: bool,
    
    pub token_budget: usize,
    
    pub summarize_at: usize,
    
    pub keep_recent_tokens: usize,
    
    pub ram_per_task_bytes: u64,

    pub user_agent: String,
    pub llm: LlmConfig,
    pub embed: EmbedConfig,

    pub memory_consolidate: bool,
    
    pub memory_min_priority: i64,
}

fn env_str(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty())
}

fn env_u64(key: &str, default: u64) -> u64 {
    env_str(key)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
}

fn env_usize(key: &str, default: usize) -> usize {
    env_str(key)
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(default)
}

fn env_bool(key: &str, default: bool) -> bool {
    match env_str(key) {
        Some(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        None => default,
    }
}

fn default_data_root() -> PathBuf {
    if let Some(p) = env_str("LANTERN_DATA_ROOT") {
        return PathBuf::from(p);
    }
    if let Some(xdg) = env_str("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("lantern");
    }
    let home = env_str("HOME").unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".local/share/lantern")
}

fn default_tools_dir() -> PathBuf {
    if let Some(p) = env_str("LANTERN_TOOLS_DIR") {
        return PathBuf::from(p);
    }
    if let Some(xdg) = env_str("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("lantern-tools");
    }
    let home = env_str("HOME").unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".local/share/lantern-tools")
}

fn default_child_mem_bytes(profile: &DeviceProfile) -> u64 {
    (profile.mem.total_bytes / 16).clamp(256 * 1024 * 1024, 2048 * 1024 * 1024)
}

fn default_allowlist() -> Vec<String> {
    [
        "nmap",
        "sqlmap",
        "nikto",
        "hydra",
        "tcpdump",
        "nuclei",
        "msfconsole",
        "john",
        "bwrap",
        "testssl.sh",
        "gobuster",
        "amass",
        "GetUserSPNs.py",
        "GetNPUsers.py",
        "crackmapexec",
        "bloodhound-python",
        "kube-hunter",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

impl Config {
    
    pub fn load() -> Result<Self> {
        let root = default_data_root();
        let paths = Paths::new(root);
        let tools_dir = default_tools_dir();
        let nuclei_templates = env_str("LANTERN_NUCLEI_TEMPLATES")
            .map(PathBuf::from)
            .unwrap_or_else(|| tools_dir.join("share").join("nuclei-templates"));

        let mut default_restricted_path = format!(
            "/usr/local/bin:/usr/bin:/bin:{}:{}",
            tools_dir.join("john").display(),
            tools_dir.join("bin").display()
        );
        if let Some(home) = env_str("HOME") {
            default_restricted_path.push(':');
            default_restricted_path.push_str(&format!("{home}/.local/bin"));
        }

        let python_user_site = env_str("HOME")
            .map(|home| {
                let base = std::path::PathBuf::from(home).join(".local/lib");
                let mut found = String::new();
                if let Ok(rd) = std::fs::read_dir(&base) {
                    let mut dirs: Vec<_> = rd
                        .filter_map(|e| e.ok())
                        .map(|e| e.path())
                        .filter(|p| {
                            p.file_name()
                                .and_then(|n| n.to_str())
                                .map(|n| n.starts_with("python3"))
                                .unwrap_or(false)
                        })
                        .collect();
                    dirs.sort();
                    if let Some(site) = dirs
                        .pop()
                        .map(|p| p.join("site-packages"))
                        .filter(|p| p.is_dir())
                    {
                        found = site.display().to_string();
                    }
                }
                found
            })
            .unwrap_or_default();

        let ram_per_task_bytes = env_u64("LANTERN_TASK_RAM_MB", 192) * 1024 * 1024;
        let profile = DeviceProfile::detect(&paths.root);
        let concurrency = match env_str("LANTERN_CONCURRENCY") {
            Some(v) => v.parse::<usize>().unwrap_or(3).clamp(1, 8),
            None => profile
                .recommended_concurrency(ram_per_task_bytes)
                .clamp(1, 8),
        };
        let child_as_bytes = match env_str("LANTERN_CHILD_MEM_MB") {
            Some(v) => v.parse::<u64>().unwrap_or(512) * 1024 * 1024,
            None => default_child_mem_bytes(&profile),
        };

        let llm_provider = env_str("LANTERN_LLM_PROVIDER")
            .unwrap_or_else(|| providers::DEFAULT_PROVIDER.to_string());
        let preset = providers::by_id(&llm_provider);
        let llm_base = env_str("LANTERN_LLM_BASE_URL")
            .unwrap_or_else(|| preset.map(|p| p.base_url.to_string()).unwrap_or_default());
        let llm_model = env_str("LANTERN_LLM_MODEL").unwrap_or_else(|| {
            preset
                .map(|p| p.default_model.to_string())
                .unwrap_or_default()
        });
        let llm_key = preset
            .and_then(|p| p.key_env)
            .and_then(env_str)
            .or_else(|| env_str("LANTERN_LLM_API_KEY"))
            .unwrap_or_default();

        let embed_url = env_str("OLLAMA_URL").unwrap_or_else(|| "http://127.0.0.1:11434".into());

        let embed = EmbedConfig {
            mode: if env_bool("LANTERN_EMBED", true) {
                EmbedMode::Ollama
            } else {
                EmbedMode::Disabled
            },
            url: embed_url,
            model: env_str("OLLAMA_EMBED_MODEL").unwrap_or_else(|| "nomic-embed-text".into()),
            dims: env_usize("LANTERN_EMBED_DIMS", 768),
        };

        let token_budget = env_usize("LANTERN_TOKEN_BUDGET", 6_000);

        Ok(Self {
            paths,
            tools_dir,
            nuclei_templates,
            data_cap_bytes: env_u64("LANTERN_DATA_CAP_MB", 1_280) * 1024 * 1024,
            log_cap_bytes: env_u64("LANTERN_LOG_CAP_MB", 200) * 1024 * 1024,
            floor_percent: env_u64("LANTERN_DISK_FLOOR_PERCENT", 0).min(50) as u8,
            concurrency,
            task_timeout_secs: env_u64("LANTERN_TASK_TIMEOUT_SECS", 120),
            max_output_bytes: env_u64("LANTERN_MAX_OUTPUT_BYTES", 2 * 1024 * 1024),
            child_as_bytes,
            child_cpu_secs: env_u64("LANTERN_CHILD_CPU_SECS", 60),
            restricted_path: env_str("LANTERN_PATH").unwrap_or(default_restricted_path),
            python_user_site,
            allowlist: env_str("LANTERN_ALLOWLIST")
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_else(default_allowlist),
            offensive: env_bool("LANTERN_OFFENSIVE", false),
            artifact_retention_days: env_u64("LANTERN_ARTIFACT_DAYS", 7),
            log_retention_days: env_u64("LANTERN_LOG_DAYS", 30),
            trace_retention_days: env_u64("LANTERN_TRACE_DAYS", 14),
            vacuum_free_percent: env_u64("LANTERN_VACUUM_FREE_PERCENT", 25).min(90) as u8,
            offline: env_bool("LANTERN_OFFLINE", false),
            token_budget,
            summarize_at: env_usize("LANTERN_SUMMARIZE_AT", token_budget.saturating_sub(1_500)),
            keep_recent_tokens: env_usize("LANTERN_KEEP_RECENT_TOKENS", 1_500),
            ram_per_task_bytes,
            user_agent: env_str("LANTERN_USER_AGENT")
                .unwrap_or_else(|| format!("lantern/{}", env!("CARGO_PKG_VERSION"))),
            llm: LlmConfig {
                provider: llm_provider,
                base_url: llm_base.trim_end_matches('/').to_string(),
                model: llm_model,
                api_key: llm_key,
                timeout_secs: env_u64("LANTERN_LLM_TIMEOUT_SECS", 90),
                max_output_tokens: env_u64("LANTERN_LLM_MAX_TOKENS", 2_000) as u32,
                temperature: env_str("LANTERN_LLM_TEMPERATURE")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0.2),
                effort: env_str("LANTERN_EFFORT"),
            },
            embed,
            memory_consolidate: env_bool("LANTERN_MEMORY_CONSOLIDATE", true),
            memory_min_priority: env_u64("LANTERN_MEMORY_MIN_PRIORITY", 60).min(100) as i64,
        })
    }

    pub fn has_llm_key(&self) -> bool {
        !self.llm.api_key.is_empty()
    }

    pub fn provider_needs_key(&self) -> bool {
        providers::by_id(&self.llm.provider)
            .map(|p| p.key_env.is_some())
            .unwrap_or(true)
    }

    pub fn degraded(&self) -> bool {
        !self.has_llm_key() && !self.offline && self.provider_needs_key()
    }

    pub fn init_dirs(&self) -> Result<&Path> {
        self.paths.ensure()?;
        Ok(&self.paths.root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_with_device_defaults() {
        let c = Config::load().unwrap();
        assert_eq!(c.floor_percent, 0);
        assert_eq!(c.data_cap_bytes, 1280 * 1024 * 1024);
        assert_eq!(c.log_cap_bytes, 200 * 1024 * 1024);
        assert!((1..=8).contains(&c.concurrency));
        assert!(c.allowlist.contains(&"nmap".to_string()));
        assert!(c.token_budget >= 2_000);
        assert!(c.paths.root.ends_with("lantern"));
    }

    #[test]
    fn user_agent_is_self_identifying_by_default_and_overridable() {
        std::env::remove_var("LANTERN_USER_AGENT");
        let c = Config::load().unwrap();
        assert!(c.user_agent.starts_with("lantern/"), "{}", c.user_agent);

        std::env::set_var(
            "LANTERN_USER_AGENT",
            "Mozilla/5.0 (compatible; engagement-123)",
        );
        let c = Config::load().unwrap();
        std::env::remove_var("LANTERN_USER_AGENT");
        assert_eq!(c.user_agent, "Mozilla/5.0 (compatible; engagement-123)");
    }

    #[test]
    fn allowlist_parsing() {
        
        let a = default_allowlist();
        assert_eq!(
            a,
            vec![
                "nmap",
                "sqlmap",
                "nikto",
                "hydra",
                "tcpdump",
                "nuclei",
                "msfconsole",
                "john",
                "bwrap",
                "testssl.sh",
                "gobuster",
                "amass",
                "GetUserSPNs.py",
                "GetNPUsers.py",
                "crackmapexec",
                "bloodhound-python",
                "kube-hunter"
            ]
        );
        assert!(a.iter().all(|b| !b.contains('/') && !b.contains(' ')));
    }

    #[test]
    fn published_reports_are_visible_and_named_for_the_target() {
        let mut p = Paths::new(PathBuf::from("/tmp/data-root"));
        p.set_published_reports(PathBuf::from("/tmp/lantern-reports"));
        let path = p.report_path("https://nida.go.tz/", 1_700_000_000, "flw_abcdef");
        assert_eq!(
            path.parent().unwrap(),
            PathBuf::from("/tmp/lantern-reports/nida.go.tz")
        );
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        assert!(name.starts_with("2023-11-14_"), "{name}");
        assert!(name.ends_with("_cdef.md"), "{name}");

        let cidr = p.report_path("10.0.0.0/8", 1_700_000_000, "flw_abcdef");
        assert!(cidr.to_string_lossy().contains("/10.0.0.0-8/"));
    }

    #[test]
    fn report_folders_keep_cidr_prefixes_and_ports() {
        assert_eq!(report_folder("10.0.0.0/8"), "10.0.0.0-8");
        assert_eq!(report_folder("https://Example.com:8443/x"), "example.com-8443");
        assert_eq!(report_folder("::1"), "1");
    }

    #[test]
    fn checkout_ancestor_finds_the_workspace_and_ignores_a_plain_directory() {
        let root = std::env::temp_dir().join(format!(
            "lantern-checkout-{}-{}",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("t")
                .replace("::", "_")
        ));
        let repo = root.join("repo");
        let nested = repo.join("crates/lantern-cli/src");
        std::fs::create_dir_all(&nested).unwrap();
        assert_eq!(checkout_ancestor(&nested), None);
        std::fs::write(repo.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::create_dir_all(repo.join("crates/lantern-cli")).unwrap();
        std::fs::write(
            repo.join("crates/lantern-cli/Cargo.toml"),
            "[package]\nname = \"lantern-cli\"\n",
        )
        .unwrap();
        assert_eq!(checkout_ancestor(&nested).as_deref(), Some(repo.as_path()));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn tools_dir_and_templates_are_outside_the_data_root() {
        let c = Config::load().unwrap();
        assert!(!c.tools_dir.starts_with(&c.paths.root));
        assert!(!c.nuclei_templates.starts_with(&c.paths.root));
        assert!(c.nuclei_templates.ends_with("nuclei-templates"));
        
        assert!(c
            .restricted_path
            .contains(&c.tools_dir.display().to_string()));
    }

    #[test]
    fn child_mem_default_scales_with_ram_and_is_bounded() {
        let small = DeviceProfile {
            mem: crate::device::MemInfo {
                total_bytes: 1 * 1024 * 1024 * 1024,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            default_child_mem_bytes(&small),
            256 * 1024 * 1024,
            "floored, not an eighth of 1 GiB"
        );

        let eight_gib = DeviceProfile {
            mem: crate::device::MemInfo {
                total_bytes: 8 * 1024 * 1024 * 1024,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            default_child_mem_bytes(&eight_gib),
            512 * 1024 * 1024,
            "matches the value this used to be hardcoded to on the reference 8 GiB device"
        );

        let huge = DeviceProfile {
            mem: crate::device::MemInfo {
                total_bytes: 256 * 1024 * 1024 * 1024,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            default_child_mem_bytes(&huge),
            2048 * 1024 * 1024,
            "capped, not a 16 GiB child limit"
        );
    }

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn env_vars_still_override_device_derived_defaults() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("LANTERN_CONCURRENCY", "7");
        std::env::set_var("LANTERN_CHILD_MEM_MB", "321");
        let c = Config::load().unwrap();
        std::env::remove_var("LANTERN_CONCURRENCY");
        std::env::remove_var("LANTERN_CHILD_MEM_MB");
        assert_eq!(c.concurrency, 7);
        assert_eq!(c.child_as_bytes, 321 * 1024 * 1024);
    }

    #[test]
    fn concurrency_and_child_mem_are_sane_without_any_env_override() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("LANTERN_CONCURRENCY");
        std::env::remove_var("LANTERN_CHILD_MEM_MB");
        let c = Config::load().unwrap();
        assert!((1..=8).contains(&c.concurrency), "got {}", c.concurrency);
        assert!(
            (256 * 1024 * 1024..=2048 * 1024 * 1024).contains(&c.child_as_bytes),
            "got {}",
            c.child_as_bytes
        );
    }

    #[test]
    fn paths_layout() {
        let p = Paths::new(PathBuf::from("/tmp/x"));
        assert!(p.db().ends_with("lantern.db"));
        assert!(p.artifacts().ends_with("artifacts"));
        assert!(p.reports().ends_with("reports"));
    }
}
