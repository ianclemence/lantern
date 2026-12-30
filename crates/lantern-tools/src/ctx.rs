

use anyhow::{bail, Context};
use lantern_core::budget::Budget;
use lantern_core::config::Config;
use lantern_core::error::CoreError;
use lantern_core::scope::Scope;
use lantern_core::storage::models::CommandRow;
use lantern_core::storage::Db;
use lantern_core::timeutil;
use lantern_llm::embed::{embedder_from, Embedder};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub struct ToolCtx {
    pub config: Arc<Config>,
    pub db: Arc<Db>,
    pub budget: Arc<Budget>,
    pub scope: Arc<Scope>,
    pub flow_id: Option<String>,
    pub workdir: PathBuf,
    pub offensive: bool,
    
    pub interactive: bool,

    pub plan: Arc<std::sync::Mutex<Vec<String>>>,

    pub tool_calls: Arc<std::sync::atomic::AtomicUsize>,
    pub http: reqwest::Client,

    pub http_no_redirect: reqwest::Client,

    pub http_insecure: reqwest::Client,
    pub http_insecure_no_redirect: reqwest::Client,
    pub embedder: Arc<dyn Embedder>,

    pub resolved_ips: Arc<Mutex<HashSet<IpAddr>>>,

    pub canary: Arc<Mutex<Option<lantern_core::canary::Canary>>>,

    pub tool_cache: Arc<Mutex<std::collections::HashMap<String, crate::registry::ToolOutput>>>,
    pub cache_hits: std::sync::atomic::AtomicUsize,

    pub host_requests: Arc<Mutex<std::collections::HashMap<String, u32>>>,
    pub max_requests_per_host: std::sync::atomic::AtomicU32,

    pub total_requests: std::sync::atomic::AtomicU32,
    pub max_total_requests: std::sync::atomic::AtomicU32,

    pub installed_tools: Arc<Mutex<Vec<String>>>,

    pub provisioning: Arc<std::sync::atomic::AtomicBool>,

    pub evasion: EvasionProfile,
    pub ua_cursor: std::sync::atomic::AtomicUsize,
    pub per_host_last_request:
        Arc<Mutex<std::collections::HashMap<String, std::time::Instant>>>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct EvasionProfile {
    pub user_agents: Vec<String>,
    pub rotate_ua: bool,
    pub delay_ms: (u64, u64),
    pub rate_per_host_per_sec: u32,
}

impl EvasionProfile {
    pub fn lantern_default(user_agent: &str) -> Self {
        Self {
            user_agents: vec![user_agent.to_string()],
            rotate_ua: false,
            delay_ms: (0, 0),
            rate_per_host_per_sec: 0,
        }
    }

    pub fn browser_like() -> Self {
        let mut user_agents = browser_user_agents();
        user_agents.push(lantern_declared_ua());
        Self {
            user_agents,
            rotate_ua: true,
            delay_ms: (250, 500),
            rate_per_host_per_sec: 0,
        }
    }

    fn pacing_interval(&self) -> std::time::Duration {
        let (base, jitter) = self.delay_ms;
        let picked = if jitter > 0 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos() as u64)
                .unwrap_or(0);
            nanos % (jitter + 1)
        } else {
            0
        };
        let delay = base.saturating_add(picked);
        let rate_floor = if self.rate_per_host_per_sec > 0 {
            1000 / u64::from(self.rate_per_host_per_sec)
        } else {
            0
        };
        std::time::Duration::from_millis(delay.max(rate_floor))
    }
}

fn lantern_declared_ua() -> String {
    format!("lantern/{}", env!("CARGO_PKG_VERSION"))
}

fn browser_user_agents() -> Vec<String> {
    vec![
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36".to_string(),
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36".to_string(),
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36".to_string(),
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0".to_string(),
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:134.0) Gecko/20100101 Firefox/134.0".to_string(),
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15".to_string(),
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0".to_string(),
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1".to_string(),
    ]
}

fn evasion_from_json(raw: Option<&str>, default_ua: &str) -> EvasionProfile {
    let Some(raw) = raw else {
        return EvasionProfile::lantern_default(default_ua);
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        tracing::warn!("LANTERN_EVASION is not valid json; using the default evasion profile");
        return EvasionProfile::lantern_default(default_ua);
    };
    let mut profile = EvasionProfile::lantern_default(default_ua);
    match value.get("ua_pool").and_then(|v| v.as_str()) {
        Some("browser") => {
            profile.user_agents = browser_user_agents();
            profile.rotate_ua = true;
        }
        Some("custom") => {
            let pool: Vec<String> = value
                .get("user_agents")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|u| u.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            if pool.is_empty() {
                tracing::warn!("LANTERN_EVASION ua_pool=custom without user_agents; keeping the lantern pool");
            } else {
                profile.user_agents = pool;
                profile.rotate_ua = true;
            }
        }
        Some(other) => {
            tracing::warn!("unknown LANTERN_EVASION ua_pool {other}; keeping the lantern pool")
        }
        None => {}
    }
    if let Some(n) = value.get("delay_ms").and_then(|v| v.as_u64()) {
        profile.delay_ms.0 = n;
    }
    if let Some(n) = value.get("jitter_ms").and_then(|v| v.as_u64()) {
        profile.delay_ms.1 = n;
    }
    if let Some(n) = value.get("rate_per_host_per_sec").and_then(|v| v.as_u64()) {
        profile.rate_per_host_per_sec = u32::try_from(n).unwrap_or(u32::MAX);
    }
    if let Some(b) = value.get("rotate_ua").and_then(|v| v.as_bool()) {
        profile.rotate_ua = b;
    }
    profile
}

fn evasion_from_env(default_ua: &str) -> EvasionProfile {
    evasion_from_json(std::env::var("LANTERN_EVASION").ok().as_deref(), default_ua)
}

fn target_ip(target: &str) -> Option<IpAddr> {
    let t = target.trim();
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Some(ip);
    }
    let after = t.split("://").nth(1).unwrap_or(t);
    let host = after.split('/').next().unwrap_or(after);
    let host = host.rsplit('@').next().unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some((addr, port)) = host.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) {
            return addr.parse::<IpAddr>().ok();
        }
    }
    None
}

pub struct HttpSend {
    pub response: reqwest::Response,
    pub tls_verified: bool,
    pub tls_error: Option<String>,
}

pub fn is_tls_error(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    t.contains("certificate")
        || t.contains("tls")
        || t.contains("handshake")
        || t.contains("unknown issuer")
        || t.contains("self-signed")
}

impl ToolCtx {
    pub fn new(
        config: Arc<Config>,
        db: Arc<Db>,
        budget: Arc<Budget>,
        scope: Arc<Scope>,
        flow_id: Option<String>,
        offensive: bool,
    ) -> anyhow::Result<Self> {
        let root = config.paths.flows();
        let workdir = match &flow_id {
            Some(id) => root.join(sanitize(id)),
            None => root.join("_adhoc"),
        };
        std::fs::create_dir_all(&workdir)
            .with_context(|| format!("creating workdir {}", workdir.display()))?;

        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .connect_timeout(std::time::Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::limited(5))
            .user_agent(config.user_agent.clone())
            .build()
            .context("building http client")?;
        let http_no_redirect = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .connect_timeout(std::time::Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(config.user_agent.clone())
            .build()
            .context("building non-following http client")?;
        let insecure = || {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .connect_timeout(std::time::Duration::from_secs(8))
                .danger_accept_invalid_certs(true)
                .user_agent(config.user_agent.clone())
        };
        let http_insecure = insecure()
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()
            .context("building diagnostic http client")?;
        let http_insecure_no_redirect = insecure()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building diagnostic non-following http client")?;

        let embedder = embedder_from(&config.embed);
        let evasion = evasion_from_env(&config.user_agent);

        Ok(Self {
            config,
            db,
            budget,
            scope,
            flow_id,
            workdir,
            offensive,
            interactive: false,
            plan: Arc::new(std::sync::Mutex::new(Vec::new())),
            tool_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            http,
            http_no_redirect,
            http_insecure,
            http_insecure_no_redirect,
            embedder,
            resolved_ips: Arc::new(Mutex::new(HashSet::new())),
            canary: Arc::new(Mutex::new(None)),
            tool_cache: Arc::new(Mutex::new(std::collections::HashMap::new())),
            cache_hits: std::sync::atomic::AtomicUsize::new(0),
            host_requests: Arc::new(Mutex::new(std::collections::HashMap::new())),
            max_requests_per_host: std::sync::atomic::AtomicU32::new(0),
            total_requests: std::sync::atomic::AtomicU32::new(0),
            max_total_requests: std::sync::atomic::AtomicU32::new(0),
            installed_tools: Arc::new(Mutex::new(Vec::new())),
            provisioning: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            evasion,
            ua_cursor: std::sync::atomic::AtomicUsize::new(0),
            per_host_last_request: Arc::new(Mutex::new(std::collections::HashMap::new())),
        })
    }

    pub fn with_evasion(mut self, evasion: EvasionProfile) -> Self {
        self.evasion = evasion;
        self
    }

    pub fn installed_tools(&self) -> Vec<String> {
        self.installed_tools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn note_installed(&self, binary: &str) {
        let mut list = self.installed_tools.lock().unwrap_or_else(|e| e.into_inner());
        if !list.iter().any(|b| b == binary) {
            list.push(binary.to_string());
        }
    }

    pub fn set_plan(&self, steps: Vec<String>) {
        *self.plan.lock().unwrap_or_else(|e| e.into_inner()) = steps;
    }

    pub fn plan_text(&self) -> String {
        crate::tools::plan::render_steps(&self.plan.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn note_tool_call(&self) {
        self.tool_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn tool_call_count(&self) -> usize {
        self.tool_calls.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn memory(&self) -> crate::memory::Memory {
        crate::memory::Memory::new(self.db.clone(), self.scope.render(), self.embedder.clone())
    }

    pub fn check_scope(&self, target: &str) -> anyhow::Result<()> {
        if self.scope.allows(target) {
            return Ok(());
        }
        if let Some(ip) = target_ip(target) {
            let known = self
                .resolved_ips
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&ip);
            if known {
                return Ok(());
            }
        }
        self.scope.require(target)?;
        Ok(())
    }

    pub fn note_resolved(&self, host: &str, ips: &[IpAddr]) {
        if !self.scope.allows(host) {
            return;
        }
        let mut known = self.resolved_ips.lock().unwrap_or_else(|e| e.into_inner());
        for ip in ips {
            known.insert(*ip);
        }
    }

    pub fn set_canary(&self, canary: lantern_core::canary::Canary) {
        *self.canary.lock().unwrap_or_else(|e| e.into_inner()) = Some(canary);
    }

    pub fn canary(&self) -> Option<lantern_core::canary::Canary> {
        self.canary
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn cache_get(&self, key: &str) -> Option<crate::registry::ToolOutput> {
        let hit = self
            .tool_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .cloned();
        if hit.is_some() {
            self.cache_hits
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        hit
    }

    pub fn cache_put(&self, key: String, out: crate::registry::ToolOutput) {
        self.tool_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, out);
    }

    pub fn cache_hit_count(&self) -> usize {
        self.cache_hits.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn set_request_budget(&self, max: u32) {
        self.max_requests_per_host
            .store(max, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn set_total_request_budget(&self, max: u32) {
        self.max_total_requests
            .store(max, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn note_network_op(&self) -> anyhow::Result<()> {
        let count = self
            .total_requests
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        let max = self
            .max_total_requests
            .load(std::sync::atomic::Ordering::Relaxed);
        if max > 0 && count > max {
            anyhow::bail!("flow-wide network budget exhausted ({max}); refusing operation {count}");
        }
        Ok(())
    }

    pub fn total_network_ops(&self) -> u32 {
        self.total_requests
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub async fn scoped_target(&self, raw: &str) -> anyhow::Result<(String, String)> {
        let host = raw.to_string();
        self.check_scope(&host)?;
        self.note_network_op()?;
        let mut resolved = String::new();
        if let Ok(ips) = crate::tools::dns::resolve_addresses(&host).await {
            self.note_resolved(&host, &ips);
            if let Some(ip) = ips.first() {
                resolved = ip.to_string();
            }
        }
        Ok((host, resolved))
    }

    pub fn note_host_request(&self, host: &str) -> anyhow::Result<()> {
        self.note_network_op()?;
        let max = self
            .max_requests_per_host
            .load(std::sync::atomic::Ordering::Relaxed);
        let mut counts = self.host_requests.lock().unwrap_or_else(|e| e.into_inner());
        let count = counts.entry(host.to_string()).or_insert(0);
        *count += 1;
        if max > 0 && *count > max {
            anyhow::bail!(
                "per-host request budget exhausted for {host} ({max}); refusing request {count}"
            );
        }
        Ok(())
    }

    pub fn canary_verdict(&self, body: Option<&str>) -> lantern_core::canary::CanaryVerdict {
        self.canary()
            .map(|c| c.verdict(body))
            .unwrap_or(lantern_core::canary::CanaryVerdict::NotConfigured)
    }

    async fn pace_host(&self, host: &str) {
        let interval = self.evasion.pacing_interval();
        if interval.is_zero() {
            self.per_host_last_request
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(host.to_string(), std::time::Instant::now());
            return;
        }
        let wait = {
            let last = self
                .per_host_last_request
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            last.get(host)
                .and_then(|t| interval.checked_sub(t.elapsed()))
        };
        if let Some(wait) = wait {
            tokio::time::sleep(wait).await;
        }
        self.per_host_last_request
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(host.to_string(), std::time::Instant::now());
    }

    pub async fn send_http(
        &self,
        mut request: reqwest::Request,
        follow: bool,
    ) -> anyhow::Result<HttpSend> {
        if let Some(host) = request.url().host_str() {
            self.note_host_request(host)?;
            self.pace_host(host).await;
        }
        if self.evasion.rotate_ua && !self.evasion.user_agents.is_empty() {
            let idx = self
                .ua_cursor
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                % self.evasion.user_agents.len();
            if let Some(ua) = self.evasion.user_agents.get(idx) {
                if let Ok(value) = reqwest::header::HeaderValue::from_str(ua) {
                    request
                        .headers_mut()
                        .insert(reqwest::header::USER_AGENT, value);
                }
            }
        }
        let clone = request.try_clone();
        let strict_client = if follow {
            &self.http
        } else {
            &self.http_no_redirect
        };
        match strict_client.execute(request).await {
            Ok(response) => Ok(HttpSend {
                response,
                tls_verified: true,
                tls_error: None,
            }),
            Err(err) => {
                let debug = format!("{err:?}");
                if !is_tls_error(&debug) {
                    return Err(anyhow::anyhow!("{err}"));
                }
                let Some(retry) = clone else {
                    return Err(anyhow::anyhow!("{err}"));
                };
                let insecure_client = if follow {
                    &self.http_insecure
                } else {
                    &self.http_insecure_no_redirect
                };
                let response = insecure_client.execute(retry).await.map_err(|e| {
                    anyhow::anyhow!("strict TLS failed ({err}); retry also failed: {e}")
                })?;
                Ok(HttpSend {
                    response,
                    tls_verified: false,
                    tls_error: Some(format!("{err:?}")),
                })
            }
        }
    }

    pub fn artifact_dir(&self) -> PathBuf {
        let dir = self
            .config
            .paths
            .artifacts()
            .join(self.flow_id.clone().unwrap_or_else(|| "_adhoc".to_string()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    #[allow(clippy::too_many_arguments)]
    pub fn capture_http(
        &self,
        source: &str,
        method: &str,
        url: &str,
        request_headers: serde_json::Value,
        request_body: &str,
        status: i64,
        response_headers: serde_json::Value,
        response_body: &str,
        content_type: &str,
        truncated: bool,
    ) -> anyhow::Result<Option<i64>> {
        let Some(flow_id) = self.flow_id.as_deref() else {
            return Ok(None);
        };
        use sha2::{Digest, Sha256};
        let bound = |text: &str| -> String {
            const MAX: usize = 64 * 1024;
            if text.len() <= MAX {
                return text.to_string();
            }
            let mut end = MAX;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            text[..end].to_string()
        };
        let req = lantern_core::canary::redact_secrets(&bound(request_body));
        let resp = lantern_core::canary::redact_secrets(&bound(response_body));
        let hash = |s: &str| hex::encode(Sha256::digest(s.as_bytes()));
        let row = lantern_core::storage::models::NewTraffic {
            node_id: None,
            source: source.to_string(),
            method: method.to_string(),
            url: url.to_string(),
            request_headers,
            request_body: req.clone(),
            status,
            response_headers,
            response_body: resp.clone(),
            content_type: content_type.to_string(),
            request_hash: hash(&req),
            response_hash: hash(&resp),
            request_bytes: request_body.len() as i64,
            response_bytes: response_body.len() as i64,
            truncated: truncated
                || request_body.len() > req.len()
                || response_body.len() > resp.len(),
        };
        let evidence = self.db.add_traffic(flow_id, &row)?;
        Ok(Some(evidence.id))
    }

    pub fn capture_protocol(
        &self,
        source: &str,
        url: &str,
        request: &str,
        response: &str,
    ) -> anyhow::Result<Option<i64>> {
        self.capture_http(
            source,
            "PROTO",
            url,
            serde_json::json!({}),
            request,
            0,
            serde_json::json!({}),
            response,
            "application/octet-stream",
            false,
        )
    }

    pub fn write_artifact(&self, name: &str, bytes: &[u8]) -> anyhow::Result<PathBuf> {
        if name.contains("..") || name.starts_with('/') || name.contains('\0') {
            bail!("illegal artifact name: {name}");
        }
        let dir = self.artifact_dir();
        let path = dir.join(name);

        let root = &self.config.paths.root;
        if !path.starts_with(root) {
            bail!("artifact path escapes data root: {}", path.display());
        }

        let reservation = self.budget.reserve(bytes.len() as u64)?;
        std::fs::write(&path, bytes).with_context(|| format!("writing {}", path.display()))?;
        reservation.commit(bytes.len() as u64);

        let expires = timeutil::now() + (self.config.artifact_retention_days as i64) * 86_400;
        let _ = self.db.add_artifact(
            self.flow_id.as_deref(),
            "tool-output",
            &path.display().to_string(),
            bytes.len() as u64,
            expires,
        );
        Ok(path)
    }

    pub fn record(&self, row: &CommandRow) {
        if let Err(e) = self.db.add_command(row) {
            tracing::warn!(error = %e, "failed to record command");
        }
    }

    pub fn event(&self, level: &str, kind: &str, message: &str, data: Option<serde_json::Value>) {
        let _ = self.db.add_event(
            self.flow_id.as_deref(),
            None,
            level,
            kind,
            message,
            data.as_ref(),
        );
    }

    pub fn reserve(&self, bytes: u64) -> Result<(), CoreError> {
        self.budget.can_write(bytes)
    }
}

fn sanitize(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn require_input_file(path: &Path) -> anyhow::Result<u64> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("input file {} does not exist", path.display()))?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if meta.len() > 64 * 1024 * 1024 {
        bail!("input file too large ({} bytes)", meta.len());
    }
    Ok(meta.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_core::budget::dir_size;

    fn ctx() -> ToolCtx {
        let root = crate::tools::test_root("tctx");
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(root);
        config.paths.ensure().unwrap();
        let db = Db::open(&config.paths.db()).unwrap();
        let budget = Budget::new(config.data_cap_bytes, 0);
        let scope = Scope::parse("10.0.0.0/8, example.com").unwrap();
        ToolCtx::new(
            Arc::new(config),
            Arc::new(db),
            Arc::new(budget),
            Arc::new(scope),
            Some("flw_test".into()),
            false,
        )
        .unwrap()
    }

    #[test]
    fn scope_is_enforced() {
        let c = ctx();
        assert!(c.check_scope("10.1.2.3").is_ok());
        assert!(c.check_scope("8.8.8.8").is_err());
        assert!(c.check_scope("example.com").is_ok());
        assert!(c.check_scope("evil.com").is_err());
    }

    #[tokio::test]
    async fn scoped_target_gates_scope_and_records_resolution() {
        let c = ctx();
        assert!(c.scoped_target("8.8.8.8").await.is_err());
        assert_eq!(c.total_network_ops(), 0);
        let (host, resolved) = c.scoped_target("10.1.2.3").await.unwrap();
        assert_eq!(host, "10.1.2.3");
        assert_eq!(resolved, "10.1.2.3");
        assert_eq!(c.total_network_ops(), 1);
        assert!(c.check_scope("10.1.2.3").is_ok());
    }

    #[test]
    fn resolved_ips_extend_scope_with_provenance() {
        let c = ctx();
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        assert!(c.check_scope("93.184.216.34").is_err());
        c.note_resolved("evil.com", &[ip]);
        assert!(
            c.check_scope("93.184.216.34").is_err(),
            "an out-of-scope hostname must not register its address"
        );
        c.note_resolved("example.com", &[ip]);
        assert!(c.check_scope("93.184.216.34").is_ok());
        assert!(c.check_scope("https://93.184.216.34/x").is_ok());
        assert!(
            c.check_scope("93.184.216.35").is_err(),
            "a different address is still out of scope"
        );
    }

    #[test]
    fn artifacts_stay_inside_data_root_and_count_against_budget() {
        let c = ctx();
        let p = c.write_artifact("out.txt", &[b'x'; 1024]).unwrap();
        assert!(p.starts_with(&c.config.paths.root));
        assert!(p.exists());
        assert!(c.budget.used_bytes() >= 1024);

        assert!(c.write_artifact("../escape.txt", b"x").is_err());
        assert!(c.write_artifact("/etc/passwd", b"x").is_err());
        assert!(!c.config.paths.root.join("../escape.txt").exists());
        assert!(dir_size(&c.config.paths.root) >= 1024);
    }

    #[test]
    fn budget_rejects_oversized_artifact() {
        let root = crate::tools::test_root("tctx2");
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(root);
        config.paths.ensure().unwrap();
        let db = Db::open(&config.paths.db()).unwrap();
        let budget = Budget::new(2048, 0);
        let c = ToolCtx::new(
            Arc::new(config),
            Arc::new(db),
            Arc::new(budget),
            Arc::new(Scope::parse("0.0.0.0/0").unwrap()),
            None,
            false,
        )
        .unwrap();
        assert!(c.write_artifact("big.bin", &[0u8; 8192]).is_err());
    }

    #[test]
    fn per_host_request_budget_stops_a_runaway_planner() {
        let c = ctx();
        c.set_request_budget(2);
        assert!(c.note_host_request("example.com").is_ok());
        assert!(c.note_host_request("example.com").is_ok());
        let err = c.note_host_request("example.com").unwrap_err();
        assert!(err.to_string().contains("budget"), "{err}");
        
        assert!(c.note_host_request("other.example").is_ok());
    }

    #[test]
    fn flow_wide_request_budget_stops_across_hosts() {
        let c = ctx();
        c.set_total_request_budget(2);
        assert!(c.note_network_op().is_ok());
        assert!(c.note_network_op().is_ok());
        let err = c.note_network_op().unwrap_err();
        assert!(err.to_string().contains("flow-wide"), "{err}");
        assert_eq!(c.total_network_ops(), 3);
    }

    #[test]
    fn captured_evidence_redacts_secrets_but_keeps_structure() {
        let c = ctx();
        c.db.create_flow(
            "flw_test",
            "example.com",
            "example.com",
            &serde_json::json!({}),
        )
        .unwrap();
        let body =
            "DEBUG = True\nPASSWORD = hunter2\nDB_NAME = prod\nAuthorization: Bearer abc.def";
        let id = c
            .capture_http(
                "http_probe",
                "GET",
                "http://example.com/",
                serde_json::json!({}),
                "",
                200,
                serde_json::json!({}),
                body,
                "text/plain",
                false,
            )
            .unwrap()
            .unwrap();
        let rows = c.db.traffic_for_flow("flw_test", 10).unwrap();
        let row = rows.iter().find(|r| r.id == id).expect("traffic row");
        assert!(row.response_body.contains("DEBUG = True"));
        assert!(row.response_body.contains("DB_NAME = prod"));
        assert!(!row.response_body.contains("hunter2"));
        assert!(!row.response_body.contains("abc.def"));
    }

    #[test]
    fn input_file_guard() {
        assert!(require_input_file(Path::new("/nonexistent-xyz")).is_err());
        assert!(require_input_file(Path::new("/tmp")).is_err()); 
    }

    fn spawn_ua_collector(count: usize) -> (u16, std::sync::mpsc::Receiver<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for _ in 0..count {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match std::io::Read::read(&mut stream, &mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let ua = text
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("user-agent: "))
                    .and_then(|l| l.get(12..))
                    .map(|v| v.trim().to_string())
                    .unwrap_or_default();
                tx.send(ua).unwrap();
                let _ = std::io::Write::write_all(
                    &mut stream,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });
        (port, rx)
    }

    async fn get(ctx: &ToolCtx, port: u16) {
        let url = format!("http://127.0.0.1:{port}/");
        let request = reqwest::Request::new(reqwest::Method::GET, url.parse().unwrap());
        ctx.send_http(request, false).await.unwrap();
    }

    #[test]
    fn default_evasion_profile_preserves_todays_behavior() {
        let c = ctx();
        assert_eq!(c.evasion.user_agents, vec![c.config.user_agent.clone()]);
        assert!(!c.evasion.rotate_ua);
        assert_eq!(c.evasion.delay_ms, (0, 0));
        assert_eq!(c.evasion.rate_per_host_per_sec, 0);
        assert_eq!(c.evasion.pacing_interval(), std::time::Duration::ZERO);
    }

    #[tokio::test]
    async fn default_profile_sends_the_unchanged_lantern_user_agent() {
        let c = ctx();
        let (port, rx) = spawn_ua_collector(1);
        get(&c, port).await;
        let ua = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("captured user agent");
        assert_eq!(ua, c.config.user_agent);
    }

    #[tokio::test]
    async fn rotate_ua_varies_the_fingerprint_per_request() {
        let c = ctx().with_evasion(EvasionProfile::browser_like());
        let (port, rx) = spawn_ua_collector(2);
        get(&c, port).await;
        get(&c, port).await;
        let first = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("first user agent");
        let second = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("second user agent");
        assert!(c.evasion.user_agents.contains(&first), "{first}");
        assert!(c.evasion.user_agents.contains(&second), "{second}");
        assert_ne!(first, second);
    }

    #[tokio::test]
    async fn rate_shaping_spaces_rapid_requests_to_the_same_host() {
        let c = ctx().with_evasion(EvasionProfile {
            user_agents: vec!["lantern/test".into()],
            rotate_ua: false,
            delay_ms: (200, 0),
            rate_per_host_per_sec: 0,
        });
        let (port, rx) = spawn_ua_collector(2);
        get(&c, port).await;
        let started = std::time::Instant::now();
        get(&c, port).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(150),
            "second request waited only {elapsed:?}"
        );
        let _ = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        let _ = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn evasion_env_json_maps_to_a_profile() {
        let d = EvasionProfile::lantern_default("lantern/x");
        assert_eq!(
            evasion_from_json(None, "lantern/x"),
            EvasionProfile::lantern_default("lantern/x")
        );
        assert_eq!(
            evasion_from_json(Some("not json"), "lantern/x"),
            EvasionProfile::lantern_default("lantern/x")
        );
        assert_eq!(d.user_agents, vec!["lantern/x".to_string()]);
        let p = evasion_from_json(
            Some(r#"{"ua_pool":"browser","delay_ms":120,"jitter_ms":80}"#),
            "lantern/x",
        );
        assert!(p.rotate_ua);
        assert!(p.user_agents.len() > 1);
        assert_eq!(p.delay_ms, (120, 80));
        let p = evasion_from_json(Some(r#"{"ua_pool":"lantern"}"#), "lantern/x");
        assert_eq!(p.user_agents, vec!["lantern/x".to_string()]);
        let p = evasion_from_json(
            Some(r#"{"ua_pool":"custom","user_agents":["a","b"]}"#),
            "lantern/x",
        );
        assert!(p.rotate_ua);
        assert_eq!(p.user_agents, vec!["a".to_string(), "b".to_string()]);
    }
}
