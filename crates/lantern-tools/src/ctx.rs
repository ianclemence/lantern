

use anyhow::{bail, Context};
use lantern_core::budget::Budget;
use lantern_core::config::Config;
use lantern_core::error::CoreError;
use lantern_core::scope::Scope;
use lantern_core::storage::models::CommandRow;
use lantern_core::storage::Db;
use lantern_core::timeutil;
use lantern_llm::embed::{embedder_from, Embedder};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn proxies_from_env() -> Vec<String> {
    std::env::var("LANTERN_PROXY_POOL")
        .unwrap_or_default()
        .split(|c: char| matches!(c, ',' | '\n' | ';'))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}

#[derive(Clone, Debug)]
struct HostRate {
    tokens: f64,
    last_refill: std::time::Instant,
    rate: f64,
    backoff_until: Option<std::time::Instant>,
    level: u32,
}

impl HostRate {
    fn new(rate: f64) -> Self {
        Self {
            tokens: 1.0,
            last_refill: std::time::Instant::now(),
            rate,
            backoff_until: None,
            level: 0,
        }
    }

    fn refill(&mut self, now: std::time::Instant) {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.rate.max(1.0));
        self.last_refill = now;
    }
}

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
    alt_clients: Mutex<std::collections::HashMap<(TlsStack, bool, Option<String>), Arc<HttpClientSet>>>,
    bursts: Mutex<std::collections::HashMap<String, Option<BurstState>>>,
    header_cursor: std::sync::atomic::AtomicUsize,
    proxy_pool: Mutex<Vec<String>>,
    proxy_cursor: std::sync::atomic::AtomicUsize,
    pub policy: Mutex<lantern_core::ops::PolicySnapshot>,
    pub active_target: Mutex<Option<String>>,
    host_egress: Mutex<HashMap<String, String>>,
    egress_health: Mutex<HashMap<String, u32>>,
    egress_required: std::sync::atomic::AtomicBool,
    egress_exit_ip: Mutex<HashMap<String, String>>,
    host_rates: Mutex<HashMap<String, HostRate>>,
    last_egress_used: Mutex<HashMap<String, String>>,
    known_schemas: Mutex<HashSet<String>>,
    secret_cache: Mutex<Option<BTreeMap<String, String>>>,
}

#[derive(Clone, Copy, Debug)]
struct BurstState {
    left: u32,
}

struct HttpClientSet {
    follow: reqwest::Client,
    no_redirect: reqwest::Client,
    insecure_follow: reqwest::Client,
    insecure_no_redirect: reqwest::Client,
}

impl HttpClientSet {
    fn builder(
        user_agent: &str,
        stack: TlsStack,
        http2: bool,
        redirect: reqwest::redirect::Policy,
        insecure: bool,
        proxy: Option<&str>,
    ) -> anyhow::Result<reqwest::ClientBuilder> {
        let mut b = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .connect_timeout(std::time::Duration::from_secs(8))
            .redirect(redirect)
            .user_agent(user_agent);
        if stack == TlsStack::Rustls {
            b = b.use_rustls_tls();
        }
        if http2 {
            b = b.http2_prior_knowledge();
        }
        if insecure {
            b = b.danger_accept_invalid_certs(true);
        }
        if let Some(proxy) = proxy {
            b = b.proxy(
                reqwest::Proxy::all(proxy)
                    .with_context(|| format!("invalid proxy url `{proxy}`"))?,
            );
        }
        Ok(b)
    }

    fn build(
        user_agent: &str,
        stack: TlsStack,
        http2: bool,
        proxy: Option<&str>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            follow: Self::builder(
                user_agent,
                stack,
                http2,
                reqwest::redirect::Policy::limited(5),
                false,
                proxy,
            )?
            .build()
            .context("building evasion http client")?,
            no_redirect: Self::builder(
                user_agent,
                stack,
                http2,
                reqwest::redirect::Policy::none(),
                false,
                proxy,
            )?
            .build()
            .context("building evasion non-following http client")?,
            insecure_follow: Self::builder(
                user_agent,
                stack,
                http2,
                reqwest::redirect::Policy::limited(5),
                true,
                proxy,
            )?
            .build()
            .context("building evasion diagnostic http client")?,
            insecure_no_redirect: Self::builder(
                user_agent,
                stack,
                http2,
                reqwest::redirect::Policy::none(),
                true,
                proxy,
            )?
            .build()
            .context("building evasion diagnostic non-following http client")?,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PacingMode {
    #[default]
    Fixed,
    HumanBursts,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pacing {
    pub mode: PacingMode,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TlsStack {
    #[default]
    Native,
    Rustls,
}

#[derive(Clone, Debug)]
pub struct EvasionProfile {
    pub user_agents: Vec<String>,
    pub rotate_ua: bool,
    pub delay_ms: (u64, u64),
    pub rate_per_host_per_sec: u32,
    pub pacing: Pacing,
    pub tls_stack: TlsStack,
    pub http2: bool,
    pub headers: Vec<(String, String)>,
    pub auto_headers: bool,
    pub now: fn() -> std::time::Instant,
}

impl PartialEq for EvasionProfile {
    fn eq(&self, other: &Self) -> bool {
        self.user_agents == other.user_agents
            && self.rotate_ua == other.rotate_ua
            && self.delay_ms == other.delay_ms
            && self.rate_per_host_per_sec == other.rate_per_host_per_sec
            && self.pacing == other.pacing
            && self.tls_stack == other.tls_stack
            && self.http2 == other.http2
            && self.headers == other.headers
            && self.auto_headers == other.auto_headers
    }
}

impl EvasionProfile {
    pub fn lantern_default(user_agent: &str) -> Self {
        Self {
            user_agents: vec![user_agent.to_string()],
            rotate_ua: false,
            delay_ms: (0, 0),
            rate_per_host_per_sec: 0,
            pacing: Pacing::default(),
            tls_stack: TlsStack::default(),
            http2: false,
            headers: Vec::new(),
            auto_headers: false,
            now: std::time::Instant::now,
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
            pacing: Pacing::default(),
            tls_stack: TlsStack::default(),
            http2: false,
            headers: Vec::new(),
            auto_headers: true,
            now: std::time::Instant::now,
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

    fn extra_headers(&self, user_agent: &str) -> Vec<(String, String)> {
        let mut extras = self.headers.clone();
        if self.auto_headers {
            for (name, value) in family_headers(user_agent) {
                if !extras
                    .iter()
                .any(|(existing, _)| existing.eq_ignore_ascii_case(&name))
                {
                    extras.push((name, value));
                }
            }
        }
        extras
    }
}

static CLOCK_ANCHOR: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

fn clock_entropy(now: fn() -> std::time::Instant) -> u64 {
    let anchor = *CLOCK_ANCHOR.get_or_init(std::time::Instant::now);
    let since = now().checked_duration_since(anchor).unwrap_or_default();
    mix(since.as_nanos() as u64)
}

fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^= x >> 33;
    x
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UaFamily {
    Chrome,
    Firefox,
    WebKit,
    Other,
}

fn ua_family(user_agent: &str) -> UaFamily {
    if user_agent.contains("Firefox") {
        UaFamily::Firefox
    } else if user_agent.contains("Chrome/") || user_agent.contains("Edg/") {
        UaFamily::Chrome
    } else if user_agent.contains("Safari") {
        UaFamily::WebKit
    } else {
        UaFamily::Other
    }
}

fn chrome_major(user_agent: &str) -> Option<String> {
    let rest = user_agent.split("Chrome/").nth(1)?;
    let major: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if major.is_empty() {
        None
    } else {
        Some(major)
    }
}

fn ua_platform(user_agent: &str) -> &'static str {
    if user_agent.contains("iPhone") || user_agent.contains("iPad") {
        "iOS"
    } else if user_agent.contains("Android") {
        "Android"
    } else if user_agent.contains("Windows") {
        "Windows"
    } else if user_agent.contains("Macintosh") || user_agent.contains("Mac OS") {
        "macOS"
    } else if user_agent.contains("Linux") || user_agent.contains("X11") {
        "Linux"
    } else {
        "Windows"
    }
}

fn navigation_metadata() -> [(&'static str, &'static str); 5] {
    [
        ("Sec-Fetch-Dest", "document"),
        ("Sec-Fetch-Mode", "navigate"),
        ("Sec-Fetch-Site", "none"),
        ("Sec-Fetch-User", "?1"),
        ("Upgrade-Insecure-Requests", "1"),
    ]
}

fn family_headers(user_agent: &str) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    match ua_family(user_agent) {
        UaFamily::Chrome => {
            if let Some(major) = chrome_major(user_agent) {
                headers.push((
                    "Sec-CH-UA".to_string(),
                    format!("\"Chromium\";v=\"{major}\", \"Google Chrome\";v=\"{major}\""),
                ));
                headers.push(("Sec-CH-UA-Mobile".to_string(), "?0".to_string()));
                headers.push((
                    "Sec-CH-UA-Platform".to_string(),
                    ua_platform(user_agent).to_string(),
                ));
            }
            headers.push(("Accept-Language".to_string(), "en-US,en;q=0.9".to_string()));
            for (name, value) in navigation_metadata() {
                headers.push((name.to_string(), value.to_string()));
            }
        }
        UaFamily::Firefox => {
            headers.push(("Accept-Language".to_string(), "en-US,en;q=0.5".to_string()));
            for (name, value) in navigation_metadata() {
                headers.push((name.to_string(), value.to_string()));
            }
        }
        UaFamily::WebKit => {
            headers.push(("Accept-Language".to_string(), "en-US,en;q=0.9".to_string()));
            headers.push(("Upgrade-Insecure-Requests".to_string(), "1".to_string()));
        }
        UaFamily::Other => {}
    }
    headers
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
    match value.get("pacing").and_then(|v| v.as_str()) {
        Some("human") => profile.pacing.mode = PacingMode::HumanBursts,
        Some("fixed") => {}
        Some(other) => {
            tracing::warn!("unknown LANTERN_EVASION pacing {other}; using fixed pacing")
        }
        None => {}
    }
    match value.get("tls").and_then(|v| v.as_str()) {
        Some("rustls") => profile.tls_stack = TlsStack::Rustls,
        Some("native") => {}
        Some(other) => {
            tracing::warn!("unknown LANTERN_EVASION tls {other}; using the native tls stack")
        }
        None => {}
    }
    if let Some(b) = value.get("http2").and_then(|v| v.as_bool()) {
        profile.http2 = b;
    }
    match value.get("headers") {
        Some(serde_json::Value::Bool(true)) => profile.auto_headers = true,
        Some(serde_json::Value::String(mode)) if mode == "auto" => profile.auto_headers = true,
        Some(serde_json::Value::Object(map)) => {
            if map
                .get("auto")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                profile.auto_headers = true;
            }
            for (name, val) in map {
                if name == "auto" {
                    continue;
                }
                if let Some(v) = val.as_str() {
                    profile.headers.push((name.clone(), v.to_string()));
                }
            }
        }
        Some(other) => {
            tracing::warn!("ignoring unsupported LANTERN_EVASION headers value {other}")
        }
        None => {}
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
            alt_clients: Mutex::new(std::collections::HashMap::new()),
            bursts: Mutex::new(std::collections::HashMap::new()),
            header_cursor: std::sync::atomic::AtomicUsize::new(0),
            proxy_pool: Mutex::new(proxies_from_env()),
            proxy_cursor: std::sync::atomic::AtomicUsize::new(0),
            policy: Mutex::new(lantern_core::ops::PolicySnapshot::default()),
            active_target: Mutex::new(None),
            host_egress: Mutex::new(HashMap::new()),
            egress_health: Mutex::new(HashMap::new()),
            egress_required: std::sync::atomic::AtomicBool::new(
                std::env::var("LANTERN_EGRESS_REQUIRED")
                    .map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
                    .unwrap_or(false),
            ),
            egress_exit_ip: Mutex::new(HashMap::new()),
            host_rates: Mutex::new(HashMap::new()),
            last_egress_used: Mutex::new(HashMap::new()),
            known_schemas: Mutex::new(HashSet::new()),
            secret_cache: Mutex::new(None),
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

    pub fn workspace_root(&self) -> std::path::PathBuf {
        lantern_core::ops::workspace_root_for(&self.config.paths.root)
    }

    pub fn campaign_root(&self) -> std::path::PathBuf {
        self.workspace_root()
    }

    pub fn mark_schema_known(&self, name: &str) {
        self.known_schemas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_string());
    }

    pub fn schema_is_known(&self, name: &str) -> bool {
        self.known_schemas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(name)
    }

    pub fn set_active_target(&self, target: &str) {
        *self.active_target.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(lantern_core::ops::target_slug(target));
    }

    pub fn active_target(&self) -> Option<String> {
        if let Some(target) = self
            .active_target
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Some(target);
        }
        let flow_id = self.flow_id.clone()?;
        let flow = self.db.get_flow(&flow_id).ok().flatten()?;
        Some(lantern_core::ops::target_slug(&flow.target))
    }

    pub fn evidence_vault(&self) -> lantern_core::evidence::EvidenceVault {
        lantern_core::evidence::EvidenceVault::new(self.campaign_root())
    }

    pub fn substitute_secrets(&self, text: &str) -> String {
        if !text.contains("${secret:") {
            return text.to_string();
        }
        let values = {
            let mut cache = self
                .secret_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if cache.is_none() {
                *cache = Some(self.evidence_vault().load_secret_values());
            }
            cache.clone().unwrap_or_default()
        };
        lantern_core::evidence::substitute_secrets(text, &values)
    }

    pub fn client(&self) -> reqwest::Client {
        self.http_pair(true).0
    }

    pub fn client_no_redirect(&self) -> reqwest::Client {
        self.http_pair(false).0
    }

    pub fn client_for_host(&self, host: &str) -> reqwest::Client {
        self.http_pair_for(host, true).0
    }

    pub fn client_no_redirect_for_host(&self, host: &str) -> reqwest::Client {
        self.http_pair_for(host, false).0
    }

    pub fn proxy_pool(&self) -> Vec<String> {
        self.proxy_pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn current_proxy(&self) -> Option<String> {
        let pool = self.proxy_pool.lock().unwrap_or_else(|e| e.into_inner());
        if pool.is_empty() {
            None
        } else {
            let idx = self
                .proxy_cursor
                .load(std::sync::atomic::Ordering::Relaxed)
                % pool.len();
            Some(pool[idx].clone())
        }
    }

    pub fn proxy_for_host(&self, host: &str) -> Option<String> {
        let host = host.to_ascii_lowercase();
        if let Some(value) = self
            .host_egress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&host)
            .cloned()
        {
            return if value == "direct" || value == "none" {
                None
            } else {
                Some(value)
            };
        }
        let chosen = self.current_proxy();
        if let Some(proxy) = &chosen {
            self.host_egress
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(host.clone(), proxy.clone());
            self.last_egress_used
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(host, proxy.clone());
        }
        if chosen.is_none() && self.egress_required.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        chosen
    }

    pub fn set_host_egress(&self, host: &str, proxy: Option<&str>) -> Option<String> {
        let host = host.to_ascii_lowercase();
        match proxy {
            Some(p) if !matches!(p.trim().to_ascii_lowercase().as_str(), "direct" | "none" | "") => {
                let p = p.trim().to_string();
                self.host_egress
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(host.clone(), p.clone());
                self.last_egress_used
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(host, p.clone());
                Some(p)
            }
            _ => {
                self.host_egress
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(host, "direct".to_string());
                None
            }
        }
    }

    pub fn rotate_host_proxy(&self, host: &str) -> Option<String> {
        let pool = self.proxy_pool.lock().unwrap_or_else(|e| e.into_inner());
        if pool.is_empty() {
            return None;
        }
        let host_key = host.to_ascii_lowercase();
        let previous = self
            .host_egress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&host_key)
            .cloned();
        let mut idx = self
            .proxy_cursor
            .load(std::sync::atomic::Ordering::Relaxed);
        let mut next = None;
        for _ in 0..pool.len() {
            idx = (idx + 1) % pool.len();
            if previous.as_deref() != Some(pool[idx].as_str()) {
                next = Some(pool[idx].clone());
                break;
            }
        }
        let chosen = next?;
        self.proxy_cursor
            .store(idx, std::sync::atomic::Ordering::Relaxed);
        self.host_egress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(host_key.clone(), chosen.clone());
        self.last_egress_used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(host_key.clone(), chosen.clone());
        self.egress_health
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(chosen.clone())
            .and_modify(|n| *n = n.saturating_add(1))
            .or_insert(1);
        Some(chosen)
    }

    pub fn set_proxy_pool(&self, proxies: Vec<String>) -> Option<String> {
        let mut clean: Vec<String> = Vec::new();
        for proxy in proxies {
            let value = proxy.trim().to_string();
            if !value.is_empty() && !clean.contains(&value) {
                clean.push(value);
            }
        }
        *self.proxy_pool.lock().unwrap_or_else(|e| e.into_inner()) = clean;
        self.proxy_cursor
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.host_egress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.current_proxy()
    }

    pub fn rotate_proxy(&self) -> Option<String> {
        let pool = self.proxy_pool.lock().unwrap_or_else(|e| e.into_inner());
        if pool.is_empty() {
            return None;
        }
        let next = (self
            .proxy_cursor
            .load(std::sync::atomic::Ordering::Relaxed)
            + 1)
            % pool.len();
        self.proxy_cursor
            .store(next, std::sync::atomic::Ordering::Relaxed);
        self.host_egress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        Some(pool[next].clone())
    }

    pub fn clear_proxy_pool(&self) {
        self.proxy_pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.proxy_cursor
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.host_egress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.egress_health
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub fn set_egress_required(&self, required: bool) {
        self.egress_required
            .store(required, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn egress_required(&self) -> bool {
        self.egress_required
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn egress_health(&self) -> HashMap<String, u32> {
        self.egress_health
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn record_exit_ip(&self, proxy: &str, ip: &str) {
        self.egress_exit_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(proxy.to_string(), ip.to_string());
    }

    pub fn exit_ip_for(&self, proxy: Option<&str>) -> Option<String> {
        let proxy = proxy?;
        self.egress_exit_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(proxy)
            .cloned()
    }

    pub fn last_egress_for(&self, host: &str) -> Option<String> {
        self.last_egress_used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&host.to_ascii_lowercase())
            .cloned()
    }

    pub fn tor_newnym(&self) -> anyhow::Result<String> {
        let control = std::env::var("LANTERN_TOR_CONTROL")
            .unwrap_or_else(|_| "127.0.0.1:9151".to_string());
        let password = std::env::var("LANTERN_TOR_PASSWORD").ok();
        let addr: std::net::SocketAddr = control
            .parse()
            .map_err(|e| anyhow::anyhow!("bad Tor control address `{control}`: {e}"))?;
        let mut stream = std::net::TcpStream::connect_timeout(
            &addr,
            std::time::Duration::from_millis(800),
        )
        .map_err(|e| anyhow::anyhow!("Tor control port {control} unreachable: {e}"))?;
        use std::io::{Read, Write};
        stream.set_read_timeout(Some(std::time::Duration::from_millis(800)))?;
        let auth = match password {
            Some(pw) if !pw.is_empty() => format!("AUTHENTICATE \"{pw}\"\r\n"),
            _ => "AUTHENTICATE\r\n".to_string(),
        };
        stream.write_all(auth.as_bytes())?;
        let mut buf = [0u8; 256];
        let n = stream.read(&mut buf).unwrap_or(0);
        let response = String::from_utf8_lossy(&buf[..n]).to_string();
        if !response.contains("250") {
            return Err(anyhow::anyhow!(
                "Tor control authentication failed: {}",
                response.trim()
            ));
        }
        stream.write_all(b"SIGNAL NEWNYM\r\n")?;
        let n = stream.read(&mut buf).unwrap_or(0);
        let response = String::from_utf8_lossy(&buf[..n]).to_string();
        if !response.contains("250") {
            return Err(anyhow::anyhow!(
                "Tor NEWNYM failed: {}",
                response.trim()
            ));
        }
        self.host_egress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        Ok("Tor circuit rotation requested".to_string())
    }

    pub fn rate_level(&self, host: &str) -> u32 {
        self.host_rates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&host.to_ascii_lowercase())
            .map(|r| r.level)
            .unwrap_or(0)
    }

    fn note_response_status(&self, host: &str, status: u16, headers: &reqwest::header::HeaderMap) {
        let host_key = host.to_ascii_lowercase();
        let retry_after = headers
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        if status == 429 || status == 1015 {
            let mut rates = self.host_rates.lock().unwrap_or_else(|e| e.into_inner());
            let entry = rates.entry(host_key.clone()).or_insert_with(|| HostRate::new(8.0));
            entry.level = entry.level.saturating_add(1);
            entry.rate = (entry.rate * 0.5).max(0.25);
            let wait_ms = retry_after
                .map(|s| s.saturating_mul(1000))
                .unwrap_or_else(|| 800u64.saturating_mul(u64::from(entry.level.min(5))));
            entry.backoff_until =
                Some(std::time::Instant::now() + std::time::Duration::from_millis(wait_ms));
            let pool_len = self.proxy_pool.lock().unwrap_or_else(|e| e.into_inner()).len();
            drop(rates);
            if pool_len > 1 {
                let _ = self.rotate_host_proxy(&host_key);
            }
            return;
        }
        let cf = headers
            .get("cf-ray")
            .is_some()
            || headers
                .get("cf-mitigated")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.to_ascii_lowercase().contains("challenge"));
        if status == 403 && cf {
            let pool_len = self.proxy_pool.lock().unwrap_or_else(|e| e.into_inner()).len();
            if pool_len > 1 {
                let _ = self.rotate_host_proxy(&host_key);
            }
        }
        if status < 400 {
            if let Some(entry) = self
                .host_rates
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(&host_key)
            {
                if entry.level > 0 {
                    entry.level = entry.level.saturating_sub(1);
                    entry.rate = (entry.rate * 1.15).min(10.0);
                }
            }
        }
    }

    fn host_rate_wait(&self, host: &str) -> std::time::Duration {
        let host_key = host.to_ascii_lowercase();
        let configured = self.evasion.rate_per_host_per_sec as f64;
        let mut rates = self.host_rates.lock().unwrap_or_else(|e| e.into_inner());
        if configured <= 0.0 && !rates.contains_key(&host_key) {
            return std::time::Duration::ZERO;
        }
        let entry = rates
            .entry(host_key)
            .or_insert_with(|| HostRate::new(configured.max(0.25)));
        let now = std::time::Instant::now();
        if let Some(until) = entry.backoff_until {
            if until > now {
                return until - now;
            }
        }
        entry.refill(now);
        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            std::time::Duration::ZERO
        } else {
            let need = 1.0 - entry.tokens;
            let secs = need / entry.rate.max(0.01);
            entry.tokens = 0.0;
            std::time::Duration::from_secs_f64(secs.min(30.0))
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

    pub fn next_interval(&self, host: &str) -> std::time::Duration {
        match self.evasion.pacing.mode {
            PacingMode::Fixed => self.evasion.pacing_interval(),
            PacingMode::HumanBursts => {
                let entropy = clock_entropy(self.evasion.now);
                let rate_floor = if self.evasion.rate_per_host_per_sec > 0 {
                    std::time::Duration::from_millis(
                        1000 / u64::from(self.evasion.rate_per_host_per_sec),
                    )
                } else {
                    std::time::Duration::ZERO
                };
                let mut bursts = self.bursts.lock().unwrap_or_else(|e| e.into_inner());
                let state = bursts.entry(host.to_string()).or_insert(None);
                let interval = match state {
                    None => {
                        let size = 2 + ((entropy >> 32) % 4) as u32;
                        *state = Some(BurstState { left: size - 1 });
                        std::time::Duration::ZERO
                    }
                    Some(burst) => {
                        if burst.left == 0 {
                            let size = 2 + ((entropy >> 32) % 4) as u32;
                            burst.left = size - 1;
                            std::time::Duration::from_millis(1200 + entropy % 2301)
                        } else {
                            burst.left -= 1;
                            std::time::Duration::from_millis(150 + (entropy >> 8) % 251)
                        }
                    }
                };
                interval.max(rate_floor)
            }
        }
    }

    async fn pace_host(&self, host: &str) {
        let adaptive = self.host_rate_wait(host);
        if !adaptive.is_zero() {
            tokio::time::sleep(adaptive).await;
        }
        let interval = self.next_interval(host);
        let now = (self.evasion.now)();
        if interval.is_zero() {
            self.per_host_last_request
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(host.to_string(), now);
            return;
        }
        let wait = {
            let last = self
                .per_host_last_request
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            last.get(host)
                .and_then(|t| now.checked_duration_since(*t))
                .and_then(|gap| interval.checked_sub(gap))
        };
        if let Some(wait) = wait {
            tokio::time::sleep(wait).await;
        }
        self.per_host_last_request
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(host.to_string(), (self.evasion.now)());
    }

    fn http_pair(&self, follow: bool) -> (reqwest::Client, reqwest::Client) {
        let proxy = self.current_proxy();
        self.http_pair_with_proxy(follow, proxy)
    }

    fn http_pair_for(&self, host: &str, follow: bool) -> (reqwest::Client, reqwest::Client) {
        let proxy = self.proxy_for_host(host);
        self.http_pair_with_proxy(follow, proxy)
    }

    fn http_pair_with_proxy(
        &self,
        follow: bool,
        proxy: Option<String>,
    ) -> (reqwest::Client, reqwest::Client) {
        let key = (self.evasion.tls_stack, self.evasion.http2, proxy.clone());
        if key == (TlsStack::Native, false, None) {
            return self.default_http_pair(follow);
        }
        let mut cache = self.alt_clients.lock().unwrap_or_else(|e| e.into_inner());
        let set = match cache.get(&key) {
            Some(set) => set.clone(),
            None => match HttpClientSet::build(
                &self.config.user_agent,
                key.0,
                key.1,
                proxy.as_deref(),
            ) {
                Ok(set) => {
                    let set = Arc::new(set);
                    cache.insert(key, set.clone());
                    set
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "evasion http client build failed; using the default client pair"
                    );
                    drop(cache);
                    return self.default_http_pair(follow);
                }
            },
        };
        let strict = if follow {
            &set.follow
        } else {
            &set.no_redirect
        };
        let insecure = if follow {
            &set.insecure_follow
        } else {
            &set.insecure_no_redirect
        };
        (strict.clone(), insecure.clone())
    }

    fn default_http_pair(&self, follow: bool) -> (reqwest::Client, reqwest::Client) {
        let strict = if follow {
            &self.http
        } else {
            &self.http_no_redirect
        };
        let insecure = if follow {
            &self.http_insecure
        } else {
            &self.http_insecure_no_redirect
        };
        (strict.clone(), insecure.clone())
    }

    pub async fn send_http(
        &self,
        mut request: reqwest::Request,
        follow: bool,
    ) -> anyhow::Result<HttpSend> {
        let host = request.url().host_str().map(str::to_string);
        if let Some(host) = host.as_deref() {
            self.note_host_request(host)?;
            if self.egress_required() && self.proxy_for_host(host).is_none() {
                anyhow::bail!(
                    "egress is fail-closed: no proxy configured for host `{host}`; set LANTERN_PROXY_POOL or egress set"
                );
            }
            self.pace_host(host).await;
        }
        let mut active_ua = self.evasion.user_agents.first().cloned();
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
                active_ua = Some(ua.clone());
            }
        }
        self.apply_header_profile(&mut request, active_ua.as_deref().unwrap_or(""));
        let clone = request.try_clone();
        let (strict_client, insecure_client) = match host.as_deref() {
            Some(h) => self.http_pair_for(h, follow),
            None => self.http_pair(follow),
        };
        match strict_client.execute(request).await {
            Ok(response) => {
                if let Some(host) = host.as_deref() {
                    self.note_response_status(host, response.status().as_u16(), response.headers());
                }
                Ok(HttpSend {
                    response,
                    tls_verified: true,
                    tls_error: None,
                })
            }
            Err(err) => {
                let debug = format!("{err:?}");
                if !is_tls_error(&debug) {
                    return Err(anyhow::anyhow!("{err}"));
                }
                let Some(retry) = clone else {
                    return Err(anyhow::anyhow!("{err}"));
                };
                let response = insecure_client.execute(retry).await.map_err(|e| {
                    anyhow::anyhow!("strict TLS failed ({err}); retry also failed: {e}")
                })?;
                if let Some(host) = host.as_deref() {
                    self.note_response_status(host, response.status().as_u16(), response.headers());
                }
                Ok(HttpSend {
                    response,
                    tls_verified: false,
                    tls_error: Some(format!("{err:?}")),
                })
            }
        }
    }

    fn apply_header_profile(&self, request: &mut reqwest::Request, user_agent: &str) {
        let extras = self.evasion.extra_headers(user_agent);
        if extras.is_empty() {
            return;
        }
        let cursor = self
            .header_cursor
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let offset = cursor % extras.len();
        for step in 0..extras.len() {
            let (name, value) = &extras[(offset + step) % extras.len()];
            let (Ok(parsed_name), Ok(parsed_value)) = (
                reqwest::header::HeaderName::from_bytes(name.as_bytes()),
                reqwest::header::HeaderValue::from_str(value),
            ) else {
                continue;
            };
            if !request.headers().contains_key(&parsed_name) {
                request.headers_mut().insert(parsed_name, parsed_value);
            }
        }
    }

    pub fn artifact_dir(&self) -> PathBuf {
        let dir = self
            .campaign_root()
            .join("artifacts")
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
        mut request_headers: serde_json::Value,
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
        let vault = self.evidence_vault();
        let request_raw_hash = vault.put_raw(request_body.as_bytes()).ok();
        let response_raw_hash = vault.put_raw(response_body.as_bytes()).ok();
        let request_headers_text = request_headers.to_string();
        let response_headers_text = response_headers.to_string();
        let discovered = vault
            .register_secrets_batch([
                request_body,
                response_body,
                request_headers_text.as_str(),
                response_headers_text.as_str(),
            ])
            .unwrap_or_default();
        if !discovered.is_empty() {
            *self
                .secret_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
        }
        let req = lantern_core::canary::redact_secrets(request_body);
        let resp = lantern_core::canary::redact_secrets(response_body);
        let hash = |s: &str| hex::encode(Sha256::digest(s.as_bytes()));
        let host = reqwest::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
        let proxy_used = self
            .last_egress_for(&host)
            .or_else(|| self.proxy_for_host(&host));
        let exit_ip = self.exit_ip_for(proxy_used.as_deref());
        if let Some(map) = request_headers.as_object_mut() {
            map.insert(
                "_lantern".to_string(),
                serde_json::json!({
                    "request_vault_hash": request_raw_hash,
                    "response_vault_hash": response_raw_hash,
                    "proxy_used": proxy_used,
                    "exit_ip": exit_ip,
                }),
            );
        }
        let row = lantern_core::storage::models::NewTraffic {
            node_id: None,
            source: source.to_string(),
            method: method.to_string(),
            url: url.to_string(),
            request_headers,
            request_body: req,
            status,
            response_headers,
            response_body: resp,
            content_type: content_type.to_string(),
            request_hash: request_raw_hash.unwrap_or_else(|| hash(request_body)),
            response_hash: response_raw_hash.unwrap_or_else(|| hash(response_body)),
            request_bytes: request_body.len() as i64,
            response_bytes: response_body.len() as i64,
            truncated,
        };
        let evidence = self.db.add_traffic(flow_id, &row)?;
        let index = self
            .campaign_root()
            .join("evidence")
            .join("index.jsonl");
        if let Some(parent) = index.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let line = serde_json::json!({
            "evidence_id": evidence.id,
            "flow_id": flow_id,
            "source": source,
            "method": method,
            "url": url,
            "status": status,
            "request_vault_hash": row.request_hash,
            "response_vault_hash": row.response_hash,
            "request_bytes": row.request_bytes,
            "response_bytes": row.response_bytes,
            "proxy_used": proxy_used,
            "exit_ip": exit_ip,
            "created_at": lantern_core::timeutil::now(),
        });
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&index)
        {
            use std::io::Write;
            let _ = writeln!(file, "{}", line);
        }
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
        assert_eq!(c.evasion.pacing.mode, PacingMode::Fixed);
        assert_eq!(c.evasion.tls_stack, TlsStack::Native);
        assert!(!c.evasion.http2);
        assert!(c.evasion.headers.is_empty());
        assert!(!c.evasion.auto_headers);
        assert!(c.evasion.extra_headers(&c.config.user_agent).is_empty());
        assert_eq!(c.evasion.pacing_interval(), std::time::Duration::ZERO);
        assert_eq!(c.next_interval("example.com"), std::time::Duration::ZERO);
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
        delay_ms: (200, 0),
        ..EvasionProfile::lantern_default("lantern/test")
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
        assert_eq!(d.pacing.mode, PacingMode::Fixed);
        assert_eq!(d.tls_stack, TlsStack::Native);
        assert!(!d.http2);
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
        let p = evasion_from_json(
            Some(
                r#"{"pacing":"human","tls":"rustls","http2":true,"headers":{"auto":true,"Accept-Language":"en-GB","Referer":"https://example.com/"}}"#,
            ),
            "lantern/x",
        );
        assert_eq!(p.pacing.mode, PacingMode::HumanBursts);
        assert_eq!(p.tls_stack, TlsStack::Rustls);
        assert!(p.http2);
        assert!(p.auto_headers);
        assert!(p
            .headers
            .contains(&("Accept-Language".to_string(), "en-GB".to_string())));
        assert!(p
            .headers
            .contains(&("Referer".to_string(), "https://example.com/".to_string())));
        let p = evasion_from_json(
            Some(r#"{"pacing":"weird","tls":"weird","headers":"bogus"}"#),
            "lantern/x",
        );
        assert_eq!(p.pacing.mode, PacingMode::Fixed);
        assert_eq!(p.tls_stack, TlsStack::Native);
        assert!(p.headers.is_empty());
        assert!(!p.auto_headers);
    }

    static FAKE_CLOCK_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn fake_now() -> std::time::Instant {
        let anchor = *CLOCK_ANCHOR.get_or_init(std::time::Instant::now);
        anchor
            + std::time::Duration::from_millis(
                FAKE_CLOCK_MS.load(std::sync::atomic::Ordering::Relaxed),
            )
    }

    #[test]
    fn human_bursts_pacing_shapes_bursts_and_pauses() {
        FAKE_CLOCK_MS.store(0, std::sync::atomic::Ordering::Relaxed);
        let mut profile = EvasionProfile::browser_like();
        profile.pacing.mode = PacingMode::HumanBursts;
        profile.now = fake_now;
        let c = ctx().with_evasion(profile);
        let mut intervals = Vec::new();
        for _ in 0..13 {
            FAKE_CLOCK_MS.fetch_add(60_000, std::sync::atomic::Ordering::Relaxed);
            intervals.push(c.next_interval("target.example"));
        }
        assert_eq!(intervals[0], std::time::Duration::ZERO);
        let is_short = |d: &std::time::Duration| (150..=400).contains(&(d.as_millis() as u64));
        let is_pause = |d: &std::time::Duration| (1200..=3500).contains(&(d.as_millis() as u64));
        let rest = &intervals[1..];
        assert!(
            rest.iter().all(|d| is_short(d) || is_pause(d)),
            "every interval after the first must be a burst step or a pause: {rest:?}"
        );
        let pauses = rest.iter().filter(|d| is_pause(d)).count();
        assert!(pauses >= 2, "expected repeated pauses across 12 requests: {rest:?}");
        let mut run = 0usize;
        for d in rest {
            if is_short(d) {
                run += 1;
                assert!(
                    run <= 4,
                    "burst of {run} short steps exceeds the 2-5 request group: {rest:?}"
                );
            } else {
                run = 0;
            }
        }
    }

    #[test]
    fn header_sets_differ_by_ua_family() {
        let chrome = family_headers(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        );
        assert!(chrome.iter().any(|(n, v)| n == "Sec-CH-UA" && v.contains("131")));
        assert!(chrome
            .iter()
            .any(|(n, v)| n == "Sec-CH-UA-Platform" && v == "Windows"));
        assert!(chrome
            .iter()
            .any(|(n, v)| n == "Accept-Language" && v == "en-US,en;q=0.9"));
        assert!(chrome.iter().any(|(n, _)| n == "Sec-Fetch-Site"));
        let firefox = family_headers(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
        );
        assert!(firefox.iter().all(|(n, _)| !n.starts_with("Sec-CH")));
        assert!(firefox
            .iter()
            .any(|(n, v)| n == "Accept-Language" && v == "en-US,en;q=0.5"));
        assert!(firefox.iter().any(|(n, _)| n == "Sec-Fetch-Mode"));
        let safari = family_headers(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
        );
        assert!(safari.iter().all(|(n, _)| !n.starts_with("Sec-Fetch")));
        let lantern = family_headers("lantern/0.8.2");
        assert!(lantern.is_empty());
        assert_eq!(
            ua_platform(
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
            ),
            "iOS"
        );
        let mut profile = EvasionProfile::lantern_default("lantern/x");
        profile.auto_headers = true;
        profile.headers = vec![("Accept-Language".to_string(), "en-GB".to_string())];
        let extras = profile.extra_headers(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        );
        assert_eq!(
            extras.iter().find(|(n, _)| n == "Accept-Language").unwrap().1,
            "en-GB"
        );
        assert_eq!(
            EvasionProfile::lantern_default("lantern/x").extra_headers("lantern/x"),
            Vec::new()
        );
    }

    fn spawn_header_collector(count: usize) -> (u16, std::sync::mpsc::Receiver<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for _ in 0..count {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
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
                tx.send(String::from_utf8_lossy(&buf).to_string()).unwrap();
                let _ = std::io::Write::write_all(
                    &mut stream,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });
        (port, rx)
    }

    #[tokio::test]
    async fn header_profile_follows_the_active_ua_family() {
        let c = ctx().with_evasion(EvasionProfile::browser_like());
        let (port, rx) = spawn_header_collector(3);
        get(&c, port).await;
        get(&c, port).await;
        get(&c, port).await;
        let blocks: Vec<String> = (0..3)
            .map(|_| {
                rx.recv_timeout(std::time::Duration::from_secs(5))
                    .expect("captured request block")
            })
            .collect();
        for block in &blocks {
            let lower = block.to_ascii_lowercase();
            if block.contains("Firefox/") {
                assert!(lower.contains("accept-language: en-us,en;q=0.5"), "{block}");
                assert!(!lower.contains("sec-ch-ua"), "{block}");
                assert!(lower.contains("sec-fetch-mode: navigate"), "{block}");
            } else if block.contains("Chrome/") {
                assert!(lower.contains("accept-language: en-us,en;q=0.9"), "{block}");
                assert!(lower.contains("sec-ch-ua:"), "{block}");
                assert!(lower.contains("sec-fetch-site: none"), "{block}");
            } else if block.contains("Safari/") {
                assert!(lower.contains("accept-language: en-us,en;q=0.9"), "{block}");
                assert!(!lower.contains("sec-fetch"), "{block}");
            }
        }
        assert!(blocks[0].contains("Chrome/131"), "{}", blocks[0]);
        assert!(blocks[0]
            .to_ascii_lowercase()
            .contains("sec-ch-ua-platform: windows"));
        assert!(blocks[1].contains("Chrome/132"), "{}", blocks[1]);
        assert!(blocks[1]
            .to_ascii_lowercase()
            .contains("sec-ch-ua-platform: macos"));
        let one_before_three = |block: &String| {
            let lower = block.to_ascii_lowercase();
            lower.find("sec-ch-ua:").unwrap() < lower.find("upgrade-insecure-requests:").unwrap()
        };
        assert!(one_before_three(&blocks[0]), "{}", blocks[0]);
        assert!(!one_before_three(&blocks[1]), "{}", blocks[1]);
    }

    #[tokio::test]
    async fn explicit_headers_are_added_in_rotating_order() {
        let mut profile = EvasionProfile::lantern_default("lantern/test");
        profile.headers = vec![
            ("X-Lantern-One".to_string(), "1".to_string()),
            ("X-Lantern-Two".to_string(), "2".to_string()),
            ("X-Lantern-Three".to_string(), "3".to_string()),
        ];
        let c = ctx().with_evasion(profile);
        let (port, rx) = spawn_header_collector(3);
        get(&c, port).await;
        get(&c, port).await;
        get(&c, port).await;
        let blocks: Vec<String> = (0..3)
            .map(|_| {
                rx.recv_timeout(std::time::Duration::from_secs(5))
                    .expect("captured request block")
            })
            .collect();
        for block in &blocks {
            let lower = block.to_ascii_lowercase();
            assert!(lower.contains("x-lantern-one: 1"), "{block}");
            assert!(lower.contains("x-lantern-two: 2"), "{block}");
            assert!(lower.contains("x-lantern-three: 3"), "{block}");
        }
        let one_before_three = |block: &String| {
            let lower = block.to_ascii_lowercase();
            lower.find("x-lantern-one:").unwrap() < lower.find("x-lantern-three:").unwrap()
        };
        assert!(one_before_three(&blocks[0]), "{}", blocks[0]);
        assert!(!one_before_three(&blocks[1]), "{}", blocks[1]);
    }

    #[tokio::test]
    async fn tls_and_http2_toggles_build_and_use_their_own_client_pairs() {
        let mut fingerprints = HashSet::new();
        for stack in [TlsStack::Native, TlsStack::Rustls] {
            for http2 in [false, true] {
                let builder = HttpClientSet::builder(
                    "lantern/toggles",
                    stack,
                    http2,
                    reqwest::redirect::Policy::limited(5),
                    false,
                    None,
                )
                .unwrap();
                let fingerprint = format!("{builder:?}");
                assert!(
                    fingerprint.contains("tls_backend"),
                    "builder debug must expose the tls backend: {fingerprint}"
                );
                assert_eq!(
                    fingerprint.contains("Rustls"),
                    stack == TlsStack::Rustls,
                    "tls toggle must select the backend: {fingerprint}"
                );
                assert_eq!(
                    fingerprint.contains("http2_prior_knowledge"),
                    http2,
                    "http2 toggle must force prior knowledge: {fingerprint}"
                );
                fingerprints.insert(fingerprint);
                HttpClientSet::build("lantern/toggles", stack, http2, None).unwrap();
            }
        }
        assert_eq!(
            fingerprints.len(),
            4,
            "the four (tls, http2) combos must build four distinct stacks"
        );
        let mut profile = EvasionProfile::browser_like();
        profile.tls_stack = TlsStack::Rustls;
        profile.http2 = true;
        let mut c = ctx().with_evasion(profile);
        assert!(c
            .alt_clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty());
        let (strict, insecure) = c.http_pair(false);
        assert!(c
            .alt_clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&(TlsStack::Rustls, true, None)));
        drop((strict, insecure));
        c.evasion.http2 = false;
        let (port, rx) = spawn_ua_collector(1);
        get(&c, port).await;
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("response through the alternate client pair");
        assert!(c
            .alt_clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&(TlsStack::Rustls, false, None)));
    }
}
