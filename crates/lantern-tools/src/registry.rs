//! Tool registry: typed native tools plus allowlisted host tools.

use crate::ctx::ToolCtx;
use anyhow::Context;
use lantern_core::config::Config;
use lantern_llm::provider::ToolDef;
use serde_json::json;
use std::path::PathBuf;
use std::sync::Arc;

/// Result of a tool execution, ready to be fed back to the model.
#[derive(Debug, Clone)]
pub struct ToolOutput {
    /// One-paragraph human/model-readable summary.
    pub summary: String,
    /// Structured payload for storage and reports.
    pub data: serde_json::Value,
    /// Artifact files written (all under the data root).
    pub artifacts: Vec<PathBuf>,
    pub ok: bool,
}

impl ToolOutput {
    pub fn new(summary: impl Into<String>, data: serde_json::Value, ok: bool) -> Self {
        Self {
            summary: summary.into(),
            data,
            artifacts: Vec::new(),
            ok,
        }
    }
    pub fn ok(summary: impl Into<String>, data: serde_json::Value) -> Self {
        Self::new(summary, data, true)
    }
    pub fn failed(summary: impl Into<String>) -> Self {
        Self::new(summary, json!({}), false)
    }
    pub fn with_artifacts(mut self, paths: Vec<PathBuf>) -> Self {
        self.artifacts = paths;
        self
    }
}

/// A native tool: typed input, typed output, no shell, no child process.
pub trait Tool: Send + Sync {
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    /// JSON schema for the model-facing function signature.
    fn parameters(&self) -> serde_json::Value;
    /// Active-attack tools refuse to run unless the flow was started with
    /// `--offensive`.
    fn requires_offensive(&self) -> bool {
        false
    }
    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>>;
}

/// Allowlisted host binary exposed as a tool.
#[derive(Debug, Clone)]
pub struct HostToolEntry {
    pub binary: &'static str,
    pub description: &'static str,
    pub offensive: bool,
    pub default_args: Vec<String>,
}

pub struct Registry {
    tools: Vec<Arc<dyn Tool>>,
    host: Vec<HostToolEntry>,
    allowlist: Vec<String>,
}

impl Registry {
    /// Build the registry: every native tool, plus whichever host binaries the
    /// operator allowlisted (from `LANTERN_ALLOWLIST` or the default set).
    pub fn new(config: &Config) -> anyhow::Result<Self> {
        let mut tools: Vec<Arc<dyn Tool>> = vec![
            Arc::new(crate::tools::port_scan::PortScan),
            Arc::new(crate::tools::dns::DnsLookup),
            Arc::new(crate::tools::subdomains::SubdomainEnum),
            Arc::new(crate::tools::waf_fingerprint::WafFingerprint),
            Arc::new(crate::tools::secret_scan::SecretScan),
            Arc::new(crate::tools::api_schema::ApiSchemaScan),
            Arc::new(crate::tools::graphql_introspect::GraphQlIntrospect),
            Arc::new(crate::tools::cloud_posture::CloudBucketCheck),
            Arc::new(crate::tools::container_expose::ContainerExposeCheck),
            Arc::new(crate::tools::delegate::DelegateTask),
            Arc::new(crate::tools::http_probe::HttpProbe),
            Arc::new(crate::tools::http_request::HttpRequest),
            Arc::new(crate::tools::web_crawl::WebCrawl),
            Arc::new(crate::tools::web_probe::SqliProbe),
            Arc::new(crate::tools::web_probe::XssProbe),
            Arc::new(crate::tools::web_probe::SstiProbe),
            Arc::new(crate::tools::web_probe::AuthCompare),
            Arc::new(crate::tools::web_probe::SsoProbe),
            Arc::new(crate::tools::web_probe::IdorProbe),
            Arc::new(crate::tools::js_analyze::JsAnalyze),
            Arc::new(crate::tools::jwt::JwtAnalyze),
            Arc::new(crate::tools::tls_inspect::TlsInspect),
            Arc::new(crate::tools::tls_probe::TlsVersions),
            Arc::new(crate::tools::protocol_probe::PostgresProbe),
            Arc::new(crate::tools::protocol_probe::SmtpProbe),
            Arc::new(crate::tools::protocol_probe::TcpBanner),
            Arc::new(crate::tools::service_probe::MysqlProbe),
            Arc::new(crate::tools::service_probe::RedisProbe),
            Arc::new(crate::tools::service_probe::SshProbe),
            Arc::new(crate::tools::service_probe::DockerProbe),
            Arc::new(crate::tools::service_probe::KubeletProbe),
            Arc::new(crate::tools::service_probe::LdapProbe),
            Arc::new(crate::tools::service_probe::RdpProbe),
            Arc::new(crate::tools::whois::Whois),
            Arc::new(crate::tools::triage::TriageFinding),
            Arc::new(crate::tools::dirb::DirBrute),
            Arc::new(crate::tools::search::WebSearch),
            Arc::new(crate::tools::skills::SkillList),
            Arc::new(crate::tools::skills::SkillLoad),
            Arc::new(crate::tools::knowledge::MemorySearch),
            Arc::new(crate::tools::knowledge::MemoryStore),
            Arc::new(crate::tools::ask::AskOperator),
            Arc::new(crate::tools::plan::PlanPatch),
            Arc::new(crate::tools::code::CodeRun),
        ];
        tools.sort_by_key(|t| t.name());

        let all_host = crate::tools::host::host_tools();
        let allowlist: Vec<String> = config.allowlist.iter().cloned().collect();
        let host: Vec<HostToolEntry> = all_host
            .into_iter()
            .filter(|h| allowlist.iter().any(|a| a == h.binary))
            .collect();

        for h in &host {
            tools.push(Arc::new(crate::tools::host::HostTool { entry: h.clone() }));
        }

        Ok(Self {
            tools,
            host,
            allowlist,
        })
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn Tool>> {
        self.tools.iter().find(|t| t.name() == name).cloned()
    }

    pub fn tools(&self) -> &[Arc<dyn Tool>] {
        &self.tools
    }

    pub fn host_tool(&self, binary: &str) -> Option<&HostToolEntry> {
        self.host.iter().find(|h| h.binary == binary)
    }

    pub fn allowlist(&self) -> &[String] {
        &self.allowlist
    }

    /// Model-facing function definitions.
    pub fn defs(&self) -> Vec<ToolDef> {
        self.tools
            .iter()
            .map(|t| ToolDef::new(t.name(), t.description(), t.parameters()))
            .collect()
    }

    /// Model-facing function definitions, filtered to the names in `focus`.
    /// A role's own tool-calling loop uses this rather than `defs()`: every
    /// request already pays this cost, so a role carrying schemas for tools
    /// it is told (in `YOUR TOOLS:`) it may not use is pure waste - and as
    /// the registry grows, a flat `defs()` on every call means every role's
    /// fixed overhead grows with tools that role never touches. Empty
    /// `focus` falls back to every definition (orchestrator/planner never
    /// call this - they make no tool calls at all - but a future caller with
    /// no declared focus should see everything rather than nothing).
    pub fn defs_for(&self, focus: &[&str]) -> Vec<ToolDef> {
        if focus.is_empty() {
            return self.defs();
        }
        self.tools
            .iter()
            .filter(|t| focus.contains(&t.name()))
            .map(|t| ToolDef::new(t.name(), t.description(), t.parameters()))
            .collect()
    }

    pub fn names(&self) -> Vec<&'static str> {
        self.tools.iter().map(|t| t.name()).collect()
    }

    /// Validate + execute. Central choke point for scope and offensive gating.
    pub async fn execute(
        &self,
        name: &str,
        input: serde_json::Value,
        ctx: &ToolCtx,
    ) -> anyhow::Result<ToolOutput> {
        ctx.note_tool_call();
        let cache_key = cache_key(name, &input);
        if let Some(key) = &cache_key {
            if let Some(hit) = ctx.cache_get(key) {
                ctx.event(
                    "info",
                    "tool",
                    &format!("{name}: cache hit (no new request)"),
                    Some(json!({"tool": name, "cache": "hit"})),
                );
                return Ok(hit);
            }
        }
        let tool = self
            .get(name)
            .with_context(|| format!("unknown tool `{name}` (available: {:?})", self.names()))?;

        if tool.requires_offensive() && !ctx.offensive {
            anyhow::bail!(
                "tool `{name}` performs active attacks and is disabled; re-run with --offensive"
            );
        }

        tracing::info!(tool = name, args = %input, "executing tool");
        let out = tool.execute(input, ctx).await?;
        if out.ok {
            if let Some(key) = cache_key {
                ctx.cache_put(key, out.clone());
            }
        }
        ctx.event(
            if out.ok { "info" } else { "warn" },
            "tool",
            &format!("{name}: {}", out.summary),
            Some(json!({"tool": name, "ok": out.ok})),
        );
        Ok(out)
    }
}

/// Cache key for a deterministic read-only call. State-changing requests,
/// injection probes, and relay checks are never cached: replaying a decision
/// from a different time can turn a proof into a false one.
fn cache_key(name: &str, input: &serde_json::Value) -> Option<String> {
    let safe = match name {
        "dns_lookup" | "port_scan" | "tls_inspect" | "tls_versions" | "http_probe"
        | "postgres_probe" | "smtp_probe" | "tcp_banner" | "subdomain_enum" => true,
        "http_request" => matches!(
            input.get("method").and_then(|v| v.as_str()),
            None | Some("GET") | Some("HEAD") | Some("OPTIONS")
        ),
        _ => false,
    };
    safe.then(|| {
        format!(
            "{name}|{}",
            serde_json::to_string(input).unwrap_or_default()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_core::budget::Budget;
    use lantern_core::scope::Scope;
    use lantern_core::storage::Db;

    fn make(offensive: bool, allow: &str) -> (Registry, ToolCtx) {
        let root = std::env::temp_dir().join(format!(
            "lantern-reg-{}-{}",
            std::process::id(),
            allow.replace(',', "_")
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(root);
        config.paths.ensure().unwrap();
        config.allowlist = allow
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        let db = Db::open(&config.paths.db()).unwrap();
        let budget = Budget::new(config.data_cap_bytes, 0);
        let scope = Scope::parse("0.0.0.0/0").unwrap();
        let ctx = ToolCtx::new(
            Arc::new(config.clone()),
            Arc::new(db),
            Arc::new(budget),
            Arc::new(scope),
            None,
            offensive,
        )
        .unwrap();
        (Registry::new(&config).unwrap(), ctx)
    }

    #[test]
    fn only_deterministic_reads_are_cacheable() {
        assert!(cache_key("dns_lookup", &json!({"host":"example.com"})).is_some());
        assert!(cache_key("http_probe", &json!({"url":"https://example.com"})).is_some());
        assert!(cache_key(
            "http_request",
            &json!({"url":"https://example.com","method":"GET"})
        )
        .is_some());
        assert!(cache_key(
            "http_request",
            &json!({"url":"https://example.com","method":"POST"})
        )
        .is_none());
        assert!(cache_key("sqli_probe", &json!({"url":"https://example.com"})).is_none());
        assert!(cache_key("idor_probe", &json!({"url":"https://example.com"})).is_none());
    }

    #[test]
    fn native_tools_are_always_registered_and_typed() {
        let (reg, _ctx) = make(false, "");
        for name in [
            "port_scan",
            "dns_lookup",
            "subdomain_enum",
            "waf_fingerprint",
            "secret_scan",
            "api_schema_scan",
            "graphql_introspect",
            "delegate_task",
            "http_probe",
            "tls_inspect",
            "whois",
            "triage_finding",
            "dir_bruteforce",
            "web_search",
            "skill_list",
            "skill_load",
            "memory_search",
            "memory_store",
            "ask_operator",
            "plan_patch",
            "code_run",
        ] {
            let t = reg.get(name).unwrap_or_else(|| panic!("missing {name}"));
            assert!(!t.name().is_empty());
            assert!(!t.description().is_empty());
            assert!(
                t.parameters().is_object(),
                "{name} params must be an object"
            );
        }
        // Sorted, deduped, model-facing defs exist.
        let defs = reg.defs();
        assert!(defs.len() >= 9);
        let mut names: Vec<_> = defs.iter().map(|d| d.name.clone()).collect();
        names.sort();
        let before = names.clone();
        names.dedup();
        assert_eq!(before, names, "duplicate tool names");
    }

    #[test]
    fn defs_for_filters_to_the_given_focus() {
        let (reg, _ctx) = make(false, "nmap,sqlmap");
        let all = reg.defs();
        let scoped = reg.defs_for(&["port_scan", "dns_lookup"]);
        assert_eq!(scoped.len(), 2);
        assert!(scoped
            .iter()
            .all(|d| d.name == "port_scan" || d.name == "dns_lookup"));
        assert!(
            scoped.len() < all.len(),
            "a focused set must be smaller than the full registry"
        );

        // Empty focus falls back to everything (no caller currently passes
        // this, but it must fail open to "see everything" rather than
        // silently hiding every tool from a role nobody scoped).
        assert_eq!(reg.defs_for(&[]).len(), all.len());

        // A name not in the registry at all is simply absent from the
        // result, not an error.
        let scoped = reg.defs_for(&["port_scan", "no_such_tool"]);
        assert_eq!(scoped.len(), 1);
    }

    #[test]
    fn host_tools_respect_allowlist() {
        let (reg, _ctx) = make(false, "nmap,tcpdump");
        assert!(reg.host_tool("nmap").is_some());
        assert!(reg.host_tool("tcpdump").is_some());
        assert!(reg.host_tool("sqlmap").is_none(), "not allowlisted here");
        assert!(reg.get("host_nmap").is_some());
        assert!(reg.get("host_sqlmap").is_none());
    }

    #[tokio::test]
    async fn offensive_gate_blocks_active_tools() {
        let (reg, ctx) = make(false, "sqlmap,hydra");
        // Registry-level gate fires before anything is executed.
        let err = reg
            .execute("host_sqlmap", json!({"url": "http://10.0.0.1/"}), &ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("--offensive"), "got: {err}");

        // With --offensive the gate opens (execution itself needs a real target,
        // so we only assert the refusal changes).
        let (reg2, ctx2) = make(true, "sqlmap,hydra");
        assert!(reg2.get("host_sqlmap").is_some());
        assert!(ctx2.offensive);
    }

    #[tokio::test]
    async fn unknown_tool_lists_alternatives() {
        let (reg, ctx) = make(false, "");
        let err = reg.execute("nope", json!({}), &ctx).await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("unknown tool"), "{msg}");
        assert!(msg.contains("port_scan"), "should list what exists: {msg}");
    }
}
