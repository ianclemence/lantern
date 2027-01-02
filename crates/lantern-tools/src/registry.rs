

use crate::ctx::ToolCtx;
use anyhow::Context;
use lantern_core::config::Config;
use lantern_llm::provider::ToolDef;
use serde_json::json;
use std::path::PathBuf;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

#[derive(Debug, Clone)]
pub struct ToolOutput {
    
    pub summary: String,
    
    pub data: serde_json::Value,
    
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

pub trait Tool: Send + Sync {
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    
    fn parameters(&self) -> serde_json::Value;

    fn requires_offensive(&self) -> bool {
        false
    }

    fn cacheable(&self, input: &serde_json::Value) -> bool {
        matches!(
            self.name(),
            "dns_lookup" | "port_scan" | "tls_inspect" | "tls_versions" | "http_probe"
                | "postgres_probe" | "smtp_probe" | "tcp_banner" | "subdomain_enum"
        ) || self.name() == "http_request"
            && matches!(
                input.get("method").and_then(|v| v.as_str()),
                None | Some("GET") | Some("HEAD") | Some("OPTIONS")
            )
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>>;
}

#[derive(Debug, Clone)]
pub struct HostToolEntry {
    pub binary: &'static str,
    pub description: &'static str,
    pub offensive: bool,
    pub default_args: Vec<String>,
}

pub struct Registry {

    tools: Arc<Mutex<Vec<Arc<dyn Tool>>>>,
    index: RwLock<HashMap<String, Arc<dyn Tool>>>,
    schemas: Arc<Mutex<HashMap<String, serde_json::Value>>>,
    host: Vec<HostToolEntry>,
    allowlist: Vec<String>,
}

pub const FULL_SCHEMA_FOCUS: usize = 6;
pub const TOOL_SCHEMA_NAME: &str = "tool_schema";
const INDEX_DESCRIPTION_CHARS: usize = 40;
const TOOL_SCHEMA_DESCRIPTION: &str =
    "Return the full JSON argument schema of one registered tool, looked up by name";

pub struct FocusedTools {
    pub defs: Vec<ToolDef>,
    pub index_only: Vec<String>,
}

fn tool_schema_parameters() -> serde_json::Value {
    json!({
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "description": "the tool name to fetch the schema of"
            }
        },
        "required": ["name"]
    })
}

pub fn tool_schema_def() -> ToolDef {
    ToolDef::new(
        TOOL_SCHEMA_NAME,
        TOOL_SCHEMA_DESCRIPTION,
        tool_schema_parameters(),
    )
}

fn index_description(description: &str) -> String {
    let mut out: String = description.chars().take(INDEX_DESCRIPTION_CHARS).collect();
    if out.chars().count() < description.chars().count() {
        out.push('…');
    }
    out
}

pub struct ToolSchema {
    tools: Arc<Mutex<Vec<Arc<dyn Tool>>>>,
    schemas: Arc<Mutex<HashMap<String, serde_json::Value>>>,
}

impl Tool for ToolSchema {
    fn name(&self) -> &'static str {
        TOOL_SCHEMA_NAME
    }

    fn description(&self) -> &'static str {
        TOOL_SCHEMA_DESCRIPTION
    }

    fn parameters(&self) -> serde_json::Value {
        tool_schema_parameters()
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let name = input
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if name.is_empty() {
                return Ok(ToolOutput::failed(
                    "tool_schema needs the `name` of the tool to fetch",
                ));
            }
            let cached = self
                .schemas
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(name)
                .cloned();
            if let Some(parameters) = cached {
                ctx.mark_schema_known(name);
                return Ok(ToolOutput::ok(
                    format!("schema of {name}"),
                    json!({"tool": name, "parameters": parameters, "cached": true}),
                ));
            }
            let tools = self.tools.lock().unwrap_or_else(|e| e.into_inner());
            match tools.iter().find(|t| t.name() == name) {
                Some(tool) => {
                    let parameters = tool.parameters();
                    self.schemas
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(name.to_string(), parameters.clone());
                    ctx.mark_schema_known(name);
                    Ok(ToolOutput::ok(
                        format!("schema of {name}"),
                        json!({"tool": name, "parameters": parameters, "cached": true}),
                    ))
                }
                None => Ok(ToolOutput::failed(format!(
                    "unknown tool `{name}`; pick a name from your tool list"
                ))),
            }
        })
    }
}

impl Registry {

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
            Arc::new(crate::tools::browser::BrowserOpen),
            Arc::new(crate::tools::browser::BrowserSnapshot),
            Arc::new(crate::tools::browser::BrowserClick),
            Arc::new(crate::tools::browser::BrowserType),
            Arc::new(crate::tools::browser::BrowserEval),
            Arc::new(crate::tools::browser::BrowserScreenshot),
            Arc::new(crate::tools::browser::BrowserGet),
            Arc::new(crate::tools::browser::BrowserClose),
            Arc::new(crate::tools::browser::BrowserSelect),
            Arc::new(crate::tools::browser::BrowserWait),
            Arc::new(crate::tools::browser::BrowserFrames),
            Arc::new(crate::tools::browser::BrowserTurnstile),
            Arc::new(crate::tools::brute_force::BruteForce),
            Arc::new(crate::tools::spoof_audit::SpoofAudit),
            Arc::new(crate::tools::beacon::BeaconDeploy),
            Arc::new(crate::tools::beacon::BeaconIngest),
            Arc::new(crate::tools::beacon::BeaconStatus),
            Arc::new(crate::tools::beacon::BeaconJobs),
            Arc::new(crate::tools::beacon::BeaconPivot),
            Arc::new(crate::tools::lateral::LateralExec),
            Arc::new(crate::tools::logic_probe::LogicProbe),
            Arc::new(crate::tools::phish::PhishCampaign),
            Arc::new(crate::tools::phish::PhishResults),
            Arc::new(crate::tools::llm_probe::LlmProbe),
            Arc::new(crate::tools::mcp_scan::McpScan),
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
            Arc::new(crate::tools::cve_match::CveMatch),
            Arc::new(crate::tools::exploit::ExploitRun),
            Arc::new(crate::tools::search::WebSearch),
            Arc::new(crate::tools::skills::SkillList),
            Arc::new(crate::tools::skills::SkillLoad),
            Arc::new(crate::tools::knowledge::MemorySearch),
            Arc::new(crate::tools::knowledge::MemoryStore),
            Arc::new(crate::tools::ops::OpsClassify),
            Arc::new(crate::tools::ops::OpsNext),
            Arc::new(crate::tools::ops::OpsState),
            Arc::new(crate::tools::ops::CashierCheck),
            Arc::new(crate::tools::ops::IdentityPlan),
            Arc::new(crate::tools::ops::Egress),
            Arc::new(crate::tools::ask::AskOperator),
            Arc::new(crate::tools::plan::PlanPatch),
            Arc::new(crate::tools::code::CodeRun),
            Arc::new(crate::tools::arsenal::ArsenalLookup),
            Arc::new(crate::tools::install::ToolInstall),
            Arc::new(crate::tools::web_probe::CorsProbe),
            Arc::new(crate::tools::web_probe::CrlfProbe),
            Arc::new(crate::tools::web_probe::XxeProbe),
            Arc::new(crate::tools::catalogue_run::CatalogueRun),
            Arc::new(crate::tools::umber_finch::UmberFinch),
            Arc::new(crate::tools::rea_tools::ReaAnalyze),
            Arc::new(crate::tools::form_brute::FormBrute),
            Arc::new(crate::tools::ntlm_spray::NtlmSpray),
            Arc::new(crate::tools::kerberos_enum::KerberosEnum),
            Arc::new(crate::tools::ad_graph::AdGraph),
            Arc::new(crate::tools::win_beacon::WinBeaconDeploy),
            Arc::new(crate::tools::win_beacon::WinBeaconCredSurface),
            Arc::new(crate::tools::phish_proxy::PhishProxy),
            Arc::new(crate::tools::crypto_exploit::CryptoExploit),
            Arc::new(crate::tools::crypto_audit::CryptoAudit),
            Arc::new(crate::tools::exfil::Exfil),
            Arc::new(crate::tools::intrusion_sweep::IntrusionSweep),
            Arc::new(crate::tools::evidence::EvidenceBody),
            Arc::new(crate::tools::evidence::CampaignTool),
            Arc::new(crate::tools::evidence::ProfileDetect),
            Arc::new(crate::tools::evidence::InvariantCheck),
            Arc::new(crate::tools::discovery::DiscoverySweep),
            Arc::new(crate::tools::protocol_tools::GrpcWebCall),
            Arc::new(crate::tools::protocol_tools::OidcHelper),
            Arc::new(crate::tools::protocol_tools::LeakLookup),
        ];
        tools.sort_by_key(|t| t.name());

        let schemas: Arc<Mutex<HashMap<String, serde_json::Value>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let shared: Arc<Mutex<Vec<Arc<dyn Tool>>>> = Arc::new(Mutex::new(tools));
        shared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::new(ToolSchema {
                tools: Arc::clone(&shared),
                schemas: Arc::clone(&schemas),
            }));

        let all_host = crate::tools::host::host_tools();
        let allowlist: Vec<String> = config.allowlist.iter().cloned().collect();
        let host: Vec<HostToolEntry> = all_host
            .into_iter()
            .filter(|h| crate::tools::host::allowlist_covers(&allowlist, h.binary))
            .collect();

        for h in &host {
            shared
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(Arc::new(crate::tools::host::HostTool { entry: h.clone() }));
        }

        let index = {
            let map = shared
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .map(|t| (t.name().to_string(), Arc::clone(t)))
                .collect::<HashMap<_, _>>();
            RwLock::new(map)
        };
        Ok(Self {
            tools: shared,
            index,
            schemas,
            host,
            allowlist,
        })
    }

    pub fn register_host_tool(&self, binary: &str) -> bool {
        let Some(entry) = crate::tools::host::host_tools()
            .into_iter()
            .find(|h| h.binary == binary)
        else {
            return false;
        };
        let mut tools = self.tools.lock().unwrap_or_else(|e| e.into_inner());
        let name = crate::tools::host::host_tool_name(binary);
        if tools.iter().any(|t| t.name() == name) {
            return true;
        }
        let tool: Arc<dyn Tool> = Arc::new(crate::tools::host::HostTool { entry });
        if let Some(existing) = self.index.read().unwrap_or_else(|e| e.into_inner()).get(name) {
            tools.push(existing.clone());
        } else {
            self.index
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(name.to_string(), tool.clone());
            tools.push(tool);
        }
        tools.sort_by_key(|t| t.name());
        true
    }

    pub fn installable_host_binaries(&self) -> Vec<String> {
        crate::tools::host::host_tools()
            .into_iter()
            .map(|h| h.binary.to_string())
            .collect()
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn Tool>> {
        self.index
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
    }

    pub fn tools(&self) -> Vec<Arc<dyn Tool>> {
        self.tools.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn host_tool(&self, binary: &str) -> Option<&HostToolEntry> {
        self.host.iter().find(|h| h.binary == binary)
    }

    pub fn allowlist(&self) -> &[String] {
        &self.allowlist
    }

    pub fn defs(&self) -> Vec<ToolDef> {
        let tools = self.tools.lock().unwrap_or_else(|e| e.into_inner()).clone();
        tools
            .iter()
            .map(|t| ToolDef::new(t.name(), t.description(), self.schema_for(t.as_ref())))
            .collect()
    }

    fn schema_for(&self, tool: &dyn Tool) -> serde_json::Value {
        let name = tool.name();
        if let Some(found) = self
            .schemas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
        {
            return found;
        }
        let schema = tool.parameters();
        self.schemas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_string(), schema.clone());
        schema
    }

    pub fn defs_for(&self, focus: &[&str]) -> Vec<ToolDef> {
        if focus.is_empty() {
            return self.defs();
        }
        self.tools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|t| focus.contains(&t.name()))
            .map(|t| ToolDef::new(t.name(), t.description(), self.schema_for(t.as_ref())))
            .collect()
    }

    pub fn defs_index(&self) -> Vec<ToolDef> {
        self.tools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|t| ToolDef::new(t.name(), &index_description(t.description()), json!({})))
            .collect()
    }

    pub fn defs_index_for(&self, focus: &[&str]) -> Vec<ToolDef> {
        if focus.is_empty() {
            return Vec::new();
        }
        self.tools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|t| focus.contains(&t.name()))
            .map(|t| {
                ToolDef::new(t.name(), &index_description(t.description()), json!({}))
            })
            .collect()
    }

    pub fn focused_tools(&self, focus: &[&str]) -> FocusedTools {
        if focus.is_empty() {
            return FocusedTools {
                defs: self.defs(),
                index_only: Vec::new(),
            };
        }
        let core = focus.len().min(FULL_SCHEMA_FOCUS);
        let (head, tail) = focus.split_at(core);
        let mut defs = self.defs_for(head);
        defs.push(tool_schema_def());
        let head_names: std::collections::HashSet<&str> = head.iter().copied().collect();
        let mut seen = std::collections::HashSet::new();
        let mut index_only = Vec::new();
        for d in self.defs_index_for(tail) {
            if defs.iter().any(|e| e.name == d.name) {
                continue;
            }
            if head_names.contains(d.name.as_str()) || !seen.insert(d.name.clone()) {
                continue;
            }
            index_only.push(d.name.clone());
            defs.push(d);
        }
        FocusedTools { defs, index_only }
    }

    pub fn names(&self) -> Vec<&'static str> {
        self.tools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|t| t.name())
            .collect()
    }

    fn repair_input(
        &self,
        name: &str,
        schema: &serde_json::Value,
        input: serde_json::Value,
        ctx: &ToolCtx,
    ) -> (serde_json::Value, Option<String>) {
        let mut value = match input {
            serde_json::Value::Null => json!({}),
            other => other,
        };
        if !value.is_object() {
            return (
                value,
                Some(format!(
                    "invalid arguments for `{name}`: expected a JSON object matching the schema"
                )),
            );
        }
        let props = schema
            .get("properties")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        let active = ctx.active_target();
        if let Some(active) = active {
            let host = lantern_core::scope::authority_host(&active);
            let obj = value.as_object_mut().unwrap();
            for field in ["target", "host", "domain", "url"] {
                if !props.contains_key(field) {
                    continue;
                }
                let empty = obj
                    .get(field)
                    .map(|v| v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty()))
                    .unwrap_or(true);
                if !empty {
                    continue;
                }
                let fill = match field {
                    "target" => active.clone(),
                    "host" | "domain" => host.clone(),
                    "url" => {
                        if active.contains("://") {
                            active.clone()
                        } else {
                            format!("https://{host}/")
                        }
                    }
                    _ => continue,
                };
                if !fill.is_empty() {
                    obj.insert(field.to_string(), json!(fill));
                }
            }
        }
        let required: Vec<String> = schema
            .get("required")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(obj) = value.as_object_mut() {
            for key in &required {
                let missing = obj
                    .get(key)
                    .map(|v| {
                        v.is_null()
                            || v.as_str().is_some_and(|s| s.trim().is_empty())
                    })
                    .unwrap_or(true);
                if missing {
                    let ty = props
                        .get(key)
                        .and_then(|p| p.get("type"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("value");
                    let desc = props
                        .get(key)
                        .and_then(|p| p.get("description"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    return (
                        value,
                        Some(format!(
                            "invalid arguments for `{name}`: missing required `{key}` ({ty}{}). Pass it or set the active target.",
                            if desc.is_empty() { String::new() } else { format!(": {desc}") }
                        )),
                    );
                }
            }
            for (key, spec) in &props {
                let Some(current) = obj.get(key).cloned() else {
                    continue;
                };
                if current.is_null() {
                    continue;
                }
                let expected = spec.get("type").and_then(|v| v.as_str()).unwrap_or("");
                let ok = match expected {
                    "string" => current.is_string(),
                    "integer" => current.is_u64() || current.is_i64(),
                    "number" => current.is_number(),
                    "boolean" => current.is_boolean(),
                    "array" => current.is_array(),
                    "object" => current.is_object(),
                    _ => true,
                };
                if !ok {
                    let coerced = match (expected, &current) {
                        ("integer", serde_json::Value::String(s)) => {
                            s.trim().parse::<i64>().ok().map(|n| json!(n))
                        }
                        ("number", serde_json::Value::String(s)) => {
                            s.trim().parse::<f64>().ok().map(|n| json!(n))
                        }
                        ("boolean", serde_json::Value::String(s)) => match s.trim() {
                            "true" => Some(json!(true)),
                            "false" => Some(json!(false)),
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(fixed) = coerced {
                        obj.insert(key.clone(), fixed);
                    } else {
                        return (
                            value,
                            Some(format!(
                                "invalid arguments for `{name}`: `{key}` must be {expected}, got {}",
                                current
                            )),
                        );
                    }
                }
                if let Some(allowed) = spec.get("enum").and_then(|v| v.as_array()) {
                    let val = obj.get(key).cloned().unwrap_or(serde_json::Value::Null);
                    if !allowed.iter().any(|a| a == &val) {
                        let opts: Vec<String> = allowed
                            .iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect();
                        return (
                            value,
                            Some(format!(
                                "invalid arguments for `{name}`: `{key}` must be one of [{}] (closed {name} enum), got {val}",
                                opts.join(", ")
                            )),
                        );
                    }
                }
            }
        }
        (value, None)
    }

    pub async fn execute(
        &self,
        name: &str,
        input: serde_json::Value,
        ctx: &ToolCtx,
    ) -> anyhow::Result<ToolOutput> {
        ctx.note_tool_call();
        let tool = self
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("unknown tool `{name}` (available: {:?})", self.names()))?;
        let schema = self.schema_for(tool.as_ref());
        let (input, schema_error) = self.repair_input(name, &schema, input, ctx);
        if let Some(message) = schema_error {
            ctx.event(
                "warn",
                "tool",
                &format!("{name}: {message}"),
                Some(json!({"tool": name, "schema_error": true})),
            );
            anyhow::bail!(message);
        }
        let cacheable = tool.cacheable(&input);
        let cache_key = cacheable.then(|| {
            format!(
                "{name}|{}",
                serde_json::to_string(&input).unwrap_or_default()
            )
        });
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

#[cfg(test)]

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_core::budget::Budget;
    use lantern_core::scope::Scope;
    use lantern_core::storage::Db;

    fn make(offensive: bool, allow: &str) -> (Registry, ToolCtx) {

        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let thread = std::thread::current()
            .name()
            .unwrap_or("main")
            .replace("::", "_");

        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in allow.bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        let root = std::env::temp_dir().join(format!(
            "lantern-reg-{}-{}-{seq}-{h:016x}",
            std::process::id(),
            thread,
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
        let (reg, _ctx) = make(false, "");
        let dns = reg.get("dns_lookup").unwrap();
        assert!(dns.cacheable(&json!({"host":"example.com"})));
        let probe = reg.get("http_probe").unwrap();
        assert!(probe.cacheable(&json!({"url":"https://example.com"})));
        let request = reg.get("http_request").unwrap();
        assert!(request.cacheable(&json!({"url":"https://example.com","method":"GET"})));
        assert!(!request.cacheable(&json!({"url":"https://example.com","method":"POST"})));
        let sqli = reg.get("sqli_probe").unwrap();
        assert!(!sqli.cacheable(&json!({"url":"https://example.com"})));
        let idor = reg.get("idor_probe").unwrap();
        assert!(!idor.cacheable(&json!({"url":"https://example.com"})));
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
            "tool_install",
        ] {
            let t = reg.get(name).unwrap_or_else(|| panic!("missing {name}"));
            assert!(!t.name().is_empty());
            assert!(!t.description().is_empty());
            assert!(
                t.parameters().is_object(),
                "{name} params must be an object"
            );
        }
        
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

        assert_eq!(reg.defs_for(&[]).len(), all.len());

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
    async fn tool_install_is_gated_and_closed() {
        
        let (reg, ctx) = make(false, "nmap");
        let err = reg
            .execute("tool_install", json!({"binary": "yara"}), &ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("allowlist"), "got: {err}");
        assert!(err.contains("LANTERN_ALLOWLIST"), "got: {err}");

        let (reg, ctx) = make(false, "nmap,yara");
        let err = reg
            .execute("tool_install", json!({"binary": "yara"}), &ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("--interactive"), "got: {err}");

        let (reg, mut ctx) = make(false, "nmap,evil");
        ctx.interactive = true;
        let err = reg
            .execute("tool_install", json!({"binary": "evil"}), &ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("closed tool_install enum"), "got: {err}");
    }

    #[test]
    fn registering_a_host_tool_makes_it_callable() {
        let (reg, _ctx) = make(false, "nmap");
        assert!(reg.get("host_wafw00f").is_none(), "not allowlisted");

        assert!(!reg.register_host_tool("no_such_binary"));

        assert!(reg.register_host_tool("wafw00f"));
        assert!(reg.get("host_wafw00f").is_some());
        assert!(reg.defs().iter().any(|d| d.name == "host_wafw00f"));
    }

    #[tokio::test]
    async fn offensive_gate_blocks_active_tools() {
        let (reg, ctx) = make(false, "sqlmap,hydra");
        
        let err = reg
            .execute("host_sqlmap", json!({"url": "http://10.0.0.1/"}), &ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("--offensive"), "got: {err}");

        let (reg2, ctx2) = make(true, "sqlmap,hydra");
        assert!(reg2.get("host_sqlmap").is_some());
        assert!(ctx2.offensive);
    }

    #[test]
    fn every_tool_schema_is_a_complete_contract() {
        let (reg, _ctx) = make(false, "sqlmap,hydra,subfinder,sslscan,wafw00f,dnsrecon,wfuzz,dirsearch,wig,yara,parameth,gitleaks,commix,jadx,bulk_extractor,vol,photon,GitHack.py,waybackpack,trufflehog,knockpy,git-dumper.sh");
        let mut names = std::collections::HashSet::new();
        for tool in reg.tools() {
            let name = tool.name();
            assert!(!name.is_empty(), "tool with empty name");
            assert!(names.insert(name.to_string()), "duplicate tool {name}");
            assert!(
                tool.description().chars().count() >= 20,
                "{name}: description too vague to steer selection: {:?}",
                tool.description()
            );
            let params = tool.parameters();
            assert_eq!(
                params.get("type").and_then(|v| v.as_str()),
                Some("object"),
                "{name}: parameters.type must be \"object\""
            );
            let props = params
                .get("properties")
                .and_then(|v| v.as_object())
                .unwrap_or_else(|| panic!("{name}: parameters.properties missing"));
            if let Some(required) = params.get("required").and_then(|v| v.as_array()) {
                for field in required {
                    let field = field.as_str().expect("required entries are strings");
                    assert!(
                        props.contains_key(field),
                        "{name}: required field `{field}` not in properties"
                    );
                }
            }
        }
        assert!(names.contains("arsenal_lookup"), "catalogue tool registered");
        assert!(names.contains("host_trufflehog"), "batch-6 tools registered");
    }

    #[tokio::test]
    async fn unknown_tool_lists_alternatives() {
        let (reg, ctx) = make(false, "");
        let err = reg.execute("nope", json!({}), &ctx).await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("unknown tool"), "{msg}");
        assert!(msg.contains("port_scan"), "should list what exists: {msg}");
    }

    #[test]
    fn defs_index_for_keeps_names_and_drops_the_schema_bulk() {
        let (reg, _ctx) = make(false, "nmap,sqlmap");
        let index = reg.defs_index_for(&["port_scan", "dns_lookup", "port_scan"]);
        assert_eq!(index.len(), 2, "registry tools are unique, focus dupes collapse");
        for d in &index {
            assert_eq!(d.parameters, json!({}), "{} must carry no schema", d.name);
            assert!(
                d.description.chars().count() <= INDEX_DESCRIPTION_CHARS + 1,
                "{} index description too long: {:?}",
                d.name,
                d.description
            );
        }
        let full = reg.defs_for(&["port_scan"]);
        assert!(
            full[0].parameters.get("properties").is_some(),
            "full defs keep the schema: {}",
            full[0].name
        );
        assert!(reg.defs_index_for(&[]).is_empty());
    }

    #[test]
    fn focused_tools_splits_core_from_index_only() {
        let (reg, _ctx) = make(false, "");
        let focus = [
            "dns_lookup",
            "port_scan",
            "whois",
            "http_probe",
            "tls_inspect",
            "web_crawl",
            "secret_scan",
            "dir_bruteforce",
            "cve_match",
            "dns_lookup",
        ];
        let focused = reg.focused_tools(&focus);
        assert_eq!(focused.defs.len(), 6 + 1 + 3, "core + tool_schema + unique index");
        assert!(focused
            .defs
            .iter()
            .any(|d| d.name == TOOL_SCHEMA_NAME && d.parameters != json!({})));
        assert_eq!(
            focused.index_only,
            vec![
                "cve_match".to_string(),
                "dir_bruteforce".to_string(),
                "secret_scan".to_string()
            ],
            "index-only follows the registry's name order"
        );
        let short = reg.focused_tools(&["memory_search", "ask_operator", "plan_patch"]);
        assert!(short.index_only.is_empty(), "focus under the core size stays full");
        assert!(short.defs.iter().any(|d| d.name == TOOL_SCHEMA_NAME));
        let everything = reg.focused_tools(&[]);
        assert_eq!(everything.defs.len(), reg.defs().len());
        assert!(everything.index_only.is_empty());
    }

    #[tokio::test]
    async fn tool_schema_returns_exactly_the_registry_schema() {
        let (reg, ctx) = make(false, "");
        assert!(reg.get(TOOL_SCHEMA_NAME).is_some(), "tool_schema is registered");
        let out = reg
            .execute(TOOL_SCHEMA_NAME, json!({"name": "port_scan"}), &ctx)
            .await
            .unwrap();
        assert!(out.ok, "{:?}", out.summary);
        assert_eq!(
            out.data["parameters"],
            reg.get("port_scan").unwrap().parameters(),
            "the served schema must be the registry's own"
        );
        let missing = reg
            .execute(TOOL_SCHEMA_NAME, json!({"name": "no_such_tool"}), &ctx)
            .await
            .unwrap();
        assert!(!missing.ok, "{:?}", missing.summary);
        let empty = reg
            .execute(TOOL_SCHEMA_NAME, json!({}), &ctx)
            .await
            .unwrap();
        assert!(!empty.ok, "{:?}", empty.summary);
    }
}
