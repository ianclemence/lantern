

pub mod ad_graph;
pub mod api_schema;
pub mod beacon;
pub mod browser;
pub mod brute_force;
pub mod browser_cdp;
pub mod arsenal;
pub mod ask;
pub mod cloud_posture;
pub mod catalogue_run;
pub mod code;
pub mod container_expose;
pub mod cve_match;
pub mod crypto_exploit;
pub mod crypto_audit;
pub mod delegate;
pub mod dirb;
pub mod exploit;
pub mod protocol_tools;
pub mod discovery;
pub mod evidence;
pub mod dns;
pub mod exfil;
pub mod form_brute;
pub mod graphql_introspect;
pub mod host;
pub mod http_probe;
pub mod http_request;
pub mod install;
pub mod intrusion_sweep;
pub mod js_analyze;
pub mod kerberos_enum;
pub mod jwt;
pub mod ntlm_spray;
pub mod ops;
pub mod knowledge;
pub mod llm_probe;
pub mod logic_probe;
pub mod lateral;
pub mod mcp_scan;
pub mod plan;
pub mod phish;
pub mod phish_proxy;
pub mod port_scan;
pub mod protocol_probe;
pub mod rea_tools;
pub mod spoof_audit;
pub mod search;
pub mod secret_scan;
pub mod service_probe;
pub mod skills;
pub mod subdomains;
pub mod umber_finch;
pub mod tls_inspect;
pub mod tls_probe;
pub mod triage;
pub mod waf_fingerprint;
pub mod web_crawl;
pub mod web_probe;
pub mod whois;
pub mod wordlist;

pub fn str_field(input: &serde_json::Value, key: &str) -> anyhow::Result<String> {
    input
        .get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("missing required field `{key}`"))
}

pub fn opt_str_field(input: &serde_json::Value, key: &str) -> Option<String> {
    input
        .get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn opt_u64(input: &serde_json::Value, key: &str, default: u64) -> u64 {
    input.get(key).and_then(|v| v.as_u64()).unwrap_or(default)
}

pub(crate) fn headers_json(headers: &reqwest::header::HeaderMap) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for (name, value) in headers.iter() {
        let key = name.as_str().to_ascii_lowercase();
        let value = value.to_str().unwrap_or("").to_string();
        match map.get_mut(&key) {
            Some(serde_json::Value::String(existing)) => {
                existing.push_str(", ");
                existing.push_str(&value);
            }
            _ => {
                map.insert(key, serde_json::Value::String(value));
            }
        }
    }
    serde_json::Value::Object(map)
}

#[cfg(test)]
pub(crate) fn test_root(prefix: &str) -> std::path::PathBuf {
    let thread = std::thread::current()
        .name()
        .unwrap_or("main")
        .replace("::", "_");
    std::env::temp_dir().join(format!("lantern-{prefix}-{}-{thread}", std::process::id()))
}

#[cfg(test)]
pub(crate) use crate::ctx::ToolCtx;
#[cfg(test)]
pub(crate) fn test_ctx() -> ToolCtx {
    test_ctx_scoped("0.0.0.0/0, ::0/0, localhost, *.example.com")
}

#[cfg(test)]
pub(crate) fn test_ctx_off() -> ToolCtx {
    let mut c = test_ctx_scoped("0.0.0.0/0, ::0/0, localhost, *.example.com");
    c.offensive = false;
    c
}

#[cfg(test)]
pub(crate) fn test_ctx_scoped(scope: &str) -> ToolCtx {
    use lantern_core::budget::Budget;
    use lantern_core::config::{Config, Paths};
    use lantern_core::scope::Scope;
    use lantern_core::storage::Db;
    use std::sync::Arc;

    let root = test_root("toolctx");
    let _ = std::fs::remove_dir_all(&root);
    let mut config = Config::load().expect("config");
    config.paths = Paths::new(root);
    config.paths.ensure().expect("dirs");
    let db = Db::open(&config.paths.db()).expect("db");
    let flow_id = format!("flw_test_{}", std::process::id());
    let _ = db.create_flow(
        &flow_id,
        "example.com",
        "example.com",
        &serde_json::json!({"test": true}),
    );
    let budget = Budget::new(config.data_cap_bytes, 0);
    let scope = Scope::parse(scope).expect("scope");
    ToolCtx::new(
        Arc::new(config),
        Arc::new(db),
        Arc::new(budget),
        Arc::new(scope),
        Some(flow_id),
        true,
    )
    .expect("ctx")
}
pub mod win_beacon;
