//! Deterministic engagement helpers adapted into Lantern's own vocabulary:
//! hypothesis classification, surface ranking, snapshot diffing, the
//! seven-question triage gate, and a focused `hunt` runner.
//!
//! Everything except `hunt` is a pure function over operator-supplied JSON, so
//! it costs nothing and is testable without a network or a model.

use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

/// One classified surface entry.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Ranked {
    pub target: String,
    pub score: i64,
    pub classes: Vec<String>,
    pub reasons: Vec<String>,
}

/// Map an asset/URL to the playbook classes worth testing.
pub fn classify(asset: &str) -> Vec<String> {
    let s = asset.to_ascii_lowercase();
    let mut out = BTreeSet::new();
    macro_rules! add {
        ($c:expr) => {
            out.insert($c.to_string());
        };
    }
    // Redirect/URL parameters are the classic SSRF/open-redirect pair.
    if [
        "redirect",
        "next=",
        "return",
        "callback",
        "continue=",
        "dest=",
        "url=",
        "uri=",
        "src=",
        "feed=",
        "webhook",
    ]
    .iter()
    .any(|k| s.contains(k))
    {
        add!("open-redirect");
        add!("ssrf");
    }
    if ["upload", "attachment", "file=", "import", "multipart"]
        .iter()
        .any(|k| s.contains(k))
    {
        add!("file-upload");
        add!("path-traversal");
    }
    if [
        "download",
        "export",
        "read",
        "view",
        "path=",
        "file=",
        "template=",
    ]
    .iter()
    .any(|k| s.contains(k))
    {
        add!("lfi");
    }
    if [
        "id=",
        "/id/",
        "uuid",
        "user_id",
        "account",
        "order",
        "invoice",
        "object",
        "/user/",
        "/users/",
        "/orders/",
        "/accounts/",
        "/items/",
    ]
    .iter()
    .any(|k| s.contains(k))
    {
        add!("idor");
    }
    if s.contains("product") {
        add!("sqli");
        add!("idor");
    }
    if s.contains("echo") || s.contains("msg=") || s.contains("message=") || s.contains("comment=")
    {
        add!("xss");
    }
    if s.contains("preview") || s.contains("fetch=") {
        add!("ssrf");
    }
    if s.contains("config") || s.contains("cors") {
        add!("cors");
        add!("api-misconfig");
    }
    if s.contains("graphql") {
        add!("graphql");
        add!("api-misconfig");
    }
    if s.contains("grpc") || s.contains(":443/") && s.contains("rpc") {
        add!("grpc");
    }
    if ["jwt", "token", "bearer", "claims"]
        .iter()
        .any(|k| s.contains(k))
    {
        add!("jwt-crypto");
        add!("session");
    }
    if [
        "login", "signin", "auth", "oauth", "saml", "sso", "mfa", "otp", "2fa",
    ]
    .iter()
    .any(|k| s.contains(k))
    {
        add!("auth-bypass");
        add!("session");
    }
    if ["reset", "forgot", "recover", "verification-code"]
        .iter()
        .any(|k| s.contains(k))
    {
        add!("forgot-password");
        add!("ato");
    }
    if [
        "admin", "internal", "debug", "actuator", "console", "manage",
    ]
    .iter()
    .any(|k| s.contains(k))
    {
        add!("api-misconfig");
        add!("idor");
    }
    if ["search", "?q=", "query", "sort", "order", "filter", "where"]
        .iter()
        .any(|k| s.contains(k))
    {
        add!("sqli");
        add!("nosqli");
        add!("xss");
    }
    if s.contains("xml") || s.contains("soap") || s.contains("saml") {
        add!("xxe");
    }
    if ["template", "render", "preview", "email"]
        .iter()
        .any(|k| s.contains(k))
    {
        add!("ssti");
    }
    if s.contains("ws://") || s.contains("wss://") || s.contains("websocket") {
        add!("websocket");
    }
    if s.contains("cache") || s.contains("cdn") {
        add!("cache-poison");
    }
    if [
        "/api/", "/v1/", "/v2/", "/v3/", "rest", "openapi", "swagger",
    ]
    .iter()
    .any(|k| s.contains(k))
    {
        add!("api-misconfig");
        add!("shadow-api");
    }
    if s.contains("next") || s.contains("_next") {
        add!("nextjs");
    }
    if s.contains("spring") || s.contains("actuator") {
        add!("springboot");
    }
    if s.contains("laravel") || s.contains("ignition") {
        add!("laravel");
    }
    if s.contains("aspx") || s.contains("asp.net") || s.contains("viewstate") {
        add!("aspnet");
    }
    if s.contains("sharepoint") || s.contains("_layouts") {
        add!("sharepoint");
    }
    if [
        "s3.",
        "bucket",
        "blob.core",
        "storage.googleapis",
        "gcs",
        "oss.",
    ]
    .iter()
    .any(|k| s.contains(k))
    {
        add!("cloud-misconfig");
    }
    if [
        "ci/",
        "jenkins",
        "github.com/",
        "gitlab",
        "actions",
        "runner",
    ]
    .iter()
    .any(|k| s.contains(k))
    {
        add!("cicd");
    }
    if [
        "llm",
        "prompt",
        "chat",
        "completion",
        "rag",
        "embedding",
        "vector",
        "agent",
    ]
    .iter()
    .any(|k| s.contains(k))
    {
        add!("llm-ai");
        add!("rag-vector");
    }
    if s.contains(".apk") || s.contains("android") {
        add!("apk-redteam");
    }
    if s.contains(".ipa") || s.contains("ios") {
        add!("ios-redteam");
    }
    if out.is_empty() {
        add!("misc");
    }
    out.into_iter().collect()
}

/// Which companion document a class lives in.
pub fn class_file(class: &str) -> &'static str {
    match class {
        "sqli"
        | "nosqli"
        | "xss"
        | "dom-xss"
        | "html-injection"
        | "csrf"
        | "clickjacking"
        | "cors"
        | "host-header"
        | "http-smuggling"
        | "cache-poison"
        | "open-redirect"
        | "file-upload"
        | "lfi"
        | "path-traversal"
        | "deserialization"
        | "race-condition"
        | "session"
        | "jwt-crypto"
        | "oauth"
        | "saml"
        | "mfa-bypass"
        | "ato"
        | "forgot-password"
        | "brute-force"
        | "captcha-bypass"
        | "business-logic"
        | "exceptional-conditions"
        | "websocket"
        | "subdomain"
        | "tls-network"
        | "rce"
        | "ssti"
        | "xxe"
        | "ldap"
        | "auth-bypass"
        | "misc" => "WEB-APPLICATIONS.md",
        "api-misconfig" | "idor" | "shadow-api" | "graphql" | "grpc" | "nextjs" | "nodejs"
        | "springboot" | "aspnet" | "laravel" | "sharepoint" | "spa-api" | "ntlm-info"
        | "enterprise-vpn" | "okta" | "m365-entra" | "vmware-vcenter" | "cicd" | "supply-chain" => {
            "API-AND-MODERN-STACKS.md"
        }
        "cloud-misconfig" | "iam-deep" | "k8s" => "CLOUD-AND-INFRASTRUCTURE.md",
        "llm-ai" | "rag-vector" | "web3" | "fintech" => "AI-AND-EMERGING.md",
        "apk-redteam" | "ios-redteam" | "endpoint" => "MOBILE-AND-ENDPOINT.md",
        "recon" | "osint" => "RECON-AND-OSINT.md",
        _ => "SKILL.md",
    }
}

fn item_target(item: &Value) -> Option<String> {
    match item {
        Value::String(s) => Some(s.clone()),
        Value::Object(o) => ["url", "target", "asset", "host", "endpoint", "path"]
            .iter()
            .find_map(|k| o.get(*k).and_then(Value::as_str))
            .map(str::to_string)
            .or_else(|| o.get("id").and_then(Value::as_i64).map(|i| i.to_string())),
        _ => None,
    }
}

fn item_text(item: &Value, key: &str) -> String {
    match item {
        Value::Object(o) => o.get(key).and_then(Value::as_str).unwrap_or("").to_string(),
        _ => String::new(),
    }
}

/// Rank a surface inventory. Input: an array of strings or objects with
/// `url`/`target` plus optional `tech`, `params`, `secrets`.
pub fn rank(input: &Value) -> Result<Vec<Ranked>> {
    let items = input
        .get("assets")
        .or_else(|| input.get("surface"))
        .unwrap_or(input);
    let Value::Array(items) = items else {
        bail!("expected an array of assets (or an object with an `assets` array)");
    };
    let mut out = Vec::new();
    for item in items {
        let Some(target) = item_target(item) else {
            continue;
        };
        let lower = target.to_ascii_lowercase();
        let tech = item_text(item, "tech").to_ascii_lowercase();
        let params = match item.get("params") {
            Some(Value::Array(a)) => a.len() as i64,
            Some(Value::String(s)) => {
                s.split(['&', ',', ' ']).filter(|p| !p.is_empty()).count() as i64
            }
            _ => lower.matches('=').count() as i64,
        };
        let secrets = item
            .get("secrets")
            .map(|s| match s {
                Value::Bool(b) => *b,
                Value::Number(n) => n.as_i64().unwrap_or(0) > 0,
                Value::Array(a) => !a.is_empty(),
                _ => false,
            })
            .unwrap_or(false);

        let mut score = 0i64;
        let mut reasons = Vec::new();
        if [
            "admin", "internal", "debug", "actuator", "console", "manage", "staging",
        ]
        .iter()
        .any(|k| lower.contains(k) || tech.contains(k))
        {
            score += 30;
            reasons.push("privileged/administrative surface".to_string());
        }
        if [
            "login", "auth", "oauth", "saml", "sso", "mfa", "token", "reset", "signup",
        ]
        .iter()
        .any(|k| lower.contains(k))
        {
            score += 20;
            reasons.push("identity surface".to_string());
        }
        if [
            "upload",
            "import",
            "export",
            "attachment",
            "download",
            "file",
        ]
        .iter()
        .any(|k| lower.contains(k))
        {
            score += 20;
            reasons.push("file handling".to_string());
        }
        if [
            "graphql", "grpc", "openapi", "swagger", "/api/", "/v1/", "/v2/",
        ]
        .iter()
        .any(|k| lower.contains(k))
        {
            score += 12;
            reasons.push("machine API".to_string());
        }
        if secrets {
            score += 40;
            reasons.push("secret material observed".to_string());
        }
        if params > 0 {
            let boost = (params * 4).min(20);
            score += boost;
            reasons.push(format!("{params} dynamic parameter(s)"));
        }
        for t in [
            "next",
            "spring",
            "laravel",
            "aspnet",
            "sharepoint",
            "node",
            "graphql",
            "grpc",
            "struts",
            "drupal",
            "wordpress",
        ] {
            if tech.contains(t) {
                score += 10;
                reasons.push(format!("{t} stack"));
                break;
            }
        }
        if ["id=", "uuid", "/id/", "order", "invoice", "account"]
            .iter()
            .any(|k| lower.contains(k))
        {
            score += 15;
            reasons.push("object reference".to_string());
        }
        let classes: Vec<String> = classify(&target)
            .into_iter()
            .chain(if tech.is_empty() {
                Vec::new()
            } else {
                classify(&tech)
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        out.push(Ranked {
            target,
            score,
            classes,
            reasons,
        });
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.target.cmp(&b.target)));
    Ok(out)
}

pub fn print_rank(input: &Value) -> Result<()> {
    let ranked = rank(input)?;
    if ranked.is_empty() {
        println!("no assets in the input");
        return Ok(());
    }
    for r in ranked {
        println!("{:>4}  {}", r.score, r.target);
        if !r.classes.is_empty() {
            println!("      classes: {}", r.classes.join(", "));
        }
        if !r.reasons.is_empty() {
            println!("      why:     {}", r.reasons.join("; "));
        }
    }
    Ok(())
}

/// Compare two snapshots. Each may be an array of strings/objects or an object
/// with an `assets` array.
pub fn diff(old: &Value, new: &Value) -> Result<(Vec<String>, Vec<String>)> {
    let collect = |v: &Value| -> BTreeSet<String> {
        let items = v.get("assets").or_else(|| v.get("surface")).unwrap_or(v);
        match items {
            Value::Array(a) => a.iter().filter_map(item_target).collect(),
            _ => BTreeSet::new(),
        }
    };
    let before = collect(old);
    let after = collect(new);
    let added = after.difference(&before).cloned().collect();
    let removed = before.difference(&after).cloned().collect();
    Ok((added, removed))
}

// ---------------------------------------------------------------------------
// Seven-question triage gate
// ---------------------------------------------------------------------------

pub use lantern_skills::triage::triage;

pub fn run_triage(path: Option<&Path>) -> Result<()> {
    let text = match path {
        Some(p) => {
            std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?
        }
        None => {
            use std::io::Read;
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s)?;
            s
        }
    };
    let value: Value = serde_json::from_str(&text).context("parsing the candidate as JSON")?;
    let gate = triage(&value);
    println!("gate: {}", gate.gate);
    println!(
        "answered: {}",
        if gate.answered.is_empty() {
            "(none)".into()
        } else {
            gate.answered.join(", ")
        }
    );
    println!(
        "missing:  {}",
        if gate.missing.is_empty() {
            "(none)".into()
        } else {
            gate.missing.join(", ")
        }
    );
    println!("{}", gate.note);
    if gate.gate == "fail" {
        bail!("candidate did not pass the triage gate");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Focused hunt runner
// ---------------------------------------------------------------------------

/// Run a focused assessment for one class, with the matching playbook loaded.
pub async fn hunt(
    config: lantern_core::config::Config,
    class: &str,
    target: &str,
    scope: &str,
    offensive: bool,
    steps: Option<usize>,
    dry_run: bool,
) -> Result<()> {
    let classes = if class.eq_ignore_ascii_case("auto") {
        classify(target)
    } else {
        vec![class.to_ascii_lowercase()]
    };
    if classes.is_empty() {
        bail!("no class to hunt");
    }
    let file = class_file(&classes[0]);
    let mut directive = String::new();
    directive.push_str("FOCUSED HUNT (authorised engagement).\n");
    directive.push_str(&format!(
        "Load the `offensive-testing` skill and read `{file}` before testing. Classes in scope: {}.\n",
        classes.join(", ")
    ));
    directive.push_str(&format!(
        "For each class, form one falsifiable hypothesis about {target}, take the smallest safe probe, and stop at the minimum effect that proves or disproves it. \
         Apply the seven-question gate to every candidate: boundary, preconditions, reproduction, observed result, impact, evidence, fix. \
         Do not report a scanner hit without a manual replay and a control. Stay strictly inside the declared scope; active techniques require the operator's --offensive grant.\n"
    ));
    let mut config = config;
    config.offensive = config.offensive || offensive;
    let agent = lantern_agent::AgentCtx::new(config, scope, dry_run)?;
    let roles = vec![
        lantern_agent::RoleId::Researcher,
        lantern_agent::RoleId::Pentester,
        lantern_agent::RoleId::Reflector,
    ];
    let mut opts = lantern_agent::FlowOptions::new(target, &agent.scope.render())
        .offensive(offensive)
        .roles(roles);
    opts.max_steps = steps;
    opts.directive = Some(directive);
    let outcome = lantern_agent::run_flow(&agent, opts).await?;
    println!("{}", crate::run::format_outcome(&agent, &outcome)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn classification_covers_the_common_surfaces() {
        assert!(classify("https://x/?redirect=https://evil").contains(&"open-redirect".to_string()));
        assert!(classify("https://x/upload").contains(&"file-upload".to_string()));
        assert!(classify("https://x/graphql").contains(&"graphql".to_string()));
        assert!(classify("https://x/api/v1/users/42").contains(&"idor".to_string()));
        assert!(classify("https://x/login").contains(&"auth-bypass".to_string()));
        assert_eq!(
            classify("https://x/").first().map(String::as_str),
            Some("misc")
        );
    }

    #[test]
    fn ranking_puts_secrets_and_admin_first() {
        let input = json!({"assets": [
            {"url": "https://x/public", "tech": "static"},
            {"url": "https://x/admin/users?id=1", "params": ["id"], "secrets": true},
            {"url": "https://x/upload", "tech": "nextjs"}
        ]});
        let ranked = rank(&input).unwrap();
        assert!(ranked[0].target.contains("admin"), "{ranked:?}");
        assert!(ranked[0].score > ranked[1].score);
    }

    #[test]
    fn diff_reports_additions_and_removals() {
        let old = json!(["https://x/a", "https://x/b"]);
        let new = json!(["https://x/b", "https://x/c"]);
        let (added, removed) = diff(&old, &new).unwrap();
        assert_eq!(added, vec!["https://x/c"]);
        assert_eq!(removed, vec!["https://x/a"]);
    }

    #[test]
    fn the_gate_requires_the_core_questions() {
        let thin = json!({"title": "x", "description": "something", "evidence": "a log line"});
        assert_eq!(triage(&thin).gate, "fail");

        let hold = json!({
            "boundary": "anonymous user reaches tenant data",
            "reproduction": "GET /api/orders/42 with no auth",
            "observed_result": "order belonging to another tenant returned",
            "impact": "cross-tenant read of order history",
            "evidence": "request/response pair captured"
        });
        assert_eq!(
            triage(&hold).gate,
            "hold",
            "fix is missing but core is present"
        );

        let full = json!({
            "boundary": "anonymous user reaches tenant data",
            "preconditions": "any valid order id",
            "reproduction": "GET /api/orders/42 with no auth",
            "observed_result": "order belonging to another tenant returned",
            "impact": "cross-tenant read of order history",
            "evidence": "request/response pair captured",
            "remediation": "authorize every object read against the caller's tenant"
        });
        assert_eq!(triage(&full).gate, "pass");
    }
}
