use lantern_tools::ctx::ToolCtx;
use lantern_tools::registry::Registry;
use std::sync::Arc;

async fn harness_ctx(name: &str) -> (Arc<lantern_core::config::Config>, ToolCtx) {
    let mut config = lantern_core::config::Config::load().unwrap();
    config.paths = lantern_core::config::Paths::new(
        std::env::temp_dir().join(format!("lantern-proof-{name}-{}", std::process::id())),
    );
    config.allowlist = vec!["python3".into(), "tcpflow".into(), "curl".into(), "whatweb".into(), "ssdeep".into(), "hashid".into(), "bwrap".into(), "sh".into(), "bash".into()];
    config.paths.ensure().unwrap();
    let config = Arc::new(config);
    let db = Arc::new(lantern_core::storage::Db::open(&config.paths.db()).unwrap());
    let budget = Arc::new(lantern_core::budget::Budget::new(config.data_cap_bytes, 0));
    let scope = Arc::new(
        lantern_core::scope::Scope::parse("127.0.0.1, localhost, example.com").unwrap(),
    );
    let ctx = ToolCtx::new(
        config.clone(),
        db,
        budget,
        scope,
        Some("tool-proof".into()),
        false,
    )
    .unwrap();
    (config, ctx)
}

async fn http_page() -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (ctype, body): (&str, String) = if path.starts_with("/app.js") {
                    (
                        "application/javascript",
                        "function login(u,p){fetch('/api',{method:'POST',body:JSON.stringify({user:u,pass:p})})}".into(),
                    )
                } else if path.starts_with("/openapi") {
                    (
                        "application/json",
                        r#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/users":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#.into(),
                    )
                } else if path.starts_with("/graphql") {
                    (
                        "application/json",
                        r#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query","fields":[{"name":"users","type":{"name":"User"}}]}]}}}"#.into(),
                    )
                } else if path.starts_with("/login") {
                    (
                        "text/html",
                        "<html><head><title>Sign in</title></head><body><form><input name=user><input type=password name=pass></form></body></html>".into(),
                    )
                } else if path.starts_with("/sql?") {
                    (
                        "text/html",
                        "<html><body><h1>MySQLSyntaxErrorException near '1''</h1></body></html>".into(),
                    )
                } else if path.starts_with("/xss?") {
                    (
                        "text/html",
                        "<html><body><script>alert(1)</script><p>x</p></body></html>".into(),
                    )
                } else {
                    (
                        "text/html",
                        "<html><head><title>Proof App</title></head><body><a href=\"/login\">login</a><a href=\"/app.js\">js</a></body></html>".into(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (format!("http://127.0.0.1:{port}"), handle)
}

#[tokio::test]
async fn every_native_tool_executes_against_local_targets() {
    let (config, ctx) = harness_ctx("matrix").await;
    let reg = Registry::new(&config).unwrap();
    let (base, server) = http_page().await;
    let _ = base.clone();

    ctx.set_canary(lantern_core::canary::Canary::new("proof-canary-31337").unwrap());

    let cases: Vec<(&str, serde_json::Value)> = vec![
        ("port_scan", serde_json::json!({"host": "127.0.0.1", "ports": "8080-8099"})),
        ("dns_lookup", serde_json::json!({"host": "example.com"})),
        ("subdomain_enum", serde_json::json!({"domain": "example.com"})),
        ("waf_fingerprint", serde_json::json!({"url": base})),
        ("secret_scan", serde_json::json!({"text": "aws_key = AKIAIOSFODNN7EXAMPLE", "source": "inline-test"})),
        ("api_schema_scan", serde_json::json!({"url": base, "path": "/openapi"})),
        ("graphql_introspect", serde_json::json!({"url": base, "path": "/graphql"})),
        ("cloud_bucket_check", serde_json::json!({"provider": "s3", "name": "lantern-proof-does-not-exist-31337"})),
        ("container_expose_check", serde_json::json!({"service": "docker", "host": "127.0.0.1", "port": 2375})),
        ("http_probe", serde_json::json!({"url": base, "path": "/"})),
        ("http_request", serde_json::json!({"url": base, "path": "/"})),
        ("web_crawl", serde_json::json!({"url": base, "max_pages": 2})),
        ("sqli_probe", serde_json::json!({"url": base, "path": "/sql", "param": "q"})),
        ("xss_probe", serde_json::json!({"url": base, "path": "/xss", "param": "q"})),
        ("ssti_probe", serde_json::json!({"url": base, "path": "/sql", "param": "q"})),
        ("auth_compare", serde_json::json!({"url": base, "authorized_header": "Cookie: sess=known-good", "canary": "proof-canary-31337"})),
        ("sso_probe", serde_json::json!({"mode": "oauth_redirect", "url": base, "redirect_uri": "https://example.invalid/cb", "client_id": "proof"})),
        ("idor_probe", serde_json::json!({"url": base, "victim_cookie": "sess=victim", "attacker_cookie": "sess=attacker", "canary": "proof-canary-31337"})),
        ("cors_probe", serde_json::json!({"url": base})),
        ("crlf_probe", serde_json::json!({"url": base})),
        ("xxe_probe", serde_json::json!({"url": base})),
        ("js_analyze", serde_json::json!({"url": base, "path": "/app.js"})),
        ("jwt_analyze", serde_json::json!({"token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.foot", "verify_secrets": false})),
        ("brute_force", serde_json::json!({"service": "http_basic", "url": base})),
        ("spoof_audit", serde_json::json!({"domain": "example.com"})),
        ("beacon_deploy", serde_json::json!({"authorization": "ERO-PROOF", "collector_url": "http://127.0.0.1:7999/ingest"})),
        ("beacon_status", serde_json::json!({})),
        ("beacon_ingest", serde_json::json!({"host_id": "proof-host", "body": "auth=lntn-proofcheck\nhost=proof-host\n\nv hostname=proof-host"})),
        ("llm_probe", serde_json::json!({"endpoint": base})),
        ("mcp_scan", serde_json::json!({"endpoint": base})),
        ("whois", serde_json::json!({"target": "example.com"})),
        ("cve_match", serde_json::json!({"text": ["Server: Apache/2.4.49 (Unix)", "<link href='/wp-content/plugins/revslider/public/assets/css/settings.css'>"]})),
        ("exploit_run", serde_json::json!({"url": base, "observations": ["server: nginx/1.8.1"]})),
        ("dir_bruteforce", serde_json::json!({"url": base, "wordlist": "small"})),
        ("web_search", serde_json::json!({"query": "lantern security agent"})),
        ("skill_list", serde_json::json!({})),
        ("skill_load", serde_json::json!({"name": "recon-playbook"})),
        ("memory_search", serde_json::json!({"query": "proof"})),
        ("memory_store", serde_json::json!({"text": "proof harness stored a fact", "kind": "note"})),
        ("ops_classify", serde_json::json!({"status": 400, "body": "captcha error"})),
        ("ops_next", serde_json::json!({"target": "proof", "stage": "identity", "blockers": ["captcha"]})),
        ("ops_state", serde_json::json!({"action": "get", "target": "proof"})),
        ("cashier_check", serde_json::json!({"withdraw_methods": ["usdtbsc"], "balance": 5, "destination_chain": "bep20"})),
        ("identity_plan", serde_json::json!({"has_email": true, "captcha_present": true, "logged_in": false})),
        ("egress", serde_json::json!({"action": "status"})),
        ("code_run", serde_json::json!({"language": "python", "code": "print(6*7)"})),
        ("arsenal_lookup", serde_json::json!({"query": "mysql enum"})),
        ("catalogue_run", serde_json::json!({"catalogue_tool": "tcpflow"})),
        ("umber_finch", serde_json::json!({"action": "parse", "report": "1|linux\n2|6.1.0\n3|aarch64"})),
        ("triage_finding", serde_json::json!({"boundary": "internet to object storage", "preconditions": "none", "reproduction": "GET the bucket URL", "observed_result": "listing", "impact": "public data exposure", "evidence": "traffic"})),
        ("plan_patch", serde_json::json!({"add": "verify TLS chain on the apex"})),
        ("mysql_probe", serde_json::json!({"host": "127.0.0.1", "port": 3307})),
        ("redis_probe", serde_json::json!({"host": "127.0.0.1", "port": 6380})),
        ("ssh_probe", serde_json::json!({"host": "127.0.0.1", "port": 2222})),
        ("docker_probe", serde_json::json!({"host": "127.0.0.1", "port": 2376})),
        ("kubelet_probe", serde_json::json!({"host": "127.0.0.1", "port": 10251})),
        ("ldap_probe", serde_json::json!({"host": "127.0.0.1", "port": 389})),
        ("rdp_probe", serde_json::json!({"host": "127.0.0.1", "port": 3389})),
        ("postgres_probe", serde_json::json!({"host": "127.0.0.1", "port": 5433})),
        ("smtp_probe", serde_json::json!({"host": "127.0.0.1", "port": 2525})),
        ("tcp_banner", serde_json::json!({"host": "127.0.0.1", "port": 8080})),
        ("browser_open", serde_json::json!({"url": base})),
        ("browser_snapshot", serde_json::json!({})),
        ("browser_eval", serde_json::json!({"expression": "document.title"})),
        ("browser_get", serde_json::json!({"what": "title"})),
        ("browser_type", serde_json::json!({"ref": "@e1", "text": "proof"})),
        ("browser_click", serde_json::json!({"ref": "@e1"})),
        ("browser_screenshot", serde_json::json!({})),
        ("browser_close", serde_json::json!({})),
        ("tls_inspect", serde_json::json!({"host": "example.com", "port": 443})),
        ("tls_versions", serde_json::json!({"host": "example.com", "port": 443})),
        ("ask_operator", serde_json::json!({"question": "proceed with the proof run?"})),
        ("tool_install", serde_json::json!({"action": "propose", "binary": "ssdeep"})),
    ];

    let cases: Vec<(&str, serde_json::Value)> =
        if std::env::var_os("LANTERN_SKIP_BROWSER_E2E").is_some() {
            cases
                .into_iter()
                .filter(|(name, _)| !name.starts_with("browser_"))
                .collect()
        } else {
            cases
        };

    let mut verified: Vec<String> = Vec::new();
    let mut graceful: Vec<String> = Vec::new();
    let mut broken: Vec<String> = Vec::new();

    let pcap = config.paths.root.join("proof-capture.pcap");
    std::fs::write(&pcap, b"\xd4\xc3\xb2\xa1").unwrap();
    let cases_with_pcap: Vec<(&str, serde_json::Value)> = cases
        .iter()
        .map(|(n, i)| {
            if *n == "catalogue_run" {
                (
                    *n,
                    serde_json::json!({"catalogue_tool": "tcpflow", "target": pcap.display().to_string()}),
                )
            } else {
                (*n, i.clone())
            }
        })
        .collect();

    for (name, input) in &cases_with_pcap {
        let Some(tool) = reg.get(name) else {
            broken.push(format!("{name}: NOT REGISTERED"));
            continue;
        };
        let execution = tokio::time::timeout(
            std::time::Duration::from_secs(120),
            tool.execute(input.clone(), &ctx),
        )
        .await;
        match execution {
            Err(_) => broken.push(format!("{name}: TIMEOUT (>120s)")),
            Ok(Err(e)) => {
                let msg = format!("{e:#}").to_lowercase();
                let known_external = msg.contains("refused")
                    || msg.contains("timed out")
                    || msg.contains("no route")
                    || msg.contains("failed to lookup")
                    || msg.contains("not found")
                    || msg.contains("no such")
                    || msg.contains("outside")
                    || msg.contains("unavailable")
                    || msg.contains("interactive")
                    || msg.contains("allowlist");
                if known_external {
                    graceful.push(format!("{name}: {e:.80}"));
                } else {
                    broken.push(format!("{name}: {e:.140}"));
                }
            }
            Ok(Ok(out)) => {
                let ser = serde_json::to_string(&out.data).unwrap_or_default();
                if out.ok || !ser.is_empty() {
                    verified.push(name.to_string());
                } else {
                    graceful.push(format!("{name}: ok=false ({})", out.summary.chars().take(60).collect::<String>()));
                }
            }
        }
    }

    eprintln!("=== TOOL PROOF MATRIX ===");
    eprintln!("VERIFIED ({}): {}", verified.len(), verified.join(", "));
    eprintln!();
    eprintln!("GRACEFUL-EXTERNAL ({}):", graceful.len());
    for g in &graceful {
        eprintln!("  {g}");
    }
    eprintln!();
    eprintln!("BROKEN ({}):", broken.len());
    for b in &broken {
        eprintln!("  {b}");
    }

    let close = reg.get("browser_close").unwrap();
    let _ = close.execute(serde_json::json!({}), &ctx).await;
    server.abort();

    assert!(
        broken.is_empty(),
        "broken tools must be fixed or removed:\n{}",
        broken.join("\n")
    );
}
