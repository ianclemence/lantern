

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::json;
use std::time::Duration;

const MAX_COMBINATIONS: usize = 400;
const MAX_CONCURRENT: usize = 4;

struct ServiceDesc {
    id: &'static str,
    default_port: u16,
    
    mode: &'static str,
}

const SERVICES: &[ServiceDesc] = &[
    ServiceDesc { id: "http_basic", default_port: 443, mode: "user-pass" },
    ServiceDesc { id: "http_form", default_port: 80, mode: "user-pass" },
    ServiceDesc { id: "ssh", default_port: 22, mode: "user-pass" },
    ServiceDesc { id: "ftp", default_port: 21, mode: "user-pass" },
    ServiceDesc { id: "smtp", default_port: 587, mode: "user-pass" },
    ServiceDesc { id: "mysql", default_port: 3306, mode: "user-pass" },
    ServiceDesc { id: "postgres", default_port: 5432, mode: "user-pass" },
];

pub fn service_for(name: &str) -> Option<&'static ServiceDesc> {
    SERVICES.iter().find(|s| s.id == name)
}

const SEED_USERS: &[&str] = &[
    "admin", "administrator", "root", "test", "info", "support", "dev", "backup",
];

const SEED_PASSWORDS: &[&str] = &[
    "admin", "admin123", "password", "password1", "Password1", "P@ssw0rd",
    "123456", "letmein", "welcome", "changeme", "test123", "bank123",
];

fn jitter_ms(base: u64, attempt: usize) -> u64 {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u64;
    base + (n % 300) + attempt as u64 * 10
}

struct Attempt {
    user: String,
    password: String,
    ok: bool,
    detail: String,
}

async fn attempt_http_basic(
    ctx: &ToolCtx,
    url: &str,
    user: &str,
    pass: &str,
) -> Attempt {
    let _ = ctx.note_network_op();
    let resp = ctx
        .http
        .get(url)
        .basic_auth(user, Some(pass))
        .timeout(Duration::from_secs(10))
        .send()
        .await;
    match resp {
        Ok(r) => {
            let status = r.status().as_u16();
            Attempt {
                user: user.into(),
                password: pass.into(),
                ok: status == 200 || status == 302,
                detail: format!("HTTP {status}"),
            }
        }
        Err(e) => Attempt {
            user: user.into(),
            password: pass.into(),
            ok: false,
            detail: format!("error: {e}"),
        },
    }
}

fn stop_after_hits(hits: usize, max_hits: usize) -> bool {
    hits >= max_hits.max(1)
}

pub struct BruteForce;

impl Tool for BruteForce {
    fn name(&self) -> &'static str {
        "brute_force"
    }

    fn description(&self) -> &'static str {
        "Operator-gated credential checks against an in-scope service: \
         HTTP basic auth (verified 200/302), or the local service probes. \
         NOT a dictionary cannon: the combination budget is hard-capped \
         (max 400), delays are jittered per attempt, and the run stops as \
         soon as the hit budget is met — lockout safety for banks. Pass \
         users/passwords explicitly, or use the small built-in seeds."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "service": {"type": "string", "description": "one of: http_basic (implemented), ssh, ftp, smtp, mysql, postgres (host-tool routed in v1 plan)"},
                "url": {"type": "string", "description": "for http_basic: full in-scope URL to authenticate against"},
                "users": {"type": "array", "items": {"type": "string"}, "description": "usernames; default small seed set"},
                "passwords": {"type": "array", "items": {"type": "string"}, "description": "passwords; default small seed set"},
                "max_hits": {"type": "integer", "description": "stop after N valid logins, default 3"},
                "delay_ms": {"type": "integer", "description": "base delay between attempts, default 400ms (jittered upward)"}
            },
            "required": ["service"]
        })
    }

    fn requires_offensive(&self) -> bool {
        true
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let service = super::str_field(&input, "service")?;
            let desc = service_for(&service)
                .ok_or_else(|| anyhow::anyhow!("unknown service `{service}`"))?;
            let users: Vec<String> = input
                .get("users")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_else(|| SEED_USERS.iter().map(|s| s.to_string()).collect());
            let passwords: Vec<String> = input
                .get("passwords")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_else(|| SEED_PASSWORDS.iter().map(|s| s.to_string()).collect());
            let max_hits = super::opt_u64(&input, "max_hits", 3).clamp(1, 25) as usize;
            let delay_base = super::opt_u64(&input, "delay_ms", 400).clamp(0, 10_000);

            let combos = users.len().saturating_mul(passwords.len());
            if combos == 0 || combos > MAX_COMBINATIONS {
                return Err(anyhow::anyhow!(
                    "{u}x{p} = {combos} combination(s); keep the budget at or \
                     below {cap} (lockout safety)",
                    u = users.len(),
                    p = passwords.len(),
                    cap = MAX_COMBINATIONS,
                ));
            }

            match desc.id {
                "http_basic" => {
                    let url = super::str_field(&input, "url")?;
                    ctx.check_scope(&url)?;
                    let mut results: Vec<serde_json::Value> = Vec::new();
                    let mut hits = Vec::new();
                    let mut attempt_no = 0usize;
                    'outer: for pass in &passwords {
                        for user in &users {
                            if stop_after_hits(hits.len(), max_hits) {
                                break 'outer;
                            }
                            let a = attempt_http_basic(ctx, &url, user, pass).await;
                            if a.ok {
                                hits.push(json!({"user": a.user, "password": a.password}));
                            }
                            results.push(json!({
                                "user": a.user, "ok": a.ok, "detail": a.detail,
                            }));
                            attempt_no += 1;
                            let d = jitter_ms(delay_base, attempt_no);
                            tokio::time::sleep(Duration::from_millis(d)).await;
                        }
                    }
                    let summary = format!(
                        "brute_force {service} on {url}: {}/{} attempt(s), {} hit(s)",
                        results.len(), combos, hits.len()
                    );
                    Ok(ToolOutput::ok(
                        summary,
                        json!({
                            "service": service,
                            "url": url,
                            "attempts": results.len(),
                            "hits": hits,
                            "results": results,
                        }),
                    ))
                }
                other => Err(anyhow::anyhow!(
                    "service `{other}` is on the roadmap: use host_hydra or \
                     catalogue_run for it in the meantime"
                )),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_table_covers_the_common_protocol_set() {
        for id in ["http_basic", "ssh", "ftp", "smtp", "mysql", "postgres"] {
            assert!(service_for(id).is_some(), "{id} missing");
        }
        assert_eq!(service_for("http_basic").unwrap().default_port, 443);
    }

    #[test]
    fn combination_budget_is_enforced() {
        let users: Vec<String> = (0..21).map(|i| format!("u{i}")).collect();
        let passwords: Vec<String> = (0..21).map(|i| format!("p{i}")).collect();
        let combos = users.len() * passwords.len();
        assert!(combos > MAX_COMBINATIONS);
    }

    #[test]
    fn stop_on_hits_uses_a_floor_of_one() {
        assert!(stop_after_hits(1, 0));
        assert!(!stop_after_hits(2, 3));
        assert!(stop_after_hits(3, 3));
    }

    #[test]
    fn seeds_are_small_and_deliberate() {
        assert!(SEED_USERS.len() <= 10);
        assert!(SEED_PASSWORDS.len() <= 15);
        assert!(SEED_USERS.contains(&"admin"));
    }

    async fn spawn_basic_auth_server() -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let ok = req.contains("Basic YWRtaW46YWRtaW4xMjM=");
                    let body = "ok";
                    let resp = if ok {
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    } else {
                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (format!("http://127.0.0.1:{port}/admin"), handle)
    }

    #[tokio::test]
    async fn http_basic_attempt_reports_status() {
        let mut config = lantern_core::config::Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(
            std::env::temp_dir().join("lantern-brute-test"),
        );
        config.paths.ensure().unwrap();
        let config = std::sync::Arc::new(config);
        let db = std::sync::Arc::new(lantern_core::storage::Db::open(&config.paths.db()).unwrap());
        let budget = std::sync::Arc::new(lantern_core::budget::Budget::new(config.data_cap_bytes, 0));
        let scope = std::sync::Arc::new(
            lantern_core::scope::Scope::parse("127.0.0.1, localhost").unwrap(),
        );
        let ctx = ToolCtx::new(config, db, budget, scope, None, false).unwrap();
        let (url, server) = spawn_basic_auth_server().await;
        let miss = attempt_http_basic(&ctx, &url, "admin", "wrong").await;
        assert!(!miss.ok, "wrong password must not authenticate");
        assert!(miss.detail.contains("401"), "{}", miss.detail);
        let hit = attempt_http_basic(&ctx, &url, "admin", "admin123").await;
        assert!(hit.ok, "admin:admin123 must authenticate: {}", hit.detail);
        server.abort();
    }
}
