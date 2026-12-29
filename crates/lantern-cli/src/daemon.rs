

use crate::run;
use lantern_core::config::Config;
use lantern_core::storage::Db;
use lantern_core::timeutil;
use std::time::Duration;

pub fn queue_add(
    config: &Config,
    target: String,
    scope: String,
    roles: Option<String>,
    offensive: bool,
    dry_run: bool,
    steps: Option<usize>,
) -> anyhow::Result<()> {

    run::parse_roles(roles.as_deref())?;
    let db = Db::open(&config.paths.db())?;
    let job = db.enqueue(
        &target,
        &scope,
        roles.as_deref(),
        offensive,
        dry_run,
        steps.map(|s| s as i64),
    )?;
    println!("queued job #{} - {target} (scope: {scope})", job.id);
    Ok(())
}

pub fn queue_list(config: &Config, status: Option<String>) -> anyhow::Result<()> {
    let db = Db::open(&config.paths.db())?;
    let jobs = db.list_queue(status.as_deref())?;
    if jobs.is_empty() {
        println!(
            "queue is empty{}",
            status.map(|s| format!(" (status={s})")).unwrap_or_default()
        );
        return Ok(());
    }
    println!(
        "{:<6} {:<9} {:<28} {:<21} {:<46} ERROR",
        "ID", "STATUS", "TARGET", "CREATED", "FLOW"
    );
    for j in jobs {
        println!(
            "{:<6} {:<9} {:<28} {:<21} {:<46} {}",
            j.id,
            j.status,
            clip(&j.target, 28),
            timeutil::rfc3339(j.created_at),
            j.flow_id.as_deref().unwrap_or("-"),
            j.error.as_deref().unwrap_or("")
        );
    }
    Ok(())
}

pub fn queue_remove(config: &Config, id: i64) -> anyhow::Result<()> {
    let db = Db::open(&config.paths.db())?;
    if db.remove_queue_job(id)? {
        println!("removed job #{id}");
        Ok(())
    } else {
        anyhow::bail!("no such pending/finished job: #{id}");
    }
}

pub async fn run_daemon(config: Config, poll_interval_secs: u64) -> anyhow::Result<()> {
    println!(
        "lantern daemon: polling {} every {poll_interval_secs}s (Ctrl-C to stop after the \
         current job finishes)",
        config.paths.db().display()
    );

    let c2 = beacon_collector(&config).await;
    if let Some((addr, port)) = &c2 {
        println!("lantern collector: beacon endpoint on http://{addr}:{port}/ingest");
    }

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("lantern daemon: stopping (SIGINT)");
                return Ok(());
            }
            _ = sigterm.recv() => {
                println!("lantern daemon: stopping (SIGTERM)");
                return Ok(());
            }
            job = claim_one(&config) => {
                match job? {
                    Some(()) => continue,
                    None => tokio::time::sleep(Duration::from_secs(poll_interval_secs)).await,
                }
            }
        }
    }
}

async fn beacon_collector(config: &Config) -> Option<(String, u16)> {
    let port: u16 = std::env::var("LANTERN_C2_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(0);
    let Ok(listener) = tokio::net::TcpListener::bind(("0.0.0.0", port)).await else {
        println!("lantern collector: port unavailable, beacon ingest disabled");
        return None;
    };
    let addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let (host, port_str) = addr.split_once(':')?;
    let port_num: u16 = port_str.parse().ok()?;
    let data_root = config.paths.root.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let root = data_root.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 65_536];
                let mut total = 0usize;
                loop {
                    match tokio::time::timeout(
                        Duration::from_secs(15),
                        sock.read(&mut buf[total..]),
                    )
                    .await
                    {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Ok(n)) => {
                            total += n;
                            if total >= buf.len() || buf[total - 1..total] == *b"\n" {
                                break;
                            }
                        }
                        Ok(Err(_)) => break,
                    }
                }
                let req = String::from_utf8_lossy(&buf[..total]);
                let mut auth = String::new();
                let mut host_id = String::new();
                let mut body = String::new();
                if let Some(idx) = req.find("\r\n\r\n") {
                    for line in req[..idx].lines() {
                        let lower = line.to_lowercase();
                        if lower.starts_with("x-lntn-auth:") {
                            auth = line[12..].trim().to_string();
                        }
                        if lower.starts_with("x-lntn-host:") {
                            host_id = line[12..].trim().to_string();
                        }
                    }
                    body = req[idx + 4..].to_string();
                }
                let ok = !auth.is_empty()
                    && !host_id.is_empty()
                    && req.starts_with("POST /ingest");
                if ok {
                    let dir = root.join("beacons");
                    let _ = std::fs::create_dir_all(&dir);
                    let stamp = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let _ = std::fs::write(
                        dir.join(format!("{host_id}_{stamp}.txt")),
                        format!("auth={auth}\nhost={host_id}\n\n{body}"),
                    );
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        .await;
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    Some((host.to_string(), port_num))
}

async fn claim_one(config: &Config) -> anyhow::Result<Option<()>> {
    let db = Db::open(&config.paths.db())?;
    let Some(job) = db.claim_next_queued()? else {
        return Ok(None);
    };
    println!("lantern daemon: running job #{} - {}", job.id, job.target);

    let args = run::Args {
        target: job.target.clone(),
        scope: job.scope.clone(),
        resume_of: None,
        roles: job.roles.clone(),
        offensive: job.offensive,
        dry_run: job.dry_run,
        steps: job.steps.map(|s| s as usize),
        interactive: false, 
        autonomous: false,
        workers: 2,
        rounds: 6,
        intent_turns: 8,
        noise_ms: 200,
        canary: None,
        test_accounts: Vec::new(),
        tenants: Vec::new(),
        max_requests_per_host: 0,
        max_total_requests: 0,
        strict_evidence: false,
        verify_findings: false,
        events: false,
    };

    match run::run(config.clone(), args).await {
        Ok(()) => {

            let flow_id = db
                .list_flows(50)?
                .into_iter()
                .find(|f| f.target == job.target)
                .map(|f| f.id);
            db.finish_queue_job(job.id, flow_id.as_deref(), None)?;
            println!("lantern daemon: job #{} finished", job.id);
        }
        Err(e) => {
            db.finish_queue_job(job.id, None, Some(&e.to_string()))?;
            println!("lantern daemon: job #{} failed: {e:#}", job.id);
        }
    }
    Ok(Some(()))
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!(
            "{}…",
            s.chars().take(max.saturating_sub(1)).collect::<String>()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config(name: &str) -> Config {
        let root =
            std::env::temp_dir().join(format!("lantern-daemon-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(root);
        config.paths.ensure().unwrap();
        config
    }

    #[test]
    fn queue_add_rejects_an_unknown_role_before_touching_the_database() {
        let config = test_config("bad-role");
        let err = queue_add(
            &config,
            "example.com".into(),
            "example.com".into(),
            Some("not-a-role".into()),
            false,
            true,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown role"), "{err}");
        let db = Db::open(&config.paths.db()).unwrap();
        assert!(
            db.list_queue(None).unwrap().is_empty(),
            "nothing queued on a rejected add"
        );
    }

    #[test]
    fn queue_add_list_remove_round_trip() {
        let config = test_config("roundtrip");
        queue_add(
            &config,
            "a.example.com".into(),
            "a.example.com".into(),
            None,
            false,
            true,
            None,
        )
        .unwrap();
        let db = Db::open(&config.paths.db()).unwrap();
        let jobs = db.list_queue(None).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].target, "a.example.com");

        queue_remove(&config, jobs[0].id).unwrap();
        assert!(db.list_queue(None).unwrap().is_empty());

        let err = queue_remove(&config, 999_999).unwrap_err();
        assert!(err.to_string().contains("no such"), "{err}");
    }

    #[tokio::test]
    async fn claim_one_runs_a_dry_run_job_to_completion() {
        let config = test_config("claim-dry-run");
        queue_add(
            &config,
            "example.com".into(),
            "example.com".into(),
            None,
            false,
            true, 
            Some(1),
        )
        .unwrap();

        let ran = claim_one(&config).await.unwrap();
        assert!(ran.is_some(), "a pending job was claimed and run");

        let db = Db::open(&config.paths.db()).unwrap();
        let jobs = db.list_queue(None).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].status, "done", "{:?}", jobs[0].error);

        assert!(
            claim_one(&config).await.unwrap().is_none(),
            "nothing left to claim"
        );
    }
}
