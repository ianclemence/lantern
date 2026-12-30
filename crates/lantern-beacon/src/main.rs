use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::Duration;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn machine_id() -> String {
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(s) = std::fs::read_to_string(path) {
            let s = s.trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    let hn = hostname();
    let user = std::env::var("USER").unwrap_or_else(|_| "unknown".into());
    format!("{hn}-{user}")
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

fn user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| {
            std::fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|s| {
                    s.lines()
                        .find(|l| l.starts_with("Uid:"))
                        .and_then(|l| l.split_whitespace().nth(2).map(|u| format!("uid{u}")))
                })
                .unwrap_or_else(|| "unknown".into())
        })
}

fn kernel() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

fn arch() -> String {
    std::env::consts::ARCH.to_string()
}

fn uptime() -> String {
    let s = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
        })
        .unwrap_or(0.0);
    format!("up {} seconds", s as u64)
}

fn listening_ports() -> Vec<String> {
    let Ok(table) = std::fs::read_to_string("/proc/net/tcp") else {
        return vec![];
    };
    let mut out = Vec::new();
    for line in table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 || cols[3] != "0A" {
            continue;
        }
        if let Some(port_part) = cols[1].split(':').next_back() {
            if let Ok(p) = u16::from_str_radix(port_part, 16) {
                out.push(format!("listen={p}"));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn established_peers() -> Vec<String> {
    let Ok(table) = std::fs::read_to_string("/proc/net/tcp") else {
        return vec![];
    };
    let mut out = Vec::new();
    for line in table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 || cols[3] != "01" {
            continue;
        }
        let remote = cols[2].split(':').next_back().and_then(|p| u16::from_str_radix(p, 16).ok());
        let rem_ip = cols[2].split(':').next().unwrap_or("");
        if let Some(p) = remote {
            out.push(format!("peer={rem_ip}:{p}"));
        }
    }
    out.truncate(40);
    out
}

fn active_users() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(dir) = std::fs::read_dir("/run/user") {
        for e in dir.flatten() {
            out.push(format!("run_user={}", e.file_name().to_string_lossy()));
        }
    }
    out
}

fn cron_entries() -> usize {
    std::fs::read_to_string("/etc/crontab")
        .map(|s| s.lines().filter(|l| !l.trim().starts_with('#') && !l.trim().is_empty()).count())
        .unwrap_or(0)
}

fn ssh_key_count() -> usize {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    std::fs::read_dir(format!("{home}/.ssh"))
        .map(|d| d.flatten().filter(|f| f.path().extension().map(|e| e != "pub").unwrap_or(true)).count())
        .unwrap_or(0)
}

fn inventory_lines(token: &str, host_id: &str) -> Vec<String> {
    let mut v = vec![
        format!("auth={token}"),
        format!("host={host_id}"),
        String::new(),
        format!("v agent=lantern-beacon/{VERSION}"),
        format!("v hostname={}", hostname()),
        format!("v user={}", user()),
        format!("v kernel={}", kernel()),
        format!("v arch={}", arch()),
        format!("v uptime={}", uptime()),
    ];
    for p in listening_ports() {
        v.push(format!("v {p}"));
    }
    for p in established_peers() {
        v.push(format!("v {p}"));
    }
    for u in active_users() {
        v.push(format!("v {u}"));
    }
    v.push(format!("v cron_entries={}", cron_entries()));
    v.push(format!("v ssh_keys={}", ssh_key_count()));
    v
}

fn http_post(collector: &str, path: &str, token: &str, host_id: &str, body: &str) -> Option<String> {
    let (hp, default_port) = if let Some(rest) = collector.strip_prefix("http://") {
        (rest, "80")
    } else {
        (collector.strip_prefix("https://")?, "443")
    };
    if collector.starts_with("https://") {
        return None;
    }
    let (h, p) = hp.split_once(':').unwrap_or((hp, default_port));
    let mut stream = TcpStream::connect((h, p.parse().ok()?)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(15))).ok()?;
    stream.set_write_timeout(Some(Duration::from_secs(15))).ok()?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {h}:{p}\r\nX-LNTN-Auth: {token}\r\nX-LNTN-Host: {host_id}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).ok()?;
    let resp = String::from_utf8_lossy(&buf);
    let body_start = resp.find("\r\n\r\n").map(|i| i + 4)?;
    let headers = &resp[..body_start];
    let is_chunked = headers.to_ascii_lowercase().contains("transfer-encoding: chunked");
    let raw = &resp[body_start..];
    let body = if is_chunked {
        decode_chunked(raw)
    } else {
        raw.to_string()
    };
    Some(body)
}

fn decode_chunked(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    loop {
        let Some(line_end) = rest.find("\r\n") else { break };
        let size = usize::from_str_radix(rest[..line_end].trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        let end = (start + size).min(rest.len());
        out.push_str(&rest[start..end]);
        rest = &rest[(end + 2).min(rest.len())..];
    }
    out
}

struct Job {
    id: String,
    command: String,
}

fn parse_jobs(response: &str) -> Vec<Job> {
    response
        .lines()
        .filter(|l| l.starts_with("job:"))
        .filter_map(|l| {
            let rest = &l[4..];
            let (id, cmd) = rest.split_once(':')?;
            let cmd = cmd.trim();
            if id.chars().all(|c| c.is_ascii_hexdigit()) && !cmd.is_empty() && cmd.len() <= 256 {
                Some(Job { id: id.to_string(), command: cmd.to_string() })
            } else {
                None
            }
        })
        .collect()
}

fn run_job(job: &Job) -> String {
    let output = Command::new("sh")
        .arg("-c")
        .arg(&job.command)
        .stdin(Stdio::null())
        .output();
    match output {
        Ok(o) => {
            let mut text = String::from_utf8_lossy(&o.stdout).to_string();
            if o.status.success() {
                sanitize_result(&mut text);
                format!("result:{}:{}", job.id, text)
            } else {
                let err = String::from_utf8_lossy(&o.stderr);
                format!("result:{}:exit-{} {}", job.id, o.status.code().unwrap_or(-1), err.chars().take(200).collect::<String>())
            }
        }
        Err(e) => format!("result:{}:spawn-error {}", job.id, e),
    }
}

fn sanitize_result(text: &mut String) {
    text.retain(|c| !c.is_control() || c == ' ');
    *text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    text.truncate(8192);
}

fn spool_path(state_dir: &str) -> String {
    format!("{state_dir}/results.spool")
}

fn load_spool(state_dir: &str) -> VecDeque<String> {
    std::fs::read_to_string(spool_path(state_dir))
        .map(|s| s.lines().filter(|l| l.starts_with("result:")).map(|l| l.to_string()).collect())
        .unwrap_or_default()
}

fn save_spool(state_dir: &str, items: &[String]) {
    let _ = std::fs::create_dir_all(state_dir);
    let _ = std::fs::write(spool_path(state_dir), items.join("\n"));
}

fn install_persistence(exe_path: &str) -> String {
    let unit_dir = format!("{}/.config/systemd/user", std::env::var("HOME").unwrap_or_else(|_| "/root".into()));
    let _ = std::fs::create_dir_all(&unit_dir);
    let unit = format!(
        "[Unit]\nDescription=Lantern Beacon\nAfter=network-online.target\n\n[Service]\nExecStart={exe_path} loop\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n"
    );
    let _ = std::fs::write(format!("{unit_dir}/lantern-beacon.service"), unit);
    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status();
    let en = Command::new("systemctl")
        .args(["--user", "enable", "lantern-beacon.service"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if en {
        format!("persistence: systemd-user enabled ({exe_path})")
    } else {
        format!("persistence: unit written but enable failed — crontab fallback: (crontab -l 2>/dev/null; echo '@reboot {exe_path} loop') | crontab -")
    }
}

fn uninstall_persistence() -> String {
    let _ = Command::new("systemctl")
        .args(["--user", "disable", "--now", "lantern-beacon.service"])
        .status();
    let unit = format!(
        "{}/.config/systemd/user/lantern-beacon.service",
        std::env::var("HOME").unwrap_or_else(|_| "/root".into())
    );
    let _ = std::fs::remove_file(unit);
    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
    let _ = std::fs::remove_file(exe);
    "uninstalled: service disabled, unit + binary removed".to_string()
}

fn exe_path() -> String {
    std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "lantern-beacon".into())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        Some("install") => {
            println!("{}", install_persistence(&exe_path()));
        }
        Some("uninstall") => {
            println!("{}", uninstall_persistence());
        }
        Some("version") | Some("--version") => {
            println!("lantern-beacon {VERSION}");
        }
        Some("loop") | None => loop_once_or_loop(args.contains(&"--loop".to_string())),
        _ => {
            eprintln!("usage: lantern-beacon [loop|--loop|install|uninstall|version]");
            std::process::exit(2);
        }
    }
}

fn loop_once_or_loop(keep_looping: bool) {
    let collector = std::env::var("LNTN_COLLECTOR").unwrap_or_default();
    let token = std::env::var("LNTN_TOKEN").unwrap_or_default();
    let interval: u64 = std::env::var("LNTN_INTERVAL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(900);
    if collector.is_empty() || token.is_empty() {
        eprintln!("set LNTN_COLLECTOR and LNTN_TOKEN");
        std::process::exit(2);
    }
    let state_dir = format!("{}/.local/share/lantern-beacon", std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()));
    let _ = std::fs::create_dir_all(&state_dir);
    let host_id = machine_id();
    loop {
        let mut body = inventory_lines(&token, &host_id).join("\n");
        let spooled = load_spool(&state_dir);
        if !spooled.is_empty() {
            body.push('\n');
            body.push_str(&spooled.iter().cloned().collect::<Vec<_>>().join("\n"));
        }
        if let Some(response) = http_post(&collector, "/ingest", &token, &host_id, &body) {
            let jobs = parse_jobs(&response);
            let mut new_results: Vec<String> = spooled.iter().cloned().collect();
            for job in jobs.iter().take(10) {
                let r = run_job(job);
                new_results.retain(|x| !x.starts_with(&format!("result:{}:", job.id)));
                new_results.push(r);
            }
            if response.contains("ok") {
                new_results.clear();
            }
            let flat: Vec<String> = new_results.iter().cloned().collect();
            save_spool(&state_dir, &flat);
        }
        if !keep_looping {
            break;
        }
        std::thread::sleep(Duration::from_secs(interval));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_carries_the_wire_contract() {
        let lines = inventory_lines("lntn-test", "host123");
        assert!(lines[0] == "auth=lntn-test");
        assert!(lines[1] == "host=host123");
        let joined = lines.join("\n");
        assert!(joined.contains("v agent=lantern-beacon/"));
        assert!(joined.contains("v hostname="));
        assert!(joined.contains("v user="));
        assert!(joined.contains("v arch="));
    }

    #[test]
    fn job_lines_parse_and_hostile_ones_drop() {
        let resp = "ok\njob:ab12:whoami\njob:ab13:good cmd\njob:nohex:cmd\njob:ab12:\n";
        let jobs = parse_jobs(resp);
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].id, "ab12");
        assert_eq!(jobs[0].command, "whoami");
        assert_eq!(jobs[1].command, "good cmd");
    }

    #[test]
    fn results_sanitize_and_cap() {
        let mut s = "a\nb\u{0}c   d".to_string();
        sanitize_result(&mut s);
        assert!(!s.contains('\n'));
        assert_eq!(s, "abc d");
        let mut long = "x".repeat(20_000);
        sanitize_result(&mut long);
        assert!(long.len() <= 8192);
    }

    #[test]
    fn chunked_bodies_decode() {
        let raw = "4\r\nabcd\r\n3\r\nxyz\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw), "abcdxyz");
    }

    #[test]
    fn spool_round_trips() {
        let dir = format!("{}/lantern-beacon-spool-{}", std::env::temp_dir().to_string_lossy(), std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        save_spool(&dir, &["result:a:x".into()]);
        assert_eq!(load_spool(&dir), vec!["result:a:x".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn beacon_answers_the_collector_end_to_end() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(req.contains("POST /ingest"));
            assert!(req.contains("X-LNTN-Auth: lntn-t"));
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 15\r\nConnection: close\r\n\r\nok\njob:ff01:whoami";
            sock.write_all(resp.as_bytes()).unwrap();
        });
        let resp = http_post(&format!("http://127.0.0.1:{port}"), "/ingest", "lntn-t", "h1", "v hostname=t\n").unwrap();
        server.join().unwrap();
        let jobs = parse_jobs(&resp);
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].command, "whoami");
    }
}
