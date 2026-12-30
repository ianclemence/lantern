use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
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
            if id.chars().all(|c| c.is_ascii_hexdigit()) && !cmd.is_empty() && cmd.len() <= 262_144 {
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

fn spool_after_checkin(
    spooled: &[String],
    executed: &[(String, String)],
    acked: bool,
) -> Vec<String> {
    let mut out: Vec<String> = if acked {
        Vec::new()
    } else {
        spooled.to_vec()
    };
    for (id, r) in executed {
        out.retain(|x| !x.starts_with(&format!("result:{id}:")));
        out.push(r.clone());
    }
    out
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

const CHUNK: usize = 65536;
const MAX_PULL: u64 = 2 * 1024 * 1024;
const MAX_UPDATE_BYTES: usize = 10 * 1024 * 1024;
const MAX_TUNNELS: usize = 8;

static RESTART: AtomicBool = AtomicBool::new(false);

struct TunnelHandle {
    port: u16,
    target: String,
    _listener: Arc<TcpListener>,
}

static TUNNELS: OnceLock<Mutex<HashMap<String, TunnelHandle>>> = OnceLock::new();

fn tunnels() -> &'static Mutex<HashMap<String, TunnelHandle>> {
    TUNNELS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dispatch_job(job: &Job, state_dir: &str) -> String {
    let (verb, rest) = job.command.split_once(' ').unwrap_or((job.command.as_str(), ""));
    match verb {
        "pull" => job_pull(job, rest),
        "push" => job_push(job, rest),
        "ps" => job_ps(job),
        "services" => job_services(job),
        "screenshot" => job_screenshot(job, state_dir),
        "tunnel" => job_tunnel_start(job, state_dir, rest),
        "tunnel-stop" => job_tunnel_stop(job, state_dir, rest),
        "tunnels" => job_tunnels_list(job, state_dir),
        "update" => job_update(job, rest),
        _ => run_job(job),
    }
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(B64_ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64_ALPHABET[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64_ALPHABET[n as usize & 63] as char } else { '=' });
    }
    out
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = s.bytes().filter(|&c| c != b'=' && c != b'\n' && c != b'\r' && c != b' ').collect();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n: u32 = 0;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

fn chunk_total(len: usize) -> usize {
    if len == 0 { 1 } else { len.div_ceil(CHUNK) }
}

fn job_pull(job: &Job, path: &str) -> String {
    let path = path.trim();
    if !path.starts_with('/') {
        return format!("result:{}:pull-error path must be absolute", job.id);
    }
    let Ok(real) = std::fs::canonicalize(path) else {
        return format!("result:{}:pull-error not found", job.id);
    };
    let Ok(meta) = std::fs::metadata(&real) else {
        return format!("result:{}:pull-error stat failed", job.id);
    };
    if !meta.is_file() {
        return format!("result:{}:pull-error not a regular file", job.id);
    }
    if meta.len() > MAX_PULL {
        return format!("result:{}:pull-error file exceeds {} bytes", job.id, MAX_PULL);
    }
    let Ok(data) = std::fs::read(&real) else {
        return format!("result:{}:pull-error read failed", job.id);
    };
    let disp = real.display().to_string();
    let total = chunk_total(data.len());
    (0..total)
        .map(|i| {
            let start = i * CHUNK;
            let end = (start + CHUNK).min(data.len());
            format!("result:{}:file {} {}/{} {}", job.id, disp, i + 1, total, b64_encode(&data[start..end]))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn job_push(job: &Job, rest: &str) -> String {
    let Some((path, data)) = rest.trim().split_once(' ') else {
        return format!("result:{}:push-error usage: push <path> <base64>", job.id);
    };
    let path = path.trim();
    if !path.starts_with('/') {
        return format!("result:{}:push-error path must be absolute", job.id);
    }
    let Some(bytes) = b64_decode(data.trim()) else {
        return format!("result:{}:push-error bad base64", job.id);
    };
    if let Some(parent) = std::path::Path::new(path).parent() {
        if std::fs::create_dir_all(parent).is_err() {
            return format!("result:{}:push-error mkdir failed", job.id);
        }
    }
    if std::fs::write(path, &bytes).is_err() {
        return format!("result:{}:push-error write failed", job.id);
    }
    format!("result:{}:pushed {} {}", job.id, path, bytes.len())
}

fn proc_list() -> Vec<String> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return vec![];
    };
    let mut pids: Vec<u32> = dir
        .flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse().ok()))
        .collect();
    pids.sort_unstable();
    pids.truncate(80);
    let mut out = Vec::new();
    for pid in pids {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let Some((_, after_comm)) = stat.split_once('(') else { continue };
        let Some((comm, tail)) = after_comm.rsplit_once(')') else { continue };
        let state = tail.split_whitespace().next().unwrap_or("?");
        out.push(format!("{pid} {comm} {state}"));
    }
    out
}

fn job_ps(job: &Job) -> String {
    let procs = proc_list();
    if procs.is_empty() {
        return format!("result:{}:ps none", job.id);
    }
    procs.into_iter().map(|p| format!("result:{}:ps {p}", job.id)).collect::<Vec<_>>().join("\n")
}

fn service_list() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(dir) = std::fs::read_dir("/etc/systemd/system") {
        for e in dir.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(".service") {
                out.push(format!("unit {name}"));
            } else if name.ends_with(".wants") {
                if let Ok(w) = std::fs::read_dir(e.path()) {
                    for we in w.flatten() {
                        out.push(format!("enabled {}", we.file_name().to_string_lossy()));
                    }
                }
            }
        }
    }
    if let Ok(dir) = std::fs::read_dir("/etc/init.d") {
        for e in dir.flatten() {
            out.push(format!("initd {}", e.file_name().to_string_lossy()));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn job_services(job: &Job) -> String {
    let svcs = service_list();
    if svcs.is_empty() {
        return format!("result:{}:services none", job.id);
    }
    svcs.into_iter().map(|s| format!("result:{}:svc {s}", job.id)).collect::<Vec<_>>().join("\n")
}

fn find_tool(names: &[&str]) -> Option<String> {
    for name in names {
        for dir in ["/usr/bin", "/usr/local/bin", "/bin"] {
            let p = format!("{dir}/{name}");
            if std::fs::metadata(&p).map(|m| m.is_file()).unwrap_or(false) {
                return Some(p);
            }
        }
    }
    None
}

fn job_screenshot(job: &Job, state_dir: &str) -> String {
    let has_display = std::env::var("DISPLAY").map(|d| !d.is_empty()).unwrap_or(false)
        || std::env::var("WAYLAND_DISPLAY").map(|d| !d.is_empty()).unwrap_or(false);
    if !has_display {
        return format!("result:{}:screenshot-error no display", job.id);
    }
    let Some(tool) = find_tool(&["import", "scrot", "grim"]) else {
        return format!("result:{}:screenshot-error no screenshot tool found", job.id);
    };
    let out = format!("{state_dir}/screenshot.png");
    let args: Vec<&str> = if tool.ends_with("/import") {
        vec!["-window", "root", &out]
    } else {
        vec![&out]
    };
    let ok = Command::new(&tool)
        .args(&args)
        .stdin(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let size = std::fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
    if ok && size > 0 {
        format!("result:{}:screenshot {out} {size}", job.id)
    } else {
        format!("result:{}:screenshot-error {tool} failed", job.id)
    }
}

fn tunnels_reg_path(state_dir: &str) -> String {
    format!("{state_dir}/tunnels.reg")
}

fn save_tunnel_registry(state_dir: &str, lines: &[String]) {
    let _ = std::fs::create_dir_all(state_dir);
    let _ = std::fs::write(tunnels_reg_path(state_dir), lines.join("\n"));
}

fn parse_tunnel_reg_line(line: &str) -> Option<(String, u16, String)> {
    let rest = line.strip_prefix("tunnel ")?;
    let (id, rest) = rest.split_once(' ')?;
    let (port, target) = rest.split_once(' ')?;
    Some((id.to_string(), port.parse().ok()?, target.to_string()))
}

fn load_tunnel_registry(state_dir: &str) -> Vec<(String, u16, String)> {
    std::fs::read_to_string(tunnels_reg_path(state_dir))
        .map(|s| s.lines().filter_map(parse_tunnel_reg_line).collect())
        .unwrap_or_default()
}

fn sync_tunnel_registry(state_dir: &str) {
    let map = tunnels().lock().unwrap();
    let mut lines: Vec<String> = map
        .iter()
        .map(|(k, v)| format!("tunnel {k} {} {}", v.port, v.target))
        .collect();
    drop(map);
    lines.sort();
    save_tunnel_registry(state_dir, &lines);
}

fn valid_target(target: &str) -> bool {
    match target.split_once(':') {
        Some((h, p)) => !h.is_empty() && p.parse::<u16>().is_ok(),
        None => false,
    }
}

fn spawn_tunnel_thread(id: &str, listener: Arc<TcpListener>, target: &str) {
    let id = id.to_string();
    let target = target.to_string();
    std::thread::spawn(move || {
        listener.set_nonblocking(true).ok();
        loop {
            match listener.accept() {
                Ok((sock, _)) => {
                    let target = target.clone();
                    std::thread::spawn(move || handle_tunnel_conn(sock, &target));
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                    if !tunnels().lock().unwrap().contains_key(&id) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
    });
}

fn handle_tunnel_conn(client: TcpStream, target: &str) {
    let Some((h, p)) = target.split_once(':') else { return };
    let Ok(port) = p.parse::<u16>() else { return };
    let Ok(upstream) = TcpStream::connect((h, port)) else { return };
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);
    let (Ok(client2), Ok(upstream2)) = (client.try_clone(), upstream.try_clone()) else { return };
    let a = std::thread::spawn(move || pump(client, upstream));
    let b = std::thread::spawn(move || pump(upstream2, client2));
    let _ = a.join();
    let _ = b.join();
}

fn pump(mut from: TcpStream, mut to: TcpStream) {
    let mut buf = [0u8; 8192];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = to.shutdown(std::net::Shutdown::Both);
}

fn start_tunnel(id: &str, listen_port: u16, target: &str) -> Result<u16, String> {
    if !valid_target(target) {
        return Err("bad target".to_string());
    }
    let mut map = tunnels().lock().unwrap();
    if map.contains_key(id) {
        return Err(format!("tunnel {id} already active"));
    }
    if map.len() >= MAX_TUNNELS {
        return Err(format!("tunnel cap {MAX_TUNNELS} reached"));
    }
    let Ok(listener) = TcpListener::bind(("0.0.0.0", listen_port)) else {
        return Err("bind failed".to_string());
    };
    let Ok(addr) = listener.local_addr() else {
        return Err("no local addr".to_string());
    };
    let arc = Arc::new(listener);
    map.insert(id.to_string(), TunnelHandle { port: addr.port(), target: target.to_string(), _listener: arc.clone() });
    drop(map);
    spawn_tunnel_thread(id, arc, target);
    Ok(addr.port())
}

fn job_tunnel_start(job: &Job, state_dir: &str, rest: &str) -> String {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 3 {
        return format!("result:{}:tunnel-error usage: tunnel <id> <listen_port> <host:port>", job.id);
    }
    let Ok(listen_port) = parts[1].parse::<u16>() else {
        return format!("result:{}:tunnel-error bad port", job.id);
    };
    match start_tunnel(parts[0], listen_port, parts[2]) {
        Ok(port) => {
            sync_tunnel_registry(state_dir);
            format!("result:{}:tunnel {} {port} {}", job.id, parts[0], parts[2])
        }
        Err(e) => format!("result:{}:tunnel-error {e}", job.id),
    }
}

fn job_tunnel_stop(job: &Job, state_dir: &str, rest: &str) -> String {
    let tid = rest.trim();
    let mut map = tunnels().lock().unwrap();
    let removed = map.remove(tid).is_some();
    drop(map);
    sync_tunnel_registry(state_dir);
    if removed {
        format!("result:{}:tunnel-stopped {tid}", job.id)
    } else {
        format!("result:{}:tunnel-error tunnel {tid} not active", job.id)
    }
}

fn job_tunnels_list(job: &Job, state_dir: &str) -> String {
    let reg = load_tunnel_registry(state_dir);
    if reg.is_empty() {
        return format!("result:{}:tunnels none", job.id);
    }
    reg.into_iter()
        .map(|(id, port, target)| format!("result:{}:tunnel {id} {port} {target}", job.id))
        .collect::<Vec<_>>()
        .join("\n")
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn decode_chunked_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        let Some(line_end) = find_subslice(rest, b"\r\n") else { break };
        let size = usize::from_str_radix(String::from_utf8_lossy(&rest[..line_end]).trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        let end = (start + size).min(rest.len());
        out.extend_from_slice(&rest[start..end]);
        rest = &rest[(end + 2).min(rest.len())..];
    }
    out
}

fn http_get(url: &str, cap: usize) -> Option<Vec<u8>> {
    let rest = url.strip_prefix("http://")?;
    let (hp, path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (h, p) = hp.split_once(':').unwrap_or((hp, "80"));
    let mut stream = TcpStream::connect((h, p.parse::<u16>().ok()?)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok()?;
    stream.set_write_timeout(Some(Duration::from_secs(30))).ok()?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {hp}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > cap.saturating_add(65_536 + 4_096) {
                    return None;
                }
            }
            Err(_) => break,
        }
    }
    let split = find_subslice(&raw, b"\r\n\r\n")?;
    let headers = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let body = &raw[split + 4..];
    let out = if headers.contains("transfer-encoding: chunked") {
        decode_chunked_bytes(body)
    } else {
        body.to_vec()
    };
    if out.len() > cap {
        return None;
    }
    Some(out)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ ((!v[4]) & v[6]);
            let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    sha256(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn apply_pending_update(exe: &str) -> bool {
    let marker = format!("{exe}.pending");
    let Ok(new_path) = std::fs::read_to_string(&marker) else {
        return false;
    };
    let new_path = new_path.trim();
    if new_path.is_empty() || !std::path::Path::new(new_path).exists() {
        let _ = std::fs::remove_file(&marker);
        return false;
    }
    if std::fs::rename(new_path, exe).is_err() {
        return false;
    }
    let _ = std::fs::remove_file(&marker);
    true
}

fn job_update(job: &Job, rest: &str) -> String {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 2 {
        return format!("result:{}:update-error usage: update <url> <sha256>", job.id);
    }
    let url = parts[0];
    let want = parts[1].to_ascii_lowercase();
    if !url.starts_with("http://") {
        return format!("result:{}:update-error http only", job.id);
    }
    if want.len() != 64 || !want.chars().all(|c| c.is_ascii_hexdigit()) {
        return format!("result:{}:update-error bad sha256", job.id);
    }
    let Some(data) = http_get(url, MAX_UPDATE_BYTES) else {
        return format!("result:{}:update-error download failed", job.id);
    };
    let got = sha256_hex(&data);
    if got != want {
        return format!("result:{}:update-error sha-mismatch got={got}", job.id);
    }
    let exe = exe_path();
    let Some(dir) = std::path::Path::new(&exe).parent() else {
        return format!("result:{}:update-error no exe dir", job.id);
    };
    let tmp = dir.join(".lantern-beacon.new");
    if std::fs::write(&tmp, &data).is_err() {
        return format!("result:{}:update-error temp write failed", job.id);
    }
    format!("result:{}:{}", job.id, activate_update(&exe, &tmp, &got))
}

#[cfg(unix)]
fn activate_update(exe: &str, tmp: &std::path::Path, got: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o755));
    if std::fs::rename(tmp, exe).is_err() {
        return "update-error swap failed".to_string();
    }
    let spawned = Command::new(exe)
        .arg("loop")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok();
    if !spawned {
        return "update-error binary swapped but spawn failed".to_string();
    }
    RESTART.store(true, Ordering::Relaxed);
    format!("updated {got}")
}

#[cfg(windows)]
fn activate_update(exe: &str, tmp: &std::path::Path, got: &str) -> String {
    let new_path = format!("{exe}.new");
    if std::fs::rename(tmp, &new_path).is_err() {
        return "update-error staging failed".to_string();
    }
    if std::fs::write(format!("{exe}.pending"), &new_path).is_err() {
        return "update-error marker write failed".to_string();
    }
    format!("update-pending {got}")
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
    sync_tunnel_registry(&state_dir);
    let _ = apply_pending_update(&exe_path());
    let host_id = machine_id();
    loop {
        let spooled: Vec<String> = load_spool(&state_dir).into();
        let mut body = inventory_lines(&token, &host_id).join("\n");
        if !spooled.is_empty() {
            body.push('\n');
            body.push_str(&spooled.join("\n"));
        }
        if let Some(response) = http_post(&collector, "/ingest", &token, &host_id, &body) {
            let jobs = parse_jobs(&response);
            let mut executed: Vec<(String, String)> = Vec::new();
            for job in jobs.iter().take(10) {
                let r = dispatch_job(job, &state_dir);
                executed.push((job.id.clone(), r));
            }
            let acked = response.contains("ok");
            let flat = spool_after_checkin(&spooled, &executed, acked);
            save_spool(&state_dir, &flat);
            if RESTART.load(Ordering::Relaxed) {
                std::process::exit(0);
            }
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
    fn ack_replaces_delivered_results_and_keeps_fresh_ones() {
        let delivered = vec!["result:old:ps 1 init S".to_string()];
        let fresh = vec![("new1".to_string(), "result:new1:pushed /tmp/x 4".to_string())];
        let out = spool_after_checkin(&delivered, &fresh, true);
        assert_eq!(out, vec!["result:new1:pushed /tmp/x 4"]);
        let retry = spool_after_checkin(&delivered, &fresh, false);
        assert_eq!(retry.len(), 2);
        assert_eq!(retry[0], "result:old:ps 1 init S");
        let dup = vec![("old".to_string(), "result:old:ps 2 kthreadd S".to_string())];
        let replaced = spool_after_checkin(&delivered, &dup, false);
        assert_eq!(replaced, vec!["result:old:ps 2 kthreadd S".to_string()]);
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

    fn test_dir(tag: &str) -> String {
        let d = format!("{}/lantern-beacon-test-{tag}-{}", std::env::temp_dir().to_string_lossy(), std::process::id());
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::create_dir_all(&d);
        d
    }

    fn job(id: &str, cmd: &str) -> Job {
        Job { id: id.to_string(), command: cmd.to_string() }
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        let cases: Vec<(&[u8], &str)> = vec![
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (raw, want) in cases {
            assert_eq!(b64_encode(raw), want);
            assert_eq!(b64_decode(want).unwrap(), raw);
        }
        assert!(b64_decode("Z*9v").is_none());
        assert!(b64_decode("Z").is_none());
    }

    #[test]
    fn sha256_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256_hex(&million_a),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn chunk_math_covers_edges() {
        assert_eq!(chunk_total(0), 1);
        assert_eq!(chunk_total(1), 1);
        assert_eq!(chunk_total(CHUNK), 1);
        assert_eq!(chunk_total(CHUNK + 1), 2);
        assert_eq!(chunk_total(MAX_PULL as usize), 32);
    }

    #[test]
    fn pull_chunks_a_real_file() {
        let dir = test_dir("pull");
        let f = format!("{dir}/data.bin");
        let data: Vec<u8> = (0..70_000usize).map(|i| (i % 251) as u8).collect();
        std::fs::write(&f, &data).unwrap();
        let r = dispatch_job(&job("p1", &format!("pull {f}")), &dir);
        let lines: Vec<&str> = r.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("result:p1:file "));
        assert!(lines[0].contains(" 1/2 "));
        assert!(lines[1].contains(" 2/2 "));
        let mut joined = Vec::new();
        for l in &lines {
            let b64 = l.rsplit(' ').next().unwrap();
            joined.extend_from_slice(&b64_decode(b64).unwrap());
        }
        assert_eq!(joined, data);
        let missing = dispatch_job(&job("p2", "pull /definitely/not/here"), &dir);
        assert!(missing.contains("pull-error"));
        let relative = dispatch_job(&job("p3", "pull data.bin"), &dir);
        assert!(relative.contains("pull-error"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn push_writes_parents_and_confirms_bytes() {
        let dir = test_dir("push");
        let target = format!("{dir}/a/b/c.txt");
        let payload = b64_encode(b"hello push");
        let r = dispatch_job(&job("pu1", &format!("push {target} {payload}")), &dir);
        assert_eq!(r, format!("result:pu1:pushed {target} 10"));
        assert_eq!(std::fs::read(&target).unwrap(), b"hello push");
        let bad = dispatch_job(&job("pu2", &format!("push {dir}/x not-base64!!")), &dir);
        assert!(bad.contains("push-error"));
        let rel = dispatch_job(&job("pu3", &format!("push rel/path {payload}")), &dir);
        assert!(rel.contains("push-error"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ps_lists_init_with_state() {
        let procs = proc_list();
        assert!(!procs.is_empty());
        assert!(procs.len() <= 80);
        assert!(procs.iter().any(|p| p.starts_with("1 ")));
        assert!(procs.iter().all(|p| p.split_whitespace().count() >= 3));
        let r = dispatch_job(&job("ps1", "ps"), "/tmp");
        assert!(r.contains("result:ps1:ps 1 "));
    }

    #[test]
    fn services_listing_formats_units() {
        for s in service_list() {
            assert!(s.starts_with("unit ") || s.starts_with("enabled ") || s.starts_with("initd "));
        }
        let r = dispatch_job(&job("sv1", "services"), "/tmp");
        assert!(r.starts_with("result:sv1:"));
    }

    #[test]
    fn tunnel_registry_round_trips() {
        let dir = test_dir("reg");
        save_tunnel_registry(&dir, &["tunnel a 1234 10.0.0.1:80".into(), "tunnel b 22 127.0.0.1:22".into()]);
        let got = load_tunnel_registry(&dir);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], ("a".to_string(), 1234, "10.0.0.1:80".to_string()));
        assert_eq!(got[1], ("b".to_string(), 22, "127.0.0.1:22".to_string()));
        assert!(load_tunnel_registry(&dir).iter().all(|(id, _, _)| !id.is_empty()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tunnel_moves_bytes_between_two_endpoints() {
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let tport = target.local_addr().unwrap().port();
        let echo = std::thread::spawn(move || {
            if let Ok((mut s, _)) = target.accept() {
                let mut buf = [0u8; 4096];
                if let Ok(n) = s.read(&mut buf) {
                    let _ = s.write_all(&buf[..n]);
                }
            }
        });
        let lport = start_tunnel("ttest", 0, &format!("127.0.0.1:{tport}")).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", lport)).unwrap();
        c.write_all(b"ping through tunnel").unwrap();
        let mut buf = vec![0u8; 64];
        let n = c.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping through tunnel");
        let _ = c.shutdown(std::net::Shutdown::Both);
        echo.join().unwrap();
        tunnels().lock().unwrap().remove("ttest");
    }

    #[test]
    fn tunnel_start_stop_and_cap_work() {
        let dir = test_dir("tunnel");
        let r = dispatch_job(&job("t1", "tunnel t1 0 127.0.0.1:9"), &dir);
        let parts: Vec<&str> = r.split_whitespace().collect();
        assert_eq!(parts[0], "result:t1:tunnel");
        assert_eq!(parts[1], "t1");
        let port: u16 = parts[2].parse().unwrap();
        let listed = dispatch_job(&job("t2", "tunnels"), &dir);
        assert!(listed.contains(&format!("tunnel t1 {port} 127.0.0.1:9")));
        let dup = dispatch_job(&job("t3", "tunnel t1 0 127.0.0.1:9"), &dir);
        assert!(dup.contains("tunnel-error"));
        for i in 0..MAX_TUNNELS {
            dispatch_job(&job("tc", &format!("tunnel cap{i} 0 127.0.0.1:9")), &dir);
        }
        let over = dispatch_job(&job("t4", "tunnel over-cap 0 127.0.0.1:9"), &dir);
        assert!(over.contains("cap 8"));
        let stopped = dispatch_job(&job("t5", "tunnel-stop t1"), &dir);
        assert_eq!(stopped, "result:t5:tunnel-stopped t1");
        let mut gone = false;
        for _ in 0..20 {
            if TcpStream::connect(("127.0.0.1", port)).is_err() {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(gone, "listener still accepting after tunnel-stop");
        let reg = load_tunnel_registry(&dir);
        assert!(reg.iter().all(|(id, _, _)| id != "t1"));
        {
            let mut m = tunnels().lock().unwrap();
            for (id, _, _) in reg {
                m.remove(&id);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_marker_flow_swaps_binary_next_start() {
        let dir = test_dir("update");
        let exe = format!("{dir}/beacon.exe");
        std::fs::write(&exe, b"old-binary").unwrap();
        assert!(!apply_pending_update(&exe));
        let new = format!("{exe}.new");
        std::fs::write(&new, b"new-binary").unwrap();
        std::fs::write(format!("{exe}.pending"), &new).unwrap();
        assert!(apply_pending_update(&exe));
        assert_eq!(std::fs::read(&exe).unwrap(), b"new-binary");
        assert!(!std::path::Path::new(&format!("{exe}.pending")).exists());
        assert!(!apply_pending_update(&exe));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_rejects_https_bad_sha_and_dead_targets() {
        let r1 = dispatch_job(&job("u1", "update https://example.com/b deadbeef"), "/tmp");
        assert!(r1.contains("update-error"));
        assert!(r1.contains("http only"));
        let r2 = dispatch_job(&job("u2", "update http://example.com/b zzz"), "/tmp");
        assert!(r2.contains("bad sha256"));
        let abc_sha = sha256_hex(b"abc");
        let r3 = dispatch_job(&job("u3", &format!("update http://127.0.0.1:1/b {abc_sha}")), "/tmp");
        assert!(r3.contains("download failed"));
    }

    #[test]
    fn http_get_downloads_and_caps() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 8192];
            let _ = sock.read(&mut buf);
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789").unwrap();
        });
        let body = http_get(&format!("http://127.0.0.1:{port}/bin"), 1024).unwrap();
        server.join().unwrap();
        assert_eq!(body, b"0123456789");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 8192];
            let _ = sock.read(&mut buf);
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789").unwrap();
        });
        let over = http_get(&format!("http://127.0.0.1:{port}/bin"), 5);
        server.join().unwrap();
        assert!(over.is_none());
    }

    #[test]
    fn screenshot_reports_honestly() {
        let dir = test_dir("shot");
        let r = dispatch_job(&job("s1", "screenshot"), &dir);
        assert!(r.starts_with("result:s1:screenshot"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dispatch_table_covers_every_verb() {
        let dir = test_dir("dispatch");
        let cases = [
            ("d01", "ps"),
            ("d02", "services"),
            ("d03", "tunnels"),
            ("d04", "screenshot"),
            ("d05", "tunnel d05 0 127.0.0.1:9"),
            ("d06", "tunnel-stop d05"),
            ("d07", "pull /definitely/not/here"),
            ("d08", "push /definitely/not/writable b2g="),
            ("d09", "update https://x/y deadbeef"),
            ("d10", "echo shell-fallback"),
        ];
        for (id, cmd) in cases {
            let r = dispatch_job(&job(id, cmd), &dir);
            assert!(r.starts_with(&format!("result:{id}:")), "verb `{cmd}` produced `{r}`");
        }
        let shell = dispatch_job(&job("d10", "echo shell-fallback"), &dir);
        assert!(shell.contains("shell-fallback"));
        {
            let mut m = tunnels().lock().unwrap();
            m.remove("d05");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
