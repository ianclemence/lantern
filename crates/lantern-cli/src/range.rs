use anyhow::{bail, Context, Result};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const SERVICES: &[(&str, u16, &str)] = &[
    ("portal", 8801, "portal/app.py"),
    ("owa", 8802, "owa/app.py"),
    ("prtg", 8803, "prtg/app.py"),
    ("mail", 8804, "mail/app.py"),
    ("tlsd", 8806, "tlsd/app.py"),
];

const START_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

pub fn up(services: Option<&str>) -> Result<()> {
    let wanted = select_services(services)?;
    ensure_dirs()?;
    let mut started = 0usize;
    for (name, port, script) in wanted {
        let pid = pid_state(name, &range_dir()?.join("run"));
        if port_open(*port) && pid.alive {
            println!("range: {name} already up (pid {})", pid.pid.unwrap_or(0));
            continue;
        }
        if port_open(*port) {
            println!("range: {name} port {port} already served by another process, leaving it alone");
            continue;
        }
        spawn_service(name, script)?;
        wait_for_port(*port, START_TIMEOUT)
            .with_context(|| format!("{name} did not accept on port {port} in time"))?;
        println!("range: {name} up on 127.0.0.1:{port}");
        started += 1;
    }
    if started == 0 {
        println!("range: nothing to start");
    }
    println!("range: beacon-collector runs inside `lantern daemon` (LANTERN_C2_PORT), not started here");
    Ok(())
}

pub fn down() -> Result<()> {
    let run_dir = range_dir()?.join("run");
    if !run_dir.is_dir() {
        println!("range: not running");
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = std::fs::read_dir(&run_dir)?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "pid"))
        .collect();
    entries.sort();
    let mut stopped = 0usize;
    for path in entries {
        let Some(raw) = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| text.trim().parse::<i32>().ok())
        else {
            let _ = std::fs::remove_file(&path);
            continue;
        };
        if stop_pid(raw, STOP_TIMEOUT) {
            println!("range: stopped {} (pid {raw})", name_of(&path));
            stopped += 1;
        } else {
            println!("range: {} pid {raw} did not stop cleanly", name_of(&path));
        }
        let _ = std::fs::remove_file(&path);
    }
    if stopped == 0 {
        println!("range: nothing to stop");
    }
    sweep_orphans(&run_dir);
    Ok(())
}

fn sweep_orphans(run_dir: &Path) {
    let range_root = run_dir.parent().unwrap_or(Path::new("/nonexistent"));
    let mut swept = 0usize;
    let my_pid = std::process::id();
    let proc_entries = match std::fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in proc_entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        let Ok(pid) = name.parse::<i32>() else {
            continue;
        };
        if pid == my_pid as i32 {
            continue;
        }
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let cmd = String::from_utf8_lossy(&cmdline).replace('\0', " ");
        if !cmd.contains("python3") || !cmd.contains(range_root.to_string_lossy().as_ref()) {
            continue;
        }
        if !cmd.contains("/app.py") && !cmd.contains("app.py") {
            continue;
        }
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        swept += 1;
    }
    if swept > 0 {
        let deadline = Instant::now() + STOP_TIMEOUT;
        while Instant::now() < deadline {
            if !pid_alive_range(range_root) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        println!("range: swept {swept} orphaned service process(es)");
    }
}

fn pid_alive_range(range_root: &Path) -> bool {
    let proc_entries = match std::fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(_) => return false,
    };
    for entry in proc_entries.flatten() {
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let cmd = String::from_utf8_lossy(&cmdline).replace('\0', " ");
        if cmd.contains("python3") && cmd.contains(range_root.to_string_lossy().as_ref()) && cmd.contains("app.py") {
            return true;
        }
    }
    false
}

pub fn status() -> Result<()> {
    let run_dir = range_dir()?.join("run");
    for (name, port, _) in SERVICES {
        let pid = pid_state(name, &run_dir);
        let port_state = if port_open(*port) { "listening" } else { "closed" };
        let pid_state = match (pid.pid, pid.alive) {
            (Some(pid), true) => format!("pid {pid}"),
            (Some(_), false) => "dead".to_string(),
            (None, _) => "no process".to_string(),
        };
        println!("range: {name} {port_state} on 127.0.0.1:{port} ({pid_state})");
    }
    println!("range: beacon-collector lives in `lantern daemon`, check `lantern daemon` output");
    Ok(())
}

fn select_services(services: Option<&str>) -> Result<Vec<&'static (&'static str, u16, &'static str)>> {
    let Some(list) = services else {
        return Ok(SERVICES.iter().collect());
    };
    let names: Vec<&str> = list.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    let mut picked = Vec::new();
    for name in &names {
        let found = SERVICES
            .iter()
            .find(|(svc, _, _)| svc == name)
            .ok_or_else(|| {
                let known: Vec<&str> = SERVICES.iter().map(|(svc, _, _)| *svc).collect();
                anyhow::anyhow!("unknown service `{name}`, known: {}", known.join(", "))
            })?;
        picked.push(found);
    }
    Ok(picked)
}

fn range_dir() -> Result<PathBuf> {
    if let Ok(from_env) = std::env::var("LANTERN_RANGE_DIR") {
        let path = PathBuf::from(from_env);
        if path.join("manifest.json").is_file() {
            return Ok(path);
        }
    }
    let mut cwd = std::env::current_dir().context("reading the current directory")?;
    loop {
        let candidate = cwd.join("range");
        if candidate.join("manifest.json").is_file() {
            return Ok(candidate);
        }
        if !cwd.pop() {
            break;
        }
    }
    let from_build = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../range");
    if from_build.join("manifest.json").is_file() {
        return Ok(from_build);
    }
    bail!("no range/ directory found (looked from cwd upward and beside the build tree)")
}

fn ensure_dirs() -> Result<()> {
    let root = range_dir()?;
    for sub in ["run", "logs", "state"] {
        std::fs::create_dir_all(root.join(sub))
            .with_context(|| format!("creating range/{sub}"))?;
    }
    Ok(())
}

fn spawn_service(name: &str, script: &str) -> Result<()> {
    let root = range_dir()?;
    let script_path = root.join(script);
    if !script_path.is_file() {
        bail!("missing service script {}", script_path.display());
    }
    let log = std::fs::File::create(root.join("logs").join(format!("{name}.log")))
        .with_context(|| format!("opening the {name} log"))?;
    let err = log
        .try_clone()
        .context("cloning the log handle for stderr")?;
    let mut command = Command::new("python3");
    command
        .arg(&script_path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(err))
        .process_group(0);
    let child = command
        .spawn()
        .with_context(|| format!("spawning python3 {script}"))?;
    std::fs::write(root.join("run").join(format!("{name}.pid")), child.id().to_string())
        .context("writing the pidfile")?;
    Ok(())
}

fn wait_for_port(port: u16, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if port_open(port) {
            return Ok(());
        }
        if Instant::now() > deadline {
            bail!("port {port} never opened");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn port_open(port: u16) -> bool {
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("valid loopback addr");
    TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
}

struct PidState {
    pid: Option<u32>,
    alive: bool,
}

fn pid_state(name: &str, run_dir: &Path) -> PidState {
    let path = run_dir.join(format!("{name}.pid"));
    let Some(pid) = std::fs::read_to_string(&path)
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
    else {
        return PidState { pid: None, alive: false };
    };
    let alive = pid_alive(pid as i32);
    PidState { pid: Some(pid), alive }
}

fn pid_alive(pid: i32) -> bool {
    unsafe { libc::kill(pid, 0) == 0 }
}

fn stop_pid(pid: i32, timeout: Duration) -> bool {
    if !pid_alive(pid) {
        return true;
    }
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !pid_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    std::thread::sleep(Duration::from_millis(100));
    !pid_alive(pid)
}

fn name_of(path: &Path) -> String {
    path.file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_services_rejects_unknown_names() {
        assert!(select_services(Some("portal,mail")).is_ok());
        assert!(select_services(Some("bogus")).is_err());
    }
}
