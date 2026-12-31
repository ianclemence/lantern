use std::collections::BTreeMap;
use std::format;
use std::fs;
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::string::{String, ToString};
use std::time::{SystemTime, UNIX_EPOCH};
use std::vec;
use std::vec::Vec;

use serde_json::{json, Map, Value};

use crate::FIELDS;

pub const SECTIONS: &[&str] = &[
    "location_language",
    "device_identifiers",
    "hardware",
    "network",
    "user_activity",
    "security_status",
    "vm_cloud",
    "runtime",
    "cli",
];

pub const QUERY_COUNT: usize = 153;
pub const FIELD_COUNT: usize = 136;
pub const REPORT_CAP_BYTES: usize = 256 * 1024;

const VALUE_CAP_CHARS: usize = 1024;
const ARRAY_CAP: usize = 32;

pub struct Probes {
    root: PathBuf,
}

impl Probes {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel.trim_start_matches('/'))
    }

    fn rd(&self, rel: &str, cap: usize) -> Option<String> {
        let raw = fs::read(self.p(rel)).ok()?;
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len().min(cap * 4));
        let text = String::from_utf8_lossy(&raw[..end.min(raw.len())]).to_string();
        Some(cap_str(text.trim()))
    }

    fn exists(&self, rel: &str) -> bool {
        self.p(rel).exists()
    }

    fn is_dir(&self, rel: &str) -> bool {
        self.p(rel).is_dir()
    }

    fn list(&self, rel: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(entries) = fs::read_dir(self.p(rel)) {
            for e in entries.flatten() {
                out.push(e.file_name().to_string_lossy().to_string());
            }
        }
        out.sort();
        out
    }

    fn link_target(&self, rel: &str) -> Option<String> {
        fs::read_link(self.p(rel))
            .ok()
            .map(|t| cap_str(&t.to_string_lossy()))
    }

    fn mtime_unix(&self, rel: &str) -> Option<u64> {
        let md = fs::metadata(self.p(rel)).ok()?;
        md.modified().ok()?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
    }

    fn glob(&self, rel: &str) -> Vec<String> {
        let dir_part = match rel.rfind('/') {
            Some(i) => &rel[..i],
            None => "",
        };
        let pat = rel.rsplit('/').next().unwrap_or(rel);
        let mut out = Vec::new();
        for name in self.list(dir_part) {
            if glob_match(pat, &name) {
                out.push(if dir_part.is_empty() {
                    name
                } else {
                    format!("{dir_part}/{name}")
                });
            }
        }
        out
    }
}

fn glob_match(pat: &str, name: &str) -> bool {
    let (head, tail) = match pat.split_once('*') {
        Some((h, t)) => (h, t),
        None => return pat == name,
    };
    let Some(rest) = name.strip_prefix(head) else {
        return false;
    };
    if tail.is_empty() {
        return true;
    }
    rest.ends_with(tail) && rest.len() >= tail.len()
}

pub struct Query {
    pub n: u16,
    pub section: usize,
    pub field: &'static str,
    pub f: fn(&Probes) -> Value,
}

fn cap_str(t: &str) -> String {
    t.chars().take(VALUE_CAP_CHARS).collect()
}

fn s(v: impl Into<String>) -> Value {
    Value::String(cap_str(&v.into()))
}

fn num(v: u64) -> Value {
    json!(v)
}

fn num_or_null(v: Option<u64>) -> Value {
    match v {
        Some(x) => json!(x),
        None => Value::Null,
    }
}

fn bool_val(v: bool) -> Value {
    json!(v)
}

fn arr(v: Vec<Value>) -> Value {
    Value::Array(v.into_iter().take(ARRAY_CAP).collect())
}

fn obj<I, K>(pairs: I) -> Value
where
    I: IntoIterator<Item = (K, Value)>,
    K: Into<String>,
{
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.into(), v);
    }
    Value::Object(m)
}

fn env_val(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty()).map(|v| cap_str(v.trim()))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn iso_from_unix(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let (h, mi, se) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{se:02}Z")
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

const B64T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_nopad(data: &[u8]) -> String {
    let mut out = String::new();
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let x = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(B64T[(x >> 18 & 63) as usize] as char);
        out.push(B64T[(x >> 12 & 63) as usize] as char);
        if c.len() > 1 {
            out.push(B64T[(x >> 6 & 63) as usize] as char);
        }
        if c.len() > 2 {
            out.push(B64T[(x & 63) as usize] as char);
        }
    }
    out
}

fn b64_decode(t: &str) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for c in t.bytes() {
        if c == b'=' {
            break;
        }
        let v = B64T.iter().position(|&d| d == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn ssh_fingerprint(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let blob = text.split_whitespace().nth(1)?;
    let key = b64_decode(blob)?;
    Some(format!("SHA256:{}", b64_nopad(&sha256_hex(&key).into_bytes())))
}

fn cpuinfo(p: &Probes) -> String {
    p.rd("proc/cpuinfo", 64 * 1024).unwrap_or_default()
}

fn cpuinfo_first(text: &str, key: &str) -> Option<String> {
    for block in text.split("\n\n") {
        for line in block.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim() == key {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

fn cpuinfo_count(text: &str, key: &str) -> usize {
    text.lines()
        .filter(|l| l.split_once(':').map(|(k, _)| k.trim() == key).unwrap_or(false))
        .count()
}

fn hex_ip_be(hex: &str) -> String {
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .filter_map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
        .collect();
    if bytes.len() == 4 {
        return bytes.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(".");
    }
    let words: Vec<String> = bytes
        .chunks(2)
        .map(|c| format!("{:02x}{:02x}", c[0], *c.get(1).unwrap_or(&0)))
        .collect();
    let joined = words.join(":");
    match joined.find("::") {
        Some(_) => joined,
        None => joined
            .split("::")
            .next()
            .map(|s| s.to_string())
            .unwrap_or(joined),
    }
}

fn tcp_table(p: &Probes, rel: &str) -> Vec<(String, u16, String, u16, u8)> {
    let mut out = Vec::new();
    let Some(text) = p.rd(rel, 128 * 1024) else {
        return out;
    };
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Some((lip, lport)) = cols[1].split_once(':') else {
            continue;
        };
        let Some((rip, rport)) = cols[2].split_once(':') else {
            continue;
        };
        let (Ok(lp), Ok(rp), Ok(st)) = (
            u16::from_str_radix(lport, 16),
            u16::from_str_radix(rport, 16),
            u8::from_str_radix(cols[3], 16),
        ) else {
            continue;
        };
        out.push((hex_ip_be(lip), lp, hex_ip_be(rip), rp, st));
    }
    out
}

fn proc_status(p: &Probes, pid_rel: &str, key: &str) -> Option<String> {
    let text = p.rd(&format!("{pid_rel}/status"), 16 * 1024)?;
    text.lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().to_string())
}

fn home_dir() -> Option<PathBuf> {
    env_val("HOME").map(PathBuf::from)
}

fn path_dirs() -> Vec<PathBuf> {
    env_val("PATH")
        .map(|p| p.split(':').filter(|d| !d.is_empty()).map(PathBuf::from).collect())
        .unwrap_or_default()
}

fn which(name: &str) -> Option<PathBuf> {
    for dir in path_dirs() {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn data_dir() -> PathBuf {
    if let Some(d) = env_val("LANTERN_DATA_DIR") {
        return PathBuf::from(d);
    }
    if let Some(app) = env_val("APPDATA") {
        return PathBuf::from(app).join("lantern");
    }
    home_dir()
        .unwrap_or_else(|| PathBuf::from("/"))
        .join(".local/share/lantern")
}

fn passwd_name(uid: u32) -> Option<String> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    for line in text.lines() {
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() >= 3 && cols[2].parse::<u32>().ok() == Some(uid) {
            return Some(cols[0].to_string());
        }
    }
    None
}

fn group_names_for(ids: &[u32]) -> Vec<Value> {
    let mut names = Vec::new();
    let Ok(text) = fs::read_to_string("/etc/group") else {
        return ids.iter().map(|i| json!(i)).collect();
    };
    for id in ids {
        let mut found = None;
        for line in text.lines() {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() >= 3 && cols[2].parse::<u32>().ok() == Some(*id) {
                found = Some(cols[0].to_string());
                break;
            }
        }
        names.push(match found {
            Some(n) => json!(n),
            None => json!(id),
        });
    }
    names
}

fn git_dir(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start.to_path_buf());
    while let Some(dir) = cur {
        let dot = dir.join(".git");
        if dot.is_dir() {
            return Some(dot);
        }
        if dot.is_file() {
            let text = fs::read_to_string(&dot).ok()?;
            let target = text.trim().strip_prefix("gitdir:")?.trim().to_string();
            let gp = if Path::new(&target).is_absolute() {
                PathBuf::from(target)
            } else {
                dir.join(target)
            };
            return Some(gp);
        }
        cur = dir.parent().map(|p| p.to_path_buf());
    }
    None
}

fn git_config_value(git: &Path, key: &str) -> Option<String> {
    let text = fs::read_to_string(git.join("config")).ok()?;
    let mut in_section = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            let head = line.trim_start_matches('[').trim_end_matches(']');
            in_section = head.split_whitespace().next() == Some(key.split('.').next().unwrap_or(key));
        } else if in_section {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == key.split('.').nth(1).unwrap_or(key) {
                    return Some(v.trim().trim_matches('"').to_string());
                }
            }
        }
    }
    None
}

fn git_changed_files(git: &Path) -> Option<Vec<Value>> {
    let data = fs::read(git.join("index")).ok()?;
    if data.len() < 12 || &data[0..4] != b"DIRC" {
        return None;
    }
    let version = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if version != 2 && version != 3 {
        return None;
    }
    let count = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
    let mut off = 12usize;
    let mut changed = Vec::new();
    for _ in 0..count {
        if off + 62 > data.len() {
            break;
        }
        let mtime = u32::from_be_bytes([data[off + 8], data[off + 9], data[off + 10], data[off + 11]]);
        let size = u32::from_be_bytes([data[off + 36], data[off + 37], data[off + 38], data[off + 39]]);
        let flags = u16::from_be_bytes([data[off + 60], data[off + 61]]) as usize;
        let name_len = flags & 0x0FFF;
        let name_start = off + 62;
        let name_end = if name_len < 0x0FFF {
            name_start + name_len
        } else {
            data[name_start..].iter().position(|&b| b == 0).map(|i| name_start + i)?
        };
        if name_end > data.len() {
            break;
        }
        let name = String::from_utf8_lossy(&data[name_start..name_end]).to_string();
        let entry_len = (name_end - off + 8) & !7;
        off += entry_len;
        let full = git.parent()?.join(&name);
        match fs::metadata(&full) {
            Ok(md) => {
                let ok_size = md.len() == u64::from(size);
                let ok_mtime = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() == u64::from(mtime))
                    .unwrap_or(false);
                if !ok_size || !ok_mtime {
                    changed.push(json!(name));
                }
            }
            Err(_) => changed.push(json!(name)),
        }
        if changed.len() >= ARRAY_CAP {
            break;
        }
    }
    Some(changed)
}

fn parse_u64(t: &str) -> Option<u64> {
    t.trim().parse().ok()
}

#[cfg(unix)]
fn ip_table() -> Vec<Value> {
    let mut out = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ia = cur;
            cur = (*ia).ifa_next;
            if (*ia).ifa_addr.is_null() {
                continue;
            }
            let addr = (*ia).ifa_addr;
            if (*ia).ifa_name.is_null() {
                continue;
            }
            let name = std::ffi::CStr::from_ptr((*ia).ifa_name).to_string_lossy().to_string();
            let fam = (*addr).sa_family as i32;
            let entry = match fam {
                libc::AF_INET => {
                    let sin = addr as *const libc::sockaddr_in;
                    let b = (*sin).sin_addr.s_addr.to_be_bytes();
                    json!({"iface": name, "addr": format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])})
                }
                libc::AF_INET6 => {
                    let sin6 = addr as *const libc::sockaddr_in6;
                    let b = (*sin6).sin6_addr.s6_addr;
                    let mut hexw = String::new();
                    for (i, w) in b.chunks(2).enumerate() {
                        if i > 0 {
                            hexw.push(':');
                        }
                        hexw.push_str(&format!("{:02x}{:02x}", w[0], w[1]));
                    }
                    json!({"iface": name, "addr": hexw})
                }
                _ => continue,
            };
            out.push(entry);
            if out.len() >= ARRAY_CAP {
                break;
            }
        }
        libc::freeifaddrs(ifap);
    }
    out
}

#[cfg(not(unix))]
fn ip_table() -> Vec<Value> {
    Vec::new()
}

fn clock_tck() -> u64 {
    #[cfg(unix)]
    unsafe {
        libc::sysconf(libc::_SC_CLK_TCK).max(1) as u64
    }
    #[cfg(not(unix))]
    {
        100
    }
}

fn utmp_logins() -> Option<Vec<Value>> {
    const REC: usize = 384;
    const USER_PROCESS: u16 = 7;
    let data = fs::read("/var/log/wtmp").ok()?;
    let total = data.len();
    if total < REC {
        return None;
    }
    let mut out = Vec::new();
    let mut start = total - total % REC;
    while start >= REC && out.len() < 5 {
        let rec = &data[start - REC..start];
        start -= REC;
        let utype = u16::from_ne_bytes([rec[0], rec[1]]);
        if utype != USER_PROCESS {
            continue;
        }
        let line = String::from_utf8_lossy(&rec[8..40]).trim_end_matches('\0').to_string();
        let user = String::from_utf8_lossy(&rec[44..76]).trim_end_matches('\0').to_string();
        let host = String::from_utf8_lossy(&rec[76..332]).trim_end_matches('\0').to_string();
        let sec = u32::from_ne_bytes([rec[336], rec[337], rec[338], rec[339]]) as u64;
        out.push(obj(vec![
            ("user", s(user)),
            ("tty", s(line)),
            ("host", s(host)),
            ("time", s(iso_from_unix(sec))),
        ]));
    }
    Some(out)
}

fn q_lang_env(_: &Probes) -> Value {
    match env_val("LANG") {
        Some(l) => obj(vec![("env_lang", s(l))]),
        None => Value::Null,
    }
}

fn q_country(_: &Probes) -> Value {
    let loc = env_val("LC_ALL")
        .or_else(|| env_val("LC_MESSAGES"))
        .or_else(|| env_val("LANG"));
    let region = loc
        .as_deref()
        .and_then(|l| l.split('.').next())
        .and_then(|l| l.split('_').nth(1))
        .map(|r| r.to_string());
    match region {
        Some(r) => s(r),
        None => Value::Null,
    }
}

fn q_tz_file(p: &Probes) -> Value {
    let zone = p.rd("etc/timezone", 256).filter(|z| !z.is_empty());
    let link = p.link_target("etc/localtime");
    if zone.is_none() && link.is_none() {
        return Value::Null;
    }
    obj(vec![
        (
            "zone",
            zone.map(|z| Value::String(cap_str(&z))).unwrap_or(Value::Null),
        ),
        (
            "localtime",
            link.map(|l| Value::String(cap_str(&l))).unwrap_or(Value::Null),
        ),
    ])
}

fn q_ntp_conf(p: &Probes) -> Value {
    let sources = [
        "etc/systemd/timesyncd.conf",
        "etc/chrony/chrony.conf",
        "etc/chrony.conf",
        "etc/ntp.conf",
    ];
    let configured: Vec<Value> = sources
        .iter()
        .filter(|r| p.exists(r))
        .map(|r| s(r.trim_start_matches("etc/")))
        .collect();
    if configured.is_empty() {
        Value::Null
    } else {
        obj(vec![("configured", arr(configured))])
    }
}

fn q_ntp_sync(p: &Probes) -> Value {
    if p.exists("run/systemd/timesync/synchronized") {
        obj(vec![("synchronized", bool_val(true))])
    } else if p.is_dir("run/systemd/timesync") {
        obj(vec![("synchronized", bool_val(false))])
    } else {
        Value::Null
    }
}

fn q_machine_id(p: &Probes) -> Value {
    match p.rd("etc/machine-id", 64) {
        Some(id) if !id.is_empty() => obj(vec![("machine_id", s(id))]),
        _ => Value::Null,
    }
}

fn q_machine_id_history(p: &Probes) -> Value {
    let dbus = p.rd("var/lib/dbus/machine-id", 64);
    match dbus {
        Some(d) if !d.is_empty() => {
            let main = p.rd("etc/machine-id", 64).unwrap_or_default();
            let matches = main == d;
            obj(vec![
                ("dbus_machine_id", s(d)),
                ("matches_main", bool_val(matches)),
            ])
        }
        _ => Value::Null,
    }
}

fn q_sqm_machine_id(_: &Probes) -> Value {
    Value::Null
}

fn q_windows_product_id(_: &Probes) -> Value {
    Value::Null
}

fn q_os_install(p: &Probes) -> Value {
    let t = p
        .mtime_unix("etc/machine-id")
        .or_else(|| p.mtime_unix("etc/hostname"))
        .or_else(|| p.mtime_unix(""));
    match t {
        Some(t) => s(iso_from_unix(t)),
        None => Value::Null,
    }
}

fn q_hw_profile(p: &Probes) -> Value {
    let uuid = p.rd("sys/class/dmi/id/product_uuid", 64).filter(|v| !v.is_empty());
    let serial = p.rd("sys/class/dmi/id/board_serial", 128).filter(|v| !v.is_empty());
    if uuid.is_none() && serial.is_none() {
        return Value::Null;
    }
    let mut pairs = Vec::new();
    if let Some(u) = uuid {
        pairs.push(("product_uuid", s(u)));
    }
    if let Some(sr) = serial {
        pairs.push(("board_serial", s(sr)));
    }
    obj(pairs)
}

fn q_boot_id(p: &Probes) -> Value {
    match p.rd("proc/sys/kernel/random/boot_id", 64) {
        Some(b) if !b.is_empty() => s(b),
        _ => Value::Null,
    }
}

fn q_tpm_ek(_p: &Probes) -> Value {
    Value::Null
}

fn q_tpm_srk(_p: &Probes) -> Value {
    Value::Null
}

fn q_persistent_id(_: &Probes) -> Value {
    let Some(home) = home_dir() else {
        return Value::Null;
    };
    let path = home.join(".umber-finch-id");
    if let Ok(text) = fs::read_to_string(&path) {
        let t = text.trim().to_string();
        if !t.is_empty() {
            return s(t);
        }
    }
    let seed = format!("{}-{}", now_unix(), std::process::id());
    let v = sha256_hex(seed.as_bytes())[..32].to_string();
    let _ = fs::write(&path, &v);
    s(v)
}

fn q_ssh_fp_ed25519(p: &Probes) -> Value {
    match p
        .p("etc/ssh/ssh_host_ed25519_key.pub")
        .as_path()
        .pipe(ssh_fingerprint)
    {
        Some(fp) => obj(vec![("ed25519", s(fp))]),
        None => Value::Null,
    }
}

fn q_ssh_fps(p: &Probes) -> Value {
    let mut fps = Vec::new();
    for rel in p.glob("etc/ssh/ssh_host_*_key.pub") {
        if let Some(fp) = ssh_fingerprint(&p.p(&rel)) {
            fps.push(obj(vec![("key", s(&rel)), ("fingerprint", s(fp))]));
        }
    }
    if fps.is_empty() {
        Value::Null
    } else {
        obj(vec![("all", arr(fps))])
    }
}

fn q_cpu_model(p: &Probes) -> Value {
    let ci = cpuinfo(p);
    if let Some(m) = cpuinfo_first(&ci, "model name").or_else(|| cpuinfo_first(&ci, "Model")) {
        return s(m);
    }
    match cpuinfo_first(&ci, "Hardware") {
        Some(h) => s(h),
        None => Value::Null,
    }
}

fn q_cpu_arch(_: &Probes) -> Value {
    s(std::env::consts::ARCH)
}

fn q_cpu_cores(p: &Probes) -> Value {
    let ci = cpuinfo(p);
    let n = cpuinfo_count(&ci, "processor");
    if n > 0 {
        num(n as u64)
    } else {
        Value::Null
    }
}

fn q_cpu_revision(p: &Probes) -> Value {
    let ci = cpuinfo(p);
    if let (Some(f), Some(m)) = (cpuinfo_first(&ci, "cpu family"), cpuinfo_first(&ci, "model")) {
        let stepping = cpuinfo_first(&ci, "stepping").unwrap_or_else(|| "0".into());
        return s(format!("family={f} model={m} stepping={stepping}"));
    }
    if let Some(rev) = cpuinfo_first(&ci, "Revision") {
        let implr = cpuinfo_first(&ci, "CPU implementer").unwrap_or_default();
        let part = cpuinfo_first(&ci, "CPU part").unwrap_or_default();
        return s(format!("revision={rev} implementer={implr} part={part}"));
    }
    Value::Null
}

fn q_cpu_topology(p: &Probes) -> Value {
    let ci = cpuinfo(p);
    let packages = cpuinfo_count(&ci, "physical id");
    let cores = cpuinfo_count(&ci, "core id");
    if packages == 0 && cores == 0 {
        return Value::Null;
    }
    let total = cpuinfo_count(&ci, "processor").max(1);
    let per_core = if cores > 0 { total / cores.max(1) } else { 1 };
    obj(vec![
        ("packages", num(packages.max(1) as u64)),
        ("cores", num(cores.max(1) as u64)),
        ("threads_per_core", num(per_core as u64)),
    ])
}

fn q_cpu_cache(p: &Probes) -> Value {
    let base = "sys/devices/system/cpu/cpu0/cache";
    let mut levels = Vec::new();
    for idx in p.list(base) {
        let dir = format!("{base}/{idx}");
        let level = p.rd(&format!("{dir}/level"), 8).and_then(|v| parse_u64(&v));
        let size = p.rd(&format!("{dir}/size"), 32);
        let kind = p.rd(&format!("{dir}/type"), 32).unwrap_or_default();
        if let (Some(l), Some(sz)) = (level, size) {
            levels.push(obj(vec![
                ("level", num(l)),
                ("type", s(kind)),
                ("size", s(sz)),
            ]));
        }
    }
    if levels.is_empty() {
        Value::Null
    } else {
        obj(vec![("cache", arr(levels))])
    }
}

fn meminfo_kb(p: &Probes, key: &str) -> Option<u64> {
    let text = p.rd("proc/meminfo", 8 * 1024)?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return parse_u64(rest.trim_start_matches(':').trim().trim_end_matches(" kB"));
        }
    }
    None
}

fn q_mem_total(p: &Probes) -> Value {
    match meminfo_kb(p, "MemTotal") {
        Some(kb) => obj(vec![("memtotal_kb", num(kb))]),
        None => Value::Null,
    }
}

fn q_mem_extra(p: &Probes) -> Value {
    let avail = meminfo_kb(p, "MemAvailable");
    let swap = meminfo_kb(p, "SwapTotal");
    if avail.is_none() && swap.is_none() {
        return Value::Null;
    }
    obj(vec![
        ("memavailable_kb", num_or_null(avail)),
        ("swaptotal_kb", num_or_null(swap)),
    ])
}

fn gpu_cards(p: &Probes) -> Vec<String> {
    let mut cards = Vec::new();
    for name in p.list("sys/class/drm") {
        if name.starts_with("card") && !name.contains('-') {
            cards.push(format!("sys/class/drm/{name}/device"));
        }
    }
    cards
}

fn q_gpu_vendor(p: &Probes) -> Value {
    for dev in gpu_cards(p) {
        if let Some(v) = p.rd(&format!("{dev}/vendor"), 32) {
            return s(v);
        }
    }
    if let Some(fb) = p.rd("sys/class/graphics/fb0/name", 128) {
        return s(fb);
    }
    Value::Null
}

fn q_gpu_device(p: &Probes) -> Value {
    for dev in gpu_cards(p) {
        if let Some(d) = p.rd(&format!("{dev}/device"), 32) {
            return s(d);
        }
    }
    Value::Null
}

fn q_gpu_driver(p: &Probes) -> Value {
    for dev in gpu_cards(p) {
        let driver = p.link_target(&format!("{dev}/driver"));
        if let Some(d) = driver {
            let name = d.rsplit('/').next().unwrap_or(&d).to_string();
            let version = p
                .rd(&format!("{dev}/driver/module/version"), 64)
                .unwrap_or_else(|| "unknown".into());
            return s(format!("{name} {version}"));
        }
    }
    Value::Null
}

fn q_disks(p: &Probes) -> Value {
    let mut disks = Vec::new();
    for name in p.list("sys/block") {
        if name.starts_with("loop") || name.starts_with("ram") {
            continue;
        }
        let base = format!("sys/block/{name}");
        let model = p.rd(&format!("{base}/device/model"), 128);
        let size = p
            .rd(&format!("{base}/size"), 32)
            .and_then(|v| parse_u64(&v))
            .map(|sectors| sectors * 512);
        if model.is_none() && size.is_none() {
            continue;
        }
        disks.push(obj(vec![
            ("name", s(name)),
            (
                "model",
                model.map(|m| Value::String(cap_str(&m))).unwrap_or(Value::Null),
            ),
            ("size_bytes", num_or_null(size)),
        ]));
        if disks.len() >= ARRAY_CAP {
            break;
        }
    }
    if disks.is_empty() {
        Value::Null
    } else {
        arr(disks)
    }
}

fn q_home_disk(_: &Probes) -> Value {
    #[cfg(unix)]
    {
        let Some(home) = home_dir() else {
            return Value::Null;
        };
        let c_home = match std::ffi::CString::new(home.to_string_lossy().as_bytes()) {
            Ok(c) => c,
            Err(_) => return Value::Null,
        };
        unsafe {
            let mut st: libc::statvfs = std::mem::zeroed();
            if libc::statvfs(c_home.as_ptr(), &mut st) != 0 {
                return Value::Null;
            }
            let total = st.f_blocks as u64 * st.f_frsize as u64;
            num(total)
        }
    }
    #[cfg(not(unix))]
    {
        Value::Null
    }
}

fn q_motherboard(p: &Probes) -> Value {
    let name = p.rd("sys/class/dmi/id/board_name", 128).filter(|v| !v.is_empty());
    let vendor = p.rd("sys/class/dmi/id/board_vendor", 128).filter(|v| !v.is_empty());
    match (vendor, name) {
        (Some(v), Some(n)) => s(format!("{v} {n}")),
        (Some(v), None) => s(v),
        (None, Some(n)) => s(n),
        (None, None) => Value::Null,
    }
}

fn q_bios_vendor(p: &Probes) -> Value {
    match p.rd("sys/class/dmi/id/bios_vendor", 128).filter(|v| !v.is_empty()) {
        Some(v) => s(v),
        None => Value::Null,
    }
}

fn q_bios_version(p: &Probes) -> Value {
    match p.rd("sys/class/dmi/id/bios_version", 128).filter(|v| !v.is_empty()) {
        Some(v) => s(v),
        None => Value::Null,
    }
}

fn q_acpi(p: &Probes) -> Value {
    let tables = p.list("sys/firmware/acpi/tables");
    if tables.is_empty() {
        Value::Null
    } else {
        arr(tables.into_iter().map(|t| s(t)).collect())
    }
}

fn q_smbios(p: &Probes) -> Value {
    let ver = p.rd("sys/class/dmi/id/smbios_version", 64);
    let date = p.rd("sys/class/dmi/id/smbios_date", 64);
    match (ver, date) {
        (Some(v), Some(d)) => s(format!("{v} {d}")),
        (Some(v), None) => s(v),
        (None, Some(d)) => s(d),
        (None, None) => Value::Null,
    }
}

fn display_modes(p: &Probes) -> Vec<String> {
    let mut modes = Vec::new();
    for name in p.list("sys/class/drm") {
        if !name.contains('-') {
            continue;
        }
        if let Some(m) = p.rd(&format!("sys/class/drm/{name}/modes"), 256) {
            for mode in m.lines().take(2) {
                if !mode.is_empty() {
                    modes.push(format!("{name}: {mode}"));
                }
            }
        }
    }
    modes
}

fn q_display_modes(p: &Probes) -> Value {
    let modes = display_modes(p);
    if modes.is_empty() {
        Value::Null
    } else {
        obj(vec![("modes", arr(modes.into_iter().map(s).collect()))])
    }
}

fn q_display_connected(p: &Probes) -> Value {
    let mut connected = Vec::new();
    for name in p.list("sys/class/drm") {
        if !name.contains('-') {
            continue;
        }
        if let Some(st) = p.rd(&format!("sys/class/drm/{name}/status"), 32) {
            if st == "connected" {
                connected.push(s(name));
            }
        }
    }
    if connected.is_empty() {
        Value::Null
    } else {
        obj(vec![("connected", Value::Array(connected))])
    }
}

fn q_audio(p: &Probes) -> Value {
    match p.rd("proc/asound/cards", 2 * 1024) {
        Some(c) if !c.is_empty() => s(c.lines().take(6).collect::<Vec<_>>().join(" / ")),
        _ => Value::Null,
    }
}

fn q_net_ifaces(p: &Probes) -> Value {
    let names = p.list("sys/class/net");
    if names.is_empty() {
        return Value::Null;
    }
    let mut ifaces = Vec::new();
    for name in names {
        let base = format!("sys/class/net/{name}");
        let mac = p.rd(&format!("{base}/address"), 32).unwrap_or_default();
        let state = p.rd(&format!("{base}/operstate"), 32).unwrap_or_else(|| "unknown".into());
        ifaces.push(obj(vec![
            ("name", s(name)),
            ("mac", s(mac)),
            ("state", s(state)),
        ]));
    }
    arr(ifaces)
}

fn q_ip_table(_: &Probes) -> Value {
    let table = ip_table();
    if table.is_empty() {
        Value::Null
    } else {
        arr(table)
    }
}

fn listening_ports(p: &Probes) -> Vec<u16> {
    let mut ports = Vec::new();
    for file in ["proc/net/tcp", "proc/net/tcp6"] {
        for (lip, lport, _, _, st) in tcp_table(p, file) {
            if st == 0x0A && !ports.contains(&lport) {
                ports.push(lport);
            }
            let _ = lip;
        }
    }
    ports.sort_unstable();
    ports
}

fn q_listen_ports(p: &Probes) -> Value {
    let ports = listening_ports(p);
    if ports.is_empty() {
        Value::Null
    } else {
        arr(ports.into_iter().map(|x| json!(x)).collect())
    }
}

fn q_dns_resolv(p: &Probes) -> Value {
    let Some(text) = p.rd("etc/resolv.conf", 4 * 1024) else {
        return Value::Null;
    };
    let mut ns = Vec::new();
    let mut search = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("nameserver ") {
            ns.push(s(rest.trim()));
        } else if let Some(rest) = line.strip_prefix("search ") {
            for dom in rest.split_whitespace() {
                search.push(s(dom));
            }
        }
    }
    if ns.is_empty() && search.is_empty() {
        return Value::Null;
    }
    let mut pairs = Vec::new();
    if !ns.is_empty() {
        pairs.push(("nameservers", Value::Array(ns)));
    }
    if !search.is_empty() {
        pairs.push(("search", Value::Array(search)));
    }
    obj(pairs)
}

fn q_dns_extra(p: &Probes) -> Value {
    let mut pairs = Vec::new();
    if let Some(c) = p.rd("etc/systemd/resolved.conf", 2 * 1024) {
        pairs.push(("resolved_conf", s(c)));
    }
    if p.exists("run/systemd/resolve/stub-resolv.conf") {
        pairs.push(("resolved_stub", bool_val(true)));
    }
    if pairs.is_empty() {
        Value::Null
    } else {
        obj(pairs)
    }
}

fn q_proxy_env(p: &Probes) -> Value {
    let keys = ["http_proxy", "https_proxy", "all_proxy", "no_proxy"];
    let mut pairs: Vec<(String, Value)> = Vec::new();
    for k in keys {
        if let Some(v) = env_val(k).or_else(|| env_val(&k.to_uppercase())) {
            pairs.push((k.to_string(), s(v)));
        }
    }
    if let Some(text) = p.rd("etc/environment", 4 * 1024) {
        let lines: Vec<Value> = text
            .lines()
            .filter(|l| l.to_lowercase().contains("proxy"))
            .map(s)
            .collect();
        if !lines.is_empty() {
            pairs.push(("etc_environment_proxy".to_string(), Value::Array(lines)));
        }
    }
    if pairs.is_empty() {
        Value::Null
    } else {
        obj(pairs)
    }
}

fn q_proxy_resolve(_: &Probes) -> Value {
    let proxy = env_val("https_proxy")
        .or_else(|| env_val("HTTPS_PROXY"))
        .or_else(|| env_val("http_proxy"))
        .or_else(|| env_val("HTTP_PROXY"));
    let Some(proxy) = proxy else {
        return s("direct");
    };
    let host = proxy
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string();
    let target = if host.contains(':') {
        host.clone()
    } else {
        format!("{host}:80")
    };
    match target.to_socket_addrs() {
        Ok(_) => s(format!("proxy-host-resolvable:{host}")),
        Err(_) => s(format!("proxy-host-unresolvable:{host}")),
    }
}

fn q_clash(p: &Probes) -> Value {
    let ports = listening_ports(p);
    let port_match = ports.iter().any(|x| matches!(x, 7890 | 7891 | 9090));
    let proc_hit = p.list("proc").iter().any(|d| {
        d.parse::<u32>().is_ok() && {
            let comm = p.rd(&format!("proc/{d}/comm"), 64).unwrap_or_default();
            comm.contains("clash") || comm.contains("mihomo")
        }
    });
    if port_match || proc_hit {
        obj(vec![
            ("ports_match", bool_val(port_match)),
            ("process_seen", bool_val(proc_hit)),
        ])
    } else {
        bool_val(false)
    }
}

fn q_singbox(p: &Probes) -> Value {
    let hit = p.list("proc").iter().any(|d| {
        d.parse::<u32>().is_ok() && {
            let comm = p.rd(&format!("proc/{d}/comm"), 64).unwrap_or_default();
            comm.contains("sing-box")
        }
    });
    bool_val(hit)
}

fn q_tls_env(_: &Probes) -> Value {
    let mut pairs: Vec<(String, Value)> = Vec::new();
    for k in ["SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE"] {
        if let Some(v) = env_val(k) {
            pairs.push((k.to_lowercase(), s(v)));
        }
    }
    pairs.push((
        "system_bundle".to_string(),
        bool_val(Path::new("/etc/ssl/certs/ca-certificates.crt").exists()),
    ));
    obj(pairs)
}

fn q_extra_certs(p: &Probes) -> Value {
    num(p.glob("usr/local/share/ca-certificates/*.crt").len() as u64)
}

const WATCHED_DOMAINS: &[&str] = &[
    "github.com",
    "google.com",
    "youtube.com",
    "facebook.com",
    "openai.com",
    "claude.ai",
    "anthropic.com",
    "wikipedia.org",
    "twitter.com",
    "x.com",
];

fn hosts_rows(p: &Probes) -> Vec<String> {
    let text = p.rd("etc/hosts", 16 * 1024).unwrap_or_default();
    text.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect()
}

fn q_hosts_suspicious(p: &Probes) -> Value {
    let rows = hosts_rows(p);
    let mut hits = Vec::new();
    for row in &rows {
        for dom in WATCHED_DOMAINS {
            if row.contains(dom) {
                hits.push(s(row));
                break;
            }
        }
        if hits.len() >= ARRAY_CAP {
            break;
        }
    }
    if hits.is_empty() {
        Value::Null
    } else {
        obj(vec![("overrides", Value::Array(hits))])
    }
}

fn q_hosts_total(p: &Probes) -> Value {
    let rows = hosts_rows(p);
    obj(vec![("total_entries", num(rows.len() as u64))])
}

fn q_rdp(p: &Probes) -> Value {
    bool_val(listening_ports(p).contains(&3389))
}

fn q_ssh_listen(p: &Probes) -> Value {
    obj(vec![("port22_listening", bool_val(listening_ports(p).contains(&22)))])
}

fn q_sshd_config(p: &Probes) -> Value {
    let Some(text) = p.rd("etc/ssh/sshd_config", 8 * 1024) else {
        return Value::Null;
    };
    let mut pairs = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("Port ") {
            pairs.push(("port", s(rest.trim())));
        }
        if let Some(rest) = line.strip_prefix("PermitRootLogin ") {
            pairs.push(("permit_root_login", s(rest.trim())));
        }
        if let Some(rest) = line.strip_prefix("PasswordAuthentication ") {
            pairs.push(("password_auth", s(rest.trim())));
        }
    }
    if pairs.is_empty() {
        Value::Null
    } else {
        obj(pairs)
    }
}

fn q_domain_join(p: &Probes) -> Value {
    let mut marks = Vec::new();
    if p.exists("etc/sssd/sssd.conf") {
        marks.push("sssd");
    }
    if p.exists("etc/realm.d") || p.exists("etc/realmd.conf") {
        marks.push("realmd");
    }
    if p.exists("etc/krb5.conf") {
        marks.push("krb5");
    }
    if p.exists("etc/yp.conf") {
        marks.push("nis");
    }
    if marks.is_empty() {
        s("none")
    } else {
        s(marks.join(","))
    }
}

fn q_azure_ad(p: &Probes) -> Value {
    if p.exists("var/opt/azuread") || p.exists("etc/aadssh") || p.exists("var/lib/waagent") {
        s("azure-join-markers")
    } else {
        s("none")
    }
}

fn q_keyboard_input(p: &Probes) -> Value {
    let devs = p.list("dev/input");
    let keyboards = devs.iter().filter(|d| d.starts_with("event")).count();
    if devs.is_empty() {
        Value::Null
    } else {
        obj(vec![("input_devices", num(keyboards as u64))])
    }
}

fn q_mouse_actions(_: &Probes) -> Value {
    Value::Null
}

fn uptime_secs(p: &Probes) -> Option<f64> {
    let text = p.rd("proc/uptime", 64)?;
    text.split_whitespace().next().and_then(|v| v.parse().ok())
}fn q_uptime(p: &Probes) -> Value {
    match uptime_secs(p) {
        Some(u) => obj(vec![("secs", num(u as u64))]),
        None => Value::Null,
    }
}

fn q_boot_time(p: &Probes) -> Value {
    match uptime_secs(p) {
        Some(u) => {
            let now = now_unix();
            if now > u as u64 {
                obj(vec![("boot_iso", s(iso_from_unix(now - u as u64)))])
            } else {
                Value::Null
            }
        }
        None => Value::Null,
    }
}

fn q_idle(_: &Probes) -> Value {
    match env_val("DISPLAY").or_else(|| env_val("WAYLAND_DISPLAY")) {
        Some(_) => s("idle-unavailable-on-linux"),
        None => Value::Null,
    }
}

fn q_screen_locked(_: &Probes) -> Value {
    Value::Null
}

fn q_battery(p: &Probes) -> Value {
    for name in p.list("sys/class/power_supply") {
        let base = format!("sys/class/power_supply/{name}");
        if name.starts_with("BAT") || name.starts_with("batt") {
            let status = p.rd(&format!("{base}/status"), 32).unwrap_or_default();
            let capacity = p.rd(&format!("{base}/capacity"), 8).and_then(|v| parse_u64(&v));
            let mut pairs = vec![("status", s(status))];
            if let Some(c) = capacity {
                pairs.push(("capacity_pct", num(c)));
            }
            return obj(pairs);
        }
    }
    for name in p.list("sys/class/power_supply") {
        if name.starts_with("A") || name.starts_with("AC") {
            let online = p
                .rd(&format!("sys/class/power_supply/{name}/online"), 8)
                .and_then(|v| parse_u64(&v));
            return match online {
                Some(1) => bool_val(false),
                Some(0) => bool_val(true),
                _ => bool_val(false),
            };
        }
    }
    Value::Null
}

fn q_session_remote(_: &Probes) -> Value {
    bool_val(env_val("SSH_CONNECTION").is_some() || env_val("SSH_TTY").is_some())
}

fn q_session_type(_: &Probes) -> Value {
    if env_val("WAYLAND_DISPLAY").is_some() {
        s("wayland")
    } else if env_val("DISPLAY").is_some() {
        s("x11")
    } else if env_val("TERM").is_some() {
        s("tty")
    } else {
        Value::Null
    }
}

fn current_uid() -> Option<u32> {
    #[cfg(unix)]
    unsafe {
        Some(libc::geteuid())
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn q_username(_: &Probes) -> Value {
    match env_val("USER").or_else(|| env_val("LOGNAME")) {
        Some(u) => s(u),
        None => match current_uid().and_then(|uid| passwd_name(uid)) {
            Some(u) => s(u),
            None => Value::Null,
        },
    }
}

fn q_admin_user(_p: &Probes) -> Value {
    let uid = current_uid();
    let name = env_val("USER")
        .or_else(|| uid.and_then(|u| passwd_name(u)))
        .unwrap_or_default();
    if name.is_empty() {
        return Value::Null;
    }
    if uid == Some(0) {
        return s(name);
    }
    let admin_group = fs::read_to_string("/etc/group")
        .ok()
        .map(|text| {
            text.lines().any(|line| {
                let cols: Vec<&str> = line.split(':').collect();
                cols.len() >= 4
                    && matches!(cols[0], "sudo" | "wheel" | "admin")
                    && cols[3].split(',').any(|m| m.trim() == name)
            })
        })
        .unwrap_or(false);
    if admin_group {
        s(name)
    } else {
        Value::Null
    }
}

fn q_env_filtered(_: &Probes) -> Value {
    let keys = ["PATH", "HOME", "USER", "SHELL", "TERM", "LANG", "TMPDIR"];
    let mut pairs: Vec<(String, Value)> = Vec::new();
    for k in keys {
        if let Some(v) = env_val(k) {
            pairs.push((k.to_lowercase(), s(v)));
        }
    }
    for k in ["http_proxy", "https_proxy", "all_proxy", "no_proxy"] {
        if let Some(v) = env_val(k).or_else(|| env_val(&k.to_uppercase())) {
            pairs.push((k.to_string(), s(v)));
        }
    }
    if pairs.is_empty() {
        Value::Null
    } else {
        obj(pairs)
    }
}

fn q_privileges(_: &Probes) -> Value {
    let uid = current_uid();
    if uid == Some(0) {
        return s("root");
    }
    let name = env_val("USER").or_else(|| uid.and_then(|u| passwd_name(u))).unwrap_or_default();
    let ids: Vec<u32> = proc_status(&Probes::new(Path::new("/")), "proc/self", "Groups")
        .map(|g| g.split_whitespace().filter_map(|x| x.parse().ok()).collect())
        .unwrap_or_default();
    let names = group_names_for(&ids);
    let admin_group = names
        .iter()
        .any(|g| matches!(g.as_str(), Some("sudo") | Some("wheel") | Some("admin")));
    if admin_group && !name.is_empty() {
        s("sudo-group")
    } else {
        s("user")
    }
}

fn q_groups(p: &Probes) -> Value {
    let ids: Vec<u32> = proc_status(p, "proc/self", "Groups")
        .map(|g| g.split_whitespace().filter_map(|x| x.parse().ok()).collect())
        .unwrap_or_default();
    if ids.is_empty() {
        return Value::Null;
    }
    arr(group_names_for(&ids))
}

fn q_os_version(p: &Probes) -> Value {
    let text = p.rd("etc/os-release", 4 * 1024).unwrap_or_default();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
            return s(v.trim_matches('"'));
        }
    }
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("NAME=") {
            return s(v.trim_matches('"'));
        }
    }
    Value::Null
}

fn q_os_build(p: &Probes) -> Value {
    match p.rd("proc/sys/kernel/osrelease", 128) {
        Some(v) if !v.is_empty() => s(v),
        _ => Value::Null,
    }
}

fn q_win_activated(_: &Probes) -> Value {
    Value::Null
}

fn q_win_license(_: &Probes) -> Value {
    Value::Null
}

fn q_kms(_: &Probes) -> Value {
    Value::Null
}

fn q_dev_mode(_: &Probes) -> Value {
    Value::Null
}

fn q_insider(_: &Probes) -> Value {
    Value::Null
}

fn secure_boot_enabled(p: &Probes) -> Option<bool> {
    for rel in p.glob("sys/firmware/efi/efivars/SecureBoot-*") {
        if let Ok(data) = fs::read(p.p(&rel)) {
            if data.len() >= 5 {
                return Some(data[4] == 1);
            }
        }
    }
    None
}

fn q_secure_boot(p: &Probes) -> Value {
    match secure_boot_enabled(p) {
        Some(b) => obj(vec![("enabled", bool_val(b))]),
        None => Value::Null,
    }
}

fn q_firmware_type(p: &Probes) -> Value {
    if p.is_dir("sys/firmware/efi") {
        obj(vec![("firmware", s("efi"))])
    } else if p.is_dir("sys/class/dmi") {
        obj(vec![("firmware", s("bios"))])
    } else {
        Value::Null
    }
}

fn q_tpm_presence(p: &Probes) -> Value {
    if p.is_dir("sys/class/tpm") || p.exists("dev/tpm0") {
        obj(vec![("present", bool_val(true))])
    } else {
        obj(vec![("present", bool_val(false))])
    }
}

fn q_tpm_version(p: &Probes) -> Value {
    match p.rd("sys/class/tpm/tpm0/tpm_version_major", 8).and_then(|v| parse_u64(&v)) {
        Some(v) => obj(vec![("version_major", num(v))]),
        None => Value::Null,
    }
}

fn dm_crypt(p: &Probes) -> Option<String> {
    for name in p.list("sys/block") {
        if !name.starts_with("dm-") {
            continue;
        }
        if let Some(uuid) = p.rd(&format!("sys/block/{name}/dm/uuid"), 128) {
            if uuid.starts_with("CRYPT-") {
                let name_line = p.rd(&format!("sys/block/{name}/dm/name"), 128).unwrap_or(name);
                return Some(name_line);
            }
        }
    }
    None
}

fn q_disk_encryption(p: &Probes) -> Value {
    match dm_crypt(p) {
        Some(name) => s(format!("luks-crypt:{name}")),
        None => {
            if p.is_dir("sys/block") {
                s("none")
            } else {
                Value::Null
            }
        }
    }
}

fn q_av_clamav(p: &Probes) -> Value {
    let unit_dirs = ["usr/lib/systemd/system", "lib/systemd/system", "etc/systemd/system"];
    let mut units = Vec::new();
    for dir in unit_dirs {
        for f in p.list(dir) {
            if f.contains("clam") {
                units.push(s(f));
            }
        }
    }
    if units.is_empty() && p.rd("usr/bin/clamscan", 0).is_none() {
        return bool_val(false);
    }
    obj(vec![("clamav_units", arr(units))])
}

fn q_av_realtime(p: &Probes) -> Value {
    let hit = p.list("proc").iter().any(|d| {
        d.parse::<u32>().is_ok() && {
            let comm = p.rd(&format!("proc/{d}/comm"), 64).unwrap_or_default();
            comm.contains("clamd")
        }
    });
    bool_val(hit)
}

fn q_av_tamper(_: &Probes) -> Value {
    Value::Null
}

fn q_av_sigs(p: &Probes) -> Value {
    for f in p.list("var/lib/clamav") {
        if f.starts_with("daily.c") {
            return s(format!("clamav-db:{f}"));
        }
    }
    Value::Null
}

const AV_MARKERS: &[&str] = &[
    "var/opt/eset",
    "opt/eset",
    "opt/sophos-spl",
    "etc/crowdstrike",
    "opt/CrowdStrike",
    "opt/kaspersky",
    "var/opt/sophos-av",
    "etc/sophos",
];

fn q_av_third_party(p: &Probes) -> Value {
    let found: Vec<Value> = AV_MARKERS
        .iter()
        .filter(|m| p.exists(m))
        .map(|m| s(m.trim_start_matches("var/").trim_start_matches("opt/").trim_start_matches("etc/")))
        .collect();
    if found.is_empty() {
        s("none")
    } else {
        arr(found)
    }
}

fn q_security_providers(p: &Probes) -> Value {
    let mut providers = Vec::new();
    if p.is_dir("sys/module/apparmor") {
        providers.push(s("apparmor"));
    }
    if p.is_dir("sys/fs/selinux") {
        providers.push(s("selinux"));
    }
    if p.exists("etc/audit/auditd.conf") {
        providers.push(s("auditd"));
    }
    if providers.is_empty() {
        Value::Null
    } else {
        arr(providers)
    }
}

fn q_lockdown(p: &Probes) -> Value {
    match p.rd("sys/kernel/security/lockdown", 128) {
        Some(v) if !v.is_empty() => s(v),
        _ => Value::Null,
    }
}

fn q_test_signing(p: &Probes) -> Value {
    let tainted = p.rd("proc/sys/kernel/tainted", 16).and_then(|v| parse_u64(&v));
    let disabled = p.rd("proc/sys/kernel/modules_disabled", 8).and_then(|v| parse_u64(&v));
    if tainted.is_none() && disabled.is_none() {
        return Value::Null;
    }
    obj(vec![
        ("kernel_tainted", num_or_null(tainted)),
        ("modules_disabled", num_or_null(disabled)),
    ])
}

fn dmi(p: &Probes, file: &str) -> String {
    p.rd(&format!("sys/class/dmi/id/{file}"), 256)
        .unwrap_or_default()
        .to_lowercase()
}

fn q_vm_vmware(p: &Probes) -> Value {
    let v = format!("{} {}", dmi(p, "sys_vendor"), dmi(p, "product_name"));
    bool_val(v.contains("vmware"))
}

fn q_vm_vbox(p: &Probes) -> Value {
    let v = format!("{} {}", dmi(p, "sys_vendor"), dmi(p, "product_name"));
    bool_val(v.contains("virtualbox") || v.contains("vbox"))
}

fn q_vm_qemu(p: &Probes) -> Value {
    let v = format!(
        "{} {} {}",
        dmi(p, "sys_vendor"),
        dmi(p, "product_name"),
        dmi(p, "bios_vendor")
    );
    bool_val(v.contains("qemu") || v.contains("kvm"))
}

fn q_vm_parallels(p: &Probes) -> Value {
    bool_val(dmi(p, "sys_vendor").contains("parallels"))
}

fn q_xen_proc(p: &Probes) -> Value {
    let hyp = p.rd("sys/hypervisor/type", 32).unwrap_or_default();
    let dmi_mark = format!("{} {}", dmi(p, "sys_vendor"), dmi(p, "bios_vendor")).contains("xen");
    if p.is_dir("proc/xen") || hyp == "xen" || dmi_mark {
        obj(vec![
            ("hypervisor_type", s(hyp)),
            ("proc_xen", bool_val(p.is_dir("proc/xen"))),
            ("dmi_marker", bool_val(dmi_mark)),
        ])
    } else {
        Value::Null
    }
}

fn q_cloud_aws(p: &Probes) -> Value {
    let v = dmi(p, "sys_vendor");
    bool_val(
        v.contains("amazon ec2")
            || p.exists("etc/amazon-id")
            || p.exists("sys/hypervisor/uuid"),
    )
}

fn q_cloud_gcp(p: &Probes) -> Value {
    bool_val(
        p.exists("var/lib/google")
            || dmi(p, "sys_vendor").contains("google"),
    )
}

fn q_cloud_azure(p: &Probes) -> Value {
    bool_val(
        p.exists("var/lib/waagent")
            || dmi(p, "sys_vendor").contains("microsoft"),
    )
}

fn q_virt_flags(p: &Probes) -> Value {
    let ci = cpuinfo(p);
    let has_flag = ci
        .lines()
        .filter(|l| l.starts_with("flags"))
        .any(|l| l.contains(" hypervisor"));
    if has_flag {
        return s("cpuinfo-hypervisor-flag");
    }
    let vendor = dmi(p, "sys_vendor");
    if !vendor.is_empty() {
        return s(format!("dmi-vendor:{vendor}"));
    }
    s("none")
}

fn q_sandbox(p: &Probes) -> Value {
    let cgroup = p.rd("proc/1/cgroup", 512).unwrap_or_default();
    let pid1 = p.rd("proc/1/comm", 64).unwrap_or_default();
    let mut pairs = Vec::new();
    pairs.push(("dockerenv", bool_val(p.exists(".dockerenv"))));
    pairs.push(("containerenv", bool_val(p.exists("run/.containerenv"))));
    let cg_marker = if cgroup.contains("docker") {
        Some("docker")
    } else if cgroup.contains("kubepods") {
        Some("kubepods")
    } else if cgroup.contains("lxc") {
        Some("lxc")
    } else {
        None
    };
    pairs.push((
        "cgroup",
        match cg_marker {
            Some(m) => s(m),
            None => Value::Null,
        },
    ));
    pairs.push(("pid1", s(pid1)));
    obj(pairs)
}

fn q_client_version(_: &Probes) -> Value {
    match option_env!("LANTERN_VERSION") {
        Some(v) => s(v),
        None => s(env!("CARGO_PKG_VERSION")),
    }
}

fn q_channel(_: &Probes) -> Value {
    match env_val("LANTERN_CHANNEL") {
        Some(c) => s(c),
        None => s("source"),
    }
}

fn q_build_age(_: &Probes) -> Value {
    match option_env!("LANTERN_BUILD_UNIX").and_then(|v| v.parse::<u64>().ok()) {
        Some(built) => {
            let now = now_unix();
            num(now.saturating_sub(built))
        }
        None => Value::Null,
    }
}

fn q_startup_time(p: &Probes) -> Value {
    let Some(stat) = p.rd("proc/self/stat", 4 * 1024) else {
        return Value::Null;
    };
    let after = stat.rsplit_once(')').map(|(_, r)| r).unwrap_or(&stat);
    let cols: Vec<&str> = after.split_whitespace().collect();
    let Some(starttime) = cols.get(19).and_then(|v| parse_u64(v)) else {
        return Value::Null;
    };
    let Some(up) = uptime_secs(p) else {
        return Value::Null;
    };
    let started = up - starttime as f64 / clock_tck() as f64;
    let now = now_unix();
    if (now as f64) >= started {
        s(iso_from_unix(now - started as u64))
    } else {
        Value::Null
    }
}

fn q_autostart(_p: &Probes) -> Value {
    let mut hits = false;
    if let Some(home) = home_dir() {
        let mut dir = home.clone();
        dir.push(".config/autostart");
        if dir.is_dir() {
            if let Ok(items) = fs::read_dir(&dir) {
                hits = items.flatten().count() > 0;
            }
        }
    }
    bool_val(hits)
}

fn q_runs_as_admin(_: &Probes) -> Value {
    bool_val(current_uid() == Some(0))
}

fn q_gpu_accel(p: &Probes) -> Value {
    let dri = p.list("dev/dri");
    if !dri.is_empty() {
        return bool_val(dri.iter().any(|d| d.starts_with("card")));
    }
    bool_val(!p.list("sys/class/graphics").is_empty())
}

fn q_devtools(_: &Probes) -> Value {
    bool_val(["gdb", "strace", "ltrace"].iter().any(|t| which(t).is_some()))
}

fn q_debugger(p: &Probes) -> Value {
    let tracer = proc_status(p, "proc/self", "TracerPid")
        .and_then(|v| parse_u64(&v))
        .unwrap_or(0);
    bool_val(tracer != 0)
}

fn q_args(_: &Probes) -> Value {
    arr(std::env::args().map(|a| s(a)).collect())
}

fn q_loaded_modules(p: &Probes) -> Value {
    let Some(maps) = p.rd("proc/self/maps", 128 * 1024) else {
        return Value::Null;
    };
    let n = maps
        .lines()
        .filter(|l| l.contains(".so"))
        .count();
    num(n as u64)
}

fn q_data_dir(_: &Probes) -> Value {
    s(data_dir().to_string_lossy())
}

fn q_data_dir_default(_: &Probes) -> Value {
    let explicit = env_val("LANTERN_DATA_DIR").is_some();
    bool_val(explicit || env_val("APPDATA").is_some())
}

fn q_secure_storage(_: &Probes) -> Value {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = data_dir();
        let md = match fs::metadata(&dir) {
            Ok(m) => m,
            Err(_) => return Value::Null,
        };
        let mode = md.permissions().mode() & 0o777;
        if mode == 0o700 {
            s("unix-0700-dir")
        } else {
            s(format!("unix-dir-{mode:03o}"))
        }
    }
    #[cfg(not(unix))]
    {
        Value::Null
    }
}

fn q_nodejs(_: &Probes) -> Value {
    let Some(bin) = which("node") else {
        return Value::Null;
    };
    match Command::new(bin).arg("--version").output() {
        Ok(out) if out.status.success() => {
            let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if v.is_empty() {
                Value::Null
            } else {
                s(v)
            }
        }
        _ => Value::Null,
    }
}

fn q_electron(_: &Probes) -> Value {
    match env_val("ELECTRON_VERSION") {
        Some(v) => s(v),
        None => Value::Null,
    }
}

fn anon_exec_regions(p: &Probes) -> usize {
    let maps = p.rd("proc/self/maps", 128 * 1024).unwrap_or_default();
    maps.lines()
        .filter(|l| l.contains("x-p") || l.contains("xp "))
        .filter(|l| l.split_whitespace().nth(5).map(|f| f.starts_with('/') || f.is_empty()).unwrap_or(false))
        .filter(|l| !l.contains(".so"))
        .count()
}

fn q_code_injection(p: &Probes) -> Value {
    let n = anon_exec_regions(p);
    obj(vec![("anonymous_exec_regions", num(n as u64))])
}

fn q_hooking(_: &Probes) -> Value {
    let preload = env_val("LD_PRELOAD");
    let audit = env_val("LD_AUDIT");
    if preload.is_none() && audit.is_none() {
        return s("none");
    }
    let mut pairs = Vec::new();
    if let Some(v) = preload {
        pairs.push(("ld_preload", s(v)));
    }
    if let Some(v) = audit {
        pairs.push(("ld_audit", s(v)));
    }
    obj(pairs)
}

fn q_headless(_: &Probes) -> Value {
    bool_val(env_val("DISPLAY").is_none() && env_val("WAYLAND_DISPLAY").is_none())
}

fn q_redirection(_: &Probes) -> Value {
    let mut marks = Vec::new();
    for tool in ["proxychains4", "proxychains", "redsocks", "tor"] {
        if which(tool).is_some() {
            marks.push(tool);
        }
    }
    if env_val("PROXYCHAINS_CONF_FILE").is_some() {
        marks.push("proxychains-env");
    }
    if marks.is_empty() {
        s("none")
    } else {
        s(marks.join(","))
    }
}

fn q_faketime(_: &Probes) -> Value {
    let mut pairs = Vec::new();
    if let Some(v) = env_val("FAKETIME") {
        pairs.push(("faketime_env", s(v)));
    }
    let preload = env_val("LD_PRELOAD").unwrap_or_default();
    if preload.contains("faketime") {
        pairs.push(("faketime_preload", bool_val(true)));
    }
    if pairs.is_empty() {
        s("none")
    } else {
        obj(pairs)
    }
}

fn q_clocksource(p: &Probes) -> Value {
    match p.rd("sys/devices/system/clocksource/clocksource0/current_clocksource", 64) {
        Some(c) if !c.is_empty() => obj(vec![("clocksource", s(c))]),
        _ => Value::Null,
    }
}

fn q_cli_device(p: &Probes) -> Value {
    match p.rd("etc/machine-id", 64) {
        Some(id) if !id.is_empty() => s(&sha256_hex(id.as_bytes())[..16]),
        _ => Value::Null,
    }
}

fn q_account_id(_: &Probes) -> Value {
    match current_uid() {
        Some(uid) => num(uid as u64),
        None => Value::Null,
    }
}

fn q_session_id(p: &Probes) -> Value {
    if let Some(v) = env_val("LANTERN_SESSION_ID") {
        return s(v);
    }
    let loginuid = p.rd("proc/self/loginuid", 32).and_then(|v| parse_u64(&v));
    match loginuid {
        Some(v) if v != u32::MAX as u64 => num(v),
        _ => Value::Null,
    }
}

fn q_login_email(_: &Probes) -> Value {
    Value::Null
}

fn q_subscription(_: &Probes) -> Value {
    Value::Null
}

fn q_cwd(_: &Probes) -> Value {
    match std::env::current_dir() {
        Ok(d) => s(d.to_string_lossy()),
        Err(_) => Value::Null,
    }
}

fn q_shell(_: &Probes) -> Value {
    match env_val("SHELL") {
        Some(v) => {
            let base = v.rsplit('/').next().unwrap_or(&v).to_string();
            s(base)
        }
        None => Value::Null,
    }
}

fn q_terminal(_: &Probes) -> Value {
    match env_val("TERM") {
        Some(t) => s(t),
        None => Value::Null,
    }
}

fn q_pkg_mgr(p: &Probes) -> Value {
    let marks: &[(&str, &str)] = &[
        ("usr/bin/apt", "apt"),
        ("usr/bin/dnf", "dnf"),
        ("usr/bin/yum", "yum"),
        ("etc/pacman.conf", "pacman"),
        ("usr/bin/zypper", "zypper"),
        ("sbin/apk", "apk"),
        ("usr/bin/emerge", "portage"),
    ];
    for (rel, name) in marks {
        if p.exists(rel) {
            return s(name.to_string());
        }
    }
    Value::Null
}

fn q_proc_cpu(p: &Probes) -> Value {
    let Some(stat) = p.rd("proc/self/stat", 4 * 1024) else {
        return Value::Null;
    };
    let after = stat.rsplit_once(')').map(|(_, r)| r).unwrap_or(&stat);
    let cols: Vec<&str> = after.split_whitespace().collect();
    let utime = cols.get(11).and_then(|v| parse_u64(v));
    let stime = cols.get(12).and_then(|v| parse_u64(v));
    match (utime, stime) {
        (Some(u), Some(st)) => num(u + st),
        _ => Value::Null,
    }
}

fn q_proc_mem(p: &Probes) -> Value {
    let Some(statm) = p.rd("proc/self/statm", 128) else {
        return Value::Null;
    };
    let rss_pages = match statm.split_whitespace().nth(1).and_then(|v| parse_u64(v)) {
        Some(x) => x,
        None => return Value::Null,
    };
    let page_kb: u64 = 4;
    num(rss_pages * page_kb)
}

fn q_git_branch(_: &Probes) -> Value {
    let Some(git) = git_dir(&std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))) else {
        return s("no-git");
    };
    let Some(head) = fs::read_to_string(git.join("HEAD")).ok().map(|h| h.trim().to_string()) else {
        return s("no-git");
    };
    match head.strip_prefix("ref: ") {
        Some(r) => s(r.trim_start_matches("refs/heads/")),
        None => s(&head[..head.len().min(12)]),
    }
}

fn q_git_user(_: &Probes) -> Value {
    let Some(git) = git_dir(&std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))) else {
        return Value::Null;
    };
    match git_config_value(&git, "user.name") {
        Some(v) => s(v),
        None => Value::Null,
    }
}

fn q_git_changed(_: &Probes) -> Value {
    let Some(git) = git_dir(&std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))) else {
        return Value::Null;
    };
    match git_changed_files(&git) {
        Some(v) if !v.is_empty() => arr(v),
        Some(_) => arr(vec![s("clean")]),
        None => Value::Null,
    }
}

fn reflog_tail(git: &Path, n: usize) -> Option<Vec<String>> {
    let text = fs::read_to_string(git.join("logs/HEAD")).ok()?;
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(n);
    Some(lines[start..].iter().map(|l| l.to_string()).collect())
}

fn q_git_recent(_: &Probes) -> Value {
    let Some(git) = git_dir(&std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))) else {
        return Value::Null;
    };
    let tail = match reflog_tail(&git, 5) {
        Some(t) => t,
        None => return Value::Null,
    };
    arr(tail.iter().map(|l| s(l)).collect())
}

fn q_git_commit(_: &Probes) -> Value {
    let Some(git) = git_dir(&std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))) else {
        return Value::Null;
    };
    let tail = match reflog_tail(&git, 1) {
        Some(t) => t,
        None => return Value::Null,
    };
    let line = match tail.first() {
        Some(l) => l,
        None => return Value::Null,
    };
    let (meta, msg) = line.split_once('\t').unwrap_or((line, ""));
    let parts: Vec<&str> = meta.split_whitespace().collect();
    if parts.len() < 5 {
        return Value::Null;
    }
    let hash = parts[1].to_string();
    let email = parts
        .iter()
        .find(|p| p.contains('@'))
        .map(|p| p.trim_matches(|c| c == '<' || c == '>'))
        .unwrap_or("");
    let ts = parts
        .iter()
        .rev()
        .find(|p| p.chars().all(|c| c.is_ascii_digit()))
        .and_then(|p| parse_u64(p))
        .unwrap_or(0);
    obj(vec![
        ("hash", s(hash)),
        ("author", s(email)),
        ("time", s(iso_from_unix(ts))),
        ("message", s(msg)),
    ])
}

fn q_git_url_hash(_: &Probes) -> Value {
    let Some(git) = git_dir(&std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))) else {
        return Value::Null;
    };
    match git_config_value(&git, "remote.origin.url") {
        Some(url) => s(&sha256_hex(url.as_bytes())[..16]),
        None => Value::Null,
    }
}

fn q_service_domain(_: &Probes) -> Value {
    match env_val("LANTERN_SERVICE_DOMAIN") {
        Some(v) => s(v),
        None => Value::Null,
    }
}

fn q_gateway(p: &Probes) -> Value {
    let Some(text) = p.rd("proc/net/route", 8 * 1024) else {
        return Value::Null;
    };
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 8 && cols[1] == "00000000" {
            let iface = cols[0].to_string();
            let gw_hex = cols[2];
            let bytes: Vec<u8> = (0..4)
                .filter_map(|i| u8::from_str_radix(&gw_hex[i * 2..i * 2 + 2], 16).ok())
                .collect();
            let gw = bytes.iter().rev().map(|b| b.to_string()).collect::<Vec<_>>().join(".");
            return s(format!("default-via:{iface}:{gw}"));
        }
    }
    Value::Null
}

fn q_scheduled(p: &Probes) -> Value {
    let mut pairs = Vec::new();
    pairs.push(("cron_d", num(p.list("etc/cron.d").len() as u64)));
    pairs.push((
        "crontab",
        match p.rd("etc/crontab", 2 * 1024) {
            Some(t) => s(t.lines().count().to_string()),
            None => Value::Null,
        },
    ));
    pairs.push(("anacron", bool_val(p.exists("etc/anacrontab"))));
    pairs.push(("at_spool", bool_val(p.is_dir("var/spool/cron/atjobs"))));
    obj(pairs)
}

fn q_cron_spool(p: &Probes) -> Value {
    let users = p.list("var/spool/cron/crontabs");
    obj(vec![("user_crontabs", num(users.len() as u64))])
}

fn q_cron_system(p: &Probes) -> Value {
    let Some(text) = p.rd("etc/crontab", 2 * 1024) else {
        return Value::Null;
    };
    let lines = text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
        .count();
    obj(vec![("system_crontab_lines", num(lines as u64))])
}

fn q_startup_items(p: &Probes) -> Value {
    let wants = p.list("etc/systemd/system/multi-user.target.wants");
    if wants.is_empty() {
        return Value::Null;
    }
    arr(wants.into_iter().map(s).collect())
}

fn q_services_count(p: &Probes) -> Value {
    let n = p.list("usr/lib/systemd/system").len() + p.list("etc/systemd/system").len();
    if n == 0 {
        return Value::Null;
    }
    obj(vec![("unit_files", num(n as u64))])
}

fn q_services_pid1(p: &Probes) -> Value {
    match p.rd("proc/1/comm", 64) {
        Some(c) if !c.is_empty() => obj(vec![("pid1", s(c))]),
        _ => Value::Null,
    }
}

fn q_firewall(p: &Probes) -> Value {
    let mut pairs = Vec::new();
    let ufw = p.rd("etc/ufw/ufw.conf", 256).unwrap_or_default();
    pairs.push((
        "ufw_enabled",
        bool_val(ufw.to_lowercase().contains("enabled=yes")),
    ));
    pairs.push(("firewalld", bool_val(p.is_dir("etc/firewalld"))));
    pairs.push(("nftables", bool_val(p.exists("etc/nftables.conf"))));
    pairs.push((
        "iptables_names",
        match p.rd("proc/net/ip_tables_names", 256) {
            Some(t) => s(t.lines().count().to_string()),
            None => Value::Null,
        },
    ));
    obj(pairs)
}

fn established_rows(p: &Probes) -> Vec<(String, u16, String, u16)> {
    let mut out = Vec::new();
    for file in ["proc/net/tcp", "proc/net/tcp6"] {
        for (lip, lport, rip, rport, st) in tcp_table(p, file) {
            if st == 0x01 {
                out.push((lip, lport, rip, rport));
            }
        }
    }
    out
}

fn q_established(p: &Probes) -> Value {
    let rows = established_rows(p);
    obj(vec![("count", num(rows.len() as u64))])
}

fn q_established_peers(p: &Probes) -> Value {
    let rows = established_rows(p);
    if rows.is_empty() {
        return Value::Null;
    }
    let peers: Vec<Value> = rows
        .into_iter()
        .map(|(_, _, rip, rport)| s(format!("{rip}:{rport}")))
        .collect();
    obj(vec![("peers", arr(peers))])
}

fn q_clipboard(_: &Probes) -> Value {
    bool_val(["xclip", "xsel", "wl-copy", "wl-paste"].iter().any(|t| which(t).is_some()))
}

fn q_logins(_p: &Probes) -> Value {
    match utmp_logins() {
        Some(v) if !v.is_empty() => arr(v),
        _ => Value::Null,
    }
}

trait PathPipe: Sized {
    fn pipe<T>(self, f: impl FnOnce(Self) -> T) -> T {
        f(self)
    }
}

impl<T> PathPipe for T {}

#[rustfmt::skip]
pub static QUERIES: &[Query] = &[
    Query { n: 1, section: 0, field: "system_language", f: q_lang_env },
    Query { n: 2, section: 0, field: "system_country_region", f: q_country },
    Query { n: 3, section: 0, field: "system_timezone", f: q_tz_file },
    Query { n: 4, section: 0, field: "ntp_sync_config", f: q_ntp_conf },
    Query { n: 5, section: 0, field: "ntp_sync_config", f: q_ntp_sync },

    Query { n: 6, section: 1, field: "machine_guid", f: q_machine_id },
    Query { n: 7, section: 1, field: "machine_guid", f: q_machine_id_history },
    Query { n: 8, section: 1, field: "sqm_machine_id", f: q_sqm_machine_id },
    Query { n: 9, section: 1, field: "windows_product_id", f: q_windows_product_id },
    Query { n: 10, section: 1, field: "os_install_date", f: q_os_install },
    Query { n: 11, section: 1, field: "hardware_profile_guid", f: q_hw_profile },
    Query { n: 12, section: 1, field: "boot_id", f: q_boot_id },
    Query { n: 13, section: 1, field: "tpm_endorsement_pubkey", f: q_tpm_ek },
    Query { n: 14, section: 1, field: "tpm_storage_root_pubkey", f: q_tpm_srk },
    Query { n: 15, section: 1, field: "local_persistent_random_id", f: q_persistent_id },
    Query { n: 16, section: 1, field: "hardware_key_pubkey_signature", f: q_ssh_fp_ed25519 },
    Query { n: 17, section: 1, field: "hardware_key_pubkey_signature", f: q_ssh_fps },

    Query { n: 18, section: 2, field: "cpu_model", f: q_cpu_model },
    Query { n: 19, section: 2, field: "cpu_architecture", f: q_cpu_arch },
    Query { n: 20, section: 2, field: "cpu_core_count", f: q_cpu_cores },
    Query { n: 21, section: 2, field: "cpu_revision", f: q_cpu_revision },
    Query { n: 22, section: 2, field: "cpu_topology", f: q_cpu_topology },
    Query { n: 23, section: 2, field: "cpu_topology", f: q_cpu_cache },
    Query { n: 24, section: 2, field: "memory_capacity", f: q_mem_total },
    Query { n: 25, section: 2, field: "memory_capacity", f: q_mem_extra },
    Query { n: 26, section: 2, field: "gpu_vendor", f: q_gpu_vendor },
    Query { n: 27, section: 2, field: "gpu_device_id", f: q_gpu_device },
    Query { n: 28, section: 2, field: "gpu_driver_version", f: q_gpu_driver },
    Query { n: 29, section: 2, field: "disk_model", f: q_disks },
    Query { n: 30, section: 2, field: "home_dir_disk_capacity", f: q_home_disk },
    Query { n: 31, section: 2, field: "motherboard_info", f: q_motherboard },
    Query { n: 32, section: 2, field: "bios_vendor", f: q_bios_vendor },
    Query { n: 33, section: 2, field: "bios_model", f: q_bios_version },
    Query { n: 34, section: 2, field: "acpi_firmware_info", f: q_acpi },
    Query { n: 35, section: 2, field: "smbios_firmware_info", f: q_smbios },
    Query { n: 36, section: 2, field: "display_parameters", f: q_display_modes },
    Query { n: 37, section: 2, field: "display_parameters", f: q_display_connected },
    Query { n: 38, section: 2, field: "audio_device_info", f: q_audio },

    Query { n: 39, section: 3, field: "network_interfaces", f: q_net_ifaces },
    Query { n: 40, section: 3, field: "local_ip_table", f: q_ip_table },
    Query { n: 41, section: 3, field: "listening_tcp_ports", f: q_listen_ports },
    Query { n: 42, section: 3, field: "dns_config", f: q_dns_resolv },
    Query { n: 43, section: 3, field: "dns_config", f: q_dns_extra },
    Query { n: 44, section: 3, field: "system_proxy_settings", f: q_proxy_env },
    Query { n: 45, section: 3, field: "proxy_resolution_results", f: q_proxy_resolve },
    Query { n: 46, section: 3, field: "clash_proxy_characteristics", f: q_clash },
    Query { n: 47, section: 3, field: "singbox_proxy_characteristics", f: q_singbox },
    Query { n: 48, section: 3, field: "system_tls_cert_env", f: q_tls_env },
    Query { n: 49, section: 3, field: "nonpublic_root_certs_present", f: q_extra_certs },
    Query { n: 50, section: 3, field: "hosts_file_domain_overrides", f: q_hosts_suspicious },
    Query { n: 51, section: 3, field: "hosts_file_domain_overrides", f: q_hosts_total },
    Query { n: 52, section: 3, field: "rdp_service_status", f: q_rdp },
    Query { n: 53, section: 3, field: "ssh_service_status", f: q_ssh_listen },
    Query { n: 54, section: 3, field: "ssh_service_status", f: q_sshd_config },
    Query { n: 55, section: 3, field: "domain_join_status", f: q_domain_join },
    Query { n: 56, section: 3, field: "azure_ad_join_status", f: q_azure_ad },

    Query { n: 57, section: 4, field: "keyboard_actions_5s", f: q_keyboard_input },
    Query { n: 58, section: 4, field: "keyboard_actions_5s", f: q_mouse_actions },
    Query { n: 59, section: 4, field: "computer_uptime", f: q_uptime },
    Query { n: 60, section: 4, field: "computer_uptime", f: q_boot_time },
    Query { n: 61, section: 4, field: "computer_idle_time_categories", f: q_idle },
    Query { n: 62, section: 4, field: "screen_locked_now", f: q_screen_locked },
    Query { n: 63, section: 4, field: "on_battery_power", f: q_battery },
    Query { n: 64, section: 4, field: "session_is_remote", f: q_session_remote },
    Query { n: 65, section: 4, field: "windows_session_type", f: q_session_type },
    Query { n: 66, section: 4, field: "local_username", f: q_username },
    Query { n: 67, section: 4, field: "administrator_username", f: q_admin_user },
    Query { n: 68, section: 4, field: "system_env_variables", f: q_env_filtered },
    Query { n: 69, section: 4, field: "current_user_privileges", f: q_privileges },
    Query { n: 70, section: 4, field: "user_permission_groups", f: q_groups },
    Query { n: 71, section: 4, field: "mouse_actions_5s", f: q_mouse_actions },

    Query { n: 72, section: 5, field: "os_version", f: q_os_version },
    Query { n: 73, section: 5, field: "os_build_number", f: q_os_build },
    Query { n: 74, section: 5, field: "windows_activated", f: q_win_activated },
    Query { n: 75, section: 5, field: "windows_license_status", f: q_win_license },
    Query { n: 76, section: 5, field: "kms_activation_info", f: q_kms },
    Query { n: 77, section: 5, field: "windows_developer_mode", f: q_dev_mode },
    Query { n: 78, section: 5, field: "windows_insider_status", f: q_insider },
    Query { n: 79, section: 5, field: "secure_boot_status", f: q_secure_boot },
    Query { n: 80, section: 5, field: "secure_boot_status", f: q_firmware_type },
    Query { n: 81, section: 5, field: "tpm_chip_status", f: q_tpm_presence },
    Query { n: 82, section: 5, field: "tpm_chip_status", f: q_tpm_version },
    Query { n: 83, section: 5, field: "bitlocker_status", f: q_disk_encryption },
    Query { n: 84, section: 5, field: "defender_service_status", f: q_av_clamav },
    Query { n: 85, section: 5, field: "defender_realtime_status", f: q_av_realtime },
    Query { n: 86, section: 5, field: "defender_tamper_status", f: q_av_tamper },
    Query { n: 87, section: 5, field: "defender_signature_status", f: q_av_sigs },
    Query { n: 88, section: 5, field: "third_party_security_software", f: q_av_third_party },
    Query { n: 89, section: 5, field: "security_center_providers", f: q_security_providers },
    Query { n: 90, section: 5, field: "code_integrity_policy", f: q_lockdown },
    Query { n: 91, section: 5, field: "test_signing_status", f: q_test_signing },

    Query { n: 92, section: 6, field: "vmware_characteristics", f: q_vm_vmware },
    Query { n: 93, section: 6, field: "virtualbox_characteristics", f: q_vm_vbox },
    Query { n: 94, section: 6, field: "qemu_characteristics", f: q_vm_qemu },
    Query { n: 95, section: 6, field: "parallels_characteristics", f: q_vm_parallels },
    Query { n: 96, section: 6, field: "xen_characteristics", f: q_xen_proc },
    Query { n: 97, section: 6, field: "aws_cloud_characteristics", f: q_cloud_aws },
    Query { n: 98, section: 6, field: "gcp_cloud_characteristics", f: q_cloud_gcp },
    Query { n: 99, section: 6, field: "azure_cloud_characteristics", f: q_cloud_azure },
    Query { n: 100, section: 6, field: "hypervisor_virtualization_flags", f: q_virt_flags },
    Query { n: 101, section: 6, field: "sandbox_runtime_characteristics", f: q_sandbox },

    Query { n: 102, section: 7, field: "client_version", f: q_client_version },
    Query { n: 103, section: 7, field: "client_install_channel", f: q_channel },
    Query { n: 104, section: 7, field: "client_build_age", f: q_build_age },
    Query { n: 105, section: 7, field: "client_startup_time", f: q_startup_time },
    Query { n: 106, section: 7, field: "autostart_with_system", f: q_autostart },
    Query { n: 107, section: 7, field: "runs_as_administrator", f: q_runs_as_admin },
    Query { n: 108, section: 7, field: "gpu_hardware_acceleration", f: q_gpu_accel },
    Query { n: 109, section: 7, field: "developer_tools_enabled", f: q_devtools },
    Query { n: 110, section: 7, field: "debugger_present", f: q_debugger },
    Query { n: 111, section: 7, field: "startup_command_line_args", f: q_args },
    Query { n: 112, section: 7, field: "loaded_dll_modules", f: q_loaded_modules },
    Query { n: 113, section: 7, field: "client_data_dir_path", f: q_data_dir },
    Query { n: 114, section: 7, field: "nondefault_data_dir", f: q_data_dir_default },
    Query { n: 115, section: 7, field: "local_secure_storage_method", f: q_secure_storage },
    Query { n: 116, section: 7, field: "nodejs_version", f: q_nodejs },
    Query { n: 117, section: 7, field: "electron_version", f: q_electron },
    Query { n: 118, section: 7, field: "code_injection_characteristics", f: q_code_injection },
    Query { n: 119, section: 7, field: "hooking_tool_characteristics", f: q_hooking },
    Query { n: 120, section: 7, field: "headless_execution_characteristics", f: q_headless },
    Query { n: 121, section: 7, field: "network_redirection_tool_characteristics", f: q_redirection },
    Query { n: 122, section: 7, field: "time_spoofing_tool_characteristics", f: q_faketime },
    Query { n: 123, section: 7, field: "time_spoofing_tool_characteristics", f: q_clocksource },

    Query { n: 124, section: 8, field: "cli_device_id", f: q_cli_device },
    Query { n: 125, section: 8, field: "cli_account_id", f: q_account_id },
    Query { n: 126, section: 8, field: "cli_session_id", f: q_session_id },
    Query { n: 127, section: 8, field: "login_email_conditional", f: q_login_email },
    Query { n: 128, section: 8, field: "subscription_type", f: q_subscription },
    Query { n: 129, section: 8, field: "current_working_dir_path", f: q_cwd },
    Query { n: 130, section: 8, field: "shell_type", f: q_shell },
    Query { n: 131, section: 8, field: "terminal_type", f: q_terminal },
    Query { n: 132, section: 8, field: "package_manager", f: q_pkg_mgr },
    Query { n: 133, section: 8, field: "process_cpu_usage", f: q_proc_cpu },
    Query { n: 134, section: 8, field: "process_memory_usage", f: q_proc_mem },
    Query { n: 135, section: 8, field: "git_branch", f: q_git_branch },
    Query { n: 136, section: 8, field: "git_username", f: q_git_user },
    Query { n: 137, section: 8, field: "git_changed_files", f: q_git_changed },
    Query { n: 138, section: 8, field: "git_recent_commits", f: q_git_recent },
    Query { n: 139, section: 8, field: "git_current_commit_info", f: q_git_commit },
    Query { n: 140, section: 8, field: "git_repo_url_hash", f: q_git_url_hash },
    Query { n: 141, section: 8, field: "custom_service_domain", f: q_service_domain },
    Query { n: 142, section: 8, field: "gateway_software_type", f: q_gateway },
    Query { n: 143, section: 8, field: "scheduled_tasks", f: q_scheduled },
    Query { n: 144, section: 8, field: "cron_jobs", f: q_cron_spool },
    Query { n: 145, section: 8, field: "cron_jobs", f: q_cron_system },
    Query { n: 146, section: 8, field: "startup_items", f: q_startup_items },
    Query { n: 147, section: 8, field: "installed_services", f: q_services_count },
    Query { n: 148, section: 8, field: "installed_services", f: q_services_pid1 },
    Query { n: 149, section: 8, field: "firewall_profile_status", f: q_firewall },
    Query { n: 150, section: 8, field: "established_outbound_connections", f: q_established },
    Query { n: 151, section: 8, field: "established_outbound_connections", f: q_established_peers },
    Query { n: 152, section: 8, field: "clipboard_manager_present", f: q_clipboard },
    Query { n: 153, section: 8, field: "recent_interactive_logins", f: q_logins },
];

pub fn field_id(section: usize, field: &str) -> Option<u32> {
    let mut base = 1u32;
    for (s, names) in FIELDS.iter().enumerate() {
        if s == section {
            return names
                .iter()
                .position(|n| *n == field)
                .map(|i| base + i as u32);
        }
        base += names.len() as u32;
    }
    None
}

pub fn field_name_by_id(id: u32) -> Option<(usize, &'static str)> {
    if id < 1 {
        return None;
    }
    let mut base = 1u32;
    for (s, names) in FIELDS.iter().enumerate() {
        let n = names.len() as u32;
        if id < base + n {
            return Some((s, FIELDS[s][(id - base) as usize]));
        }
        base += n;
    }
    None
}

pub fn collect_report(root: &Path) -> Value {
    let probes = Probes::new(root);
    let mut sections: BTreeMap<&'static str, Map<String, Value>> = BTreeMap::new();
    for (s, names) in FIELDS.iter().enumerate() {
        let mut m = Map::new();
        for name in *names {
            m.insert((*name).to_string(), Value::Null);
        }
        sections.insert(SECTIONS[s], m);
    }
    for q in QUERIES {
        let v = (q.f)(&probes);
        let slot = sections
            .get_mut(SECTIONS[q.section])
            .and_then(|m| m.get_mut(q.field));
        match (slot, v) {
            (Some(Value::Object(dst)), Value::Object(src)) => {
                for (k, v) in src {
                    dst.insert(k, v);
                }
            }
            (Some(slot), v) if !v.is_null() => *slot = v,
            _ => {}
        }
    }
    let mut out = Map::new();
    out.insert("format".into(), s("umber-finch-report/2"));
    out.insert("generated_unix".into(), num(now_unix()));
    out.insert("platform".into(), s(std::env::consts::OS));
    out.insert("architecture".into(), s(std::env::consts::ARCH));
    out.insert("query_count".into(), num(QUERIES.len() as u64));
    out.insert("field_count".into(), num(FIELD_COUNT as u64));
    out.insert(
        "hostname".into(),
        std::env::var("HOSTNAME")
            .ok()
            .map(|h| Value::String(cap_str(&h)))
            .unwrap_or(Value::Null),
    );
    let mut secs = Map::new();
    let non_null = std::cell::Cell::new(0u64);
    for (name, fields) in sections {
        let mut filled = 0u64;
        for v in fields.values() {
            if !v.is_null() {
                filled += 1;
            }
        }
        non_null.set(non_null.get() + filled);
        secs.insert(name.to_string(), Value::Object(fields));
    }
    out.insert("non_null_fields".into(), json!(non_null.get()));
    out.insert("sections".into(), Value::Object(secs));
    Value::Object(out)
}

pub fn collect_json(root: &Path) -> String {
    serde_json::to_string(&collect_report(root)).unwrap_or_default()
}

pub fn report_to_lines(report: &Value) -> String {
    let mut lines = Vec::new();
    if let Some(sections) = report.get("sections").and_then(|s| s.as_object()) {
        for (sec_name, fields) in sections {
            let sec_idx = SECTIONS.iter().position(|s| *s == sec_name);
            let Some(sec_idx) = sec_idx else { continue };
            if let Some(fields) = fields.as_object() {
                for (field, v) in fields {
                    if v.is_null() {
                        continue;
                    }
                    let Some(id) = field_id(sec_idx, field) else {
                        continue;
                    };
                    let flat = flatten_value(v);
                    lines.push(format!("{id}|{flat}"));
                }
            }
        }
    }
    lines.join("\n")
}

fn flatten_value(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(x) => x.replace('\n', " "),
        Value::Number(x) => x.to_string(),
        Value::Bool(x) => x.to_string(),
        other => {
            let compact = serde_json::to_string(other).unwrap_or_default();
            compact.replace('\n', " ")
        }
    }
}

pub fn non_null_count(report: &Value) -> usize {
    report
        .get("sections")
        .and_then(|s| s.as_object())
        .map(|sections| {
            sections
                .values()
                .filter_map(|f| f.as_object())
                .flat_map(|f| f.values())
                .filter(|v| !v.is_null())
                .count()
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_table_is_153_entries_numbered_1_to_153() {
        assert_eq!(QUERIES.len(), QUERY_COUNT);
        for (i, q) in QUERIES.iter().enumerate() {
            assert_eq!(q.n as usize, i + 1);
        }
    }

    #[test]
    fn query_table_covers_all_136_schema_fields() {
        assert_eq!(SECTIONS.len(), FIELDS.len());
        let mut total = 0usize;
        for (s, names) in FIELDS.iter().enumerate() {
            for name in *names {
                total += 1;
                let hits = QUERIES
                    .iter()
                    .filter(|q| q.section == s && q.field == *name)
                    .count();
                assert!(hits >= 1, "field {s}/{name} uncovered");
            }
        }
        assert_eq!(total, FIELD_COUNT);
        let doubled = QUERIES.len() - {
            let mut distinct = std::collections::BTreeSet::new();
            for q in QUERIES {
                distinct.insert((q.section, q.field));
            }
            distinct.len()
        };
        assert_eq!(doubled, 17);
    }

    #[test]
    fn field_id_round_trips() {
        for (s, names) in FIELDS.iter().enumerate() {
            for name in *names {
                let id = field_id(s, name).expect("id");
                let (s2, n2) = field_name_by_id(id).expect("name");
                assert_eq!(s2, s);
                assert_eq!(n2, *name);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn report_generates_on_this_machine() {
        let report = collect_report(Path::new("/"));
        assert_eq!(report["sections"].as_object().unwrap().len(), 9);
        for (name, fields) in report["sections"].as_object().unwrap() {
            assert_eq!(
                fields.as_object().unwrap().len(),
                FIELDS[SECTIONS.iter().position(|s| s == name).unwrap()].len(),
                "section {name} field count"
            );
        }
        let non_null = non_null_count(&report);
        assert!(non_null > 80, "expected >80 non-null fields, got {non_null}");
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.len() < REPORT_CAP_BYTES, "report {} over cap", json.len());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn report_validates_through_the_wasm_core() {
        let report = collect_report(Path::new("/"));
        let lines = report_to_lines(&report);
        assert!(!lines.is_empty());
        let non_null = non_null_count(&report);
        unsafe {
            crate::INPUT_LEN = 0;
            crate::OUTPUT_LEN = 0;
            let bytes = lines.as_bytes();
            crate::INPUT[..bytes.len()].copy_from_slice(bytes);
            crate::INPUT_LEN = bytes.len();
            let rc = crate::run();
            assert_eq!(rc, 0, "core rejected the live report");
            let out = String::from_utf8_lossy(&crate::OUTPUT[..crate::OUTPUT_LEN]).to_string();
            let present_line = out
                .lines()
                .find(|l| l.starts_with("fields_present:"))
                .unwrap()
                .trim_start_matches("fields_present:")
                .parse::<usize>()
                .unwrap();
            assert_eq!(present_line, non_null);
        }
    }

    #[test]
    fn vm_detection_fixtures_synthetic_dmi() {
        let dir = std::env::temp_dir().join(format!("uf-dmi-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for (vendor, product, bios, cloud) in [
            ("VMware, Inc.", "VMware Virtual Platform", "VMware, Inc.", None),
            ("innotek GmbH", "VirtualBox", "innotek GmbH", None),
            ("QEMU", "Standard PC (Q35 + ICH9)", "QEMU", None),
            ("Parallels Software International Inc.", "Parallels Virtual Platform", "Parallels Software International Inc.", None),
            ("Xen", "HVM domU", "Xen", None),
            ("Amazon EC2", "t3.micro", "Amazon EC2", Some("aws")),
            ("Google", "Google Compute Engine", "Google", Some("gcp")),
            ("Microsoft Corporation", "Virtual Machine", "American Megatrends Inc.", Some("azure")),
        ] {
            let dmi_dir = dir.join("sys/class/dmi/id");
            fs::create_dir_all(&dmi_dir).unwrap();
            fs::write(dmi_dir.join("sys_vendor"), vendor).unwrap();
            fs::write(dmi_dir.join("product_name"), product).unwrap();
            fs::write(dmi_dir.join("bios_vendor"), bios).unwrap();
            if let Some(c) = cloud {
                match c {
                    "aws" => {
                        fs::create_dir_all(dir.join("sys/hypervisor")).unwrap();
                        fs::write(dir.join("sys/hypervisor/uuid"), "ec2").unwrap();
                    }
                    "gcp" => {
                        fs::create_dir_all(dir.join("var/lib/google")).unwrap();
                    }
                    "azure" => {
                        fs::create_dir_all(dir.join("var/lib/waagent")).unwrap();
                    }
                    _ => {}
                }
            }
            let report = collect_report(&dir);
            let vm = &report["sections"]["vm_cloud"];
            let name = vendor.split_whitespace().next().unwrap().to_lowercase();
            let hit = match name.as_str() {
                "vmware," => vm["vmware_characteristics"].as_bool(),
                "innotek" => vm["virtualbox_characteristics"].as_bool(),
                "qemu" => vm["qemu_characteristics"].as_bool(),
                "parallels" => vm["parallels_characteristics"].as_bool(),
                "xen" => vm["xen_characteristics"]["dmi_marker"].as_bool(),
                "amazon" => vm["aws_cloud_characteristics"].as_bool(),
                "google" => vm["gcp_cloud_characteristics"].as_bool(),
                "microsoft" => vm["azure_cloud_characteristics"].as_bool(),
                other => panic!("fixture {other} unmapped"),
            };
            assert_eq!(hit, Some(true), "vendor {vendor}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn sandbox_fixture_docker_and_kubepods() {
        let dir = std::env::temp_dir().join(format!("uf-sbx-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/1")).unwrap();
        fs::write(dir.join(".dockerenv"), b"").unwrap();
        fs::write(
            dir.join("proc/1/cgroup"),
            b"0::/kubepods/burstable/podabc\n",
        )
        .unwrap();
        fs::write(dir.join("proc/1/comm"), b"containerd-shim\n").unwrap();
        let report = collect_report(&dir);
        let sbx = &report["sections"]["vm_cloud"]["sandbox_runtime_characteristics"];
        assert_eq!(sbx["dockerenv"], json!(true));
        assert_eq!(sbx["cgroup"], json!("kubepods"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn honest_null_contract_on_empty_root() {
        let dir = std::env::temp_dir().join(format!("uf-null-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let report = collect_report(&dir);
        let mut seen = 0usize;
        for (name, fields) in report["sections"].as_object().unwrap() {
            for (field, v) in fields.as_object().unwrap() {
                seen += 1;
                match v {
                    Value::Null => {}
                    Value::String(x) => {
                        assert!(
                            !x.starts_with("error:") && x != "unknown",
                            "{name}/{field} faked a value: {x}"
                        );
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(seen, FIELD_COUNT);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn values_are_capped() {
        let dir = std::env::temp_dir().join(format!("uf-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc")).unwrap();
        let long = "y".repeat(5000);
        fs::write(dir.join("proc/cpuinfo"), format!("model name\t: {long}\n")).unwrap();
        let report = collect_report(&dir);
        let model = report["sections"]["hardware"]["cpu_model"].as_str().unwrap();
        assert!(model.len() <= VALUE_CAP_CHARS);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn iso_format_is_stable() {
        assert_eq!(iso_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_from_unix(1_000_000_000), "2001-09-09T01:46:40Z");
        assert_eq!(iso_from_unix(1_700_000_000), "2023-11-14T22:13:20Z");
    }
}
