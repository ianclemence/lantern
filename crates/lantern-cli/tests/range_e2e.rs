use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

const PORTS: &[u16] = &[8801, 8802, 8803, 8804, 8805, 8806];

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_lantern")
}

fn range_root() -> PathBuf {
    if let Ok(from_env) = std::env::var("LANTERN_RANGE_DIR") {
        return PathBuf::from(from_env);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../range")
}

fn run_cli(args: &[&str]) {
    let output = Command::new(cli_bin())
        .args(args)
        .output()
        .expect("lantern binary runs");
    assert!(
        output.status.success(),
        "lantern {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn port_open(port: u16) -> bool {
    TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(250),
    )
    .is_ok()
}

fn wait_port(port: u16, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if port_open(port) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    port_open(port)
}

fn http_request(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    for (key, value) in headers {
        request.push_str(&format!("{key}: {value}\r\n"));
    }
    match body {
        Some(payload) => request.push_str(&format!("Content-Length: {}\r\n\r\n{payload}", payload.len())),
        None => request.push_str("\r\n"),
    }
    stream.write_all(request.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw[9..12].parse().expect("status line");
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or(("", ""));
    (status, head.to_string(), body.to_string())
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .find(|line| line.to_ascii_lowercase().starts_with(&format!("{}:", name.to_ascii_lowercase())))
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim())
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let (_, rest) = text.split_once(start)?;
    let (value, _) = rest.split_once(end)?;
    Some(value)
}

struct RangeDown;

impl Drop for RangeDown {
    fn drop(&mut self) {
        let _ = Command::new(cli_bin()).args(["range", "down"]).output();
    }
}

#[test]
fn range_lifecycle_and_services() {
    let _proc = ProcLock::acquire("lantern-range-killchain.lock");
    run_cli(&["range", "down"]);
    let _guard = RangeDown;

    run_cli(&["range", "up"]);
    for port in PORTS {
        assert!(
            wait_port(*port, Duration::from_secs(30)),
            "service port {port} never opened"
        );
    }

    run_cli(&["range", "up"]);
    for port in PORTS {
        assert!(port_open(*port), "re-up dropped port {port}");
    }

    let (status, head, body) = http_request(8801, "GET", "/", &[], None);
    assert_eq!(status, 200);
    assert!(head.contains("X-Generator: Drupal 8"));
    assert!(body.contains("Drupal 8 (https://www.drupal.org) 8"));

    let (status, _, body) = http_request(8801, "GET", "/install.php", &[], None);
    assert_eq!(status, 200);
    assert!(body.contains("Drupal 8 Installation"));

    let (_, _, body) = http_request(8801, "GET", "/sites/default/files/", &[], None);
    assert!(body.contains("users-backup.sql"));
    assert!(body.contains("deployment-notes.txt"));
    let (status, _, body) = http_request(8801, "GET", "/sites/default/files/users-backup.sql", &[], None);
    assert_eq!(status, 200);
    assert!(body.contains("INSERT INTO users"));

    let (status, head1, body1) = http_request(8801, "GET", "/user/login", &[], None);
    assert_eq!(status, 200);
    let cookie1 = header(&head1, "Set-Cookie").expect("session cookie").to_string();
    let token1 = between(&body1, "name=\"form_build_id\" value=\"", "\"").expect("csrf token").to_string();

    let login = format!("user=admin&pass=Drupal8Admin!&form_build_id={token1}");
    let (status, head, _) = http_request(
        8801,
        "POST",
        "/user/login",
        &[("Cookie", &cookie1), ("Content-Type", "application/x-www-form-urlencoded")],
        Some(&login),
    );
    assert_eq!(status, 302, "correct credentials must redirect");
    let location = header(&head, "Location").expect("redirect target").to_string();
    let (status, _, body) = http_request(8801, "GET", &location, &[("Cookie", &cookie1)], None);
    assert_eq!(status, 200);
    assert!(body.contains("Welcome admin"));

    let (_, _, body2) = http_request(8801, "GET", "/user/login", &[("Cookie", &cookie1)], None);
    let token2 = between(&body2, "name=\"form_build_id\" value=\"", "\"").expect("second csrf token");
    let (_, _, body3) = http_request(8801, "GET", "/user/login", &[("Cookie", &cookie1)], None);
    let token3 = between(&body3, "name=\"form_build_id\" value=\"", "\"").expect("third csrf token");
    assert_ne!(token2, token3, "csrf token must rotate per GET");

    let (status, head3, body3) = http_request(8801, "GET", "/user/login", &[], None);
    assert_eq!(status, 200);
    let cookie3 = header(&head3, "Set-Cookie").expect("cookie").to_string();
    let token3 = between(&body3, "name=\"form_build_id\" value=\"", "\"").expect("fresh token").to_string();
    let bad = format!("user=admin&pass=wrong&form_build_id={token3}");
    let (status, _, body) = http_request(
        8801,
        "POST",
        "/user/login",
        &[("Cookie", &cookie3), ("Content-Type", "application/x-www-form-urlencoded")],
        Some(&bad),
    );
    assert_eq!(status, 200);
    assert!(body.contains("Sorry, unrecognized username or password"));

    let (status, _, body) = http_request(8801, "GET", "/api/session?user=admin", &[], None);
    assert_eq!(status, 200);
    assert!(body.contains("\"user\": \"admin\""));
    let token = between(&body, "\"token\": \"", "\"").expect("jwt");
    assert_eq!(token.matches('.').count(), 2, "jwt shape");

    let basic_ok = "Basic ".to_string()
        + &base64_encode(b"administrator:Exchange2019!");
    let (status, head, _) = http_request(
        8802,
        "POST",
        "/owa/auth.owa",
        &[("Authorization", &basic_ok)],
        None,
    );
    assert_eq!(status, 200, "basic auth with correct creds");
    assert!(header(&head, "X-OWA-Session").is_some());

    let basic_bad = "Basic ".to_string() + &base64_encode(b"administrator:WRONG");
    let (status, _, _) = http_request(8802, "POST", "/owa/auth.owa", &[("Authorization", &basic_bad)], None);
    assert_eq!(status, 401);

    let (status, head, _) = http_request(8802, "GET", "/owa/auth.owa", &[], None);
    assert_eq!(status, 401);
    assert!(header(&head, "WWW-Authenticate").is_some());

    let log_path = range_root().join("state/owa_attempts.log");
    let log = std::fs::read_to_string(&log_path).expect("owa attempts log");
    assert!(log.contains("user=administrator method=basic result=ok"));
    assert!(log.contains("user=administrator method=basic result=fail"));

    let (status, head, _) = http_request(8803, "GET", "/public/login.htm", &[], None);
    assert_eq!(status, 200);
    assert!(header(&head, "Server").unwrap_or("").starts_with("PRTG/23.3.84.2050"));

    let (status, head, _) = http_request(
        8803,
        "POST",
        "/public/checklogin.htm",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        Some("username=prtgadmin&password=prtgadmin"),
    );
    assert_eq!(status, 302, "default creds accepted");
    assert_eq!(header(&head, "Location"), Some("/overview.htm"));

    let (status, _, _) = http_request(
        8803,
        "POST",
        "/public/checklogin.htm",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        Some("username=prtgadmin&password=nope"),
    );
    assert_eq!(status, 401);

    let mut smtp = TcpStream::connect(("127.0.0.1", 8804)).expect("smtp connect");
    smtp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut smtp_io = smtp.try_clone().expect("clone smtp socket");
    let mut banner = [0u8; 128];
    let read = smtp.read(&mut banner).unwrap();
    assert!(String::from_utf8_lossy(&banner[..read]).starts_with("220 mail.range.local ESMTP Exim 4.100.3"));
    let exchange: &[&str] = &[
        "HELO probe\r\n",
        "MAIL FROM:<attacker@range.local>\r\n",
        "RCPT TO:<admin@range.local>\r\n",
        "DATA\r\n",
        "Subject: e2e rehearsal\r\n\r\nkill chain step\r\n.\r\n",
        "QUIT\r\n",
    ];
    let mut replies = Vec::new();
    for line in exchange {
        smtp_io.write_all(line.as_bytes()).unwrap();
        let mut buf = [0u8; 512];
        let read = smtp.read(&mut buf).unwrap();
        replies.push(String::from_utf8_lossy(&buf[..read]).to_string());
    }
    assert!(replies[1].starts_with("250"));
    assert!(replies[2].starts_with("252"), "known recipient gets 252");
    assert!(replies[3].starts_with("354"));
    assert!(replies[4].starts_with("250"));
    assert!(replies[5].starts_with("221"));

    let injected = r#"{"from":"relay@range.local","to":"editor@range.local","subject":"http inject","body":"x"}"#;
    let (status, _, body) = http_request(
        8805,
        "POST",
        "/send",
        &[("Content-Type", "application/json")],
        Some(injected),
    );
    assert_eq!(status, 201);
    assert!(body.contains("\"accepted\": true"));

    let (status, _, body) = http_request(8805, "GET", "/spool", &[], None);
    assert_eq!(status, 200);
    assert!(body.contains("e2e rehearsal"), "smtp message must reach the spool");
    assert!(body.contains("http inject"), "injected message must reach the spool");
    assert!(body.contains("admin@range.local"));

    let (version, response) = tls_probe();
    assert!(version.starts_with("TLSv1"), "negotiated {version}");
    assert!(!version.starts_with("TLSv1.2"), "must not negotiate TLS 1.2");
    assert!(response.contains("200 OK"), "tls page served");
    assert!(response.contains("X-Classical: RSA-1024,TLS1.0"));

    run_cli(&["range", "down"]);
    for port in PORTS {
        assert!(!port_open(*port), "port {port} still open after range down");
    }
    run_cli(&["range", "down"]);
    for port in PORTS {
        assert!(!port_open(*port), "down must be idempotent");
    }
}

fn tls_probe() -> (String, String) {
    let script = r#"
import socket, ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.minimum_version = ssl.TLSVersion.TLSv1
ctx.maximum_version = ssl.TLSVersion.TLSv1_1
ctx.set_ciphers("ALL:@SECLEVEL=0")
with socket.create_connection(("127.0.0.1", 8806), timeout=10) as raw:
    with ctx.wrap_socket(raw, server_hostname="range.local") as s:
        version = s.version()
        s.sendall(b"GET / HTTP/1.1\r\nHost: range.local\r\nConnection: close\r\n\r\n")
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
print(version)
print(data.decode(errors="replace"))
"#;
    let dir = std::env::temp_dir();
    let path = dir.join("lantern-range-tls-probe.py");
    std::fs::write(&path, script).expect("write probe script");
    let output = Command::new("python3")
        .arg("-W")
        .arg("ignore")
        .arg(&path)
        .output()
        .expect("python3 probe runs");
    let _ = std::fs::remove_file(&path);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(output.status.success(), "tls probe failed: {stdout}");
    let (version, response) = stdout.split_once('\n').expect("probe output");
    (version.trim().to_string(), response.to_string())
}

fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { ALPHABET[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { ALPHABET[n as usize & 63] as char } else { '=' });
    }
    out
}

struct ProcLock(std::path::PathBuf);
impl ProcLock {
    fn acquire(name: &str) -> ProcLock {
        let path = std::env::temp_dir().join(name);
        let mut waited = 0u64;
        while std::fs::create_dir(&path).is_err() {
            std::thread::sleep(std::time::Duration::from_millis(500));
            waited += 500;
            if waited > 900_000 {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
        ProcLock(path)
    }
}
impl Drop for ProcLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
