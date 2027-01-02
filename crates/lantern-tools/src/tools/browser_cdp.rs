

use anyhow::{anyhow, Context, Result};
use futures::{SinkExt, StreamExt};
use std::net::SocketAddr;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;

use serde_json::json;

const AX_TREE_MAX_NODES: usize = 4000;

#[derive(Debug, Clone, Default)]
pub struct LaunchOptions {
    pub proxy: Option<String>,
    pub headed: bool,
    pub profile_dir: Option<String>,
    pub user_agent: Option<String>,
    pub locale: Option<String>,
    pub timezone: Option<String>,
    pub cookies: Vec<serde_json::Value>,
    pub width: u32,
    pub height: u32,
}

pub struct CdpSession {
    child: tokio::process::Child,
    ws: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    next_id: i64,
    pub http_base: String,
    events: Vec<serde_json::Value>,
}

pub fn tor_socks_endpoint(raw: &str) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix("socks5h://")
        .or_else(|| trimmed.strip_prefix("socks5://"))
        .or_else(|| trimmed.strip_prefix("socks://"))
        .unwrap_or(trimmed);
    let (host, port) = body
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("LANTERN_TOR_SOCKS must be host:port, got `{raw}`"))?;
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err(anyhow!("LANTERN_TOR_SOCKS host is empty in `{raw}`"));
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| anyhow!("LANTERN_TOR_SOCKS has a bad port in `{raw}`"))?;
    Ok((host.to_string(), port))
}

fn proxy_endpoint(raw: &str) -> Result<(String, String, u16)> {
    let trimmed = raw.trim();
    let (scheme, body) = if let Some(rest) = trimmed.strip_prefix("socks5h://") {
        ("socks5", rest)
    } else if let Some(rest) = trimmed.strip_prefix("socks5://") {
        ("socks5", rest)
    } else if let Some(rest) = trimmed.strip_prefix("socks://") {
        ("socks5", rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        ("http", rest)
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        ("https", rest)
    } else {
        ("socks5", trimmed)
    };
    let (host, port) = tor_socks_endpoint(body)?;
    Ok((scheme.to_string(), host, port))
}

fn default_proxy() -> String {
    std::env::var("LANTERN_TOR_SOCKS").unwrap_or_else(|_| "127.0.0.1:9050".into())
}

async fn ensure_tor_reachable(host: &str, port: u16) -> Result<()> {
    let addr = format!("{host}:{port}");
    let attempt = tokio::time::timeout(
        Duration::from_secs(2),
        TcpStream::connect(addr.as_str()),
    )
    .await;
    match attempt {
        Ok(Ok(_)) => Ok(()),
        _ => Err(anyhow!(
            "Tor SOCKS proxy is not reachable at {addr}; start Tor or set LANTERN_TOR_SOCKS"
        )),
    }
}

fn find_chromium() -> Result<String> {
    for name in [
        "chromium",
        "chromium-browser",
        "google-chrome-stable",
        "google-chrome",
        "chrome",
    ] {
        let ok = std::process::Command::new(name)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok();
        if ok {
            return Ok(name.into());
        }
    }
    Err(anyhow!("no chromium/chrome binary found in PATH"))
}

async fn pick_free_port() -> Result<u16> {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr: SocketAddr = l.local_addr()?;
    drop(l);
    Ok(addr.port())
}

async fn local_get(url: &str) -> Result<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .no_proxy()
        .build()?;
    Ok(client.get(url).send().await?.text().await?)
}

pub fn guard_url(url: &str) -> Result<String> {
    let lower = url.to_lowercase();
    if !(lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower == "about:blank")
    {
        return Err(anyhow!("browser accepts http(s) URLs only, got `{url}`"));
    }
    Ok(url.to_string())
}

impl CdpSession {
    pub async fn launch(start_url: &str) -> Result<Self> {
        Self::launch_with_proxy(start_url, None).await
    }

    pub async fn launch_with_proxy(start_url: &str, proxy: Option<&str>) -> Result<Self> {
        Self::launch_with_options(
            start_url,
            LaunchOptions {
                proxy: proxy.map(str::to_string),
                ..LaunchOptions::default()
            },
        )
        .await
    }

    pub async fn launch_with_options(start_url: &str, options: LaunchOptions) -> Result<Self> {
        let proxy_raw = if let Some(value) = options.proxy.clone() {
            if matches!(value.trim().to_ascii_lowercase().as_str(), "direct" | "none" | "") {
                None
            } else {
                Some(value)
            }
        } else {
            Some(default_proxy())
        };
        let proxy_parts = match proxy_raw.as_deref() {
            Some(raw) => {
                let parts = proxy_endpoint(raw)?;
                ensure_tor_reachable(&parts.1, parts.2).await?;
                Some(parts)
            }
            None => None,
        };
        let bin = find_chromium()?;
        let port = pick_free_port().await?;
        let data_dir = if let Some(profile) = options
            .profile_dir
            .clone()
            .or_else(|| std::env::var("LANTERN_BROWSER_PROFILE").ok())
            .filter(|s| !s.trim().is_empty())
        {
            std::path::PathBuf::from(profile)
        } else {
            std::env::temp_dir().join(format!(
                "lantern-browser-{}-{}",
                std::process::id(),
                port
            ))
        };
        let profile = data_dir.join("profile");
        let crash = data_dir.join("crashdb");
        std::fs::create_dir_all(&profile)?;
        let headed = options.headed
            || std::env::var("LANTERN_BROWSER_HEADED")
                .map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
                .unwrap_or(false);
        let width = if options.width == 0 { 1440 } else { options.width };
        let height = if options.height == 0 { 900 } else { options.height };
        let mut args: Vec<String> = vec![
            format!("--remote-debugging-port={port}"),
            format!("--user-data-dir={}", profile.display()),
            "--disable-quic".to_string(),
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
            "--webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
            "--disable-background-networking".to_string(),
            "--disable-component-update".to_string(),
            "--disable-domain-reliability".to_string(),
            "--no-pings".to_string(),
            format!("--window-size={width},{height}"),
            "--enable-webgl".to_string(),
            "--ignore-gpu-blocklist".to_string(),
            "--use-angle=swiftshader".to_string(),
            "--enable-unsafe-swiftshader".to_string(),
            "--disable-blink-features=AutomationControlled".to_string(),
            "--no-first-run".to_string(),
            "--no-default-browser-check".to_string(),
            format!("--crash-dumps-dir={}", crash.display()),
            "--disable-features=Translate,MediaRouter,OptimizationHints".to_string(),
            "--disable-sync".to_string(),
        ];
        if !headed {
            args.push("--headless=new".to_string());
        }
        if let Some((scheme, host, proxy_port)) = proxy_parts.clone() {
            args.push(format!("--proxy-server={scheme}://{host}:{proxy_port}"));
            args.push("--proxy-bypass-list=localhost;127.0.0.1;[::1]".to_string());
            args.push(format!(
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1, EXCLUDE {host}"
            ));
        }
        if let Some(ua) = &options.user_agent {
            args.push(format!("--user-agent={ua}"));
        }
        if let Some(locale) = &options.locale {
            args.push(format!("--lang={locale}"));
            args.push(format!("--accept-lang={locale}"));
        }
        args.push("about:blank".to_string());
        let child = tokio::process::Command::new(&bin)
            .args(&args)
            .env_clear()
            .env("HOME", &data_dir)
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("TMPDIR", "/tmp")
            .env(
                "DISPLAY",
                std::env::var("DISPLAY").unwrap_or_else(|_| ":99".to_string()),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .context("spawning chromium")?;

        let http_base = format!("http://127.0.0.1:{port}");
        let deadline = Instant::now() + Duration::from_secs(25);
        let ws_url = loop {
            if Instant::now() > deadline {
                return Err(anyhow!("chromium debug endpoint did not come up"));
            }
            match local_get(&format!("{http_base}/json/list")).await {
                Ok(body) => {
                    let v: serde_json::Value =
                        serde_json::from_str(&body).context("parsing /json/list")?;
                    let page = v
                        .as_array()
                        .and_then(|a| {
                            a.iter().find(|t| {
                                t.get("type").and_then(|x| x.as_str()) == Some("page")
                                    && !t.get("url")
                                        .and_then(|x| x.as_str())
                                        .unwrap_or("chrome://")
                                        .starts_with("chrome://")
                            })
                        })
                        .cloned();
                    if let Some(p) = page {
                        let ws = p
                            .get("webSocketDebuggerUrl")
                            .and_then(|x| x.as_str())
                            .unwrap_or_default()
                            .to_string();
                        if !ws.is_empty() {
                            break ws.replacen("ws://localhost", "ws://127.0.0.1", 1);
                        }
                    }
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        };

        let (ws, _) = {
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut last_err = String::new();
            let mut connected = None;
            while Instant::now() < deadline {
                match tokio_tungstenite::connect_async(&ws_url).await {
                    Ok(pair) => {
                        connected = Some(pair);
                        break;
                    }
                    Err(e) => {
                        last_err = format!("{e}");
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
            connected.take().context(format!(
                "connecting to page CDP socket: {last_err}"
            ))?
        };
        let mut session = CdpSession {
            child,
            ws,
            next_id: 1,
            http_base,
            events: Vec::new(),
        };
        if std::env::var("LANTERN_BROWSER_DEBUG").is_ok() {
            eprintln!("[browser] ws connected to {ws_url}");
        }

        let handshake_deadline = Instant::now() + Duration::from_secs(40);
        loop {
            match async {
                if std::env::var("LANTERN_BROWSER_DEBUG").is_ok() {
                    eprintln!("[browser] sending Page.enable");
                }
                session.send("Page.enable", json!({})).await?;
                session.send("Runtime.enable", json!({})).await?;
                session.send("Network.enable", json!({})).await?;
                session.send("DOM.enable", json!({})).await?;
                Ok::<(), anyhow::Error>(())
            }
            .await
            {
                Ok(()) => break,
                Err(e) => {
                    if Instant::now() > handshake_deadline {
                        return Err(e.context("cdp enable handshake"));
                    }
                    
                    let _ = session.ws.close(None).await;
                    let (ws, _) =
                        tokio_tungstenite::connect_async(&ws_url).await?;
                    session.ws = ws;
                    session.next_id = 1;
                    tokio::time::sleep(Duration::from_millis(700)).await;
                }
            }
        }
        if let Some(locale) = &options.locale {
            let _ = session
                .send("Emulation.setLocaleOverride", json!({"locale": locale}))
                .await;
        }
        if let Some(timezone) = &options.timezone {
            let _ = session
                .send("Emulation.setTimezoneOverride", json!({"timezoneId": timezone}))
                .await;
        }
        for cookie in &options.cookies {
            let _ = session.send("Network.setCookie", cookie.clone()).await;
        }
        if start_url != "about:blank" {
            session.navigate(start_url).await?;
        }
        Ok(session)
    }

    pub async fn send(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value> {
        let id = self.next_id;
        self.next_id += 1;
        let msg = serde_json::json!({"id": id, "method": method, "params": params});
        self.ws
            .send(Message::Text(msg.to_string().into()))
            .await
            .context("sending cdp command")?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if Instant::now() > deadline {
                return Err(anyhow!("timed out waiting for cdp reply to {method}"));
            }
            let msg = tokio::time::timeout(Duration::from_secs(10), self.ws.next())
                .await
                .context("waiting for cdp reply")?
                .context("cdp socket closed")?;
            match msg? {
                Message::Text(text) => {
                    let v: serde_json::Value = serde_json::from_str(&text)?;
                    if v.get("id").and_then(|x| x.as_i64()) == Some(id) {
                        if let Some(err) = v.get("error") {
                            return Err(anyhow!("cdp {method} error: {err}"));
                        }
                        return Ok(v.get("result").cloned().unwrap_or(serde_json::Value::Null));
                    }
                    if v.get("method").is_some() {
                        if self.events.len() >= 5000 {
                            self.events.remove(0);
                        }
                        self.events.push(v);
                    }
                }
                Message::Ping(p) => {
                    let _ = self.ws.send(Message::Pong(p)).await;
                }
                Message::Close(_) => return Err(anyhow!("cdp socket closed by browser")),
                _ => {}
            }
        }
    }

    pub async fn navigate(&mut self, url: &str) -> Result<()> {
        let safe = guard_url(url)?;
        let dbg = std::env::var("LANTERN_BROWSER_DEBUG").is_ok();
        if dbg {
            eprintln!("[browser] sending Page.navigate {safe}");
        }

        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            self.send("Page.navigate", json!({"url": safe.clone()})),
        )
        .await;
        let moved = |href: &str, target: &str| -> bool {
            let href = href.trim_end_matches('/');
            let target = target.trim_end_matches('/');
            href == target
                || target.starts_with(&format!("{href}#"))
                || href.starts_with(&format!("{target}#"))
                || (href.starts_with(target) && target != "about:blank")
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let Ok(href) = self.evaluate("location.href").await else {
                if Instant::now() > deadline {
                    return Err(anyhow!("browser stopped responding during navigation"));
                }
                continue;
            };
            if dbg {
                eprintln!("[browser] nav poll: {href}");
            }
            if moved(&href, &safe) {
                wait_load(self).await?;
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err(anyhow!(
                    "navigation to {safe} did not complete (at {href})"
                ));
            }
        }
    }

    pub async fn evaluate(&mut self, expression: &str) -> Result<String> {
        let r = self
            .send(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": false,
                }),
            )
            .await?;
        if let Some(ex) = r.get("exceptionDetails") {
            let text = ex
                .pointer("/exception/description")
                .and_then(|x| x.as_str())
                .unwrap_or("evaluate failed");
            return Err(anyhow!("{text}"));
        }
        Ok(r.pointer("/result/value")
            .map(|v| match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .unwrap_or_else(|| "undefined".into()))
    }

    pub async fn screenshot_png(&mut self) -> Result<Vec<u8>> {
        let r = self
            .send(
                "Page.captureScreenshot",
                json!({"format": "png", "captureBeyondViewport": false}),
            )
            .await?;
        let b64 = r
            .get("data")
            .and_then(|x| x.as_str())
            .ok_or_else(|| anyhow!("no screenshot data"))?;
        Ok(base64_decode(b64))
    }

    pub async fn cookies(&mut self) -> Result<serde_json::Value> {
        self.send("Storage.getCookies", json!({})).await
    }

    pub fn events(&self) -> Vec<serde_json::Value> {
        self.events.clone()
    }

    pub async fn shutdown(mut self) {
        let _ = self.ws.close(None).await;
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

pub fn base64_decode(s: &str) -> Vec<u8> {
    const T: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in s.chars() {
        if c == '=' || c == '\n' || c == '\r' {
            continue;
        }
        if let Some(v) = T.chars().position(|t| t == c) as Option<usize> {
            acc = (acc << 6) | v as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((acc >> bits) & 0xFF) as u8);
            }
        }
    }
    out
}

pub fn base64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

async fn wait_load(session: &mut CdpSession) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        let state = session
            .evaluate("document.readyState")
            .await
            .unwrap_or_default();
        if state == "complete" {
            tokio::time::sleep(Duration::from_millis(300)).await;
            return Ok(());
        }
        if Instant::now() > deadline {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[derive(Debug, Clone)]
pub struct AxNode {
    pub node_id: i64,
    pub backend_dom_node_id: i64,
    pub role: String,
    pub name: String,
    pub value: String,
    pub ignored: bool,
    pub focused: bool,
    pub bounds: Option<(f64, f64, f64, f64)>,
}

pub async fn full_ax_tree(session: &mut CdpSession) -> Result<Vec<AxNode>> {
    let r = session
        .send("Accessibility.getFullAXTree", json!({"depth": 60}))
        .await?;
    let nodes = r
        .get("nodes")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::new();
    for n in nodes.iter().take(AX_TREE_MAX_NODES) {
        let Some(node_id) = n
            .get("nodeId")
            .and_then(|x| x.as_str())
            .and_then(|s| s.parse::<i64>().ok())
        else {
            continue;
        };
        let role = n
            .pointer("/role/value")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let name = n
            .pointer("/name/value")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let value = n
            .pointer("/value/value")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let ignored = n.get("ignored").and_then(|x| x.as_bool()).unwrap_or(false);
        let focused = n
            .get("properties")
            .and_then(|x| x.as_array())
            .map(|ps| {
                ps.iter().any(|p| {
                    p.get("name").and_then(|x| x.as_str()) == Some("focused")
                        && p.get("value").and_then(|x| x.as_str()) == Some("true")
                })
            })
            .unwrap_or(false);
        let bounds = n.get("location").and_then(|l| {
            Some((
                l.get("x").and_then(|x| x.as_f64())?,
                l.get("y").and_then(|x| x.as_f64())?,
                l.get("width").and_then(|x| x.as_f64()).unwrap_or(0.0),
                l.get("height").and_then(|x| x.as_f64()).unwrap_or(0.0),
            ))
        });
        let backend_dom_node_id = n
            .get("backendDOMNodeId")
            .and_then(|x| x.as_str())
            .and_then(|s| s.parse::<i64>().ok())
            .or_else(|| n.get("backendDOMNodeId").and_then(|x| x.as_i64()))
            .unwrap_or(0);
        out.push(AxNode {
            node_id,
            backend_dom_node_id,
            role,
            name,
            value,
            ignored,
            focused,
            bounds,
        });
    }
    Ok(out)
}

async fn bounds_via_dom(
    session: &mut CdpSession,
    node: &AxNode,
) -> Result<(f64, f64, f64, f64)> {
    if node.backend_dom_node_id == 0 {
        return Err(anyhow!("element has no DOM backing"));
    }
    let r = session
        .send(
            "DOM.getBoxModel",
            json!({"backendNodeId": node.backend_dom_node_id}),
        )
        .await?;
    let quad: Vec<f64> = r
        .pointer("/model/content")
        .and_then(|q| q.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_f64()).collect())
        .unwrap_or_default();
    if quad.len() < 8 {
        return Err(anyhow!("no box model for element"));
    }
    let xs = [quad[0], quad[2], quad[4], quad[6]];
    let ys = [quad[1], quad[3], quad[5], quad[7]];
    let (minx, maxx) = (xs.iter().cloned().fold(f64::MAX, f64::min), xs.iter().cloned().fold(f64::MIN, f64::max));
    let (miny, maxy) = (ys.iter().cloned().fold(f64::MAX, f64::min), ys.iter().cloned().fold(f64::MIN, f64::max));
    Ok((minx, miny, maxx - minx, maxy - miny))
}

pub async fn click_node(session: &mut CdpSession, node: &AxNode) -> Result<()> {
    let bounds = match node.bounds {
        Some(b) if b.2 > 0.0 && b.3 > 0.0 => Some(b),
        _ => bounds_via_dom(session, node).await.ok(),
    };
    let Some((x, y, w, h)) = bounds else {
        return Err(anyhow!(
            "element has no on-screen bounds; take a fresh snapshot"
        ));
    };
    if w <= 0.0 || h <= 0.0 {
        return Err(anyhow!("element has zero size; take a fresh snapshot"));
    }
    let cx = x + w / 2.0;
    let cy = y + h / 2.0;
    session
        .send(
            "Input.dispatchMouseEvent",
            json!({"type":"mousePressed","x":cx,"y":cy,"button":"left","clickCount":1}),
        )
        .await?;
    session
        .send(
            "Input.dispatchMouseEvent",
            json!({"type":"mouseReleased","x":cx,"y":cy,"button":"left","clickCount":1}),
        )
        .await?;
    tokio::time::sleep(Duration::from_millis(250)).await;
    wait_load(session).await
}

pub async fn type_text(
    session: &mut CdpSession,
    node: &AxNode,
    text: &str,
    submit: bool,
) -> Result<()> {
    click_node(session, node).await?;
    for ch in text.chars() {
        if ch == '\n' {
            continue;
        }
        session
            .send(
                "Input.dispatchKeyEvent",
                json!({"type":"keyDown","text":ch.to_string()}),
            )
            .await?;
        session
            .send(
                "Input.dispatchKeyEvent",
                json!({"type":"keyUp","text":ch.to_string()}),
            )
            .await?;
    }
    if submit {
        session
            .send(
                "Input.dispatchKeyEvent",
                json!({"type":"keyDown","key":"Enter","code":"Enter","windowsVirtualKeyCode":13,"text":"\r"}),
            )
            .await?;
        session
            .send(
                "Input.dispatchKeyEvent",
                json!({"type":"keyUp","key":"Enter","code":"Enter","windowsVirtualKeyCode":13}),
            )
            .await?;
        wait_load(session).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_endpoint_parses_socks_and_http_variants() {
        assert_eq!(
            proxy_endpoint("socks5h://127.0.0.1:9050").unwrap(),
            ("socks5".into(), "127.0.0.1".into(), 9050)
        );
        assert_eq!(
            proxy_endpoint("http://45.114.142.178:443").unwrap(),
            ("http".into(), "45.114.142.178".into(), 443)
        );
        assert_eq!(
            proxy_endpoint("127.0.0.1:9150").unwrap(),
            ("socks5".into(), "127.0.0.1".into(), 9150)
        );
        assert_eq!(tor_socks_endpoint("socks5h://127.0.0.1:9050").unwrap(), ("127.0.0.1".into(), 9050));
    }
}
