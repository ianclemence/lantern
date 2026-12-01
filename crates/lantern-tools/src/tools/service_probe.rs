//! Native service probes for the ports an assessment finds most often but
//! cannot identify with a banner alone.
//!
//! Every probe here is unauthenticated and read-only: it captures what the
//! service says before credentials, never submits a password, never reads an
//! object list beyond the minimum that proves anonymous access, and writes the
//! exact transcript to the traffic table with a `traffic_id`.

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_BYTES: usize = 16 * 1024;

fn printable(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\r' {
                '.'
            } else {
                c
            }
        })
        .collect()
}

async fn read_some(stream: &mut TcpStream, timeout: Duration, max: usize) -> Vec<u8> {
    let mut buf = vec![0u8; max.min(MAX_BYTES)];
    let n = tokio::time::timeout(timeout, stream.read(&mut buf))
        .await
        .map(|r| r.unwrap_or(0))
        .unwrap_or(0);
    buf.truncate(n);
    buf
}

async fn read_exact_timeout(
    stream: &mut TcpStream,
    timeout: Duration,
    len: usize,
) -> anyhow::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    tokio::time::timeout(timeout, stream.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("timed out reading {len} bytes"))??;
    Ok(buf)
}

fn tls_connector() -> anyhow::Result<native_tls::TlsConnector> {
    native_tls::TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .build()
        .map_err(|e| anyhow::anyhow!("building tls connector: {e}"))
}

// --- MySQL -----------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MysqlGreeting {
    pub protocol: u8,
    pub version: String,
    pub connection_id: u32,
    pub auth_plugin: Option<String>,
    pub tls_capable: bool,
}

/// Parse the server greeting (payload after the 4-byte MySQL packet header).
pub fn parse_mysql_greeting(payload: &[u8]) -> Option<MysqlGreeting> {
    if payload.len() < 5 || payload[0] != 10 {
        return None;
    }
    let rest = &payload[1..];
    let nul = rest.iter().position(|b| *b == 0)?;
    let version = String::from_utf8_lossy(&rest[..nul]).to_string();
    let mut i = nul + 1;
    if i + 4 > rest.len() {
        return None;
    }
    let connection_id = u32::from_le_bytes([rest[i], rest[i + 1], rest[i + 2], rest[i + 3]]);
    i += 4;
    // auth-plugin-data-part-1 (8) + filler (1)
    if i + 9 > rest.len() {
        return Some(MysqlGreeting {
            protocol: 10,
            version,
            connection_id,
            auth_plugin: None,
            tls_capable: false,
        });
    }
    i += 9;
    if i + 2 > rest.len() {
        return None;
    }
    let caps_low = u16::from_le_bytes([rest[i], rest[i + 1]]);
    i += 2;
    if i >= rest.len() {
        return Some(MysqlGreeting {
            protocol: 10,
            version,
            connection_id,
            auth_plugin: None,
            tls_capable: caps_low & 0x0800 != 0,
        });
    }
    i += 1; // charset
    if i + 2 > rest.len() {
        return None;
    }
    i += 2; // status
    if i + 2 > rest.len() {
        return None;
    }
    let caps_high = u16::from_le_bytes([rest[i], rest[i + 1]]);
    i += 2;
    let caps = u32::from(caps_low) | (u32::from(caps_high) << 16);
    let plugin_auth = caps & 0x0008_0000 != 0;
    let tls_capable = caps & 0x0000_0800 != 0;
    let auth_plugin = if plugin_auth && i < rest.len() {
        // Skip auth-plugin-data length, reserved bytes, and part 2.
        let auth_len = rest[i] as usize;
        i += 1;
        i = i.saturating_add(10);
        let part2_len = auth_len.saturating_sub(8).max(13);
        i = i.saturating_add(part2_len);
        if i < rest.len() {
            let tail = &rest[i..];
            let end = tail.iter().position(|b| *b == 0).unwrap_or(tail.len());
            let name = String::from_utf8_lossy(&tail[..end]).to_string();
            if name.is_empty() {
                None
            } else {
                Some(name)
            }
        } else {
            None
        }
    } else {
        None
    };
    Some(MysqlGreeting {
        protocol: 10,
        version,
        connection_id,
        auth_plugin,
        tls_capable,
    })
}

pub struct MysqlProbe;

impl Tool for MysqlProbe {
    fn name(&self) -> &'static str {
        "mysql_probe"
    }

    fn description(&self) -> &'static str {
        "Read an in-scope MySQL greeting without credentials: server version, \
         connection id, auth plugin (native/caching_sha2), and TLS capability. \
         Captures the raw packet as traffic."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "port": {"type": "integer", "description": "default 3306"},
                "timeout_ms": {"type": "integer", "description": "default 6000"}
            },
            "required": ["host"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let host = super::str_field(&input, "host")?;
            ctx.check_scope(&host)?;
            ctx.note_network_op()?;
            let port = super::opt_u64(&input, "port", 3306).min(65_535) as u16;
            let timeout = Duration::from_millis(
                super::opt_u64(&input, "timeout_ms", 6_000).clamp(500, 30_000),
            );
            if let Ok(ips) = crate::tools::dns::resolve_addresses(&host).await {
                ctx.note_resolved(&host, &ips);
            }
            let mut stream =
                tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
                    .await
                    .map_err(|_| anyhow::anyhow!("connect to {host}:{port} timed out"))?
                    .map_err(|e| anyhow::anyhow!("connect to {host}:{port}: {e}"))?;
            let header = read_exact_timeout(&mut stream, timeout, 4).await?;
            let len =
                (header[0] as usize) | ((header[1] as usize) << 8) | ((header[2] as usize) << 16);
            if len == 0 || len > MAX_BYTES {
                anyhow::bail!("invalid MySQL greeting length {len}");
            }
            let payload = read_exact_timeout(&mut stream, timeout, len).await?;
            let greeting = parse_mysql_greeting(&payload);
            let summary = match &greeting {
                Some(g) => format!(
                    "MySQL {host}:{port} version={} auth_plugin={} tls_capable={}",
                    g.version,
                    g.auth_plugin.clone().unwrap_or_else(|| "unknown".into()),
                    g.tls_capable
                ),
                None => format!("MySQL {host}:{port} sent a non-standard greeting"),
            };
            let traffic_id = ctx
                .capture_protocol(
                    "mysql_probe",
                    &format!("mysql://{host}:{port}"),
                    "read server greeting",
                    &format!("{}\n{}", hex::encode(&header), printable(&payload)),
                )
                .ok()
                .flatten();
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "host": host,
                    "port": port,
                    "reachable": true,
                    "greeting": greeting,
                    "raw_hex": hex::encode(&payload),
                    "traffic_id": traffic_id,
                }),
            ))
        })
    }
}

// --- Redis -----------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisAuth {
    pub response: String,
    pub unauthenticated: bool,
}

pub fn parse_redis_ping(response: &str) -> RedisAuth {
    let first = response.lines().next().unwrap_or("").trim().to_string();
    let unauthenticated = first == "+PONG" || first == "+OK";
    RedisAuth {
        response: first,
        unauthenticated,
    }
}

pub struct RedisProbe;

impl Tool for RedisProbe {
    fn name(&self) -> &'static str {
        "redis_probe"
    }

    fn description(&self) -> &'static str {
        "Send one Redis PING. +PONG proves unauthenticated access; -NOAUTH/-WRONGPASS \
         proves authentication is required. Never runs a data command."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "port": {"type": "integer", "description": "default 6379"},
                "timeout_ms": {"type": "integer", "description": "default 5000"}
            },
            "required": ["host"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let host = super::str_field(&input, "host")?;
            ctx.check_scope(&host)?;
            ctx.note_network_op()?;
            let port = super::opt_u64(&input, "port", 6379).min(65_535) as u16;
            let timeout = Duration::from_millis(
                super::opt_u64(&input, "timeout_ms", 5_000).clamp(500, 30_000),
            );
            if let Ok(ips) = crate::tools::dns::resolve_addresses(&host).await {
                ctx.note_resolved(&host, &ips);
            }
            let mut stream =
                tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
                    .await
                    .map_err(|_| anyhow::anyhow!("connect to {host}:{port} timed out"))?
                    .map_err(|e| anyhow::anyhow!("connect to {host}:{port}: {e}"))?;
            stream.write_all(b"PING\r\n").await?;
            let raw = read_some(&mut stream, timeout, 4096).await;
            let text = printable(&raw);
            let auth = parse_redis_ping(&text);
            let summary = if auth.unauthenticated {
                format!(
                    "Redis {host}:{port} UNAUTHENTICATED ({}); no data command sent",
                    auth.response
                )
            } else {
                format!("Redis {host}:{port} protected ({})", auth.response)
            };
            let traffic_id = ctx
                .capture_protocol(
                    "redis_probe",
                    &format!("redis://{host}:{port}"),
                    "PING\r\n",
                    &text,
                )
                .ok()
                .flatten();
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "host": host,
                    "port": port,
                    "reachable": true,
                    "response": auth.response,
                    "unauthenticated": auth.unauthenticated,
                    "traffic_id": traffic_id,
                }),
            ))
        })
    }
}

// --- SSH -------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshBanner {
    pub protocol: String,
    pub software: String,
}

pub fn parse_ssh_banner(line: &str) -> Option<SshBanner> {
    let line = line.trim_end_matches(['\r', '\n']);
    let rest = line.strip_prefix("SSH-")?;
    let mut parts = rest.splitn(2, '-');
    let version = parts.next()?;
    if version.is_empty() {
        return None;
    }
    let software = parts.next().unwrap_or("").trim().to_string();
    Some(SshBanner {
        protocol: format!("SSH-{version}"),
        software,
    })
}

pub struct SshProbe;

impl Tool for SshProbe {
    fn name(&self) -> &'static str {
        "ssh_probe"
    }

    fn description(&self) -> &'static str {
        "Read the SSH identification banner without authenticating: protocol \
         version and server software. Captures the transcript."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "port": {"type": "integer", "description": "default 22"},
                "timeout_ms": {"type": "integer", "description": "default 5000"}
            },
            "required": ["host"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let host = super::str_field(&input, "host")?;
            ctx.check_scope(&host)?;
            ctx.note_network_op()?;
            let port = super::opt_u64(&input, "port", 22).min(65_535) as u16;
            let timeout = Duration::from_millis(
                super::opt_u64(&input, "timeout_ms", 5_000).clamp(500, 30_000),
            );
            if let Ok(ips) = crate::tools::dns::resolve_addresses(&host).await {
                ctx.note_resolved(&host, &ips);
            }
            let mut stream =
                tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
                    .await
                    .map_err(|_| anyhow::anyhow!("connect to {host}:{port} timed out"))?
                    .map_err(|e| anyhow::anyhow!("connect to {host}:{port}: {e}"))?;
            let raw = read_some(&mut stream, timeout, 512).await;
            let text = printable(&raw);
            let line = text.lines().next().unwrap_or("");
            let banner = parse_ssh_banner(line);
            let summary = match &banner {
                Some(b) => format!(
                    "SSH {host}:{port} protocol={} software={}",
                    b.protocol, b.software
                ),
                None => format!("SSH {host}:{port} sent no identifiable banner"),
            };
            let traffic_id = ctx
                .capture_protocol("ssh_probe", &format!("ssh://{host}:{port}"), "", &text)
                .ok()
                .flatten();
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "host": host,
                    "port": port,
                    "reachable": true,
                    "banner": banner,
                    "traffic_id": traffic_id,
                }),
            ))
        })
    }
}

// --- Docker ----------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpReply {
    pub status: u16,
    pub headers: Vec<String>,
    pub body: String,
}

/// Parse a minimal HTTP/1.x reply (status line, headers, body).
pub fn parse_http_reply(raw: &[u8]) -> Option<HttpReply> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.lines();
    let status_line = lines.next()?;
    let mut parts = status_line.split_whitespace();
    if !parts.next()?.starts_with("HTTP/") {
        return None;
    }
    let status: u16 = parts.next()?.parse().ok()?;
    let mut headers = Vec::new();
    let mut body = String::new();
    let mut in_body = false;
    for line in lines {
        if in_body {
            body.push_str(line);
            body.push('\n');
        } else if line.is_empty() {
            in_body = true;
        } else {
            headers.push(line.to_string());
        }
    }
    Some(HttpReply {
        status,
        headers,
        body,
    })
}

async fn tcp_http(
    host: &str,
    port: u16,
    tls: bool,
    path: &str,
    timeout: Duration,
) -> anyhow::Result<(String, String)> {
    let stream = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| anyhow::anyhow!("connect to {host}:{port} timed out"))?
        .map_err(|e| anyhow::anyhow!("connect to {host}:{port}: {e}"))?;
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: lantern\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    if tls {
        let mut s = tokio_native_tls::TlsConnector::from(tls_connector()?)
            .connect(host, stream)
            .await?;
        s.write_all(request.as_bytes()).await?;
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(timeout, s.read_to_end(&mut buf)).await;
        Ok((request, printable(&buf)))
    } else {
        let mut s = stream;
        s.write_all(request.as_bytes()).await?;
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(timeout, s.read_to_end(&mut buf)).await;
        Ok((request, printable(&buf)))
    }
}

pub struct DockerProbe;

impl Tool for DockerProbe {
    fn name(&self) -> &'static str {
        "docker_probe"
    }

    fn description(&self) -> &'static str {
        "Query the Docker Engine API /version (HTTP 2375 or TLS 2376) without \
         authentication. A 200 proves anonymous API access; no container or \
         image action is performed."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "port": {"type": "integer", "description": "default 2375"},
                "tls": {"type": "boolean", "description": "default false; set true for 2376"},
                "timeout_ms": {"type": "integer", "description": "default 6000"}
            },
            "required": ["host"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let host = super::str_field(&input, "host")?;
            ctx.check_scope(&host)?;
            ctx.note_network_op()?;
            let port = super::opt_u64(&input, "port", 2375).min(65_535) as u16;
            let tls = input.get("tls").and_then(|v| v.as_bool()).unwrap_or(false);
            let timeout = Duration::from_millis(
                super::opt_u64(&input, "timeout_ms", 6_000).clamp(500, 30_000),
            );
            if let Ok(ips) = crate::tools::dns::resolve_addresses(&host).await {
                ctx.note_resolved(&host, &ips);
            }
            let (request, response) = tcp_http(&host, port, tls, "/version", timeout).await?;
            let reply = parse_http_reply(response.as_bytes());
            let anonymous = reply.as_ref().map(|r| r.status == 200).unwrap_or(false);
            let summary = match &reply {
                Some(r) if anonymous => format!(
                    "Docker API {host}:{port} UNAUTHENTICATED: /version -> 200 ({})",
                    r.body.lines().next().unwrap_or("")
                ),
                Some(r) => format!("Docker API {host}:{port} /version -> {}", r.status),
                None => format!("Docker API {host}:{port} did not answer HTTP"),
            };
            let traffic_id = ctx
                .capture_protocol(
                    "docker_probe",
                    &format!("docker://{host}:{port}"),
                    &request,
                    &response,
                )
                .ok()
                .flatten();
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "host": host,
                    "port": port,
                    "tls": tls,
                    "anonymous_access": anonymous,
                    "status": reply.as_ref().map(|r| r.status),
                    "body_head": reply.as_ref().map(|r| r.body.lines().take(4).collect::<Vec<_>>().join("\n")),
                    "traffic_id": traffic_id,
                }),
            ))
        })
    }
}

pub struct KubeletProbe;

impl Tool for KubeletProbe {
    fn name(&self) -> &'static str {
        "kubelet_probe"
    }

    fn description(&self) -> &'static str {
        "Query an in-scope Kubelet /pods over TLS without credentials. Reports \
         status and whether the response is a pod list; does not export pod data."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "port": {"type": "integer", "description": "default 10250"},
                "timeout_ms": {"type": "integer", "description": "default 6000"}
            },
            "required": ["host"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let host = super::str_field(&input, "host")?;
            ctx.check_scope(&host)?;
            ctx.note_network_op()?;
            let port = super::opt_u64(&input, "port", 10250).min(65_535) as u16;
            let timeout = Duration::from_millis(
                super::opt_u64(&input, "timeout_ms", 6_000).clamp(500, 30_000),
            );
            if let Ok(ips) = crate::tools::dns::resolve_addresses(&host).await {
                ctx.note_resolved(&host, &ips);
            }
            let (request, response) = tcp_http(&host, port, true, "/pods", timeout).await?;
            let reply = parse_http_reply(response.as_bytes());
            let pod_list = reply
                .as_ref()
                .map(|r| r.status == 200 && r.body.contains("\"items\""))
                .unwrap_or(false);
            let summary = match &reply {
                Some(r) if pod_list => format!(
                    "Kubelet {host}:{port} UNAUTHENTICATED: /pods -> 200 with items (pod data NOT exported)"
                ),
                Some(r) => format!("Kubelet {host}:{port} /pods -> {}", r.status),
                None => format!("Kubelet {host}:{port} did not answer HTTP"),
            };
            let traffic_id = ctx
                .capture_protocol(
                    "kubelet_probe",
                    &format!("kubelet://{host}:{port}"),
                    &request,
                    &response,
                )
                .ok()
                .flatten();
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "host": host,
                    "port": port,
                    "anonymous_pod_list": pod_list,
                    "status": reply.as_ref().map(|r| r.status),
                    "traffic_id": traffic_id,
                }),
            ))
        })
    }
}

// --- LDAP ------------------------------------------------------------------

/// Minimal LDAPv3 anonymous simple bind.
pub fn ldap_bind_request() -> Vec<u8> {
    vec![
        0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00,
    ]
}

/// Extract the resultCode from a BindResponse (`APPLICATION 1`, tag 0x61).
pub fn parse_ldap_bind_result(raw: &[u8]) -> Option<u8> {
    let start = raw.iter().position(|b| *b == 0x61)?;
    let slice = &raw[start..];
    let enum_pos = slice.windows(2).position(|w| w == [0x0a, 0x01])?;
    slice.get(enum_pos + 2).copied()
}

pub fn ldap_result_name(code: u8) -> &'static str {
    match code {
        0 => "success (anonymous bind accepted)",
        48 => "inappropriateAuthentication",
        49 => "invalidCredentials",
        50 => "insufficientAccessRights",
        51 => "busy",
        52 => "unavailable",
        53 => "unwillingToPerform",
        1 => "operationsError",
        2 => "protocolError",
        _ => "other",
    }
}

pub struct LdapProbe;

impl Tool for LdapProbe {
    fn name(&self) -> &'static str {
        "ldap_probe"
    }

    fn description(&self) -> &'static str {
        "Send one LDAPv3 anonymous simple bind and report the result code. \
         Success proves anonymous bind; no directory search or data read."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "port": {"type": "integer", "description": "default 389"},
                "timeout_ms": {"type": "integer", "description": "default 6000"}
            },
            "required": ["host"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let host = super::str_field(&input, "host")?;
            ctx.check_scope(&host)?;
            ctx.note_network_op()?;
            let port = super::opt_u64(&input, "port", 389).min(65_535) as u16;
            let timeout = Duration::from_millis(
                super::opt_u64(&input, "timeout_ms", 6_000).clamp(500, 30_000),
            );
            if let Ok(ips) = crate::tools::dns::resolve_addresses(&host).await {
                ctx.note_resolved(&host, &ips);
            }
            let mut stream =
                tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
                    .await
                    .map_err(|_| anyhow::anyhow!("connect to {host}:{port} timed out"))?
                    .map_err(|e| anyhow::anyhow!("connect to {host}:{port}: {e}"))?;
            let request = ldap_bind_request();
            stream.write_all(&request).await?;
            let raw = read_some(&mut stream, timeout, 4096).await;
            let code = parse_ldap_bind_result(&raw);
            let summary = match code {
                Some(c) => format!(
                    "LDAP {host}:{port} anonymous bind -> {} ({c})",
                    ldap_result_name(c)
                ),
                None => format!("LDAP {host}:{port} sent no parseable BindResponse"),
            };
            let traffic_id = ctx
                .capture_protocol(
                    "ldap_probe",
                    &format!("ldap://{host}:{port}"),
                    &hex::encode(&request),
                    &hex::encode(&raw),
                )
                .ok()
                .flatten();
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "host": host,
                    "port": port,
                    "result_code": code,
                    "result": code.map(ldap_result_name),
                    "traffic_id": traffic_id,
                }),
            ))
        })
    }
}

// --- RDP -------------------------------------------------------------------

/// X.224 Connection Request with an RDP Negotiation Request for TLS/CredSSP/RDP.
pub fn rdp_negotiation_request() -> Vec<u8> {
    vec![
        0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00,
        0x03, 0x00, 0x00, 0x00,
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpNegotiation {
    pub response_type: u8,
    pub selected_protocol: u32,
}

pub fn parse_rdp_negotiation(raw: &[u8]) -> Option<RdpNegotiation> {
    if raw.len() < 19 || raw[0] != 0x03 || raw[1] != 0x00 {
        return None;
    }
    let total = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    if total > raw.len() || total < 19 {
        return None;
    }
    // TPKT(4) + X.224(7) = 11; RDP_NEG_RSP starts there.
    let neg = &raw[11..total];
    if neg.len() < 8 {
        return None;
    }
    let response_type = neg[0];
    let selected_protocol = u32::from_le_bytes([neg[4], neg[5], neg[6], neg[7]]);
    Some(RdpNegotiation {
        response_type,
        selected_protocol,
    })
}

pub fn rdp_protocol_name(p: u32) -> &'static str {
    match p {
        0 => "RDP (standard security)",
        1 => "TLS",
        2 => "CredSSP/NLA",
        4 => "RDSTLS",
        8 => "CredSSP with early user auth",
        _ => "unknown",
    }
}

pub struct RdpProbe;

impl Tool for RdpProbe {
    fn name(&self) -> &'static str {
        "rdp_probe"
    }

    fn description(&self) -> &'static str {
        "Send one RDP X.224 negotiation request and report the selected security \
         protocol. No authentication or session is attempted."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "port": {"type": "integer", "description": "default 3389"},
                "timeout_ms": {"type": "integer", "description": "default 6000"}
            },
            "required": ["host"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let host = super::str_field(&input, "host")?;
            ctx.check_scope(&host)?;
            ctx.note_network_op()?;
            let port = super::opt_u64(&input, "port", 3389).min(65_535) as u16;
            let timeout = Duration::from_millis(
                super::opt_u64(&input, "timeout_ms", 6_000).clamp(500, 30_000),
            );
            if let Ok(ips) = crate::tools::dns::resolve_addresses(&host).await {
                ctx.note_resolved(&host, &ips);
            }
            let mut stream =
                tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
                    .await
                    .map_err(|_| anyhow::anyhow!("connect to {host}:{port} timed out"))?
                    .map_err(|e| anyhow::anyhow!("connect to {host}:{port}: {e}"))?;
            let request = rdp_negotiation_request();
            stream.write_all(&request).await?;
            let raw = read_some(&mut stream, timeout, 4096).await;
            let neg = parse_rdp_negotiation(&raw);
            let summary = match &neg {
                Some(n) => format!(
                    "RDP {host}:{port} negotiation type={} protocol={}",
                    n.response_type,
                    rdp_protocol_name(n.selected_protocol)
                ),
                None => format!("RDP {host}:{port} sent no negotiation response"),
            };
            let traffic_id = ctx
                .capture_protocol(
                    "rdp_probe",
                    &format!("rdp://{host}:{port}"),
                    &hex::encode(&request),
                    &hex::encode(&raw),
                )
                .ok()
                .flatten();
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "host": host,
                    "port": port,
                    "negotiation": neg,
                    "traffic_id": traffic_id,
                }),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn mysql_greeting(plugin: &str, tls: bool) -> Vec<u8> {
        let mut p = vec![10u8];
        p.extend_from_slice(b"8.0.36\0");
        p.extend_from_slice(&7u32.to_le_bytes());
        p.extend_from_slice(b"12345678");
        p.push(0);
        let caps: u32 = 0x0008_0000 | if tls { 0x0000_0800 } else { 0 };
        p.extend_from_slice(&(caps as u16).to_le_bytes());
        p.push(33);
        p.extend_from_slice(&2u16.to_le_bytes());
        p.extend_from_slice(&((caps >> 16) as u16).to_le_bytes());
        p.push(21);
        p.extend_from_slice(&[0u8; 10]);
        p.extend_from_slice(b"123456789012");
        p.push(0);
        p.extend_from_slice(plugin.as_bytes());
        p.push(0);
        p
    }

    #[test]
    fn parses_mysql_greeting_and_plugin() {
        let g = parse_mysql_greeting(&mysql_greeting("caching_sha2_password", true)).unwrap();
        assert_eq!(g.version, "8.0.36");
        assert_eq!(g.connection_id, 7);
        assert_eq!(g.auth_plugin.as_deref(), Some("caching_sha2_password"));
        assert!(g.tls_capable);
    }

    #[test]
    fn redis_ping_distinguishes_auth() {
        assert!(parse_redis_ping("+PONG\r\n").unauthenticated);
        assert!(!parse_redis_ping("-NOAUTH Authentication required.").unauthenticated);
        assert!(!parse_redis_ping("-WRONGPASS invalid").unauthenticated);
    }

    #[test]
    fn parses_ssh_banner() {
        let b = parse_ssh_banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n").unwrap();
        assert_eq!(b.protocol, "SSH-2.0");
        assert!(b.software.contains("OpenSSH"));
        assert!(parse_ssh_banner("HTTP/1.1 200 OK").is_none());
    }

    #[test]
    fn parses_http_reply() {
        let r = parse_http_reply(
            b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ApiVersion\":\"1.45\"}",
        )
        .unwrap();
        assert_eq!(r.status, 200);
        assert!(r.body.contains("ApiVersion"));
        assert!(parse_http_reply(b"garbage").is_none());
    }

    #[test]
    fn ldap_bind_is_well_formed_and_result_parses() {
        let req = ldap_bind_request();
        assert_eq!(req[0], 0x30);
        // BindResponse with resultCode 0, matchedDN, diagnosticMessage.
        let resp = [
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
        ];
        assert_eq!(parse_ldap_bind_result(&resp), Some(0));
        let bad = [
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x31, 0x04, 0x00, 0x04, 0x00,
        ];
        assert_eq!(parse_ldap_bind_result(&bad), Some(49));
    }

    #[test]
    fn rdp_request_and_response_parse() {
        let req = rdp_negotiation_request();
        assert_eq!(&req[..4], &[0x03, 0x00, 0x00, 0x13]);
        let mut resp = vec![
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08,
            0x00, 0x02, 0x00, 0x00, 0x00,
        ];
        resp[2] = 0;
        resp[3] = 19;
        let n = parse_rdp_negotiation(&resp).unwrap();
        assert_eq!(n.response_type, 0x02);
        assert_eq!(n.selected_protocol, 2);
        assert!(rdp_protocol_name(2).contains("CredSSP"));
    }

    proptest! {
        #[test]
        fn mysql_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = parse_mysql_greeting(&bytes);
        }
        #[test]
        fn http_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = parse_http_reply(&bytes);
        }
        #[test]
        fn ssh_parser_never_panics(text in "\\PC{0,200}") {
            let _ = parse_ssh_banner(&text);
        }
        #[test]
        fn ldap_and_rdp_parsers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = parse_ldap_bind_result(&bytes);
            let _ = parse_rdp_negotiation(&bytes);
        }
    }

    async fn serve_bytes(response: Vec<u8>) -> String {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.write_all(&response).await;
            }
        });
        format!("127.0.0.1:{}", addr.port())
    }

    async fn serve_http(response: &'static str) -> (String, u16) {
        let addr = serve_bytes(response.as_bytes().to_vec()).await;
        let (host, port) = addr.split_once(':').unwrap();
        (host.to_string(), port.parse().unwrap())
    }

    #[tokio::test]
    async fn redis_probe_reports_anonymous_ping() {
        let (host, port) = serve_http("+PONG\r\n").await;
        let out = RedisProbe
            .execute(
                json!({"host": host, "port": port}),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["unauthenticated"], true, "{}", out.summary);
        assert_eq!(out.data["response"], "+PONG");
        assert!(out.data["traffic_id"].as_i64().is_some());
    }

    #[tokio::test]
    async fn ssh_probe_reports_the_banner() {
        let (host, port) = serve_http("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n").await;
        let out = SshProbe
            .execute(
                json!({"host": host, "port": port}),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["banner"]["protocol"], "SSH-2.0");
        assert!(out.data["banner"]["software"]
            .as_str()
            .unwrap()
            .contains("OpenSSH"));
    }

    #[tokio::test]
    async fn mysql_probe_reads_a_greeting_packet() {
        let payload = mysql_greeting("caching_sha2_password", true);
        let mut packet = Vec::new();
        let len = payload.len() as u32;
        packet.push((len & 0xff) as u8);
        packet.push(((len >> 8) & 0xff) as u8);
        packet.push(((len >> 16) & 0xff) as u8);
        packet.push(0);
        packet.extend_from_slice(&payload);
        let addr = serve_bytes(packet).await;
        let (host, port) = addr.split_once(':').unwrap();
        let out = MysqlProbe
            .execute(
                json!({"host": host, "port": port.parse::<u16>().unwrap()}),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["greeting"]["version"], "8.0.36");
        assert_eq!(out.data["greeting"]["auth_plugin"], "caching_sha2_password");
    }

    #[tokio::test]
    async fn ldap_probe_reads_the_bind_result() {
        let response = vec![
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
        ];
        let addr = serve_bytes(response).await;
        let (host, port) = addr.split_once(':').unwrap();
        let out = LdapProbe
            .execute(
                json!({"host": host, "port": port.parse::<u16>().unwrap()}),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["result_code"], 0);
        assert!(out.data["result"].as_str().unwrap().contains("anonymous"));
    }

    #[tokio::test]
    async fn docker_probe_detects_anonymous_version() {
        let body = r#"{"ApiVersion":"1.45","Version":"26.1.0"}"#;
        let response = format!(
            "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let addr = serve_bytes(response.into_bytes()).await;
        let (host, port) = addr.split_once(':').unwrap();
        let out = DockerProbe
            .execute(
                json!({"host": host, "port": port.parse::<u16>().unwrap()}),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["anonymous_access"], true, "{}", out.summary);
        assert_eq!(out.data["status"], 200);
    }

    #[tokio::test]
    async fn rdp_probe_parses_negotiation() {
        let response = vec![
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08,
            0x00, 0x02, 0x00, 0x00, 0x00,
        ];
        let addr = serve_bytes(response).await;
        let (host, port) = addr.split_once(':').unwrap();
        let out = RdpProbe
            .execute(
                json!({"host": host, "port": port.parse::<u16>().unwrap()}),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(out.data["negotiation"]["selected_protocol"], 2);
    }
}
