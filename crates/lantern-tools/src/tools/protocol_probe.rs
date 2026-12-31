

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::json;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_TRANSCRIPT: usize = 4_096;

fn bound(bytes: &[u8], max: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let text: String = text
        .chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\r' {
                '.'
            } else {
                c
            }
        })
        .collect();
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…[{} bytes]", &text[..end], bytes.len())
}

pub fn pg_startup_packet(user: &str, database: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&196_608i32.to_be_bytes()); 
    for (k, v) in [
        ("user", user),
        ("database", database),
        ("client_encoding", "UTF8"),
    ] {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut packet = Vec::with_capacity(body.len() + 4);
    packet.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
    packet.extend_from_slice(&body);
    packet
}

pub fn pg_ssl_request() -> [u8; 8] {
    let mut p = [0u8; 8];
    p[..4].copy_from_slice(&8i32.to_be_bytes());
    p[4..].copy_from_slice(&80_877_103i32.to_be_bytes());
    p
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgAuth {
    
    pub method: String,
    pub mechanisms: Vec<String>,
}

pub fn parse_pg_auth(buf: &[u8]) -> Option<PgAuth> {
    if buf.len() < 9 || buf[0] != b'R' {
        return None;
    }
    let code = i32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
    let payload = &buf[9..];
    let mechanisms = if code == 10 {
        payload
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).to_string())
            .collect()
    } else {
        Vec::new()
    };
    let method = match code {
        0 => "ok",
        3 => "cleartext",
        5 => "md5",
        10 => "sasl",
        7 => "gss",
        9 => "sspi",
        _ => {
            return Some(PgAuth {
                method: format!("unknown({code})"),
                mechanisms,
            })
        }
    };
    Some(PgAuth {
        method: method.to_string(),
        mechanisms,
    })
}

pub fn parse_pg_error(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0] != b'E' {
        return None;
    }
    let mut fields = Vec::new();
    let mut i = 5;
    while i < buf.len() {
        let code = buf[i];
        if code == 0 {
            break;
        }
        i += 1;
        let start = i;
        while i < buf.len() && buf[i] != 0 {
            i += 1;
        }
        let value = String::from_utf8_lossy(&buf[start..i]).to_string();
        i += 1;
        let label = match code {
            b'S' => "severity",
            b'C' => "code",
            b'M' => "message",
            b'D' => "detail",
            b'H' => "hint",
            _ => continue,
        };
        fields.push(format!("{label}={value}"));
    }
    if fields.is_empty() {
        None
    } else {
        Some(fields.join("; "))
    }
}

async fn pg_read_message(stream: &mut TcpStream, timeout: Duration) -> anyhow::Result<Vec<u8>> {
    let mut head = [0u8; 5];
    tokio::time::timeout(timeout, stream.read_exact(&mut head))
        .await
        .map_err(|_| anyhow::anyhow!("timed out reading PostgreSQL message header"))??;
    let len = i32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    if !(4..=1_048_576).contains(&len) {
        anyhow::bail!("invalid PostgreSQL message length {len}");
    }
    let mut msg = Vec::with_capacity(len as usize + 1);
    msg.extend_from_slice(&head);
    let mut body = vec![0u8; len as usize - 4];
    tokio::time::timeout(timeout, stream.read_exact(&mut body))
        .await
        .map_err(|_| anyhow::anyhow!("timed out reading PostgreSQL message body"))??;
    msg.extend_from_slice(&body);
    Ok(msg)
}

fn cert_summary(der: &[u8]) -> serde_json::Value {
    let Ok((_, parsed)) = x509_parser::parse_x509_certificate(der) else {
        return json!({});
    };
    let subject = parsed.subject().to_string();
    let issuer = parsed.issuer().to_string();
    let cn = parsed
        .subject()
        .iter_common_name()
        .next()
        .and_then(|v| v.as_str().ok())
        .map(str::to_string);
    json!({
        "subject": subject,
        "issuer": issuer,
        "cn": cn,
        "self_signed": subject == issuer,
        "not_after": parsed.validity().not_after.timestamp(),
    })
}

pub struct PostgresProbe;

impl Tool for PostgresProbe {
    fn name(&self) -> &'static str {
        "postgres_probe"
    }

    fn description(&self) -> &'static str {
        "Probe an in-scope PostgreSQL port without credentials: negotiate TLS if \
         offered, send a StartupMessage, and capture the authentication method \
         (SCRAM/MD5/cleartext), mechanism list, server error, and TLS certificate. \
         Captures a traffic_id. Never submits a password."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "hostname or IP, must be in scope"},
                "port": {"type": "integer", "description": "default 5432"},
                "user": {"type": "string", "description": "username to announce, default postgres"},
                "database": {"type": "string", "description": "database to announce, default same as user"},
                "tls": {"type": "boolean", "description": "try SSLRequest first, default true"},
                "timeout_ms": {"type": "integer", "description": "default 8000"}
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
            let (host, _resolved) = ctx
                .scoped_target(&super::str_field(&input, "host")?)
                .await?;
            let port = super::opt_u64(&input, "port", 5432).min(65_535) as u16;
            let user = super::opt_str_field(&input, "user").unwrap_or_else(|| "postgres".into());
            let database = super::opt_str_field(&input, "database").unwrap_or_else(|| user.clone());
            let try_tls = input.get("tls").and_then(|v| v.as_bool()).unwrap_or(true);
            let timeout = Duration::from_millis(
                super::opt_u64(&input, "timeout_ms", 8_000).clamp(500, 30_000),
            );

            let addr = format!("{host}:{port}");
            let mut transcript_req = String::new();
            let mut transcript_resp = String::new();

            let mut stream = tokio::time::timeout(timeout, TcpStream::connect(&addr))
                .await
                .map_err(|_| anyhow::anyhow!("connect to {addr} timed out"))?
                .map_err(|e| anyhow::anyhow!("connect to {addr}: {e}"))?;

            let mut tls = false;
            let mut cert = json!({});
            if try_tls {
                let req = pg_ssl_request();
                transcript_req.push_str(&format!("SSLRequest {}", hex::encode(req)));
                stream.write_all(&req).await?;
                let mut answer = [0u8; 1];
                tokio::time::timeout(timeout, stream.read_exact(&mut answer))
                    .await
                    .map_err(|_| anyhow::anyhow!("timed out waiting for SSLRequest reply"))??;
                transcript_resp.push_str(&format!("SSLRequest reply: {}\n", answer[0] as char));
                if answer[0] == b'S' {
                    let connector = native_tls::TlsConnector::builder()
                        .danger_accept_invalid_certs(true)
                        .danger_accept_invalid_hostnames(true)
                        .build()
                        .map_err(|e| anyhow::anyhow!("building tls connector: {e}"))?;
                    let tls_stream = tokio_native_tls::TlsConnector::from(connector)
                        .connect(&host, stream)
                        .await
                        .map_err(|e| anyhow::anyhow!("PostgreSQL TLS handshake failed: {e}"))?;
                    if let Some(peer) = tls_stream.get_ref().peer_certificate().ok().flatten() {
                        if let Ok(der) = peer.to_der() {
                            cert = cert_summary(&der);
                            transcript_resp.push_str(&format!("TLS peer certificate: {cert}\n"));
                        }
                    }
                    tls = true;
                    let mut inner = tls_stream;
                    transcript_req.push_str(&format!(
                        "\nStartupMessage {}",
                        hex::encode(pg_startup_packet(&user, &database))
                    ));
                    inner
                        .write_all(&pg_startup_packet(&user, &database))
                        .await?;
                    let msg = pg_read_message_tls(&mut inner, timeout).await?;
                    transcript_resp.push_str(&format!("{}\n", bound(&msg, MAX_TRANSCRIPT)));
                    return finish(
                        ctx,
                        &host,
                        port,
                        tls,
                        cert,
                        &msg,
                        &transcript_req,
                        &transcript_resp,
                        user,
                        database,
                    );
                }
            }

            let startup = pg_startup_packet(&user, &database);
            transcript_req.push_str(&format!("\nStartupMessage {}", hex::encode(&startup)));
            stream.write_all(&startup).await?;
            let msg = pg_read_message(&mut stream, timeout).await?;
            transcript_resp.push_str(&format!("{}\n", bound(&msg, MAX_TRANSCRIPT)));
            finish(
                ctx,
                &host,
                port,
                tls,
                cert,
                &msg,
                &transcript_req,
                &transcript_resp,
                user,
                database,
            )
        })
    }
}

async fn pg_read_message_tls(
    stream: &mut tokio_native_tls::TlsStream<TcpStream>,
    timeout: Duration,
) -> anyhow::Result<Vec<u8>> {
    let mut head = [0u8; 5];
    tokio::time::timeout(timeout, stream.read_exact(&mut head))
        .await
        .map_err(|_| anyhow::anyhow!("timed out reading PostgreSQL message header"))??;
    let len = i32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    if !(4..=1_048_576).contains(&len) {
        anyhow::bail!("invalid PostgreSQL message length {len}");
    }
    let mut msg = Vec::with_capacity(len as usize + 1);
    msg.extend_from_slice(&head);
    let mut body = vec![0u8; len as usize - 4];
    tokio::time::timeout(timeout, stream.read_exact(&mut body))
        .await
        .map_err(|_| anyhow::anyhow!("timed out reading PostgreSQL message body"))??;
    msg.extend_from_slice(&body);
    Ok(msg)
}

#[allow(clippy::too_many_arguments)]
fn finish(
    ctx: &ToolCtx,
    host: &str,
    port: u16,
    tls: bool,
    cert: serde_json::Value,
    msg: &[u8],
    req: &str,
    resp: &str,
    user: String,
    database: String,
) -> anyhow::Result<ToolOutput> {
    let auth = parse_pg_auth(msg);
    let error = parse_pg_error(msg);
    let (method, mechanisms) = auth
        .as_ref()
        .map(|a| (a.method.clone(), a.mechanisms.clone()))
        .unwrap_or_else(|| ("none".to_string(), Vec::new()));
    let summary = format!(
        "PostgreSQL {host}:{port} reachable, tls={tls}, auth={method}{}{}",
        if mechanisms.is_empty() {
            String::new()
        } else {
            format!(" ({})", mechanisms.join(","))
        },
        error
            .as_ref()
            .map(|e| format!(", error: {e}"))
            .unwrap_or_default()
    );
    let traffic_id = ctx
        .capture_protocol(
            "postgres_probe",
            &format!("postgres://{host}:{port}"),
            req,
            resp,
        )
        .ok()
        .flatten();
    Ok(ToolOutput::ok(
        summary,
        json!({
            "host": host,
            "port": port,
            "reachable": true,
            "tls": tls,
            "certificate": cert,
            "auth_method": method,
            "mechanisms": mechanisms,
            "server_error": error,
            "user_announced": user,
            "database_announced": database,
            "password_submitted": false,
            "traffic_id": traffic_id,
        }),
    ))
}

pub struct SmtpProbe;

impl Tool for SmtpProbe {
    fn name(&self) -> &'static str {
        "smtp_probe"
    }

    fn description(&self) -> &'static str {
        "Probe an in-scope SMTP port: banner, EHLO capabilities, STARTTLS, AUTH \
         mechanisms, and (only when explicitly asked and --offensive is set) one \
         MAIL FROM/RCPT TO relay check. Never sends DATA. Captures a traffic_id."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "hostname or IP, must be in scope"},
                "port": {"type": "integer", "description": "default 25"},
                "helo": {"type": "string", "description": "EHLO name, default lantern.invalid"},
                "relay": {"type": "boolean", "description": "one MAIL FROM/RCPT TO check; requires --offensive, never sends DATA"},
                "implicit_tls": {"type": "boolean", "description": "wrap the connection in TLS before the banner (port 465); default true on 465"},
                "skip_starttls": {"type": "boolean", "description": "stay plaintext even when STARTTLS is advertised (some Exchange builds refuse the handshake to non-mail clients)"},
                "mail_from": {"type": "string", "description": "sender for relay check"},
                "rcpt_to": {"type": "string", "description": "recipient for relay check"},
                "enum_users": {"type": "array", "items": {"type": "string"}, "description": "mailbox enumeration: RCPT-probe each local part (max 40, paced); requires --offensive; classifies 250/251=exists vs 550=unknown per probe", "default": null},
                "enum_domain": {"type": "string", "description": "domain for the RCPT addresses, default = the host's domain"},
                "enum_delay_ms": {"type": "integer", "description": "pacing between probes, default 400"},
                "timeout_ms": {"type": "integer", "description": "default 8000"}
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
            let (host, _resolved) = ctx
                .scoped_target(&super::str_field(&input, "host")?)
                .await?;
            let port = super::opt_u64(&input, "port", 25).min(65_535) as u16;
            let helo =
                super::opt_str_field(&input, "helo").unwrap_or_else(|| "lantern.invalid".into());
            let relay = input
                .get("relay")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mail_from = super::opt_str_field(&input, "mail_from");
            let rcpt_to = super::opt_str_field(&input, "rcpt_to");
            let timeout = Duration::from_millis(
                super::opt_u64(&input, "timeout_ms", 8_000).clamp(500, 30_000),
            );
            if relay {
                if !ctx.offensive {
                    anyhow::bail!("relay check sends MAIL/RCPT and needs --offensive");
                }
                if mail_from.is_none() || rcpt_to.is_none() {
                    anyhow::bail!("relay check needs both `mail_from` and `rcpt_to`");
                }
            }

            let addr = format!("{host}:{port}");
            let implicit_tls = input
                .get("implicit_tls")
                .and_then(|v| v.as_bool())
                .unwrap_or(port == 465);
            let mut stream = tokio::time::timeout(timeout, TcpStream::connect(&addr))
                .await
                .map_err(|_| anyhow::anyhow!("connect to {addr} timed out"))?
                .map_err(|e| anyhow::anyhow!("connect to {addr}: {e}"))?;

            if implicit_tls {
                let connector = native_tls::TlsConnector::builder()
                    .danger_accept_invalid_certs(true)
                    .danger_accept_invalid_hostnames(true)
                    .build()
                    .map_err(|e| anyhow::anyhow!("building tls connector: {e}"))?;
                let mut tls = tokio_native_tls::TlsConnector::from(connector)
                    .connect(&host, stream)
                    .await
                    .map_err(|e| anyhow::anyhow!("SMTP implicit TLS handshake failed: {e}"))?;
                let banner = read_smtp_reply_tls(&mut tls, timeout).await?;
                let mut req = String::new();
                let mut resp = format!("S: {}\n", banner.lines.join("\n"));
                let mut capabilities = Vec::new();
                let mut auth_mechanisms = Vec::new();
                req.push_str(&format!("EHLO {helo}\r\n"));
                tls.write_all(format!("EHLO {helo}\r\n").as_bytes()).await?;
                let ehlo = read_smtp_reply_tls(&mut tls, timeout).await?;
                resp.push_str(&format!("S: {}\n", ehlo.lines.join("\n")));
                for line in &ehlo.lines {
                    let after = line.get(4..).unwrap_or("").trim();
                    if let Some(rest) = after.strip_prefix("AUTH ") {
                        auth_mechanisms = rest.split_whitespace().map(str::to_string).collect();
                    }
                    if !after.is_empty() {
                        capabilities.push(after.to_string());
                    }
                }
                let _ = tls.write_all(b"QUIT\r\n").await;
                let summary = format!(
                    "SMTP {host}:{port} implicit TLS banner={:?}, auth={:?}",
                    banner.lines.first().cloned().unwrap_or_default(),
                    auth_mechanisms
                );
                let traffic_id = ctx
                    .capture_protocol("smtp_probe", &format!("smtps://{host}:{port}"), &req, &resp)
                    .ok()
                    .flatten();
                return Ok(ToolOutput::ok(
                    summary,
                    json!({
                        "host": host,
                        "port": port,
                        "reachable": true,
                        "implicit_tls": true,
                        "banner": banner.lines,
                        "banner_code": banner.code,
                        "capabilities": capabilities,
                        "starttls": false,
                        "tls": true,
                        "auth_mechanisms": auth_mechanisms,
                        "relay": null,
                        "data_sent": false,
                        "traffic_id": traffic_id,
                    }),
                ));
            }

            let mut req = String::new();
            let mut resp = String::new();
            let banner = read_smtp_reply(&mut stream, timeout).await?;
            resp.push_str(&format!("S: {}\n", banner.lines.join("\n")));
            let mut capabilities = Vec::new();
            let mut starttls = false;
            let mut auth_mechanisms = Vec::new();
            let skip_starttls = input.get("skip_starttls").and_then(|v| v.as_bool()).unwrap_or(false);

            req.push_str(&format!("EHLO {helo}\r\n"));
            stream
                .write_all(format!("EHLO {helo}\r\n").as_bytes())
                .await?;
            let ehlo = read_smtp_reply(&mut stream, timeout).await?;
            resp.push_str(&format!("S: {}\n", ehlo.lines.join("\n")));
            for line in &ehlo.lines {
                let after = line.get(4..).unwrap_or("").trim();
                if let Some(rest) = after.strip_prefix("AUTH ") {
                    auth_mechanisms = rest.split_whitespace().map(str::to_string).collect();
                }
                if after.eq_ignore_ascii_case("STARTTLS") {
                    starttls = true;
                }
                if !after.is_empty() {
                    capabilities.push(after.to_string());
                }
            }

            let mut tls = false;
            if starttls && skip_starttls {
                starttls = false;
                let _ = stream.write_all(b"NOOP\r\n").await;
                let _ = read_smtp_reply(&mut stream, timeout).await;
            }
            if starttls {
                req.push_str("STARTTLS\r\n");
                stream.write_all(b"STARTTLS\r\n").await?;
                let ready = read_smtp_reply(&mut stream, timeout).await?;
                resp.push_str(&format!("S: {}\n", ready.lines.join("\n")));
                if ready.code == 220 {
                    let connector = native_tls::TlsConnector::builder()
                        .danger_accept_invalid_certs(true)
                        .danger_accept_invalid_hostnames(true)
                        .build()
                        .map_err(|e| anyhow::anyhow!("building tls connector: {e}"))?;
                    let mut tls_stream = tokio_native_tls::TlsConnector::from(connector)
                        .connect(&host, stream)
                        .await
                        .map_err(|e| anyhow::anyhow!("SMTP STARTTLS handshake failed: {e}"))?;
                    req.push_str(&format!("EHLO {helo} (after STARTTLS)\r\n"));
                    tls_stream
                        .write_all(format!("EHLO {helo}\r\n").as_bytes())
                        .await?;
                    let after = read_smtp_reply_tls(&mut tls_stream, timeout).await?;
                    resp.push_str(&format!("S: {}\n", after.lines.join("\n")));
                    for line in &after.lines {
                        let after = line.get(4..).unwrap_or("").trim();
                        if let Some(rest) = after.strip_prefix("AUTH ") {
                            auth_mechanisms = rest.split_whitespace().map(str::to_string).collect();
                        }
                    }
                    let _ = tls_stream.write_all(b"QUIT\r\n").await;
                    tls = true;
                }
            } else {
                let _ = stream.write_all(b"QUIT\r\n").await;
            }

            let mut relay_result = json!(null);
            let enum_users: Vec<String> = input
                .get("enum_users")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .take(40)
                        .collect()
                })
                .unwrap_or_default();
            if !enum_users.is_empty() && !ctx.offensive {
                anyhow::bail!("mailbox enumeration sends MAIL/RCPT probes and needs --offensive");
            }
            let enum_domain = super::opt_str_field(&input, "enum_domain")
                .or_else(|| host.rsplit_once('.').and_then(|(_, tld)| {
                    let (_, sec) = host.rsplit_once('.')?;
                    host.strip_suffix(&format!(".{sec}.{tld}")).map(|h| format!("{h}.{sec}.{tld}"))
                }))
                .unwrap_or_else(|| host.clone());
            let enum_delay = Duration::from_millis(super::opt_u64(&input, "enum_delay_ms", 400).clamp(100, 5_000));
            if relay {

                let mut s = TcpStream::connect(&addr).await?;
                let _ = read_smtp_reply(&mut s, timeout).await?;
                s.write_all(format!("EHLO {helo}\r\n").as_bytes()).await?;
                let _ = read_smtp_reply(&mut s, timeout).await?;
                let from = mail_from.clone().unwrap_or_default();
                req.push_str(&format!("MAIL FROM:<{from}>\r\n"));
                s.write_all(format!("MAIL FROM:<{from}>\r\n").as_bytes())
                    .await?;
                let m = read_smtp_reply(&mut s, timeout).await?;
                resp.push_str(&format!("S: {}\n", m.lines.join("\n")));
                let to = rcpt_to.clone().unwrap_or_default();
                req.push_str(&format!("RCPT TO:<{to}>\r\n"));
                s.write_all(format!("RCPT TO:<{to}>\r\n").as_bytes())
                    .await?;
                let r = read_smtp_reply(&mut s, timeout).await?;
                resp.push_str(&format!("S: {}\n", r.lines.join("\n")));
                let _ = s.write_all(b"QUIT\r\n").await;
                relay_result = json!({
                    "mail_from_code": m.code,
                    "rcpt_to_code": r.code,
                    "accepted": matches!(r.code, 250 | 251),
                    "data_sent": false,
                });
            }

            let mut enum_result = json!(null);
            if !enum_users.is_empty() {
                let mut rows = Vec::new();
                let mut enum_req = String::new();
                let mut enum_resp = String::new();
                let mut s = TcpStream::connect(&addr).await?;
                let _ = read_smtp_reply(&mut s, timeout).await?;
                s.write_all(format!("EHLO {helo}\r\n").as_bytes()).await?;
                let _ = read_smtp_reply(&mut s, timeout).await?;
                let from = mail_from.clone().unwrap_or_else(|| format!("probe@{enum_domain}"));
                enum_req.push_str(&format!("EHLO {helo}\r\nMAIL FROM:<{from}>\r\n"));
                s.write_all(format!("MAIL FROM:<{from}>\r\n").as_bytes()).await?;
                let m = read_smtp_reply(&mut s, timeout).await?;
                enum_resp.push_str(&format!("S: {}\n", m.lines.join("\n")));
                for u in &enum_users {
                    let to = format!("{u}@{enum_domain}");
                    tokio::time::sleep(enum_delay).await;
                    enum_req.push_str(&format!("RCPT TO:<{to}>\r\n"));
                    s.write_all(format!("RCPT TO:<{to}>\r\n").as_bytes()).await?;
                    let r = read_smtp_reply(&mut s, timeout).await?;
                    enum_resp.push_str(&format!("S: {}\n", r.lines.join("\n")));
                    let state = match r.code {
                        250 | 251 => "exists",
                        550 | 551 | 553 => "unknown",
                        452 | 421 => "rate_or_unavailable",
                        _ => "other",
                    };
                    rows.push(json!({"user": u, "rcpt": to, "code": r.code, "state": state, "reply": r.lines.first().cloned().unwrap_or_default()}));
                    if state == "rate_or_unavailable" {
                        break;
                    }
                }
                let _ = s.write_all(b"QUIT\r\n").await;
                let exists: Vec<String> = rows
                    .iter()
                    .filter(|r| r["state"] == "exists")
                    .filter_map(|r| r["user"].as_str().map(str::to_string))
                    .collect();
                enum_result = json!({
                    "probed": rows.len(),
                    "exists": exists,
                    "rows": rows,
                    "data_sent": false,
                });
            }

            let summary = format!(
                "SMTP {host}:{port} banner={:?}, starttls={starttls}, tls={tls}, auth={:?}{}{}",
                banner.lines.first().cloned().unwrap_or_default(),
                auth_mechanisms,
                if relay {
                    format!(", relay={relay_result}")
                } else {
                    String::new()
                },
                if !enum_users.is_empty() {
                    let found: Vec<String> = enum_result["exists"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
                    format!(", enum: {}/{} mailboxes exist", found.len(), enum_users.len())
                } else {
                    String::new()
                }
            );
            let traffic_id = ctx
                .capture_protocol("smtp_probe", &format!("smtp://{host}:{port}"), &req, &resp)
                .ok()
                .flatten();
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "host": host,
                    "port": port,
                    "reachable": true,
                    "banner": banner.lines,
                    "banner_code": banner.code,
                    "capabilities": capabilities,
                    "starttls": starttls,
                    "tls": tls,
                    "auth_mechanisms": auth_mechanisms,
                    "relay": relay_result,
                    "enum": enum_result,
                    "data_sent": false,
                    "traffic_id": traffic_id,
                }),
            ))
        })
    }
}

#[derive(Debug, Clone)]
struct SmtpReply {
    code: u16,
    lines: Vec<String>,
}

async fn read_smtp_reply(stream: &mut TcpStream, timeout: Duration) -> anyhow::Result<SmtpReply> {
    let mut lines = Vec::new();
    let mut code = 0u16;
    loop {
        let line = read_line(stream, timeout).await?;
        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
        if trimmed.len() >= 3 {
            code = trimmed[..3].parse().unwrap_or(0);
        }
        let more = trimmed.as_bytes().get(3) == Some(&b'-');
        lines.push(trimmed);
        if !more || lines.len() >= 64 {
            break;
        }
    }
    Ok(SmtpReply { code, lines })
}

async fn read_smtp_reply_tls(
    stream: &mut tokio_native_tls::TlsStream<TcpStream>,
    timeout: Duration,
) -> anyhow::Result<SmtpReply> {
    let mut lines = Vec::new();
    let mut code = 0u16;
    loop {
        let mut buf = Vec::new();
        loop {
            let mut b = [0u8; 1];
            tokio::time::timeout(timeout, stream.read_exact(&mut b))
                .await
                .map_err(|_| anyhow::anyhow!("timed out reading SMTP reply"))??;
            buf.push(b[0]);
            if b[0] == b'\n' {
                break;
            }
            if buf.len() > 4096 {
                anyhow::bail!("SMTP reply line too long");
            }
        }
        let trimmed = String::from_utf8_lossy(&buf)
            .trim_end_matches(['\r', '\n'])
            .to_string();
        if trimmed.len() >= 3 {
            code = trimmed[..3].parse().unwrap_or(0);
        }
        let more = trimmed.as_bytes().get(3) == Some(&b'-');
        lines.push(trimmed);
        if !more || lines.len() >= 64 {
            break;
        }
    }
    Ok(SmtpReply { code, lines })
}

async fn read_line(stream: &mut TcpStream, timeout: Duration) -> anyhow::Result<String> {
    let mut buf = Vec::new();
    loop {
        let mut b = [0u8; 1];
        tokio::time::timeout(timeout, stream.read_exact(&mut b))
            .await
            .map_err(|_| anyhow::anyhow!("timed out reading line"))??;
        buf.push(b[0]);
        if b[0] == b'\n' {
            break;
        }
        if buf.len() > 4096 {
            anyhow::bail!("line too long");
        }
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}

pub struct TcpBanner;

impl Tool for TcpBanner {
    fn name(&self) -> &'static str {
        "tcp_banner"
    }

    fn description(&self) -> &'static str {
        "Connect to an in-scope TCP port, optionally send a short probe, read the \
         response, and capture the exact transcript as traffic evidence."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "hostname or IP, must be in scope"},
                "port": {"type": "integer"},
                "send": {"type": "string", "description": "bytes to send; supports \\r\\n and \\xNN escapes"},
                "tls": {"type": "boolean", "description": "wrap the connection in TLS, default false"},
                "read_ms": {"type": "integer", "description": "read timeout, default 1500"},
                "max_bytes": {"type": "integer", "description": "default 4096"}
            },
            "required": ["host", "port"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let (host, _resolved) = ctx
                .scoped_target(&super::str_field(&input, "host")?)
                .await?;
            let port = super::opt_u64(&input, "port", 80).min(65_535) as u16;
            let read_ms = super::opt_u64(&input, "read_ms", 1_500).clamp(100, 15_000);
            let max_bytes = super::opt_u64(&input, "max_bytes", 4_096).min(65_536) as usize;
            let send = super::opt_str_field(&input, "send")
                .map(|s| unescape(&s))
                .unwrap_or_default();
            let use_tls = input.get("tls").and_then(|v| v.as_bool()).unwrap_or(false);
            let addr = format!("{host}:{port}");
            let stream = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(&addr))
                .await
                .map_err(|_| anyhow::anyhow!("connect to {addr} timed out"))?
                .map_err(|e| anyhow::anyhow!("connect to {addr}: {e}"))?;

            let (req, resp, tls) = if use_tls {
                let connector = native_tls::TlsConnector::builder()
                    .danger_accept_invalid_certs(true)
                    .danger_accept_invalid_hostnames(true)
                    .build()?;
                let mut tls_stream = tokio_native_tls::TlsConnector::from(connector)
                    .connect(&host, stream)
                    .await?;
                if !send.is_empty() {
                    tls_stream.write_all(&send).await?;
                }
                let mut buf = vec![0u8; max_bytes];
                let n =
                    tokio::time::timeout(Duration::from_millis(read_ms), tls_stream.read(&mut buf))
                        .await
                        .map(|r| r.unwrap_or(0))
                        .unwrap_or(0);
                (
                    bound(&send, MAX_TRANSCRIPT),
                    bound(&buf[..n], MAX_TRANSCRIPT),
                    true,
                )
            } else {
                let mut s = stream;
                if !send.is_empty() {
                    s.write_all(&send).await?;
                }
                let mut buf = vec![0u8; max_bytes];
                let n = tokio::time::timeout(Duration::from_millis(read_ms), s.read(&mut buf))
                    .await
                    .map(|r| r.unwrap_or(0))
                    .unwrap_or(0);
                (
                    bound(&send, MAX_TRANSCRIPT),
                    bound(&buf[..n], MAX_TRANSCRIPT),
                    false,
                )
            };
            let summary = format!(
                "TCP {host}:{port} tls={tls}, sent {} byte(s), received {} byte(s): {:?}",
                send.len(),
                resp.len(),
                resp.chars().take(80).collect::<String>()
            );
            let traffic_id = ctx
                .capture_protocol("tcp_banner", &format!("tcp://{host}:{port}"), &req, &resp)
                .ok()
                .flatten();
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "host": host,
                    "port": port,
                    "tls": tls,
                    "request": req,
                    "response": resp,
                    "traffic_id": traffic_id,
                }),
            ))
        })
    }
}

pub fn unescape(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.peek().copied() {
                Some('r') => {
                    chars.next();
                    out.push(b'\r');
                    continue;
                }
                Some('n') => {
                    chars.next();
                    out.push(b'\n');
                    continue;
                }
                Some('t') => {
                    chars.next();
                    out.push(b'\t');
                    continue;
                }
                Some('0') => {
                    chars.next();
                    out.push(0);
                    continue;
                }
                Some('\\') => {
                    chars.next();
                    out.push(b'\\');
                    continue;
                }
                Some('x') => {

                    let mut look = chars.clone();
                    look.next(); 
                    let hi = look.next();
                    let lo = look.next();
                    if let (Some(a), Some(b)) = (hi, lo) {
                        if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() {
                            chars.next();
                            chars.next();
                            chars.next();
                            let v = (a.to_digit(16).unwrap() as u8) << 4
                                | b.to_digit(16).unwrap() as u8;
                            out.push(v);
                            continue;
                        }
                    }
                }
                _ => {}
            }
        }
        let mut buf = [0u8; 4];
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn startup_packet_is_well_formed() {
        let p = pg_startup_packet("postgres", "safari_survey_db_v1");
        let len = i32::from_be_bytes([p[0], p[1], p[2], p[3]]) as usize;
        assert_eq!(len, p.len());
        assert_eq!(&p[4..8], &196_608i32.to_be_bytes());
        let body = String::from_utf8_lossy(&p[8..]);
        assert!(body.contains("user\0postgres\0"));
        assert!(body.contains("database\0safari_survey_db_v1\0"));
    }

    #[test]
    fn parses_sasl_mechanisms() {
        let mut msg = vec![b'R', 0, 0, 0, 0];
        msg.extend_from_slice(&10i32.to_be_bytes());
        msg.extend_from_slice(b"SCRAM-SHA-256\0SCRAM-SHA-256-PLUS\0\0");
        let len = (msg.len() - 1) as i32;
        msg[1..5].copy_from_slice(&len.to_be_bytes());
        let auth = parse_pg_auth(&msg).unwrap();
        assert_eq!(auth.method, "sasl");
        assert_eq!(auth.mechanisms, vec!["SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"]);
    }

    #[test]
    fn parses_cleartext_and_md5() {
        for (code, want) in [(3i32, "cleartext"), (5, "md5")] {
            let mut msg = vec![b'R', 0, 0, 0, 8];
            msg.extend_from_slice(&code.to_be_bytes());
            assert_eq!(parse_pg_auth(&msg).unwrap().method, want);
        }
    }

    #[test]
    fn parses_error_response() {
        let mut msg = vec![b'E', 0, 0, 0, 0];
        for (code, value) in [
            (b'S', "FATAL"),
            (b'C', "28P01"),
            (b'M', "password authentication failed"),
        ] {
            msg.push(code);
            msg.extend_from_slice(value.as_bytes());
            msg.push(0);
        }
        msg.push(0);
        let len = (msg.len() - 1) as i32;
        msg[1..5].copy_from_slice(&len.to_be_bytes());
        let err = parse_pg_error(&msg).unwrap();
        assert!(err.contains("severity=FATAL"));
        assert!(err.contains("code=28P01"));
        assert!(err.contains("password authentication failed"));
    }

    #[test]
    fn unescape_handles_common_escapes() {
        assert_eq!(unescape(r"HELP\r\n"), b"HELP\r\n");
        assert_eq!(unescape(r"\x00\xff"), vec![0, 255]);
        assert_eq!(unescape("plain"), b"plain");
    }

    #[tokio::test]
    async fn smtp_tls_local_server_reports_auth_mechanisms() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let identity = native_tls::Identity::from_pkcs8(
            include_bytes!("testdata/smtp-cert.pem"),
            include_bytes!("testdata/smtp-key.pem"),
        )
        .unwrap();
        let acceptor = tokio_native_tls::TlsAcceptor::from(
            native_tls::TlsAcceptor::builder(identity).build().unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();
            tls.write_all(b"220 local.test ESMTP Lantern\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 1024];
            let n = tls.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).contains("EHLO"));
            tls.write_all(b"250-local.test\r\n250-STARTTLS\r\n250-AUTH PLAIN LOGIN\r\n250 OK\r\n")
                .await
                .unwrap();
            let _ = tls.read(&mut buf).await;
        });
        let out = SmtpProbe
            .execute(
                json!({"host": "127.0.0.1", "port": port, "implicit_tls": true}),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert!(out.ok, "{}", out.summary);
        assert_eq!(out.data["tls"], true);
        assert_eq!(out.data["implicit_tls"], true);
        assert_eq!(out.data["auth_mechanisms"], json!(["PLAIN", "LOGIN"]));
        assert!(out.data["traffic_id"].as_i64().is_some());
    }

    #[tokio::test]
    async fn smtp_mailbox_enumeration_classifies_exists_vs_unknown() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                sock.write_all(b"220 local.test ESMTP Lantern\r\n").await.unwrap();
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let cmd = String::from_utf8_lossy(&buf[..n]).to_string();
                    if cmd.starts_with("EHLO") || cmd.starts_with("HELO") {
                        sock.write_all(b"250-local.test\r\n250 OK\r\n").await.unwrap();
                    } else if cmd.starts_with("MAIL FROM") {
                        sock.write_all(b"250 2.1.0 Sender OK\r\n").await.unwrap();
                    } else if cmd.starts_with("RCPT TO") {
                        let known = cmd.contains("realuser@") || cmd.contains("postmaster@");
                        let reply = if known {
                            "250 2.1.5 Recipient OK\r\n"
                        } else {
                            "550 5.1.1 User unknown\r\n"
                        };
                        sock.write_all(reply.as_bytes()).await.unwrap();
                    } else if cmd.starts_with("QUIT") {
                        sock.write_all(b"221 Bye\r\n").await.unwrap();
                        break;
                    }
                }
            }
        });
        let out = SmtpProbe
            .execute(
                json!({
                    "host": "127.0.0.1", "port": port,
                    "enum_users": ["realuser", "ghost", "postmaster"],
                    "enum_domain": "local.test",
                    "enum_delay_ms": 120,
                }),
                &super::super::test_ctx(),
            )
            .await
            .unwrap();
        assert!(out.ok, "{}", out.summary);
        let en = &out.data["enum"];
        assert_eq!(en["probed"], 3, "{}", out.summary);
        assert_eq!(en["exists"], json!(["realuser", "postmaster"]), "{}", out.summary);
        let rows = en["rows"].as_array().unwrap();
        assert_eq!(rows[0]["state"], "exists");
        assert_eq!(rows[1]["state"], "unknown");
        assert!(out.summary.contains("2/3 mailboxes exist"), "{}", out.summary);
    }

    proptest! {
        #[test]
        fn startup_length_always_matches(user in "[A-Za-z0-9_]{1,32}", db in "[A-Za-z0-9_]{1,32}") {
            let p = pg_startup_packet(&user, &db);
            let len = i32::from_be_bytes([p[0], p[1], p[2], p[3]]) as usize;
            prop_assert_eq!(len, p.len());
            prop_assert!(p.ends_with(&[0]));
        }

        #[test]
        fn unescape_never_panics(input in "\\PC{0,200}") {
            let out = unescape(&input);
            prop_assert!(out.len() <= input.len().saturating_mul(2).max(1));
        }

        #[test]
        fn auth_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let _ = parse_pg_auth(&bytes);
            let _ = parse_pg_error(&bytes);
        }
    }
}
