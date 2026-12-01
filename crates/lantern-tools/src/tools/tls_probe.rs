//! Version-pinned TLS probes (A2/A3 in the NMB review).
//!
//! `tls_inspect` answers "is the certificate valid for this name?" It cannot
//! answer "does the server still accept TLS 1.0?" because `native-tls` does not
//! expose version pinning or the negotiated protocol. This tool does, using the
//! system OpenSSL directly, and captures one traffic record per handshake so a
//! refused or accepted version is evidence rather than a claim.

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::json;
use std::time::Duration;

/// One version we attempt, in stable report order.
pub const VERSIONS: &[(&str, openssl::ssl::SslVersion)] = &[
    ("ssl3", openssl::ssl::SslVersion::SSL3),
    ("tls1.0", openssl::ssl::SslVersion::TLS1),
    ("tls1.1", openssl::ssl::SslVersion::TLS1_1),
    ("tls1.2", openssl::ssl::SslVersion::TLS1_2),
    ("tls1.3", openssl::ssl::SslVersion::TLS1_3),
];

#[derive(Debug, Clone)]
pub struct VersionResult {
    pub version: String,
    pub accepted: bool,
    pub negotiated: Option<String>,
    pub cipher: Option<String>,
    pub chain_verified: Option<bool>,
    pub chain_error: Option<String>,
    pub error: Option<String>,
}

fn classify_error(err: &str) -> &'static str {
    let e = err.to_ascii_lowercase();
    if e.contains("no protocols available") || e.contains("unsupported protocol") {
        "client_does_not_support_version"
    } else if e.contains("wrong version number") || e.contains("protocol version") {
        "server_refused_version"
    } else if e.contains("certificate") {
        "certificate_error"
    } else if e.contains("timed out") || e.contains("timeout") {
        "timeout"
    } else {
        "handshake_error"
    }
}

/// Perform one handshake pinned to `version`. Blocking; called from
/// `spawn_blocking`.
pub fn handshake_pinned(
    host: &str,
    port: u16,
    sni: &str,
    version: &str,
    ssl_version: openssl::ssl::SslVersion,
    timeout: Duration,
) -> VersionResult {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

    let mut out = VersionResult {
        version: version.to_string(),
        accepted: false,
        negotiated: None,
        cipher: None,
        chain_verified: None,
        chain_error: None,
        error: None,
    };
    let mut builder = match SslConnector::builder(SslMethod::tls()) {
        Ok(b) => b,
        Err(e) => {
            out.error = Some(format!("client setup failed: {e}"));
            return out;
        }
    };
    // We are inspecting, not trusting: a broken chain must still complete the
    // handshake so the negotiated version is observable. The verification
    // result is recorded separately and is the actual evidence.
    builder.set_verify(SslVerifyMode::NONE);
    // The host OpenSSL may default to SECLEVEL=2, which refuses a TLS 1.0
    // ClientHello before it leaves the client. For an inspection probe we must
    // send the old ClientHello so a server-side refusal (alert 70) is
    // observable; this only lowers the client policy for this handshake.
    let _ = builder.set_cipher_list("DEFAULT@SECLEVEL=0");
    builder.set_security_level(0);
    if builder.set_min_proto_version(Some(ssl_version)).is_err()
        || builder.set_max_proto_version(Some(ssl_version)).is_err()
    {
        out.error = Some("client does not support pinning this protocol".into());
        return out;
    }
    let connector = builder.build();
    let tcp = match std::net::TcpStream::connect((host, port)) {
        Ok(s) => s,
        Err(e) => {
            out.error = Some(format!("connect: {e}"));
            return out;
        }
    };
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    match connector.connect(sni, tcp) {
        Ok(mut stream) => {
            let ssl = stream.ssl();
            out.accepted = true;
            out.negotiated = Some(ssl.version_str().to_string());
            out.cipher = ssl.current_cipher().map(|c| c.name().to_string());
            let verify = ssl.verify_result();
            out.chain_verified = Some(verify.as_raw() == 0);
            if verify.as_raw() != 0 {
                out.chain_error = Some(format!("{:?}: {}", verify.as_raw(), verify.error_string()));
            }
            let _ = stream.shutdown();
        }
        Err(e) => {
            let text = format!("{e}");
            out.error = Some(format!("{}: {text}", classify_error(&text)));
        }
    }
    out
}

/// A default-policy handshake, used by `tls_inspect` to disclose the actual
/// negotiated protocol, cipher, and chain verification result. No pinning.
pub fn handshake_default(host: &str, port: u16, sni: &str, timeout: Duration) -> VersionResult {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    let mut out = VersionResult {
        version: "default".into(),
        accepted: false,
        negotiated: None,
        cipher: None,
        chain_verified: None,
        chain_error: None,
        error: None,
    };
    let mut builder = match SslConnector::builder(SslMethod::tls()) {
        Ok(b) => b,
        Err(e) => {
            out.error = Some(format!("client setup failed: {e}"));
            return out;
        }
    };
    builder.set_verify(SslVerifyMode::NONE);
    let _ = builder.set_cipher_list("DEFAULT@SECLEVEL=0");
    builder.set_security_level(0);
    let connector = builder.build();
    let tcp = match std::net::TcpStream::connect((host, port)) {
        Ok(s) => s,
        Err(e) => {
            out.error = Some(format!("connect: {e}"));
            return out;
        }
    };
    let _ = tcp.set_read_timeout(Some(timeout));
    match connector.connect(sni, tcp) {
        Ok(mut stream) => {
            let ssl = stream.ssl();
            out.accepted = true;
            out.negotiated = Some(ssl.version_str().to_string());
            out.cipher = ssl.current_cipher().map(|c| c.name().to_string());
            let verify = ssl.verify_result();
            out.chain_verified = Some(verify.as_raw() == 0);
            if verify.as_raw() != 0 {
                out.chain_error = Some(format!("{:?}: {}", verify.as_raw(), verify.error_string()));
            }
            let _ = stream.shutdown();
        }
        Err(e) => out.error = Some(format!("{}: {e}", classify_error(&format!("{e}")))),
    }
    out
}

pub struct TlsVersions;

impl Tool for TlsVersions {
    fn name(&self) -> &'static str {
        "tls_versions"
    }

    fn description(&self) -> &'static str {
        "Attempt a version-pinned TLS handshake for SSLv3, TLS 1.0, 1.1, 1.2 and \
         1.3 against an in-scope host, and report which versions the server \
         accepts, the negotiated cipher, and whether the certificate chain \
         validates. Captures a traffic_id per version."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "hostname or IP, must be in scope"},
                "port": {"type": "integer", "description": "default 443"},
                "servername": {"type": "string", "description": "SNI, defaults to host"},
                "timeout_ms": {"type": "integer", "description": "per-handshake timeout, default 8000"}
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
            let port = super::opt_u64(&input, "port", 443).min(65_535) as u16;
            let sni = super::opt_str_field(&input, "servername").unwrap_or_else(|| host.clone());
            let timeout = Duration::from_millis(
                super::opt_u64(&input, "timeout_ms", 8_000).clamp(500, 30_000),
            );
            if let Ok(ips) = crate::tools::dns::resolve_addresses(&host).await {
                ctx.note_resolved(&host, &ips);
            }

            let mut results = Vec::new();
            let mut traffic_ids = Vec::new();
            for (name, version) in VERSIONS {
                let host_c = host.clone();
                let sni_c = sni.clone();
                let name_c = name.to_string();
                let v = *version;
                let r = tokio::task::spawn_blocking(move || {
                    handshake_pinned(&host_c, port, &sni_c, &name_c, v, timeout)
                })
                .await
                .map_err(|e| anyhow::anyhow!("tls handshake task failed: {e}"))?;

                let resp = if r.accepted {
                    format!(
                        "accepted negotiated={} cipher={} chain_verified={:?} chain_error={:?}",
                        r.negotiated.clone().unwrap_or_default(),
                        r.cipher.clone().unwrap_or_default(),
                        r.chain_verified,
                        r.chain_error
                    )
                } else {
                    format!("refused error={}", r.error.clone().unwrap_or_default())
                };
                if let Ok(Some(id)) = ctx.capture_protocol(
                    "tls_versions",
                    &format!("tls://{host}:{port}"),
                    &format!("ClientHello pinned to {name}"),
                    &resp,
                ) {
                    traffic_ids.push(id);
                }
                results.push(json!({
                    "version": r.version,
                    "accepted": r.accepted,
                    "negotiated": r.negotiated,
                    "cipher": r.cipher,
                    "chain_verified": r.chain_verified,
                    "chain_error": r.chain_error,
                    "error": r.error,
                }));
            }

            let accepted: Vec<&str> = results
                .iter()
                .filter(|r| r["accepted"].as_bool().unwrap_or(false))
                .filter_map(|r| r["version"].as_str())
                .collect();
            let deprecated: Vec<&str> = accepted
                .iter()
                .copied()
                .filter(|v| matches!(*v, "ssl3" | "tls1.0" | "tls1.1"))
                .collect();
            let chain_broken = results
                .iter()
                .find(|r| r["accepted"].as_bool().unwrap_or(false))
                .and_then(|r| r["chain_verified"].as_bool())
                .map(|ok| !ok)
                .unwrap_or(false);
            let summary = format!(
                "TLS versions {host}:{port} accepted={accepted:?}{}{}",
                if deprecated.is_empty() {
                    String::new()
                } else {
                    format!(", DEPRECATED accepted={deprecated:?}")
                },
                if chain_broken {
                    ", certificate chain does NOT validate"
                } else {
                    ""
                }
            );
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "host": host,
                    "port": port,
                    "servername": sni,
                    "accepted": accepted,
                    "deprecated_accepted": deprecated,
                    "chain_broken": chain_broken,
                    "versions": results,
                    "traffic_ids": traffic_ids,
                    "traffic_id": traffic_ids.first().copied(),
                }),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_errors_for_the_report() {
        assert_eq!(
            classify_error("no protocols available"),
            "client_does_not_support_version"
        );
        assert_eq!(
            classify_error("wrong version number"),
            "server_refused_version"
        );
        assert_eq!(classify_error("tcp connect timed out"), "timeout");
        assert_eq!(classify_error("something else"), "handshake_error");
    }

    #[test]
    fn version_table_is_ordered_and_complete() {
        let names: Vec<&str> = VERSIONS.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, vec!["ssl3", "tls1.0", "tls1.1", "tls1.2", "tls1.3"]);
    }
}
