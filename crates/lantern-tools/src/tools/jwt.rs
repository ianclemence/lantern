//! `jwt_analyze`: offline inspection of a supplied JWT.
//!
//! This is deliberately a *decoder and static checker*, not a key cracker. It
//! never needs a network connection and never guesses a secret: it reads the
//! header and payload an operator already holds and reports the conditions that
//! make a verifier exploitable - `alg: none`, key-injection headers (`jku`,
//! `x5u`, `jwk`), a traversable `kid`, and claim/expiry gaps. Signature
//! verification against a real key is out of scope; an operator with a test key
//! can do that outside this tool.

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Risk {
    pub id: &'static str,
    pub severity: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct Analysis {
    pub header: Value,
    pub payload: Value,
    pub risks: Vec<Risk>,
    /// Claim names that usually carry privilege (role, admin, scope, ...).
    pub privilege_claims: Vec<String>,
    pub algorithm: Option<String>,
    pub expired: bool,
}

/// Decode one base64url segment. Accepts standard base64 and padding too, so a
/// token copied out of a browser or a cookie header always parses.
pub fn b64url_decode(input: &str) -> Option<Vec<u8>> {
    let cleaned = input.trim().trim_end_matches('=');
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4 + 3);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for byte in cleaned.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        } as u32;
        buf = (buf << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn parse_segment(segment: &str, what: &str) -> anyhow::Result<Value> {
    let bytes =
        b64url_decode(segment).ok_or_else(|| anyhow::anyhow!("{what} is not valid base64url"))?;
    let text =
        String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("{what} is not valid UTF-8 JSON"))?;
    serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("{what} is not JSON: {e}"))
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn numeric(value: &Value, key: &str) -> Option<i64> {
    value.get(key).and_then(Value::as_i64)
}

/// Decode and statically assess a JWT. Returns an error only when the token is
/// not a decodable JWS; every security conclusion is carried in `risks`.
pub fn analyze(token: &str) -> anyhow::Result<Analysis> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() < 2 {
        anyhow::bail!("not a JWT: expected `header.payload.signature`");
    }
    let header = parse_segment(parts[0], "header")?;
    let payload = parse_segment(parts[1], "payload")?;

    let mut analysis = Analysis {
        header: header.clone(),
        payload: payload.clone(),
        ..Default::default()
    };
    let algorithm = header
        .get("alg")
        .and_then(Value::as_str)
        .map(|s| s.to_string());
    analysis.algorithm = algorithm.clone();

    let mut push = |id: &'static str, severity: &'static str, detail: String| {
        analysis.risks.push(Risk {
            id,
            severity,
            detail,
        });
    };

    match algorithm.as_deref() {
        None => push("alg-missing", "high", "header has no `alg`".into()),
        Some(alg) if alg.eq_ignore_ascii_case("none") => push(
            "alg-none",
            "high",
            "`alg: none` - an unsigned token; test whether the verifier accepts it".into(),
        ),
        Some(alg) if alg.to_ascii_uppercase().starts_with("HS") => push(
            "alg-hmac",
            "medium",
            format!(
                "{alg} is symmetric HMAC; confirm the secret is not a default or low-entropy value"
            ),
        ),
        Some(alg)
            if alg.to_ascii_uppercase().starts_with("RS")
                || alg.to_ascii_uppercase().starts_with("ES") => {}
        Some(other) => push(
            "alg-other",
            "low",
            format!("unrecognized algorithm `{other}`; confirm the verifier's accepted set"),
        ),
    }

    if header.get("jku").is_some() || header.get("x5u").is_some() {
        push(
            "key-injection-url",
            "high",
            "header carries a remote key URL (`jku`/`x5u`); test for key-injection or SSRF".into(),
        );
    }
    if header.get("jwk").is_some() {
        push(
            "key-injection-jwk",
            "high",
            "header embeds a `jwk`; test whether the verifier trusts a caller-supplied key".into(),
        );
    }
    if let Some(kid) = header.get("kid").and_then(Value::as_str) {
        if kid.contains("..") || kid.contains('/') || kid.contains('\\') {
            push(
                "kid-path",
                "high",
                format!("`kid` looks path-shaped (`{kid}`); test for path traversal"),
            );
        }
        if kid.contains('\'') || kid.contains('"') || kid.contains(';') || kid.contains("--") {
            push(
                "kid-sql",
                "medium",
                format!("`kid` contains SQL metacharacters (`{kid}`); test for injection"),
            );
        }
    }
    if header.get("crit").is_some() {
        push(
            "crit-header",
            "low",
            "`crit` names extensions; confirm the verifier actually enforces them".into(),
        );
    }

    let now = now_secs();
    match numeric(&payload, "exp") {
        None => push(
            "no-exp",
            "medium",
            "payload has no `exp`; the token may never expire".into(),
        ),
        Some(exp) => {
            if exp <= now {
                analysis.expired = true;
                push(
                    "expired",
                    "medium",
                    format!(
                        "token expired at {exp} (now {now}); test whether it is still accepted"
                    ),
                );
            }
        }
    }
    if let Some(nbf) = numeric(&payload, "nbf") {
        if nbf > now + 60 {
            push(
                "nbf-future",
                "low",
                format!("`nbf` is in the future ({nbf})"),
            );
        }
    }
    if let Some(iat) = numeric(&payload, "iat") {
        if iat > now + 300 {
            push(
                "iat-future",
                "low",
                format!("`iat` is in the future ({iat})"),
            );
        }
    }
    if payload.get("aud").is_none() {
        push(
            "no-aud",
            "low",
            "payload has no `aud`; the token may be replayable across services".into(),
        );
    }

    const PRIVILEGE: &[&str] = &[
        "role",
        "roles",
        "admin",
        "is_admin",
        "isadmin",
        "scope",
        "scopes",
        "groups",
        "group",
        "permissions",
        "perm",
        "authorities",
        "entitlements",
    ];
    if let Some(map) = payload.as_object() {
        for (key, _) in map {
            let lower = key.to_ascii_lowercase();
            if PRIVILEGE.contains(&lower.as_str()) {
                analysis.privilege_claims.push(key.clone());
            }
        }
    }

    Ok(analysis)
}

pub struct JwtAnalyze;

impl Tool for JwtAnalyze {
    fn name(&self) -> &'static str {
        "jwt_analyze"
    }

    fn description(&self) -> &'static str {
        "Decode a supplied JWT offline and flag static weaknesses: `alg: none`, \
         HMAC/default-secret risk, `jku`/`x5u`/`jwk` key injection, a traversable \
         or injectable `kid`, missing/expired exp, future nbf/iat, missing aud, \
         and privilege-bearing claims to test. Performs no network access and \
         does not crack keys."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "token": {
                    "type": "string",
                    "description": "The full JWT (header.payload.signature) to inspect"
                }
            },
            "required": ["token"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        _ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let token = input
                .get("token")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if token.trim().is_empty() {
                return Ok(ToolOutput::failed("jwt_analyze: no token supplied"));
            }
            let analysis = match analyze(token) {
                Ok(a) => a,
                Err(e) => return Ok(ToolOutput::failed(format!("jwt_analyze: {e}"))),
            };
            let alg = analysis.algorithm.clone().unwrap_or_else(|| "none".into());
            let risks: Vec<Value> = analysis
                .risks
                .iter()
                .map(|r| json!({"id": r.id, "severity": r.severity, "detail": r.detail}))
                .collect();
            let top: Vec<&str> = analysis
                .risks
                .iter()
                .filter(|r| r.severity == "high")
                .map(|r| r.id)
                .collect();
            let summary = if analysis.risks.is_empty() {
                format!("jwt_analyze: alg={alg}; no static issues found")
            } else {
                format!(
                    "jwt_analyze: alg={alg}; {} risk(s){}; {} privilege claim(s)",
                    analysis.risks.len(),
                    if top.is_empty() {
                        String::new()
                    } else {
                        format!(", high: {}", top.join(", "))
                    },
                    analysis.privilege_claims.len()
                )
            };
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "header": analysis.header,
                    "payload": analysis.payload,
                    "algorithm": analysis.algorithm,
                    "expired": analysis.expired,
                    "privilege_claims": analysis.privilege_claims,
                    "risks": risks,
                }),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            let take = match chunk.len() {
                1 => 2,
                2 => 3,
                _ => 4,
            };
            for i in 0..take {
                out.push(ALPHABET[((n >> (18 - i * 6)) & 0x3f) as usize] as char);
            }
        }
        out
    }

    fn token(header: &str, payload: &str) -> String {
        format!(
            "{}.{}.sig",
            encode(header.as_bytes()),
            encode(payload.as_bytes())
        )
    }

    #[test]
    fn alg_none_and_privilege_claims_are_flagged() {
        let t = token(
            r#"{"alg":"none","typ":"JWT"}"#,
            r#"{"sub":"1","admin":true}"#,
        );
        let a = analyze(&t).unwrap();
        assert!(a.risks.iter().any(|r| r.id == "alg-none"));
        assert!(a.privilege_claims.contains(&"admin".to_string()));
        assert!(a.risks.iter().any(|r| r.id == "no-exp"));
    }

    #[test]
    fn key_injection_and_kid_shapes_are_flagged() {
        let t = token(
            r#"{"alg":"HS256","jku":"https://evil.test/jwks","kid":"../../etc/passwd"}"#,
            r#"{"exp":1,"aud":"api"}"#,
        );
        let a = analyze(&t).unwrap();
        let ids: Vec<&str> = a.risks.iter().map(|r| r.id).collect();
        assert!(ids.contains(&"key-injection-url"), "{ids:?}");
        assert!(ids.contains(&"kid-path"), "{ids:?}");
        assert!(ids.contains(&"alg-hmac"), "{ids:?}");
        assert!(a.expired);
    }

    #[test]
    fn garbage_is_rejected() {
        assert!(analyze("not-a-token").is_err());
        assert!(b64url_decode("!!!!").is_none());
    }
}
