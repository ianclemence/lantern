use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProtoField {
    pub number: u64,
    pub wire_type: u8,
    pub value: Value,
}

pub fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

pub fn decode_varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

pub fn encode_field_varint(number: u64, value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint((number << 3) | 0, &mut out);
    encode_varint(value, &mut out);
    out
}

pub fn encode_field_bytes(number: u64, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint((number << 3) | 2, &mut out);
    encode_varint(value.len() as u64, &mut out);
    out.extend_from_slice(value);
    out
}

pub fn encode_field_string(number: u64, value: &str) -> Vec<u8> {
    encode_field_bytes(number, value.as_bytes())
}

pub fn encode_message(fields: &[(u64, ProtoValue)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (number, value) in fields {
        match value {
            ProtoValue::Varint(v) => out.extend(encode_field_varint(*number, *v)),
            ProtoValue::String(s) => out.extend(encode_field_string(*number, s)),
            ProtoValue::Bytes(b) => out.extend(encode_field_bytes(*number, b)),
            ProtoValue::Message(m) => out.extend(encode_field_bytes(*number, &encode_message(m))),
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProtoValue {
    Varint(u64),
    String(String),
    Bytes(Vec<u8>),
    Message(Vec<(u64, ProtoValue)>),
}

pub fn decode_protobuf(bytes: &[u8]) -> Vec<ProtoField> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(key) = decode_varint(bytes, &mut pos) else {
            break;
        };
        let number = key >> 3;
        let wire_type = (key & 7) as u8;
        if number == 0 {
            break;
        }
        let value = match wire_type {
            0 => {
                let Some(v) = decode_varint(bytes, &mut pos) else {
                    break;
                };
                json!(v)
            }
            1 => {
                if pos + 8 > bytes.len() {
                    break;
                }
                let v = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap_or([0; 8]));
                pos += 8;
                json!(v)
            }
            2 => {
                let Some(len) = decode_varint(bytes, &mut pos) else {
                    break;
                };
                let len = len as usize;
                if pos + len > bytes.len() {
                    break;
                }
                let chunk = &bytes[pos..pos + len];
                pos += len;
                if let Ok(text) = std::str::from_utf8(chunk) {
                    if text.chars().all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t') {
                        json!(text)
                    } else {
                        json!({ "hex": hex::encode(chunk) })
                    }
                } else {
                    json!({ "hex": hex::encode(chunk) })
                }
            }
            5 => {
                if pos + 4 > bytes.len() {
                    break;
                }
                let v = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap_or([0; 4]));
                pos += 4;
                json!(v)
            }
            _ => break,
        };
        out.push(ProtoField {
            number,
            wire_type,
            value,
        });
    }
    out
}

pub fn decode_protobuf_typed(bytes: &[u8], schema: &Value) -> Value {
    let fields = decode_protobuf(bytes);
    let type_map = schema
        .get("fields")
        .or_else(|| schema.get("properties"))
        .and_then(Value::as_object);
    let mut out = serde_json::Map::new();
    let mut unknown = Vec::new();
    for field in fields {
        let schema_field = type_map.and_then(|map| {
            map.iter().find_map(|(name, spec)| {
                let number = spec
                    .get("number")
                    .or_else(|| spec.get("field"))
                    .and_then(Value::as_u64);
                (number == Some(field.number)).then_some((name, spec))
            })
        });
        if let Some((name, spec)) = schema_field {
            let ty = spec.get("type").and_then(Value::as_str).unwrap_or("string");
            let value = match ty {
                "message" | "object" => field
                    .value
                    .as_str()
                    .and_then(|s| decode_protobuf_hex_or_bytes(s))
                    .map(|nested| decode_protobuf_typed(&nested, spec))
                    .unwrap_or_else(|| field.value.clone()),
                "bytes" => field.value.clone(),
                "bool" => json!(field.value.as_u64().unwrap_or(0) != 0),
                "uint64" | "uint32" | "int64" | "int32" => field.value.clone(),
                _ => field.value.clone(),
            };
            out.insert(name.clone(), value);
        } else {
            unknown.push(json!({
                "number": field.number,
                "wire_type": field.wire_type,
                "value": field.value,
            }));
        }
    }
    if !unknown.is_empty() {
        out.insert("_unknown_fields".into(), Value::Array(unknown));
    }
    Value::Object(out)
}

fn decode_protobuf_hex_or_bytes(text: &str) -> Option<Vec<u8>> {
    if let Some(hexpart) = text.strip_prefix("hex:") {
        return hex::decode(hexpart).ok();
    }
    Some(text.as_bytes().to_vec())
}

pub fn grpc_web_frame(payload: &[u8], trailer: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(if trailer { 0x80 } else { 0x00 });
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GrpcWebReply {
    pub frames: Vec<Vec<u8>>,
    pub trailers: Option<String>,
    pub grpc_status: Option<i64>,
    pub grpc_message: Option<String>,
    pub decoded: Vec<ProtoField>,
}

pub fn decode_grpc_web(bytes: &[u8]) -> GrpcWebReply {
    let mut reply = GrpcWebReply::default();
    let mut pos = 0usize;
    while pos + 5 <= bytes.len() {
        let flag = bytes[pos];
        let len = u32::from_be_bytes(bytes[pos + 1..pos + 5].try_into().unwrap_or([0; 4]))
            as usize;
        pos += 5;
        if pos + len > bytes.len() {
            break;
        }
        let frame = bytes[pos..pos + len].to_vec();
        pos += len;
        if flag & 0x80 != 0 {
            let text = String::from_utf8_lossy(&frame).to_string();
            for line in text.lines() {
                let lower = line.to_ascii_lowercase();
                if let Some(rest) = lower.strip_prefix("grpc-status:") {
                    reply.grpc_status = rest.trim().parse::<i64>().ok();
                } else if let Some(rest) = lower.strip_prefix("grpc-message:") {
                    reply.grpc_message = Some(rest.trim().to_string());
                }
            }
            reply.trailers = Some(text);
        } else {
            if reply.decoded.is_empty() {
                reply.decoded = decode_protobuf(&frame);
            }
            reply.frames.push(frame);
        }
    }
    reply
}

pub fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u32;
    for ch in text.chars() {
        if ch == '=' {
            continue;
        }
        let v = match ch {
            'A'..='Z' => ch as u32 - 'A' as u32,
            'a'..='z' => ch as u32 - 'a' as u32 + 26,
            '0'..='9' => ch as u32 - '0' as u32 + 52,
            '-' | '+' => 62,
            '_' | '/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

pub fn base64url_encode(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(T[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(T[(n & 63) as usize] as char);
        }
    }
    out
}

pub fn jwt_inspect(token: &str) -> Value {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() < 2 {
        return json!({"valid_shape": false});
    }
    let header = base64url_decode(parts[0])
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let payload = base64url_decode(parts[1])
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let exp = payload
        .as_ref()
        .and_then(|p| p.get("exp"))
        .and_then(Value::as_u64)
        .map(|n| n as i64);
    let nbf = payload
        .as_ref()
        .and_then(|p| p.get("nbf"))
        .and_then(Value::as_u64)
        .map(|n| n as i64);
    json!({
        "valid_shape": parts.len() == 3,
        "header": header,
        "payload": payload,
        "signature_present": parts.get(2).is_some_and(|s| !s.is_empty()),
        "alg": header.as_ref().and_then(|h| h.get("alg")).and_then(Value::as_str),
        "expired": exp.map(|e| e < now),
        "not_before": nbf.map(|n| n > now),
        "exp": exp,
    })
}

pub fn pkce_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64url_encode(&digest)
}

pub fn random_pkce_verifier() -> String {
    let seed = format!(
        "{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
        std::thread::current().name().unwrap_or("lantern")
    );
    let digest = Sha256::digest(seed.as_bytes());
    base64url_encode(&digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protobuf_round_trips_typed_fields() {
        let msg = encode_message(&[
            (1, ProtoValue::String("hello".into())),
            (2, ProtoValue::Varint(42)),
            (3, ProtoValue::Message(vec![(1, ProtoValue::Varint(7))])),
        ]);
        let fields = decode_protobuf(&msg);
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0].number, 1);
        assert_eq!(fields[0].value, json!("hello"));
        assert_eq!(fields[1].value, json!(42));
        let schema = json!({"fields": {"name": {"number": 1, "type": "string"}, "age": {"number": 2, "type": "uint64"}}});
        let typed = decode_protobuf_typed(&msg, &schema);
        assert_eq!(typed["name"], "hello");
        assert_eq!(typed["age"], 42);
    }

    #[test]
    fn grpc_web_frame_and_trailers_decode() {
        let payload = encode_field_string(1, "ping");
        let mut body = grpc_web_frame(&payload, false);
        body.extend(grpc_web_frame(b"grpc-status: 16\r\ngrpc-message: invalid session\r\n", true));
        let reply = decode_grpc_web(&body);
        assert_eq!(reply.frames.len(), 1);
        assert_eq!(reply.grpc_status, Some(16));
        assert_eq!(reply.grpc_message.as_deref(), Some("invalid session"));
        assert_eq!(reply.decoded[0].value, json!("ping"));
    }

    #[test]
    fn jwt_inspect_decodes_claims_and_expiry() {
        let header = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = base64url_encode(br#"{"sub":"user-1","exp":1}"#);
        let token = format!("{header}.{payload}.sig");
        let out = jwt_inspect(&token);
        assert_eq!(out["alg"], "HS256");
        assert_eq!(out["payload"]["sub"], "user-1");
        assert_eq!(out["expired"], true);
    }

    #[test]
    fn pkce_challenge_matches_rfc_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = pkce_challenge(verifier);
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }
}
