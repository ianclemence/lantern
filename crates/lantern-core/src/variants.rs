use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use std::io::Write;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RequestVariant {
    pub name: String,
    pub content_type: String,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

fn gzip(body: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    let _ = encoder.write_all(body);
    encoder.finish().unwrap_or_default()
}

fn chunked(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in body.chunks(7) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn json_double_encoded(body: &str) -> Vec<u8> {
    serde_json::to_string(body)
        .unwrap_or_else(|_| body.to_string())
        .into_bytes()
}

pub fn detect_body_filter(status: Option<u16>, headers: &serde_json::Value, body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    let cf_ray = headers
        .as_object()
        .map(|map| {
            map.keys()
                .any(|k| k.eq_ignore_ascii_case("cf-ray") || k.eq_ignore_ascii_case("cf-mitigated"))
        })
        .unwrap_or(false);
    let server_cf = headers
        .as_object()
        .and_then(|map| {
            map.iter().find_map(|(k, v)| {
                if k.eq_ignore_ascii_case("server") {
                    v.as_str().map(|s| s.to_ascii_lowercase())
                } else {
                    None
                }
            })
        })
        .map(|s| s.contains("cloudflare"))
        .unwrap_or(false);
    let blocked = matches!(status, Some(403) | Some(406) | Some(429))
        || lower.contains("blocked")
        || lower.contains("attention required")
        || lower.contains("access denied")
        || lower.contains("error 1020");
    blocked && (cf_ray || server_cf || lower.contains("cloudflare"))
}

pub fn body_variants(body: &str, content_type: &str) -> Vec<RequestVariant> {
    let raw = body.as_bytes().to_vec();
    let ct = if content_type.trim().is_empty() {
        "application/json"
    } else {
        content_type
    };
    let mut out = vec![
        RequestVariant {
            name: "alt_content_type".into(),
            content_type: if ct.contains("json") {
                "text/plain;charset=UTF-8".into()
            } else {
                "application/json".into()
            },
            body: raw.clone(),
            headers: Vec::new(),
        },
        RequestVariant {
            name: "json_escape".into(),
            content_type: ct.to_string(),
            body: json_double_encoded(body),
            headers: Vec::new(),
        },
        RequestVariant {
            name: "gzip".into(),
            content_type: ct.to_string(),
            body: gzip(&raw),
            headers: vec![("Content-Encoding".into(), "gzip".into())],
        },
        RequestVariant {
            name: "chunked".into(),
            content_type: ct.to_string(),
            body: chunked(&raw),
            headers: vec![("Transfer-Encoding".into(), "chunked".into())],
        },
        RequestVariant {
            name: "form".into(),
            content_type: "application/x-www-form-urlencoded".into(),
            body: raw.clone(),
            headers: Vec::new(),
        },
    ];
    if body.trim().starts_with('{') {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(body) {
            if let Some(map) = value.as_object() {
                let sorted: serde_json::Map<String, serde_json::Value> = map
                    .iter()
                    .rev()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                out.push(RequestVariant {
                    name: "key_order".into(),
                    content_type: ct.to_string(),
                    body: serde_json::Value::Object(sorted).to_string().into_bytes(),
                    headers: Vec::new(),
                });
            }
        }
    }
    out
}

pub fn pick_variant<'a>(
    variants: &'a [RequestVariant],
    tried: &[String],
) -> Option<&'a RequestVariant> {
    variants
        .iter()
        .find(|variant| !tried.iter().any(|name| name == &variant.name))
}

pub const CLIENT_PROFILES: &[(&str, &str, &str)] = &[
    (
        "chrome_windows",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "en-US,en;q=0.9",
    ),
    (
        "firefox_windows",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
        "en-US,en;q=0.5",
    ),
    (
        "safari_macos",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
        "en-US,en;q=0.9",
    ),
    (
        "chrome_android",
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        "en-US,en;q=0.9",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variants_cover_gzip_escape_content_and_chunked() {
        let variants = body_variants("{\"email\":\"a@example.com\"}", "application/json");
        let names: Vec<&str> = variants.iter().map(|v| v.name.as_str()).collect();
        assert!(names.contains(&"gzip"));
        assert!(names.contains(&"json_escape"));
        assert!(names.contains(&"alt_content_type"));
        assert!(names.contains(&"chunked"));
        assert!(names.contains(&"key_order"));
        let gz = variants.iter().find(|v| v.name == "gzip").unwrap();
        assert!(gz.body.starts_with(&[0x1f, 0x8b]));
        assert!(gz.headers.iter().any(|(k, v)| k == "Content-Encoding" && v == "gzip"));
    }

    #[test]
    fn detects_cloudflare_body_filter_from_headers() {
        let headers = serde_json::json!({"cf-ray": "abc", "server": "cloudflare"});
        assert!(detect_body_filter(Some(403), &headers, "blocked"));
        assert!(!detect_body_filter(Some(200), &headers, "ok"));
        let app = serde_json::json!({"server": "nginx"});
        assert!(!detect_body_filter(Some(403), &app, "forbidden"));
    }

    #[test]
    fn pick_variant_skips_tried() {
        let variants = body_variants("{}", "application/json");
        let picked = pick_variant(&variants, &["alt_content_type".to_string()]).unwrap();
        assert_eq!(picked.name, "json_escape");
    }
}
