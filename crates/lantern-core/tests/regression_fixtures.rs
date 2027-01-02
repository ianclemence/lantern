use lantern_core::evidence::EvidenceVault;
use lantern_core::ops::{classify_response_with_headers, extract_auth0_user_ids};
use std::fs;
use std::path::Path;

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name);
    fs::read_to_string(path).expect("fixture")
}

#[test]
fn cloudflare_block_and_challenge_are_first_class() {
    let headers = serde_json::json!({"server":"cloudflare","cf-ray":"8abc123","content-type":"text/html"});
    let block = classify_response_with_headers(Some(403), Some(&headers), &fixture("cloudflare_block.html"), None);
    assert!(block.blockers.iter().any(|b| b.as_str() == "waf_block"));
    let challenge = classify_response_with_headers(Some(403), Some(&headers), &fixture("cloudflare_challenge.html"), None);
    assert!(challenge.blockers.iter().any(|b| b.as_str() == "cf_challenge"));
    let mitigated = serde_json::json!({"server":"cloudflare","cf-mitigated":"challenge"});
    let r = classify_response_with_headers(Some(403), Some(&mitigated), "ok", None);
    assert!(r.blockers.iter().any(|b| b.as_str() == "cf_challenge"));
}

#[test]
fn turnstile_app_version_and_session_fixtures() {
    let t = classify_response_with_headers(Some(403), None, &fixture("turnstile.json"), None);
    assert!(t.blockers.iter().any(|b| b.as_str() == "turnstile"));
    let a = classify_response_with_headers(Some(403), None, &fixture("needs_newer_app.json"), None);
    assert!(a.blockers.iter().any(|b| b.as_str() == "app_version"));
    let s = classify_response_with_headers(Some(401), None, &fixture("invalid_session.json"), None);
    assert!(s.blockers.iter().any(|b| b.as_str() == "session_expired"));
    assert!(s.blockers.iter().any(|b| b.as_str() == "stale_token"));
}

#[test]
fn grpc_status_16_and_auth0_user_id_fixtures() {
    let headers = serde_json::json!({"grpc-status":"16","grpc-message":"invalid session"});
    let g = classify_response_with_headers(Some(200), Some(&headers), &fixture("grpc_status16.txt"), None);
    assert!(g.blockers.iter().any(|b| b.as_str() == "grpc_error"));
    let signup = fixture("auth0_signup.json");
    let ids = extract_auth0_user_ids(&signup);
    assert_eq!(ids, vec!["user-5f8a9b2c3d4e5f6a7b8c9d0e".to_string()]);
}

#[test]
fn rate_limit_1015_and_env_leak_fixtures() {
    let headers = serde_json::json!({"server":"cloudflare","cf-ray":"8abc123"});
    let r = classify_response_with_headers(Some(429), Some(&headers), &fixture("rate_limit_1015.html"), None);
    assert!(r.blockers.iter().any(|b| b.as_str() == "rate_limit"));
    let root = std::env::temp_dir().join(format!("lantern-fixture-env-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let vault = EvidenceVault::new(&root);
    let body = fixture("env_leak.dotenv");
    let records = vault.register_secrets_from(&body).unwrap();
    let names: Vec<&str> = records.iter().map(|r| r.name.as_str()).collect();
    assert!(names.contains(&"ops_hmac_key"));
    assert!(names.contains(&"sso_password"));
    assert!(names.contains(&"stripe_secret"));
    assert_eq!(vault.substitute("${secret:ops_hmac_key}"), "super_secret_hmac_123456");
    let violations = lantern_core::invariants::check_secret_projection(&root);
    assert!(violations.is_empty(), "{violations:?}");
    let redacted = fs::read_to_string(vault.redacted_secrets_path()).unwrap();
    assert!(!redacted.contains("super_secret_hmac_123456"));
    let _ = fs::remove_dir_all(root);
}
