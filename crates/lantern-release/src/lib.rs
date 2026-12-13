//! Fail-closed verification of signed lantern releases.
//!
//! `lantern-release` (the signer) and `lantern update` (the installer) both go
//! through this module, so a release that `lantern-release verify` accepts is
//! exactly one the updater will install: there is no second implementation to
//! drift.
//!
//! The format, kept small on purpose so it can be re-read and re-audited:
//!
//! * `checksums.txt` - `sha256hex  <basename>` per line, sorted, newline
//!   terminated. It binds every asset in the release.
//! * `checksums.txt.sig` - a hex Ed25519 signature over the **sha256 digest of
//!   `checksums.txt` itself**. Only the list is signed; the list then binds the
//!   binaries. The signature asset is always named after the list, never after
//!   a binary.
//! * signing key file - hex of a 32-byte Ed25519 seed, mode `0600`. The
//!   private half never leaves that file; only the public half is ever printed
//!   and it is the half compiled into `lantern`
//!   (`EMBEDDED_RELEASE_KEYS` in `lantern-cli/src/update.rs`).

use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

/// A sha256 digest.
pub type Digest32 = [u8; 32];

/// The asset names the release is published with.
pub const CHECKSUMS_ASSET: &str = "checksums.txt";
/// `<CHECKSUMS_ASSET>.sig`.
pub const SIGNATURE_ASSET: &str = "checksums.txt.sig";

/// sha256 of a file, read in bounded chunks so a release binary larger than
/// memory is still verifiable.
pub fn sha256_file(path: &Path) -> Result<Digest32> {
    let mut file =
        std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf)
            .with_context(|| format!("reading {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

/// sha256 of bytes already in hand.
pub fn sha256_bytes(bytes: &[u8]) -> Digest32 {
    Sha256::digest(bytes).into()
}

/// Parse the trusted public keys: comma-separated hex, 32 bytes each. An
/// empty or whitespace-only string is an empty set, not an error - the caller
/// decides whether zero keys is fatal (it must be).
pub fn parse_trusted_keys(s: &str) -> Result<Vec<VerifyingKey>> {
    let mut keys = Vec::new();
    for raw in s.split(',') {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let bytes = hex::decode(raw)
            .map_err(|_| anyhow!("release key `{}` is not valid hex", truncate(raw, 16)))?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("release key `{}` is not 32 bytes", truncate(raw, 16)))?;
        keys.push(VerifyingKey::from_bytes(&arr).map_err(|_| {
            anyhow!(
                "release key `{}` is not an Ed25519 public key",
                truncate(raw, 16)
            )
        })?);
    }
    Ok(keys)
}

/// Parse `checksums.txt` into `basename -> hex digest`. A line that is not
/// `digest  name` is refused rather than silently skipped: a list that half
/// parses is a list that can be made to bind the wrong file.
pub fn parse_checksums(text: &str) -> Result<BTreeMap<String, String>> {
    let mut table = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let (digest, name) = line
            .split_once(|c: char| c.is_whitespace())
            .ok_or_else(|| anyhow!("checksums line {} is not `digest  name`", i + 1))?;
        let name = name.trim_start();
        if name.is_empty() || digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("checksums line {} is not `digest  name`", i + 1);
        }
        if table
            .insert(name.to_string(), digest.to_ascii_lowercase())
            .is_some()
        {
            bail!("checksums list names `{name}` twice");
        }
    }
    Ok(table)
}

/// Verify the detached signature over a digest, against any trusted key.
///
/// Fails closed: no key, a malformed signature, or a signature that checks
/// out under none of them is an error.
pub fn verify_detached(digest: &Digest32, sig_hex: &str, keys: &[VerifyingKey]) -> Result<()> {
    if keys.is_empty() {
        bail!("no release key is trusted by this binary");
    }
    let raw = hex::decode(sig_hex.trim()).map_err(|_| anyhow!("the signature is not valid hex"))?;
    let sig = Signature::from_slice(&raw).map_err(|_| anyhow!("the signature is not 64 bytes"))?;
    for key in keys {
        if key.verify_strict(digest, &sig).is_ok() {
            return Ok(());
        }
    }
    Err(anyhow!(
        "no trusted release key signed it (the list was signed by a key this binary does not trust)"
    ))
}

/// Verify one file against the entry the signed list gives it.
pub fn verify_checksum(path: &Path, expected: Option<&str>) -> Result<()> {
    let expected = expected.with_context(|| {
        format!(
            "{}: not named by the signed checksum list",
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        )
    })?;
    let got = hex::encode(sha256_file(path)?);
    if got != expected.to_ascii_lowercase() {
        bail!(
            "{}: checksum mismatch (the list says {}, the file hashes to {})",
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            expected,
            got
        );
    }
    Ok(())
}

fn truncate(s: &str, n: usize) -> &str {
    if s.len() <= n {
        return s;
    }
    let mut end = n;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Build a deterministic software bill of materials from a `Cargo.lock`.
///
/// One package entry per `[[package]]` block with its name, version and
/// source. Sorted by name/version so two builds of the same lock produce the
/// same bytes. This is published beside the signed binaries so an operator can
/// inventory a release without trusting the build host.
pub fn sbom_json(lock_text: &str) -> String {
    fn value(line: &str) -> String {
        line.trim().trim_matches('"').to_string()
    }
    fn esc(s: &str) -> String {
        s.replace('\\', "\\\\").replace('"', "\\\"")
    }

    let mut packages: Vec<(String, String, String)> = Vec::new();
    let mut current: Option<(String, String, String)> = None;
    for line in lock_text.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            if let Some(p) = current.take() {
                packages.push(p);
            }
            current = Some((String::new(), String::new(), String::new()));
            continue;
        }
        let Some(pkg) = current.as_mut() else {
            continue;
        };
        if let Some(v) = trimmed.strip_prefix("name = ") {
            if pkg.0.is_empty() {
                pkg.0 = value(v);
            }
        } else if let Some(v) = trimmed.strip_prefix("version = ") {
            if pkg.1.is_empty() {
                pkg.1 = value(v);
            }
        } else if let Some(v) = trimmed.strip_prefix("source = ") {
            if pkg.2.is_empty() {
                pkg.2 = value(v);
            }
        }
    }
    if let Some(p) = current.take() {
        packages.push(p);
    }
    packages.retain(|(name, _, _)| !name.is_empty());
    packages.sort();

    let mut out = String::from("{\n  \"format\": \"lantern-sbom/v1\",\n  \"packages\": [\n");
    for (i, (name, version, source)) in packages.iter().enumerate() {
        out.push_str(&format!(
            "    {{\"name\":\"{}\",\"version\":\"{}\",\"source\":\"{}\"}}{}\n",
            esc(name),
            esc(version),
            esc(source),
            if i + 1 < packages.len() { "," } else { "" }
        ));
    }
    out.push_str("  ]\n}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn temp_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("lantern-rel-{}-{}", std::process::id(), name));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn a_signed_list_verifies_and_a_tampered_one_does_not() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let digest = sha256_bytes(b"one two three");
        let sig = hex::encode(key.sign(&digest).to_bytes());

        let keys = vec![key.verifying_key()];
        verify_detached(&digest, &sig, &keys).expect("the real signature verifies");

        let forged = sha256_bytes(b"one two threee");
        assert!(
            verify_detached(&forged, &sig, &keys).is_err(),
            "wrong digest must fail"
        );

        let other = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        assert!(
            verify_detached(&digest, &sig, &[other]).is_err(),
            "a key that did not sign it must fail"
        );
        assert!(
            verify_detached(&digest, &sig, &[]).is_err(),
            "no keys must fail closed"
        );
    }

    #[test]
    fn checksums_parse_is_strict() {
        let ok = parse_checksums(&format!("{}  lantern\n", "a".repeat(64))).unwrap();
        assert_eq!(ok.len(), 1);
        assert!(parse_checksums("not-a-digest  lantern\n").is_err());
        assert!(parse_checksums(&format!("{}  lantern\n", "a".repeat(64)))
            .unwrap()
            .contains_key("lantern"));
        assert!(
            parse_checksums("").is_ok(),
            "an empty list is well-formed, just empty"
        );
        assert!(
            parse_checksums(&format!("{}  a\n{}  a\n", "a".repeat(64), "b".repeat(64))).is_err(),
            "a list that names a file twice is refused"
        );
    }

    #[test]
    fn checksum_verification_matches_the_list() {
        let f = temp_file("binary", b"#!binary");
        let digest = hex::encode(sha256_file(&f).unwrap());
        verify_checksum(&f, Some(digest.as_str())).expect("matching digest passes");
        assert!(
            verify_checksum(&f, None).is_err(),
            "unnamed file is refused"
        );
        assert!(
            verify_checksum(&f, Some(&"0".repeat(64))).is_err(),
            "wrong digest fails"
        );
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn trusted_keys_are_comma_separated_hex() {
        let key = SigningKey::from_bytes(&[3u8; 32]).verifying_key();
        let hex_key = hex::encode(key.to_bytes());
        let keys = parse_trusted_keys(&format!(", {hex_key},")).unwrap();
        assert_eq!(keys.len(), 1);
        assert!(parse_trusted_keys("").unwrap().is_empty());
        assert!(parse_trusted_keys("zz").is_err());
        assert!(
            parse_trusted_keys("abcd").is_err(),
            "a short key is refused"
        );
    }

    #[test]
    fn sbom_lists_lock_packages_sorted() {
        let lock = r#"
[[package]]
name = "zeta"
version = "1.0.0"
source = "registry+https://example.test"

[[package]]
name = "alpha"
version = "0.2.0"
source = ""
"#;
        let json = sbom_json(lock);
        assert!(json.contains("\"format\": \"lantern-sbom/v1\""));
        assert!(json.contains("\"name\":\"alpha\""));
        assert!(json.contains("\"name\":\"zeta\""));
        assert!(
            json.find("alpha").unwrap() < json.find("zeta").unwrap(),
            "packages are sorted by name"
        );
    }
}
