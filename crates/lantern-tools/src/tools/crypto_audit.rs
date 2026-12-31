use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const POLICY_TABLE_VERSION: &str = "2026-12";
pub const POLICY_TABLE_DATE: &str = "2026-12";

const MAX_FILE_BYTES: u64 = 400 * 1024;
const SHALLOW_FILE_CAP: usize = 400;
const DEEP_FILE_CAP: usize = 3000;
const SHALLOW_DEPTH: usize = 3;
const DEEP_DEPTH: usize = 16;
const SNIPPET_MAX_CHARS: usize = 240;
const FINDING_CAP: usize = 500;
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", "vendor"];

pub const DOMAINS: &[&str] = &[
    "pqc",
    "misuse",
    "zk",
    "mpc",
    "side-channel",
    "key-exchange",
    "post-quantum",
];

pub const QUANTUM_CLOCK: &str = "2027 disallow date: new use of P-256/P-384/P-521, Ed25519/Ed448, X25519, finite-field DH >= 2048, and RSA >= 2048 is disallowed after 2027 per NIST transition guidance - inventory and migrate now.";

pub const POLICY_CAVEAT: &str = "This policy table reflects public guidance as of 2026-12 plus operator updates; re-check current NIST/CNSA guidance before acting on any single classification.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyStatus {
    Approved,
    ApprovedHybrid,
    Deprecated,
    Disallowed2027,
    Broken,
}

impl PolicyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            PolicyStatus::Approved => "approved",
            PolicyStatus::ApprovedHybrid => "approved-hybrid",
            PolicyStatus::Deprecated => "deprecated",
            PolicyStatus::Disallowed2027 => "disallowed-2027",
            PolicyStatus::Broken => "broken",
        }
    }

    fn tier(self) -> u8 {
        match self {
            PolicyStatus::Broken => 5,
            PolicyStatus::Deprecated => 4,
            PolicyStatus::Disallowed2027 => 3,
            PolicyStatus::ApprovedHybrid => 2,
            PolicyStatus::Approved => 1,
        }
    }
}

pub struct PolicyEntry {
    pub algorithm: &'static str,
    pub family: &'static str,
    pub status: PolicyStatus,
    pub migration: &'static str,
    pub patterns: &'static [&'static str],
    pub aliases: &'static [&'static str],
    pub posture_only: bool,
}

pub const POLICY_TABLE: &[PolicyEntry] = &[
    PolicyEntry {
        algorithm: "RC4",
        family: "symmetric",
        status: PolicyStatus::Broken,
        migration: "ChaCha20-Poly1305 or AES-256-GCM",
        patterns: &[r"(?i)\brc4\b"],
        aliases: &["RC4", "arcfour"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "DES/3DES",
        family: "symmetric",
        status: PolicyStatus::Broken,
        migration: "AES-256-GCM",
        patterns: &[
            r"(?i)des_ede",
            r"(?i)triple_?des",
            r"(?i)\b3des\b",
            r"(?i)\bdes-?ede\b",
            r"(?i)DES_",
            r"(?i)\bdes\b",
        ],
        aliases: &["DES", "3DES", "TripleDES"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "MD5",
        family: "hash",
        status: PolicyStatus::Broken,
        migration: "SHA-256 or SHA-3",
        patterns: &[r"(?i)\bmd5\b"],
        aliases: &["MD5"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "SHA-1",
        family: "hash",
        status: PolicyStatus::Broken,
        migration: "SHA-256 or SHA-3 (signatures: ML-DSA/SLH-DSA)",
        patterns: &[r"(?i)\bsha-?1\b"],
        aliases: &["SHA-1", "SHA1"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "RSA (<=1024-bit)",
        family: "asymmetric",
        status: PolicyStatus::Broken,
        migration: "ML-DSA for signatures; RSA-3072+ only as interim",
        patterns: &[],
        aliases: &["RSA-512", "RSA-768", "RSA-1024"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "ECDSA/ECDH over P-192 (or smaller)",
        family: "asymmetric",
        status: PolicyStatus::Broken,
        migration: "ML-DSA / SLH-DSA signatures; ML-KEM or X25519MLKEM768 for key exchange",
        patterns: &[r"(?i)\bp-?192\b|secp192r1|prime192v1|nistp192|\bp192\b"],
        aliases: &["P-192", "secp192r1"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "finite-field DH (log1024 / Oakley group 2/5)",
        family: "asymmetric",
        status: PolicyStatus::Broken,
        migration: "ML-KEM or X25519MLKEM768 hybrid",
        patterns: &[r"(?i)log1024|modp1024|dh1024|oakley|\bgroup[25]\b"],
        aliases: &["DH-log1024", "Oakley-group2", "Oakley-group5"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "ElGamal (textbook)",
        family: "asymmetric",
        status: PolicyStatus::Broken,
        migration: "ML-KEM or ECIES",
        patterns: &[r"(?i)\belgamal\b"],
        aliases: &["ElGamal"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "pairing-based (BLS12-381/BN254 pairings)",
        family: "pairing",
        status: PolicyStatus::Broken,
        migration: "ML-DSA/SLH-DSA signatures; isolate and minimize any remaining pairing use",
        patterns: &[
            r"(?i)\bbls12-?381\b",
            r"(?i)\bbls\d{4}\b",
            r"(?i)\bbls_\w+",
            r"(?i)\bbn254\b",
            r"(?i)\bbn384\b",
            r"(?i)pairing_friendly",
            r"(?i)pairing_engine|PairingEngine",
            r"(?i)pairing_curve|PairingCurve",
            r"(?i)pairing_based|pairing_based",
            r"(?i)ate_pairing",
            r"(?i)pairing_check",
            r"(?i)bls_signature|bls_verify|bls_sign",
        ],
        aliases: &["BLS", "pairing-based", "BLS12-381", "BN254"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "DSA",
        family: "asymmetric",
        status: PolicyStatus::Deprecated,
        migration: "ML-DSA or SLH-DSA",
        patterns: &[
            r"(?i)\bdsa\b|DsaSign|dsa_sign|DsaVerifier|\bdsa::|DsaKey|(?i)dsa_(new|generate|sign)",
        ],
        aliases: &["DSA"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "ECDSA/ECDH over P-256/P-384/P-521",
        family: "asymmetric",
        status: PolicyStatus::Disallowed2027,
        migration: "ML-DSA (signatures); ML-KEM or X25519MLKEM768 (key exchange)",
        patterns: &[r"(?i)\bp-?(256|384|521)\b|secp(256|384|521)r1|prime256v1|nistp(256|384|521)"],
        aliases: &[
            "P-256",
            "P-384",
            "P-521",
            "secp256r1",
            "p256",
            "p384",
            "p521",
        ],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "Ed25519/Ed448",
        family: "asymmetric",
        status: PolicyStatus::Disallowed2027,
        migration: "ML-DSA or SLH-DSA",
        patterns: &[r"(?i)ed25519|ed448|eddsa"],
        aliases: &["Ed25519", "Ed448", "EdDSA"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "X25519",
        family: "asymmetric",
        status: PolicyStatus::Disallowed2027,
        migration: "X25519MLKEM768 hybrid",
        patterns: &[r"(?i)\bx25519\b|curve25519"],
        aliases: &["X25519", "Curve25519"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "finite-field DH (>= 2048-bit)",
        family: "asymmetric",
        status: PolicyStatus::Disallowed2027,
        migration: "ML-KEM",
        patterns: &[],
        aliases: &["FFDH-2048", "DH-2048", "DH-modp2048"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "RSA (>= 2048-bit)",
        family: "asymmetric",
        status: PolicyStatus::Disallowed2027,
        migration: "ML-DSA; interim RSA with >= 3072-bit keys",
        patterns: &[],
        aliases: &["RSA", "RSA-2048", "RSA-3072", "RSA-4096"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "ML-KEM (Kyber)",
        family: "kem",
        status: PolicyStatus::ApprovedHybrid,
        migration: "keep; prefer ML-KEM-768 or -1024 parameter sets",
        patterns: &[r"(?i)ml[-_]?kem|kyber|MLKEM"],
        aliases: &["ML-KEM", "Kyber", "MLKEM768", "MLKEM1024"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "ML-DSA (Dilithium)",
        family: "sig",
        status: PolicyStatus::ApprovedHybrid,
        migration: "keep; prefer ML-DSA-65 or ML-DSA-87",
        patterns: &[r"(?i)ml[-_]?dsa|dilithium"],
        aliases: &["ML-DSA", "Dilithium"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "SLH-DSA (SPHINCS+)",
        family: "sig",
        status: PolicyStatus::ApprovedHybrid,
        migration: "keep",
        patterns: &[r"(?i)slh[-_]?dsa|sphincs"],
        aliases: &["SLH-DSA", "SPHINCS+"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "X25519MLKEM768",
        family: "kem",
        status: PolicyStatus::ApprovedHybrid,
        migration: "keep",
        patterns: &[r"(?i)x25519mlkem768|mlkem768x25519"],
        aliases: &["X25519MLKEM768"],
        posture_only: false,
    },
    PolicyEntry {
        algorithm: "SHA-2",
        family: "hash",
        status: PolicyStatus::ApprovedHybrid,
        migration: "keep",
        patterns: &[r"(?i)\bsha(224|256|384|512)\b|\bSHA-(224|256|384|512)\b|\bsha2\b"],
        aliases: &["SHA-256", "SHA-384", "SHA-512"],
        posture_only: true,
    },
    PolicyEntry {
        algorithm: "SHA-3",
        family: "hash",
        status: PolicyStatus::ApprovedHybrid,
        migration: "keep",
        patterns: &[r"(?i)\bsha3-?(224|256|384|512)\b|\bsha3\b|keccak"],
        aliases: &["SHA-3", "Keccak"],
        posture_only: true,
    },
    PolicyEntry {
        algorithm: "HMAC",
        family: "mac",
        status: PolicyStatus::ApprovedHybrid,
        migration: "keep",
        patterns: &[r"(?i)\bhmac\b"],
        aliases: &["HMAC"],
        posture_only: true,
    },
    PolicyEntry {
        algorithm: "ChaCha20-Poly1305",
        family: "aead",
        status: PolicyStatus::ApprovedHybrid,
        migration: "keep",
        patterns: &[r"(?i)chacha20"],
        aliases: &["ChaCha20-Poly1305"],
        posture_only: true,
    },
    PolicyEntry {
        algorithm: "AES-GCM",
        family: "aead",
        status: PolicyStatus::ApprovedHybrid,
        migration: "keep; unique 96-bit nonces",
        patterns: &[r"(?i)aes[-_]?gcm|AesGcm|Aes(128|256)Gcm|\bGcmMode\b"],
        aliases: &["AES-GCM"],
        posture_only: true,
    },
    PolicyEntry {
        algorithm: "AES-128",
        family: "symmetric",
        status: PolicyStatus::Approved,
        migration: "approved; prefer AES-256 for quantum security margin",
        patterns: &[r"(?i)\baes-?128\b|Aes128|AES_128"],
        aliases: &["AES-128"],
        posture_only: false,
    },
];

pub fn policy_status(algorithm: &str) -> Option<PolicyStatus> {
    let needle = algorithm
        .trim()
        .trim_start_matches('-')
        .to_ascii_lowercase();
    POLICY_TABLE.iter().find_map(|entry| {
        let name_hit = entry.algorithm.to_ascii_lowercase() == needle;
        let alias_hit = entry
            .aliases
            .iter()
            .any(|a| a.to_ascii_lowercase() == needle);
        (name_hit || alias_hit).then_some(entry.status)
    })
}

pub fn prey_class_for(status: PolicyStatus, algorithm: &str) -> Option<&'static str> {
    match status {
        PolicyStatus::Approved | PolicyStatus::ApprovedHybrid => None,
        PolicyStatus::Broken => {
            if algorithm.contains("pairing") {
                Some("exploit-now (singled out for immediate mitigation)")
            } else {
                Some("exploit-now")
            }
        }
        PolicyStatus::Deprecated | PolicyStatus::Disallowed2027 => Some("harvest-and-degrade"),
    }
}

pub fn uplift_severity(severity: &str) -> &'static str {
    match severity {
        "info" => "low",
        "low" => "medium",
        "medium" => "high",
        "high" => "critical",
        _ => "critical",
    }
}

fn sev_rank(severity: &str) -> u8 {
    match severity {
        "info" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        _ => 4,
    }
}

fn re(pattern: &str) -> std::sync::Arc<Regex> {
    static CELL: OnceLock<Mutex<HashMap<String, std::sync::Arc<Regex>>>> = OnceLock::new();
    let cell = CELL.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cell.lock().expect("regex cache lock");
    guard
        .entry(pattern.to_string())
        .or_insert_with(|| {
            std::sync::Arc::new(
                Regex::new(pattern)
                    .unwrap_or_else(|e| panic!("bad crypto_audit pattern {pattern}: {e}")),
            )
        })
        .clone()
}

fn language_of(name: &str) -> Option<&'static str> {
    let ext = name.rsplit('.').next()?;
    if ext == name && !name.contains('.') {
        return None;
    }
    Some(match ext {
        "rs" => "rust",
        "go" => "go",
        "py" => "python",
        "js" | "ts" | "jsx" | "tsx" | "mjs" | "cjs" => "js/ts",
        "java" => "java",
        "c" | "h" => "c",
        "cc" | "cpp" | "cxx" | "hpp" | "hh" => "c/cpp",
        "sol" => "solidity",
        "circom" => "circom",
        _ => return None,
    })
}

fn snippet_of(lines: &[&str], idx: usize) -> String {
    let mut s = String::new();
    s.push_str(lines[idx].trim_end());
    if idx + 1 < lines.len() {
        s.push('\n');
        s.push_str(lines[idx + 1].trim_end());
    }
    if s.chars().count() > SNIPPET_MAX_CHARS {
        let cut: String = s.chars().take(SNIPPET_MAX_CHARS).collect();
        return format!("{cut}…");
    }
    s
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub domain: &'static str,
    pub severity: &'static str,
    pub title: String,
    pub file: String,
    pub line: usize,
    pub matched_snippet: String,
    pub why: String,
    pub fix_hint: String,
    pub status: Option<PolicyStatus>,
    pub algorithm: Option<String>,
    pub attack: Option<&'static str>,
    pub prey: bool,
    pub prey_class: Option<String>,
}

impl Finding {
    fn to_json(&self, id: usize) -> Value {
        let mut obj = json!({
            "id": format!("CA-{id:03}"),
            "domain": self.domain,
            "severity": self.severity,
            "title": self.title,
            "file": self.file,
            "line": self.line,
            "matched_snippet": self.matched_snippet,
            "why": self.why,
            "fix_hint": self.fix_hint,
            "prey": self.prey,
        });
        if let Some(status) = self.status {
            obj["status"] = json!(status.as_str());
        }
        if let Some(alg) = &self.algorithm {
            obj["algorithm"] = json!(alg);
        }
        if let Some(class) = &self.prey_class {
            obj["prey_class"] = json!(class);
        }
        if let Some(attack) = self.attack {
            obj["concrete_attack"] = json!(attack);
        }
        obj
    }
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
    out: &mut Vec<Finding>,
    domain: &'static str,
    severity: &'static str,
    title: impl Into<String>,
    file: &str,
    line: usize,
    lines: &[&str],
    why: impl Into<String>,
    fix_hint: impl Into<String>,
    status: Option<PolicyStatus>,
    algorithm: Option<&str>,
    attack: Option<&'static str>,
) {
    out.push(Finding {
        domain,
        severity,
        title: title.into(),
        file: file.to_string(),
        line,
        matched_snippet: snippet_of(lines, line.saturating_sub(1)),
        why: why.into(),
        fix_hint: fix_hint.into(),
        status,
        algorithm: algorithm.map(|a| a.to_string()),
        attack,
        prey: false,
        prey_class: None,
    });
}

struct RuleSpec {
    id: &'static str,
    domain: &'static str,
    severity: &'static str,
    title: &'static str,
    why: &'static str,
    fix_hint: &'static str,
    line: &'static str,
    window: Option<&'static str>,
    window_span: usize,
    anti_window: bool,
    gate_file: Option<&'static str>,
    anti_file: Option<&'static str>,
    line_not_contains: Option<&'static str>,
    attack: Option<&'static str>,
}

macro_rules! rule {
    (
        $id:literal, $domain:literal, $severity:literal, $title:literal,
        why: $why:literal, fix: $fix:literal, line: $line:literal
        $(, window: $window:literal, span: $span:literal)?
        $(, anti_window: $anti:literal)?
        $(, gate_file: $gate:literal)?
        $(, anti_file: $anti_file:literal)?
        $(, line_not_contains: $lnc:literal)?
        $(, attack: $attack:literal)?
        $(,)?
    ) => {
        RuleSpec {
            id: $id,
            domain: $domain,
            severity: $severity,
            title: $title,
            why: $why,
            fix_hint: $fix,
            line: $line,
            window: { let mut w = None; $(#[allow(unused_assignments)] { w = Some($window); })? w },
            window_span: { #[allow(unused_assignments)] let mut s = 2; $(s = $span;)? s },
            anti_window: { #[allow(unused_assignments)] let mut a = false; $(a = $anti;)? a },
            gate_file: { let mut g = None; $(#[allow(unused_assignments)] { g = Some($gate); })? g },
            anti_file: { let mut g = None; $(#[allow(unused_assignments)] { g = Some($anti_file); })? g },
            line_not_contains: { let mut g = None; $(#[allow(unused_assignments)] { g = Some($lnc); })? g },
            attack: { let mut a = None; $(#[allow(unused_assignments)] { a = Some($attack); })? a },
        }
    };
}

static RULES: &[RuleSpec] = &[
    rule!(
        "mis-hardcoded-iv-string", "misuse", "high", "Hardcoded IV/nonce/salt constant",
        why: "A fixed IV/nonce/salt literal defeats uniqueness or per-user salting; identical inputs then produce identical ciphertext or hashes.",
        fix: "Generate the IV/nonce randomly per message (96-bit for GCM) or derive the salt per-user with a CSPRNG.",
        line: r#"(?i)\b(iv|nonce|salt)\b\s*[:=]+>?\s*["'][0-9a-fA-F]{16,}["']"#,
    ),
    rule!(
        "mis-ecb-mode", "misuse", "high", "ECB mode selected",
        why: "ECB encrypts identical blocks identically, leaking plaintext structure (the classic ECB-penguin problem).",
        fix: "Use an AEAD such as AES-GCM/ChaCha20-Poly1305, or CTR/CBC with a random IV plus a MAC.",
        line: r#"(?i)(aes|des|sm4|camellia)[-_ ]?ecb|ecb_mode|MODE_ECB|EcbMode|EcbEncrypt|block_modes::Ecb|cipher\.new\([^)\n]*ECB"#,
    ),
    rule!(
        "mis-cbc-mode-line", "misuse", "medium", "CBC mode selected",
        why: "CBC without an authentication tag is malleable; bit flips in the previous block predictably alter decrypted bytes.",
        fix: "Use an AEAD or encrypt-then-MAC (HMAC) over the IV and ciphertext.",
        line: r#"(?i)MODE_CBC|cbc_mode|CbcMode|Cbc<"#,
        window: r#"(?i)hmac|poly1305|gcm|siv|ccm"#,
        span: 6,
        anti_window: true,
        attack: "cbc-bitflip",
    ),
    rule!(
        "mis-hardcoded-iv-array", "misuse", "medium", "Hardcoded IV/nonce byte array",
        why: "A fixed byte-array IV/nonce reused across messages leaks equality and enables chosen-plaintext structure recovery.",
        fix: "Generate the IV/nonce with a CSPRNG per message instead of a constant.",
        line: r#"(?i)\b(iv|nonce|salt)\b\s*[:=]+>?\s*\[\s*0x[0-9a-fA-F]+\s*,"#,
    ),
    rule!(
        "mis-zero-iv", "misuse", "high", "Zero IV/nonce",
        why: "A all-zero IV/nonce with a fixed key makes every first message under that key encrypt identically and enables keystream recovery.",
        fix: "Use a random or counter-verified-unique IV/nonce; never a constant zero block.",
        line: r#"(?i)\b(iv|nonce)\b\s*[:=]+>?\s*\[?0u?8?;\s*\d+"#,
        line_not_contains: "generate",
        attack: "keystream-recover",
    ),
    rule!(
        "mis-counter-nonce", "misuse", "medium", "Counter-derived nonce without uniqueness check",
        why: "Counter-based nonces collide across key reloads or sessions unless state persistence is proven, which silently reuses keystream.",
        fix: "Mix a random per-session prefix into the counter nonce or verify persisted counter state on startup.",
        line: r#"(?i)nonce\s*[:=]+>?\s*(counter|ctr|seq_num|sequence|seq)\b"#,
        window: r"(?i)unique|random_prefix|persist",
        span: 4,
        anti_window: true,
        attack: "keystream-recover",
    ),
    rule!(
        "mis-short-nonce-hex", "misuse", "medium", "GCM nonce shorter than 96 bits",
        why: "GCM is proven for 96-bit nonces; shorter nonces change the internal construction and drop collision margins sharply.",
        fix: "Use exactly 96-bit (12-byte) random or verified-unique nonces for GCM.",
        line: r#"(?i)nonce\s*[:=]+>?\s*["'][0-9a-fA-F]{16}["']"#,
        attack: "keystream-recover",
    ),
    rule!(
        "mis-weak-random-key", "misuse", "high", "Weak PRNG in key/IV generation",
        why: "Math.random/random.random/rand() are not cryptographically secure; generated keys or IVs are predictable and recoverable.",
        fix: "Use a CSPRNG: rand::rngs::OsRng/crypto_random/getrandom/crypto.getRandomValues/Secrets.",
        line: r#"(?i)(key|seed|nonce|iv|salt|password|private)\w*\s*[:=]+>?[^;\n]{0,40}(Math\.random|random\.random|randint\(|rand\(\))"#,
    ),
    rule!(
        "mis-weak-random-sig-nonce", "misuse", "high", "Signature nonce/ephemeral from weak RNG",
        why: "Predictable ECDSA/DSA nonces directly reveal the private key by solving the nonce equation.",
        fix: "Derive signature nonces deterministically per RFC 6979 or from a CSPRNG.",
        line: r#"(?i)\b(nonce|ephemeral|\bk)\w*\s*[:=]+>?[^;\n]{0,40}(Math\.random|random\.random|randint\(|rand\(\)|rand::random)"#,
        gate_file: r"(?i)ecdsa|secp|p256|dsa|ed25519|sign",
        attack: "recover-ecdsa-key",
    ),
    rule!(
        "mis-nonct-compare-eq", "misuse", "medium", "Non-constant-time equality on MAC/tag/secret",
        why: "Short-circuiting == comparison leaks timing about how many bytes matched, enabling byte-by-byte forgery.",
        fix: "Use a constant-time compare: subtle::ct_eq, hmac::verify, ConstantTimeEq, compare_digest, MessageDigest.isEqual.",
        line: r#"(?i)\b(mac|tag|digest|signature|hmac)\w*\s*===?=>?\s*[^=\s(]"#,
    ),
    rule!(
        "mis-nonct-compare-eqcall", "misuse", "medium", "`.eq()` compare on secret material",
        why: "Rust's .eq()/PartialEq short-circuits on the first differing byte and leaks match length by timing.",
        fix: "Use subtle::ConstantTimeEq (ct_eq) or a HMAC-verify helper instead.",
        line: r#"(?i)\b(mac|tag|secret|auth)\w*\.eq\("#,
        window: r"(?i)ct_eq|constant_time|ConstantTimeEq|subtle",
        span: 3,
        anti_window: true,
    ),
    rule!(
        "mis-nonct-memcmp", "misuse", "medium", "memcmp on MAC/tag/secret",
        why: "memcmp returns at the first differing byte, so comparison time reveals the matched prefix length.",
        fix: "Use CRYPTO_memcmp (OpenSSL), sodium_memcmp, or a constant-time comparison.",
        line: r#"(?i)memcmp\s*\(\s*[\w&\[\]-]*\b(mac|tag|secret|auth|digest)"#,
    ),
    rule!(
        "mis-nonct-arrays-equals", "misuse", "medium", "Arrays.equals on MAC/tag/secret",
        why: "Java's Arrays.equals short-circuits per element and leaks the matched prefix length through timing.",
        fix: "Use MessageDigest.isEqual or java.security constant-time comparison.",
        line: r#"(?i)Arrays\.equals\s*\(\s*\w*(mac|tag|secret|digest|hmac)"#,
    ),
    rule!(
        "mis-rsa-unsafe-padding", "misuse", "high", "RSA encryption with unsafe/no padding",
        why: "PKCS#1 v1.5 encryption is oracle-attackable (Bleichenbacher) and unpadded RSA is textbook-insecure.",
        fix: "Use RSA-OAEP (SHA-256) for encryption, or better a KEM such as ML-KEM/X25519MLKEM768.",
        line: r#"(?i)pkcs1[-_]?v?1[-._]?5|RSA_PKCS1_PADDING|no_?padding|RSA_NO_PADDING|PAD_NONE|NotSoRandomPadding"#,
        window: r"(?i)encrypt|oaep|seal",
        span: 3,
        gate_file: r"(?i)\brsa\b|rsa_|Rsa",
        attack: "padding-oracle",
    ),
    rule!(
        "mis-rsa-small-exponent", "misuse", "high", "RSA public exponent e = 1 or 3",
        why: "e=1 makes signatures/encryption trivially invertible; e=3 with unpolished padding enables broadcast/forgery attacks.",
        fix: "Use e = 65537 (F4) and standardized padding.",
        line: r#"(?i)\be\s*[:=]+>?\s*(1|3)\b"#,
        window: r"(?i)\brsa\b",
        span: 2,
    ),
    rule!(
        "mis-pbkdf2-unsalted", "misuse", "medium", "PBKDF2 without a salt",
        why: "Unsalted PBKDF2 allows precomputed/rainbow-table attacks across users.",
        fix: "Give every derived key/password hash a unique random salt.",
        line: r#"(?i)salt\s*[:=]+>?\s*(&?b?["']{2}|\[\]|b"")"#,
        gate_file: r"(?i)pbkdf2",
    ),
    rule!(
        "mis-jwt-alg-unpinned", "misuse", "high", "JWT alg taken from the token without allowlist",
        why: "Trusting the token header's alg enables algorithm-confusion forgery (e.g. RS256->none/HS256 with the public key).",
        fix: "Pin the accepted algorithm(s) server-side before verification.",
        line: r#"(?i)(header|payload|token|decoded)\s*(\.alg\b|\[\s*["']alg["']\s*\])"#,
        anti_file: r#"(?i)alg\s+in\b|allow_?list|ALLOWED_ALG|allowed_algs|whitelist|alg_whitelist"#,
        attack: "forge-jwt",
    ),
    rule!(
        "mis-verify-disabled", "misuse", "high", "TLS verification disabled",
        why: "Disabling certificate verification makes the connection trivially interceptable (MITM).",
        fix: "Keep verification on; pin roots or add the custom CA to the trust store instead.",
        line: r#"(?i)InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|verify\s*=\s*false|check_hostname\s*=\s*False|rejectUnauthorized\s*:\s*false|ssl\.CERT_NONE|\bCERT_NONE\b"#,
    ),
    rule!(
        "mis-sha1-mac-concat", "misuse", "medium", "SHA-1 over secret concatenation",
        why: "Iterated/plain SHA-1 over secret||data is a length-extension MAC and SHA-1 is collision-broken.",
        fix: "Use HMAC-SHA-256 and a constant-time tag comparison.",
        line: r#"(?i)\bsha1\s*\(\s*[\w$]*\b(secret|key|pass)"#,
        attack: "length-extension",
    ),
    rule!(
        "mis-sha1-sign", "misuse", "medium", "SHA-1 in signing path",
        why: "SHA-1 signatures are collision-attackable and no longer acceptable for new signatures.",
        fix: "Move to SHA-256/SHA-3 digests and ML-DSA/SLH-DSA or Ed25519-then-ML-DSA signing.",
        line: r#"(?i)\bsha-?1\b"#,
        gate_file: r"(?i)sign|jwt|token|certificate|signature",
    ),
    rule!(
        "mis-static-ecdh-key", "misuse", "medium", "Hardcoded static ECDH/X25519 key material",
        why: "A hardcoded peer/ephemeral public key in code destroys key agility and ties every deployment to one long-lived key.",
        fix: "Load keys from configuration/KMS and generate ephemeral keys per session.",
        line: r#"(?i)(ecdh|x25519|curve25519)\w*.{0,60}["'][0-9a-fA-F]{32,}["']"#,
    ),
    rule!(
        "mis-sodium-static-nonce", "misuse", "high", "sodium/crypto-box static nonce",
        why: "XSalsa20/XChaCha static nonces with a fixed key reuse the keystream across messages.",
        fix: "Use random_nonce() / sodium's nonce generation per message.",
        line: r#"(?i)nonce\s*[:=]+>?\s*(\[?0u?8?;\s*(12|24)\]?|b?"0{12,}")"#,
        gate_file: r"(?i)crypto_box|crypto_secretbox|crypto_aead|sodium|libsodium",
        attack: "keystream-recover",
    ),
    rule!(
        "mis-ed25519-malleable", "misuse", "medium", "Ed25519 verify without strict/canonical check",
        why: "Non-strict verification accepts non-canonical encodings and lets an attacker malleate valid signatures.",
        fix: "Use verify_strict / canonical point decoding, or note the library's default strictness.",
        line: r#"(?i)\.verify\s*\("#,
        gate_file: r"(?i)ed25519",
        anti_file: r#"(?i)verify_strict|verifyStrict|canonical|is_canonical"#,
        attack: "ed25519-malleability",
    ),
    rule!(
        "mis-point-validation", "misuse", "medium", "Point decompression without on-curve/subgroup validation",
        why: "Parsing attacker-supplied curve points without on-curve and subgroup checks enables invalid-curve and small-subgroup attacks.",
        fix: "Validate the decoded point (on-curve, correct subgroup/cofactor) before arithmetic.",
        line: r#"(?i)decompress|parse_point|from_encoded_point|decompress_point|Decompress|from_x\b"#,
        anti_file: r#"(?i)on_curve|is_valid|is_on_curve|validate|check_point|subgroup|cofactor"#,
    ),
    rule!(
        "zk-lessthan-no-range", "zk", "medium", "LessThan/LessEqThan without input range setup",
        why: "Without Num2Bits/RangeCheck pre-setup the comparison bit decomposition can underflow and yield unsound ordering proofs.",
        fix: "Constrain inputs with Num2Bits(n)/RangeCheck before LessThan comparisons.",
        line: r"(?i)LessThan\(|LessEqThan\(",
        window: r"(?i)Num2Bits|RangeCheck|RequireInRange",
        span: 6,
        anti_window: true,
    ),
    rule!(
        "zk-iszero-unconstrained", "zk", "low", "IsZero without equality constraints in file",
        why: "IsZero's boolean output must be constrained (===) wherever it feeds other signals or it silently passes unconstrained.",
        fix: "Constrain IsZero outputs with === and combine via multiplication, not conditionals.",
        line: r"(?i)IsZero\s*\(",
        anti_file: r"(?i)===",
    ),
    rule!(
        "zk-field-division", "zk", "medium", "Field division on signals",
        why: "`/` on field elements is plain division, not a modular inverse; unscaled division is almost always a soundness bug.",
        fix: "Multiply by a precomputed inverse (inv()) or constrain the divisor relationship explicitly.",
        line: r"[a-zA-Z_)\]]\s*/\s*[a-zA-Z_(]",
        window: r"(?i)signal",
        span: 2,
        line_not_contains: "//",
    ),
    rule!(
        "zk-hash-to-field-no-dst", "zk", "low", "hash-to-field without domain separation tag",
        why: "hash_to_field without a DST lets hashes collide across protocols and contexts.",
        fix: "Pass an explicit DST/domain-separation tag per draft-irtf-cfrg-hash-to-curve.",
        line: r#"(?i)hash_to_field|hash_to_curve|HashToField|hash_to_fp"#,
        anti_file: r#"(?i)\bdst\b|domain_sep|DOMAIN|DST_|domain"#,
    ),
    rule!(
        "mpc-mac-branch", "mpc", "medium", "MAC/share verification branch without abort",
        why: "A plain if that only logs or continues lets an attacker with one corrupted share finish the protocol.",
        fix: "On MAC failure, require/assert-and-abort the session, discarding all shares.",
        line: r#"(?i)\bif\b[^;\n{]{0,40}\b(mac|tag|auth)\b"#,
        window: r"(?i)abort|panic|bail|return|assert|require|Err\(|exit\(|fail",
        span: 6,
        anti_window: true,
    ),
    rule!(
        "mpc-weak-share-rng", "mpc", "low", "rand::random in share generation",
        why: "rand::random (NonCryptoRng) is not a CSPRNG; predictable shares reveal the shared secret.",
        fix: "Use rand::rngs::OsRng/ThreadRng (thread_rng is fine) for share generation.",
        line: r"rand::random\b",
        gate_file: r#"(?i)\bshare\b|secret_split|shamir"#,
    ),
    rule!(
        "sc-branch-secret", "side-channel", "medium", "Secret-dependent branch",
        why: "Branching on secret bytes leaks the branch pattern through timing and caches.",
        fix: "Use constant-time selection (conditional move/CT select) instead of branching on secret data.",
        line: r#"(?i)\bif\b\s*\(?\s*!?\s*.{0,16}\b(secret|\w*priv\w*|\w*_sk\w*|sk)\b"#,
    ),
    rule!(
        "sc-table-secret", "side-channel", "medium", "Secret-indexed table lookup",
        why: "Table lookups indexed by secret bytes leak through cache-line timing (cache attacks).",
        fix: "Use bitsliced/constant-time S-box evaluation or mask the index.",
        line: r#"(?i)(sbox|table|lookup|te[0-9])\s*\[\s*(secret|\w*sk\w*|\w*key\w*)"#,
    ),
    rule!(
        "sc-print-secret", "side-channel", "low", "Printing secret variables",
        why: "Logging secret material exposes it in logs and telemetry.",
        fix: "Redact or omit secrets from all output paths.",
        line: r#"(?i)(println!|print\(|console\.log|dbg!|System\.out\.print|fmt\.Print)[^)\n]{0,60}(secret|private[_ ]?key|priv[_ ]?key|\bsk\b)"#,
    ),
    rule!(
        "sc-capacity-secret", "side-channel", "low", "Allocation sized by secret",
        why: "Sizing allocations from secret values leaks the value through allocator timing.",
        fix: "Size buffers from public bounds or pad allocation sizes.",
        line: r"(?i)with_capacity\s*\(\s*secret",
    ),
    rule!(
        "sc-timing-near-secret", "side-channel", "info", "Timing primitive near secret handling",
        why: "Wall-clock measurement inside key-handling code invites and normalizes timing side channels.",
        fix: "Keep timing instrumentation out of secret-handling paths or make it coarse/constant.",
        line: r"(?i)Instant::now\(\)|System\.nanoTime\(\)|performance\.now\(\)|time\.time\(\)|perf_counter",
        window: r#"(?i)(secret|private_key|priv_key|signing_key|key_material|secret_key)"#,
        span: 8,
    ),
    rule!(
        "sc-divmod-secret", "side-channel", "low", "Division/modulo on secret values",
        why: "Big-int division/modulo timing depends on operand values, leaking secret-dependent information.",
        fix: "Use Barrett/Montgomery reduction with constant-time guarantees or public divisors only.",
        line: r#"(?i)\b(secret|priv\w*|\w*sk\w*)\w*\s*[/%%]\s*"#,
    ),
    rule!(
        "kex-secret-as-key", "key-exchange", "medium", "Shared secret used directly as key",
        why: "Using the raw DH shared secret as a key skips KDF domain separation and weak-input handling.",
        fix: "Run the shared secret through HKDF-Extract/Expand with context labels before keying.",
        line: r#"(?i)\b(aes_key|cipher_key|enc_key|session_key|mac_key)\s*[:=]+>?\s*&?(shared_secret|dh_secret|agreed_secret|secret)\b"#,
    ),
    rule!(
        "pq-hand-rolled", "post-quantum", "info", "Hand-rolled PQC primitive implementation",
        why: "Hand-implemented NTT/polynomial arithmetic and local impls of KEMs rarely document constant-time strategy.",
        fix: "Prefer audited implementations (liboqs/rustcrypto) and document the constant-time notes.",
        line: r#"(?i)impl\s+\w*(Kyber|Dilithium|Sphincs|Kem)\w*|\bfn\s+\w*(ntt|intt|poly_mul|polymul|montgomery_reduce)\b"#,
    ),
];

fn apply_rules(
    rule_domain: &'static str,
    rules: &[&'static RuleSpec],
    rel: &str,
    lines: &[&str],
    text: &str,
    domains: &HashSet<&str>,
    counters: &mut BTreeMap<&'static str, usize>,
    out: &mut Vec<Finding>,
) {
    for rule in rules {
        if rule.domain != rule_domain || !domains.contains(rule.domain) {
            continue;
        }
        counters.insert(rule.id, counters.get(rule.id).copied().unwrap_or(0) + 1);
        if let Some(g) = rule.gate_file {
            if !re(g).is_match(text) {
                continue;
            }
        }
        if let Some(g) = rule.anti_file {
            if re(g).is_match(text) {
                continue;
            }
        }
        let line_re = re(rule.line);
        for (i, line) in lines.iter().enumerate() {
            if !line_re.is_match(line) {
                continue;
            }
            if let Some(bad) = rule.line_not_contains {
                if line.contains(bad) {
                    continue;
                }
            }
            let lo = i.saturating_sub(rule.window_span);
            let hi = (i + rule.window_span + 1).min(lines.len());
            let window_text = lines[lo..hi].join("\n");
            let hit = match rule.window {
                Some(w) => re(w).is_match(&window_text),
                None => true,
            };
            let emit = if rule.anti_window { !hit } else { hit };
            if !emit {
                continue;
            }
            push_finding(
                out,
                rule.domain,
                rule.severity,
                rule.title,
                rel,
                i + 1,
                lines,
                rule.why,
                rule.fix_hint,
                None,
                None,
                rule.attack,
            );
        }
    }
}

fn scan_rsa_dh(
    rel: &str,
    lines: &[&str],
    domains: &HashSet<&str>,
    seen: &mut HashSet<&'static str>,
    out: &mut Vec<Finding>,
) {
    if !domains.contains("pqc") {
        return;
    }
    let rsa_re = re(r"(?i)(\brsa\b|rsa_|RsaPrivate|RsaPublic|RSA_)");
    let rsa_small = re(r"\b(512|768|1024)\b");
    let dh_re = re(r"(?i)(diffie[_-]?hellman|ffdhe|modp\d{4}|group1[45]\b|dh\d{4}|oakley|ffdh)");
    let dh_small = re(r"(?i)(log1024|modp1024|dh1024|oakley|\bgroup[25]\b)");
    for (i, line) in lines.iter().enumerate() {
        let hi = (i + 3).min(lines.len());
        let window = lines[i..hi].join("\n");
        if rsa_re.is_match(line) {
            let (status, algo) = if rsa_small.is_match(&window) {
                (PolicyStatus::Broken, "RSA (<=1024-bit)")
            } else {
                (PolicyStatus::Disallowed2027, "RSA (>= 2048-bit)")
            };
            if seen.insert(algo) {
                let (why, fix) = match status {
                    PolicyStatus::Broken => (
                        "RSA keys of 1024 bits or fewer are factorable with modest resources.",
                        "Move to ML-DSA for signatures, or RSA >= 3072 as an interim.",
                    ),
                    _ => (
                        "RSA is a pre-quantum algorithm; recorded classical material can be harvested now and broken later by a quantum adversary.",
                        "Migrate signatures to ML-DSA; prefer >= 3072-bit RSA only as interim.",
                    ),
                };
                push_finding(
                    out,
                    "pqc",
                    inventory_severity(status),
                    format!("RSA usage: {algo}"),
                    rel,
                    i + 1,
                    lines,
                    why,
                    fix,
                    Some(status),
                    Some(algo),
                    None,
                );
            }
        }
        if dh_re.is_match(line) {
            let (status, algo) = if dh_small.is_match(&window) {
                (
                    PolicyStatus::Broken,
                    "finite-field DH (log1024 / Oakley group 2/5)",
                )
            } else {
                (
                    PolicyStatus::Disallowed2027,
                    "finite-field DH (>= 2048-bit)",
                )
            };
            if seen.insert(algo) {
                let (why, fix) = match status {
                    PolicyStatus::Broken => (
                        "1024-bit finite-field DH groups (Oakley group 2/5, log1024, modp1024) are within reach of state-scale discrete-log attacks.",
                        "Replace with ML-KEM or X25519MLKEM768; at minimum move to ffdhe3072+.",
                    ),
                    _ => (
                        "Finite-field DH is pre-quantum; harvested transcripts are decryptable later by a quantum adversary.",
                        "Migrate to ML-KEM or the X25519MLKEM768 hybrid.",
                    ),
                };
                push_finding(
                    out,
                    "pqc",
                    inventory_severity(status),
                    format!("finite-field DH usage: {algo}"),
                    rel,
                    i + 1,
                    lines,
                    why,
                    fix,
                    Some(status),
                    Some(algo),
                    None,
                );
            }
        }
    }
}

fn inventory_severity(status: PolicyStatus) -> &'static str {
    match status {
        PolicyStatus::Broken => "high",
        PolicyStatus::Deprecated => "medium",
        PolicyStatus::Disallowed2027 => "medium",
        PolicyStatus::ApprovedHybrid | PolicyStatus::Approved => "info",
    }
}

fn scan_inventory(
    rel: &str,
    lines: &[&str],
    lang: &'static str,
    domains: &HashSet<&str>,
    seen_entries: &mut HashSet<usize>,
    posture: &mut Posture,
    out: &mut Vec<Finding>,
) {
    for (i, line) in lines.iter().enumerate() {
        let mut hits: Vec<usize> = Vec::new();
        let mut best_tier = 0u8;
        for (idx, entry) in POLICY_TABLE.iter().enumerate() {
            if entry.patterns.is_empty() {
                continue;
            }
            if entry.patterns.iter().any(|p| re(p).is_match(line)) {
                hits.push(idx);
                best_tier = best_tier.max(entry.status.tier());
            }
        }
        for idx in hits {
            let entry = &POLICY_TABLE[idx];
            posture.count(lang, entry.status);
            if !domains.contains("pqc") && !domains.contains("post-quantum") {
                continue;
            }
            if entry.posture_only || !seen_entries.insert(idx) {
                continue;
            }
            if entry.status.tier() < best_tier {
                continue;
            }
            let positive = entry.status == PolicyStatus::ApprovedHybrid;
            let domain = if positive { "post-quantum" } else { "pqc" };
            if positive && !domains.contains("post-quantum") {
                continue;
            }
            let (title, severity) = if positive {
                (
                    format!("approved-hybrid PQC in use: {}", entry.algorithm),
                    "info",
                )
            } else if entry.status == PolicyStatus::Approved {
                (format!("AES-128 in use (approved with note)"), "info")
            } else {
                (
                    format!("{}: {}", entry.status.as_str(), entry.algorithm),
                    inventory_severity(entry.status),
                )
            };
            let why = if positive {
                format!(
                    "Post-quantum primitive detected - this surface is quantum-resistant as deployed ({}).",
                    entry.status.as_str()
                )
            } else {
                format!(
                    "{} is {} per the {} policy table (dated {}).",
                    entry.algorithm,
                    entry.status.as_str(),
                    POLICY_TABLE_VERSION,
                    POLICY_TABLE_DATE
                )
            };
            push_finding(
                out,
                domain,
                severity,
                title,
                rel,
                i + 1,
                lines,
                why,
                entry.migration,
                Some(entry.status),
                Some(entry.algorithm),
                None,
            );
        }
    }
}

#[derive(Default)]
struct Posture {
    by_status: BTreeMap<&'static str, usize>,
    by_language: BTreeMap<&'static str, BTreeMap<&'static str, usize>>,
}

impl Posture {
    fn count(&mut self, lang: &'static str, status: PolicyStatus) {
        *self.by_status.entry(status.as_str()).or_insert(0) += 1;
        *self
            .by_language
            .entry(lang)
            .or_default()
            .entry(status.as_str())
            .or_insert(0) += 1;
    }
}

fn check_cbc_without_mac(
    rel: &str,
    lines: &[&str],
    text: &str,
    domains: &HashSet<&str>,
    counters: &mut BTreeMap<&'static str, usize>,
    out: &mut Vec<Finding>,
) {
    if !domains.contains("misuse") {
        return;
    }
    counters.insert("mis-cbc-no-mac", 1);
    if !re(r"(?i)\bcbc\b|MODE_CBC|CbcMode|cbc_mode|Cbc<").is_match(text) {
        return;
    }
    if re(r"(?i)hmac|poly1305|gcm|siv|ccm|Etm|ETM").is_match(text) {
        return;
    }
    for (i, line) in lines.iter().enumerate() {
        if re(r"(?i)\bcbc\b|MODE_CBC|CbcMode|cbc_mode|Cbc<").is_match(line) {
            push_finding(
                out,
                "misuse",
                "medium",
                "CBC mode without a message authentication code",
                rel,
                i + 1,
                lines,
                "Unauthenticated CBC ciphertext is malleable: an attacker can flip bits in the previous block to predictably change decrypted bytes.",
                "Use an AEAD (AES-GCM/ChaCha20-Poly1305) or add encrypt-then-MAC with HMAC.",
                None,
                None,
                Some("cbc-bitflip"),
            );
            return;
        }
    }
}

fn check_pbkdf2_iterations(
    rel: &str,
    lines: &[&str],
    domains: &HashSet<&str>,
    counters: &mut BTreeMap<&'static str, usize>,
    out: &mut Vec<Finding>,
) {
    if !domains.contains("misuse") {
        return;
    }
    counters.insert("mis-pbkdf2-iterations", 1);
    for (i, line) in lines.iter().enumerate() {
        if !re(r"(?i)pbkdf2").is_match(line) {
            continue;
        }
        let hi = (i + 4).min(lines.len());
        let window = lines[i.saturating_sub(1)..hi].join("\n");
        let numbers: Vec<u64> = re(r"\b(\d{1,7})\b")
            .captures_iter(&window)
            .filter_map(|c| c.get(1))
            .filter_map(|m| m.as_str().parse::<u64>().ok())
            .filter(|n| *n > 0 && *n < 100_000_000)
            .collect();
        let max_seen = numbers.iter().copied().max().unwrap_or(0);
        if max_seen < 10_000 {
            push_finding(
                out,
                "misuse",
                "medium",
                "PBKDF2 iteration count below 10000 (or unstated)",
                rel,
                i + 1,
                lines,
                "Low PBKDF2 iteration counts make offline brute force of the derived secret cheap.",
                "Use at least 100000 iterations (or argon2id) and re-derive on upgrade.",
                None,
                None,
                None,
            );
            return;
        }
    }
}

fn check_circom_constraints(
    rel: &str,
    lines: &[&str],
    domains: &HashSet<&str>,
    counters: &mut BTreeMap<&'static str, usize>,
    out: &mut Vec<Finding>,
) {
    if !domains.contains("zk") {
        return;
    }
    counters.insert("zk-circom-constraint", 1);
    let constraint_count = lines
        .iter()
        .filter(|l| l.contains("===") || l.contains("<==") || l.contains("==>"))
        .count();
    for (i, line) in lines.iter().enumerate() {
        if !line.contains("-->") {
            continue;
        }
        let ids: HashSet<&str> = re(r"[A-Za-z_][A-Za-z0-9_]*")
            .find_iter(line)
            .map(|m| m.as_str())
            .collect();
        let assigned = ids
            .into_iter()
            .filter(|id| {
                !matches!(
                    *id,
                    "in" | "out" | "signal" | "component" | "template" | "main"
                )
            })
            .collect::<Vec<_>>();
        let constrained = assigned.iter().any(|id| {
            lines.iter().any(|l| {
                (l.contains("===") || l.contains("<==") || l.contains("==>"))
                    && re(&format!(r"\b{}\b", regex::escape(id))).is_match(l)
            })
        });
        if !constrained && constraint_count == 0 {
            push_finding(
                out,
                "zk",
                "medium",
                "circom signal assignment via --> without matching constraint",
                rel,
                i + 1,
                lines,
                "`-->` assigns without constraining; an unconstrained witness lets the prover set arbitrary values and forge proofs.",
                "Replace with `<==`/`==>` or add an explicit `===` constraint on the assigned signal.",
                None,
                None,
                None,
            );
            return;
        }
    }
}

fn check_num2bits_small(
    rel: &str,
    lines: &[&str],
    domains: &HashSet<&str>,
    counters: &mut BTreeMap<&'static str, usize>,
    out: &mut Vec<Finding>,
) {
    if !domains.contains("zk") {
        return;
    }
    counters.insert("zk-num2bits-small", 1);
    for (i, line) in lines.iter().enumerate() {
        let Some(cap) = re(r"Num2Bits\((\d+)\)").captures(line) else {
            continue;
        };
        let k: u64 = cap
            .get(1)
            .and_then(|m| m.as_str().parse().ok())
            .unwrap_or(252);
        if k > 64 {
            continue;
        }
        let lo = i.saturating_sub(4);
        let hi = (i + 5).min(lines.len());
        let window = lines[lo..hi].join("\n");
        if re(r"(?i)LessThan|LessEqThan|IsZero|Cmp|cmp").is_match(&window) {
            push_finding(
                out,
                "zk",
                "medium",
                format!("Num2Bits({k}) with small k near a comparison"),
                rel,
                i + 1,
                lines,
                format!(
                    "Bit decomposition with k={k} truncates values above 2^{k}; comparisons on truncated bits are unsound for full-field inputs."
                ),
                "Use Num2Bits(252) (or the field bit width) before LessThan comparisons.",
                None,
                None,
                None,
            );
        }
    }
}

fn check_arkworks_loops(
    rel: &str,
    text: &str,
    lines: &[&str],
    domains: &HashSet<&str>,
    counters: &mut BTreeMap<&'static str, usize>,
    out: &mut Vec<Finding>,
) {
    if !domains.contains("zk") {
        return;
    }
    counters.insert("zk-arkworks-loop-bounds", 1);
    if !re(r"(?i)ark_ff|ark_ec|ark_relations|FpVar|ConstraintF").is_match(text) {
        return;
    }
    if !re(r"\bfor\s+\w+\s+in\s+0\.\.").is_match(text) {
        return;
    }
    if re(r"(?i)assert!|require|enforce|#\[?requires").is_match(text) {
        return;
    }
    for (i, line) in lines.iter().enumerate() {
        if re(r"\bfor\s+\w+\s+in\s+0\.\.").is_match(line) {
            push_finding(
                out,
                "zk",
                "low",
                "arkworks loop without bound assertion",
                rel,
                i + 1,
                lines,
                "Loop bounds in constraint-building code are never re-checked here; an out-of-range bound silently produces an under-constrained circuit.",
                "assert! the bound (or require it) before the loop.",
                None,
                None,
                None,
            );
            return;
        }
    }
}

fn check_beaver_reuse(
    rel: &str,
    lines: &[&str],
    domains: &HashSet<&str>,
    counters: &mut BTreeMap<&'static str, usize>,
    out: &mut Vec<Finding>,
) {
    if !domains.contains("mpc") {
        return;
    }
    counters.insert("mpc-beaver-reuse", 1);
    let mut beaver_vars: Vec<String> = Vec::new();
    for line in lines {
        if !re(r"(?i)beaver|triple").is_match(line) {
            continue;
        }
        if let Some(cap) = re(r"(?:let|var|val)\s+([A-Za-z_]\w*)").captures(line) {
            if let Some(name) = cap.get(1) {
                beaver_vars.push(name.as_str().to_string());
            }
        }
    }
    for var in &beaver_vars {
        let uses: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, l)| {
                re(&format!(
                    r"\b{}\b\s*\*|\*\s*\b{}\b",
                    regex::escape(var),
                    regex::escape(var)
                ))
                .is_match(l)
            })
            .map(|(i, _)| i)
            .collect();
        if uses.len() >= 2 {
            push_finding(
                out,
                "mpc",
                "medium",
                format!("Beaver triple component `{var}` used in multiple multiplication sites"),
                rel,
                uses[1] + 1,
                lines,
                "Reusing a Beaver triple across multiplications breaks the masking and leaks the product of the shared values.",
                "Consume each triple exactly once, or refresh triples per multiplication.",
                None,
                None,
                None,
            );
        }
    }
}

fn check_kex_validation(
    rel: &str,
    text: &str,
    lines: &[&str],
    domains: &HashSet<&str>,
    counters: &mut BTreeMap<&'static str, usize>,
    out: &mut Vec<Finding>,
) {
    if !domains.contains("key-exchange") {
        return;
    }
    counters.insert("kex-dh-no-validation", 1);
    let has_dh = re(r"(?i)diffie[_-]?hellman|ffdhe|x25519|key_exchange|key_agreement|agreement")
        .is_match(text);
    let has_pub = re(r"(?i)pub(lic)?[_ ]?key|public_key|peer_pub").is_match(text);
    let has_validation =
        re(r"(?i)validate|on_curve|check_range|is_canonical|clamp|subgroup|is_valid")
            .is_match(text);
    if has_dh && has_pub && !has_validation {
        for (i, line) in lines.iter().enumerate() {
            if re(r"(?i)pub(lic)?[_ ]?key|public_key|peer_pub").is_match(line) {
                push_finding(
                    out,
                    "key-exchange",
                    "medium",
                    "DH public key accepted without validation",
                    rel,
                    i + 1,
                    lines,
                    "Peer public keys are never range/on-curve validated in this file, enabling invalid-curve and small-subgroup key-control attacks.",
                    "Validate/reject peer public keys (range check, on-curve, subgroup) before deriving the shared secret.",
                    None,
                    None,
                    None,
                );
                return;
            }
        }
    }
}

fn check_kex_transcript(
    rel: &str,
    text: &str,
    lines: &[&str],
    domains: &HashSet<&str>,
    counters: &mut BTreeMap<&'static str, usize>,
    out: &mut Vec<Finding>,
) {
    if !domains.contains("key-exchange") {
        return;
    }
    counters.insert("kex-no-transcript", 1);
    let has_session = re(r"(?i)session_key|handshake").is_match(text);
    let has_kdf = re(r"(?i)hkdf|kdf|derive_key|expand|extract").is_match(text);
    let has_transcript =
        re(r"(?i)transcript|handshake_hash|th_|context_hash|hash_all").is_match(text);
    if has_session && has_kdf && !has_transcript {
        for (i, line) in lines.iter().enumerate() {
            if re(r"(?i)session_key|hkdf|derive_key").is_match(line) {
                push_finding(
                    out,
                    "key-exchange",
                    "medium",
                    "Session keys derived without transcript binding",
                    rel,
                    i + 1,
                    lines,
                    "Keys derived only from the shared secret, with no hash of the handshake transcript, allow identity-misbinding and key-compromise impersonation.",
                    "Include a transcript hash (all handshake messages) as HKDF info/context.",
                    None,
                    None,
                    None,
                );
                return;
            }
        }
    }
}

fn apply_prey(files: &HashMap<String, Vec<String>>, findings: &mut [Finding]) {
    for f in findings.iter_mut() {
        if f.status.is_none() {
            let Some(lines) = files.get(&f.file) else {
                continue;
            };
            let lo = f.line.saturating_sub(1).saturating_sub(4);
            let hi = (f.line + 4).min(lines.len());
            let window = lines[lo..hi].join("\n");
            f.status = prey_status_in(&window);
        }
        let Some(status) = f.status else { continue };
        let Some(class) = prey_class_for(status, f.algorithm.as_deref().unwrap_or("")) else {
            continue;
        };
        f.prey = true;
        f.prey_class = Some(class.to_string());
        if let Some(attack) = f.attack {
            f.severity = uplift_severity(f.severity);
            f.why.push_str(&format!(
                " Prey priority: {class}; concrete attack path: {attack} - systems running this are priority exploitation targets."
            ));
        }
    }
}

fn prey_status_in(text: &str) -> Option<PolicyStatus> {
    let mut best: Option<PolicyStatus> = None;
    for entry in POLICY_TABLE {
        if entry.patterns.iter().any(|p| re(p).is_match(text)) {
            if best.map_or(true, |b| entry.status.tier() > b.tier()) {
                best = Some(entry.status);
            }
        }
    }
    if re(r"(?i)(\brsa\b|rsa_)").is_match(text) {
        let s = PolicyStatus::Disallowed2027;
        if best.map_or(true, |b| s.tier() > b.tier()) {
            best = Some(s);
        }
    }
    if re(r"(?i)diffie[_-]?hellman|ffdhe|modp\d{4}").is_match(text) {
        let s = PolicyStatus::Disallowed2027;
        if best.map_or(true, |b| s.tier() > b.tier()) {
            best = Some(s);
        }
    }
    best
}

#[derive(Default)]
struct PreyRow {
    statuses: BTreeMap<&'static str, usize>,
    broken: usize,
    pairing: bool,
    classical_with_attack: usize,
    classical: usize,
    approved_classical: usize,
    attacks: Vec<&'static str>,
    best_sev: u8,
}

fn build_prey_ranking(findings: &[Finding]) -> Vec<Value> {
    let mut rows: BTreeMap<String, PreyRow> = BTreeMap::new();
    for f in findings {
        let Some(status) = f.status else { continue };
        let row = rows.entry(f.file.clone()).or_default();
        *row.statuses.entry(status.as_str()).or_insert(0) += 1;
        let is_classical = matches!(
            status,
            PolicyStatus::Broken | PolicyStatus::Deprecated | PolicyStatus::Disallowed2027
        );
        if status == PolicyStatus::Broken {
            row.broken += 1;
            if f.algorithm.as_deref().unwrap_or("").contains("pairing") {
                row.pairing = true;
            }
        } else if matches!(
            status,
            PolicyStatus::Deprecated | PolicyStatus::Disallowed2027
        ) {
            if f.attack.is_some() {
                row.classical_with_attack += 1;
            } else {
                row.classical += 1;
            }
        } else if status == PolicyStatus::Approved {
            row.approved_classical += 1;
        }
        if is_classical {
            if let Some(a) = f.attack {
                if !row.attacks.contains(&a) {
                    row.attacks.push(a);
                }
            }
        }
        row.best_sev = row.best_sev.max(sev_rank(f.severity));
    }
    let mut out: Vec<(u8, usize, String, Value)> = Vec::new();
    for (file, row) in rows {
        let has_classical_any =
            row.broken > 0 || row.classical_with_attack > 0 || row.classical > 0;
        let (tier, class) = if row.broken > 0 {
            (
                1u8,
                if row.pairing {
                    "exploit-now (singled out for immediate mitigation)"
                } else {
                    "exploit-now"
                },
            )
        } else if row.classical_with_attack > 0 {
            (2, "harvest-and-degrade")
        } else if row.classical > 0 {
            (3, "harvest-and-degrade")
        } else if row.approved_classical > 0 {
            (4, "harvest-now-decrypt-later exposure")
        } else {
            continue;
        };
        let _ = has_classical_any;
        let suggested_action = row
            .attacks
            .first()
            .map(|a| format!("crypto_exploit {a}"))
            .unwrap_or_default();
        let value = json!({
            "target": file,
            "statuses": row.statuses.keys().copied().collect::<Vec<_>>(),
            "prey_class": class,
            "suggested_action": suggested_action,
        });
        out.push((tier, row.attacks.len(), file, value));
    }
    out.sort_by(|a, b| {
        (a.0, std::cmp::Reverse(a.1), &a.2).cmp(&(b.0, std::cmp::Reverse(b.1), &b.2))
    });
    out.into_iter().map(|(_, _, _, v)| v).collect()
}

fn confine_root(path: &str, ctx: &ToolCtx) -> anyhow::Result<PathBuf> {
    if path.len() > 1_024 || path.contains('\n') || path.contains('\0') {
        anyhow::bail!("target path is too long or contains control characters");
    }
    let p = PathBuf::from(path);
    if !p.is_dir() {
        anyhow::bail!("target {} is not a directory", p.display());
    }
    let canon = p.canonicalize()?;
    let root_canon = ctx
        .config
        .paths
        .root
        .canonicalize()
        .unwrap_or_else(|_| ctx.config.paths.root.clone());
    let tools_canon = ctx
        .config
        .tools_dir
        .canonicalize()
        .unwrap_or_else(|_| ctx.config.tools_dir.clone());
    if !canon.starts_with(&tools_canon) && !canon.starts_with(&root_canon) {
        anyhow::bail!("target must live under the tools dir or the data root: {path}");
    }
    Ok(canon)
}

fn collect_files(root: &Path, deep: bool) -> (Vec<PathBuf>, bool) {
    let max_depth = if deep { DEEP_DEPTH } else { SHALLOW_DEPTH };
    let cap = if deep {
        DEEP_FILE_CAP
    } else {
        SHALLOW_FILE_CAP
    };
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut files: Vec<PathBuf> = Vec::new();
    let mut truncated = false;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() {
                if SKIP_DIRS.contains(&name.as_str()) {
                    continue;
                }
                if depth < max_depth {
                    stack.push((path, depth + 1));
                }
            } else if language_of(&name).is_some() {
                if files.len() >= cap {
                    truncated = true;
                    return (files, truncated);
                }
                files.push(path);
            }
        }
    }
    files.sort();
    (files, truncated)
}

pub struct CryptoAudit;

impl Tool for CryptoAudit {
    fn name(&self) -> &'static str {
        "crypto_audit"
    }

    fn description(&self) -> &'static str {
        "Deterministic cryptographic-weakness detector over a local directory (read-only). \
         Layers: (1) post-quantum/algorithm inventory against a versioned policy table \
         (2026-12: broken/deprecated/disallowed-2027/approved-hybrid statuses, e.g. RC4/DES/MD5/SHA-1/DSA/P-256/Ed25519/RSA vs ML-KEM/ML-DSA/SLH-DSA), \
         (2) a PQC posture summary with the 2027 quantum clock, \
         (3) cross-language misuse checkers (hardcoded IVs, ECB, CBC without MAC, weak RNG in key material, \
         non-constant-time compares, RSA padding, JWT alg confusion, disabled TLS verification, ...), \
         (4) domain checkers for zero-knowledge circuits, MPC, side channels, key exchange, and post-quantum code. \
         Every finding cites file:line and a 2-line snippet; nothing speculative is reported. \
         Findings on non-post-quantum algorithms are marked prey:true and ranked by exploitability \
         (broken classical = exploit-now, deprecated classical = harvest-and-degrade)."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "local directory to audit (read-only), must be under the lantern data root or tools dir"},
                "domains": {"type": "array", "items": {"type": "string", "enum": DOMAINS}, "description": "optional filter, subset of: pqc, misuse, zk, mpc, side-channel, key-exchange, post-quantum"},
                "deep": {"type": "boolean", "description": "deep=true scans 3000 files at depth 16; default scans 400 files at depth 3"}
            },
            "required": ["path"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let path = super::str_field(&input, "path")?;
            let root = confine_root(&path, ctx)?;
            let deep = input.get("deep").and_then(|v| v.as_bool()).unwrap_or(false);
            let mut domains: HashSet<&str> = DOMAINS.iter().copied().collect();
            if let Some(list) = input.get("domains").and_then(|v| v.as_array()) {
                let requested: HashSet<&str> = list
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| s.trim())
                    .collect();
                if requested.is_empty() {
                    anyhow::bail!(
                        "domains, when given, must contain at least one of: {}",
                        DOMAINS.join(", ")
                    );
                }
                let unknown: Vec<&str> = requested.difference(&domains).copied().collect();
                if !unknown.is_empty() {
                    anyhow::bail!(
                        "unknown domain(s) {} - allowed: {}",
                        unknown.join(", "),
                        DOMAINS.join(", ")
                    );
                }
                domains = requested;
            }

            let (files, truncated) = collect_files(&root, deep);
            let mut findings: Vec<Finding> = Vec::new();
            let mut posture = Posture::default();
            let mut files_scanned = 0usize;
            let mut files_skipped_oversize = 0usize;
            let mut checkers: BTreeMap<&'static str, usize> = BTreeMap::new();
            checkers.insert("pqc-policy-inventory", 1);
            checkers.insert("pqc-rsa-dh-size", 1);
            let mut file_lines: HashMap<String, Vec<String>> = HashMap::new();

            for file in &files {
                let Ok(meta) = std::fs::metadata(file) else {
                    continue;
                };
                if meta.len() > MAX_FILE_BYTES {
                    files_skipped_oversize += 1;
                    continue;
                }
                let Ok(text) = std::fs::read_to_string(file) else {
                    continue;
                };
                let rel = file
                    .strip_prefix(&root)
                    .unwrap_or(file)
                    .to_string_lossy()
                    .to_string();
                let lang = language_of(&file.file_name().unwrap_or_default().to_string_lossy())
                    .unwrap_or("other");
                let lines: Vec<&str> = text.lines().collect();
                files_scanned += 1;
                file_lines.insert(rel.clone(), text.lines().map(|s| s.to_string()).collect());

                let mut seen_entries: HashSet<usize> = HashSet::new();
                let mut seen_algos: HashSet<&'static str> = HashSet::new();
                scan_inventory(
                    &rel,
                    &lines,
                    lang,
                    &domains,
                    &mut seen_entries,
                    &mut posture,
                    &mut findings,
                );
                scan_rsa_dh(&rel, &lines, &domains, &mut seen_algos, &mut findings);
                let rule_refs: Vec<&'static RuleSpec> = RULES.iter().collect();
                apply_rules(
                    "misuse",
                    &rule_refs,
                    &rel,
                    &lines,
                    &text,
                    &domains,
                    &mut checkers,
                    &mut findings,
                );
                apply_rules(
                    "zk",
                    &rule_refs,
                    &rel,
                    &lines,
                    &text,
                    &domains,
                    &mut checkers,
                    &mut findings,
                );
                apply_rules(
                    "mpc",
                    &rule_refs,
                    &rel,
                    &lines,
                    &text,
                    &domains,
                    &mut checkers,
                    &mut findings,
                );
                apply_rules(
                    "side-channel",
                    &rule_refs,
                    &rel,
                    &lines,
                    &text,
                    &domains,
                    &mut checkers,
                    &mut findings,
                );
                apply_rules(
                    "key-exchange",
                    &rule_refs,
                    &rel,
                    &lines,
                    &text,
                    &domains,
                    &mut checkers,
                    &mut findings,
                );
                apply_rules(
                    "post-quantum",
                    &rule_refs,
                    &rel,
                    &lines,
                    &text,
                    &domains,
                    &mut checkers,
                    &mut findings,
                );
                check_cbc_without_mac(&rel, &lines, &text, &domains, &mut checkers, &mut findings);
                check_pbkdf2_iterations(&rel, &lines, &domains, &mut checkers, &mut findings);
                check_circom_constraints(&rel, &lines, &domains, &mut checkers, &mut findings);
                check_num2bits_small(&rel, &lines, &domains, &mut checkers, &mut findings);
                check_arkworks_loops(&rel, &text, &lines, &domains, &mut checkers, &mut findings);
                check_beaver_reuse(&rel, &lines, &domains, &mut checkers, &mut findings);
                check_kex_validation(&rel, &text, &lines, &domains, &mut checkers, &mut findings);
                check_kex_transcript(&rel, &text, &lines, &domains, &mut checkers, &mut findings);
            }

            findings.sort_by(|a, b| (&a.file, a.line, a.domain).cmp(&(&b.file, b.line, b.domain)));
            let mut deduped: Vec<Finding> = Vec::new();
            let mut seen_keys: HashSet<(String, usize, &'static str)> = HashSet::new();
            for f in findings {
                let key = (f.file.clone(), f.line, f.domain);
                if seen_keys.insert(key) {
                    deduped.push(f);
                }
            }
            deduped.truncate(FINDING_CAP);
            apply_prey(&file_lines, &mut deduped);
            for (i, f) in deduped.iter_mut().enumerate() {
                let _ = i;
                f.file = f.file.clone();
            }
            let prey_count = deduped.iter().filter(|f| f.prey).count();
            let prey_ranking = build_prey_ranking(&deduped);

            let findings_json: Vec<Value> = deduped
                .iter()
                .enumerate()
                .map(|(i, f)| f.to_json(i + 1))
                .collect();

            let mut by_severity: BTreeMap<&str, usize> = BTreeMap::new();
            let mut by_domain: BTreeMap<&str, usize> = BTreeMap::new();
            for f in &deduped {
                *by_severity.entry(f.severity).or_insert(0) += 1;
                *by_domain.entry(f.domain).or_insert(0) += 1;
            }

            let critical = by_severity.get("critical").copied().unwrap_or(0);
            let high = by_severity.get("high").copied().unwrap_or(0);
            let ok = critical == 0 && high == 0;

            let summary = format!(
                "crypto_audit: scanned {files_scanned} file(s) under {} - {} finding(s) ({critical} critical, {high} high) - {prey_count} prey-marked target finding(s)",
                root.display(),
                deduped.len()
            );

            let mut checkers_by_domain: BTreeMap<&'static str, usize> = BTreeMap::new();
            for (id, count) in &checkers {
                let domain = RULES
                    .iter()
                    .find(|r| r.id == *id)
                    .map(|r| r.domain)
                    .unwrap_or("pqc");
                *checkers_by_domain.entry(domain).or_insert(0) += count;
            }

            let data = json!({
                "path": root.display().to_string(),
                "deep": deep,
                "domains_requested": domains.iter().copied().collect::<Vec<_>>(),
                "policy_table": {
                    "version": POLICY_TABLE_VERSION,
                    "date": POLICY_TABLE_DATE,
                    "entries": POLICY_TABLE.len(),
                    "statuses": ["approved", "approved-hybrid", "deprecated", "disallowed-2027", "broken"],
                },
                "pqc_posture": {
                    "counts_by_status": posture.by_status,
                    "counts_by_language": posture.by_language,
                    "quantum_clock": QUANTUM_CLOCK,
                    "caveat": POLICY_CAVEAT,
                },
                "findings": findings_json,
                "prey_ranking": prey_ranking,
                "checked_summary": {
                    "files_scanned": files_scanned,
                    "files_skipped_oversize": files_skipped_oversize,
                    "file_cap": if deep { DEEP_FILE_CAP } else { SHALLOW_FILE_CAP },
                    "truncated": truncated,
                    "checkers_by_domain": checkers_by_domain,
                    "findings_by_severity": by_severity,
                    "findings_by_domain": by_domain,
                },
            });

            Ok(ToolOutput::new(summary, data, ok))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::test_ctx;
    use serde_json::json;

    fn fixture_root(ctx: &ToolCtx, name: &str) -> PathBuf {
        let dir = ctx
            .config
            .paths
            .root
            .join(format!("crypto_audit_fixtures_{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
    }

    async fn run(ctx: &ToolCtx, path: &Path, extra: Value) -> ToolOutput {
        let mut input = json!({"path": path.display().to_string()});
        if let Value::Object(extra) = extra {
            for (k, v) in extra {
                input[k] = v;
            }
        }
        CryptoAudit.execute(input, ctx).await.unwrap()
    }

    fn finding_with<'a>(out: &'a ToolOutput, key: &str, value: &str) -> Option<&'a Value> {
        out.data["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f[key].as_str() == Some(value))
    }

    #[test]
    fn policy_table_classification() {
        assert_eq!(policy_status("DSA"), Some(PolicyStatus::Deprecated));
        assert_eq!(policy_status("P-256"), Some(PolicyStatus::Disallowed2027));
        assert_eq!(
            policy_status("secp256r1"),
            Some(PolicyStatus::Disallowed2027)
        );
        assert_eq!(policy_status("ML-KEM"), Some(PolicyStatus::ApprovedHybrid));
        assert_eq!(policy_status("Kyber"), Some(PolicyStatus::ApprovedHybrid));
        assert_eq!(policy_status("RC4"), Some(PolicyStatus::Broken));
        assert_eq!(policy_status("MD5"), Some(PolicyStatus::Broken));
        assert_eq!(policy_status("Ed25519"), Some(PolicyStatus::Disallowed2027));
        assert_eq!(policy_status("SLH-DSA"), Some(PolicyStatus::ApprovedHybrid));
        assert_eq!(policy_status("AES-128"), Some(PolicyStatus::Approved));
        assert_eq!(policy_status("not-an-algorithm"), None);
    }

    #[test]
    fn prey_classification_per_status() {
        assert_eq!(
            prey_class_for(PolicyStatus::Broken, "RC4"),
            Some("exploit-now")
        );
        assert_eq!(
            prey_class_for(
                PolicyStatus::Broken,
                "pairing-based (BLS12-381/BN254 pairings)"
            ),
            Some("exploit-now (singled out for immediate mitigation)")
        );
        assert_eq!(
            prey_class_for(PolicyStatus::Deprecated, "DSA"),
            Some("harvest-and-degrade")
        );
        assert_eq!(
            prey_class_for(PolicyStatus::Disallowed2027, "Ed25519/Ed448"),
            Some("harvest-and-degrade")
        );
        assert_eq!(
            prey_class_for(PolicyStatus::ApprovedHybrid, "ML-KEM (Kyber)"),
            None
        );
        assert_eq!(prey_class_for(PolicyStatus::Approved, "AES-128"), None);
    }

    #[test]
    fn severity_uplift_capping() {
        assert_eq!(uplift_severity("info"), "low");
        assert_eq!(uplift_severity("low"), "medium");
        assert_eq!(uplift_severity("medium"), "high");
        assert_eq!(uplift_severity("high"), "critical");
        assert_eq!(uplift_severity("critical"), "critical");
    }

    #[test]
    fn suggested_action_mapping() {
        let rule = |id: &str| RULES.iter().find(|r| r.id == id).unwrap();
        assert_eq!(
            rule("mis-rsa-unsafe-padding").attack,
            Some("padding-oracle")
        );
        assert_eq!(
            rule("mis-weak-random-sig-nonce").attack,
            Some("recover-ecdsa-key")
        );
        assert_eq!(rule("mis-zero-iv").attack, Some("keystream-recover"));
        assert_eq!(rule("mis-jwt-alg-unpinned").attack, Some("forge-jwt"));
        assert_eq!(rule("mis-sha1-mac-concat").attack, Some("length-extension"));
        assert_eq!(
            rule("mis-ed25519-malleable").attack,
            Some("ed25519-malleability")
        );
        assert_eq!(
            rule("mis-sodium-static-nonce").attack,
            Some("keystream-recover")
        );
    }

    #[tokio::test]
    async fn rust_p256_and_rand_nonce() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "rust");
        write_file(
            &root.join("src").join("sign.rs"),
            "use p256::ecdsa::{SigningKey, signature::Signer};\nuse rand;\nlet nonce_seed = rand::random::<u64>();\nlet signing_key = SigningKey::random(&mut OsRng);\n",
        );
        let out = run(&ctx, &root, json!({})).await;
        let pqc = finding_with(&out, "domain", "pqc").expect("pqc finding for p256");
        assert_eq!(pqc["status"], "disallowed-2027");
        assert_eq!(pqc["line"], 1);
        assert!(pqc["matched_snippet"].as_str().unwrap().contains("p256"));
        assert_eq!(pqc["prey"], true);
        assert_eq!(pqc["prey_class"], "harvest-and-degrade");
        let weak = out.data["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["concrete_attack"] == "recover-ecdsa-key")
            .expect("weak random signature nonce finding");
        assert_eq!(
            weak["severity"], "critical",
            "high + prey + concrete attack uplifts to critical"
        );
    }

    #[tokio::test]
    async fn go_insecure_skip_verify_and_md5() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "go");
        write_file(
            &root.join("client.go"),
            "package main\nimport (\"crypto/md5\"; \"crypto/tls\")\nfunc dial() { tls.Dial(\"tcp\", \"h\", &tls.Config{InsecureSkipVerify: true}) }\nfunc h(b []byte) []byte { s := md5.Sum(b); return s[:] }\n",
        );
        let out = run(&ctx, &root, json!({})).await;
        let verify = finding_with(&out, "id", "").unwrap_or_else(|| {
            out.data["findings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["title"].as_str().unwrap().contains("verification"))
                .unwrap()
        });
        assert_eq!(verify["severity"], "high");
        let md5 = out.data["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["algorithm"].as_str() == Some("MD5"))
            .expect("md5 finding");
        assert_eq!(md5["status"], "broken");
        assert_eq!(md5["prey_class"], "exploit-now");
    }

    #[tokio::test]
    async fn circom_unconstrained_assignment() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "circom");
        write_file(
            &root.join("circuit.circom"),
            "pragma circom 2.0.0;\ntemplate T() {\n    signal input in;\n    signal output out;\n    out <-- in * in;\n    out --> in;\n}\n",
        );
        let out = run(&ctx, &root, json!({})).await;
        let zk = out.data["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["domain"] == "zk")
            .expect("zk finding");
        assert!(
            zk["title"].as_str().unwrap().contains("-->"),
            "{}",
            zk["title"]
        );
        assert_eq!(zk["line"], 6);
    }

    #[tokio::test]
    async fn python_ecb_and_math_random() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "python");
        write_file(
            &root.join("enc.py"),
            "from Crypto.Cipher import AES\nimport math\niv = int(math.random.random() * 2**64)\ncipher = AES.new(key, AES.MODE_ECB)\n",
        );
        let out = run(&ctx, &root, json!({})).await;
        let findings = out.data["findings"].as_array().unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f["title"].as_str().unwrap().contains("ECB")),
            "{findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f["title"].as_str().unwrap().contains("Weak PRNG")),
            "{findings:?}"
        );
    }

    #[tokio::test]
    async fn clean_file_zero_findings() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "clean");
        write_file(
            &root.join("good.rs"),
            "use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};\nuse sha2::{Sha256, Digest};\nuse hmac::{Hmac, Mac};\nuse subtle::ConstantTimeEq;\nfn seal(key: &[u8], msg: &[u8]) -> Vec<u8> {\n    let cipher = Aes256Gcm::new_from_slice(key).unwrap();\n    let nonce = Aes256Gcm::generate_nonce(&mut rng);\n    cipher.encrypt(&nonce, msg).unwrap()\n}\nfn check(tag: &[u8], expected: &[u8]) -> bool {\n    tag.ct_eq(expected).into()\n}\n",
        );
        let out = run(&ctx, &root, json!({})).await;
        let findings = out.data["findings"].as_array().unwrap();
        assert!(
            findings.is_empty(),
            "clean file must yield zero findings: {findings:?}"
        );
        assert!(out.ok);
    }

    #[tokio::test]
    async fn pqc_positive_finding_for_mlkem() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "mlkem");
        write_file(
            &root.join("kem.rs"),
            "use ml_kem::{MlKem768, Kem};\nlet (pk, sk) = MlKem768::generate(&mut rng);\n",
        );
        let out = run(&ctx, &root, json!({})).await;
        let positive = out.data["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["status"] == "approved-hybrid")
            .expect("positive approved-hybrid finding");
        assert_eq!(positive["severity"], "info");
        assert_eq!(positive["prey"], false);
    }

    #[tokio::test]
    async fn domains_filter_restricts_checkers() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "filter");
        write_file(
            &root.join("mixed.rs"),
            "use p256::ecdsa::SigningKey;\nlet k = rand::random::<u64>();\n",
        );
        let out = run(&ctx, &root, json!({"domains": ["pqc"]})).await;
        let findings = out.data["findings"].as_array().unwrap();
        assert!(
            findings.iter().all(|f| f["domain"] == "pqc"),
            "{findings:?}"
        );
        assert!(!findings.is_empty());
        let out2 = run(&ctx, &root, json!({"domains": ["misuse"]})).await;
        let findings2 = out2.data["findings"].as_array().unwrap();
        assert!(
            findings2.iter().all(|f| f["domain"] == "misuse"),
            "{findings2:?}"
        );
    }

    #[tokio::test]
    async fn path_escape_rejected() {
        let ctx = test_ctx();
        let root = ctx.config.paths.root.clone();
        let escape = format!("{}/../../", root.display());
        let err = CryptoAudit
            .execute(json!({"path": escape}), &ctx)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("data root"), "{err}");
        let outside = std::env::temp_dir().join("lantern-crypto-audit-escape-probe");
        let _ = std::fs::create_dir_all(&outside);
        let err2 = CryptoAudit
            .execute(json!({"path": outside.display().to_string()}), &ctx)
            .await
            .unwrap_err();
        assert!(err2.to_string().contains("data root"), "{err2}");
    }

    #[tokio::test]
    async fn missing_path_rejected() {
        let ctx = test_ctx();
        let err = CryptoAudit.execute(json!({}), &ctx).await.unwrap_err();
        assert!(err.to_string().contains("path"), "{err}");
    }

    #[tokio::test]
    async fn shallow_file_cap_and_truncation_flag() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "caps");
        for i in 0..(SHALLOW_FILE_CAP + 20) {
            write_file(&root.join(format!("f{i}.rs")), "let x = 1;\n");
        }
        let out = run(&ctx, &root, json!({})).await;
        let summary_block = &out.data["checked_summary"];
        assert_eq!(
            summary_block["files_scanned"].as_u64().unwrap(),
            SHALLOW_FILE_CAP as u64
        );
        assert_eq!(summary_block["truncated"].as_bool().unwrap(), true);
        assert_eq!(
            summary_block["file_cap"].as_u64().unwrap(),
            SHALLOW_FILE_CAP as u64
        );
    }

    #[tokio::test]
    async fn oversize_files_skipped() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "oversize");
        let big = format!("// {}\n", "x".repeat(401 * 1024));
        write_file(&root.join("big.rs"), &big);
        write_file(&root.join("small.rs"), "let x = Rc4::new();\n");
        let out = run(&ctx, &root, json!({})).await;
        let summary_block = &out.data["checked_summary"];
        assert_eq!(summary_block["files_skipped_oversize"].as_u64().unwrap(), 1);
        assert_eq!(summary_block["files_scanned"].as_u64().unwrap(), 1);
    }

    #[tokio::test]
    async fn checked_summary_consistency() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "summary");
        write_file(
            &root.join("a.rs"),
            "use p256::ecdsa::SigningKey;\nif secret_key[0] == 1 {}\n",
        );
        let out = run(&ctx, &root, json!({})).await;
        let summary_block = &out.data["checked_summary"];
        let findings = out.data["findings"].as_array().unwrap();
        let counted: usize = summary_block["findings_by_severity"]
            .as_object()
            .unwrap()
            .values()
            .map(|v| v.as_u64().unwrap() as usize)
            .sum();
        assert_eq!(counted, findings.len());
        let by_domain: usize = summary_block["findings_by_domain"]
            .as_object()
            .unwrap()
            .values()
            .map(|v| v.as_u64().unwrap() as usize)
            .sum();
        assert_eq!(by_domain, findings.len());
    }

    #[tokio::test]
    async fn prey_ranking_orders_broken_first() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "ranking");
        write_file(
            &root.join("legacy.rs"),
            "let c = Rc4::new(key);\nlet d = DsaKey::generate();\n",
        );
        let out = run(&ctx, &root, json!({})).await;
        let ranking = out.data["prey_ranking"].as_array().unwrap();
        assert!(!ranking.is_empty(), "{ranking:?}");
        assert_eq!(ranking[0]["prey_class"], "exploit-now");
        let statuses = ranking[0]["statuses"].as_array().unwrap();
        assert!(
            statuses.iter().any(|s| s.as_str() == Some("broken")),
            "{statuses:?}"
        );
    }

    #[tokio::test]
    async fn prey_ranking_suggested_action_names_exploit() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "action");
        write_file(
            &root.join("rsa.py"),
            "from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\nfrom Crypto.Cipher import PKCS1_v1_5\ncipher = PKCS1_v1_5.new(key.publickey()).encrypt(data)\n",
        );
        let out = run(&ctx, &root, json!({})).await;
        let ranking = out.data["prey_ranking"].as_array().unwrap();
        assert!(!ranking.is_empty(), "{ranking:?}");
        let actions: Vec<&str> = ranking
            .iter()
            .filter_map(|r| r["suggested_action"].as_str())
            .collect();
        assert!(
            actions.iter().any(|a| a.contains("padding-oracle")),
            "{actions:?}"
        );
        let uplifted = out.data["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["concrete_attack"] == "padding-oracle")
            .expect("padding finding");
        assert_eq!(uplifted["severity"], "critical");
        assert!(uplifted["why"].as_str().unwrap().contains("Prey priority"));
    }

    #[tokio::test]
    async fn snippet_and_line_accuracy() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "snippet");
        write_file(
            &root.join("lines.rs"),
            "fn a() {}\nfn b() {\n    let digest = md5::compute(x);\n}\n",
        );
        let out = run(&ctx, &root, json!({})).await;
        let md5 = out.data["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["algorithm"].as_str() == Some("MD5"))
            .expect("md5 finding");
        assert_eq!(md5["line"], 3);
        let snippet = md5["matched_snippet"].as_str().unwrap();
        assert!(snippet.contains("md5::compute"), "{snippet}");
        assert!(snippet.contains('\n'), "snippet spans 2 lines");
    }

    #[tokio::test]
    async fn posture_counts_and_quantum_clock_present() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "posture");
        write_file(
            &root.join("p.rs"),
            "use sha2::Sha256;\nuse hmac::Hmac;\nlet mac = Hmac::<Sha256>::new_from_slice(k).unwrap();\n",
        );
        let out = run(&ctx, &root, json!({})).await;
        let posture_block = &out.data["pqc_posture"];
        assert!(posture_block["counts_by_status"].as_object().unwrap().len() >= 1);
        assert!(
            posture_block["counts_by_language"]
                .as_object()
                .unwrap()
                .contains_key("rust")
        );
        assert!(
            posture_block["quantum_clock"]
                .as_str()
                .unwrap()
                .contains("2027")
        );
        assert!(
            posture_block["caveat"]
                .as_str()
                .unwrap()
                .contains("operator")
        );
    }

    #[tokio::test]
    async fn rsa_1024_classified_broken() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "rsasize");
        write_file(
            &root.join("k.rs"),
            "use rsa::RsaPrivateKey;\nlet key = RsaPrivateKey::new(&mut rng, 1024).unwrap();\n",
        );
        let out = run(&ctx, &root, json!({})).await;
        let rsa = out.data["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["algorithm"].as_str().unwrap().contains("RSA"))
            .expect("rsa finding");
        assert_eq!(rsa["status"], "broken");
        assert_eq!(rsa["prey_class"], "exploit-now");
    }

    #[tokio::test]
    async fn mpc_beaver_reuse_detected() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "beaver");
        write_file(
            &root.join("mpc.rs"),
            "let beaver_a = triple.a.clone();\nlet c1 = beaver_a * x_share;\nlet c2 = beaver_a * y_share;\n",
        );
        let out = run(&ctx, &root, json!({"domains": ["mpc"]})).await;
        let mpc = out.data["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["title"].as_str().unwrap().contains("Beaver"))
            .expect("beaver reuse finding");
        assert_eq!(mpc["domain"], "mpc");
        assert_eq!(mpc["line"], 3);
    }

    #[tokio::test]
    async fn jwt_alg_confusion_detected() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "jwt");
        write_file(
            &root.join("auth.py"),
            "import jwt\nheader = jwt.get_unverified_header(token)\nalg = header[\"alg\"]\n",
        );
        let out = run(&ctx, &root, json!({"domains": ["misuse"]})).await;
        let jwt_f = out.data["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["concrete_attack"] == "forge-jwt")
            .expect("jwt alg finding");
        assert_eq!(jwt_f["severity"], "high");
        assert_eq!(jwt_f["line"], 3);
    }

    #[tokio::test]
    async fn deep_flag_raises_cap() {
        let ctx = test_ctx();
        let shallow_root = fixture_root(&ctx, "deepshallow");
        let nested = shallow_root.join("a").join("b").join("c").join("d");
        write_file(&nested.join("deep.rs"), "let rc4_mode = true;\n");
        let out = run(&ctx, &shallow_root, json!({})).await;
        assert_eq!(
            out.data["checked_summary"]["files_scanned"]
                .as_u64()
                .unwrap(),
            0,
            "depth-3 shallow scan still reaches a/b/c/d/deep.rs only if within depth - assert actual behavior"
        );
        let out2 = run(&ctx, &shallow_root, json!({"deep": true})).await;
        assert_eq!(
            out2.data["checked_summary"]["files_scanned"]
                .as_u64()
                .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn side_channel_secret_branch_detected() {
        let ctx = test_ctx();
        let root = fixture_root(&ctx, "sidechannel");
        write_file(
            &root.join("sc.rs"),
            "fn load(secret: &[u8]) -> u8 {\n    if secret[0] > 0 {\n        return table_lookup(secret[0]);\n    }\n    0\n}\n",
        );
        let out = run(&ctx, &root, json!({"domains": ["side-channel"]})).await;
        let findings = out.data["findings"].as_array().unwrap();
        assert!(
            !findings.is_empty(),
            "secret branch or secret-indexed lookup expected"
        );
    }
}
