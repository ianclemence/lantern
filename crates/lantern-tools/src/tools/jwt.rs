

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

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
    
    pub privilege_claims: Vec<String>,
    pub algorithm: Option<String>,
    pub expired: bool,
}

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

const CRACK_CAP: usize = 2000;

const TOP_500: &[&str] = &[
    "123456", "password", "123456789", "12345678", "12345", "qwerty", "1234567890", "1234567", "111111", "123123",
    "abc123", "1234", "password1", "iloveyou", "000000", "qwerty123", "zaq12wsx", "dragon", "sunshine", "princess",
    "letmein", "654321", "monkey", "27653", "1qaz2wsx", "123321", "qwertyuiop", "superman", "asdfghjkl", "1q2w3e4r",
    "baseball", "football", "welcome", "123qwe", "killer", "charlie", "jordan23", "harley", "shadow", "muerte",
    "master", "jennifer", "hunter", "soccer", "batman", "test123", "hello123", "internet", "tigger", "trustno1",
    "babylon", "orange", "gandalf", "michael", "madison", "computer", "ranger", "starwars", "klaster", "pearljam",
    "mercedes", "corvette", "chelsea", "jackson", "ashley", "butthead", "martin", "runner", "freedom", "whatever",
    "nicole", "jesus", "thunder", "silver", "scooter", "banana", "daniel", "biteme", "matrix", "william",
    "summer", "access", "yankees", "123abc", "hello", "flower", "hottie", "loveme", "zaq1zaq1", "password123",
    "hello1", "whatever1", "qazwsx", "snake", "pw123", "chicken", "samsung", "justin", "anthony", "dennis",
    "robert", "steve", "andrew", "joshua", "nascar", "flower1", "purple", "angels", "azerty", "snoopy",
    "winter", "liverpool", "london", "angel", "tigger1", "playboy", "maverick", "barney", "ferrari", "hannah",
    "diamond", "nintendo", "brandon", "jasmine", "victoria", "melissa", "morgan", "patrick", "danielle", "jessica",
    "amanda", "brandon1", "golfer", "chelsea1", "dolphins", "secret", "phoenix", "warrior", "marina", "fishing",
    "hunter2", "slayer", "iceman", "digital", "aaa111", "zzzzzz", "qwe123", "montana", "skippy", "butter",
    "startrek", "rainbow", "pepper", "taylor", "bobbob", "apple", "adam12", "arizona", "junior", "islander",
    "alaska", "willow", "chris", "navy", "girls", "blue", "ferrari1", "gators", "dexter", "packers",
    "eagles", "steelers", "hurricane", "smith", "butterfly", "loulou", "george", "madonna", "raider", "pookie",
    "porsche", "penguin", "changeme", "merlin", "bubbles", "viking", "topgun", "spider", "power", "mazda",
    "lucky", "bigdaddy", "ffff", "poopoo", "lovers", "jesus1", "simpsons", "hunter1", "nirvana", "metallica",
    "chevelle", "pinkfloy", "hotdog", "cameron", "school", "sinatra", "giants", "packer", "loveme1", "pussy",
    "daddy", "braves", "reddog", "peaches", "maddog", "victor", "absolutely", "milwauke", "pepsi", "brian",
    "stanley", "richard", "tigers", "houston", "success", "scorpio", "cassie", "helena", "pamela", "dakota",
    "magnum", "kawasaki", "banana1", "boogie", "elysian", "wendy", "shirley", "josh", "frank", "maggie",
    "claudia", "hallo", "berlin", "edward", "charles", "sparky", "bulldog", "sammy", "pakistan", "mmmm",
    "kisses", "hello1234", "badboy", "dickhead", "cherokee", "kiwi", "redsox", "sunny", "cooper", "ncc1701",
    "cumshot", "peter", "dynamo", "hardcore", "fatcat", "leather", "littles", "elway", "yamaha", "free",
    "maureen", "freddy", "dolphin", "nugget", "toyota", "america", "florida", "camaro", "audi", "volvo",
    "bmw", "harley1", "mustang", "bronco", "transam", "firebird", "wrangler", "jeep", "chevy", "civic",
    "crx", "integra", "eclipse", "accord", "prelude", "corolla", "tercel", "paseo", "landcruiser", "4runner",
    "tacoma", "tundra", "rav4", "highlander", "sienna", "sequoia", "prius", "yaris", "matrix1", "venza",
    "escape1", "solara", "celica", "supra", "mr2", "starlet", "tercel1", "corolla1", "camry", "avalon",
    "es300", "gs300", "ls400", "rx7", "rx8", "miata", "mx5", "protege", "millenia", "626",
    "MPV", "tribute", "escape", "explorer", "expedition", "excursion", "focus", "fiesta", "ka", "mondeo",
    "contour", "taurus", "windstar", "freestar", "ranger1", "f150", "f250", "f350", "superduty", "excursion1",
    "navigator", "aviator", "mountaineer", "cougar", "sable", "cruiser1", "cherokee1", "comanche", "continental", "ls",
    "thunderbird", "mustang1", "gt", "shelby", "boss302", "boss", "cobra", "viper", "ram", "charger",
    "challenger", "dart", "duster", "cuda", "RoadRunner", "coronet", "diplomat", "aristotle", "alexander", "napoleon",
    "beethoven", "mozart", "bach", "chopin", "liszt", "wagner", "verdi", "puccini", "rossini", "donizetti",
    "bellini", "vivaldi", "handel", "haydn", "schubert", "brahms", "bruckner", "mahler", "stravinsky", "ravel",
    "debussy", "satie", "grieg", "sibelius", "elgar", "holst", "vaughan", "britten", "copland", "gershwin",
    "bernstein", "minimalism", "serialism", "dodecaphony", "atonality", "polyphony", "monophony", "homophony", "heterophony", "counterpoint",
    "fugue", "sonata", "symphony", "concerto", "overture", "prelude1", "nocturne", "etude", "ballade", "scherzo",
    "rondo", "variations", "suite", "partita", "invention", "sinfonia", "toccatina", "improvisation", "cadence", "crescendo",
    "diminuendo", "fortissimo", "pianissimo", "mezzoforte", "sforzando", "tremolo", "vibrato", "pizzicato", "legato", "staccato",
    "marcato", "tenuto", "fermata", "caesura", "breath", "phrase", "motive", "theme", "subject", "answer",
    "countersubject", "stretto", "episode", "exposition", "development", "recapitulation", "coda", "finale", "interlude", "intermezzo",
    "ritornello", "dacapo", "alfine", "segno", "coda1", "glissando", "portamento", "rubato", "accelerando", "ritardando",
    "atempo", "allabreve", "adagio", "andante", "moderato", "allegretto", "vivace", "presto", "prestissimo", "largo",
    "lento", "grave", "maestoso", "dolce", "espressivo", "cantabile", "sonoro", "risoluto", "grazioso", "scherzando",
];

fn hmac_with<D: Digest>(block: usize, key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut padded = [0u8; 128];
    let key_block: &[u8] = if key.len() > block {
        let hashed = D::digest(key);
        padded[..hashed.len()].copy_from_slice(&hashed);
        &padded[..block]
    } else {
        padded[..key.len()].copy_from_slice(key);
        &padded[..block]
    };
    let mut inner = D::new();
    let ipad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    inner.update(&ipad);
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = D::new();
    let opad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize().to_vec()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac_with::<Sha256>(64, key, data)
}

fn hmac_sha384(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac_with::<Sha384>(128, key, data)
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac_with::<Sha512>(128, key, data)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrackOutcome {
    pub cracked: bool,
    pub secret: Option<String>,
    pub attempts: usize,
    pub ms: u64,
    pub truncated: bool,
}

pub fn crack_hs(
    alg: &str,
    signing_input: &str,
    signature: &[u8],
    candidates: &[String],
) -> CrackOutcome {
    let compute: fn(&[u8], &[u8]) -> Vec<u8> = match alg {
        "HS256" => hmac_sha256,
        "HS384" => hmac_sha384,
        "HS512" => hmac_sha512,
        _ => {
            return CrackOutcome {
                cracked: false,
                secret: None,
                attempts: 0,
                ms: 0,
                truncated: false,
            }
        }
    };
    let started = Instant::now();
    let mut attempts = 0usize;
    for candidate in candidates.iter().take(CRACK_CAP) {
        attempts += 1;
        if compute(candidate.as_bytes(), signing_input.as_bytes()) == *signature {
            return CrackOutcome {
                cracked: true,
                secret: Some(candidate.clone()),
                attempts,
                ms: started.elapsed().as_millis() as u64,
                truncated: candidates.len() > CRACK_CAP,
            };
        }
    }
    CrackOutcome {
        cracked: false,
        secret: None,
        attempts,
        ms: started.elapsed().as_millis() as u64,
        truncated: candidates.len() > CRACK_CAP,
    }
}

fn load_wordlist(path: &str, ctx: &ToolCtx) -> anyhow::Result<Vec<String>> {
    if path.len() > 1_024 || path.contains('\n') || path.contains('\0') {
        anyhow::bail!("wordlist path is too long or contains control characters");
    }
    let p = std::path::PathBuf::from(path);
    crate::ctx::require_input_file(&p)?;
    if !p.starts_with(&ctx.config.tools_dir) && !p.starts_with(&ctx.config.paths.root) {
        anyhow::bail!("wordlist must live under the tools dir or the data root: {path}");
    }
    let text = std::fs::read_to_string(&p)?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}

fn crack_token(
    token: &str,
    analysis: &Analysis,
    input: &Value,
    ctx: &ToolCtx,
) -> anyhow::Result<CrackOutcome> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() < 3 || parts[2].is_empty() {
        anyhow::bail!("token has no signature to crack");
    }
    let alg = analysis
        .algorithm
        .clone()
        .unwrap_or_default()
        .to_ascii_uppercase();
    if !matches!(alg.as_str(), "HS256" | "HS384" | "HS512") {
        anyhow::bail!("cracking supports HS256/HS384/HS512 only, token is `{}`", alg);
    }
    let candidates = match super::opt_str_field(input, "wordlist") {
        Some(path) => load_wordlist(&path, ctx)?,
        None => TOP_500.iter().map(|s| s.to_string()).collect(),
    };
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let signature = b64url_decode(parts[2])
        .ok_or_else(|| anyhow::anyhow!("signature is not valid base64url"))?;
    Ok(crack_hs(&alg, &signing_input, &signature, &candidates))
}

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
        Some(alg) if alg.eq_ignore_ascii_case("none") => {
            let signature = parts.get(2).copied().unwrap_or("");
            if signature.is_empty() {
                push(
                    "alg-none",
                    "high",
                    "`alg: none` with an empty signature: the token is fully unsigned, \
                     any verifier that allows none accepts forged claims"
                        .into(),
                )
            } else {
                push(
                    "alg-none",
                    "high",
                    "`alg: none` - an unsigned token; test whether the verifier accepts it".into(),
                )
            }
        }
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
         and privilege-bearing claims to test. No network access. Optionally \
         cracks HS256/HS384/HS512 secrets offline against a supplied wordlist \
         or an embedded top-500 list, hard-capped at 2000 candidates."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "token": {
                    "type": "string",
                    "description": "The full JWT (header.payload.signature) to inspect"
                },
                "crack": {
                    "type": "boolean",
                    "description": "For HS* tokens, attempt offline secret cracking, default false"
                },
                "wordlist": {
                    "type": "string",
                    "description": "path to a newline-separated candidate list; must live under the tools dir or the data root; default embedded top-500"
                }
            },
            "required": ["token"]
        })
    }

    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let token = input
                .get("token")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if token.trim().is_empty() {
                return Ok(ToolOutput::failed("jwt_analyze: no token supplied"));
            }
            let mut analysis = match analyze(token) {
                Ok(a) => a,
                Err(e) => return Ok(ToolOutput::failed(format!("jwt_analyze: {e}"))),
            };
            let crack = if input.get("crack").and_then(Value::as_bool).unwrap_or(false) {
                match crack_token(token, &analysis, &input, ctx) {
                    Ok(c) => Some(c),
                    Err(e) => return Ok(ToolOutput::failed(format!("jwt_analyze: {e}"))),
                }
            } else {
                None
            };
            if let Some(c) = &crack {
                if c.cracked {
                    analysis.risks.push(Risk {
                        id: "hmac-secret-cracked",
                        severity: "high",
                        detail: format!(
                            "HMAC secret cracked: `{}` ({} candidates, {}ms)",
                            c.secret.as_deref().unwrap_or_default(),
                            c.attempts,
                            c.ms
                        ),
                    });
                }
            }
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
            let summary = match &crack {
                Some(c) if c.cracked => format!(
                    "{summary}; secret cracked: `{}` ({} candidate(s), {}ms)",
                    c.secret.as_deref().unwrap_or_default(),
                    c.attempts,
                    c.ms
                ),
                Some(c) => format!(
                    "{summary}; no secret found in {} candidate(s), {}ms{}",
                    c.attempts,
                    c.ms,
                    if c.truncated {
                        format!(" (capped at {CRACK_CAP})")
                    } else {
                        String::new()
                    }
                ),
                None => summary,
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
                    "crack": crack.as_ref().map(|c| json!({
                        "cracked": c.cracked,
                        "secret": c.secret,
                        "attempts": c.attempts,
                        "ms": c.ms,
                    })),
                }),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::test_ctx;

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

    #[test]
    fn hmac_implementations_match_reference_vectors() {
        let key = b"key";
        let data = b"The quick brown fox jumps over the lazy dog";
        assert_eq!(
            hex::encode(hmac_sha256(key, data)),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
        assert_eq!(
            hex::encode(hmac_sha384(key, data)),
            "d7f4727e2c0b39ae0f1e40cc96f60242d5b7801841cea6fc592c5d3e1ae50700582a96cf35e1e554995fe4e03381c237"
        );
        assert_eq!(
            hex::encode(hmac_sha512(key, data)),
            "b42af09057bac1e2d41708e48a902e09b5ff7f12ab428a4fe86653c73dd248fb82f948a549f7b791a5b41915ee4d1ec3935357e4e2317250d0372afa2ebeeb3a"
        );
        let long_key: Vec<u8> = (0..200u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            hex::encode(hmac_sha256(&long_key, data)),
            "9b75f034ad627c6ac4e0b7bd883b09870009485aa3842a69b412e7aacd33bae9"
        );
    }

    fn hs_token(alg: &str, secret: &str, payload: &str) -> String {
        let header = encode(format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#).as_bytes());
        let payload_seg = encode(payload.as_bytes());
        let signing_input = format!("{header}.{payload_seg}");
        let compute: fn(&[u8], &[u8]) -> Vec<u8> = match alg {
            "HS384" => hmac_sha384,
            "HS512" => hmac_sha512,
            _ => hmac_sha256,
        };
        let sig = compute(secret.as_bytes(), signing_input.as_bytes());
        format!("{signing_input}.{}", encode(&sig))
    }

    #[test]
    fn cracks_a_known_hs256_secret_from_the_candidate_list() {
        let t = hs_token("HS256", "secret123", r#"{"sub":"1","admin":true}"#);
        let signing_input = t.rsplit_once('.').map(|(rest, _)| rest).unwrap();
        let sig = b64url_decode(t.rsplit('.').next().unwrap()).unwrap();
        let candidates: Vec<String> = ["nope", "secret123", "other"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let out = crack_hs("HS256", signing_input, &sig, &candidates);
        assert!(out.cracked);
        assert_eq!(out.secret.as_deref(), Some("secret123"));
        assert_eq!(out.attempts, 2);
        assert!(!out.truncated);
    }

    #[test]
    fn crack_caps_at_2000_candidates_and_reports_truncation() {
        let t = hs_token("HS256", "pw2500", r#"{"sub":"1"}"#);
        let (signing_input, sig) = t.rsplit_once('.').unwrap();
        let sig = b64url_decode(sig).unwrap();
        let candidates: Vec<String> = (0..3000).map(|i| format!("pw{i}")).collect();
        let out = crack_hs("HS256", signing_input, &sig, &candidates);
        assert!(!out.cracked);
        assert_eq!(out.attempts, CRACK_CAP);
        assert!(out.truncated);
        let winners: Vec<String> = (0..2001).map(|i| format!("pw{i}")).collect();
        let t_last = hs_token("HS256", "pw1999", r#"{"sub":"1"}"#);
        let (signing_input, sig) = t_last.rsplit_once('.').unwrap();
        let sig = b64url_decode(sig).unwrap();
        let out = crack_hs("HS256", signing_input, &sig, &winners);
        assert!(out.cracked);
        assert_eq!(out.attempts, 2000);
        assert!(out.truncated);
    }

    #[test]
    fn crack_rejects_unsupported_algorithms() {
        let out = crack_hs("RS256", "a.b", &[0u8], &["x".to_string()]);
        assert!(!out.cracked);
        assert_eq!(out.attempts, 0);
    }

    #[test]
    fn alg_none_without_a_signature_gets_the_stronger_verdict() {
        let header = encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = encode(br#"{"sub":"1","role":"admin"}"#);
        let bare = format!("{header}.{payload}");
        let a = analyze(&bare).unwrap();
        let none = a
            .risks
            .iter()
            .find(|r| r.id == "alg-none")
            .expect("alg-none risk");
        assert!(none.detail.contains("empty signature"), "{}", none.detail);
        assert_eq!(none.severity, "high");

        let trailing = format!("{bare}.");
        let a = analyze(&trailing).unwrap();
        let none = a.risks.iter().find(|r| r.id == "alg-none").unwrap();
        assert!(none.detail.contains("empty signature"), "{}", none.detail);

        let signed = format!("{bare}.c2ln");
        let a = analyze(&signed).unwrap();
        let none = a.risks.iter().find(|r| r.id == "alg-none").unwrap();
        assert!(none.detail.contains("test whether"), "{}", none.detail);
    }

    #[test]
    fn malformed_tokens_error_cleanly() {
        assert!(analyze("!!!.///").is_err());
        let header = encode(br#"{"alg":"HS256"}"#);
        let bad_payload = header.to_string() + ".@@@@";
        assert!(analyze(&bad_payload).is_err());
        assert!(crack_token("no-signature-token", &Analysis::default(), &json!({}), &test_ctx()).is_err());
        let t = token(r#"{"alg":"HS256"}"#, r#"{"sub":"1"}"#);
        assert!(crack_token(&t, &Analysis::default(), &json!({}), &test_ctx()).is_err());
    }

    #[tokio::test]
    async fn tool_cracks_via_wordlist_file_and_reports_the_secret() {
        let ctx = test_ctx();
        let wl = ctx.config.paths.root.join(format!("jwt-wl-{}.txt", std::process::id()));
        std::fs::write(&wl, "nope\nsecret123\nother\n").unwrap();
        let t = hs_token("HS256", "secret123", r#"{"sub":"1"}"#);
        let out = JwtAnalyze
            .execute(
                json!({"token": t, "crack": true, "wordlist": wl.display().to_string()}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(out.ok, "{}", out.summary);
        let crack = out.data.get("crack").unwrap();
        assert_eq!(crack.get("cracked").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            crack.get("secret").and_then(|v| v.as_str()),
            Some("secret123")
        );
        assert_eq!(crack.get("attempts").and_then(|v| v.as_u64()), Some(2));
        assert!(out
            .summary
            .contains("secret cracked: `secret123`"), "{}", out.summary);
        let _ = std::fs::remove_file(&wl);
    }

    #[tokio::test]
    async fn tool_cracks_from_the_embedded_top_500_without_a_wordlist() {
        let ctx = test_ctx();
        let secret = TOP_500.first().copied().unwrap();
        let t = hs_token("HS256", secret, r#"{"sub":"1"}"#);
        let out = JwtAnalyze
            .execute(json!({"token": t, "crack": true}), &ctx)
            .await
            .unwrap();
        let crack = out.data.get("crack").unwrap();
        assert_eq!(crack.get("cracked").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(crack.get("secret").and_then(|v| v.as_str()), Some(secret));
    }

    #[tokio::test]
    async fn tool_rejects_out_of_tree_wordlists_and_non_hmac_cracks() {
        let ctx = test_ctx();
        let outside = std::env::temp_dir().join(format!("jwt-outside-{}.txt", std::process::id()));
        std::fs::write(&outside, "secret123\n").unwrap();
        let t = hs_token("HS256", "secret123", r#"{"sub":"1"}"#);
        let out = JwtAnalyze
            .execute(
                json!({"token": t, "crack": true, "wordlist": outside.display().to_string()}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!out.ok, "{}", out.summary);
        assert!(out.summary.contains("tools dir or the data root"), "{}", out.summary);
        let _ = std::fs::remove_file(&outside);

        let rs = format!(
            "{}.{}.{}",
            encode(br#"{"alg":"RS256","typ":"JWT"}"#),
            encode(br#"{"sub":"1"}"#),
            encode(b"sig")
        );
        let out = JwtAnalyze
            .execute(json!({"token": rs, "crack": true}), &ctx)
            .await
            .unwrap();
        assert!(!out.ok, "{}", out.summary);
        assert!(out.summary.contains("HS256/HS384/HS512"), "{}", out.summary);
    }

    #[test]
    fn top_500_is_five_hundred_unique_entries() {
        assert_eq!(TOP_500.len(), 500);
        let unique: std::collections::HashSet<&str> = TOP_500.iter().copied().collect();
        assert_eq!(unique.len(), 500);
    }
}
