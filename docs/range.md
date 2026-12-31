# The Replica Range

Every technique in this documentation was proven somewhere before it shipped.
The replica range is where that happens on demand: a set of **self-owned
targets** running on your own host, each one a faithful stand-in for a system
class from real engagements — the EOL Drupal portal, the Exchange/OWA auth
surface, the PRTG appliance, the Exim mail edge, the classical-TLS endpoint,
and a service that exists to be broken cryptographically.

The range is rehearsal space. You can run the complete kill chain against it —
recon, crypto audit, exploitation, credential attacks, chaining — with zero
authorization paperwork, because you own every packet of it. When a real
engagement opens, you have already run the play.

```
lantern range up
```

brings every service up on `127.0.0.1` and prints what it started.

```
lantern range status
```

probes each port and reports the pid. `lantern range down` stops everything
(pidfiles first, then an orphan sweep over `/proc` so a service that lost its
pidfile is never left running).

## The services

| Service | Port | Replica of | Credentials |
|---|---|---|---|
| `portal` | 8801 | EOL Drupal 8 portal (the finance.gov.mw class) | `admin` / `Drupal8Admin!`, `editor` / `Editor2024#` |
| `owa` | 8802 | Exchange/OWA auth endpoint | `administrator` / `Exchange2019!`, `svc_scan` / `ScanOnly2025$` |
| `prtg` | 8803 | PRTG monitoring login (the FINBANK-KAV1 class) | `prtgadmin` / `prtgadmin` (the defaults) |
| `mail` | 8804 | Exim-class SMTP edge | — |
| `mail-http` | 8805 | the relay rehearsal helper | — |
| `tlsd` | 8806 | classical-TLS endpoint | — |
| `crypto-app` | 8807 | the crypto-prey class | `operator` / `Operator2025!` |

All credentials are plaintext **by design** — this is a training range, not
production. `range/manifest.json` describes every service: its class, flaws,
endpoints, and which Lantern tool attacks it. The kill chain and the cookbook
both read from that manifest.

## What each service teaches

### The portal — web exploitation, end to end

The Drupal-class portal carries the four flaws the live engagement found on a
real government site:

- **`/install.php` reachable unauthenticated** — the full installer, the high
  finding on finance.gov.mw.
- **Directory listing on `/sites/default/files/`** — including a fake
  `users-backup.sql` (the nic-bank directory-listing finding).
- **A CSRF-rotating login form** — the token changes on every GET, which is
  exactly what `form_brute`'s rotation logic is built to handle.
- **`/api/session` issuing HS256 JWTs signed with the hardcoded secret
  `drupal8secret`** — feed the token to `jwt_analyze` with `crack: true`.

Run the web hunt against it:

```
lantern hunt --target http://127.0.0.1:8801 --scope 127.0.0.1,localhost --offensive crypto
```

A real run surfaces: install.php reachable (high), directory listing with
internal files exposed (medium), user names disclosed via the SQL backup, the
session cookie without a Secure flag — and, when the form rotation and the
brute do not compose, an honest note saying precisely why.

### The OWA endpoint — NTLM, for real

`/owa/auth.owa` performs a genuine NTLMv2 handshake: type 1 → challenge →
type 3, verified in-file against the users' NT hashes (MD4 implemented in the
service — Python's hashlib no longer ships it). HTTP Basic works as a fallback
path. Every attempt lands in `range/state/owa_attempts.log`, so a spray run
leaves an auditable trail — the same lockout-safety observability the real
credential tools enforce.

### The TLS endpoint — the classical posture, measurable

`tlsd` serves HTTPS with a self-signed **RSA-1024** certificate and accepts
**TLS 1.0 and 1.1 only** — TLS 1.2 is refused. It is the measurable target for
the `crypto` probe kind:

```
lantern hunt --target https://127.0.0.1:8806 --scope 127.0.0.1,localhost crypto
```

The `crypto_surface` section classifies the cert algorithm and key size against
the PQC policy table (RSA-1024 lands `broken`), reports the accepted protocol
versions, and hands the agent a prey-ranked starting point.

### The crypto-app — seven flaws, seven exploits

`crypto-app` is a deliberately flawed service whose seven weaknesses are live,
wire-exploitable versions of the bug classes in the cryptobench corpus. Each
one is paired with the `crypto_exploit` action that defeats it:

| # | Flaw | The exploit action |
|---|---|---|
| 1 | CBC decryption distinguishes padding failures from MAC failures (a live padding oracle) | `padding-oracle` |
| 2 | HS256 JWTs signed with a top-500 password | `jwt_analyze` crack → `forge-jwt` |
| 3 | `/api/jwt/profile` also verifies tokens HMAC'd with the RSA **public** key material (CVE-2015-9235 confusion) | `forge-jwt` with `confusion_pubkey_pem` |
| 4 | AES-GCM nonce counter resets on restart — nonce reuse is observable via `/api/gcm/messages` | `keystream-recover` |
| 5 | ECDSA nonce `k` repeats every 5 signatures (secp256k1) | `recover-ecdsa-key` |
| 6 | Ed25519 verification never checks scalar canonicality (`s + L` verifies) | `ed25519-malleability` |
| 7 | SHA-256 secret-prefix MAC with the secret length published | `length-extension` |

Two of the flaws deserve a closer look, because they are the ones operators
meet most often in the wild:

**The padding oracle.** `GET /api/cbc/decrypt?ct_b64=...&iv_b64=...` answers
`{"error":"padding"}` for a broken pad and `{"error":"mac"}` for a pad that
decrypted but failed the MAC — distinct, fast, and everything a padding-oracle
client needs. Point `crypto_exploit` at it:

```json
{"action": "padding-oracle", "url": "http://127.0.0.1:8807/api/cbc/decrypt",
 "method": "GET", "ciphertext_param": "ct_b64", "iv_param": "iv_b64",
 "iv": "...", "ciphertext": "...", "block_size": 16, "max_requests": 4608}
```

A real run recovers all 16 bytes of a block byte-by-byte — measured at 1,988
requests and 16 valid responses against the range, every one captured as
evidence. Budget one test-block per 256 candidates plus the pad-1
disambiguation requests, and set `max_requests` accordingly.

**The ECDSA nonce repetition.** Signs five messages apart share `r` — the
same nonce under two message hashes. `recover-ecdsa-key` computes
`k = (z1−z2)(s1−s2)⁻¹ mod n`, then `d = (s1·k−z1)·r⁻¹ mod n`, derives the
public key from the recovery and — when you pass `verify_pubkey` — proves the
recovered key by signing a fresh message and verifying it against the target's
published key. In the range's live run the recovered key reproduced the
service's own public key exactly, and the forged signature verified.

### The legacy session — the bitflip

`/api/cbc/token?user=...&legacy=1` issues a token whose JSON puts `role` in
the **first plaintext block**, and `/api/cbc/session` — a legacy verifier —
decrypts and trusts the claims without re-checking the MAC. That is the
classic IV-bitflip scenario: `cbc-bitflip` with `block_index: 0` modifies the
IV directly, nothing gets garbled, and the flipped session is accepted with
the tampered role. When the target block is deeper in the ciphertext, the
previous block garbles — the tool says so in its output, every time.

## The kill chain, as one rehearsal

The full sequence lives as an integration test
(`crates/lantern-cli/tests/killchain_range.rs`), so it runs on every build:

1. crack the weak JWT secret from a real login token, forge an admin token,
   and read the admin panel with it;
2. forge again through the public-key confusion and reach the panel a second
   way;
3. seal a secret, restart the service, seal again, observe the repeated nonce,
   and recover the second plaintext by keystream;
4. sign six messages, take signatures one and six, recover the private key,
   and verify a forged signature against the published public key;
5. malleate an Ed25519 signature (`s' = s + L`) and watch the target accept it;
6. length-extend the secret-prefix MAC and pass the verifier with the forged
   pair;
7. run the padding oracle and recover a full block;
8. bitflip the legacy session's role through the IV.

Eight chains, one owned range, every exchange captured. That is the whole
crypto program — audit ranks the prey, the exploit engine takes it — rehearsed
against systems where nothing is off-limits.

## Notes for operators

- The range binds `127.0.0.1` only. Nothing listens on an external interface.
- Services are stdlib Python; there is nothing to install.
- `range down` is idempotent and sweeps orphans; a crashed test leaves no
  listeners behind.
- State lives under `range/state/` and `range/crypto-app/state/` — keys are
  generated at first boot and persist across restarts (which is exactly what
  makes the nonce-reuse flaw observable).
- The beacon collector is not a range service: it runs inside
  `lantern daemon` (`LANTERN_C2_PORT`), so a rehearsal that ends with beacon
  persistence uses the real command channel end to end.
