# Reverse Engineering

Scanners test what the network answers. Reverse engineering reads what the
client already knows. A shipped client is a confession: every endpoint,
every embedded key, every crypto shortcut is inside the bundle the target
hands to its own users.

`rea_analyze` is Lantern's interface to the REA framework. It runs offline
analysis, stores the full Evidence JSON as an artifact, returns an
`evidence_id`, and degrades gracefully when the underlying engines are
absent — it tells you what it could not run instead of guessing.

```json
{"tool": "rea_analyze", "input": {"action": "doctor"}}
```

Start every RE engagement with `doctor`: it reports which engines are
present before you plan around them. `list` prints the offline command
inventory.

## The actions

| Action | Surface | What it inspects |
|---|---|---|
| `js` | JavaScript / Electron bundles | endpoints, keys, crypto, from a bundle file or extracted app tree |
| `binary` | native binaries, firmware | Ghidra headless free path — functions, strings, crypto constants |
| `android` | Android APKs | manifest (exported components, permissions, backup flags), components, secrets |
| `web` | live sessions | an in-scope URL at runtime, or a HAR/SAZ/mitmproxy capture file |
| `doctor` | — | engine readiness check |
| `list` | — | offline command inventory |

Parameters worth knowing: `path` for local files (under the tools dir or
the data root), `url` for `action=web` live inspection (in scope), `capture`
for capture files, `provider_id` to choose an engine such as `ghidra` or
`kuna` — REA never installs engines.

## The four surfaces

### 1. JavaScript bundles — cheapest, do first

Pull every `*.js` from the page (hashed Angular/Vite bundles hide lazy
chunks — enumerate them from the main bundle), then hunt for:

- absolute URLs — the backend topology
- `apiUrl` / `endpoint` / `baseURL` assignments
- `/v[0-9]/` route fragments and `fetch|post(` call sites
- key-like constants: `apiKey`, `Secret`, `HANDSHAKE`, `salt`,
  `BEGIN PUBLIC`
- feature flags: `bypassCaptcha`, `debug`

Angular specifics: `environment.*` references reveal the config surface;
interceptors reveal signing and auth header schemes.

`js_analyze` (see [Web Exploitation](web-exploitation.md)) is the lighter
sibling: bundle and source-map analysis with secret extraction. Reach for
`rea_analyze action=js` when you want the structured evidence artifact.

### 2. Android APKs — `rea_analyze action=android`

Pull the APK (Play Store, or the target's own CDN link in the site), then
extract: the manifest (exported components, permissions, backup flags),
`strings.xml` API keys, smali endpoints and crypto constants, and the
network security config's cleartext domains.

The goal list: API base URLs not in DNS, embedded API keys, PIN/crypto
schemes, and certificate pinning — which tells you whether MITM proxying
will work before you try it.

### 3. Native binaries and firmware — `rea_analyze action=binary`

Ghidra headless (the free provider) gives functions, strings, and crypto
constants from shipped binaries. Firmware in scope: filesystem dump, then
`etc/shadow`, hardcoded credentials, service configs. RE only what the
engagement authorizes — a device in scope is not a license for its whole
firmware image.

### 4. Live runtime — operator-gated, last

Hooking a running process (Frida/GDB class tooling) is the highest-signal
and highest-intrusiveness surface: dump keys from crypto functions, trace
the API calls the UI actually makes. Authorized hosts only, and only when
the static surfaces have not answered the goal.

## The evidence contract

Every RE claim cites where it came from: file + offset (binaries), bundle +
function name (JS), smali class (APK). `rea_analyze` stores the full
Evidence JSON as an artifact and returns an `evidence_id` — reference it in
the fact.

Confidence is a ladder, and you say which rung you are on:

| Rung | Meaning |
|---|---|
| observed | read directly from the artifact |
| derived | computed from observed data |
| inferred | pattern-matched, unproven |

The companion skill (`reverse-engineering-methodology`, number 125 in the
built-in library) carries this contract and the worked example below. Load
it with `lantern skills show reverse-engineering-methodology`.

## Worked example: the Honeycoin handshake key

From the Honeycoin engagement (Kenya-based cross-border payments fintech,
December 2026) — the complete arc from "the edge is armored" to a reportable
design flaw.

**1. Bypass the edge by origin discovery.** The public site sits behind
Cloudflare + Sucuri. Certificate-transparency and DNS work found the
origins: `pay.honeycoin.app` → AWS direct (13.215.239.219), `crypto.` →
Heroku direct, `api-v2.` → an undocumented Heroku v2 API, plus GCP Cloud
Functions and Stripe/Firebase verified via DNS TXT.

**2. Read the client bundle.** `pay.honeycoin.app/main-*.js`, 654 KB, gave
up the B2B API design:

```
/b2b/users, /b2b/users/onboarding, /b2b/beneficiaries,
/b2b/invoices/:id, /b2b/transactions, /b2b/ips/:id, /core/files,
/v3/b2b/get-transaction, /verify-2fa, /configure-2fa,
/v3/validate-otp, /v3/encrypt-pin, /v3/decrypt-pin, /v3/encrypt-password
```

**3. Find the embedded key.** The bundle carries a 126-character AES key
labeled `BD_HANDSHAKE` — the "encrypted payload" handshake material, shipped
to every visitor. If the key is not rotated server-side, PIN and 2FA
payloads are client-forgeable.

**4. Test the design honestly.** Live forging attempts with the bundled key
were rejected ("Missing encrypted payload") — the key appears rotated
server-side. **The design flaw stands even though the specific key is
rotated**: an unauthenticated `decrypt-pin` endpoint is a PIN oracle, and
raw Node exception leaks (`"Cannot read properties of undefined (reading
'replace')"`) show there is no schema validation layer.

**5. Confirm with the campaign.** The autonomous campaign (141 steps) added
3 findings — TLS 1.0/1.1 on the apex, a session cookie missing `SameSite` on
the crypto host, missing headers — with 2/2 goals proven, 100 assets, and 83
captured exchanges. No credentials were recovered; the API auth layer held.

The reportable weakness is the *design*: client-side crypto material plus
unauthenticated crypto endpoints. The fix is server-side rotation plus an
authenticated envelope — the kind of finding no scanner produces, and the
reason the RE surface exists.

## Turning RE into attack surface

1. New endpoints → record them as assets, then probe with the web chain
   (see [Web Exploitation](web-exploitation.md)).
2. Embedded keys → `secret_scan` confirms the class; test scope and
   rotation before claiming impact. A Stripe publishable key is public by
   design; a server-side API key in a bundle is critical.
3. Crypto schemes → compare with the session the server actually accepts;
   the gap between them is the finding.
4. Everything → bind to the evidence artifact id, and keep the confidence
   ladder honest.
