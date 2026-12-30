---
name: reverse-engineering-methodology
description: "Reverse-engineer a target's software to find what scanners cannot: API endpoints, embedded keys, crypto schemes, and business logic. Covers the decision to RE, the evidence contract, and the four surfaces: JS bundles, Android APKs (via rea_analyze), captured binaries/firmware, and live runtime (Frida). Worked example: the Honeycoin BD_HANDSHAKE hardcoded AES key."
version: 1.0.0
license: MIT
platforms: [linux]
compatibility: Uses rea_analyze, js_analyze, http_probe, secret_scan.
metadata:
  tags: [reverse-engineering, mobile, apk, javascript, firmware, secrets]
  category: recon
  related_skills:
    - browser-agent
    - email-identity-audit
---

# REVERSE-ENGINEERING-METHODOLOGY

Scanners test what the network answers. Reverse engineering reads what the
client already knows. A shipped client is a confession: every endpoint, every
embedded key, every crypto shortcut is inside the bundle the target hands to
its own users.

## When to RE (and when not to)

RE when: the target ships a mobile app or rich JS SPA; API docs are absent;
auth uses an "encrypted payload" scheme; a firmware/device is in scope; a
scanner pass found the surface but not the logic.

Do not RE when: the surface is documented and the API answers OpenAPI/Swagger
(read those instead); when the effort answers no open goal (RE is expensive;
tie it to a goal).

## The evidence contract

Every RE claim cites where it came from: file + offset (binaries), bundle +
function name (JS), smali class (APK). `rea_analyze` stores the full Evidence
JSON as an artifact and returns an evidence_id — reference it in the fact.
Confidence ladder: observed (read from the artifact) > derived (computed from
observed data) > inferred (pattern-matched, unproven). Say which.

## The four surfaces

### 1. JavaScript bundles (cheapest, do first)
- Pull every `*.js` from the page (hashed Angular/Vite bundles hide lazy chunks —
  enumerate them from the main bundle).
- Grep for: absolute URLs (backend topology), `apiUrl/endpoint/baseURL`
  assignments, `/v[0-9]/` route fragments, `fetch|post\(` call sites,
  key-like constants (`apiKey`, `Secret`, `HANDSHAKE`, `salt`, `BEGIN PUBLIC`),
  feature flags (`bypassCaptcha`, `debug`).
- Angular: `environment.*` references reveal the config surface; interceptors
  reveal signing/auth header schemes (`X-Idempotency-Key` etc.).
- Worked example (Honeycoin, 2026-12-30): the B2B bundle leaked the whole
  backend topology (`api-v2` on Heroku, GCP Cloud Functions, crypto endpoint
  map) AND the 126-char AES `BD_HANDSHAKE` key hardcoded client-side — the
  "encrypted payload" scheme's key shipped to every visitor.

### 2. Android APK (rea_analyze action=android)
- Pull the APK (Play Store or the target's own CDN link in the site).
- Extract: manifest (exported components, permissions, backup flags),
  strings.xml (API keys), smali (endpoints, crypto constants), network
  security config (cleartext domains).
- The goal list: API base URLs not in DNS, embedded API keys, PIN/crypto
  schemes, certificate pinning (tells you whether MITM proxying will work).

### 3. Native binaries / firmware (rea_analyze action=binary)
- Ghidra headless (free provider) — functions, strings, crypto constants.
- Firmware in scope: filesystem dump → etc/shadow, hardcoded creds, service
  configs. RE only what the engagement authorizes.

### 4. Live runtime (rea_analyze action=runtime — Frida/GDB)
- Authorized hosts only, operator-gated: hook crypto functions to dump keys,
  trace API calls the UI makes. Highest signal, highest intrusiveness — last.

## Turning RE into attack surface

1. New endpoints → add them as assets (`record_asset`), probe with the web
   chain (sqli/xss/auth_compare).
2. Embedded keys → `secret_scan` confirms the class; test scope/rotation
   before claiming impact (a Stripe publishable key is public by design; a
   server-side API key in a bundle is a critical).
3. Crypto schemes → "encrypted payload" with a client-held key = forgeable
   payloads (attempt forgery against the endpoint; a rejection means rotation —
   report the design flaw, not a false exploit).
4. Version leakage → `cve_match` the banner/build; Exchange/nginx/php builds
   in theme paths and credits pages are fingerprints.

## Report discipline

- Name the artifact path for every claim (the Evidence JSON).
- Distinguish: key-in-client (design flaw) vs key-still-accepted (live
  exposure) vs forged-transaction-accepted (exploitation — requires the
  operator's consent gate).
- The remediation for client-held keys is always: rotate + move the secret
  server-side + per-session keys, never "hide it better".
