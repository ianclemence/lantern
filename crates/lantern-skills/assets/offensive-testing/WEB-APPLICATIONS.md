# Web application playbooks

Each class: the hypothesis, the minimum safe probe, the evidence that proves it,
and the trap that produces false positives. Use the smallest probe that
falsifies the hypothesis.

## Injection

### SQL injection (SQLi)
- **Probe**: compare `'`, `''`, arithmetic (`1' AND 1=1--` vs `1' AND 1=2--`) in
  every parameter, header, cookie and JSON field; observe boolean, time or
  error differences. Union only after a boolean proof.
- **Evidence**: paired requests (true/false) with identical context, the
  differing response, and a data-extraction proof limited to a canary row.
- **Trap**: WAF blocks and generic 500s are not injection; a reflected quote is
  not a SQL error. Blind timing needs repeated baselines.

### NoSQL injection
- **Probe**: operator objects (`{"$ne":null}`, `{"$gt":""}`) where JSON is
  accepted; array/parameter pollution; `$where`/`$regex` only with permission.
- **Evidence**: authentication or filter bypass with the operator payload and
  the equivalent literal rejected.
- **Trap**: client-side filtering; a 200 with empty results is not a bypass.

### Command injection / RCE
- **Probe**: harmless canary (`; id`, `$(id)`, backticks, newline) in fields
  that plausibly reach a shell; time-based with `sleep` only if blind.
- **Evidence**: canary output or timing correlated with the injected token, and
  a control without it.
- **Trap**: template evaluation of the payload server-side vs the shell; prove
  which layer executed.

### SSTI
- **Probe**: arithmetic polyglots (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`) in
  templates, filenames, emails and error pages.
- **Evidence**: evaluated result in the response and the engine fingerprint
  from an error or deterministic probe.
- **Trap**: client-side templating; reflected payloads that never execute.

### XXE
- **Probe**: custom entity with an in-band file (`file:///etc/hostname`) or
  OOB callback; test SOAP/SAML/SVG/DOCX/XLSX parsers.
- **Evidence**: file content or a callback containing the entity marker.
- **Trap**: parser rejects DTDs; a 400 is not proof. Do not exfiltrate real
  secrets—use a canary file.

### LDAP injection
- **Probe**: `*)(uid=*` and boolean pairs in login/search filters.
- **Evidence**: authentication or directory-search result change with the
  filter payload and a control.
- **Trap**: application-side normalization; enumerate only what the test
  account is authorised to see.

### Deserialization
- **Probe**: identify the format (Java `AC ED`, PHP `O:`, Python pickle, .NET
  `AAEAAAD`, YAML tags, node-serialize). Use a benign gadget that writes a
  canary file or DNS callback.
- **Evidence**: callback or canary effect from a controlled payload, plus the
  exact endpoint and content type.
- **Trap**: never use a real exploit chain or a public RCE gadget in production.

## Client-side

### XSS (reflected/stored/DOM)
- **Probe**: context-aware canary (`"><svg onload=...>`, `';alert(1)//`,
  `${alert(1)}`) in every reflection and sink (`innerHTML`, `document.write`,
  `eval`, `location`, `postMessage`).
- **Evidence**: execution in a real browser with the exact sink and source; a
  stored payload on a page another principal views.
- **Trap**: self-XSS, CSP-blocked payloads, and HTML injection without script
  execution are not XSS. Prove execution.

### DOM XSS and client-side sinks
- **Probe**: trace `location.hash/search`, `postMessage`, `window.name`,
  `document.referrer` into sinks; check framework bypasses.
- **Evidence**: source→sink path with a browser console proof.
- **Trap**: server-side sanitisation that the client bypasses.

### HTML injection
- **Probe**: markup that renders without script; useful mainly as a
  prerequisite for phishing or CSS exfiltration.
- **Evidence**: rendered markup in a victim-visible context.
- **Trap**: reporting it as XSS; severity depends on the demonstrated effect.

### CSRF
- **Probe**: replay a state-changing request without the CSRF token and with a
  foreign `Origin`; check `SameSite`, token binding and method override.
- **Evidence**: the state change observed under the victim identity.
- **Trap**: JSON-only endpoints that require a preflight; a missing token that
  the server never checks is not automatically exploitable if another control
  (Origin check) holds.

### Clickjacking
- **Probe**: frame the sensitive page; check `X-Frame-Options`/`frame-ancestors`
  and whether the framed action is meaningful.
- **Evidence**: a framed PoC that performs a sensitive action with one click.
- **Trap**: framable pages with no consequential action.

### CORS misconfiguration
- **Probe**: send `Origin: https://evil.test` and a null origin; compare
  `Access-Control-Allow-Origin`/`-Credentials`.
- **Evidence**: a cross-origin read of authenticated data from a page the
  attacker controls.
- **Trap**: wildcard without credentials; reflected origin without credentials.

### Host header injection
- **Probe**: change `Host`, `X-Forwarded-Host`, `Forwarded`; observe password
  reset links, cache keys, redirects and routing.
- **Evidence**: attacker-controlled host in a security-relevant output
  (reset link, absolute URL, cache key).
- **Trap**: the header is reflected but never used in a trusted decision.

### HTTP request smuggling
- **Probe**: CL.TE / TE.CL / TE.TE desync pairs against a lab replica or with
  explicit permission; detect via timing and a benign front-end/back-end
  differential.
- **Evidence**: a smuggled prefix affecting another request, reproduced twice.
- **Trap**: shared production infrastructure; a single timeout is not proof.

### Web cache poisoning / deception
- **Probe**: unkeyed headers (`X-Forwarded-Host`, `X-Original-URL`), parameter
  cloaking, cache key normalization differences; use a unique canary.
- **Evidence**: the poisoned response served to a second clean request, with
  cache headers shown.
- **Trap**: per-user cache; a reflected response that is never cached.

### Open redirect
- **Probe**: `redirect`, `next`, `return`, `continue`, `url`, `callback`;
  protocol-relative and encoded variants.
- **Evidence**: a 30x to an attacker domain from the trusted origin.
- **Trap**: client-side `location` assignment without a server redirect;
  allowlisted external domains.

### File upload
- **Probe**: extension/MIME/magic mismatch, double extensions, `.htaccess`,
  SVG with script, polyglots, path traversal in the filename, archive
  extraction (zip-slip).
- **Evidence**: execution, retrieval as HTML, or write outside the upload root.
- **Trap**: uploads stored outside the web root with forced download.

### LFI / path traversal
- **Probe**: `../`, encoded and double-encoded variants, wrappers
  (`php://filter`), null byte where relevant; use a canary file.
- **Evidence**: canary file content or a directory listing outside the root.
- **Trap**: normalization that blocks traversal; reading a public file.

### Race conditions
- **Probe**: parallelize the same state-changing request (coupon, withdrawal,
  vote, invite) and compare with sequential execution; use last-byte sync for
  precise windows.
- **Evidence**: two successes where the invariant allows one, with timestamps.
- **Trap**: idempotent endpoints; duplicates caused by retries.

## Session, identity and authentication

### Session management
- **Probe**: fixation (set a known session id before login), rotation on
  privilege change, logout invalidation, cookie flags, concurrent sessions,
  token lifetime.
- **Evidence**: the old session still valid after logout/login where it should
  not be, or a fixed id adopted after authentication.
- **Trap**: stateless JWTs where "logout" is client-side by design.

### JWT and crypto
- **Probe**: `alg:none`, key confusion (RS256→HS256), weak HS256 secret,
  `kid` injection/traversal, `jku`/`x5u` SSRF, claim tampering, expiry checks.
- **Evidence**: a forged token accepted by a protected endpoint.
- **Trap**: a token rejected by the gateway but accepted downstream (or vice
  versa); test the actual enforcing layer.

### OAuth / OIDC
- **Probe**: `redirect_uri` manipulation (path, subdomain, open redirect),
  missing `state`, PKCE downgrade, code reuse, token leakage via referrer,
  implicit-flow tokens, scope escalation.
- **Evidence**: code/token delivered to an attacker-controlled redirect, or a
  scope/identity escalation with the issued token.
- **Trap**: the provider validates redirect URIs exactly; a reflected error is
  not a bypass.

### SAML
- **Probe**: signature wrapping, comment truncation, XXE in assertions,
  audience/recipient confusion, unsigned assertion acceptance, XML canonical-
  ization gaps.
- **Evidence**: an assertion accepted with a modified subject or audience.
- **Trap**: test IdP and SP separately; a lab IdP is not the production trust
  boundary.

### MFA bypass
- **Probe**: response manipulation, code reuse, unlimited attempts, backup-code
  weakness, push fatigue (with permission), factor-enrollment takeover,
  step-skipping in the flow.
- **Evidence**: access to the protected resource without a valid second factor.
- **Trap**: rate limits that only trigger after N attempts; test the real
  production policy.

### Account takeover (ATO) and forgot-password
- **Probe**: reset-token entropy, host-header poisoning of reset links, token
  reuse/expiry, email-change without re-auth, OTP leakage, user enumeration,
  session not invalidated after reset.
- **Evidence**: control of the victim account or of the reset channel.
- **Trap**: enumeration alone is low/info unless it enables a real attack.

### Brute force and credential stuffing
- **Probe**: lockout, rate limit, CAPTCHA, IP/identity rotation, timing,
  password policy. Use a tiny credential list and stop at the first success.
- **Evidence**: a successful login from a bounded, authorised attempt set.
- **Trap**: never run large lists; that is availability abuse and usually
  outside scope.

### CAPTCHA bypass
- **Probe**: reuse of a solved token, missing server-side verification, audio/
  image OCR only with permission, parameter removal, response manipulation.
- **Evidence**: automated success without solving the challenge.
- **Trap**: client-side-only widgets with a server check that still holds.

### Business logic
- **Probe**: negative/zero quantities, currency/rounding, coupon stacking,
  workflow step skipping, role self-assignment, refund/chargeback loops,
  approval bypass, limit circumvention across accounts.
- **Evidence**: a financial or authorisation outcome the business invariant
  forbids, with the exact sequence.
- **Trap**: intended promotions; confirm the invariant with the owner.

### Exceptional conditions
- **Probe**: error paths, partial failures, timeouts, malformed input,
  concurrency, resource exhaustion (bounded), fail-open behaviour.
- **Evidence**: a security decision that differs on the error path (auth
  bypass, data leak, state corruption).
- **Trap**: a 500 with no consequence.

## Protocols and infrastructure-adjacent web

### WebSocket
- **Probe**: origin check, authentication on upgrade, message-level authz,
  cross-site hijacking, injection into downstream consumers.
- **Evidence**: an unauthorised message accepted or data returned to a
  cross-origin socket.
- **Trap**: the handshake is authenticated but individual messages are not
  re-authorised for another user's object.

### Subdomain takeover
- **Probe**: dangling CNAME/A records to unclaimed cloud resources; fingerprint
  the provider's "not found" page.
- **Evidence**: control of content on the in-scope hostname.
- **Trap**: do not claim a resource on a third-party provider without written
  permission; a dangling record alone is a lead.

### TLS and network exposure
- **Probe**: protocol/cipher policy, certificate identity, HSTS, mixed content,
  exposed admin ports, default credentials (one attempt only), SNI routing.
- **Evidence**: a weak protocol accepted with data, or an exposed service with
  a demonstrated unauthorised action.
- **Trap**: scanner grades are not findings; prove the consequence.
