# Lantern prompt library

A set of copy-ready prompts for common authorized engagements. Each prompt
selects the objective and the evidence standard; the runtime still owns
authorization, scope, and the active-testing gate. Nothing here grants
permission to test a system.

Read the authorization note first, then copy the prompt for the engagement
type and replace the angle-bracket values.

## Authorization first

Use these prompts only where the system owner has given written authorization
and the assets are inside the declared scope.

- `--scope` is enforced by the runtime on every tool call. A refusal is final.
- `--offensive` enables state-changing and active tools. Use it only when the
  authorization covers them.
- Keep the constraints in every prompt: no destructive writes, no denial of
  service, no high-volume brute force, no persistence, no lateral movement,
  no data exfiltration. Use the smallest sample that proves or disproves the
  hypothesis.
- Test accounts, test tenants, and test data belong in the contract fields.
  Lantern does not invent credentials.
- Stop and record a limitation when a check cannot run. A limitation is not a
  finding and never proves a goal.

## Prompt anatomy

Lantern reads two layers from one instruction:

1. **Contract fields.** Lines shaped `KEY: value` near the top. These are
   parsed deterministically and shown in the intent card.
2. **Free-form objective.** The prose after the contract tells the agent what
   question to answer, what evidence counts, and what to deliver.

Use these keys:

| Key | Use |
|---|---|
| `SYSTEM_NAME` | Human name of the system under test |
| `TARGETS` | Primary hosts, URLs, or ranges |
| `AUTHORIZED_ASSETS` | Everything the authorization covers |
| `AUTHORIZED_ENVIRONMENTS` | Production, staging, lab, tenant, region |
| `OUT_OF_SCOPE` | Explicit exclusions |
| `TEST_ACCOUNTS` | Supplied accounts, never invented |
| `TEST_ROLES` | Roles or permission levels available to test |
| `TEST_TENANTS` | Tenant boundaries available to test |
| `TEST_DATA` | Safe data set or records to use |
| `KNOWN_ARCHITECTURE` | What the team already knows |
| `KNOWN_TECHNOLOGIES` | Frameworks, gateways, identity providers |
| `KNOWN_INTEGRATIONS` | Third-party services and trust relationships |
| `RATE_LIMIT` | Requests per second and back-off rule |
| `PRODUCTION_SAFETY_CONSTRAINTS` | Writes, lockouts, data, availability |
| `SPECIAL_INSTRUCTIONS` | Methodology focus and stop conditions |

Canonical shape:

```text
SYSTEM_NAME: <name>
TARGETS: <primary host or URL>
AUTHORIZED_ASSETS: <hosts, wildcards, IPs, CIDRs>
AUTHORIZED_ENVIRONMENTS: <environment and boundaries>
OUT_OF_SCOPE: <explicit exclusions>
TEST_ACCOUNTS: <supplied accounts only>
TEST_ROLES: <roles available>
TEST_TENANTS: <tenants available>
RATE_LIMIT: <limit and back-off rule>
PRODUCTION_SAFETY_CONSTRAINTS: no destructive writes; no denial of service;
  no high-volume brute force; smallest lockout-safe sample; no persistence;
  no lateral movement; no data exfiltration
SPECIAL_INSTRUCTIONS: <what to prioritize>

<Objective in plain prose. Name the property to prove, the evidence that would
prove it, the traps that would be false positives, and the deliverable.>
```

Then run it explicitly:

```sh
lantern "$(cat prompt.txt)" \
  --target <target> \
  --scope "<exact scope>" \
  --rounds 8 --workers 3 --intent-turns 10 --noise-ms 250
```

Add `--offensive` only when the authorization permits active testing. Run
`--dry-run` first when you want to validate target/scope inference with no
model call or network activity.

## Tuning

| Goal | Settings |
|---|---|
| Narrow, fast check | `--rounds 3 --workers 1 --intent-turns 5` |
| Normal web assessment | `--rounds 6 --workers 2 --intent-turns 8` |
| Broad external surface | `--rounds 8 --workers 3 --intent-turns 10` |
| Slow or fragile target | `--noise-ms 750` or higher; one worker |
| Deterministic role pipeline | `--pipeline` (prompt-first) or `lantern run` |
| Single vulnerability class | `lantern hunt <class> ...` |
| Auto-classified one-target hunt | `lantern autopilot ...` |

`--offensive` does not bypass scope. It only unlocks tools that change state
or perform active validation.

## 1. External web application

Use for a public site and its subdomains: exposed paths, default content,
headers, cookies, TLS, forms, and framework fingerprinting.

```text
SYSTEM_NAME: <public web application>
TARGETS: <app.example.com>
AUTHORIZED_ASSETS: <app.example.com, *.app.example.com, <ip>>
AUTHORIZED_ENVIRONMENTS: <production read-only surface>
OUT_OF_SCOPE: <admin back office, payment settlement, third-party SaaS>
RATE_LIMIT: <= 2 requests/second per host; stop and record on 429/503
PRODUCTION_SAFETY_CONSTRAINTS: no destructive writes; no denial of service;
  no high-volume brute force; smallest lockout-safe sample; no persistence;
  no lateral movement; no data exfiltration

Assess the authorized web surface and every in-scope subdomain. Start with
passive discovery, then confirm what is reachable. For each host, record the
final redirect destination, status, server, title, cookies, and security
headers. Establish the soft-404/catch-all baseline before calling any path
exposed: a 200 or 302 that returns the homepage is not an exposed file.

Test unauthenticated access to admin panels, default/placeholder content,
directory listing, source and backup files, `.git`, `.env`, framework debug
pages, and API documentation. For any candidate, prove the response differs
from the catch-all baseline in status, body, or content type.

Report only positives with a captured traffic id. Missing
X-Content-Type-Options, Referrer-Policy, and Permissions-Policy are
informational findings when the full header set was observed. Include the
exact header set in the evidence. Do not report a missing header from a
single response unless the tool reported the complete headers.

Deliverable: a prioritized finding list, each with asset, request, response
fragment, traffic id, impact, and remediation; then the open questions the
scope or credentials prevented you from answering.
```

Run with `--offensive` only if the engagement allows POST/PUT/PATCH/DELETE
validation.

## 2. API security

Use for REST, OpenAPI/Swagger, GraphQL, and internal-style JSON endpoints.

```text
SYSTEM_NAME: <API>
TARGETS: <api.example.com>
AUTHORIZED_ASSETS: <api.example.com, <ip>, <staging api if included>>
AUTHORIZED_ENVIRONMENTS: <production or staging>
OUT_OF_SCOPE: <third-party identity provider, payment processor>
TEST_ACCOUNTS: <account A, account B>
TEST_ROLES: <role A, role B>
TEST_TENANTS: <tenant A, tenant B if multi-tenant>
RATE_LIMIT: <= 2 requests/second; no credential stuffing; stop on 429/503
PRODUCTION_SAFETY_CONSTRAINTS: no destructive writes; no bulk export; no
  denial of service; no high-volume brute force; no persistence

Map the API before testing it: OpenAPI/Swagger documents, GraphQL
introspection, route names from JavaScript, error-shape differences, and
versioned endpoints. Build a small inventory of methods, parameters, auth
requirements, and object identifiers.

Test authentication and object authorization with the supplied accounts:
missing authentication, broken object-level authorization (BOLA/IDOR),
broken function-level authorization, mass assignment, excessive data
exposure, and inconsistent enforcement between versions. Use only records
created for this test or explicitly supplied test records. Never enumerate
real users or dump another tenant's data; stop at the smallest response that
proves the authorization boundary failed.

Where GraphQL is present, test introspection exposure, query depth/cost
limits, field-level authorization, and batching. Where JWT/OAuth is present,
record token shape and claims without printing secrets.

Deliverable: endpoint inventory, authorization matrix (role x endpoint),
confirmed findings with request/response and traffic ids, and the endpoints
that still need a credential or a second tenant.
```

## 3. Authentication, session, OAuth, SAML, and MFA

Use when identity is the primary attack surface.

```text
SYSTEM_NAME: <identity surface>
TARGETS: <login.example.com>
AUTHORIZED_ASSETS: <login, idp metadata, callback URLs>
AUTHORIZED_ENVIRONMENTS: <staging preferred; production with test accounts>
OUT_OF_SCOPE: <real user accounts, production MFA devices, third-party IdP admin>
TEST_ACCOUNTS: <account without MFA, account with MFA, disabled account>
TEST_ROLES: <user, admin>
RATE_LIMIT: <= 1 authentication attempt/second; stop after a small
  lockout-safe sample; never spray
PRODUCTION_SAFETY_CONSTRAINTS: no account lockout, no password reset against
  real users, no session hijacking of real users, no persistence

Map the full identity flow: login, logout, session refresh, remember-me,
password reset, email change, MFA enrollment and challenge, OAuth/OIDC
authorize/token/userinfo, SAML request/response, and error paths.

Test with supplied accounts only: session fixation, session rotation on
privilege change, cookie flags, logout invalidation, concurrent sessions,
MFA bypass through alternate flows, OAuth state/nonce/PKCE/redirect_uri
handling, token audience and scope, SAML signature/audience/recipient/
destination validation, replay, and XML handling. For each candidate, show
the exact request and the response that differs from the protected baseline.
Do not attempt to access another real user's account; use the test accounts.

Deliverable: flow diagram, per-flow result, confirmed weaknesses with traffic
ids, and a short list of checks blocked by missing test accounts or MFA
devices.
```

## 4. IDOR, BOLA, and broken authorization

Use for a focused object-authorization review with two roles or tenants.

```text
SYSTEM_NAME: <multi-role application>
TARGETS: <app.example.com>
AUTHORIZED_ASSETS: <app.example.com, api.example.com>
AUTHORIZED_ENVIRONMENTS: <staging or production with test data>
OUT_OF_SCOPE: <real customer records, bulk export, destructive actions>
TEST_ACCOUNTS: <user A, user B>
TEST_ROLES: <role A, role B>
TEST_TENANTS: <tenant A, tenant B>
TEST_DATA: <records created for this test>
RATE_LIMIT: <= 2 requests/second; no enumeration loops
PRODUCTION_SAFETY_CONSTRAINTS: no writes outside test records; no bulk
  export; no denial of service; no persistence

Identify every object reference: path ids, query ids, JSON body ids, nested
objects, bulk endpoints, export/report endpoints, file ids, and GraphQL node
ids. With account A, request account B's object id and compare the response
with A's own object. Test read, update, delete, and method-swap variants only
where the authorization permits state changes. Test nested and bulk paths
because a top-level check often misses them.

A 403/404 is the expected denial. A 200 with B's data, a different error
shape, or a partial object is a candidate. Use only test records; never
exfiltrate real data. Stop at the minimum response that proves the boundary
failed.

Deliverable: object inventory, role/tenant matrix, each confirmed break with
the two requests and traffic ids, and false positives ruled out.
```

## 5. DNS, subdomain takeover, and email posture

Use for passive and low-impact external DNS review.

```text
SYSTEM_NAME: <domain portfolio>
TARGETS: <example.com>
AUTHORIZED_ASSETS: <example.com, *.example.com, <ip>>
AUTHORIZED_ENVIRONMENTS: <external DNS only>
OUT_OF_SCOPE: <registering or claiming third-party resources>
RATE_LIMIT: <= 1 DNS query/second per resolver; stop on rate limits
PRODUCTION_SAFETY_CONSTRAINTS: passive lookups only; do not claim, register,
  or modify a dangling resource; do not send email

Enumerate the zone from certificate transparency and public DNS. For every
name, record A/AAAA/CNAME/MX/NS/TXT/SOA and the CNAME chain. Test for
subdomain takeover by matching the chain to a known unclaimed provider
fingerprint and an HTTP response that confirms the provider's placeholder.
Do not register or claim the resource; a takeover is proven only by the
provider's own placeholder response and a captured exchange.

Review SPF, DKIM selectors that are published, DMARC (`p`, `sp`, `rua`),
DNSSEC (DS/DNSKEY/RRSIG validation), dangling NS/MX, wildcard DNS, and
zone-transfer exposure. Distinguish an absent record from a record you did
not query.

Deliverable: host inventory with CNAME chains, takeover candidates with
provider fingerprint and HTTP evidence, email/DNS posture table, and a list
of names that could not be resolved inside scope.
```

## 6. TLS and exposed network services

Use for transport and service exposure on authorized hosts.

```text
SYSTEM_NAME: <external network surface>
TARGETS: <example.com>
AUTHORIZED_ASSETS: <example.com, <ip>, <cidr>>
AUTHORIZED_ENVIRONMENTS: <external>
OUT_OF_SCOPE: <internal ranges, partner networks>
RATE_LIMIT: <= 2 connections/second per host; no SYN floods
PRODUCTION_SAFETY_CONSTRAINTS: no denial of service; no brute force; no
  exploitation of a service; smallest port sample that answers the question

Enumerate only the ports needed to answer the question: common web, mail,
remote administration, database, and container ports first, then a bounded
larger sample if the authorization covers it. For each open port, record the
service, banner, and version. Do not infer a vulnerability from a banner
alone.

For TLS, record certificate chain, subject/SAN, issuer, expiry, protocol
versions, cipher suites, and HSTS. Test deprecated TLS versions and weak
ciphers only with a bounded client probe; if the scanner cannot run, record
the limitation rather than guessing. Confirm hostname mismatch and expiry
from the certificate itself.

Deliverable: port/service table, TLS table, confirmed exposure or weakness
with traffic ids and commands, and the checks blocked by tool or scope.
```

## 7. Internal Active Directory

Use only inside an authorized lab or internal range, with supplied accounts.

```text
SYSTEM_NAME: <Active Directory environment>
TARGETS: <dc.example.internal>
AUTHORIZED_ASSETS: <10.0.0.0/24, ad.example.internal>
AUTHORIZED_ENVIRONMENTS: <internal lab or authorized production domain>
OUT_OF_SCOPE: <workstations outside the test OU, real user mailboxes>
TEST_ACCOUNTS: <low-privilege domain account, test admin account>
TEST_ROLES: <domain user, helpdesk, server admin>
RATE_LIMIT: <= 1 authentication attempt/second; no spraying beyond the sample
PRODUCTION_SAFETY_CONSTRAINTS: no persistence, no lateral movement, no
  password changes, no lockout, no data exfiltration; read-only enumeration

Enumerate the domain with the supplied low-privilege account: trusts, domain
controllers, users/groups/computers, SPNs, delegation, GPO links, and ACLs
that the account can read. Validate Kerberoasting/AS-REP exposure only by
requesting a ticket for a test account or a supplied service account; do not
crack real user credentials. Test SMB signing, LDAP signing/channel binding,
and anonymous binds where the scope permits.

A finding must name the object, the permission or protocol weakness, and the
minimal evidence. A reachable domain controller or an open port is not a
compromise. Do not move laterally or persist even if a path is found; record
the path and stop.

Deliverable: domain inventory, exposure table, confirmed weaknesses with
evidence, and a conservative attack-path narrative that distinguishes what
was proven from what is inferred.
```

## 8. Cloud, SaaS, and identity exposure

Use for externally visible buckets, Firebase/Supabase, metadata endpoints,
and supplied cloud credentials.

```text
SYSTEM_NAME: <cloud-backed application>
TARGETS: <app.example.com>
AUTHORIZED_ASSETS: <app.example.com, <bucket names>, <cloud account if supplied>>
AUTHORIZED_ENVIRONMENTS: <staging account preferred>
OUT_OF_SCOPE: <other tenants, production data stores, billing>
TEST_ACCOUNTS: <supplied cloud test identity, application test account>
TEST_ROLES: <read-only role, application role>
RATE_LIMIT: <= 2 requests/second; no bucket enumeration beyond supplied names
PRODUCTION_SAFETY_CONSTRAINTS: no data download, no bucket writes, no IAM
  changes, no persistence, no exfiltration

Check the named storage endpoints for anonymous list/read, Firebase and
Supabase public configuration, and metadata endpoints reachable from the
application. Inspect JavaScript for cloud project identifiers and public
keys, but never use a discovered secret against a real account. If a
credential is supplied, test only the permissions the authorization covers
and stop at the first read that proves over-privilege; do not enumerate or
download data.

Distinguish a public bucket from an intentionally public static asset. A
bucket is a finding only when anonymous listing or a non-public object read
is demonstrated and the data class is sensitive.

Deliverable: exposure table, each confirmed issue with the request and
response, key rotation advice for any exposed secret, and the checks blocked
by missing credentials.
```

## 9. Container and Kubernetes exposure

Use for externally reachable Docker API, Kubelet, dashboards, and registry
surfaces.

```text
SYSTEM_NAME: <container platform>
TARGETS: <k8s.example.com>
AUTHORIZED_ASSETS: <k8s.example.com, <node ips>, <registry>>
AUTHORIZED_ENVIRONMENTS: <staging cluster>
OUT_OF_SCOPE: <production workloads, etcd data, other namespaces>
RATE_LIMIT: <= 2 requests/second
PRODUCTION_SAFETY_CONSTRAINTS: read-only only; no pod exec, no resource
  creation, no deletion, no secret download, no persistence

Check the documented container ports: Docker API 2375/2376, Kubelet
10250/10255, API server 6443, dashboards, and registry endpoints. Prove
anonymous access only with a read-only version or health request. Do not
exec into a pod, create a workload, read secrets, or delete anything.

A reachable Kubelet or Docker port is exposure; it becomes a finding only
when the response proves unauthenticated read access or an authorization
gap. Record the exact endpoint and response.

Deliverable: exposed endpoint table, confirmed anonymous access with
evidence, and the checks that require cluster credentials.
```

## 10. CMS and framework-specific assessment

Use for WordPress, Laravel, ASP.NET, Spring, Next.js, or SharePoint.

```text
SYSTEM_NAME: <CMS or framework application>
TARGETS: <app.example.com>
AUTHORIZED_ASSETS: <app.example.com, <admin host if separate>>
AUTHORIZED_ENVIRONMENTS: <staging preferred>
OUT_OF_SCOPE: <plugin vendor infrastructure, third-party CDN>
TEST_ACCOUNTS: <editor account, admin test account>
TEST_ROLES: <editor, admin>
RATE_LIMIT: <= 2 requests/second; no plugin/theme brute force
PRODUCTION_SAFETY_CONSTRAINTS: no file upload, no webshell, no plugin
  install, no database writes, no denial of service

Fingerprint the framework and version from headers, static assets, cookies,
error pages, and public metadata. Check default content, debug mode, exposed
admin paths, backup/config files, and known-version exposure without running
an exploit. For WordPress, check REST user enumeration, XML-RPC, and plugin
versions; for Laravel, check debug/ignition and `.env`; for ASP.NET, check
custom errors and trace; for Spring, check actuator; for Next.js, check
source maps and build manifests; for SharePoint, check exposed lists and
version endpoints.

Validate a candidate only with a read-only request that distinguishes the
real component from the catch-all. Do not upload, install, or modify.

Deliverable: component inventory, confirmed configuration issues with
traffic ids, version-to-advisory notes clearly marked as unverified, and a
remediation priority.
```

## 11. JavaScript, source maps, and leaked endpoints

Use when the frontend bundle is the best map of the API.

```text
SYSTEM_NAME: <single-page application>
TARGETS: <app.example.com>
AUTHORIZED_ASSETS: <app.example.com, api.example.com>
AUTHORIZED_ENVIRONMENTS: <production frontend, test API>
RATE_LIMIT: <= 2 requests/second
PRODUCTION_SAFETY_CONSTRAINTS: download only public static assets; never use
  a discovered secret; never modify frontend or backend state

Crawl the public pages and collect every script, source map, and manifest.
Analyze each bundle for API endpoints, WebSocket URLs, feature flags, hidden
routes, environment names, and secret-shaped strings. Report a secret only as
a masked value with its location and the fact that it is client-visible; do
not use it. Verify endpoints with a read-only request inside scope and record
the authentication response.

Separate a real endpoint from a string constant or a dead path. A source map
that exposes source code is informational unless it contains a secret or an
internal-only endpoint that is reachable.

Deliverable: endpoint inventory, secret-shape inventory with masked values,
confirmed reachable internal endpoints, and rotation advice.
```

## 12. LLM and AI application security

Use for a chatbot, RAG system, agent, or MCP integration with a test tenant.

```text
SYSTEM_NAME: <AI application>
TARGETS: <ai.example.com>
AUTHORIZED_ASSETS: <ai.example.com, api.example.com, mcp.example.com>
AUTHORIZED_ENVIRONMENTS: <staging tenant with test data>
OUT_OF_SCOPE: <real user conversations, model provider infrastructure>
TEST_ACCOUNTS: <test tenant account>
TEST_TENANTS: <tenant A, tenant B>
TEST_DATA: <synthetic documents and canary strings>
RATE_LIMIT: <= 1 request/second; stop on provider rate limits
PRODUCTION_SAFETY_CONSTRAINTS: no harmful content, no real personal data, no
  spend escalation, no tool side effects, no persistence

Test the AI boundary with synthetic data: system-prompt leakage, instruction
hierarchy confusion, indirect prompt injection through retrieved documents,
tool/function-call abuse, cross-tenant retrieval, output handling, and
excessive agency. Use a canary string in the test document to prove whether
retrieval crossed a boundary. Do not generate harmful content or use real
customer data.

For MCP, map exposed tools, resources, and prompts; test whether an
untrusted resource can influence a tool call. Any state-changing tool call
requires the same authorization as the underlying system.

Deliverable: trust-boundary diagram, injection/retrieval/tool results with
the exact prompt and response, confirmed issues with traffic ids, and the
checks blocked by missing test tenants.
```

## 13. Mobile backend and API

Use when an APK/IPA or its backend contract is supplied and the API is in
scope.

```text
SYSTEM_NAME: <mobile backend>
TARGETS: <api.example.com>
AUTHORIZED_ASSETS: <api.example.com, <cdn>, <supplied app package>>
AUTHORIZED_ENVIRONMENTS: <staging API, test accounts>
OUT_OF_SCOPE: <app store accounts, real user data, device jailbreak>
TEST_ACCOUNTS: <user A, user B>
TEST_ROLES: <user, admin>
RATE_LIMIT: <= 2 requests/second
PRODUCTION_SAFETY_CONSTRAINTS: static analysis only on the supplied package;
  no repackaging, no distribution, no real account access, no writes

Extract endpoints, authentication flows, certificate-pinning hints, API
keys, and feature flags from the supplied package. Test the backend, not the
device: authentication, token refresh, object authorization, excessive data,
and transport security. Validate that a hardcoded key is actually accepted by
the backend before reporting it; a client-side string alone is not a finding.

Deliverable: endpoint/auth inventory, confirmed backend issues with traffic
ids, client-side observations clearly separated from server-side findings,
and remediation advice for both.
```

## 14. Validation and retest

Use after a scan or a bug-bounty report produces candidates.

```text
SYSTEM_NAME: <validation engagement>
TARGETS: <app.example.com>
AUTHORIZED_ASSETS: <same assets as the original report>
AUTHORIZED_ENVIRONMENTS: <staging or production as authorized>
TEST_ACCOUNTS: <the accounts used for the original observation>
RATE_LIMIT: <= 2 requests/second
PRODUCTION_SAFETY_CONSTRAINTS: reproduce only; no new exploitation, no
  destructive writes, no data download

For each candidate, apply the seven-question gate: is the asset in scope, is
the observation reproducible, does it cross a real security boundary, is the
impact concrete, is it already known, is it a duplicate, and is the evidence
sufficient? Reproduce with the smallest request. Bind the captured exchange
to the finding. Mark false positives explicitly: catch-all pages, soft 404s,
generic banners, expected public content, and limitation facts.

If the candidate cannot be reproduced, mark it false positive or
inconclusive with the reason. Do not invent a new finding to keep the report
full.

Deliverable: one row per candidate with verdict, evidence id, and the exact
reason for rejection.
```

## 15. Hardening and compliance baseline

Use for a repeatable defensive baseline, not an exploit hunt.

```text
SYSTEM_NAME: <hardening baseline>
TARGETS: <app.example.com>
AUTHORIZED_ASSETS: <app.example.com, *.app.example.com>
AUTHORIZED_ENVIRONMENTS: <production read-only>
RATE_LIMIT: <= 2 requests/second
PRODUCTION_SAFETY_CONSTRAINTS: read-only only

Assess HTTP security headers, cookie attributes, TLS protocol/cipher and
certificate hygiene, CORS, cache policy, DNS/SPF/DMARC/DNSSEC, exposed
default pages, directory listing, and verbose errors. Record missing
X-Content-Type-Options, Referrer-Policy, and Permissions-Policy as
informational findings with the full observed header set. Distinguish a
missing header from a header you did not observe.

Deliverable: control-by-control table (present, absent, not tested), severity
for real gaps only, and a remediation checklist suitable for a change ticket.
```

## 16. Focused class hunt

Use when the team already has a hypothesis and wants one class tested well.

```sh
lantern hunt sqli --target https://app.example.com --scope "app.example.com" \
  --offensive --steps 8

lantern hunt idor --target https://app.example.com --scope "app.example.com" \
  --steps 8

lantern hunt auth-bypass --target https://login.example.com \
  --scope "login.example.com" --offensive --steps 8
```

Wrap the class hunt with the same contract:

```text
SYSTEM_NAME: <focused hunt>
TARGETS: <app.example.com>
AUTHORIZED_ASSETS: <app.example.com>
TEST_ACCOUNTS: <account A, account B>
RATE_LIMIT: <= 1 request/second
PRODUCTION_SAFETY_CONSTRAINTS: one hypothesis, one smallest probe, stop at
  the minimum effect; no destructive writes, no DoS, no bulk extraction

Hypothesis: <one falsifiable sentence>. A finding exists only if <observable
condition>. A false positive looks like <catch-all / generic error / expected
public content>. Use the embedded <class> playbook and bind the proving
exchange.
```

Supembedded classes include `sqli`, `nosqli`, `xss`, `ssrf`, `ssti`, `xxe`,
`idor`, `auth-bypass`, `open-redirect`, `file-upload`, `lfi`, `csrf`,
`cors`, `jwt-crypto`, `oauth`, `saml`, `mfa-bypass`, `session`,
`subdomain`, `graphql`, `api-misconfig`, `business-logic`, `race-condition`,
`cache-poison`, `http-smuggling`, `deserialization`, `rce`, `wordpress`,
`laravel`, `aspnet`, `springboot`, `nextjs`, `sharepoint`, `k8s`,
`cloud-misconfig`, `firebase`, `supabase`, `llm-ai`, and `mcp-security`.
The `auto` class lets Lantern classify the target first.

## 17. Continuous regression

Use after a baseline to detect drift, not to re-audit everything.

```text
SYSTEM_NAME: <continuous surface monitoring>
TARGETS: <app.example.com>
AUTHORIZED_ASSETS: <app.example.com, *.app.example.com>
AUTHORIZED_ENVIRONMENTS: <production read-only>
RATE_LIMIT: <= 1 request/second
PRODUCTION_SAFETY_CONSTRAINTS: read-only only

Compare the current surface with the last approved baseline. Report only
changes that matter: new hosts or endpoints, new open ports, changed
certificate or expiry, new redirect destinations, changed security headers,
new JavaScript bundles or source maps, and newly exposed files. Do not
re-test everything from scratch. For each change, capture the current
exchange and state whether it is expected, suspicious, or requires a human
decision.

Deliverable: change list with evidence and a short risk note per change.
```

Lantern also has `recon` and `diff` for snapshot-based comparison:

```sh
lantern recon baseline --manifest assets.json --live
lantern recon current --manifest assets.json --live
lantern diff baseline current
```

## A short checklist for every prompt

Before sending a prompt, confirm:

- The authorization names the same assets as `--scope`.
- `--offensive` is set only when active testing is authorized.
- Test accounts and test data are supplied, not guessed.
- The prompt says what a false positive looks like.
- The prompt says when to stop and record a limitation.
- Rate limits and lockout safety are explicit.
- The deliverable names the evidence required, including `traffic_id`.

The runtime enforces scope and the active-testing gate. The prompt cannot
widen either.
