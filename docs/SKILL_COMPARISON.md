# recon-skills vs Lantern: skill comparison

Source: `uphiago/recon-skills` at commit `fd7e2e8` (137 skills).
Lantern: the 85 embedded skills at v0.3.0 plus the 15 new playbooks and 13
deepened playbooks in this change. One near-duplicate (`bb-local-toolkit`) was
removed, leaving 99 embedded skills.

This is a decision record, not a claim that every upstream playbook is
equally applicable. The selection favors distinct capability, Lantern's
external web/API focus, and methods that work with the native toolset.

## Summary

| Decision | Count |
|---|---:|
| Existing, not modified | 55 |
| Embedded in this change | 15 |
| Improved in this change | 13 |
| Covered by an existing skill or deliberately skipped | 54 |
| **Total** | **137** |

## Full catalog comparison

| Category | Skill | Upstream lines | Lantern decision | Note |
|---|---|---:|---|---|
| chains | `cross-attack-chains` | 146 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| chains | `wordpress-full-compromise` | 136 | **Covered / skipped** | `hunt-wordpress` + `cross-attack-chains` (embedded) |
| infra | `docker-privesc` | 204 | **Covered / skipped** | `hunt-k8s` |
| meta | `attack-patterns-reference` | 126 | **Covered / skipped** | Core `security-audit/ATTACK-CLASSES.md` |
| meta | `cross-wave-delta-analysis` | 117 | **Covered / skipped** | `regression-hunting` (Lantern-specific) |
| meta | `evasion-stack-guide` | 77 | **Covered / skipped** | `hunt-tls-network` + `hunt-http-smuggling`; no single guide |
| meta | `google-dorks-catalog` | 184 | **Covered / skipped** | `offensive-osint` |
| meta | `pentest-playbook` | 199 | **Covered / skipped** | Core `offensive-testing` / `security-audit` |
| meta | `recon-playbook` | 238 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| meta | `sector-recon-methodology` | 364 | **Covered / skipped** | Sector-campaign methodology; not selected |
| recon | `401-403-bypass-techniques` | 404 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| recon | `api-noauth-hunt` | 233 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| recon | `asn-infrastructure-mapping` | 203 | **Covered / skipped** | `offensive-osint` + `web2-recon`; native `dns_lookup`/`port_scan` |
| recon | `cms-detection` | 228 | **Covered / skipped** | `web2-recon` + native `http_probe` |
| recon | `cors-credential-wordpress` | 172 | **Covered / skipped** | `hunt-cors` + `hunt-wordpress` (embedded) |
| recon | `deep-invade` | 459 | **Covered / skipped** | `hunt-wordpress` + `cross-attack-chains` (embedded) |
| recon | `email-security` | 135 | **Covered / skipped** | Not selected: low-frequency, external DNS/SMTP tooling |
| recon | `error-log-mining` | 354 | **Covered / skipped** | `source-leak-hunt` (embedded) |
| recon | `exchange-owa-attack` | 270 | **Covered / skipped** | `hunt-ntlm-info` + `hunt-auth-bypass` |
| recon | `flask-werkzeug-attack` | 204 | **Covered / skipped** | `hunt-rce` + `hunt-laravel`/`hunt-nodejs`; framework gap noted |
| recon | `github-secret-hunting` | 208 | **Covered / skipped** | `offensive-osint` + `hunt-source-leak` |
| recon | `gitlab-public-recon` | 238 | **Covered / skipped** | `offensive-osint` + `hunt-source-leak` |
| recon | `hardcoded-credential-hunt` | 189 | **Covered / skipped** | `hunt-source-leak` + native `secret_scan` |
| recon | `http2-header-impersonation` | 270 | **Covered / skipped** | `hunt-tls-network` |
| recon | `humanize-automation` | 252 | **Covered / skipped** | `web2-recon` + `hunt-tls-network`; external browser stack |
| recon | `iot-camera-recon` | 257 | **Covered / skipped** | `port-service-discovery` (embedded); niche IoT coverage not selected |
| recon | `js-secrets-extraction` | 306 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| recon | `jwt-attack` | 294 | **Covered / skipped** | No distinct capability beyond the core audit/offensive skills; not selected |
| recon | `origin-ip-discovery` | 196 | **Covered / skipped** | `web2-recon` + `offensive-osint`; native `dns_lookup`/`tls_inspect` |
| recon | `phpinfo-to-rce` | 215 | **Covered / skipped** | `hunt-rce` + `source-leak-hunt` (embedded) |
| recon | `port-mass-scan` | 191 | **Covered / skipped** | No distinct capability beyond the core audit/offensive skills; not selected |
| recon | `port-service-discovery` | 257 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| recon | `s3-minio-content-type-xss` | 183 | **Covered / skipped** | `hunt-xss` + `hunt-cloud-misconfig` |
| recon | `scada-hikvision-isapi` | 234 | **Covered / skipped** | `iot-camera-recon` (not selected); niche |
| recon | `source-leak-hunt` | 422 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| recon | `staging-subdomain-hunt` | 264 | **Covered / skipped** | `subdomain-enumeration` (embedded) |
| recon | `stealth-browser-launch` | 254 | **Covered / skipped** | `web2-recon` + `hunt-tls-network`; external browser stack |
| recon | `subdomain-enumeration` | 387 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| recon | `subdomain-takeover-hunt` | 162 | **Covered / skipped** | `hunt-subdomain` |
| recon | `tls-fingerprint-impersonation` | 256 | **Covered / skipped** | `hunt-tls-network` |
| recon | `unauth-api-flow-hijack` | 217 | **Covered / skipped** | `api-noauth-hunt` (embedded) |
| recon | `vhost-enumeration` | 180 | **Covered / skipped** | `subdomain-enumeration` + `web2-recon` |
| recon | `visual-recon` | 201 | **Covered / skipped** | No distinct capability beyond the core audit/offensive skills; not selected |
| recon | `wordpress-plugin-hunt` | 310 | **Covered / skipped** | `hunt-wordpress` (embedded) |
| recon | `wp-mass-recon` | 271 | **Covered / skipped** | `hunt-wordpress` (embedded) |
| recon | `wp-plugin-rest-auth-bypass` | 211 | **Covered / skipped** | `hunt-wordpress` (embedded) |
| recon | `xmlrpc-exploitation` | 342 | **Covered / skipped** | `hunt-wordpress` (embedded) |
| recon | `zimbra-attack` | 221 | **Covered / skipped** | `hunt-auth-bypass` + `enterprise-vpn-attack`; niche |
| redteam | `apk-redteam-pipeline` | 478 | **Existing** | Current version is 85% of upstream length |
| redteam | `bb-methodology` | 621 | **Existing** | Current version is 83% of upstream length |
| redteam | `bug-bounty` | 1694 | **Existing** | Current version is 95% of upstream length |
| redteam | `bugcrowd-reporting` | 382 | **Existing** | Current version is 87% of upstream length |
| redteam | `cloud-iam-deep` | 291 | **Existing** | Current version is 179% of upstream length |
| redteam | `cors-chain-automation` | 381 | **Covered / skipped** | `hunt-cors` |
| redteam | `enterprise-vpn-attack` | 419 | **Existing** | Current version is 85% of upstream length |
| redteam | `evidence-hygiene` | 503 | **Existing** | Current version is 80% of upstream length |
| redteam | `hunt-api-misconfig` | 470 | **Improved** | Replaced with the fuller upstream playbook |
| redteam | `hunt-aspnet` | 332 | **Existing** | Current version is 84% of upstream length |
| redteam | `hunt-ato` | 396 | **Improved** | Replaced with the fuller upstream playbook |
| redteam | `hunt-auth-bypass` | 681 | **Improved** | Replaced with the fuller upstream playbook |
| redteam | `hunt-brute-force` | 359 | **Existing** | Current version is 83% of upstream length |
| redteam | `hunt-business-logic` | 346 | **Improved** | Replaced with the fuller upstream playbook |
| redteam | `hunt-cache-poison` | 377 | **Existing** | Current version is 90% of upstream length |
| redteam | `hunt-cicd` | 324 | **Existing** | Current version is 83% of upstream length |
| redteam | `hunt-cloud-misconfig` | 258 | **Existing** | Current version is 76% of upstream length |
| redteam | `hunt-cors` | 437 | **Improved** | Replaced with the fuller upstream playbook |
| redteam | `hunt-csrf` | 411 | **Existing** | Current version is 91% of upstream length |
| redteam | `hunt-deserialization` | 243 | **Existing** | Current version is 74% of upstream length |
| redteam | `hunt-dispatch` | 354 | **Existing** | Current version is 108% of upstream length |
| redteam | `hunt-dom` | 331 | **Existing** | Current version is 85% of upstream length |
| redteam | `hunt-file-upload` | 228 | **Improved** | Replaced with the fuller upstream playbook |
| redteam | `hunt-firebase` | 488 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| redteam | `hunt-frameworks` | 604 | **Covered / skipped** | `hunt-laravel` + `hunt-nodejs` + `hunt-nextjs`; Django/FastAPI gap noted |
| redteam | `hunt-graphql` | 394 | **Existing** | Current version is 93% of upstream length |
| redteam | `hunt-grpc` | 345 | **Existing** | Current version is 79% of upstream length |
| redteam | `hunt-host-header` | 330 | **Existing** | Current version is 81% of upstream length |
| redteam | `hunt-http-smuggling` | 564 | **Improved** | Replaced with the fuller upstream playbook |
| redteam | `hunt-idor` | 447 | **Existing** | Current version is 87% of upstream length |
| redteam | `hunt-information-disclosure` | 196 | **Covered / skipped** | `hunt-source-leak` + `source-leak-hunt` (embedded) |
| redteam | `hunt-k8s` | 354 | **Existing** | Current version is 83% of upstream length |
| redteam | `hunt-ldap` | 370 | **Existing** | Current version is 83% of upstream length |
| redteam | `hunt-lfi` | 320 | **Existing** | Current version is 83% of upstream length |
| redteam | `hunt-llm-ai` | 595 | **Improved** | Replaced with the fuller upstream playbook |
| redteam | `hunt-mass-assignment` | 197 | **Covered / skipped** | `hunt-api-misconfig` |
| redteam | `hunt-mcp-security` | 252 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| redteam | `hunt-metrics-exposure` | 148 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| redteam | `hunt-mfa-bypass` | 281 | **Improved** | Replaced with the fuller upstream playbook |
| redteam | `hunt-misc` | 384 | **Existing** | Current version is 87% of upstream length |
| redteam | `hunt-nestjs` | 194 | **Covered / skipped** | `hunt-nodejs` + `hunt-nextjs` |
| redteam | `hunt-nextjs` | 299 | **Existing** | Current version is 86% of upstream length |
| redteam | `hunt-nosqli` | 226 | **Existing** | Current version is 74% of upstream length |
| redteam | `hunt-ntlm-info` | 317 | **Existing** | Current version is 85% of upstream length |
| redteam | `hunt-oauth` | 433 | **Existing** | Current version is 96% of upstream length |
| redteam | `hunt-open-redirect` | 247 | **Existing** | Current version is 73% of upstream length |
| redteam | `hunt-prototype-pollution` | 180 | **Covered / skipped** | `hunt-api-misconfig` |
| redteam | `hunt-race-condition` | 771 | **Improved** | Replaced with the fuller upstream playbook |
| redteam | `hunt-rce` | 520 | **Existing** | Current version is 95% of upstream length |
| redteam | `hunt-saml` | 400 | **Improved** | Replaced with the fuller upstream playbook |
| redteam | `hunt-schema-enumeration` | 173 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| redteam | `hunt-session` | 329 | **Existing** | Current version is 91% of upstream length |
| redteam | `hunt-sharepoint` | 495 | **Existing** | Current version is 88% of upstream length |
| redteam | `hunt-source-leak` | 486 | **Improved** | Replaced with the fuller upstream playbook |
| redteam | `hunt-springboot` | 276 | **Existing** | Current version is 90% of upstream length |
| redteam | `hunt-sqli` | 481 | **Existing** | Current version is 88% of upstream length |
| redteam | `hunt-ssrf` | 523 | **Existing** | Current version is 98% of upstream length |
| redteam | `hunt-ssti` | 323 | **Improved** | Replaced with the fuller upstream playbook |
| redteam | `hunt-subdomain` | 380 | **Existing** | Current version is 88% of upstream length |
| redteam | `hunt-supabase` | 470 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| redteam | `hunt-tls-network` | 412 | **Existing** | Current version is 86% of upstream length |
| redteam | `hunt-websocket` | 350 | **Existing** | Current version is 82% of upstream length |
| redteam | `hunt-wordpress` | 245 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| redteam | `hunt-write-gap` | 162 | **Embedded (new)** | Lantern tool mapping + authorization note added |
| redteam | `hunt-xss` | 492 | **Existing** | Current version is 91% of upstream length |
| redteam | `hunt-xxe` | 461 | **Existing** | Current version is 92% of upstream length |
| redteam | `llm-prompt-injection` | 511 | **Covered / skipped** | `hunt-llm-ai` (improved) |
| redteam | `m365-entra-attack` | 427 | **Existing** | Current version is 90% of upstream length |
| redteam | `meme-coin-audit` | 409 | **Existing** | Current version is 88% of upstream length |
| redteam | `mid-engagement-ir-detection` | 406 | **Existing** | Current version is 87% of upstream length |
| redteam | `offensive-osint` | 316 | **Existing** | Current version is 127% of upstream length |
| redteam | `okta-attack` | 448 | **Existing** | Current version is 89% of upstream length |
| redteam | `ops-proxyns` | 338 | **Covered / skipped** | Runtime-specific proxy namespace; excluded by portability policy |
| redteam | `osint-methodology` | 1755 | **Existing** | Current version is 97% of upstream length |
| redteam | `password-spray-methodology` | 463 | **Covered / skipped** | `hunt-brute-force` + `enterprise-vpn-attack` |
| redteam | `recon-sector` | 182 | **Covered / skipped** | Sector-campaign methodology; not selected (data-heavy, niche) |
| redteam | `recon-sector-expansion` | 437 | **Covered / skipped** | Sector-campaign methodology; not selected |
| redteam | `redteam-mindset` | 428 | **Existing** | Current version is 94% of upstream length |
| redteam | `redteam-report-template` | 408 | **Existing** | Current version is 85% of upstream length |
| redteam | `report-writing` | 651 | **Existing** | Current version is 87% of upstream length |
| redteam | `security-arsenal` | 962 | **Existing** | Current version is 95% of upstream length |
| redteam | `supply-chain-attack-recon` | 633 | **Existing** | Current version is 103% of upstream length |
| redteam | `triage-validation` | 420 | **Existing** | Current version is 100% of upstream length |
| redteam | `vmware-vcenter-attack` | 434 | **Existing** | Current version is 86% of upstream length |
| redteam | `web2-recon` | 751 | **Existing** | Current version is 93% of upstream length |
| redteam | `web3-audit` | 655 | **Existing** | Current version is 93% of upstream length |
| redteam | `wordpress-cors-xmlrpc-rce-chain` | 152 | **Covered / skipped** | `hunt-wordpress` + `cross-attack-chains` (embedded) |
| redteam | `wp-plugin-cve-hunt` | 395 | **Covered / skipped** | `hunt-wordpress` (embedded) |
| redteam | `wstg-web-pentest` | 1418 | **Covered / skipped** | Core `offensive-testing` / `security-audit` |

## Embedded in this change

| Skill | Why it was selected |
|---|---|
| `recon-playbook` | End-to-end external recon workflow; Lantern had no meta playbook. |
| `cross-attack-chains` | Evidence-backed chaining; complements the goal/proof engine. |
| `subdomain-enumeration` | Foundational asset discovery; native `subdomain_enum` plus CT/passive sources. |
| `port-service-discovery` | Service classification; native `port_scan` plus banners. |
| `source-leak-hunt` | Host-wide `.env`/`.git`/backup/log discovery; distinct from source-map hunting. |
| `js-secrets-extraction` | Client bundle/source-map secrets and internal endpoints. |
| `api-noauth-hunt` | Unauthenticated API discovery and impact proof. |
| `401-403-bypass` | Access-control bypass variants for protected routes. |
| `hunt-firebase` | Firebase/Firestore/Storage exposure and weak rules. |
| `hunt-supabase` | Supabase anon-key, RLS, RPC, auth, and storage exposure. |
| `hunt-mcp-security` | MCP transport/tool abuse; aligns with Lantern's AI-agent focus. |
| `hunt-wordpress` | Large missing CMS surface: core, plugins, REST, XML-RPC. |
| `hunt-metrics-exposure` | Public metrics/health/actuator leakage, including AI usage. |
| `hunt-schema-enumeration` | Hidden API tables/fields via framework error hints. |
| `hunt-write-gap` | Write endpoints missing the authorization enforced on reads. |

## Deepened in this change

- `hunt-http-smuggling`: 88 → 564 upstream lines, including the 2026
  front-end suitability matrix and H2.CL/H2.TE guidance.
- `hunt-saml`: 113 → 400 lines, adding the Fedotkin bypasses, metadata
  decoding, and timing guidance.
- `hunt-ssti`: 118 → 323 lines, adding the step-by-step methodology,
  bypass techniques, and framework-specific examples.
- `hunt-ato`: 141 → 396 lines, adding OAuth device-code, PKCE, and
  cross-tenant Entra paths.
- `hunt-mfa-bypass`: 135 → 281 lines, adding updated detection and
  race-condition validation.
- `hunt-llm-ai`: 246 → 595 lines, adding RAG poisoning, training-data
  poisoning, tool misuse, and agentic-AI phases.
- `hunt-api-misconfig`: 269 → 470 lines, adding the mass-assignment
  field dictionary, prototype-pollution sinks, and verb-tampering
  coverage.
- `hunt-auth-bypass`: 449 → 681 lines, adding the legacy-protocol
  matrix and cross-protocol token-trust chains.
- `hunt-business-logic`: 237 → 346 lines, adding the financial-impact
  case set and checkout TOCTOU patterns.
- `hunt-cors`: 292 → 437 lines, adding null-origin, regex-bypass, and
  credentialed-read verification.
- `hunt-file-upload`: 158 → 228 lines, adding polyglot, SVG/HTML, XXE,
  and traversal bypass tables.
- `hunt-race-condition`: 485 → 771 lines, adding the full race/TOCTOU
  methodology and validation loop.
- `hunt-source-leak`: 302 → 486 lines, adding source-map, repository,
  secret, and config-artifact coverage.

## Deliberate exclusions

- **Sector-campaign skills** (`recon-sector`, `recon-sector-expansion`,
  `sector-recon-methodology`) are data-heavy and campaign-specific; the
  core recon playbook covers the reusable method.
- **Runtime-specific skills** (`ops-proxyns`, `hunt-dispatch` in the
  upstream form) conflict with Lantern's portability and policy-layer
  separation.
- **Niche platform playbooks** (Zimbra, Exchange/OWA, Hikvision, S3/MinIO
  content-type XSS, IoT cameras) are covered by broader auth, cloud, or
  RCE skills and were not selected in this pass.
- **Duplicated WordPress and framework sub-skills** are consolidated
  under `hunt-wordpress` and the existing `hunt-laravel`/`hunt-nodejs`/
  `hunt-nextjs` ports.

## Validation and adaptation

- The four upstream files with engagement-specific target data were
  sanitized in the clone (Docker, JWT, GitLab, Zimbra); none of those four was
  selected for embedding.
- `STUDY.md` was dropped from the clone: it described an older 146-skill
  catalog and was stale, unlinked, Portuguese-only, and missing the
  authorization disclaimer.
- Every new and deepened skill carries a `## Lantern Tool Mapping`
  section: native tools first, external tools optional, and the scope /
  offensive-testing gates explicitly owned by the runtime.
- `scripts/validate_skills.py` checks structure, leaked target
  data, port ranges, related-skill references, and shell syntax.

## Environment validation

Checked on the reference device (aarch64 Debian):

- **Native coverage:** `http_probe`, `dns_lookup`, `subdomain_enum`,
  `port_scan`, `tls_inspect`, `dir_bruteforce`, `waf_fingerprint`,
  `api_schema_scan`, `graphql_introspect`, `secret_scan`, and `code_run`
  (offline sandbox) cover the common discovery and validation steps.
- **Installed external tools:** `curl`, `jq`, `nmap`, `nuclei`, `python3`,
  `openssl`.
- **Optional or missing external tools:** `subfinder`, `dnsx`, `httpx`,
  `katana`, `ffuf`, `masscan`, `rustscan`, `interactsh-client`, `wpscan`,
  `gobuster`, `feroxbuster`, `nikto`, `whatweb`, `searchsploit`. The embedded
  playbooks name them as optional and the tool-mapping block points to the
  native equivalent first.
- **Port audit:** every numeric `-p` / `--ports` / `ports=` list embedded in
  the library is within 1–65535 with no reversed ranges. `-p 0` and
  `-p 0.5-2` are treated as ffuf delay idioms, not TCP ports.
- **Shell audit:** `bash -n` over the fenced shell blocks reports 20
  pre-existing failures in older ports (for example payload fragments that
  begin with `;`). None are in the 15 new or 13 deepened playbooks.
- **Authorization:** the playbooks are guidance only. Lantern's scope check
  and offensive-testing gate remain the authority for every tool call.
