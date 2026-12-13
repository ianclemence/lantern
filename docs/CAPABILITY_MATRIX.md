# Capability matrix

What Lantern can do natively, what the embedded playbooks add, and where the
operator still has to supply a credential, a host binary, or an explicit
authorization decision.

## Coverage

| Capability | Native tools | Playbooks | Evidence / command |
|---|---|---|---|
| **Subdomain and DNS discovery** | `dns_lookup`, `subdomain_enum` (crt.sh), `whois` | `subdomain-enumeration`, `recon-playbook`, `offensive-osint` | Every lookup is logged; `lantern graph` shows discovered hosts |
| **Port and service discovery** | `port_scan` (connect scan, bounded lists), `host_nmap` when allowlisted | `port-service-discovery`, `hunt-tls-network` | Open ports and banners are tool data; `lantern graph` |
| **HTTP and technology discovery** | `http_probe` (status, headers, title, cookies, tech signatures), `waf_fingerprint`, `tls_inspect` | `web2-recon`, `recon-playbook` | Each exchange is captured with request/response hashes |
| **Route and parameter mapping** | `web_crawl` (links, forms, query parameters, scripts, source maps), `dir_bruteforce` (built-in 2,419-path wordlist), `http_request` | `recon-playbook`, `source-leak-hunt`, `api-noauth-hunt` | Crawl pages are captured; URL and parameter lists are returned |
| **JavaScript and source-map mapping** | `js_analyze` (endpoints, API calls, `sourceMappingURL`, source file names, masked secrets), `secret_scan` | `js-secrets-extraction`, `hunt-source-leak`, `source-leak-hunt` | Bundle and map fetches are captured; secrets are masked |
| **API mapping** | `api_schema_scan` (OpenAPI/Swagger), `graphql_introspect`, `http_request`, `web_crawl` | `api-noauth-hunt`, `hunt-graphql`, `hunt-schema-enumeration`, `hunt-shadow-api` | Schema and endpoint findings cite the exchange |
| **Authentication and authorization testing** | `http_request` (custom method, headers, cookies, body, redirect policy), `http_probe` | `hunt-auth-bypass`, `401-403-bypass`, `hunt-idor`, `triage-validation` | Each request is captured; state-changing methods require `--offensive` |
| **Session, OAuth, SAML, MFA testing** | `http_request` (form/JSON bodies, `Set-Cookie` and `Location` returned), `jwt_analyze` (offline decode: `alg: none`, key-injection headers, `kid` shapes, claim/expiry gaps), `sso_probe` (OAuth redirect_uri acceptance, SAML metadata signing/key checks) | `hunt-session`, `hunt-oauth`, `hunt-saml`, `hunt-mfa-bypass`, `hunt-ato` | Two-session evidence is a manual/operator step; every exchange is recorded. No full interactive OAuth token exchange, assertion-signature validation, or offline key cracking is built in |
| **Web vulnerability validation** | `sqli_probe` (control-based boolean/time/canary diff), `xss_probe` (reflection vs escape), `ssti_probe` (computed-result diff), `auth_compare` (authorized vs test session), `http_request`, `web_crawl`, `js_analyze`, `host_nuclei` when allowlisted | The `hunt-*` class playbooks; `exploit-completion`, `triage-validation` | Findings need a captured exchange; the proof gate is fail-closed |
| **Framework-specific validation** | `http_request`, `api_schema_scan`, `graphql_introspect` | `hunt-laravel`, `hunt-nodejs`, `hunt-nextjs`, `hunt-springboot`, `hunt-aspnet`, `hunt-sharepoint` | Framework probes and responses are captured |
| **Cloud and identity pivots** | `cloud_bucket_check` (S3/Azure Blob/GCS anonymous access), `http_request` for scoped metadata and identity endpoints | `hunt-cloud-misconfig`, `cloud-iam-deep`, `hunt-firebase`, `hunt-supabase`, `m365-entra-attack`, `okta-attack` | Bucket exposure is captured; IAM escalation needs a discovered credential and an authorized test account |
| **Container and exposed infrastructure** | `container_expose_check` (Docker API, Kubelet), `http_request`, `host_kubehunter` when allowlisted | `hunt-k8s` | Exposure is captured; host-level escape needs an authorized shell |
| **Evidence review** | in-process capture at the HTTP boundary (`traffic_id`), `secret_scan`, `triage_finding` | `evidence-hygiene`, `triage-validation`, `security-arsenal` | `lantern evidence <flow>` and `lantern evidence <flow> --id N` |
| **Attack-path analysis** | asset/exploration graphs, goal proof, retests | `cross-attack-chains` | `lantern graph <flow>`; a chain step is confirmed only with evidence |
| **Reporting** | deterministic report renderer | `report-writing`, `bugcrowd-reporting`, `redteam-report-template` | `lantern report <flow>`, `lantern reports` |

## Boundaries

- **Authorization and scope are not in the prose.** Every tool call goes
  through `ToolCtx::check_scope` and `Registry::execute`. `http_request`
  checks both the URL authority and a custom `Host` header. State-changing
  methods (`POST`, `PUT`, `PATCH`, `DELETE`) require `--offensive`.
- **Read-only discovery is the default.** Crawling, JS analysis, DNS, port
  scans, HTTP probes, and schema parsing do not change target state.
- **External tools are optional.** `subfinder`, `dnsx`, `httpx`, `katana`,
  `ffuf`, `masscan`, `rustscan`, `interactsh-client`, `wpscan`, `gobuster`,
  `feroxbuster`, `nikto`, `whatweb`, and `searchsploit` are not bundled with
  this build. The native tools cover the common path; the playbooks mark the
  external binaries as optional.
- **Credentials and IAM pivots are operator-supplied.** A discovered key,
  token, or test account is required before `cloud-iam-deep` can test what it
  grants. Lantern does not invent credentials.
- **Exploitation is not automatic.** The playbooks describe validation and
  proof; a state-changing or availability-affecting step still needs an
  explicit operator decision.

## Validation

- `cargo test -p lantern-tools --lib` covers the new request, crawl, and JS
  analyzers against local HTTP servers, including custom methods, headers,
  cookies, redirect policy, scope rejection, cross-scope `Host` rejection,
  crawl extraction, source-map fetching, and masked secrets.
- `scripts/validate_skills.py` checks the embedded playbooks for
  structure, leaked engagement data, port ranges, related-skill references,
  and shell syntax.
- `cargo test --workspace` covers the registry, role focus, skill index, and
  the runtime gates.
