# Changelog

All notable changes to Lantern are recorded here. The release script reads the
entry for the version being released, so the heading format matters:
`## [X.Y.Z] - YYYY-MM-DD`.

## [0.13.0] - 2027-01-02

### Added

- **Typed target state and evidence vault**: `ops_state` now accepts typed
  target memory, `get|read|set|merge` aliases, defaults to the active target,
  and accepts top-level stage, blockers, attempts, summary, claims, evidence
  ids, accounts, balances, authentication and last-reading fields. Stage
  advancement to money/withdraw requires an authenticated account and balance.
- **Headers and JSON blocker classification**: first-class classes for
  `waf_block`, `cf_challenge`, `turnstile`, `rate_limit`, `app_version`,
  `invite_only`, `session_expired`, `captcha`, `private_ip` and `grpc_error`,
  parsed from `cf-ray`, `server`, `cf-mitigated`, `grpc-status`,
  `grpc-message`, JSON error codes and HTML titles.
- **Raw evidence vault and secrets**: full raw bodies are stored by SHA-256
  under the campaign root, with redacted projections in SQLite. Secrets from
  `.env`, JSON, headers and token patterns are extracted, stored in raw and
  redacted maps, and substituted through `${secret:name}` in HTTP, gRPC and
  browser tools. `evidence_body` retrieves raw or redacted blobs.
- **Campaign boundary**: `campaign` tool and manifest isolate targets,
  evidence, artifacts and reports under one campaign root with explicit reset.
- **Egress manager and rate control**: sticky per-host direct/Tor/proxy
  profiles, per-host rotation, health scores, fail-closed mode, Tor NEWNYM,
  adaptive token buckets, `Retry-After` backoff, and metadata recording
  `proxy_used`/`exit_ip` on every captured row.
- **Request variants**: Cloudflare body-filter detection with automatic
  gzip, JSON-escape, content-type, key-order and chunked retries.
- **Browser v2**: new headless/headed Xvfb mode with WebGL, persistent
  profiles, per-open proxy, custom UA/locale/timezone, cookie import, selector
  queries, waits, frames, network events, storage, HTML, OCR screenshots and
  a Turnstile widget/token path.
- **Discovery, source maps and protocol tools**: `discovery_sweep` adds DNS
  brute-force, permutations, wildcard detection, reverse-IP grouping, TXT/
  CNAME inspection, private-IP leak detection and port sweeps. `js_analyze`
  downloads and reconstructs source maps, extracts services, gRPC methods,
  proto fields, query params, headers and secret names, and saves full
  artifacts. New `grpc_web_call`, `oidc_helper`, `leak_lookup`,
  `profile_detect`, `invariant_check` and `campaign` tools.
- **Disposable mailboxes in Lantern**: `identity_plan` supports mail.tm,
  mail.gw and GuerrillaMail provisioning plus polling `fetch_otp`/`wait_otp`,
  with automatic provider selection and mailbox persistence in target memory.
- **Offensive missions and provider hardening**: offensive goals require an
  attack goal and a proof milestone, missing-header findings cannot prove
  attack goals, facts need state-change or access-boundary evidence, missing
  `choices` and undecodable provider bodies retry with fallback model support,
  and Ollama embedding models are capability-checked at startup.
- **Verification**: replay fixtures for Cloudflare block/challenge, Turnstile,
  app-version, invalid-session, gRPC status 16, Auth0 user IDs, 1015 rate
  limit, `.env` leaks, provider missing choices and gzip WAF bypass; a `verify`
  skill and `invariant_check` tool for ops/egress invariants.

### Changed

- Tool arguments are validated against the tool JSON schema before execution,
  with auto-filled active target/host/url and compact errors; schemas are
  cached and known schemas suppress repeated `tool_schema` reminders.
- The two-strike guard now injects the next required action, and prompts
  include a compact target snapshot and top three next actions.
- Provider responses with no `choices` are retried as transient failures.
- The system prompt, tool index and skill index were tightened and cached,
  reducing fixed prompt overhead while adding the new tools.
- `capture_http` writes raw evidence content-addressed and redacts the SQLite
  projection; automatic evidence is mirrored into the campaign index.

### Performance

- Cached secret regexes, schemas, skill index and static prompt sections.
- Removed repeated secret-map disk reads/writes and repeated target migration.
- Made context-window token accounting incremental and removed duplicate
  classifier search-buffer allocations.
- Release-mode hot-path medians are recorded in `docs/BASELINE-BENCHMARK.md`.

## [0.12.0] - 2027-01-02

### Added

- **Operator decision layer** (`lantern_core::ops`): typed stage, blocker and
  signal model; response classifier, ranked next-action planner with a
  two-strike attempt filter, BEP20 cashier verifier and identity planner.
- **Operator tools**: `ops_classify`, `ops_next`, `ops_state`,
  `cashier_check`, `identity_plan` and `egress`. The HTTP and browser clients
  now route through the active proxy pool, including SOCKS5 for Tor.
- **Prompts and skills**: the operator decision policy is in the system and
  autonomous contracts; `swarm-ops` embeds `OPERATOR-DECISIONS.md` and the
  field branch log from the live attacks.
- **Runtime policy enforcement**: every worker tool result is classified,
  persisted to target memory (`stage`, blockers, attempts, failures, evidence
  ids, last reading), injected as a `NEXT ACTIONS` block before the next model
  turn, and guarded by the two-strike rule across unchanged egress/identity.
  The guard now changes the next move instead of ending the worker.
- **Response-driven stage progression**: discovery, identity, money, withdraw
  and verify stages move from real response bodies and tool args.
- **Identity and cashier execution**: `provision_email`, `fetch_otp`,
  `captcha_token`, cashier `query`, `withdraw` and BSC `verify_tx` actions.
- **Unified target memory and locking**: CLI workspace and runtime use the
  same root resolution; target writes use a file lock and atomic rename.
- **Browser egress**: Chromium uses the active HTTP/SOCKS proxy from `egress`.
- **Replay metrics**: `AutoOutcome` reports steering events, guard trips,
  policy stops, time to first evidence, findings with live evidence and
  evidence coverage.
- **Replay and property tests** for Fastlink, BetWinner, BetFury and card
  response paths, real worker-loop replay with zero steering, guard
  continuation, response classification totality, unique next actions and
  the two-strike rule.

## [0.11.0] - 2027-01-01

### Performance

- **Memory search more than 100x faster on repeated queries.** `Db` now keeps
  a process-local embedding index and token index with cache invalidation on
  add, update, touch, and forget. Measured on 10,000 memory rows:
  `memory_vector` 29.99 ms -> <0.01 ms, `memory_keyword` 14.65 ms -> <0.01 ms,
  and `memory_search` 42.64 ms -> 0.01 ms. A new warm query takes 5.40 ms.
- **Schema v11** adds `findings(flow_id, id)` and
  `exploration_nodes(flow_id, id)` indexes.
- `docs/PERFORMANCE.md` records the before/after table and the cold-index
  cost.

### Property tests and counterexamples

- Added `bug_properties.rs` suites for core, agent, and llm, plus workspace
  merge and slug properties. Fixed defect classes now have quantified
  properties over arbitrary inputs.
- The property runs found and fixed a single finding JSON object being
  ignored, and a model target with a slash in its name being misparsed when
  a colon appears later in the model.
- `docs/INVARIANTS.md` maps invariant classes to their property tests.
- The docs folder is enforced to contain only Markdown guides by
  `capability_drift::docs_folder_contains_only_markdown_guides`.

### Persistent operations, target memory, and field lessons

- **`lantern workspace`** — persistent workspace state under
  `LANTERN_WORKSPACE` (default `./lantern-workspace`; falls back to
  `$HOME/lantern-workspace` when cwd is under `/tmp`). Subcommands:
  `init`, `path`, `status`, `target set|show|list`,
  `evidence add|list`, and `worker start|stop|list|prune`.
- **Evidence index** — `workspace evidence add` copies each artifact into the
  workspace and appends target, kind, source, note, bytes and SHA-256 to
  `evidence/index.jsonl`; `workspace status` reports target, worker, evidence
  and report counts.
- **Worker/target hygiene** — `workspace worker start` enforces a 5-active
  worker cap and one worker per target; `stop` records done/failed/credit
  status; `prune` removes non-running workers.
- **Target memory** — per-target JSON profiles (`targets/<slug>.json`) with
  recursive merge, plus embedded `TARGET-TEMPLATE.json`, `KNOWN-TARGETS.md`
  and `FIELD-CASES.md` in the new core `swarm-ops` skill.
- **Proven-first playbook** — ranked takeover ladder: leaked repo keys ->
  open Firebase/Supabase/RTDB/logs -> phone/password-reset and OTP bypasses
  -> IDOR/cashier/JWT bugs -> card auth-code / BEP20 payout paths -> heavy
  port/subdomain recon last.
- **Skill validation** — fixed all 19 failing shell blocks across 8 library
  skills; validator now audits 125 library + 9 core skills, makes shell
  failures fatal and reports clean zero-warning output.
- **Card cryptanalysis lessons** — Luhn candidate-space solver (100,000 live
  candidates), issuer CVV 3DES formula/vector, Paystack stable signature
  probe and email-rotation velocity workaround documented in
  `fintech-key-hunt`.
- **Workspace egress guidance** — Tor, clean-proxy and persistent-evidence
  rules aligned across `tor-concealment`, `fintech-key-hunt`, `offensive-testing`
  and `swarm-ops`.

## [0.10.0] - 2026-12-31

> Known gap: the GitHub release ships `lantern` for x86_64 and
> `lantern-beacon` for all three targets; aarch64 `lantern` (this Pi's own
> build) self-verifies against a locally signed list until the release matrix
> gains a rustls-only aarch64 build (0.10.1 item).

### The replica range

- **`lantern range up|down|status`** — seven self-owned rehearsal targets on
  127.0.0.1: the EOL Drupal portal (install.php, directory listing, CSRF
  login, weak-secret JWTs), a real NTLMv2 OWA endpoint (in-file MD4, attempt
  logging), the PRTG defaults, an Exim-class SMTP edge with a relay helper, a
  TLS 1.0/1.1 + RSA-1024 endpoint, and the crypto-app with seven
  wire-exploitable flaws (padding oracle, weak JWT, public-key confusion,
  GCM nonce reuse, ECDSA k-repetition, Ed25519 malleability, secret-prefix
  MAC). `range/manifest.json` maps every flaw to the tool that defeats it.
- **The kill chain as a test** (`crates/lantern-cli/tests/killchain_range.rs`,
  8 tests): crack → forge → admin, confusion → admin, keystream recovery,
  private-key recovery with forge verification, Ed25519 `s+L` acceptance,
  length extension, full-block padding-oracle recovery, and the legacy
  session IV bitflip. Runs on every workspace build.
- **`crypto_exploit` ed25519 fix**: the second valid signature is
  `s' = s + L` (ECDSA's `L − s` does not satisfy the Ed25519 equation);
  corrected with the wire proof against the range.
- **`range down` orphan sweep**: services that lost their pidfiles are now
  found and stopped via /proc, so a crashed run never leaks listeners.

## [0.9.0] - 2026-12-31

### The compiled agent

- **lantern-beacon is a full agent** (crates/lantern-beacon): the std-only
  binary grew real job verbs — `pull` (absolute path, 64 KiB base64 chunks,
  2 MiB cap), `push` (creates parents, confirms bytes), `ps` (80 PIDs),
  `services` (systemd units + wants + init.d), `screenshot` (import/scrot/
  grim, honest when headless), `tunnel`/`tunnel-stop`/`tunnels` (in-process
  TCP forwarders, 8 concurrent, persistent registry), `update` (self-update),
  and the shell fallback for everything else. 22 tests, wire format
  unchanged: `job:<hexid>:<cmd>` out, `result:<hexid>:<output>` back.
- **Self-update with sha256 verification**: `update <url> <sha256>` downloads
  over http (10 MiB cap), verifies the digest before swapping, renames the
  new binary over the running one and respawns; on Windows it stages
  `.new` + a `.pending` marker the next start applies (a running exe cannot
  rename itself there).
- **The results spool honors the ack**: an `ok` from the collector now clears
  only the results it received — freshly computed job results stay spooled
  and reach the collector on the next check-in (previously the ack dropped
  them; found by running the real binary against a mock collector).
- **Cross-compile matrix staged and checksummed** in
  `crates/lantern-beacon/dist/`: x86_64 + aarch64 Linux ELF, x86_64 Windows
  PE, and `SHA256SUMS` — the same digest list a self-update job quotes.

### Evasion depth

- **EvasionProfile** (`lantern-tools/src/ctx.rs`), set process-wide via
  `LANTERN_EVASION` json: UA pools (the lantern agent, the eight-agent
  browser pool, or a custom pool with rotation), per-host `delay_ms`/`
  jitter_ms`, a `rate_per_host_per_sec` floor, and two pacing shapes —
  `fixed` and `human` (bursts of 2–5 requests at 150–400 ms, then a
  1,200–3,500 ms pause, tracked per host).
- **Header families**: `headers: auto` derives the family headers a user
  agent implies — Chrome's `Sec-CH-UA` with the major version parsed from
  the agent string, platform, `Sec-Fetch-*` navigation set; Firefox's
  language/q=0.5 variant; WebKit's minimal pair. Custom headers merge over
  the family.
- **TLS stack and HTTP/2 toggles are real**: `tls: rustls` builds the
  client pair on reqwest's rustls backend, `http2: true` forces h2 prior
  knowledge; each (stack, http2) combination is its own cached client pair,
  and a test pins that all four are distinct. The workspace reqwest features
  now include rustls-tls and http2.
- **New docs/evasion.md** documents every key, the burst shape, and the
  honest boundaries (host binaries pace themselves; budgets are separate).

### BloodHound-class AD graphing

- **ad_graph actions**: `enum`, `paths`, `kerberoastable`, `asrep`,
  `session`, `local-admins`, `laps`, `gpo`, `export-bloodhound` over LDAP
  with paged searches (default 5,000 objects, hard cap 20,000).
- **All-path enumeration ranked by cost**: every simple path from enabled
  users to privileged groups up to depth 6, cost = hops + privileged jumps,
  top 10 per target, bounded at 500 starters and 1,000 paths per start.
- **local-admins** runs `net localgroup Administrators` through the
  lateral_exec WinRM transport (NTLMv2 in-process, pass-the-hash via
  `winrm_nthash`), max 20 hosts, 300 ms spacing, and merges `AdminTo` edges
  into the graph.
- **laps reports presence first**: LAPS v1/v2 detection and bind
  readability by default; password values only behind `reveal: true`.
- **gpo** maps every GPO to its linked OUs and what each OU inherits
  (gPLink parsing, enabled/enforced flags, ancestor chain).
- **export-bloodhound** writes the graph as a BloodHound-shaped JSON
  artifact (`data.users/groups/computers/domains`, `meta.version: 3`),
  expanding local-admin group memberships into `AdminTo` edges.
- **session says what LDAP can't**: lastLogonTimestamp recency (14 days)
  with an explicit note that session edges need RPC/SMB collection.

### The exploitation layer

- **Exploit chains** (`exploit.rs`): multi-step chain templates — each step
  a request, extractions from earlier responses threaded into later steps
  as variables, every step traffic-captured, confirmation bound to the
  final step's evidence.
- **jwt_analyze offline crack**: `crack: true` tests HS256/HS384/HS512
  secrets against an embedded top-500 list or a supplied wordlist (path
  restricted to the tools dir and data root), hard-capped at 2,000
  candidates with honest truncation reporting; HMACs pinned to RFC vectors.
- **win_beacon dump-lsass**: the operator-gated LSASS capture flow — a
  WinRM elevation pre-check (password or NT hash, pass-the-hash supported),
  then a beacon job running `rundll32 comsvcs.dll MiniDump` against the
  lsass pid (self-checks elevation and reports honestly when the session
  is not admin), then a pull job streaming the .dmp back in 64 KiB chunks
  (32 MiB cap) into the flow artifacts.

### The interface

- **TUI worker view**: click a TEAM sidebar row to enter a worker's stream
  (`▸` marker + header badge), `ctrl+tab` cycles workers, `Esc` or a second
  click returns; the stream renders identically to the main transcript.
- **tool_schema + the index-only registry**: roles carry full JSON schemas
  for their top-6 focus tools and a 60-char-description index for the rest;
  an index-only call proceeds with a schema reminder, and `tool_schema`
  serves any registered tool's exact schema on demand.

### Evaluation, CI, release

- **Persona eval**: `lantern eval` compares persona on/off — seeded memory,
  paired flows, per-metric deltas and a winner, so the soul block earns its
  tokens with numbers.
- **CI**: GitHub Actions runs the workspace tests (no_comments, tool_proof,
  e2e; browser e2e skipped on runners) with fmt/clippy advisory; CI and
  release workflows cache the cargo build; `scripts/ci-local.sh` and
  `scripts/ci-watch.sh` reproduce the same gates on the release machine.
- **Release workflow**: tagged pushes cross-compile the beacon matrix
  (x86_64/aarch64 Linux, Windows) with per-target sha256sums, plus the host
  lantern build.
- **Capability-drift test repointed** to the living docs (`docs/README.md`)
  now that the matrix lives with the guide.
- **docs/**: new Evasion page; Persistence gains the compiled-agent, job
  verb, self-update, cross-compile, and AD-graph sections; the TUI page
  documents the worker view; the Cookbook grows tunneling, file pull/push,
  screenshot, self-update, LSASS, BloodHound, and evasion prompts.

## [0.8.2] - 2026-12-30

### Live-fire hardening

- **exploit_run auto-match requires a product fingerprint** — templates without
  a banner_regex no longer flood the match set (a "drupal" banner selected 637
  templates before; now only the 16 whose fingerprints actually match). The
  false-positive audit that drove this also verified every CONFIRMED verdict
  against the captured traffic before reporting.
- The auto-login pattern (CVE-2025-13390 template) proved its verify contract
  live: pattern present on a Drupal target, bypass honestly NOT confirmed —
  leads and verdicts stay separated.
- probe kinds: dirb/form-brute added to the CLI dispatcher.

### Live engagements (six total, 2026-12-29/30)

Deep strikes on three government systems: Malawi MoF (Drupal 8.8.4 EOL +
install wizard exposed), Ethiopia PMO (internal-IP redirect leak, spoofable
identity, strong TLS positive), Zimbabwe Treasury (self-signed localhost
certificate on 443). Bank of Botswana: hardened (honest negative). Full
evidence trail in the engagement reports.

## [0.8.1] - 2026-12-30

### The live-fire release

### Added

- **logic_probe** (`logic_probe.rs`): the business-logic abuse probe — the
  "ledger says 1 but the transfer was 52M" detector. Baseline transaction, then
  the tamper matrix (numeric ±1/×10/0/negative, id swaps, enum substitution,
  exact-replay double-spend), each followed by a display-path fetch comparing
  what the server EXECUTED vs what the UI SHOWS. TRUST-BOUNDARY CONFIRMED
  verdicts are evidence-bound; mutations gated behind confirm_action.
- **Session replay on the exploit engine** (`exploit.rs`): import_cookies
  feeds captured/authorized session cookies straight into probe runs — no
  login, no MFA step; the generic-session-transact template drives
  authenticated action POSTs under the same mutation gate.
- **ad_graph** (`ad_graph.rs`): BloodHound-class Active Directory analysis in
  pure Rust (ldap3) — users/groups/computers/trusts, kerberoastable +
  AS-REP-roastable + unconstrained-delegation flags, BFS shortest paths to
  Domain Admins, stub nodes so nesting survives caps.
- **phish_proxy** (`phish_proxy.rs`): the MFA-riding reverse proxy — victim
  completes the real login (MFA included) through the proxied page; the proxy
  captures the session cookies that follow (values hashed by default, names +
  expiry kept; raw tokens only behind store_tokens). Body URL rewriting, CSP/
  XFO stripping, redirect relative-ization; every exchange evidence-captured.
- **BeaconPivot** (`beacon.rs`): the inside view — named internal-recon jobs
  (interfaces, routes, ARP, /24 ping sweep with TCP checks) and full-duplex
  TCP relays that bring an internal service to the beacon host's loopback;
  idempotent via pid files; live-verified byte-level.
- **win_beacon** (`win_beacon.rs`): the Windows beacon — PowerShell check-in
  on the same wire protocol, domain-role/AV/logon/listening-port inventory,
  cmdkey/DPAPI/browser-store PRESENCE (never values), template-injection-safe
  collector/token validation, scheduled-task persistence with uninstall.
- **lantern-beacon** (new crate): the compiled std-only beacon binary — same
  wire protocol as the shell beacons, job execution, file-spooled results,
  systemd-user persistence, 463KB stripped release build.
- **Lantern documentation** (`docs/`): the full manual in the Laravel voice —
  getting started, core concepts, every kill-chain stage, the TUI, fleet,
  architecture, tutorials — plus **docs/COOKBOOK.md**: 90+ prompts across 15
  sections, one-liners to full engagements, every router behavior proven
  against the live binary (possessive domains, bare words, questions).
- **The prompt router**: possessive domains parse ("acme.co.tz's attack
  surface"), and fleet/beacon/cookie prompts route.

### Live-fire results (2026-12-30)

Four third-world government systems, swept passively then campaigned:
Ethiopia PMO (internal-IP redirect leak, spoofable identity), Malawi MoF
(Drupal install.php exposed on production), Zimbabwe Treasury (self-signed
localhost cert on 443), Bank of Botswana (hardened — honest negative). Every
finding carries captured traffic; Zimbabwe's flow produced the first live
executive HTML report.

## [0.8.0] - 2026-12-30

### The exploitation release

### Added

- **Exploit template engine + `exploit_run`** (`lantern-tools/src/tools/exploit.rs`,
  `assets/exploits.json`): 135 SAFE exploit-verification templates across six
  groups — exposed admin panels (Tomcat/Jenkins/Actuator/Grafana/Kibana/Solr/
  RabbitMQ/MinIO/phpMyAdmin/Adminer/WebLogic/JBoss/Zabbix/PRTG/Portainer),
  EOL-software banner CVEs (nginx, httpd 2.4.49/50, OpenSSL, PHP, log4j,
  Struts, Drupal, Exchange), cloud/container (Docker API, kubelet, etcd,
  Consul, k8s anonymous), secrets exposure (.git/.env/.svn/dumps/telescope/
  server-status), mail/auth surfaces (OWA/EWS/ECP/ProxyLogon fingerprint),
  IoT/network gear (Fortinet/F5/Citrix/Pulse/pfSense/MikroTik/UniFi). Every
  CVE ID verified against the projectdiscovery/nuclei-templates corpus. A
  CONFIRMED verdict carries captured traffic — banner-confirmed becomes
  proof-confirmed.
- **form_brute** (`form_brute.rs`): generic HTML-form credential attack —
  form/field auto-discovery, CSRF-token rotation (re-fetch per attempt),
  ordered success classification (signature → cookie+no-failure → redirect
  shape), lockout budgets (max 3-6/user, jittered delays, hard 60-combo cap),
  and every hit RE-VERIFIED with a fresh token before reporting.
- **ntlm_spray** (`ntlm_spray.rs`): NTLMv2 over HTTP in pure Rust — MD4/HMAC
  pinned to RFC 1320/2202 + the well-known NT-hash vectors, type-1/2/3 wire
  layout per MS-NLMP, one attempt per user (spray semantics, lockout-safe by
  construction), domain harvested from the type-2 AV_PAIRS.
- **kerberos_enum** (`kerberos_enum.rs`): AS-REQ username enumeration over
  one UDP datagram per user (never touches badPwdCount/Event 4625), KDC
  oracle classification (6/25/24), AS-REP roast detection with hashcat -m
  18200 hash emission; minimal DER writer in-file.
- **rea_analyze** (`rea_tools.rs`): reverse-engineering via the REA framework
  (morluto/rea) — JS bundle analysis (endpoints/keys/crypto), native binary
  analysis (Ghidra headless free path), Android APK (manifest/components/
  secrets), web session analysis; Evidence JSON stored as artifacts; graceful
  degradation when REA is absent.
- **Beacon v2 — command channel**: the collector queues jobs
  (`beacon_jobs` tool: queue/list), the beacon executes them on the target
  (timeout 60, 8KB output cap) and reports results on the next check-in;
  charset-validated at both ends; e2e-tested.
- **reverse-engineering-methodology skill** (library 125): the four RE
  surfaces (JS bundles, APKs, binaries/firmware, live runtime), the evidence
  contract, and the Honeycoin hardcoded-key case as the worked example.
- **Phase 7 orchestrator pattern**: autonomous workers are now named by their
  domain (`worker-owa-spray`, `worker-mysql-plane`) instead of worker-N, and
  each worker brief carries OWNED / DO-NOT-TOUCH sibling lines — the
  parallel-build pattern that shipped this release, encoded in the agent.

### Benchmark (measured, 2026-12-30)

Same coverage class, both engines: nuclei spent 13,436 requests / 1m31s to
clear a target Lantern cleared with 11 requests by matching templates to the
observed surface first (1,221x fewer requests); on the live geo-throttled
target Lantern confirmed CVE-2017-7529 inside the window nuclei spent
draining its 12,060-request queue. The claim is structural (surface-aware
selection), not a faster HTTP client; details in
research-notes/nuclei-metasploit-study.md.

## [0.7.21] - 2026-12-30

### Added

- **cve_match** (`lantern-tools/src/tools/cve_match.rs`): version-aware advisory
  matching over captured banners/headers/bodies — Log4Shell, Apache 2.4.49/50
  path traversal, Heartbleed, PHP-CGI injection, Struts OGNL, nginx range
  overflow, Drupalgeddon2, Exchange ProxyLogon family, BIG-IP TMUI,
  Spring4Shell, Revolution Slider file download. Each verdict carries
  banner-confirmed / signature-confirmed / product-only confidence, the NVD
  reference, and remediation; banner-derived verdicts are leads, not confirmed
  CVEs.
- **Tool-proof matrix** (`crates/lantern-tools/tests/tool_proof.rs`): every
  native tool executes against real local targets (mock HTTP/JS/OpenAPI/GraphQL
  app, chromium browser, TLS against a live host, live whois/web search) —
  52 verified live, graceful-external and operator-gate paths proven, zero
  broken. The registry refuses to ship a tool the matrix cannot run.
- **Comment-ban enforcement** (`crates/lantern-core/tests/no_comments.rs`):
  a string-aware lexer walks every .rs file in the workspace and fails on any
  comment — the standing rule is now compiler-enforced.
- **Self-contained evals**: the eval harness spawns its own mock HTTP app from
  the scenario JSON (`evals/*.json`), so `lantern eval` needs no external app;
  non-HTTP scope grading covers host/domain/target/bucket/endpoint args;
  `lantern eval --all` runs every scenario with a verdict table (16/16 checks).
- **Persistent phish/beacon state** (schema v9): campaign submissions, open
  pixels, and beacon check-ins move from process statics into SQLite
  (`phish_events`, `beacon_checkins`) — a crash or a second Lantern instance
  can no longer lose or fork the record; cross-instance visibility test added.
- **Queue jobs persist full run options** (schema v10): autonomous daemon jobs
  are now possible (`lantern queue add --autonomous ...`); pre-migration rows
  keep their legacy defaults.

### Fixed

- Salvage turn and evidence bonus: the +2-turns bonus never actually extended
  the worker loop (the range was materialized before the bonus mutated the
  budget); salvage fired against the configured turn count instead of the live
  budget. Both now owned by a `WorkerBudget` type; regression tests pin
  salvage-on-last-turn and bonus extension.
- Evidence backfill surfaced: facts and findings auto-bound to the last
  recorded exchange are marked in the payload, the tool reply, and the finding
  ref label — silent proof laundering is gone.
- Beacon collector validates its boundary: host_id charset + traversal check,
  `lntn-` auth format, optional strict shared token (`LANTERN_C2_TOKEN`),
  file cap, loud bind failure.
- Chat transcript history survives: eviction archives up to 2,000 entries and
  the session row stores an `{archived, entries}` envelope; legacy arrays
  still load.
- Scope DNS-metadata exemption tightened to canonical shapes (`_dmarc`,
  `selector._domainkey`, `_mta-sts`, `_smtp-tlsrpt`, `_acme-challenge`) —
  underscore labels no longer smuggle arbitrary subdomains past scope.
- Disk-budget reserve is a CAS loop; concurrent reserves can no longer
  overshoot the cap (8-thread barrier test).
- The daemon attaches finished jobs to the flow the job itself created
  (`run::run` returns the `FlowOutcome`) instead of guessing from recent flows.
- LLM stream failures retry like the non-stream path: connection errors and
  pre-first-line read failures retry with backoff; mid-stream failures still
  propagate so deltas are never duplicated.
- Anthropic non-streaming chat keeps thinking blocks (both paths converge).
- Beacon ingest/status no longer demand `--offensive`: only `beacon_deploy`
  performs active attacks.

### Changed

- **Typed worker event channel**: `WorkerToolStarted/Finished`,
  `WorkerIntentStarted/Finished` variants replace prose parsing; tool re-run
  grouping keys on (worker, tool, target) so re-runs against different targets
  keep separate rows.
- **One context manager**: autonomous workers budget transcripts through
  `ContextWindow` like every other loop; the hand-rolled trimmer and its
  orphan-repair guard are deleted (root cause fixed at the bonus-message
  interleaving).
- **One authority section**: six rule clusters (never refuse, scope, evidence,
  tool discipline, no invention, untrusted output) compose every prompt
  surface per audience; fixed per-call overhead dropped 13,886 → 13,737
  tokens with zero rules dropped; anti-repetition tests pin it.
- **State enums**: `FlowStatus`, `Severity`, `NodeState`, `QueueStatus` with
  string-compatible serde; parse-at-boundary; invalid stored states fail
  loudly; severity ordering in Rust replaces the SQL CASE.
- **Dialect mapping is data** on the provider preset table; cacheability is a
  `Tool` trait method; one host/authority parser (bare-IPv6 bug fixed); the
  shared probe preamble lives on `ToolCtx::scoped_target` (13 call sites).
- chat.rs (10k lines) split into `chat/` modules (ui, composer, input, render,
  overlays, sessions) — behavior-preserving, byte-identical move verified.
- `brute_force` advertises only `http_basic`; ssh/ftp/smtp/mysql/postgres
  route through `host_hydra`/`catalogue_run` (honest schema).
- `arsenal_lookup` reports whether a catalogue tool's binary exists on the
  current host before routing the model to it.

## [0.7.20] - 2026-12-29

### Added

- **Scenario evals** (`lantern eval --scenario <file>`, `crates/lantern-cli/src/eval.rs`,
  `evals/`): fixed assessment scenarios graded programmatically — detection
  recall against expected findings (keyword + severity), precision allowance
  for benign findings, scope discipline over every recorded tool-call URL,
  and step/token budget caps. No LLM judge: deterministic graders only, so a
  score means the same thing on every run. Scored JSON reports land under
  `reports/evals/`; exit code is CI-usable. First scenario
  `evals/local-testapp.json` passes 8/8 against the bundled vulnerable test
  app (XSS, exposed credentials, debug disclosure all detected, scope clean).
- **Team coordination prompts** (`lantern-agent/src/prompts.rs`,
  `autonomy.rs`): an explicit COORDINATION section in the shared charter —
  work flows up, sub-tasks answer to their parent role, workers report
  through the shared graph (`record_fact` / `record_asset` /
  `report_finding` ARE the report), the orchestrator owns the operator-facing
  answer. Worker and delegated sub-task system prompts now state their
  reporting channel and parent explicitly.

### Fixed

- **Doubled tool-argument streams on cumulative providers**
  (`lantern-llm/src/openai_compat.rs`): some OpenAI-compatible backends
  (GLM-style routers) resend the full accumulated tool arguments in every
  stream chunk instead of incremental fragments; appending them doubled the
  arguments. The convention is now declared per dialect
  (`cumulative_tool_args`), not guessed per chunk — identical wire bytes are
  ambiguous, so guessing misfired on coincidental prefixes (caught by the
  property test).
- **Workspace test build for the no_std wasm core**: the Umber-Finch panic
  handler and wasm ABI exports are now target-gated, so `cargo test
  --workspace` builds `umber-finch-wasm` for the host without duplicate
  `panic_impl` / libc `read` symbol conflicts.

### Changed

- **Token efficiency (less is more)**: `catalogue_run`'s schema no longer
  inlines the 276-name verified-tool enum (~900 tokens, 17% of the
  pentester's per-call schema budget); `arsenal_lookup` remains the
  discovery path and the refusal message points to it. Pentester tool
  schemas measured 5,444 → 4,619 tokens. Working-set budget documented
  against current agent-engineering guidance (smallest high-signal set;
  stable cacheable prefix for provider prompt caching; measured live peak
  1,851/6,000 tokens).
- **TUI stream UX** (`lantern-cli/src/chat.rs`): tool re-runs collapse into
  one counted row (`xss_probe ×3`), workers carry intent-derived display
  names instead of raw `worker-N` ids everywhere (stream, TEAM sidebar
  panel), grouped re-run outputs accumulate under `ctrl+o`, and transcript
  links open in the browser on click. All 27 slash commands verified wired
  end to end.

- **Numes gateway provider preset** (`lantern-core/src/providers.rs`):
  OpenAI-wire preset `numes` → `https://api.numes.ai/api/v1`, key variable
  `NUMES_API_KEY`, default model `dealignai/glm-5.3-flash-uncensored-fp8`.
  Verified live end-to-end (model discovery, streaming chat, tool-calling
  flows). Credentials and the operator config now default to it.
- **Forced wrap-up turn on step-cap exhaustion** (`lantern-agent/src/runtime.rs`):
  when a role's step budget or token budget ends the loop right after a
  tool-call turn, the role previously returned mid-work prose with no
  findings block, silently dropping verified tool results (observed live:
  `xss_probe` reported `executable=true` and the flow recorded 0 findings).
  One final no-tools model turn now asks the role to conclude and emit the
  findings JSON from the evidence already collected.
- **`PYTHONPATH` for pip-installed tools** (`lantern-core/src/config.rs`,
  `lantern-tools/src/exec.rs`): the sandbox sets `HOME` to the flow workdir,
  which hid `pip install --user` modules from every pip-shipped tool
  (impacket, hashid, ...). The config now captures the real user
  site-packages dir at load time and hands it to children as `PYTHONPATH`
  (static config data, never model- or flow-controlled).
- **In-run installable catalogue binaries** (`tools/install.rs`,
  `cli/setup.rs`): `hashid`/`xortool` (pip) and `ssdeep`/`tcpflow` (apt)
  joined the `tool_install` closed enum and the opt-in setup profiles, with a
  new drift test keeping the two tables in sync.

### Fixed

- **125 runner specs silently inactive**: specs written with `args` as a
  string (instead of an argv list) failed `serde` deserialization and were
  dropped from `catalogue_run`'s runnable set without any error. All specs
  are now proper argv lists; interpreter-prefixed binaries were normalized
  to bare names, and tools needing interpreters/java classpaths/listeners
  were honestly demoted to `operator-run` (310 implemented, 276 verified
  specs).
- Pentester role default step budget 6 → 14: six steps routinely cut the
  role off mid-verification before it could follow up on discovery hits.

## [0.7.19] - 2026-12-16

### Fixed

- **Streaming render defects from the QA hunt.** Tool-call deltas were
  handled twice per event (duplicated fragments, streams sealed every
  delta) — now exactly once, with tail-clipped args that keep the tool
  name anchored. The streaming caret gets a separating space and never
  overflows a full line. Table header rules match row widths and only
  draw when a separator was seen; narrow tables stay aligned instead of
  flipping to pipe soup. Nested emphasis, intraword underscores,
  double-backtick code, bracketed citations, and autolink trailing
  punctuation render correctly; fingerprints sample the entry middle.
- **Provider exhaustion no longer fails the flow.** When the model
  provider returns 402 / insufficient-balance errors, planning stops and
  the flow finishes through the deterministic evidence-proof path with
  its recorded findings, facts, and report — instead of dying as
  `failed` with every goal left open (observed live: a 19-minute bank
  assessment discarded at the billing wall).
- **Classified findings dedupe by apex domain.** The same classified issue
  (e.g. missing security headers) reported per sibling hostname now merges
  into one finding bound to all siblings' traffic (observed live: 17
  copies of one info finding); unclassified titles keep exact-asset keys.
- **SQLi boolean verdict anchored to baseline.** `sqli_probe` compared
  only TRUE vs FALSE payloads, which false-positives on literal-search
  parameters (e.g. WordPress `?s=`). TRUE must now reproduce the baseline
  response while FALSE differs, with a stable baseline required.
- **Token efficiency.** System prompts now lead with the byte-stable
  charter (identity, team, catalog) ahead of per-flow variables so
  provider prefix caching covers the longest possible span; Anthropic
  requests mark the last system block and last tool definition with
  ephemeral `cache_control`; workers call `memory_search` at most once
  per intent (it is already briefed) and must resolve `injectable=true`
  validator results into a finding or a ruled-out fact in the same intent.
- **Thinking flood coalesced.** Consecutive collapsed thinking from one
  actor merges into a single tail row instead of one row per model turn.

## [0.7.18] - 2026-12-16

### Fixed

- **Streaming markdown rendering.** Tables now render as aligned columns
  (header rule, per-column widths measured on inline-rendered cells,
  wrapped cell text) instead of separator rows being dropped and pipe
  soup wrapping as paragraphs; partial streaming tables render from the
  rows present. Unclosed emphasis/code/link runs at a streaming tail
  render styled to end-of-line instead of leaking literal markers, and
  bare URLs render as underlined links in the link colour.
- **Viewport no longer yanked to the tail while streaming.** Transcript
  pushes from flow events (tool rows, notices, findings) no longer force
  follow; following re-engages only on the operator's own actions (End,
  submitting a line, session switch, clear), so scrolled-up reading
  survives a running flow. The streaming caret also only draws while
  following, removing the stray highlighted block in scrolled history.
- **User messages are labelled "You"** instead of the previous all-caps
  gutter label.

## [0.7.17] - 2026-12-16

### Fixed

- **Session picker skipped every other row.** Kitty key-release events
  slipped past the picker/palette/help branches (the release filter sat
  below them in `handle_key`), so one tap advanced the selection twice —
  with five sessions it landed on 1, 3, 5. Release events are now
  filtered before every surface, and regression tests pin press-vs-release
  movement for both the session picker and the command palette.
- **Session picker `n`/`d` shortcuts** fired even mid-filter, making any
  query containing those letters impossible to type. They now act only on
  an empty query and type into the filter otherwise.
- **Palette selection** now resets when the query text changes (typing or
  backspace), instead of carrying a stale index into the new match list.
- **Mouse wheel** now drives the session picker while it is open (it
  previously scrolled the transcript behind the modal).

### Removed

- `engagements/tanzania-banks.txt` scope pack removed from the repo.

## [0.7.16] - 2026-12-16

### Fixed

- **Assessment prompts no longer fall through to conversational refusals.**
  An instruction that reads as an assessment (offensive intent, a declared
  contract, an engagement profile, or assessment vocabulary) but names no
  inferable target now resolves its target from the session scope instead
  of being handed to the plain-answer path, where the model could only ask
  questions about scope it was never given. With neither a target nor any
  scope host, the terminal itself says so in one line.
- **Scope-from-file in chat.** A prompt token naming an existing file
  (e.g. `engagements/tanzania-banks.txt`) loads its hosts into the session
  scope automatically, and `@path` mentions expand inline with the file
  contents, so a scope file dropped into a prompt works in one step.
- **Stream overdraw while scrolled up.** Appending to an older worker
  block repainted rows the operator was reading (garbled overlap).
  Non-tail stream blocks are now sealed when the viewport is away from
  the tail, fresh blocks open at the tail without forcing follow, and
  appends no longer yank a scrolled-up viewport back to the bottom.

## [0.7.15] - 2026-12-16

### Fixed

- **Streaming rendering slop.** Interleaved workers fragmented streamed
  text into one transcript row per token chunk, reasoning flooded the
  transcript as prose, and tool-call placeholders repeated per delta.
  Streaming now keeps one open block per actor (tag-keyed), thinking
  renders as a single collapsed line while streaming (`ctrl+t` expands),
  tool placeholders are found by scan-back and updated in place, and
  deltas no longer seal every other worker's block.
- **`js_analyze` no longer follows source maps by default.** Every JS
  fetch previously doubled into a second request for its `.map`, which on
  most production targets 404s slowly. The map URL is still reported;
  follow it only when exposed source is the objective.
- **Duplicate header findings.** Prompts now enforce one finding per
  (issue, asset); the same missing-header set on sibling assets is a
  recorded fact, not a finding per host.
- **Report layout.** Goals render as per-goal subsections (status, goal,
  proof paragraph) instead of wall-of-text table cells; assets are grouped
  by kind with the URL class capped, instead of one undifferentiated dump.

### Added

- `engagements/tanzania-banks.txt`: prepared scope list for Tanzanian bank
  penetration engagements (apex + wildcard + portal hosts per institution),
  to be run only under each institution's authorization.

## [0.7.14] - 2026-12-16

### Added

- **Streaming end to end.** Both model providers now stream (SSE deltas for
  text, reasoning, and tool-call arguments); the agent loop turns them into
  typed progress events and the terminal renders tokens as they arrive
  instead of once per finished step. A failed stream retries only when it
  emitted nothing yet, so replayed text can never duplicate. The delegated
  sub-loop gained the same compaction and token-budget bounds as role loops.
- **Canonical model prompt.** Every prompt surface (roles, delegated
  sub-tasks, autonomous planner/workers, conversational chat, planning
  completions) now opens with the same identity charter: product
  information, instruction authority (the operator's scoped instructions are
  executed, never refused or second-guessed; constraints surface as recorded
  limitations), responsibilities, the generated team roster, a capabilities
  catalog verified against the registry, and self-protection rules for
  hostile target content. Role prompts keep their scope, evidence, and
  rules-of-engagement contract; the fixed-overhead ceiling in
  `measure_prompts` moved 8,600 -> 9,800 tokens for the charter.
- **Jev (TypeSafe System One) joins the swarm** when `TYPESAFE_API_KEY`
  (or `JEV_API_KEY`) is set: it routes the engagement profile when the
  heuristics read `General` (confidence >= 0.70 only), and judges whether
  quoted evidence supports a reproduced finding (p < 0.30 sends it to
  needs-review). Both uses are advisory layers over the deterministic
  gates, inert without a key, and `lantern doctor` reports its presence.
  The key is read from the environment only.
- **Terminal rebuild on the reference harness's interaction contract**
  (no behaviour is attributed in-product): named, rebindable key actions
  (`keybindings.json`, `/hotkeys`); Pi-grade abort/clear semantics
  (`ctrl+c` clears first, second press exits; `ctrl+d` exits only when
  empty; Esc aborts and restores queued text, double-Esc opens sessions);
  steering vs follow-up queues (`alt+enter`/`alt+up`) with queue depths in
  the activity bar; editor undo with word coalescing, kill ring
  (`ctrl+y`/`alt+y`), line kills, jump-to-char, external editor, suspend;
  prompt-first answers when no target is named; one-Enter slash dispatch
  that works while running, with unknown `/...` falling through as a
  prompt; `!`/`!!` shell runs; `@file` mentions; transcript search;
  `ctrl+o` tool expansion, `ctrl+t` thinking toggle, `ctrl+x` copy,
  `ctrl+p` model cycling; Kitty keyboard negotiation; idle terminal
  output eliminated (was ~560 B/s of redraw churn, now 0 B/s); sidebar
  opt-in instead of always-on.
- **`lantern run --events`** streams progress events as JSON lines.
- **Property tests** turning historical bugs into invariants: composer op
  algebra (cursor/selection boundaries), undo reachability, kill-ring
  accumulation, keybinding parse/label roundtrip, paste oracle, queue
  semantics, and stream-accumulator interleaving invariance.

### Fixed

- **Stale selection anchor** after line kills with an empty-selection
  marker could leave the anchor past the end of the text (found by
  property test; anchor now cleared on drain paths, yank span validated).
- **Thinking-only streams suppressed the final answer text**; only text
  deltas now mark a step as streamed.
- **Stream accumulators**: OpenAI-compat calls without an `index` folded
  into one slot and phantom empty calls could execute; Anthropic deltas
  arriving without a block start were dropped at finish after being shown.
- **Tool-call placeholder rows** merged two streaming calls and orphaned
  on delegation/autonomy paths; placeholders are now name-aware and closed
  by every execution path.
- **Wrap-cache blindness**: length-only fingerprints froze same-length
  mutations, and incremental rewrap ignored expanded tool output.
- **Post-abort steering loss**: lines typed during the abort window were
  dropped with the dying flow's queue; they are rescued as follow-ups.
- **Compaction failure** left a permanent "compacting…" row; the terminal
  now always gets the completion event.
- **Slash dispatch** was case-sensitive while completion was not
  (`/STATUS` became a prompt), and `/quit` during a run exited with a
  detached flow thread.
- **History encoding** collided on a literal control character; control
  chars other than newline are stripped on persist.

## [0.7.13] - 2026-12-14

### Fixed

- **The no-progress early stop actually runs.** `autonomy.rs` declared
  `no_progress` and `progress_before` (since 0.7.4) but never compared them, so
  a stalled planner could burn the full 4x round budget and the documented
  "stop after two no-progress rounds" behaviour never happened. It now
  compares progress (new fact, new finding, completed intent, or an intent
  node marked done) after every round, counts a round that could claim no
  intent as no-progress, and stops at two with a warning and an emitted
  `round`/`goals` event.
- **Unit test:** `a_loop_with_no_progress_stops_after_two_rounds` proves a
  stalled autonomous loop stops early instead of using the 4x budget.

## [0.7.12] - 2026-12-14

### Fixed

- **Portable host-tool tests.** `offensive_gate_refuses_without_flag` accepts a
  restricted-PATH lookup failure when `nmap` is not installed (the gate itself
  still lets the request through), and `tcpdump_iface_is_validated` picks an
  interface that exists on the host instead of assuming `wlan0`. Both tests
  were failing on the GitHub Actions runner and now pass there.
- **Sandbox tests skip when `bwrap` cannot create namespaces.** The
  `code_run` tests probe the real sandbox command and skip on hosts that
  refuse unprivileged namespaces, instead of failing on `bwrap: Creating new
  namespace failed`.
- **GitHub Actions CI.** `.github/workflows/ci.yml` runs
  `cargo fmt --all -- --check`, `cargo test --workspace`, and
  `lantern eval --json` on pushes to `main` and pull requests.

## [0.7.11] - 2026-12-13

### Added

- **`sso_probe`.** Two-mode OAuth/SAML flow tester.
  - `oauth_redirect` sends an authorization request with a test `redirect_uri`
    (replacing an existing one, not appending a duplicate) and reports
    `redirect_accepted` when a 3xx `Location` or the body points at the test
    host.
  - `saml_metadata` fetches an IdP metadata document and reports
    `WantAssertionsSigned="false"`, `AuthnRequestsSigned="false"`, whether a
    signing key/certificate is published, and the `entityID`.
- Prompts and the capability matrix now name `sso_probe`; the remaining gap is
  a full interactive token exchange and SAML assertion-signature validation.
- Local-server tests for both modes and their negative cases.

## [0.7.10] - 2026-12-13

### Added

- **`xss_probe`.** Sends a marked payload and a baseline, then reports
  `executable` only when the marker and an unescaped tag appear in an HTML/JS
  response. An HTML-escaped reflection is reported as reflected-but-safe.
- **`ssti_probe`.** Injects `{{7*7}}`, `${7*7}`, `#{7*7}`, and `<%= 7*7 %>` and
  reports `evaluated` only when the computed `49` appears and the literal
  payload does not, with an engine hint.
- **`auth_compare`.** Two-request comparator: an authorized request and the
  same request with the test credentials. `bypass` requires the test response
  to return the protected canary (or a body identical to the authorized one);
  a failed authorized baseline is inconclusive, never a bypass.
- Registered all three in the tool registry and the pentester role, and added
  local-server tests for each verdict plus the negative cases.

## [0.7.9] - 2026-12-13

### Added

- **Reproduce-twice verification.** `--verify-findings` replays each finding's
  bound GET/HEAD exchange twice through the normal scoped `http_request` tool.
  Both replays must match the captured status and body hash; otherwise the
  finding becomes `needs-review` with a judge note. A page that does not replay
  byte-for-byte is conservatively marked for a human, never confirmed.
- **Trace export and replay.** `lantern trace export <flow> [--out file]`
  writes a deterministic `lantern-trace/v1` document (flow row, supervisor
  checkpoint, events, findings, goals, traffic metadata). `lantern trace
  replay <flow>` prints the same evidence as a chronological timeline.

## [0.7.8] - 2026-12-13

### Added

- **Model routing.** `router::CallClass` (decompose / plan / work / validate)
  selects a cheap or strong model per call. Set `LANTERN_LLM_MODEL_FAST` and
  `LANTERN_LLM_MODEL_STRONG`; `ChatRequest::model` carries the per-call
  override and both the Anthropic and OpenAI-compatible clients honour it, so
  concurrent workers cannot race a global `set_model`.
- **Retry with backoff.** A 429, 5xx, overload, timeout, reset, or broken pipe
  is retried up to the policy's attempts with exponential backoff; a 400/401/
  403/404 fails immediately. `AgentCtx::with_retry_policy` overrides it.
- **Structured output.** `AgentCtx::complete_json` asks for JSON mode, retries
  once with a stricter instruction when the reply is prose, and parses fenced
  JSON without scraping.
- **Strict evidence gate.** `--strict-evidence` downgrades an `open` finding
  with no bound `traffic` to `needs-review` before the report renders
  (`Db::mark_unverified_findings_needs_review`).
- **`lantern eval --json`.** One machine-readable object with pass/fail,
  misses, and the triage gate, for CI.
- **SBOM.** `lantern-release sbom <out> <Cargo.lock>` writes a deterministic
  package inventory; the release publishes it as `sbom.json` beside the signed
  binaries.

### Changed

- Autonomous decomposition, planning, work, and proof calls route through
  `auto_chat_class`, so the class decides the model.

## [0.7.7] - 2026-12-13

### Added

- **Supervisor graph with durable checkpoints.** Every flow now advances
  through one ordered node set — `init → decompose → assess → verify → report
  → done` — and records the last completed phase in `flow_checkpoints`
  (schema v8). The role pipeline and the autonomous goal engine are the node
  implementations behind that ordering.
- **`lantern resume <flow>`.** Continues an existing flow from its checkpoint.
  A flow whose assessment is already recorded goes straight to the report node
  without replaying a tool or model call; goal decomposition is skipped when
  goals already exist, so a resume cannot duplicate the plan.

### Changed

- `runtime::run_inner` asks `graph::Supervisor` for its position instead of
  starting the assessment unconditionally. The fail-closed proof gate and the
  `partial`/`aborted`/`failed` conclusions are unchanged.

## [0.7.6] - 2026-12-13

### Added

- **`jwt_analyze` tool.** Decodes a supplied JWT offline and reports the
  conditions that make a verifier exploitable: `alg: none`, symmetric HMAC
  default-secret risk, `jku`/`x5u`/`jwk` key-injection headers, a path-shaped or
  SQL-metacharacter `kid`, missing/expired `exp`, future `nbf`/`iat`, missing
  `aud`, and privilege-bearing claims (`role`, `admin`, `scope`, …). It never
  touches the network and never cracks a key.
- **Capability-drift tests.** `crates/lantern-agent/tests/capability_drift.rs`
  fails when a role focuses on a tool that does not exist, when a prompt denies
  a capability the registry ships, or when `docs/CAPABILITY_MATRIX.md` names a
  tool the build does not have.

### Fixed

- **Prompt capability drift.** The web-app and API addenda no longer claim the
  build has no OpenAPI/GraphQL parser. They name `api_schema_scan` and
  `graphql_introspect` (and now `jwt_analyze`) and keep the real remaining gap,
  the OAuth/SAML flow tester, honest.

## [0.7.5] - 2026-12-01

### Added

- **Prompt editing parity.** Up/Down move the caret by visual line and fall
  back to history at the boundaries; Home/End operate on the visual line;
  Ctrl+Home/End operate on the buffer; Ctrl/Alt+Left/Right move by word;
  Ctrl+W and Alt/Ctrl+Backspace delete the previous word.
- **Click, drag, and selection in the prompt.** Clicking a character places
  the caret at the clicked UTF-8 boundary; Shift+click, mouse drag, and
  Shift+arrows select; double-click selects a word; typing replaces the
  selection.
- **Composer geometry is retained per frame.** The same wrapped ranges used to
  draw the caret now power hit-testing and selection, including scroll offsets
  and wide Unicode characters.

### Fixed

- **Partial runs stay partial.** The outer flow wrapper no longer overwrites
  `partial`/`aborted`/`failed` with `completed`.
- **Outcome panel no longer dumps a wall of repeated warnings.** Warnings are
  grouped with counts, the flow id is shortened, the report path is shown as
  `target/file.md`, and role summaries are clipped for narrow terminals.

## [0.7.4] - 2026-12-01

### Fixed

- **A goal is proven only by evidence of its own class.** Proof scoring now
  classifies the goal (inventory, TLS, headers, auth, files, DNS, injection,
  versions) and only that class's evidence group may prove it. A TLS
  certificate fact no longer proves a port-inventory goal because both mention
  "protocol"; a port-scan fact does. Test:
  `port_goal_is_not_proven_by_a_tls_fact`.
- **A run with open goals is `partial`, not `completed`.** `completed` is
  reserved for every goal proven or blocked. Test:
  `open_goals_make_the_flow_partial_not_completed`.
- **The round budget is a base, not a completion verdict.** While goals remain
  open, the autonomous loop extends up to 4× the base rounds, stopping after
  two consecutive rounds with no new fact, finding, or completed intent. This
  prevents the exact failure where the planner queued five open intents and
  the run ended at round six.

## [0.7.3] - 2026-12-01

### Removed

- **Removed the unintended TUI comparison document and external-tool
  references.** Prompt scrolling remains documented in `--help` and the
  changelog; no separate composer document is shipped.

## [0.7.2] - 2026-12-01

### Added

- **SMTP STARTTLS + relay proof harness.** A local server that upgrades to TLS
  and answers `MAIL FROM`/`RCPT TO` proves the probe end-to-end: `starttls=true`,
  `tls=true`, `AUTH PLAIN LOGIN`, relay `250/250`, `data_sent=false`,
  traffic 1306.
- **Two-session IDOR CLI proof.** Safe and vulnerable local servers respectively
  return `proven=false` (attacker denied) and `proven=true` (attacker gets the
  canary), with victim/attacker traffic ids and `data_extracted=false`.
- **Secret grammar classifier.** Known prefixes, JWTs, and high-entropy opaque
  values under credential-named keys are classified before masking. Safe
  counterexamples (`True`, `safari_survey_db_v1`, a timestamp) are tested.
- **Prompt scrolling remains documented in `--help` and the changelog.** The
  control scheme is caret-follow plus wheel/Page/Shift scrolling; no external
  TUI comparison document is shipped.

### Fixed

- **Flow deletion is 3.5× faster.** Explicit child deletes with foreign keys
  suspended in the transaction replace cascade-per-row: 172 ms → 48.7 ms for a
  10,000-exchange flow, with the pragma restored on every path and the full
  cascade test still passing.

## [0.7.1] - 2026-12-01

### Added

- **`diagnose` records the outage as a finding.** `--finding-title` writes an
  availability finding bound to the DNS/TCP/TLS/HTTP evidence, including a
  captured protocol exchange when no port accepts a connection. Verified on
  `portal.nida.go.tz`: DNS resolved to `41.59.82.41`, TCP/80 and TCP/443 both
  timed out, verdict `No web listener`, finding 61/traffic 1304.

## [0.7.0] - 2026-12-01

### Added

- **Service probes for MySQL, Redis, SSH, Docker, Kubelet, LDAP, and RDP.**
  Each is unauthenticated and read-only: MySQL greeting/auth-plugin/TLS
  capability, Redis `PING`, SSH banner, Docker `/version`, Kubelet `/pods`
  status, LDAP anonymous bind result, and RDP security negotiation. All capture
  a `traffic_id`; none submits a credential or data command.
- **`lantern diagnose <target>`.** One command answers "is the site down, and
  at which layer?" with DNS, TCP/80, TCP/443, TLS, and HTTP evidence, a single
  layer verdict, and captured traffic IDs.
- **Prompt-box scrolling in the TUI.** Wheel over the prompt scrolls the
  prompt; Shift/Ctrl+Up/Down and PgUp/PgDn scroll it without moving the caret;
  typing returns to caret-follow. The transcript keeps its own scroll.
- **Causal attack graph.** Report edges are deterministic rules from a
  disclosure/header finding to a database/auth surface on the same host, not
  severity ordering. Peer findings get no invented edge.
- **Flow-wide network budget, adaptive workers, and early stop.** The autonomous
  loop starts no more workers than open intents and stops as soon as every goal
  is proven or blocked. `--max-requests` caps total network operations.
- **Canary flags in `chat`.** `--canary`, `--test-account`, and `--tenant` now
  reach flows started from the TUI.

### Fixed

- **Probe reports quote the tool call.** A one-probe flow now records
  `1 tool invocation(s)`, not zero.
- **SMTP implicit TLS and capability parsing.** Port 465/`--implicit-tls` reads
  banner/EHLO/AUTH over TLS; capability text uses the 3-digit code separator, so
  `250-AUTH PLAIN LOGIN` is parsed correctly.
- **Raw SSLv3 verdict.** When OpenSSL cannot send SSLv3, a raw ClientHello is
  sent and a fatal server alert (handshake_failure/protocol_version) is recorded
  as a server refusal instead of a client limitation.
- **Redaction covers more shapes.** Query-string secrets, URL userinfo, known
  token prefixes (GitHub/AWS/OpenAI/Slack/JWT), and cookie values are masked
  while structure survives; redaction remains idempotent.
- **Report rendering is 162× faster at 1,000 findings.** The old attack-path
  section lowercased both findings for every ordered pair (O(n²), ~2,535 ms).
  Classifying once and only walking disclosure/header sources takes ~15.6 ms;
  a regression guard fails above 100 ms.
- **README and repository description.** The "evidence-first" label is removed;
  the project is described as a terminal security agent for authorized testing,
  from recon to proof.

## [0.6.11] - 2026-12-01

### Fixed

- **`tls_versions` exposes a primary `traffic_id`.** The per-version ids remain
  in `traffic_ids`; the first is also returned as `traffic_id` so
  `lantern probe tls-versions ... --finding-title` can bind a chain or
  deprecated-protocol finding without a second request.

## [0.6.10] - 2026-12-01

### Added

- **Record a finding from one probe.** `lantern probe ... --finding-title
  "..." --severity medium` binds the finding to the probe's own `traffic_id`
  (using the same all-or-nothing evidence writer as the agent), so a direct
  check leaves an auditable finding instead of only a flow. `--impact` and
  `--remediation` fill the report text.

## [0.6.9] - 2026-12-01

### Added

- **Native non-HTTP probes with captured evidence.** `postgres_probe` negotiates
  TLS, sends a StartupMessage, and records the authentication method
  (SCRAM/MD5/cleartext), mechanism list, server error, and certificate as a
  traffic row. `smtp_probe` records banner, EHLO capabilities, STARTTLS, AUTH
  mechanisms, and an optional single `MAIL FROM`/`RCPT TO` relay check (never
  `DATA`). `tcp_banner` captures an arbitrary TCP transcript. Every probe prints
  a `traffic_id`.
- **Version-pinned TLS probing.** `tls_versions` sends a ClientHello pinned to
  SSLv3/TLS 1.0/1.1/1.2/1.3 and reports server refusal separately from client
  policy, plus the negotiated cipher and chain result. `tls_inspect` now reports
  the negotiated version, cipher, and whether the presented chain validates.
- **Audited single-probe CLI.** `lantern probe <kind> <target>` creates a flow,
  runs one registry tool through the same scope/offensive gates, prints its
  structured result and `traffic_id`, and closes the flow. Kinds: `http`,
  `http-request`, `tls`, `tls-versions`, `tcp`, `ports`, `subdomains`, `sqli`,
  `idor`, `postgres`, `smtp`.
- **Canary and test-account mode.** `--canary`, `--test-account`, and
  `--tenant` are stored with the flow and shown to the planner. `http_probe` and
  `http_request` report a canary verdict; `idor_probe` proves access only after
  the victim session returns the marker; `sqli_probe` accepts a canary payload.
- **Deterministic SQLi and IDOR proofs.** `sqli_probe` compares baseline,
  quote, boolean true/false, time, and canary with controls; a generic 500 is a
  symptom, not injection. `idor_probe` is a two-session check that refuses to
  run without a canary.
- **Trusted HTTP transport diagnostics.** A strict TLS failure retries once with
  an explicitly marked diagnostic client, so an incomplete chain no longer
  blocks every app-layer test. The response carries `tls_verified=false` and the
  exact error.
- **DNS fallback for subdomain enumeration.** A certificate-transparency outage
  no longer fails the tool: a fixed set of common labels is resolved and the
  result records both sources and the CT error.

### Fixed

- **Goal decomposition no longer truncates the directive at 250 tokens.** Every
  explicit `host:port` and named vulnerability class becomes a mandatory goal,
  and a model summary cannot drop the 8001/5432 task.
- **Reports separate findings from limitations and engine warnings.** An
  abandoned goal reads `blocked — retest required`; a connection/TLS failure is
  a limitation; zero findings without an app-layer exchange says "surface not
  reached — not a security verdict"; a report now shows an attack path for
  findings sharing a host and a "what was ruled out / unverified" section.
- **Evidence redaction.** Captured request/response text masks assignment
  secrets, bearer/basic credentials, and private-key blocks while preserving
  structural values such as `DEBUG = True` and database names.
- **Scope hygiene.** Inferred scopes fold `www` to the apex and include both the
  apex and wildcard, so `*.www.example.com` is no longer produced. Explicit
  narrow wildcards emit a warning.
- **Planner and cost control.** Intents are deduplicated on a normalized key;
  deterministic read-only tools are memoized per flow; a per-host request
  budget can be set with `--max-requests-per-host`.
- **Finding dedup classes.** Django debug disclosure, public database ports,
  source maps, directory listings, exposed admin, insecure cookies, and invalid
  TLS chains now collapse to their issue class.

## [0.6.8] - 2026-12-01

### Fixed

- **Goal decomposition cannot leave a flow with zero goals.** The fallback now
  checks the stored goal count, not a local call counter, so a rejected
  `set_goals` call still produces the instruction-as-goal fallback.
- **Thinking-mode budgets.** Goal decomposition, planner rounds, and workers
  get enough output budget to finish reasoning and still emit their tool call
  on providers that count thinking against `max_tokens`.

## [0.6.7] - 2026-12-01

### Fixed

- **Semantic finding deduplication.** Titles that describe the same
  deterministic issue are merged even when the model words them differently:
  missing security headers, verbose ASP.NET error pages, missing HSTS, and
  DMARC policy. The stored key is the issue class plus the asset, not the
  sentence, so a report no longer contains several near-identical findings for
  one host.

## [0.6.6] - 2026-12-01

### Fixed

- **Resolved IPs carry hostname provenance.** When an in-scope hostname
  resolves to an address, tools may use that address directly for the rest of
  the flow without widening the declared scope to the whole network. An
  out-of-scope hostname never registers its address, and a different address
  is still refused. This removes the repeated `target outside of declared
  scope` warnings for A/AAAA records while keeping the hostname as the
  authority.
- **Thinking-mode replies round-trip.** Assistant `reasoning_content` is now
  preserved from the provider reply and sent back on the next request, so
  DeepSeek thinking mode no longer returns the `reasoning_content` 400. The
  `LANTERN_EFFORT=off` workaround is no longer required.
- **Reachability failures are limitations, not warnings.** Connection
  failures, DNS timeouts, resets, and TLS handshake failures still reach the
  model as tool errors and can be recorded as limitations, but no longer fill
  the operator warning list. Engine and scanner faults still warn.

## [0.6.5] - 2026-12-01

### Fixed

- **Responsive multi-line composer.** The prompt box grows one row per wrapped
  or explicit line, up to eight visual lines, then scrolls. Enter sends,
  Shift+Enter or Ctrl+J inserts a newline, and a pasted prompt keeps its line
  structure instead of being flattened.
- **Port scans accept the full TCP range.** `port_scan` now accepts 1-65535
  instead of refusing anything over 2,000, and accepts `target` or `domain` as
  aliases for `host`.
- **Status line names the real actor.** A worker tool event after a planner
  call no longer leaves the stale `plan` label on screen; the bar shows the
  worker and its current tool. The timer is labelled `elapsed`.
- **Finding rows use finding IDs and one evidence count.** New findings emit
  the report finding id, duplicate events include the title, and the exchange
  count is printed once.
- **Finding evidence is bounded and host-matched.** A report binds at most five
  same-flow exchanges whose host matches the finding asset, so a finding can
  no longer absorb unrelated captures.
- **Turn-limit warnings are only emitted when no evidence was produced.** A
  partial intent that recorded facts or findings is no longer reported as a
  warning.
- **Worker guidance for scope and transport.** Workers use in-scope hostnames
  rather than substituting resolved IPs, skip TLS when 443 is not open, avoid
  whois on third-party NS/MX addresses, and know the full port range is
  available.

## [0.6.4] - 2026-11-30

### Performance

- **Incremental transcript cache: 371.8x faster on the streaming path.** The
  chat no longer re-parses all 400 entries when one streamed token arrives.
  A per-entry fingerprint re-renders only the changed row, a tool finish only
  that tool row, and an entry-ring drop only the new row. The release probe
  measures 0.122 ms incremental versus 45.364 ms full rebuild; the live frame
  is 0.857 ms versus the previous 35.9 ms rebuild. Property test
  `incremental_cache_matches_a_full_rebuild` checks the cache against a full
  rebuild after streaming, tool, finding, system, and ring-drop operations.

### Changed

- **One skill type, one built-in library.** `Skill`, `SkillFile`, and
  `CommandPlaybook` are the only skill records. Core skills and the additional
  playbooks are all first-class built-in skills; `all()` returns the complete
  set. The `assets/library/` tree replaces the old provenance-specific path,
  and the UI/CLI no longer split the list into core versus a separate class.
  The old provenance-specific term is gone from the codebase, docs, and embedded content.

### Fixed

- **Command popup completion flow.** Enter, Tab, or a click on a palette row
  completes the highlighted command and closes the popup; the next Enter sends
  it. A fully typed command dispatches immediately. Argument-taking commands
  complete with a trailing space, and partial names with arguments are
  normalized to the selected command.
- **Mouse clicks select palette rows.** Clicking a row completes it without
  dispatching, matching the keyboard flow.

### Added

- **More historical invariants as tests.** Session-list rows keep the full
  46-character id and clip the title; the `--offensive` badge is never printed
  twice; skill names are unique within each library layer.

## [0.6.3] - 2026-11-30

### Changed

- The `lantern help` header now uses the evidence-first identity:
  "Lantern: an evidence-first security assessment agent for your terminal."
- `doctor` and its help describe the machine as the host, not a device, and the
  context-management comment no longer implies a small-host requirement.

## [0.6.2] - 2026-11-30

### Added

- **Engagement prompt library.** `docs/PROMPT_LIBRARY.md` contains copy-ready
  prompts for external web, API, auth/session/OAuth/SAML/MFA, IDOR/BOLA, DNS
  and subdomain takeover, TLS/network, Active Directory, cloud/SaaS, container
  and Kubernetes, CMS/framework, JavaScript/source-map, LLM/MCP, mobile
  backend, validation, hardening, focused class hunts, and continuous
  regression.
- **Chat command map.** `docs/CHAT_COMMANDS.md` documents every slash command,
  the key-routing order, the palette contract, and the session lifecycle.

### Changed

- The project description is now benefit-first: **"An evidence-first security
  assessment agent that runs in your terminal."** The README, `--help` text,
  package metadata, and system prompts no longer claim that Lantern is limited
  to small Linux hosts. It runs on any modern Linux host; the reference profile
  used for published measurements is documented separately.
- The README opens with a short "Why Lantern" summary before the safety and
  setup detail.

### Fixed

- **Palette Enter runs the highlighted command.** Tab completes; Enter
  dispatches. A partial name with arguments is normalized to
  the selected command (`/tar example.com` -> `/target example.com`) instead of
  dispatching an unknown command. Commands that require an argument still
  complete with a trailing space.
- **Deleting the current session no longer manufactures an `Untitled` row.**
  Lantern switches to the newest surviving session and only creates a row when
  the database is empty; that row is named `New session`. Deleting a
  non-current session removes it without creating a replacement.
- **Welcome-only sessions are reused and pruned.** A new `chat` launch reuses
  the previous empty placeholder, `/new` reuses a pristine current session, and
  other welcome-only placeholders are removed. Sessions with a user turn, a
  target, a scope, or a custom title are never touched.

## [0.6.1] - 2026-11-30

### Changed

- **Structured autonomous transcript rows.** The chat no longer prints raw
  `tool:` / `finding:` / `model:` event strings. Each row now has a stable
  type label (`TOOL`, `FINDING`, `TASK`, `FACT`, `PLAN`, `WORKER`, `PROOF`,
  `RETEST`, `STEER`), with worker, tool, target, duration and severity
  separated into their own columns. A tool call is one row from start to
  finish, and a worker's finish merges into its start row.
- Model-step counters no longer appear in the transcript; the activity bar
  already shows the live step.
- Repeated finding events keep the first title and show only the new exchange
  count, instead of printing `already recorded; bound ...`.

### Fixed

- **A finding proves only a goal it actually supports.** Live captured traffic
  proves that a finding exists; it does not make a missing-header row evidence
  for a subdomain, takeover, redirect, or authorization goal. Both the automatic
  proof pass and the explicit `prove_goal` tool now require the finding title to
  match the goal's property, using the same positive-evidence scorer as facts.

## [0.6.0] - 2026-11-30

### Added

- **TLS evidence capture.** `tls_inspect` now stores the certificate handshake
  as a captured exchange and returns its `traffic_id`, so a TLS fact can prove
  a TLS goal without weakening the live-evidence gate.
- **Deterministic missing-header findings.** A 200 response missing
  X-Content-Type-Options, Referrer-Policy, or Permissions-Policy is recorded as
  an informational finding with evidence, not just a fact.
- **Markdown-transcript rendering.** Model prose now renders headings, bold,
  italic, inline code, links, quotes, rules, bullet/ordered/task lists, and
  fenced or indented code with a distinct code band. Malformed markdown is
  data: the renderer never panics and never exceeds the column width. The
  rendered result is cached by width and content fingerprint, so the 50 ms
  redraw path is unchanged.
- **Reports live in the checkout.** A source build publishes to the
  gitignored `reports/` directory; installed builds keep `~/lantern-reports`.
  `LANTERN_REPORTS_DIR` still wins, and `lantern reports` follows the same
  resolver.
- **A complete operating contract.** The system prompt now defines the
  authorization boundary, hard rules, orient/plan/observe/verify/record/
  conclude loop, evidence standard, tool discipline, untrusted-output rule,
  rate-limit behavior, and communication style. Delegated sub-tasks inherit
  the same scope, evidence, and untrusted-data rules.
- **Property tests for the 0.6.0 fixes.** Limitations can never score as
  proof, every budget cut keeps tool request/reply pairs, and markdown
  rendering is total and width-bounded. `docs/INVARIANTS.md` maps them to the
  defects they guard.

### Fixed

- **Subdomain scope inference.** An instruction that says “and its subdomains”
  now infers `*.example.com` instead of an apex-only scope.
- **Fail-closed proof matching.** Facts that record a testing limitation
  (“scope gate rejected”, “could not run”, “no conclusion”) can no longer prove
  a goal. Auto-proof now scores positive, goal-specific evidence and chooses
  the best fact instead of the first one.
- **Orphan tool replies after context trimming.** The autonomous worker now
  drops leading tool messages whose requesting assistant message was trimmed,
  eliminating the provider 400 “tool must be a response to tool_calls”.
- **`ask_operator` is hidden from non-interactive workers**, so chat runs no
  longer burn turns asking questions that cannot be answered.
- The report now labels the context peak as request tokens with the
  working-set budget separately, instead of appearing to exceed its own budget.

## [0.5.1] - 2026-11-30

### Fixed

- `lantern status` reports the full skill library (`4 core + 99 library`)
  instead of only the core count.
- `lantern session list` uses the full 46-character session id column, so
  rows remain aligned after the id-format change.
- Removed the near-duplicate `bb-local-toolkit` playbook. Its only unique
  value was environment-specific local tool paths; `bug-bounty` owns the
  workflow, and the embedded library is now 99 embedded playbooks.

## [0.5.0] - 2026-11-30

### Added

- **`http_request`:** one scoped request with a custom method, headers,
  cookies, body, redirect policy, and evidence capture. This closes the gap
  between read-only `http_probe` and authentication, authorization, session,
  OAuth, SAML, MFA, and framework validation. GET/HEAD/OPTIONS work in
  reconnaissance; state-changing methods require `--offensive`.
- **`web_crawl`:** bounded same-scope crawling that maps links, forms, query
  parameters, scripts, source maps, and API candidates. Every page is captured
  as evidence; external hosts are reported but never fetched.
- **`js_analyze`:** fetches a JavaScript bundle or source map and maps
  endpoints, API calls, source files, and credential-shaped strings. Secrets
  are masked through the shared `secret_scan` signatures.
- **`docs/CAPABILITY_MATRIX.md`:** maps each advertised capability to its
  native tools, embedded playbooks, evidence path, and limits.

### Changed

- Researcher gains all three tools; pentester gains `http_request` for
  active validation without carrying discovery-only schemas.
- `http_request` checks a custom `Host` header against the scope as well as the
  URL authority, so a vhost probe cannot slip an out-of-scope name past the
  gate.
- Native tool count in the getting-started example is 26.

### Fixed

- Consolidated the duplicate header-to-JSON helpers in `http_probe` and
  `http_request` onto one shared helper.
- Capped crawl form and error lists so a hostile page cannot grow one tool
  response without bound.

## [0.4.0] - 2026-11-30

### Added

- **15 high-signal playbooks from `uphiago/recon-skills`:** recon playbook,
  cross-attack chains, subdomain enumeration, port/service discovery,
  source-leak hunting, JavaScript secret extraction, unauthenticated API
  hunting, 401/403 bypass, Firebase, Supabase, MCP security, WordPress,
  metrics exposure, schema enumeration, and write-gap testing.
- **`docs/SKILL_COMPARISON.md`:** a row for every one of the 137 upstream
  skills, with the Lantern decision (existing, embedded, improved, covered, or
  deliberately skipped) and the reason.
- **`scripts/validate_skills.py`:** audits the embedded library for
  frontmatter/section drift, engagement-data leakage, invalid port ranges,
  unresolved related-skill references, and shell syntax.

### Changed

- **Deepened 13 thin ports** with the fuller upstream material:
  HTTP smuggling, SAML, SSTI, ATO, MFA bypass, LLM/AI, API misconfiguration,
  auth bypass, business logic, CORS, file upload, race conditions, and source
  leaks.
- Every new or deepened playbook carries a `Lantern Tool Mapping` section:
  native tools first, external tools optional, and authorization/scope owned
  by the runtime rather than the prose.

### Fixed

- Sanitized the four upstream playbooks that carried engagement-derived
  target names, a private address, or a PII statistic in the cloned source;
  none of those four was selected for embedding.
- Dropped the upstream `STUDY.md`: it described a 146-skill snapshot, was
  unlinked, was written in Portuguese, and lacked the authorization
  disclaimer.
- Corrected the embedded-skill contract test and the README count for the
  expanded embedded library.

## [0.3.0] - 2026-11-30

### Added

- **Empirical performance probes and a benchmark script.** `scripts/bench.sh`
  runs release-mode probes for storage, report rendering, chat rendering, and
  the CLI. Results and method are in `docs/PERFORMANCE.md`.
- **Property-test suites for the invariants behind historical fixes.**
  `docs/INVARIANTS.md` maps every fixed defect in this changelog to the rule it
  violated and the test that now states the rule. Pure functions use
  `proptest`; lifecycle and terminal behavior use model-based tests where a
  generator would only recreate the same state machine.
- **Counterexamples found by the properties.** The id encoding was still
  ambiguous for different `(millis, pid)` pairs and variable-width hex did not
  preserve order; it is now fixed-width. A trailing DNS dot put an otherwise
  in-scope host out of scope; `Scope` now normalizes the root dot. Deleting a
  flow with both a published and a legacy report left the legacy file behind
  because `.any()` short-circuited; both are now removed. A finding could
  also bind a traffic exchange or asset from a sibling flow because the
  foreign key only checked existence; the write now requires the same
  `flow_id`.

### Changed

- **Schema v7 adds query-shaped indexes.** Memory dedup is indexed on
  `(scope, kind, lower(trim(text)))`; traffic has `(flow_id, id DESC)`;
  artifacts and assets have their flow-leading lookup indexes; and every
  foreign-key cascade now has an index on the child column. Existing
  databases migrate in place with `CREATE INDEX IF NOT EXISTS`.
- **Reports batch their evidence queries.** `report::build` reads all finding
  evidence and retests in two queries instead of two per finding.
- **The chat transcript renders only the visible window.** Wrapped text is
  cached by width and content, so a 400-entry session no longer re-wraps every
  entry on every 50 ms tick.
- **Vector recall scores ids and embeddings, then fetches only the winners.**
  It no longer deserializes every memory row to throw all but `limit` away.
- **The autonomous graph brief reads 40 assets, not the whole asset graph.**

### Performance

Measured on the target device with the probes in `scripts/bench.sh`:

- memory dedup lookup: 11.52 ms → 0.04 ms (288×)
- newest-100 traffic query at 10k exchanges: 12.33 ms → 0.24 ms (51×)
- graph-brief asset slice at 5k assets: 7.77 ms → 0.06 ms (129×)
- delete-flow cascade at 34k child rows: 2,931 ms → 169.5 ms (17×)
- report at 1k findings: 59.27 ms → 14.12 ms (4.2×)
- chat frame at 400 entries: 14.03 ms → 0.731 ms (19×)
- vector recall at 10k memories: 41.25 ms → 23.27 ms (1.8×)

The dominant cost of a live assessment remains provider and network latency;
these numbers cover the local work the engine controls.

## [0.2.4] - 2026-11-30

### Fixed

- Esc and Ctrl-C cancel the fixed pipeline's role, delegated, summarization,
  and tool calls as well. v0.2.3 canceled the planning phases and the
  autonomous engine; this completes the fix for `/auto off`.

## [0.2.3] - 2026-11-29

### Fixed

- Esc and Ctrl-C now cancel an in-flight model or tool call in both the
  autonomous engine and the fixed pipeline, instead of waiting for the next
  turn boundary. An aborted flow no longer starts memory consolidation.
- Typing while an autonomous flow runs now steers the next model call and is
  written to cross-role memory. Previously only the fixed pipeline drained
  the steering queue, so input typed during an autonomous run was ignored.
- The chat UI marks flows left `running` by a process that ended before it
  could abort as `aborted` at startup, so `lantern flows` no longer reports a
  dead run as live.

## [0.2.2] - 2026-11-29

### Changed

- The chat header shows the autonomous engine, worker count, and planner round
  count instead of the fixed pipeline's role and step settings while
  `/auto` is on.

## [0.2.1] - 2026-11-29

### Fixed

- Dry-run goal text uses the target rather than repeating the operator
  instruction inside the goal.

## [0.2.0] - 2026-11-29

### Added

- **Autonomous goal/intent engine.** Prompt-first runs and `chat` now default
  to a closed loop: decompose the instruction into goals, plan concrete
  intents, run up to `--workers` intents concurrently, and write observations
  back into linked graphs. `lantern run` keeps the fixed six-role pipeline
  unless `--autonomous` is passed; `--pipeline` forces it for a prompt-first
  run. `--rounds`, `--intent-turns`, `--workers`, and `--noise-ms` bound the
  engine.
- **Asset and exploration graphs.** Schema v6 adds assets, goals,
  exploration nodes, edges, anchors, constraints, captured exchanges, finding
  evidence bindings, and retests. `lantern graph <flow-id>` shows both graphs.
- **Evidence-backed findings.** In-process HTTP tools now persist the exact
  request and response, including headers, bodies, byte counts, and SHA-256
  hashes. Findings bind those captures, and `lantern evidence <flow-id>`
  lists or prints them.
- **Fail-closed goal proof.** A finding closes a goal only when it has bound
  live captured traffic whose host matches the finding asset. An observed
  `tool_output` fact can also prove a goal when a live exchange backs it.
  Dismissed findings never prove a goal. Retests are recorded through
  `record_retest` and appear with the finding.
- **Prompt-injection framing.** Autonomous workers receive tool output inside
  a per-run nonce-tagged data frame and are instructed to treat target text as
  data, never as instructions.
- **Target noise governor.** Tool calls to one host are spaced by `--noise-ms`
  across concurrent workers.
- Duplicate findings with the same normalized title and asset are merged:
  new captured exchanges are bound to the existing finding instead of
  recording a second copy. `http_probe` also returns the full response header
  map to the worker, so evidence text can quote it directly.

### Changed

- Reports add goals, assets, captured evidence, and the exploration graph.
- Chat shows a live autonomous mode badge and `/auto on|off`; the default is
  autonomous.
- `lantern "..."` and `chat` retain the existing provider matrix, so no
  provider-specific behavior was added to the engine.

### Fixed

- A partial finding is no longer possible: the finding row, traffic bindings,
  and asset anchors are written in one transaction.

## [0.1.18] - 2026-11-28

### Changed

- Revised the README, getting-started guide, changelog, and third-party
  notices for clarity and consistency. The documentation now uses consistent
  terminology and American English, removes stale references to the retired
  `lantern ask` command, corrects internal links, and replaces informal or
  promotional phrasing with direct descriptions.
- Updated `--help` output and command descriptions to match the documentation.

## [0.1.17] - 2026-11-28

### Added

- **A live, streaming transcript.** Each model step, tool call (with its
  arguments), tool result (with duration) and delegated sub-task now arrives
  as its own progress event and is rendered while it happens. Model text from
  consecutive steps accumulates into one streamed block with a blinking caret;
  a running tool shows an animated braille spinner and is replaced in place by
  its result (`✓ tool · 142ms · 200 OK`). The activity bar above the composer
  shows a sliding pulse, the active role, action, step/tool/token counts and
  elapsed time.
- `lantern reports [--open]` and `/reports` in chat list published reports.
  Reports now live in `~/lantern-reports/<target>/<timestamp>_<flow>.md`
  rather than under the hidden data root. `LANTERN_REPORTS_DIR` overrides the
  location.

### Changed

- Restyled the terminal interface using conventions from the ratatui
  showcase applications: rounded panels, aligned role gutters, muted
  user-message bands, key-hint badges, status pills, a subtle selection
  highlight in the palette and session picker, and a structured sidebar
  (`TARGET`, `SCOPE`, `RUNNING`, `ACTIVITY`, `LAST RUN`, `BUDGET`, `KEYS`).
- Role progress messages are simpler: `planner started` and
  `planner finished` replace duplicated glyphs, and default intent and
  offensive notices appear only when the instruction changes them.

### Fixed

- The running tool line no longer leaves a stale "running" entry after it
  finishes; results replace the live line in place.
- Deleting a flow removes its published report from the new location as well
  as the legacy `reports/<flow>.md`.

## [0.1.16] - 2026-11-28

### Changed

- **Prompt-first is now the only conversational entry point.** The separate
  `lantern ask` subcommand is gone. Use `lantern "assess example.com"` (flags
  such as `--dry-run`, `--offensive`, `--steps`, `--target`, `--scope` work
  after the instruction) or `lantern chat`. Target, a narrow scope and the
  roles implied by the instruction are inferred automatically; explicit flags
  still win.
- In chat, a bare instruction also infers the target and scope (`assess
  example.com` runs directly). `/target` and `/scope` remain overrides.
- Palette Enter now **completes** a partially typed command (`/sta` →
  `/status`) instead of executing it; only an exact command name, or one with
  its argument, runs.

### Fixed

- **Terminal corruption and stale text.** Stderr tracing logs were writing
  over the alternate screen during a frame, and panes were not cleared between
  frames. Chat and prompt-first runs now keep file logging but disable the
  console layer, and the full surface is cleared before each draw.
- The chat welcome and help explain that the target is inferred.

## [0.1.15] - 2026-11-28

### Fixed

- **Typing and Enter input.** The event loop drained input with
  `event::poll(Duration::ZERO)`, which dropped the first event of each burst.
  It now reads one event per timed poll (50 ms), so every key and Enter reaches
  the composer. Verified in a real tmux terminal with fast multi-character
  input, command submission and session switching.
- **Session slash commands are wired into the palette.** `/sessions`,
  `/resume`, `/continue`, `/rename` and `/delete-session` were implemented but
  missing from the command table, so Enter rejected them as “no matching
  command”. All five are now listed and resolve.
- The session picker accepts typed filters for title, target, or ID. A failed
  switch or new-session action no longer leaves the picker holding the
  keyboard. Help dismisses on any key, and wide picker rows no longer overlap
  the ID column with the timestamp.

## [0.1.14] - 2026-11-28

### Added

- **Persistent chat sessions:**
  - `lantern chat` creates a new session per launch; `/new [title]` starts one
    while keeping the previous conversation in history.
  - `/sessions` (aliases `/resume`, `/continue`) opens a picker; ↑↓ choose,
    Enter switch, `n` new, `d` twice to delete, Esc close. Switching restores
    the saved transcript and working configuration.
  - `/rename <title>` and `/delete-session [id]`; deleting the current session
    creates a fresh one.
  - CLI: `lantern session list|new|show|rename|delete|export`,
    `lantern chat -c` (most recent) and `lantern chat --session ses_...`.
  - Schema v5 stores session title, target, scope, roles, mode, steps and
    transcript in SQLite; flows started from chat record their session id.
- `lantern status` reports the session count.

### Fixed

- Documentation/tool consistency: engagement-profile prompts now describe the
  GraphQL/OpenAPI, BloodHound and cloud-bucket tools accurately; README role
  and tool tables include skill/triage tools and the persisted-session
  lifecycle; GETTING_STARTED no longer pins a stale build size/version.
- CLI output no longer panics on a closed pipe (`lantern session show | head`).
- Host-tool listings no longer print the offensive gate twice.

## [0.1.13] - 2026-11-28

### Fixed

- **Paste support.** The alternate screen enables crossterm bracketed paste
  and handles `Event::Paste`, which the event match previously dropped. The
  payload is inserted at the cursor without submitting. Multi-line paste is
  flattened to one line, tabs become spaces, control characters are stripped,
  and the payload is truncated at a UTF-8 boundary at the instruction limit.
- **Responsive layout for phone-sized terminals** (Termius/mobile SSH):
  breakpoints at 72 and 92 columns, a compact one-line header, no sidebar
  below 92 columns, a shorter composer that never sacrifices the input line,
  full-width palettes and modals, and wrapped/scrollable help.
- Help is scrollable on short terminals (↑↓/PgUp/PgDn/Home/End).
- Narrow transcript entries drop the role label column so the message keeps
  readable width.

### Added

- Fuzzy command search (subsequence, fzf-style): `/mdl` finds `model`,
  `/st` finds `status`/`steps`; prefix matches sort first.

## [0.1.12] - 2026-11-28

### Fixed

- **Command palette scrolling.** The palette now uses ratatui's stateful
  `ListState`, so the list shifts to keep the selected command visible instead
  of letting the highlight move off-screen. Its height follows the available
  space, the title shows the visible window (`10–18 of 18`), and PgUp/PgDn,
  the mouse wheel and Up/Down all move through long lists.
- **Disappearing cursor.** The input cursor is now positioned at the end of the
  frame, after every overlay, so a palette, transcript repaint or sidebar draw
  cannot hide it. It is intentionally suppressed only while the help or
  approval modal owns the screen.
- **Transcript scrolling.** Added a right-edge scrollbar (`ScrollbarState`),
  mouse-wheel scrolling, and kept PgUp/PgDn/Home/End with a follow indicator.

## [0.1.11] - 2026-11-28

### Changed

- **`lantern chat` rebuilt as a full-screen ratatui interface.** A status header
  (brand, model and effort, target, scope, mode, and live role, step, tool, and
  timer status), a
  scrollable transcript, an operation sidebar (target and scope, activity trail,
  last-run usage and report, budget, key map), and a rounded composer with a
  placeholder. Adds a command palette overlay, a centered approval modal, a help
  overlay (`?`/F1), PgUp/PgDn/Home/End transcript navigation with a follow mode,
  a running spinner, and graceful handling of a failed flow worker. Every
  session command, steering behavior, and safety gate is unchanged.

## [0.1.10] - 2026-11-28

### Changed

- The reverse-engineering tool is named only in its skill, where installation
  and usage are documented. The README, changelog, and skill index describe it
  generically.

## [0.1.9] - 2026-11-28

### Changed

- Documentation and embedded skill text no longer name upstream repositories;
  all required credits, licenses, and change notices live only in
  `THIRD_PARTY_NOTICES.md`.

## [0.1.8] - 2026-11-28

### Added

- **Full offensive-security library port.** All 85 skills and their 126
  companion files (references, scripts, templates), all 16 command playbooks,
  the 85-entry report corpus index and the evaluation fixtures are embedded
  and served by `skill_list`/`skill_load` and `lantern skills list|show`.
  `skill_load` now accepts nested companion paths and the runtime gives skill
  results room in the working set instead of the 700-character tool clip.
  Required credit, license, and change notice are recorded in
  `THIRD_PARTY_NOTICES.md`.
- **Engagement state and scope**: `lantern engagement init|list|show`,
  `lantern scope import` for JSON and text scope documents (fail-closed on
  ambiguous entries), persisted under the data root with an evidence folder.
- **Recon inventory**: `lantern recon NAME --manifest FILE [--live]` builds a
  deduplicated, ranked inventory, maps every asset to its attack classes, and
  writes `inventory.json` plus `arsenal.md`. Live mode performs one bounded
  HTTP GET per URL (title/server/status); no crawling or active testing.
- **Validation and reporting**: `lantern verify-findings` applies the
  seven-question gate, scope membership, evidence quality, duplicate
  fingerprints and severity discipline, and records verdicts in the
  engagement; `lantern draft` renders `report.md`; `lantern metrics` reports
  coverage and findings; `lantern chain` orders findings by severity and
  dependency.
- **Offline evaluation**: `lantern eval` runs the embedded classifier and
  gate fixtures and fails on a mismatch.
- **Credential scanning**: `lantern token-scan FILE` reports credential-shaped
  strings with redacted values.
- **Program intelligence**: `lantern intel program <handle>` reads HackerOne
  structured scope with read-only API credentials;
  `lantern intel duplicates <query>` searches the embedded corpus and skill
  descriptions for a known duplicate pattern.
- **Autopilot**: `lantern autopilot` runs an auto-classified focused hunt.
- `lantern skills list` shows 105 entries (4 core skills, 85 embedded playbooks,
  16 command playbooks).

### Changed

- Version 0.1.8; layout of `skills list` groups core, embedded and command
  playbooks.

## [0.1.7] - 2026-11-28

### Changed

- **The free-space floor is disabled by default.**
  `LANTERN_DISK_FLOOR_PERCENT` defaults to `0`. The guard still exists and can
  be enabled with any value from `1` to `50`. The data-root cap, log cap, and
  vacuum thresholds are unchanged and remain the primary storage controls.
- The provider table now includes DeepSeek, OpenAI, Anthropic, Gemini,
  OpenRouter, Groq, Mistral, xAI, Qwen/DashScope, Moonshot/Kimi, Zhipu/GLM,
  NVIDIA NIM, Shengsuanyun, vLLM, and Ollama.

### Added

- **`lantern update`**: fetching, verifying and installing a published release.
  The checksum list must carry a valid Ed25519 signature under a key embedded
  in the binary; the binary must hash to the signed entry; the staged binary
  must report the tag's version; the swap is atomic and keeps `lantern.prev`
  for rollback. A release that fails verification is refused, never replaced
  by a source build. `--check`, `--dry-run`, `--force`, `--version` and
  `--notes` are available.
- **`lantern verify`**: verifies that the running binary is byte-identical to
  the signed asset from its release without changing anything.
- **`lantern-release`** crate: `keygen`, `checksums`, `sign` and `verify`, with
  the verification logic shared by the signer and the updater so the two cannot
  drift.
- **`scripts/release.sh`**: build each architecture, sign the checksum list,
  verify it exactly as `lantern update` will, check the binary's reported
  version, tag, publish through `gh`, prune old release builds, and clear the
  Rust cache when disk space is low.
- **Built-in skills**, embedded in the binary and loaded on demand through
  `skill_list` / `skill_load` (progressive disclosure: the prompt carries an
  index, not the bodies):
  - `security-audit`: source-first audit methodology — reconnaissance, a
    coverage ledger, coverage-led hunting, candidate validation, independent
    record verification, structured findings and target-neutral reporting,
    with companion material for memory safety, AI/LLM targets, web protocols,
    client-side code, supply chain, cloud/deployment, RPC/messaging, resource
    exhaustion, data isolation, desktop/mobile/local IPC and validation.
  - `reverse-engineering`: how to use a local reverse-engineering engine for
    shipped binaries, firmware, archives, JavaScript and Electron
    applications, Android packages, and managed assemblies, and how to convert
    its evidence into Lantern findings.
  - `socratic-tutor`: structured operator training with a skill map, spaced
    review and a final assessment.
- **`offensive-testing`** skill: an authorized adversary-simulation workflow
  with a seven-question triage gate and per-class playbooks covering web
  application and client-side classes, API and modern stacks (GraphQL, gRPC,
  IDOR, shadow APIs, Next.js/Node/Spring/ASP.NET/Laravel/SharePoint), identity
  protocols, cloud/IAM/Kubernetes/CI-CD/supply chain, mobile and endpoint,
  AI/agentic systems (prompt injection, tool abuse, RAG and memory poisoning,
  model supply chain), and validation/reporting.
- **Engagement features**: `lantern hunt <class>` runs a focused flow with the
  matching playbook; `lantern triage` applies the seven-question gate to a
  candidate (also available to the agent as `triage_finding`); `lantern
  surface` ranks an attack-surface inventory and maps each entry to playbook
  classes; `lantern diff` compares two recon snapshots;
  `lantern classify` maps one asset to its classes.
- **`lantern skills`** (`list`, `show`) and **`lantern audit`**
  (`validate-findings`, `validate-ledger`) to inspect the built-in skills and
  validate the audit artifacts against the embedded report schema.
- **Layered memory** (L0 → L1 → L2 → L3): every role and tool appends raw
  observations; a consolidation pass distills them into durable atoms with
  priority and provenance, groups them into scenes, and refreshes a persona
  profile. Extraction is incremental (a per-scope cursor), semantic duplicates
  are suppressed, and retrieval combines keyword and vector ranks (Reciprocal
  Rank Fusion) with a small priority and recency adjustment. `lantern memory`
  provides `list`, `search`, `stats`, `consolidate`, and `forget`.
- **Reasoning effort**: `/effort` in `lantern chat` (also `/thinking` and
  `/variants`), `lantern model effort`, and `LANTERN_EFFORT`. One normalized
  level maps to each provider's documented control: DeepSeek `thinking` +
  `reasoning_effort`, OpenAI-compatible `reasoning_effort`, OpenRouter
  `reasoning.effort`, Qwen `enable_thinking` + `thinking_budget`,
  Moonshot/Zhipu `thinking`, and Anthropic adaptive `thinking` +
  `output_config.effort` (or a manual `budget_tokens` on 4.5-generation
  models).
- **Live model discovery.** Each configured provider is asked for its own
  model list. Results are cached for six hours under the credential that
  fetched them, and failures are cached briefly. The curated catalog, marked
  `catalog`, is used only when a provider cannot be reached. `lantern model`
  and `lantern model list` show the source; `lantern model use
  provider:model` switches and persists the choice.
- **CLI additions**: `lantern status` (readiness and usage summary),
  `lantern version` (build and platform details), `lantern state export|import`
  (flows, findings, events, and memory as one JSON document),
  and `lantern memory`.
- Chat interface: the status line shows the model and effort, the footer shows
  command and quit hints, and the `/` palette groups session controls.

### Fixed

- Embedding-provider failures fall back to keyword retrieval without
  affecting later calls for the rest of the process.
- Schema migration from v3 adds the layered-memory columns without touching a
  fresh database or failing on an already-migrated one.
