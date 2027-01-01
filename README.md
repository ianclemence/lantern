# Lantern

Lantern is a terminal security agent for authorized testing. Give it a target
and a question; it plans the work, tests the surface, records every exchange,
and proves findings with captured traffic. It also diagnoses a down site by
layer — DNS, TCP, TLS, or application — and keeps the evidence for each step.

Prompt-first runs and `chat` use a goal-driven engine: goals decompose into
intents, workers claim and execute them, and results are written back into
linked asset and exploration graphs. The fixed six-role pipeline
(orchestrator, planner, researcher, coder, pentester, and reflector) remains
available for predictable, repeatable runs. Every observation is stored in
SQLite, and every run produces a deterministic Markdown report.

> **New to Lantern?** [GETTING_STARTED.md](GETTING_STARTED.md) covers
> installation, the first run, and how to read the results.

## Why Lantern

- **Scope is enforced, not suggested.** Every tool call is checked against the
  declared scope before it runs. Active testing is a second, explicit gate.
- **Evidence, not adjectives.** A finding needs captured traffic or a concrete
  observation. Limitations are recorded as limitations, never as proof.
- **Two ways to work.** Use the autonomous goal/intent engine for open-ended
  assessments, or the fixed six-role pipeline when you need a predictable,
  repeatable sequence.
- **Everything is inspectable.** SQLite holds the flows, facts, assets, and
  captured exchanges; every run produces a deterministic Markdown report.

## Safety

**Assess only systems you are authorized to test.** Every action is limited by
the scope you declare, and targets outside that scope are refused before a
tool runs. See [Scope](#scope-hostnames-cidr-and-dns-drift).

**Lantern does not use a shell.** Tools receive structured arguments and run
through `execve` argument arrays. Lantern never invokes `sh -c` and never
constructs a command from a string.

**Active testing requires two conditions.** `sqlmap`, `hydra`, `nuclei`,
`amass`, `msfconsole`, `john`, and the Active Directory and Kubernetes tools
refuse to run unless the flow was started with `--offensive` *and* the target
is in scope. A natural-language instruction (`lantern "..."` or `lantern chat`)
can narrow that permission, but it cannot grant it.

**All actions are audited.** For every invocation, Lantern records the binary,
full argv, working directory, exit code, duration, output size, and resolved IP
in SQLite and in a JSONL trace before the next command runs.

---

## What Lantern is and is not

Lantern is a command-line application, not a service. One process runs per
invocation, a single SQLite database is the source of truth, and there is no
listener or web interface. The optional background process, `lantern daemon`,
polls that same database; it does not open a network socket of its own. See
[Concurrency, sessions, and the daemon](#concurrency-sessions-and-the-daemon).

Host-side isolation comes from an executable allowlist, a cleared environment,
a restricted `PATH`, `setrlimit` limits (CPU, address space, file size, open
files, processes, and core dumps), wall-clock timeouts, output caps, and a
per-flow working directory. Lantern does not use a VM or container runtime.
It also carries no exploit code or payload generator: anything intrusive is a
host tool that must be allowlisted, is gated behind `--offensive`, is checked
against `--scope`, and is recorded argument by argument.

Lantern runs on any modern Linux host. The reference profile used for the
published measurements is four cores, 8 GiB of RAM, and 30 GB of disk.
`lantern doctor` measures the current machine and adjusts concurrency and child
memory limits through `DeviceProfile::detect` - down to one task and 256 MB on
constrained systems, up on larger ones, without a rebuild. Setting
`LANTERN_CONCURRENCY` or `LANTERN_CHILD_MEM_MB` overrides the derived value.

## Quick start

```sh
make && make test                 # release build and full test suite; no API spend
./target/release/lantern setup    # provider, model, key, and host tools
lantern doctor                    # confirm the configuration

lantern "Check TLS and headers on example.com"      # autonomous, prompt-first
lantern run --dry-run --target example.com --scope example.com   # scripted pipeline
lantern run --target example.com --scope example.com
lantern chat                                        # autonomous conversational UI
```

Requires Rust 1.85+ and OpenSSL development headers (`libssl-dev` on
Debian/Ubuntu). TLS uses the system OpenSSL through `native-tls`, so the build
does not require `cmake`, `ring`, or a bundled `libclang`.

## Setup

`lantern setup` installs and configures everything Lantern needs. On a fresh
machine it asks for the three choices that require operator input and
provisions what is missing. On a configured machine it reports the current
state and changes nothing, so it is safe to run again. Only `setup` installs
packages; `run`, `chat`, and prompt-first runs use tools that are already
available on the restricted `PATH`.

**Model configuration comes first** because it requires one API call, while
tool provisioning can take minutes. Setup lists the providers (see
[Providers](#providers)), fetches the endpoint's live model list, reads the key
with terminal echo disabled, and makes one short completion request to verify
it before storing it. With no terminal attached (for example, in a script or
CI job), setup uses whatever the environment provides, checks it once, and
stores it. If the environment is incomplete, setup writes nothing and reports
which environment variable is missing.

| file | contents |
|---|---|
| `~/.config/lantern/credentials` | the key, mode `0600` - never in the database, logs, traces or reports |
| `~/.config/lantern/config.json` | provider, model, endpoint - no secret |

**Host tools are provisioned in order.** Every provisioning command runs
through the same audited executor (argument arrays, no shell, resource limits,
timeouts, and one audit row per command). If a step cannot continue because
`sudo` or `apt` is unavailable, the machine is offline, or the architecture is
unsupported, setup prints a warning and moves on:

1. **Distribution packages**: `nmap`, `sqlmap`, `nikto`, `hydra`, `tcpdump`,
   `bubblewrap`, `gobuster`, and `amass` through `apt-get`. Only missing
   packages are installed, and only when passwordless `sudo` is available.
2. **John the Ripper (jumbo)**, built from source, which provides 328 formats
   instead of the smaller set in the distribution package.
3. **Nuclei**, using the release binary for the host architecture and a
   sparse clone of the CVE template set (4,348 files, 33 MB).
4. **testssl.sh**, installed from a shallow clone because it has no compiled
   release.
5. **Metasploit Framework**, from its signed repository package (about
   754 MB).
6. **Impacket tools and kube-hunter** (`GetUserSPNs.py`, `GetNPUsers.py`,
   `crackmapexec`, `bloodhound-python`, and `kube-hunter`) through
   `pip3 install --user`. None of these has an exact-named distribution
   package.

Distribution packages remain in the package manager's directories. Source
builds and downloaded tools go to `~/.local/share/lantern-tools/`, which is
outside the capped data root, and pip's `--user` scripts go to
`~/.local/bin`, which is on the restricted `PATH`. The final step links the
`lantern` binary into `~/.local/bin`. The link is a symlink, so a rebuild does
not leave a stale copy behind. If `~/.local/bin` is not on `PATH`, setup
prints the export line instead of modifying your shell startup files.

### Every command

```sh
lantern setup                                    # provider, model, key, and host tools
lantern doctor                                   # host, budget, integrations, and tools
lantern run --target T --scope S                 # full pipeline, read-only
lantern run --target T --scope S --offensive     # active testing enabled
lantern run --target T --scope S --dry-run       # same pipeline, no model calls
lantern run --target T --scope S --roles researcher,pentester
lantern run --target T --scope S --interactive   # a role may ask a question
lantern run --target T --scope S --autonomous --workers 2 --rounds 4
lantern "assess T and check TLS and headers"      # autonomous; target inferred
lantern "assess T" --pipeline                     # fixed six-role pipeline
lantern "assess T against the OWASP Top 10"       # long instructions are supported
lantern chat                                     # full-screen terminal UI; sessions persist
lantern chat -c                                  # resume the most recent session
lantern chat --session ses_...                   # resume a specific session
lantern session list|new|show|rename|delete|export
lantern flows                                    # id, status, target, created, and scope
lantern graph <flow-id>                          # goals, assets, and exploration nodes
lantern evidence <flow-id> [--id N]              # captured request/response evidence
lantern reports [--open]                         # published reports, newest first
lantern report <flow-id> [--out report.md]       # Markdown from the database
lantern delete <flow-id> --yes                   # remove one flow and all its files
lantern tools                                    # list every tool and its gate
lantern gc                                       # retention: compress, prune, vacuum
lantern queue add --target T --scope S [--offensive] [--dry-run]
lantern queue list [--status pending|running|done|failed]
lantern queue remove <id>                        # a running job must finish first
lantern daemon [--interval SECS]                 # run queued jobs unattended
lantern status                                   # readiness, budget, activity, and memory
lantern version                                  # build, provider, and storage detail
lantern model                                    # active model, presets, and effort
lantern model list [provider] [--refresh]        # models each provider serves
lantern model use provider:model                 # switch and persist
lantern model effort high                        # off through max, or default
lantern memory list|search|stats|consolidate|forget
lantern skills list|show <name> [--file F]       # built-in methodologies
lantern hunt sqli --target T --scope S           # focused hunt (add --offensive)
lantern classify "https://T/api/v1/orders?id=42" # applicable test classes
lantern surface --file surface.json              # rank an attack surface
lantern diff --old a.json --new b.json           # recon regression
lantern triage --file candidate.json             # seven-question gate
lantern scope import --file scope.json --name eng
lantern engagement init eng --scope "example.com"
lantern recon eng --manifest surface.json [--live]
lantern verify-findings --file findings.json --engagement eng
lantern draft eng                                # report.md from the engagement
lantern metrics eng                              # coverage and finding metrics
lantern token-scan FILE                          # redacted credential scan
lantern chain --file findings.json               # severity and dependency order
lantern intel program HANDLE                     # HackerOne structured scope
lantern intel duplicates "graphql introspection" # embedded duplicate corpus
lantern eval                                     # offline evaluation fixtures
lantern autopilot --target T --scope S           # auto-classified hunt
lantern audit validate-findings <file>           # report-schema contract
lantern audit validate-ledger <file>             # coverage-ledger invariants
lantern state export [--out FILE]                # flows, findings, events, and memory
lantern state import FILE --yes                  # merge into this data root
lantern workspace init|path|status               # persistent targets, evidence index, workers
lantern workspace target set|show|list           # durable per-target memory JSON
lantern workspace evidence add|list              # copy + SHA-256 index every artifact
lantern workspace worker start|stop|list|prune   # 5-worker cap + one worker per target
lantern verify                                   # compare binary with signed release
lantern update [--check|--dry-run|--force|--notes]
```

### Install, update and release

```sh
make install          # /usr/local/bin/lantern: installs the signed dist asset when present
                      # (a local build is a fallback and will not match the signed release)
make install-user     # ~/.local/bin/lantern, no root
lantern update        # verified in-place update; keeps lantern.prev for rollback
lantern verify        # verify that the running binary matches its signed release
lantern update --notes
```

A release is created from a clean, pushed commit with `scripts/release.sh X.Y.Z
--publish`. The script builds each architecture, signs the checksum list with
the release key (`~/.config/lantern-release/release.key`), verifies the result
using the same logic as `lantern update`, creates the tag, publishes through
`gh`, prunes old `dist/` builds, and clears the Rust cache only when disk space
is low. The signing key is the trust root for updates; back it up. Without it,
no update that existing installations accept can be published.

## Architecture

```
lantern-cli     CLI: setup, doctor, run, chat, sessions, reports, tools, queue, and daemon
lantern-agent   autonomous goal/intent engine, roles, prompts, reports
lantern-tools   native tools, sandboxed host exec, bounded network fetches, the tool registry
lantern-llm     chat clients (OpenAI-compatible, Anthropic), embeddings, context window
lantern-core    config, host profiling, graph/evidence storage, budget, scope, retention
```

The pipeline uses deterministic steps wherever possible. Findings are
extracted and validated rather than accepted verbatim, reports are rendered
directly from SQLite without a model call, and `--dry-run` runs the full
pipeline against a scripted provider, which makes the loop testable without
incurring API costs.

The full manual — getting started, core concepts, every kill-chain stage, the
TUI, fleet operations, and the architecture — lives in
[`docs/README.md`](docs/README.md). Ready-to-use engagement prompts are in
[`docs/COOKBOOK.md`](docs/COOKBOOK.md). `scripts/bench.sh` reproduces the
measurements.

## Autonomous assessment

Prompt-first runs (`lantern "..."`) and `lantern chat` use the autonomous
engine by default. `lantern run` uses the fixed pipeline unless
`--autonomous` is passed; `--pipeline` forces the fixed pipeline for a
prompt-first run.

The loop is closed:

1. **Goals.** A goals pass turns the instruction and target into a small set
   of independently verifiable goals and records any explicit allow or deny
   constraints.
2. **Intents.** A planner reads the graphs and adds concrete intents. An
   intent is one testable action a worker can finish in a few model turns.
3. **Workers.** Up to `--workers` intents run concurrently. Each worker calls
   the normal tool registry, so scope, the `--offensive` gate, timeouts,
   output caps, and audit logging apply exactly as they do in a fixed run.
4. **Write-back.** Workers record observed facts, assets, findings, and
   captured exchanges. Those writes become the planner's next context.
5. **Proof.** A goal is marked proven only by evidence: a finding with bound
   live captured traffic whose host matches the finding asset, or an observed
   `tool_output` fact backed by a live exchange. A finding without evidence
   stays visible in the report but cannot close a goal.

The two graphs are stored in SQLite alongside the existing flow tables:

- The **asset graph** records hosts, URLs, IP addresses, endpoints, services,
  and technologies.
- The **exploration graph** records goals, intents, facts, findings, and proof
  edges. Assets and graph nodes are linked through anchors.

Every HTTP exchange captured by an in-process tool stores the method, URL,
request headers and body, response status, response headers and body, byte
counts, and SHA-256 hashes. `lantern evidence <flow-id>` lists them;
`lantern evidence <flow-id> --id N` prints one in full. `lantern graph
<flow-id>` prints the goals, assets, and exploration nodes.

Autonomous runs are bounded by `--rounds`, `--intent-turns`, and
`--workers`. `--noise-ms` sets the minimum spacing between tool calls to one
host. The engine also frames every tool result with a per-run nonce and
instructs workers to treat target text as data, never as instructions.

`lantern "..."` and `chat` accept the same provider matrix as `lantern run`,
so the autonomous engine has no provider-specific logic.

## Roles and delegation

Six roles run in a fixed order on every flow: `orchestrator → planner →
researcher → coder → pentester → reflector`. Each role is a bounded
tool-calling loop against the configured model. No role can add, remove, or
reorder another role, which makes the cost and shape of a run predictable
before it starts. `--dry-run` prints the token and tool-call estimate.

Within that pipeline, the researcher, coder, and pentester roles can call
`delegate_task` to start one bounded sub-task and receive a condensed result.
This is intentionally narrower than a general-purpose sub-agent system:

- A sub-task can use only tools that are already available to the calling
  role. It cannot reach a tool the parent could not use.
- It inherits the parent's scope and `--offensive` permission through
  `Registry::execute`, the same enforcement point used by every tool call.
- It cannot delegate further. This is enforced in two ways: the sub-task's
  model is not given a `delegate_task` schema, and the handler rejects a call
  by that name.
- Each call is limited to 5 steps, with a total of 10 steps across all
  `delegate_task` calls a role makes during its turn.
- It is fully audited. Its start and finish events are recorded like any other
  tool call, and its nested tool calls pass through `Registry::execute`.
- In `chat`, it appears as a nested block: `↳ researcher delegates: "..."`,
  with its tool calls indented by one level, and the block closes with
  `↳ ✓ sub-task done · N step(s)`.

Delegation is intentionally limited. A role may delegate one sub-question; it
cannot restructure the pipeline or give a sub-task access it did not already
have. `Registry::defs_for` restricts every role and sub-task to a fixed,
auditable tool list (shown below), rather than allowing the model to choose
from the full registry.

| Role | Does | Tools |
|---|---|---|
| orchestrator | turns the objective into a short written plan | - |
| planner | reorders the plan by risk and effort | - |
| researcher | passive recon: DNS, TLS, headers, WHOIS, ports, subdomains, WAF/CDN, routes, parameters, JavaScript, source maps, leaked secrets, API schemas, cloud/container exposure, web search | `dns_lookup`, `subdomain_enum`, `tls_inspect`, `http_probe`, `http_request`, `web_crawl`, `js_analyze`, `waf_fingerprint`, `secret_scan`, `api_schema_scan`, `graphql_introspect`, `cloud_bucket_check`, `container_expose_check`, `whois`, `port_scan`, `web_search`, `memory_search`, `memory_store`, `ask_operator`, `plan_patch`, `delegate_task`, `skill_list`, `skill_load`, `triage_finding` |
| coder | reproducible check steps and remediation advice | `memory_search`, `memory_store`, `ask_operator`, `plan_patch`, `code_run`, `secret_scan`, `delegate_task`, `skill_list`, `skill_load`, `triage_finding` |
| pentester | active verification inside scope | `port_scan`, `dir_bruteforce`, `http_request`, `host_nmap`, `host_nikto`, `host_tcpdump`, `host_testssl`, `host_gobuster`, `host_sqlmap`\*, `host_hydra`\*, `host_nuclei`\*, `host_msfconsole`\*, `host_john`\*, `host_amass`\*, `host_getuserspns`\*, `host_getnpusers`\*, `host_crackmapexec`\*, `host_bloodhound`\*, `host_kubehunter`\*, `cloud_bucket_check`, `container_expose_check`, `memory_search`, `memory_store`, `ask_operator`, `plan_patch`, `delegate_task`, `skill_load`, `triage_finding` |
| reflector | judges evidence quality and confidence of every finding | `memory_search`, `ask_operator`, `plan_patch` |

\* requires `--offensive`.

Every tool call passes through `Registry::execute`, which applies the scope
check and the `--offensive` gate before the tool body runs. A role's model
request carries only the schemas for the tools in its column above, not the
full registry, so the `YOUR TOOLS:` list in the system prompt reflects an
enforced boundary.

Prompt-first runs and `chat` add a natural-language layer without changing
that structure. The prompt can select the roles named by its vocabulary unless
`--roles` is set, and it can earn a role up to four extra steps within its own
budget. It can also shape how a role is instructed to think: an
`EngagementProfile` (web application, API, internal/Active Directory, cloud,
or network) adds a short addendum that names the appropriate taxonomy and the
checks this toolset cannot perform. A prompt never grants a role access to a
tool it did not already have.

## Tools

**In-process tools.** These run as native Rust code without a child process,
so host-tool sandboxing does not apply: `port_scan`, `dns_lookup`,
`subdomain_enum` (passive certificate-transparency lookup through crt.sh),
`http_probe`, `http_request` (one scoped request with custom method, headers, cookies, and body; state-changing methods require `--offensive`), `web_crawl` (bounded same-scope route/parameter/script/form mapping), `js_analyze` (bundle/source-map endpoint and secret extraction), `tls_inspect`, `waf_fingerprint` (matches CDN and WAF
signatures in one ordinary response; use it before treating a zero-finding
`sqlmap` or `nuclei` result as a clean application, because a silent WAF
block can look the same), `secret_scan` (finds credential-shaped strings in
text another tool has already captured), `api_schema_scan` (parses an
OpenAPI or Swagger document and flags endpoints with no declared
authentication), `graphql_introspect` (reports whether introspection is
enabled and, if so, the actual type, query, and mutation surface),
`cloud_bucket_check` (checks without credentials whether an S3, Azure Blob,
or GCS bucket allows anonymous listing), `container_expose_check` (detects an
unauthenticated Docker daemon API or Kubelet anonymous authentication),
`whois`, `dir_bruteforce` (built-in 2,419-entry wordlist), `web_search`
(DuckDuckGo by default; `mode: vulnerability` ranks matching NVD CVEs first),
`memory_search`, `memory_store`, `ask_operator` (`--interactive` only),
`plan_patch`, `delegate_task`, `skill_list`, `skill_load`, and
`triage_finding`, `tool_install` (`--interactive` only), `cors_probe`, `crlf_probe` and `xxe_probe` (the T2 catalogue items CORStest, crlf-injector and XXEinjector: CORS-misconfig, CRLF/response-splitting and XML external-entity checks; `crlf_probe` and `xxe_probe` require `--offensive`). See [Roles and delegation](#roles-and-delegation).

**Arsenal catalogue.** `arsenal_lookup` searches the full ported
1000-blackhat-tools catalogue embedded in the binary (912 tools, every
category): by name/URL substring, by category, or by tier (T0 already
covered, T1 host adapter, T2 native, T3 skill/operator-run, T4 arsenal).
Each hit returns the GitHub link and the Lantern route/tool for that entry,
so the agent picks a registered tool or skill deliberately instead of
guessing. `arsenal_lookup` also reports whether each catalogue tool's binary exists on this host.

**Catalogue runner (`catalogue_run`).** For catalogue tools that have a
verified CLI spec (`crates/lantern-tools/assets/arsenal_runners.json`) but no
hand-written adapter, `catalogue_run` executes them through the same gates as
any host tool - operator allowlist, scope, `--offensive`, sandbox, audit.
argv is built strictly from the spec (fixed template + one validated
`{target}`), never from model-supplied flags. Specs exist only where the
upstream CLI is documented (verified link per entry); the rest stay
"unverified - operator-run" and `catalogue_run` refuses them by name.

**Gated in-run installs (`tool_install`, `--interactive` only).** When the
agent needs an allowlisted host tool whose binary is missing, it can call
`tool_install` with `action: "propose"` (the default) to get a proposal id
and the exact plan - nothing is installed. A second call with
`action: "install"` and that proposal id asks the operator for an explicit
yes (the `ask_operator` channel; scriptable with `LANTERN_OPERATOR_ANSWER`),
then runs only that binary's provisioning step (apt, pip, or a bounded
GitHub-release download), verifies the binary resolves on the restricted
PATH, and makes the host tool usable for the rest of the flow. The binary
must already be on `LANTERN_ALLOWLIST` - the model can never enable a tool;
the closed enum of installable binaries lives in
`crates/lantern-tools/src/tools/install.rs`.

**One sandboxed child process.** `code_run` executes a single Python script
(standard library only) behind `bwrap`, with an empty network namespace and a
read-only filesystem except for the flow's own directory. It can compute, but
it cannot reach a target.

**Allowlisted host binaries.** These are provisioned by `lantern setup`:

| Binary | What it does | Gate |
|---|---|---|
| `nmap` | connect scan, ports and services | scope |
| `nikto` | web-server misconfiguration scan | scope |
| `tcpdump` | capture N packets to a pcap artifact | scope |
| `testssl.sh` | deep TLS/cipher inspection (downgrade, Heartbleed-class checks) | scope |
| `gobuster` | faster, multi-threaded directory/file discovery | scope |
| `sqlmap` | SQL-injection testing against a URL | `--offensive` + scope |
| `hydra` | password spraying against one service | `--offensive` + scope |
| `nuclei` | CVE template scan, JSONL findings | `--offensive` + scope |
| `amass` | active subdomain enumeration (active DNS, optional `-brute`) | `--offensive` + scope |
| `msfconsole` | one module (`use`/`set`/`run`\|`check`), one argv element | `--offensive` + scope |
| `john` | offline cracking: wordlist, optional rules, then `--show` | `--offensive` |
| `GetUserSPNs.py` | Kerberoasting - dumps crackable TGS hashes (Impacket) | `--offensive` + scope |
| `GetNPUsers.py` | AS-REP Roasting - dumps crackable hashes (Impacket) | `--offensive` + scope |
| `crackmapexec` | SMB/WinRM/LDAP enumeration and credential validation, read-only modules only | `--offensive` + scope |
| `bloodhound-python` | AD relationship collection for BloodHound | `--offensive` + scope |
| `kube-hunter` | active Kubernetes attack-vector probing | `--offensive` + scope |
| `subfinder` | passive subdomain enumeration via public sources | scope (opt-in profile) |
| `sslscan` | TLS/SSL configuration scan | scope (opt-in profile) |
| `wafw00f` | WAF fingerprinting of a URL | scope (opt-in profile) |
| `dnsrecon` | DNS enumeration incl. zone-transfer attempt | `--offensive` + scope (opt-in profile) |
| `wfuzz` | wordlist-based web fuzzing (`FUZZ` keyword) | `--offensive` + scope (opt-in profile) |
| `dirsearch` | web path discovery | scope (opt-in profile) |
| `wig` | WebApp/CMS fingerprinting | scope (opt-in profile) |
| `yara` | offline YARA scan of a local artifact | local files only (opt-in profile) |
| `parameth` | GET/POST parameter discovery | scope (opt-in profile) |
| `gitleaks` | offline secret scan of a local dir/git repo (redacted) | local paths only (opt-in profile) |
| `commix` | command-injection testing, batch mode (no shell options) | `--offensive` + scope (opt-in profile) |
| `jadx` | offline APK/DEX decompilation into the workdir | local files only (opt-in profile) |
| `bulk_extractor` | offline extraction from a local disk image | local files only (opt-in profile) |
| `vol` | offline Volatility 3 memory analysis (`-f image plugin`) | local files only (opt-in profile) |
| `photon` | OSINT web crawling of a URL | scope (opt-in profile) |
| `GitHack.py` | exposed `.git` download and source rebuild | scope (opt-in profile) |
| `waybackpack` | list Wayback Machine snapshots of a URL | scope (opt-in profile) |
| `trufflehog` | offline secret scan of a local dir/repo (JSON, verification off) | local paths only (opt-in profile) |
| `knockpy` | subdomain enumeration (passive recon, optional bruteforce) | `--offensive` + scope (opt-in profile) |
| `git-dumper.sh` | download an exposed `.git` into a workdir folder | scope (opt-in profile) |
| `ssh-audit` | SSH server algorithm/configuration audit (JSON) | scope (opt-in profile) |
| `dnstwist` | domain-permutation lookalike lookup | scope (opt-in profile) |
| `smbmap` | SMB share/permission/signing enumeration (read-only) | scope (opt-in profile) |
| `crowbar` | credential brute-force: rdp, sshkey, vnckey | `--offensive` + scope (opt-in profile) |
| `tplmap` | SSTI detection (no shell/upload/eval) | `--offensive` + scope (opt-in profile) |
| `patator` | login brute-force (closed module set) | `--offensive` + scope (opt-in profile) |
| `droopescan` | CMS scan (drupal/wordpress/silverstripe/joomla/moodle), JSON | scope (opt-in profile) |
| `drupwn` | Drupal enumeration (enum mode only) | scope (opt-in profile) |
| `habu` | web checks (http.headers/tech/options, vhosts, whois.domain) | scope (opt-in profile) |
| `checksec` | offline ELF hardening check (RELRO/canary/NX/PIE, JSON) | local files only (opt-in profile) |
| `dvcs-ripper` | download an exposed `.git/.svn/.hg/.bzr` and rebuild | scope (opt-in profile) |
| `svn-extractor` | extract hidden `.svn` files from a URL | scope (opt-in profile) |

These are **opt-in profile tools**: they are adapters in Lantern but
are not in the default allowlist. Add the binary name to `LANTERN_ALLOWLIST`
(and run `lantern setup`, which then provisions the apt ones) to enable them;
`lantern doctor` reports them like every other allowlisted binary. The 912-entry
catalogue carries honest per-tool statuses (implemented / covered /
operator-run / dead upstream), surfaced through `arsenal_lookup`;
the Tier-4 arsenal tools, which Lantern carries as the operator-run
`arsenal-t4-operator-run` skill (methodology + output ingestion; the agent
itself never executes credential-harvesting, phishing, DoS, or payload
tooling).

Each adapter constructs its own argument array. The model never supplies raw
flags, so it cannot inject options such as `-oN /etc/passwd`. Other
safeguards are specific to individual tools:

- `msfconsole` assembles its session string from a validated module path and
  character-filtered option values, so an option cannot chain a second
  console command.
- `nuclei` runs with `-no-interactsh`, so no callback is sent to a third
  party.
- `crackmapexec` uses a closed allowlist of read-only modules for
  `enum_flag`; execution methods (`-x`, `-X`, and `--exec-method`) are never
  accepted.
- `tcpdump` is the only binary with `cap_net_raw,cap_net_admin`; the
  `lantern` binary itself remains unprivileged.
- `testssl.sh` has no compiled binary. The kernel runs it through `execve`
  using its shebang, the same mechanism used for `python3 script.py` in
  `code_run`, with no shell interpolation.

## Scope: hostnames, CIDR, and DNS drift

A target can be a hostname, an IP address, or a CIDR range. The scope check
handles each form according to its meaning:

- **A CIDR target is checked as the whole range it names**, not just its
  base address. A scope of `10.0.0.0/24` rejects a target of `10.0.0.0/8`
  even though `10.0.0.0` itself sits inside the declared range - the
  target's own prefix must be at least as narrow as the scope entry's.
- **A hostname is resolved immediately before the command runs**, and the
  resolved address is written to the audit row (`resolved_ips`, visible in
  `lantern report`) regardless of outcome. When `--scope` itself names IP
  ranges, a hostname resolving outside every one of them is refused instead
  of silently scanned, catching DNS drift or rebinding between scope
  declaration and execution. A scope defined purely by hostname skips this
  extra check; there is nothing to compare the resolved address against.
- This narrows the gap between Lantern's check and a host tool's own
  connection, but it cannot close it completely: `nmap`, `nikto`, and
  `sqlmap` resolve DNS internally, and pinning a third-party binary to one
  address would break virtual-host tools that need the hostname intact for
  `Host` and SNI. For the strictest check, include the resolved IP addresses
  in `--scope` alongside the hostname.

## Concurrency, sessions, and the daemon

Multiple `lantern run`, `lantern "..."`, or `lantern chat` processes can use
the same data root at once. SQLite runs in WAL mode, which supports this
pattern, and a scheduled job and an operator process, or two operators on a
shared machine, are expected cases rather than exceptions.

- **Flow and task IDs are collision-safe across processes.** Each ID combines
  a millisecond timestamp, the operating system process ID, and a
  per-process counter. Two processes that start in the same millisecond
  cannot produce the same flow ID.
- **The disk budget is approximate across processes.** Each process tracks
  its own view of how much of `LANTERN_DATA_CAP_MB` is in use, seeded at
  startup. This is a soft space limit, not a security boundary. The hard
  limits (`RLIMIT_AS` per child, bounded HTTP reads, and the disk floor
  enforced by `lantern setup`) already apply per process. `lantern gc`
  reconciles the count with the filesystem.
- **No single-instance lock is required.** Each flow is independent and is
  checked and budgeted on its own; the database is the only shared state.

**Scheduled assessment** follows the same model. `lantern queue add` and a
long-running `lantern daemon` coordinate only through the shared SQLite
database. `Db::claim_next_queued` performs a locked `SELECT` followed by an
`UPDATE`, so two daemons using the same data root cannot claim the same job.
Jobs run one at a time through the same `run::run` path used by
`lantern run`. The daemon is a polling loop, not a server: it opens no
listening socket, and SIGINT or SIGTERM allows the current job to finish
before it exits.

### Sessions: create, switch, read, update, delete

A chat session is a persisted conversation, not only a set of live settings.
Its title, working configuration (`target`, `scope`, `roles`, `offensive`,
`dry-run`, and `steps`), and visible transcript are stored in SQLite, so the
session can be left and resumed later. Flows remain separate records. Each
flow started from chat records the session ID in its options, and deleting a
flow does not delete the conversation that produced it.

| Operation | Command | Effect |
|---|---|---|
| **Create** | `/new [title]` | Starts a new session immediately. The previous session remains in history with its transcript. |
| **Read or switch** | `/sessions` (aliases `/resume` and `/continue`) | Opens a picker of sessions, newest first. Use ↑ and ↓ to choose, Enter to switch, `n` for a new session, `d` twice to delete, and Esc to close. |
| **Update** | `/target`, `/scope`, `/roles`, `/offensive`, `/dry-run`, `/steps`, `/rename <title>` | Changes the current session. Settings and transcript are saved. |
| **Delete** | `/delete-session [id]` or `d` in the picker | Permanently removes the conversation transcript. Deleting the current session creates a new one. |
| **Flow history** | `/flows` | Lists runs with ID, status, and target. `/delete <flow-id> yes` removes one flow and its artifacts. |

Outside chat:

```sh
lantern session list [--limit N]
lantern session new --title "Q3 example assessment"
lantern session show ses_...
lantern session rename ses_... "new title"
lantern session delete ses_... --yes
lantern session export ses_... --out session.md
lantern chat --session ses_...      # resume one
lantern chat -c                     # resume the most recent
```

### Live transcript

While a flow is running, the transcript shows what the agent is doing as it
happens:

- Model text from each step is appended to the current block, with a caret
  while the block is still being written. Assistant prose renders as markdown:
  headings, emphasis, inline code, links, quotes, rules, bullet/ordered/task
  lists, and fenced code with its own band. Malformed markdown is shown as
  data, never interpreted as styling that could break the layout.
- Each tool call appears with its primary argument, such as `http_probe
  http://127.0.0.1:8765/`. When the call returns, the running line is replaced
  by its result, duration, and a short summary (`✓ tool · 65ms · 200 OK`).
- Delegated sub-tasks are nested under the parent task.
- Autonomous runs also show goal decomposition, new intents, worker claims,
  recorded facts, findings, and goal proofs as they occur.
- The activity bar shows the active role or worker, current action, live step,
  tool, and token counts, elapsed time, and a moving progress indicator.

The sidebar repeats this information under `RUNNING` and `ACTIVITY`, which is
useful when the transcript is scrolled back. The composer grows with the
prompt: wrapped lines and explicit newlines expand it up to eight visual lines,
then it scrolls internally. Enter sends, Shift+Enter or Ctrl+J inserts a
newline, and a pasted multi-line prompt keeps its line structure.

`/auto on` and `/auto off` switch the chat session between the autonomous
engine and the fixed pipeline. Reports are written separately to
`reports/<target>/<timestamp>_<flow>.md` in a source checkout (gitignored),
or `~/lantern-reports/...` for an installed build. `lantern reports` lists
them, and `lantern reports --open` opens the folder.

## Detectability and the agent's own attack surface

**Target-side detection** is partial by design for reconnaissance traffic.
`http_probe`, `waf_fingerprint`, `dir_bruteforce`, and `web_search` send
`User-Agent: lantern/<version>` by default, which identifies the tool and can
help a defender's security operations center attribute the traffic. Set
`LANTERN_USER_AGENT` when concealment is part of the test. This change does
not alter the signatures of `nikto`, the scan timing of `nmap`, or
`sqlmap`'s `--random-agent` behavior.

**Traces on the Lantern host are extensive by design**, because they are the
basis of the audit record. Every command records the binary, full argv, exit
code, and resolved IP in `lantern.db`, and a JSONL trace file holds the same
events. Anyone with read access to the host can reconstruct the engagement.
Traces on the target come from the allowlisted tools themselves and are the
same as running `nmap`, `nikto`, or `sqlmap` manually.

**If a target is hostile or compromised and tries to exhaust the agent**,
every in-process network fetch (`http_probe`, `waf_fingerprint`,
`dir_bruteforce`, `subdomain_enum`, `web_search`, `api_schema_scan`,
`graphql_introspect`, `cloud_bucket_check`, and `container_expose_check`) is
bounded at the read in `lantern_tools::fetch`, rather than truncated after the
response has been buffered. This code does not run under the `RLIMIT_AS` that
protects a sandboxed host-tool child, so the read limit prevents a target from
forcing unbounded memory growth with a very large or indefinitely streamed
response. Model-provider responses use the same bound, with a larger cap, in
`lantern_llm::fetch`.

## Environment variables

Most values have defaults. Hosted providers require a generation key, while
local and self-hosted providers can run without one. The precedence order is
**environment > configuration files in `~/.config/lantern` > preset
defaults**.

| Variable | Default | Purpose |
|---|---|---|
| `LANTERN_LLM_PROVIDER` | `deepseek` | provider preset; see [Providers](#providers) |
| `LANTERN_LLM_API_KEY` | none | generation key; each preset also names its own variable |
| `LANTERN_LLM_BASE_URL` / `LANTERN_LLM_MODEL` | preset value | endpoint and model overrides |
| `LANTERN_CONFIG_DIR` | `~/.config/lantern` | location of `config.json` and `credentials` |
| `LANTERN_EFFORT` | preset value | reasoning effort (`off` through `max`, or `default`) |
| `LANTERN_LLM_TIMEOUT_SECS` / `LANTERN_LLM_MAX_TOKENS` | `90` / `2000` | per-request timeout and reply limit |
| `OLLAMA_URL` / `OLLAMA_EMBED_MODEL` | `http://127.0.0.1:11434` / `nomic-embed-text` | local embeddings |
| `LANTERN_EMBED` | `1` | set to `0` for keyword-only memory search |
| `LANTERN_DATA_ROOT` | `~/.local/share/lantern` | state root for the database, logs, traces, and artifacts |
| `LANTERN_REPORTS_DIR` | `./reports` in a checkout, else `~/lantern-reports` | published report folder |
| `LANTERN_DATA_CAP_MB` / `LANTERN_LOG_CAP_MB` | `1280` / `200` | maximum size of the data root and log directory |
| `LANTERN_DISK_FLOOR_PERCENT` | `0` | minimum free space `lantern setup` requires (`0` disables the floor) |
| `LANTERN_CONCURRENCY` | host-derived (`3` on the reference host) | number of parallel tasks |
| `LANTERN_TASK_TIMEOUT_SECS` | `120` | wall-clock limit per task |
| `LANTERN_MAX_OUTPUT_BYTES` | `2097152` | captured output limit per command |
| `LANTERN_CHILD_MEM_MB` / `LANTERN_CHILD_CPU_SECS` | host-derived (`512`) / `60` | resource limits for child processes |
| `LANTERN_PATH` | `/usr/local/bin:/usr/bin:/bin` plus tool directories | restricted `PATH` for child processes |
| `LANTERN_ALLOWLIST` | `nmap,sqlmap,nikto,hydra,tcpdump,nuclei,msfconsole,john,bwrap,testssl.sh,gobuster,amass,GetUserSPNs.py,GetNPUsers.py,crackmapexec,bloodhound-python,kube-hunter` | host binaries that Lantern may execute |
| `LANTERN_TOOLS_DIR` | `~/.local/share/lantern-tools` | where `setup` provisions tools |
| `LANTERN_NUCLEI_TEMPLATES` | `<tools-dir>/share/nuclei-templates` | template set for `host_nuclei` |
| `LANTERN_OPERATOR_ANSWER` | none | reply from `ask_operator` when no terminal is available |
| `LANTERN_OFFENSIVE` | `0` | equivalent to `--offensive` |
| `LANTERN_OFFLINE` | `0` | disables all external calls |
| `LANTERN_USER_AGENT` | `lantern/<version>` | target-facing `User-Agent`; see [Detectability](#detectability-and-the-agents-own-attack-surface) |
| `LANTERN_TOKEN_BUDGET` | `6000` | context budget per role |
| `LANTERN_PRICE_INPUT_PER_MTOK` / `_OUTPUT_PER_MTOK` | none | input and output token prices in USD per million tokens; enables cost reporting |
| `LANTERN_ARTIFACT_DAYS` / `_TRACE_DAYS` / `_LOG_DAYS` | `7` / `14` / `30` | retention |
| `LANTERN_VACUUM_FREE_PERCENT` | `25` | free-space threshold for a full `VACUUM` |

### Providers

Lantern uses each provider's own model list by default. The curated table
below is an offline fallback and the source of a sensible default.
`lantern model list` asks every configured provider what it serves, caches
the answer for six hours under the credential that fetched it, and marks each
list as `live` or `catalog`. The setup wizard uses the same discovery.

| id | endpoint | key variable | default model |
|---|---|---|---|
| `deepseek` | `https://api.deepseek.com` | `DEEPSEEK_API_KEY` | `deepseek-flash` |
| `openai` | `https://api.openai.com/v1` | `OPENAI_API_KEY` | `gpt-4o-mini` |
| `anthropic` | `https://api.anthropic.com` | `ANTHROPIC_API_KEY` | `claude-sonnet-4-5` |
| `gemini` | `https://generativelanguage.googleapis.com/v1beta/openai` | `GEMINI_API_KEY` | `gemini-2.5-flash` |
| `openrouter` | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` | `deepseek/deepseek-chat` |
| `groq` | `https://api.groq.com/openai/v1` | `GROQ_API_KEY` | `llama-3.3-70b-versatile` |
| `mistral` | `https://api.mistral.ai/v1` | `MISTRAL_API_KEY` | `mistral-small-latest` |
| `xai` | `https://api.x.ai/v1` | `XAI_API_KEY` | `grok-4` |
| `qwen` | `https://dashscope.aliyuncs.com/compatible-mode/v1` | `DASHSCOPE_API_KEY` | `qwen3.8-max` |
| `moonshot` | `https://api.moonshot.cn/v1` | `MOONSHOT_API_KEY` | `kimi-k3` |
| `zhipu` | `https://open.bigmodel.cn/api/paas/v4` | `ZHIPU_API_KEY` | `glm-5.3` |
| `nvidia` | `https://integrate.api.nvidia.com/v1` | `NVIDIA_API_KEY` | `deepseek-ai/deepseek-v4-flash` |
| `shengsuanyun` | `https://router.shengsuanyun.com/api/v1` | `SHENGSUANYUN_API_KEY` | first available model |
| `vllm` | operator-provided URL | none (self-hosted) | operator-selected |
| `ollama` | `http://127.0.0.1:11434/v1` | none (local) | first available model |
| `custom` | operator-provided URL | `LANTERN_LLM_API_KEY` (optional) | operator-selected |

A single chat client supports all providers. The preset determines the wire
format: `anthropic` uses the Messages API, and the other presets use chat
completions. A key saved for one provider is never sent to another. Change
the provider or model with `lantern model use`, or override it for one run
with `LANTERN_LLM_MODEL`.

### Reasoning effort

A single normalized level (`off`, `minimal`, `low`, `medium`, `high`,
`xhigh`, or `max`) maps to each provider's documented control:

- **DeepSeek**: `thinking: {type: enabled|disabled}` plus `reasoning_effort`
  (`none|low|high|max`; `minimal` maps to low and `medium`/`xhigh` to high).
- **OpenAI and OpenAI-compatible** (OpenAI, Gemini's compatible endpoint,
  Groq, xAI, custom): `reasoning_effort`.
- **OpenRouter**: `reasoning: {effort}`.
- **Qwen/DashScope**: `enable_thinking` plus `thinking_budget`.
- **Moonshot/Kimi, Zhipu/GLM**: `thinking: {type: enabled|disabled}`.
- **Anthropic**: adaptive `thinking: {type: adaptive}` plus
  `output_config.effort` on 4.6+/5.x, and a manual `budget_tokens` on 4.5
  models (the request's `max_tokens` is raised so the budget is valid).
- **Mistral**: no reasoning control is sent.

Set it with `/effort <level>` in `lantern chat` (aliases `/thinking` and
`/variants`; no argument shows the current level and available values),
`lantern model effort <level>`, or `LANTERN_EFFORT=high`. The setting is
persisted in the preferences file. `default` restores the provider's own
default.

## Data root, memory, and retention

```
~/.local/share/lantern/
├── lantern.db          # flows, tasks, commands, findings, memory (FTS5), events, queue
├── logs/                # rotating text log, size-capped
├── traces/              # JSONL audit trace, pruned by age
├── artifacts/           # raw tool output per flow, gzip-compressed after 7 days
├── flows/<flow-id>/     # per-flow working directory (code_run's one writable path)
└── reports/             # legacy internal copies; published reports use ./reports
```

Reports are deliverables, so they are published outside the hidden data root.
In a source checkout they land in the gitignored `reports/` directory at
`reports/<target>/<timestamp>_<flow>.md`; an installed build uses
`~/lantern-reports/<target>/<timestamp>_<flow>.md`. Each file is named for
its target and creation time. `lantern reports` lists the files, and
`lantern reports --open` opens the folder in the desktop file manager.
`LANTERN_REPORTS_DIR` changes the location.

Run state is stored under `~/.local/share/lantern`: the SQLite database,
audit traces, logs, artifacts, and per-flow working directories. The tools
directory is also outside this root.

Storage rules, in order:

- Writes stop before they would exceed `LANTERN_DATA_CAP_MB`.
- `lantern setup` will not start below the configured disk floor
  (`LANTERN_DISK_FLOOR_PERCENT`; the default `0` disables the floor). It is
  the only step that downloads or builds gigabytes of data.
- Artifacts are compressed after 7 days and deleted once compressed.
- Traces are pruned after 14 days; logs after 30 days.
- SQLite runs in WAL mode with incremental auto-vacuum and performs a full
  `VACUUM` when free space falls below `LANTERN_VACUUM_FREE_PERCENT`.
- Findings are retained indefinitely.

Memory is layered so that raw observations are consolidated before retrieval:

- **L0** - every role and tool appends its raw observation while a flow runs.
- **L1** - a consolidation pass distills new L0 rows into standalone atoms
  (`target_fact`, `technique`, `procedure`, `finding`, `instruction`,
  `artifact`) with a 0-100 priority, provenance and an embedding. Extraction
  is incremental (a per-scope cursor) and semantic duplicates are suppressed.
- **L2** - atoms are grouped into scenes (a target/objective thread) with a
  summary.
- **L3** - a persona/operating profile is synthesized from the scene layer and
  refreshed weekly.

Retrieval combines FTS5 keyword ranks and vector ranks with Reciprocal Rank
Fusion, plus a small priority and recency adjustment. It falls back to
keyword-only search when Ollama is unreachable. `memory_search` recalls
information on demand, and `memory_store` writes a note back; entries of kind
`guide` go to a shared namespace that persists across engagements. The
`lantern memory` subcommands (`list`, `search`, `stats`, `consolidate`, and
`forget`) expose the same store to the operator.

## Built-in skills

Lantern embeds a skill library in the binary. The system prompt contains only
an index, so a large skill body has no context cost until it is loaded through
`skill_load`:

- `security-audit` defines a source-first audit workflow: reconnaissance, a
  coverage ledger, coverage-led hunting, candidate validation, independent
  record verification, structured findings, and reporting that avoids
  target-specific assumptions. It
  includes companion material for memory safety, AI and LLM targets, web
  protocols, client-side code, supply chain, cloud and deployment,
  RPC and messaging, resource exhaustion, data isolation,
  desktop, mobile, and local IPC, and validation.
- `reverse-engineering` explains how to use a local reverse-engineering engine
  on shipped binaries, firmware, archives, JavaScript and Electron
  applications, Android packages, and managed assemblies, and how to convert
  its evidence into Lantern findings.
- `offensive-testing` contains Lantern's own methodology and seven-question
  gate.
- **Built-in offensive-security playbooks:** 117 playbooks (99 original hunt/methodology playbooks, the Tier-4 `arsenal-t4-operator-run` skill, and 17 `arsenal-cat-*` category catalogue skills covering all 912 ported tools) (`hunt-*`,
  `bb-methodology`, `bug-bounty`, `security-arsenal`, `web2-recon`,
  `offensive-osint`, `triage-validation`, `evidence-hygiene`,
  `report-writing`, `m365-entra-attack`, `okta-attack`,
  `vmware-vcenter-attack`, `enterprise-vpn-attack`, `apk-redteam-pipeline`,
  `ios-redteam-pipeline`, `cloud-iam-deep`, `supply-chain-attack-recon`,
  `recon-playbook`, `cross-attack-chains`, `source-leak-hunt`,
  `hunt-firebase`, `hunt-supabase`, `hunt-wordpress`, `hunt-mcp-security`,
  and others), plus their reference files and 16 command playbooks.
- `socratic-tutor` provides operator training with a skill map, spaced review,
  and a final assessment.

`lantern skills list` shows the full library, and `lantern skills show <name>`
reads one entry. `lantern audit validate-findings` and
`lantern audit validate-ledger` check artifacts produced by the audit workflow
against the embedded schema and invariants.

## Status and limitations

Lantern includes internal and Active Directory tooling, API-schema-aware
testing, cloud posture checks, container and Kubernetes exposure checks, and a
daemon mode. See [Tools](#tools) and [Roles and delegation](#roles-and-delegation)
for details.

Current gaps are JWT-specific analysis, a structured OAuth or SAML flow
tester, an IAM policy evaluator, and container-escape testing.
`prompts::engagement_addendum` describes these gaps to the model for each
detected engagement profile, so the model reports a missing capability instead
of describing a check it did not perform.

## License

Apache-2.0. Embedded third-party skill content, its licenses, required credits
and change notices are recorded in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
