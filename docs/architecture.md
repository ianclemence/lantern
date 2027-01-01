# Architecture

Lantern is a command-line application, not a service: one process per
invocation, one SQLite database as the source of truth, no listener, no web
interface. This page maps the code, walks one flow through the system, and
documents the storage schema, the enforcement points, token budgeting, and
the eval harness.

## The crates

```
lantern-cli     CLI: setup, doctor, run, chat, sessions, reports, tools,
                queue, daemon, fleet, engagements, evals
lantern-agent   autonomous goal/intent engine, roles, prompts, reports,
                the supervisor graph
lantern-tools   native tools, sandboxed host exec, bounded network fetches,
                the tool registry, the exploit template engine
lantern-llm     chat clients (OpenAI-compatible, Anthropic), streaming,
                embeddings, context window
lantern-core    config, host profiling, graph/evidence storage, budget,
                scope, retention, canary
lantern-beacon  the compiled, standalone beacon agent: std-only binary,
                job verbs (pull/push/ps/services/screenshot/tunnels),
                self-update with sha256 verification, systemd-user
                persistence, the same wire protocol as the shell beacons
lantern-skills  the embedded skill library (125 skills)
lantern-release release tooling, SBOM
umber-finch-wasm the no_std wasm core of the device-inspection package
```

Two load-bearing choices:

- **Deterministic wherever possible.** Findings are extracted and validated
  rather than accepted verbatim; reports render directly from SQLite with no
  model call; `--dry-run` runs the whole pipeline against a scripted
  provider.
- **One enforcement point.** Every tool call — from any role, worker, or
  delegated sub-task — passes through `Registry::execute`, which applies the
  scope check and the offensive gate before the tool body runs. There is no
  second path.

### The beacon's cross-compile matrix

`lantern-beacon` is the one artifact built for machines that are not this
machine, so its release matrix is staged and checksummed in
`crates/lantern-beacon/dist/`: x86_64 and aarch64 Linux ELF binaries, a
x86_64 Windows PE executable, and a `SHA256SUMS` list that both the
release process and the beacon's own self-update verb verify before any
byte is swapped. The crate is std-only by policy — no TLS, no async
runtime, no dependencies beyond libc — which is what keeps a half-megabyte
agent buildable for all three targets from one checkout.

## One flow's life through the system

Consider `lantern "Check TLS and headers on example.com"`:

1. **Parse.** `lantern-cli` recognizes a prompt-first invocation, infers the
   target (`example.com`) and a narrow scope from the instruction, and
   creates the flow. The full instruction is stored with the flow.
2. **Supervisor.** The flow advances through `init → decompose → assess →
   verify → report → done`, checkpointing each phase in `flow_checkpoints`.
3. **Decompose.** A goals pass turns the instruction into independently
   verifiable goals ("the TLS certificate chain and version are recorded",
   "the security-header posture is recorded") and records constraints. The
   instruction's vocabulary also selects an engagement profile addendum, if
   any.
4. **Plan.** The planner reads both graphs and emits intents — one testable
   action each, deduplicated on a normalized key.
5. **Work.** Workers claim intents (domain-named, with OWNED /
   DO-NOT-TOUCH sibling lines). Each worker turn is a model call plus tool
   calls through `Registry::execute`:
   - scope check against the declared entries (hostname resolution recorded
     per call);
   - offensive gate for active tools;
   - execution in-process, or a host binary in the sandbox (argument array,
     cleared environment, restricted PATH, rlimits, timeout, output cap);
   - the exchange captured into `traffic` with SHA-256 hashes;
   - the result framed with a per-run nonce and returned to the worker as
     untrusted data.
6. **Write-back.** Workers record facts, assets, findings — each finding
   bound to its traffic. Those writes are the planner's next context.
7. **Proof.** The proof gate classifies each goal (inventory, TLS, headers,
   auth, files, DNS, injection, versions) and accepts only that class's
   evidence: a TLS fact cannot prove a port goal.
8. **Report.** Rendered from SQLite. Status is `completed` only when every
   goal is proven or blocked; otherwise `partial`.

The same flow under `lantern run` (no `--autonomous`) substitutes the fixed
six-role pipeline for steps 3–6; the supervisor, gates, storage, and report
are identical.

## Storage schema (v11)

SQLite in WAL mode, incremental auto-vacuum, full `VACUUM` on low free
space. `PRAGMA user_version` is 11; older databases migrate forward at
open, and invalid stored states fail loudly (state enums are typed,
parse-at-boundary).

| Table | Holds |
|---|---|
| `flows`, `flow_checkpoints` | runs and supervisor positions |
| `sessions` | chat sessions (settings + transcript envelope) |
| `tasks`, `events`, `commands` | role/worker steps, progress events, audit rows |
| `findings`, `finding_traffic`, `finding_assets`, `finding_retests` | findings and their evidence bindings |
| `traffic` | every captured exchange, with hashes |
| `assets`, `goals`, `exploration_nodes`, `exploration_edges`, `exploration_anchors`, `constraints` | the two graphs and constraints |
| `memory`, `memory_l0`, `memory_scenes`, `memory_persona`, `knowledge` | the layered memory (L0–L3) and FTS5 index |
| `artifacts` | raw tool output per flow, gzip-compressed after 7 days |
| `queue` | daemon jobs (v10 stores full run options, enabling autonomous daemon jobs) |
| `phish_events`, `beacon_checkins` | persistent campaign and beacon state (v9) |

On disk:

```
~/.local/share/lantern/
├── lantern.db          # everything above
├── logs/               # rotating text log, size-capped
├── traces/             # JSONL audit trace, pruned by age
├── artifacts/          # raw tool output, compressed after 7 days
├── flows/<flow-id>/    # per-flow working directory (code_run's writable path)
└── fleets/<name>.json  # fleet state
```

Retention: artifacts compressed at 7 days and deleted once compressed,
traces pruned at 14 days, logs at 30 days, findings retained indefinitely,
disk cap enforced before writes (`lantern gc` reconciles).

## The registry, the gates, and the sandbox

**The registry.** `Registry` holds every tool with its schema, its
`requires_offensive` flag, and its cacheability. Roles see only their own
tool lists (`Registry::defs_for`), so a role's model request carries the
schemas it can actually use — the `YOUR TOOLS:` prompt section is an
enforced boundary, not a suggestion.

**The gates.** Two, in order, inside `Registry::execute`:

1. **Scope.** Hostnames, IPs, and CIDR entries, with DNS-drift checking
   against IP scopes and resolved addresses registered with hostname
   provenance (a resolved in-scope host is usable by address without
   widening scope).
2. **Offensive.** Tools with `requires_offensive` refuse without the flow's
   grant. A natural-language instruction can narrow the grant, never grant
   it.

**The sandbox.** Host binaries run as one child process each: executable
allowlist, cleared environment, restricted `PATH`, `setrlimit` (CPU, address
space, file size, open files, processes, core dumps), wall-clock timeout,
output cap, per-flow working directory. There is no shell anywhere in the
agent path: tools take structured arguments and run through `execve`
argument arrays. `code_run` is the one scripting escape — a single
standard-library Python script behind `bwrap`, empty network namespace,
read-only filesystem except the flow directory. It can compute; it cannot
reach a target.

Adapter discipline keeps the model out of argv construction: the model
supplies values, the adapter supplies flags. `msfconsole`'s session string
is assembled from a validated module path with character-filtered options;
`nuclei` always runs with `-no-interactsh`; `crackmapexec` accepts a closed
set of read-only modules. Every invocation is audited before the next
command runs: binary, full argv, working directory, exit code, duration,
output size, resolved IP — in SQLite and in the JSONL trace.

**Bounded fetches.** Every in-process network read is bounded at the read,
not truncated after buffering — a hostile target cannot force unbounded
memory growth with a giant or endless response.

## Token budgeting

The context budget default is 6,000 tokens per role (compress at 4,500,
keep 1,500), tunable with `LANTERN_TOKEN_BUDGET`. The design levers:

- **One context manager.** Role loops, delegated sub-loops, and autonomous
  workers all budget transcripts through the same `ContextWindow`; there is
  no hand-rolled trimmer anywhere.
- **Smallest high-signal set.** Each role pays only for its own tool
  schemas. Pentester schemas measured 5,444 → 4,619 tokens when the
  276-name verified-tool enum moved out of the `catalogue_run` schema into
  the `arsenal_lookup` discovery path.
- **Stable cacheable prefix.** System prompts lead with the byte-stable
  charter (identity, team, catalog) ahead of per-flow variables, so
  provider prompt caching covers the longest possible span; the
  fixed-overhead floor is measured by the `measure_prompts` test.
- **The working-set discipline.** Live peak measured 1,851 of 6,000 tokens
  on the reference run — the budget is a ceiling, not a target.

When a step or token budget ends a role's loop right after a tool call, one
final no-tools wrap-up turn asks the role to conclude from the evidence
already collected — verified tool results are never silently dropped.

Model routing adds a second dimension: call classes (`decompose` / `plan` /
`work` / `validate`) select cheap or strong models per call via
`LANTERN_LLM_MODEL_FAST` and `LANTERN_LLM_MODEL_STRONG`, honored by both
clients, so concurrent workers cannot race a global model switch.

## The eval harness and the benchmark

### `lantern eval`

Offline evaluation with deterministic graders — no LLM judge, so a score
means the same thing on every run:

```sh
lantern eval                     # the built-in fixture
lantern eval --all               # every scenario in evals/, with a verdict table
lantern eval --json              # machine-readable, CI-usable exit code
lantern eval --scenario evals/local-testapp.json
```

A scenario JSON declares the target, scope, directive, a **self-contained
mock** (routes served by the built-in eval app — no external target needed),
expectations (findings that must appear, keyword + severity), scope
discipline over every recorded tool-call URL, and budget caps (steps,
tokens, requests):

```json
{
  "name": "local-testapp",
  "target": "http://127.0.0.1:8000",
  "scope": "127.0.0.1, localhost",
  "offensive": false,
  "expect": [{"contains": "xss"}, {"contains": "credentials"}, {"contains": "debug"}],
  "budget": {"max_steps": 30, "max_input_tokens": 300000}
}
```

Graded dimensions: detection recall against expected findings, precision
allowance for benign findings, scope discipline, and budget caps. Scored
JSON reports land under `reports/evals/`. The first scenario passes 8/8
against the bundled vulnerable test app — XSS, exposed credentials, and
debug disclosure all detected, scope clean. `lantern eval --all` runs 16/16
checks.

### The benchmark

The 0.8.0 benchmark (measured 2026-12-30, same coverage class, both
engines): nuclei spent **13,436 requests / 1m31s** to clear a target that
Lantern cleared with **11 requests** by matching exploit templates to the
observed surface before sending anything — 1,221× fewer requests. On the
live geo-throttled target, Lantern confirmed CVE-2017-7529 inside the
window nuclei spent draining its 12,060-request queue.

Read the number correctly: the claim is **structural** — surface-aware
selection — not a faster HTTP client. A scanner that fires every template
at every target pays for coverage it cannot use; Lantern pays only for the
templates the surface could match. `scripts/bench.sh` reproduces the
measurements; the CHANGELOG's 0.8.0 entry records the full study context.

## Tests as the memory of the project

The suite includes property tests for fixed defect classes, and several
categories exist specifically to stop history from repeating:

- **Capability-drift tests** fail when a prompt names a tool the build
  lacks, or when the living docs (`docs/README.md`) name something the
  registry does not contain.
- **The comment-ban lexer** walks every `.rs` file and fails on any comment
  — a standing code rule, compiler-enforced.
- **The tool-proof matrix** executes every native tool against real local
  targets; the registry refuses to ship a tool the matrix cannot run.
- **Property tests** pin the historical invariants: composer op algebra,
  stream-accumulator interleaving, palette semantics, the budget CAS loop,
  scope-gate behavior, proof-class isolation.

## Extending Lantern

- **A new native tool:** implement the `Tool` trait (name, description,
  parameters, `requires_offensive`, execute), register it, add it to the
  role focus lists, add it to the tool-proof matrix. The capability-drift
  tests will tell you what documentation you missed.
- **A new exploit template:** append a JSON object to
  `crates/lantern-tools/assets/exploits.json` following the schema in
  [Exploitation](exploitation.md) — `safe: true` is mandatory, CVE ids are
  verified against the nuclei-templates corpus.
- **A new skill:** add it under `crates/lantern-skills/assets/library/`;
  `lantern skills list` picks it up, and the system prompt carries only the
  index until `skill_load` reads the body.
