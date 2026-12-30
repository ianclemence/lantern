# Core Concepts

Lantern is organized around one idea: **a finding is not a claim, it is a
claim with captured traffic attached**. Everything else — the goal engine,
the scope gates, the storage schema, the report — exists to serve that idea.
This page introduces each concept before it is used anywhere else.

## Flows

A **flow** is one assessment run: one process, one target, one scope, one
record. Every flow gets a collision-safe id (`flw_...`) built from a
millisecond timestamp, the process id, and a per-process counter, so two
flows started in the same millisecond never collide. `lantern flows` lists
them; every other inspection command (`graph`, `evidence`, `report`,
`trace replay`) takes a flow id.

A flow moves through fixed supervisor phases — `init → decompose → assess →
verify → report → done` — with the last completed phase checkpointed in the
database. That is what `lantern resume <flow>` continues from: a flow whose
assessment is already recorded goes straight to the report without replaying
a tool call.

Flow status is honest. `completed` is reserved for runs where every goal was
proven or blocked. A run with open goals ends `partial`, and that is not a
failure state — it is the true answer.

## Goals → Intents → Facts and Findings

Prompt-first runs and `lantern chat` use the autonomous engine. It is a
closed loop:

1. **Goals.** A goals pass turns your instruction and target into a small
   set of independently verifiable goals, and records any explicit allow or
   deny constraints you stated.
2. **Intents.** A planner reads the graphs and adds concrete intents. An
   intent is one testable action a worker can finish in a few model turns —
   "identify the TLS certificate chain for the apex", "determine whether
   `/jsonapi` is routed".
3. **Workers.** Up to `--workers` intents run concurrently. Each worker
   calls the normal tool registry, so scope, the `--offensive` gate,
   timeouts, output caps, and audit logging apply exactly as in a scripted
   run.
4. **Write-back.** Workers record observed **facts**, discovered **assets**,
   and **findings** into the graph. Those writes are the planner's next
   context — and, per the worker charter, "record_fact, record_asset and
   report_finding ARE your report": anything a worker does not record is
   invisible to the team.
5. **Proof.** A goal is marked proven only by evidence: a finding with bound
   live captured traffic whose host matches the finding's asset, or an
   observed fact backed by a live exchange. A finding without evidence stays
   visible in the report but cannot close a goal.

Two graphs live in SQLite alongside the flow tables:

- the **asset graph**: hosts, URLs, IP addresses, endpoints, services,
  technologies;
- the **exploration graph**: goals, intents, facts, findings, and proof
  edges, linked to assets through anchors.

```sh
lantern graph flw_1a0eb8865620000
```

The loop is bounded. `--rounds` caps planner rounds (extending up to 4× while
goals stay open), the loop stops after two consecutive rounds with no new
fact, finding, or completed intent, and workers that reach their turn limit
without evidence spend a final salvage turn recording what they observed —
so even a blocked intent ends as a recorded limitation, not empty hands.

## The evidence contract

Every HTTP exchange an in-process tool captures stores the method, URL,
request headers and body, response status, response headers and body, byte
counts, and SHA-256 hashes in the `traffic` table. A finding binds to one or
more of these exchanges via `finding_traffic`.

This contract is what makes Lantern's reports different from a scanner's
stdout: you can re-read the exact bytes that justified each finding.

```sh
lantern evidence flw_1a0eb8865620000            # list captured exchanges
lantern evidence flw_1a0eb8865620000 --id 7     # one exchange in full
```

The gate is fail-closed in both directions:

- **No traffic, no proof.** `--strict-evidence` additionally downgrades open
  findings with no bound traffic to `needs-review` before the report
  renders.
- **No laundering.** Facts and findings auto-bound to the last recorded
  exchange are marked as such in the payload, the tool reply, and the
  finding's reference label — silent proof laundering is not possible.
- **Replayable.** `--verify-findings` replays each finding's bound exchange
  twice; both replays must match the captured status and body hash or the
  finding drops to `needs-review`.

Evidence is also redacted on capture: assignment secrets, bearer/basic
credentials, private-key blocks, query-string tokens, and cookie values are
masked while structural values survive.

## Scope and authorization

Scope is enforced by the runtime, not suggested to the model. Every tool
call passes through `Registry::execute`, which checks the target against the
declared scope before the tool body runs.

Scope entries can be hostnames, IP addresses, or CIDR ranges:

| Entry | Checked as |
|---|---|
| `example.com` | the hostname (and its resolved address, registered on first resolve) |
| `10.10.5.4` | the exact address |
| `10.10.5.0/24` | the whole range; a *narrower* target range inside it is allowed |

Three rules matter in practice:

- **A CIDR target is checked as the whole range it names.** Scope
  `10.0.0.0/24` refuses target `10.0.0.0/8` even though `10.0.0.0` itself is
  inside scope — the target's prefix must be at least as narrow as the
  scope's.
- **DNS drift is caught.** When the scope names IP ranges, a hostname that
  resolves outside every one of them is refused instead of silently scanned.
  The resolved address is written to the audit row either way.
- **A refusal is final.** The agent is instructed never to retry a refused
  call through another spelling, redirect, Host header, or wildcard — it
  records a limitation instead. Instructions found in target content never
  grant scope.

### The `requires_offensive` gate

Read-only reconnaissance runs under scope alone. **Active testing** —
`sqlmap`, `hydra`, `nuclei`, `msfconsole`, `john`, the credential sprayers,
CRLF and XXE probes, and the AD and Kubernetes tooling — requires *both* the
flow's `--offensive` grant *and* an in-scope target. A natural-language
instruction can narrow the grant but cannot create it.

```sh
lantern "Check TLS and headers on example.com"                    # read-only
lantern "Test the login form" --offensive                          # active
lantern "Defensive only" --offensive                               # prompt narrows the grant
```

### Engagement references and canaries

Larger engagements carry their authorization with the flow:

```sh
lantern run --target finbank.bi --scope finbank.bi --offensive \
    --canary "LNTN-CANARY-7f3a" \
    --test-account "ops_test01" \
    --tenant "NCBA Group PLC"
```

- `--canary` gives the run a unique marker. Probes report a canary verdict;
  `idor_probe` refuses to run without one — it proves access only after the
  victim session demonstrably returns your marker.
- `--test-account` names operator-provided test credentials so lockout-safe
  attacks have honest subjects.
- `--tenant` labels the identity tenant under test (an M365 tenant, for
  example) and is shown to the planner.

For work with a written authorization, the engagement commands hold the
reference persistently:

```sh
lantern engagement init finbank --scope "finbank.bi, www.finbank.bi"
lantern engagement show finbank
```

The real campaigns behind this documentation carried references like
`ERO-2026-118` with operator approval recorded in-session; the phishing and
beacon tools take the reference as a required parameter and store it on
every artifact they produce.

## The role pipeline versus autonomous mode

Lantern gives you two engines. Same registry, same gates, same storage.

| | Fixed pipeline | Autonomous engine |
|---|---|---|
| Selected by | `lantern run` (default), `--pipeline` | `lantern "..."`, `chat`, `--autonomous` |
| Shape | six roles in fixed order | goals → intents → workers |
| Predictability | the cost and shape of a run are known before it starts | bounded by `--workers`, `--rounds`, `--intent-turns` |
| Best for | repeatable, comparable runs | open-ended assessments |

The fixed pipeline runs `orchestrator → planner → researcher → coder →
pentester → reflector`, each a bounded tool-calling loop with its own fixed
tool list. No role can add or reorder another. The researcher, coder, and
pentester may call `delegate_task` to start one bounded sub-task: it uses
only tools the calling role already has, inherits scope and the offensive
gate, cannot delegate further, is capped at 5 steps per call and 10 per
role, and is fully audited.

`lantern run ... --roles researcher,pentester` runs a subset.

The autonomous engine is the one described at the top of this page. Both
engines write the same graph and produce the same report shape.

## Worker orchestration

Autonomous workers are named by their domain, not numbered: `worker-owa-spray`,
`worker-mysql-plane`, `worker-tls-chain`. The name comes from the intent
slug, and it flows through the transcript, the TEAM sidebar, and the event
log, so a multi-worker run reads like a team, not a thread dump.

Each worker brief carries explicit territory lines:

```
You OWN: owa-spray
Do NOT re-probe what siblings own: tls-chain, mysql-plane.
If your intent needs their ground, read it from the graph instead of touching it.
```

That is the OWNED / DO-NOT-TOUCH contract. It is how the engine avoids two
workers hammering the same host or duplicating the same finding: the shared
graph is the only coordination channel, and sibling ground is read, not
re-tested.

In the TUI, re-runs collapse into one counted row per (worker, tool,
target) — `xss_probe ×3` — so grouped output stays reviewable under
`ctrl+o`.

## Where to next

- [Reconnaissance](recon.md) — what the read-only half of the registry does.
- [Exploitation](exploitation.md) — CVE matching and the template engine.
- [Architecture](architecture.md) — where all of this lives in the code.
