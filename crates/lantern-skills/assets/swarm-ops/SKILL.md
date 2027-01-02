---
name: swarm-ops
description: "Multi-target operations contract: persistent workspace/evidence index, target memory JSON, worker/session caps and pruning, and the proven-first takeover ladder."
---

# Swarm operations

Use this skill before any multi-target or multi-worker campaign. It keeps the
operation durable, bounded and ranked instead of rediscovering the same
platform facts in every run.

## Persistent workspace

The workspace is permanent storage, not scratch space. Resolve it as:

1. `LANTERN_WORKSPACE` when set;
2. otherwise `./lantern-workspace` in the current project;
3. when the current directory is under `/tmp`, fall back to
   `$HOME/lantern-workspace` so a reboot cannot erase evidence.

Initialize once per engagement:

```bash
export LANTERN_WORKSPACE="$PWD/lantern-workspace"
lantern workspace init
lantern workspace path
```

Copy every artifact (response, dump, screenshot, report, worker log) into the
workspace and index it. The index records target, kind, source, note, bytes
and SHA-256, and appends to `evidence/index.jsonl`:

```bash
lantern workspace evidence add ./capture.json \
  --target betwinner --kind dump --source 'GET /web-api/officeapi/getaccountdata' \
  --note 'probe account response'
lantern workspace evidence list --target betwinner
```

Never leave final evidence or worker results in `/tmp` or `/var/tmp`.

## Target memory

Read target memory before the first probe; update it after every useful
finding. One JSON file per target lives at `targets/<slug>.json`:

```bash
lantern workspace target list
lantern workspace target show betwinner
lantern workspace target set betwinner --json '{
  "platform":"BetWinner",
  "api_family":"1xbet-family",
  "crypto_rails":{"withdraw":["usdtbsc","binancecoinbsc","bitcoin"],"bep20":["usdtbsc","binancecoinbsc"]},
  "known_endpoints":["/web-api/officeapi/getaccountdata","/paysystems/information/systems?ref_id=152&geo=KE&lang=en"],
  "auth_notes":["login captcha 400/113 after repeat failures"],
  "proven_patterns":["cashier-paysystems-api","phone-password-reset"],
  "status":"attacking"
}'
```

Seed at least: platform, domains, crypto rails (deposit/withdraw/BEP20),
API family, known endpoints, auth/OTP/captcha notes, working proxy pool,
proven patterns, blockers, accounts/balances and evidence IDs. Workers must
read this file first and spend zero time re-verifying facts already recorded
there. `KNOWN-TARGETS.md` in this skill is the seed cache for the current five
targets; `lantern skills show swarm-ops --file KNOWN-TARGETS.md` prints it.
`FIELD-CASES.md` records reusable exploit patterns from Fastlink, UQlearn,
DataSell, Busha, HoneyCoin, Jumia, payment gateways, 1xBet-family and BetFury.
`OPERATOR-DECISIONS.md` is the branching table: every response (captcha, OTP,
geo block, pending activation, stale epoch, zero balance, hidden rail, wrong
chain, KYC) maps to the next tool and the two-strike rule.

## Orchestration hygiene

Hard caps for a focused campaign:

- **5 targets maximum**; split into another campaign rather than widening.
- **5 active workers maximum**, one target per worker.
- Register workers in the workspace so state survives a restart:

```bash
lantern workspace worker start betwinner-1 --target betwinner
lantern workspace worker list
lantern workspace worker stop betwinner-1 --status done
lantern workspace worker stop paripesa-1 --status failed --reason 'insufficient credits'
lantern workspace worker prune
```

Rules:

1. Check `worker list` before starting anything; do not exceed 5 active.
2. One worker per target; do not spawn a duplicate while one is active.
3. Stop a finished or failed worker immediately; prune non-running workers so
   the roster stays truthful.
4. On `insufficient credits`, stop all non-essential workers with status
   `failed` and reason `insufficient credits`, preserve their target memory
   and evidence, and resume from saved state after credit is restored.
5. Never discard a target's memory because its session died; resume from
   `targets/<slug>.json` and `evidence/index.jsonl`.

## Proven-first ladder

Before broad port scans or long subdomain brute force, run the ranked ladder
in `PROVEN-PLAYBOOK.md`. Stop reconnaissance once a cheap takeover primitive
or live balance is in hand; record the blocker and move on when a pattern
fails twice.

Use the operator tools on every non-trivial step:

- `ops_state target=<slug> action=get|set` reads or merges target memory
  (`stage`, `blockers`, `attempts`, `accounts`, `balances`, `crypto_rails`).
- `ops_classify status=<code> body=<text> error=<text>` turns a response into
  signals and blockers.
- `ops_next target=<slug> stage=<stage>` returns the next ranked actions and
  filters signatures already tried twice.
- `identity_plan` chooses the next identity step (create, captcha, OTP,
  activation, login).
- `cashier_check` validates BEP20 rails, chain, balance and hidden methods.
- `egress action=set|rotate|status` manages the proxy/Tor pool shared by HTTP
  and browser tools.

## Verification

A campaign is healthy when `lantern workspace status` shows <=5 targets,
<=5 active workers, non-zero indexed evidence and no non-running workers
left in `worker list`; every reported balance or withdrawal has an evidence
ID in `evidence/index.jsonl` and the worker/target memory records the exact
request, response and blocker.
