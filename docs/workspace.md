# Workspace, target memory, and worker hygiene

Long campaigns fail when evidence lives in `/tmp`, workers rediscover the same
platform facts, or stale agents keep running after their target is done.
`lantern workspace` keeps that state persistent and bounded.

## Location

The workspace root is resolved in this order:

1. `LANTERN_WORKSPACE`
2. `<current-directory>/lantern-workspace`
3. `$HOME/lantern-workspace` when the current directory is under `/tmp`

```sh
lantern workspace init
lantern workspace path
lantern workspace status
```

`init` creates `targets/`, `evidence/`, `reports/`, `workers/` and
`evidence/index.jsonl`.

## Target memory

One JSON file per target lives at `targets/<slug>.json`. Record the durable
facts once: platform, domains, API family, known endpoints, crypto rails,
proxy pool, auth/OTP/captcha notes, proven patterns, accounts, balances,
blockers and evidence IDs.

```sh
lantern workspace target list
lantern workspace target show betwinner
lantern workspace target set betwinner --json '{"platform":"BetWinner","api_family":"1xbet-family","crypto_rails":{"bep20":["usdtbsc","binancecoinbsc"]},"status":"attacking"}'
```

`set` merges objects recursively, so later calls can add fields without
rewriting earlier facts. A template is embedded in the `swarm-ops` skill
(`lantern skills show swarm-ops --file TARGET-TEMPLATE.json`).

## Evidence index

`evidence add` copies a file into the workspace, computes SHA-256 and appends a
JSON line to `evidence/index.jsonl`:

```sh
lantern workspace evidence add ./capture.json --target betwinner \
  --kind dump --source 'GET /web-api/officeapi/getaccountdata' \
  --note 'probe account response'
lantern workspace evidence list --target betwinner
```

## Worker hygiene

The worker registry enforces focused campaigns: at most five active workers,
one active worker per target:

```sh
lantern workspace worker start betwinner-1 --target betwinner
lantern workspace worker list
lantern workspace worker stop betwinner-1 --status done
lantern workspace worker stop paripesa-1 --status failed --reason 'insufficient credits'
lantern workspace worker prune
```

`prune` removes every worker whose status is not `running` (and optionally
workers idle longer than `--stale-secs N`). Stop or prune finished/failed
subagents before spawning replacements.

## Proven-first playbook

The `swarm-ops` skill embeds `PROVEN-PLAYBOOK.md`, a ranked ladder of the
techniques that have already worked in the field: leaked repo keys, open
Firebase/Supabase stores, public logs, phone/password-reset and OTP bypasses,
IDOR/cashier authorization bugs, card auth-code charging, and BEP20 payout
verification before any port/subdomain brute force.

```sh
lantern skills show swarm-ops
lantern skills show swarm-ops --file PROVEN-PLAYBOOK.md
```
