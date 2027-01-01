# Workspace, target memory, and workers

Use `lantern workspace` for work that spans more than one command or one
worker. The workspace stores target notes, evidence and worker state on disk.

## Workspace location

The command resolves the workspace root in this order:

1. `LANTERN_WORKSPACE`.
2. `<current-directory>/lantern-workspace`.
3. `$HOME/lantern-workspace` when the current directory is under `/tmp`.

Run `lantern workspace init` to create the directories. Run
`lantern workspace path` to print the resolved path.

```sh
export LANTERN_WORKSPACE="$PWD/lantern-workspace"
lantern workspace init
lantern workspace path
lantern workspace status
```

`init` creates `targets`, `evidence`, `reports` and `workers`. It also
creates `evidence/index.jsonl`.

## Target memory

Each target has one JSON file at `targets/<slug>.json`. Read this file
before the first probe. Update it after each useful result.

```sh
lantern workspace target list
lantern workspace target show betwinner
lantern workspace target set betwinner --json '{
  "platform":"BetWinner",
  "api_family":"1xbet-family",
  "crypto_rails":{"bep20":["usdtbsc","binancecoinbsc"]},
  "status":"attacking"
}'
```

`target set` merges objects recursively. You can add fields in later calls
without rewriting the file. Record these fields where they apply:

- `platform`, `domains`, `api_family`
- `crypto_rails`, `known_endpoints`, `auth_notes`
- `proxy_pool`, `proven_patterns`
- `accounts`, `balances`, `evidence_ids`, `blockers`
- `stage`, `updated_at`

The `swarm-ops` skill embeds a template. Print it with
`lantern skills show swarm-ops --file TARGET-TEMPLATE.json`.

## Evidence index

`evidence add` copies a file into the workspace, hashes it with SHA-256 and
appends one JSON line to `evidence/index.jsonl`.

```sh
lantern workspace evidence add ./capture.json --target betwinner \
  --kind dump --source 'GET /web-api/officeapi/getaccountdata' \
  --note 'probe account response'
lantern workspace evidence list --target betwinner
```

Each record stores the target, kind, source, note, path, byte count and
SHA-256 digest. Keep final evidence in the workspace. Do not leave evidence
only in `/tmp`.

## Worker registry

The registry enforces a focused campaign. At most five workers can run at
once, and each target can have one running worker.

```sh
lantern workspace worker start betwinner-1 --target betwinner
lantern workspace worker list
lantern workspace worker stop betwinner-1 --status done
lantern workspace worker stop paripesa-1 --status failed \
  --reason 'insufficient credits'
lantern workspace worker prune
```

`worker prune` removes workers that are not running. Use
`--stale-secs N` to remove running workers whose last update is older than
N seconds.

## Field playbooks

The `swarm-ops` skill embeds four guides:

- `SKILL.md` explains the workspace, target memory and worker rules.
- `PROVEN-PLAYBOOK.md` ranks the takeover patterns that worked in the field.
- `KNOWN-TARGETS.md` holds the current target facts.
- `FIELD-CASES.md` maps past targets to reusable exploit rules.

```sh
lantern skills show swarm-ops
lantern skills show swarm-ops --file PROVEN-PLAYBOOK.md
lantern skills show swarm-ops --file KNOWN-TARGETS.md
lantern skills show swarm-ops --file FIELD-CASES.md
```
