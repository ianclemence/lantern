# Fleet

One engagement, seven targets, overnight. That is the job `lantern fleet`
exists for: define a set of targets once, run the same autonomous campaign
across all of them in waves, and get one consolidated report.

Fleet runs use the autonomous engine only — each target gets its own flow,
its own budget, and its own report, exactly as if you had run them by hand,
with retries and bookkeeping handled for you.

## The lifecycle

```sh
lantern fleet new bankwave --targets "pbzbank.co.tz,azaniabank.co.tz,tcbbank.co.tz" \
    --scope "pbzbank.co.tz,azaniabank.co.tz,tcbbank.co.tz" --offensive
lantern fleet run bankwave --parallel 2
lantern fleet status bankwave
lantern fleet report bankwave
lantern fleet list
```

| Command | What it does |
|---|---|
| `fleet new <name> --targets ... --scope ...` | create a fleet; targets and scopes are comma-separated lists |
| `fleet run <name> --parallel N` | run all queued targets in waves of N |
| `fleet status <name>` | per-target status, attempts, findings, flow ids |
| `fleet list` | all fleets |
| `fleet report <name>` | the consolidated outcome |

Three rules govern the run:

- **Scopes pair or apply to all.** If you pass one scope, every target gets
  it. Pass one scope per target (same count) and each target is paired with
  its own.
- **Waves, not a stampede.** `--parallel` is clamped to 1–4. Targets launch
  in waves; the wave table prints after each state change.
- **Failed targets get exactly one retry.** `MAX_ATTEMPTS` is 2; a target
  that fails twice is marked `failed` with its error, and
  `lantern fleet run <name>` again retries only the failures.

## Wave options

The options you set at `fleet new` time are the per-target campaign budget:

```sh
lantern fleet new nightwatch \
    --targets "finbank.bi,nic-bank.com,halopesa.co.tz" \
    --scope "finbank.bi,nic-bank.com,halopesa.co.tz" \
    --offensive \
    --workers 2 --rounds 1 --intent-turns 8 --max-total-requests 100
```

| Option | Default | Meaning |
|---|---|---|
| `--offensive` | off | the active-testing grant, applied to every target in the fleet |
| `--dry-run` | off | scripted provider, no model calls |
| `--workers` | `2` | concurrent intents per target |
| `--rounds` | `1` | planner rounds per target |
| `--intent-turns` | `8` | model turns per intent |
| `--max-total-requests` | `100` | per-target network budget |

`--rounds 1` with a request cap of 100 per target is the deliberate default:
a fleet is for breadth. For depth on one hard target, run that target
individually with more rounds.

Fleet names are 1–64 characters of letters, digits, `-`, or `_`, and the
fleet state lives as JSON under
`~/.local/share/lantern/fleets/<name>.json` — inspect it, back it up, or
delete it to retire a fleet.

## A night in the life: the bank-sector scenario

This is the real shape of the Tanzania-sector engagement, which assessed
seven financial and government targets in one pass.

**Evening — define the fleet.** One scope per target, offensive granted:

```sh
lantern fleet new tz-banks \
    --targets "www.pbzbank.co.tz,www.nic-bank.com,www.ubatanzania.com,www.tcbbank.co.tz,azaniabank.co.tz,www.tanzania.go.tz" \
    --scope "pbzbank.co.tz, nic-bank.com, ubatanzania.com, tcbbank.co.tz, azaniabank.co.tz, tanzania.go.tz" \
    --offensive --max-total-requests 120
```

**Launch.** Two targets at a time, then leave it alone:

```sh
lantern fleet run tz-banks --parallel 2
```

```
fleet tz-banks: wave 1 launching 2 target(s) at concurrency 2
target                 status    findings  report
www.pbzbank.co.tz      running   0         -
www.nic-bank.com       running   0         -
```

**Morning — the status picture:**

```sh
lantern fleet status tz-banks
```

What the real run produced, target by target:

| Target | Outcome |
|---|---|
| PBZ | Cloudflare bot management — headers good, surface mostly invisible to non-browser tooling |
| NIC | the weak one: MySQL 8.0.46 exposed on the web origin, empty directory index on `www` |
| UBA Tanzania | expired TLS cert (died 2025-07-05, wrong hostname) + 502 dead backend |
| TCB | whole-site 503 outage; the old `tpbbank.co.tz` domain is NXDOMAIN |
| Azania | WordPress with old LayerSlider/revslider plugins; no HTTP→HTTPS redirect |
| Gov Portal | session cookies without `Secure`/`SameSite`; apex TLS hostname mismatch |

**Consolidate:**

```sh
lantern fleet report tz-banks
```

The fleet report aggregates findings across targets — which is how the
portfolio-wide conclusion emerged: *every reachable target lacked CSP,
Referrer-Policy, and Permissions-Policy. For banks, the single cheapest
portfolio-wide fix.*

## Fleet versus queue versus chat

| | `fleet` | `queue` + `daemon` | `chat` |
|---|---|---|---|
| Shape | N targets, one plan | N scheduled jobs | one conversation |
| Concurrency | waves of 1–4 | one job at a time | one flow |
| Retry | one automatic retry | none | — |
| Best for | multi-target engagements | scheduled/recurrent runs | interactive work |

Fleet runs the same `run::run` path as everything else, so scope, gates,
auditing, and reports behave identically. If you need scheduled runs at
3 a.m. nightly, that is the [queue and daemon](architecture.md); if you
need seven banks assessed by morning, that is fleet.

> [!TIP]
> Run a `--dry-run` fleet first. It validates every target/scope pairing,
> prints the wave table, and costs nothing — catching a typo in one of
> seven scopes before the overnight run, not after.
