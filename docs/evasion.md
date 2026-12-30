# Evasion

Every in-process HTTP call Lantern makes — probes, crawls, fetches, the
exploit engine — passes through one client layer, and that layer is shaped
by a single **EvasionProfile**. Set it once per process with the
`LANTERN_EVASION` environment variable and every request Lantern sends
follows the same pacing, presents the same persona, and negotiates TLS the
same way. No per-tool flags to remember, no second code path.

> Evasion here means *traffic discipline*, not deception of the operator.
> Lantern still self-identifies in its default user agent, still records
> every exchange, and still obeys scope and budgets. What the profile
> changes is how the traffic reads on the wire — to a rate limiter, a WAF,
> or a nervous SIEM.

## The profile

`LANTERN_EVASION` is a JSON object. Invalid JSON is warned about and
ignored — the default profile applies, never a half-applied one:

```sh
export LANTERN_EVASION='{"ua_pool":"browser","delay_ms":250,"jitter_ms":250,"pacing":"human"}'
```

| Key | Values | Default | Meaning |
|---|---|---|---|
| `ua_pool` | `browser`, `custom`, or unset | the `lantern/<version>` agent | which user agents requests rotate through |
| `user_agents` | array of strings | — | the pool when `ua_pool` is `custom` (an empty pool keeps the lantern agent) |
| `rotate_ua` | boolean | `true` for `browser`/`custom` pools | round-robin through the pool per request |
| `delay_ms` | integer | `0` | base per-host delay in milliseconds |
| `jitter_ms` | integer | `0` | random 0–N ms added on top of `delay_ms` |
| `pacing` | `fixed`, `human` | `fixed` | the pacing shape — see below |
| `rate_per_host_per_sec` | integer | `0` (off) | hard rate floor per host: requests closer than `1000/n` ms are spread |
| `tls` | `native`, `rustls` | `native` | which TLS stack the clients request |
| `http2` | boolean | `false` | request HTTP/2 negotiation |
| `headers` | `true`, `"auto"`, or object | off | header families per user agent, plus your own headers |

Unknown values are warned about and fall back to the default behavior —
a typo degrades to stock Lantern rather than to silence.

## Pacing: fixed and human

`pacing: fixed` (the default) spaces requests per host by `delay_ms` plus
up to `jitter_ms` of jitter. Two hosts never pace each other; the delay is
per host, so a two-target run still moves at full speed on each.

`pacing: human` shapes the traffic the way a person driving a browser
does — **bursts, not a metronome**:

- a burst of **2–5 requests** fired back-to-back (the first request of a
  burst goes immediately),
- **150–400 ms** between requests inside the burst,
- then a **1,200–3,500 ms** pause before the next burst.

```
burst of 3:  →  →  ·        (0ms, ~230ms, ~310ms)
pause:       · · · ·        (~2.1s)
burst of 5:  → → → → →      (0ms, ~180ms, ...)
```

The burst sizes and gaps are drawn from clock entropy, and the burst
state is tracked **per host**, so a flow's requests to one host read as
one coherent session while another host is paced independently.
`rate_per_host_per_sec` acts as a floor under both modes — a rate cap is
honored even inside a burst.

## User agents and header families

`ua_pool: browser` rotates through a fixed pool of eight real browser
agents: Chrome 131/132 on Windows, macOS, and Linux, Firefox 133/134,
Safari 17.6, Edge 131, and mobile Safari 18. `ua_pool: custom` takes your
own `user_agents` array instead — useful when the engagement needs to
mirror the client's actual fleet.

With `headers: auto` (or `headers: true`), each request also carries the
header family its user agent implies:

| Family | Headers added |
|---|---|
| Chrome | `Sec-CH-UA` (major version derived from the UA), `Sec-CH-UA-Mobile: ?0`, `Sec-CH-UA-Platform` (from the UA's platform), `Accept-Language: en-US,en;q=0.9`, `Sec-Fetch-Dest/Mode/Site/User`, `Upgrade-Insecure-Requests` |
| Firefox | `Accept-Language: en-US,en;q=0.5`, the `Sec-Fetch-*` navigation set |
| Safari/WebKit | `Accept-Language: en-US,en;q=0.9`, `Upgrade-Insecure-Requests` |

A Chrome UA whose `Sec-CH-UA` disagrees with its version is a small but
real tell; deriving the major version from the agent string keeps the two
consistent. `headers` also accepts an object for your own additions, and
`auto` can be combined with them:

```sh
export LANTERN_EVASION='{"headers":{"auto":true,"X-Engagement":"ERO-2026-118"}}'
```

Your headers win: an auto header is skipped when you supply the same name.

## TLS stack and HTTP/2

`tls: rustls` and `http2: true` ask the client layer to build alternate
clients — a separate client pair per (TLS stack, HTTP/2) combination,
cached, so switching profiles mid-run does not rebuild clients per request.

One honest note about this build: **both toggles currently compile to the
native-TLS stack and default version negotiation**. This build's reqwest
is compiled without the rustls and HTTP/2 features, so requesting them
warns once in the log and proceeds with native TLS:

```
tls=rustls requested but reqwest was built without a rustls backend; using the native-tls stack for the rustls client pair
http2=true requested but reqwest was built without the http2 feature; using default version negotiation
```

The keys are real, the profile is stored faithfully, and the fallback is
loud, not silent — when the reqwest features flip, the toggles start
biting with no configuration change. Until then, treat `tls` and `http2`
as declared intent.

## What the profile does not touch

- **Host binaries.** `nmap`, `ffuf`, `hydra` and friends run as sandboxed
  child processes with their own flags; the EvasionProfile shapes
  Lantern's in-process HTTP only. Pace those tools with their own options.
- **Budgets.** Per-host and total request caps are enforced separately,
  before pacing — the profile slows requests, it never raises a cap.
- **Evidence.** Pacing, rotation, and header families change nothing about
  what is captured: every exchange is still recorded with hashes.

## Two shapes

Quiet recon — read like a browser, never hurry:

```sh
export LANTERN_EVASION='{"ua_pool":"browser","headers":"auto","pacing":"human","delay_ms":250,"jitter_ms":250}'
```

Aggressive scanning inside a maintenance window — fast but still a floor:

```sh
export LANTERN_EVASION='{"ua_pool":"custom","user_agents":["Mozilla/5.0 (X11; Linux x86_64) Lantern/0.9"],"delay_ms":50,"rate_per_host_per_sec":20}'
```

Set the variable, run the engagement, and `lantern`'s log shows the
profile decisions — including any fallback warnings — so the traffic
shape you ran is always reconstructible afterwards.
