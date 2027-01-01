# Getting Started

Welcome to Lantern. This guide takes you from an empty machine to your first
completed assessment: building the binary, running the setup wizard,
configuring a model provider, and launching a campaign you can watch live in
the terminal.

Everything here works against the real binary — every command in this
document is runnable as written.

> **Authorization first.** Assess only systems you are authorized to test.
> Every run is limited by `--scope` before a tool executes, and active
> testing is a second, independent gate (`--offensive`). Targets outside the
> scope are refused, not warned about.

## What you need

| Requirement | Details |
|---|---|
| Host | Linux (tested on aarch64 and x86_64) |
| Toolchain | Rust 1.85+ (`cargo`), OpenSSL headers, `git`, `gcc`/`make` |
| Network | for the model endpoint, and for provisioning during setup |
| `sudo` | optional; without it, setup reports what it would install and continues |
| A model key | for hosted providers; Ollama and other local providers need none |
| Authorization | for every system you assess |

On Debian or Ubuntu, one line installs the build toolchain:

```sh
sudo apt install build-essential libssl-dev pkg-config
```

## Build

```sh
git clone https://github.com/ianclemence/lantern.git
cd lantern
make          # release build
make test     # the full test suite; uses the scripted provider, zero API spend
```

If `cargo` is not on `PATH` yet, prefix commands with
`export PATH="$HOME/.cargo/bin:$PATH"`. The build produces
`target/release/lantern`. Verify it:

```sh
./target/release/lantern version
```

```
lantern 0.11.0
target      aarch64-linux
provider    numes:deepseek/deepseek-v4.1-flash-1214-abliterated
data root   /home/ianclemence/.local/share/lantern
database    /home/ianclemence/.local/share/lantern/lantern.db
```

## Run the setup wizard

```sh
./target/release/lantern setup
```

Setup asks the three questions that need operator input — provider, model,
and API key — and provisions everything else. It fetches the provider's live
model list, reads the key with terminal echo disabled, and makes one short
completion request to verify the key before storing it.

What it writes:

| File | Contents |
|---|---|
| `~/.config/lantern/credentials` | the key, mode `0600` — never in the database, logs, traces, or reports |
| `~/.config/lantern/config.json` | provider, model, endpoint — no secret |

For example, to use the `numes` gateway, answer `numes` at the provider
prompt (or export `NUMES_API_KEY` before setup and setup picks it up). Every
provider preset names its own key variable: `NUMES_API_KEY` for numes,
`DEEPSEEK_API_KEY` for DeepSeek, `OPENAI_API_KEY` for OpenAI, and so on.

Setup then provisions the host tools in order: distribution packages
(`nmap`, `sqlmap`, `nikto`, `hydra`, `tcpdump`, `bubblewrap`, `gobuster`,
`amass`), John the Ripper built from source, Nuclei with its CVE templates,
testssl.sh, Metasploit, and the Impacket Python tools. Finally it symlinks
`lantern` into `~/.local/bin`. Re-running setup is safe: installed tools
report `ok` and nothing downloads twice.

> [!TIP]
> Running in CI or a script with no terminal? Setup reads
> `LANTERN_LLM_PROVIDER`, `LANTERN_LLM_MODEL`, `LANTERN_LLM_BASE_URL`, and the
> provider's key variable from the environment, verifies them with one
> request, and stores them. With an incomplete environment it writes nothing
> and names the missing variable.

## Confirm you are ready

```sh
lantern doctor
```

```
  device    : 4 cores, aarch64
  host      : ghost / Debian GNU/Linux 13 (trixie) / kernel 6.18.65
  memory    : 8.4 GiB total, 5.8 GiB available, swap 2.1 GiB
  disk      : 1.14 GB free of 30.79 GB (floor keeps 0.00 GB free)
  generation: numes / deepseek/deepseek-v4.1-flash-1214-abliterated @ https://api.numes.ai/api/v1 [NUMES_API_KEY (environment)]
  embeddings: ollama nomic-embed-text @ http://127.0.0.1:11434 - 768-dim
  tools     : 75 native, allowlist: nmap sqlmap nikto hydra tcpdump nuclei msfconsole john bwrap testssl.sh gobuster amass ...
  runtime   : concurrency 3 | task timeout 120s | child 512 MB / 60 CPU-s
  warnings  : none
```

`warnings: none` means you are clear to run live. If the key is missing,
`--dry-run` still works — the whole pipeline runs against a scripted
provider, so you can learn Lantern with zero API cost.

## Your first campaign

Start with a dry run. It exercises the full flow structure without a model
call:

```sh
lantern run --dry-run --target example.com --scope example.com
```

Then a live, read-only assessment. The prompt-first form infers the target
and scope from your instruction:

```sh
lantern "Check TLS and headers on example.com"
```

You will see the assessment unfold live: goals decompose from your
instruction, workers claim intents, tool calls stream in as they run
(`✓ http_probe · 65ms · 200 OK`), and facts and findings land on the shared
graph. When the flow ends, Lantern prints the summary and publishes a report.

The scripted form gives you explicit controls:

```sh
lantern run --target example.com --scope example.com
```

> [!TIP]
> If the target sits behind a CDN or rotates addresses, resolve it first and
> pin the addresses in scope. `--scope "example.com, 203.0.113.10/32"` keeps
> the hostname authoritative while catching DNS drift.

**When your engagement authorizes active testing**, add the second gate:

```sh
lantern run --target 10.10.5.4 --scope 10.10.5.0/24 --offensive
```

`--offensive` enables the active tools — `sqlmap`, `hydra`, `nuclei`,
`msfconsole`, the credential sprayers, and more. Each call is still
scope-checked and logged with its full argument array. A prompt can narrow
this permission, but it can never grant it.

## The chat TUI tour

```sh
lantern chat
```

Chat is a full-screen terminal interface for the same engine. The things to
know on first contact:

- **The composer** at the bottom is where you type. It grows to eight visual
  lines, then scrolls. Enter sends; Shift+Enter inserts a newline.
- **The TEAM sidebar** shows the workers running right now, named by their
  domain (`worker-owa-spray`, `worker-mysql-plane`), plus live activity.
- **The palette** opens when you type `/`. Filter with typing, complete with
  Enter or Tab. `/target example.com`, `/scope example.com`,
  `/offensive on`, and `/help` are the four to learn first.
- **Streaming** renders model text as it arrives, tool calls collapse into
  counted rows when repeated (`xss_probe ×3`), and `ctrl+o` expands grouped
  tool output, `ctrl+t` expands collapsed thinking.
- Anything that is not a slash command is an instruction. Type
  "Check TLS and headers on example.com" and a flow starts in this session.

A line typed while a flow runs steers the next model call — it joins the
working set, so the running worker and later planners act on it.

## Read the results

```sh
lantern flows                       # every flow: id, status, target, scope
lantern graph flw_...               # goals, assets, exploration nodes
lantern evidence flw_...            # captured request/response exchanges
lantern evidence flw_... --id 7     # one exchange in full
lantern reports                     # published reports, newest first
lantern report flw_... --out r.md   # Markdown from the database
```

Each completed flow publishes a report at
`reports/<target>/<timestamp>_<flow>.md`. Rendering makes no model call: the
report is assembled from SQLite, so it says exactly what the run did —
status, steps, tool invocations, token usage, and every finding with its
bound evidence.

A real one, from the brb.bi bank assessment (trimmed):

```
- Status: completed

## Summary

2 finding(s), 90 tool invocation(s), 104 model step(s), 1.36M in / 31.6k out tokens.

67 assets discovered, 77 captured exchanges bound to findings,
2/2 goals proven through the live-traffic evidence gate.
```

## Where to next

- [Core Concepts](core-concepts.md) — how goals, intents, facts, findings,
  and the evidence contract fit together. Read this before your second run.
- [Reconnaissance](recon.md) — the read-only toolset, tool by tool.
- [Tutorials](tutorials.md) — six complete scenarios with the actual
  commands, including a multi-target bank-sector engagement.
- [The TUI](tui.md) — everything `lantern chat` can do.
