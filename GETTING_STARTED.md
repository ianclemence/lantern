# Getting started

This guide covers installation, configuration, the first assessment, and how
to read the results. Example output comes from the reference aarch64 Debian 13
machine; values vary with the host and provider.

> Assess only systems you are authorized to test. A run is limited by
> `--scope` before a tool runs, and `--offensive` is a second, independent
> gate. The full safety section is in the [README](README.md#safety).

## 0. What you need

| Requirement | Details |
|---|---|
| Host | Linux (tested on aarch64 and x86_64) |
| Toolchain | Rust 1.85+ (`cargo`), OpenSSL headers, `git`, `gcc`/`make` |
| Network | for the model endpoint and for provisioning during the first setup |
| `sudo` | optional; without it, setup reports what it would install and continues |
| A model key | for hosted providers; local providers such as Ollama do not require one |
| Authorization | for every system you assess |

Debian/Ubuntu toolchain in one line:

```sh
sudo apt install build-essential libssl-dev pkg-config
```

## 1. Clone and build

```sh
git clone https://github.com/ianclemence/lantern.git
cd lantern
make          # release build
make test     # full test suite; uses the scripted provider and makes no API calls
```

If `cargo` is not on `PATH` yet, prefix with `export PATH="$HOME/.cargo/bin:$PATH"`
(or call `~/.cargo/bin/cargo` directly).

The build produces `target/release/lantern`. Its size depends on the toolchain
and enabled features, and its version comes from `Cargo.toml`.

## 2. Run setup

```sh
./target/release/lantern setup
```

It performs three steps, in this order: model configuration, host tools, and
the binary link.

### Model configuration (interactive setup asks three questions)

```
  AI provider
     1) DeepSeek         https://api.deepseek.com
     2) OpenAI           https://api.openai.com/v1
     ...
    16) Custom endpoint  your own URL
    choose 1-16:
```

Setup then asks for the model. It fetches the endpoint's live model list,
uses the preset shortlist as a fallback, and accepts `m` to type any model
name. Finally, it asks for the key, reads it with terminal echo disabled, and
makes one short completion request to verify the key before storing it:

```
  testing DeepSeek / deepseek-flash
  [warn]    llm http 401 Unauthorized: ...your api key: ****0001 is invalid...
    save it anyway? [y/N]
```

In this example, verification failed. Setup asks before saving a key that
cannot reach its endpoint, and the error message redacts the key value.

What it writes:

| file | contents |
|---|---|
| `~/.config/lantern/credentials` | the key, mode `0600` - never in the database, logs, traces or reports |
| `~/.config/lantern/config.json` | provider, model, endpoint - no secret |

### With no terminal attached

Without a terminal, setup cannot prompt. It uses the values already present
in `LANTERN_LLM_PROVIDER`, `LANTERN_LLM_MODEL`, `LANTERN_LLM_BASE_URL`, and the
provider's key variable, verifies them with one request, and stores them. If
the environment does not provide everything required, setup writes nothing
and reports the missing variable:

```
  [skip]    AI provider: no terminal here - export DEEPSEEK_API_KEY; run `lantern setup` in a terminal to be walked through provider, model and key
```

For example, `KEY=... lantern setup < /dev/null` configures the installation
non-interactively. Running `lantern setup < /dev/null` without the required
variable leaves the configuration unchanged.

### The tools, then the binary

1. Distribution packages: `nmap`, `sqlmap`, `nikto`, `hydra`, `tcpdump`,
   `bubblewrap`, `gobuster`, and `amass`. Setup installs only missing packages
   and only when passwordless `sudo` is available.
2. John the Ripper (jumbo) built from source, providing 328 formats.
3. Nuclei, using the release binary for the host architecture, plus a sparse
   clone of the CVE templates (4,348 files, 33 MB).
4. testssl.sh, installed from a shallow clone because it has no compiled
   release.
5. Metasploit Framework, from its signed repository package.
6. Impacket tools and kube-hunter (`GetUserSPNs.py`, `GetNPUsers.py`,
   `crackmapexec`, `bloodhound-python`, and `kube-hunter`) through
   `pip3 install --user`.
7. A symlink to the `lantern` binary in `~/.local/bin`, so a new terminal can
   run `lantern` directly. If that directory is not on `PATH`, setup prints
   the export line instead of modifying shell startup files.

Each provisioning command runs through the audited executor and produces one
audit row. Running `lantern setup` again is safe: tools that are already
present report `ok`, and nothing is downloaded again.

## 3. Verify

```sh
lantern doctor
```

```
  device    : 4 cores, aarch64
  memory    : 8.5 GiB total, 5.9 GiB available, swap 2.1 GiB
  disk      : 6.55 GB free of 30.79 GB (floor keeps 0.0 GB free)
  generation: deepseek / deepseek-flash @ https://api.deepseek.com [ok]
  embeddings: ollama nomic-embed-text @ http://127.0.0.1:11434 - 768-dim
  tools     : 26 native, allowlist: nmap sqlmap nikto hydra tcpdump nuclei msfconsole john bwrap testssl.sh gobuster amass GetUserSPNs.py GetNPUsers.py crackmapexec bloodhound-python kube-hunter
  runtime   : concurrency 3 | task timeout 120s | child 512 MB / 60 CPU-s | token budget 6000
  warnings  : none
```

The command completes in well under a second. If `warnings` reports a missing
generation key, live runs are limited to `--dry-run` until a key is configured.

## 4. Your first run

Start with the scripted pipeline. It uses the same flow structure but makes no
model calls:

```sh
lantern run --dry-run --target example.com --scope "example.com"
```

The run completes quickly, writes a report, and incurs no API cost.

**Then run the read-only assessment.** `--scope` is the hard boundary. The
autonomous engine is the default for a prompt-first run:

```sh
lantern "Check TLS and headers on example.com"
```

The same engine can be started explicitly, with concurrency controls:

```sh
lantern run --autonomous --workers 2 --rounds 4 \
            --target example.com --scope example.com
```

`lantern run` without `--autonomous` uses the fixed six-role pipeline. Add
`--pipeline` to a prompt-first instruction for the same behavior.

If the target resolves through a CDN or changes addresses, add the resolved
addresses to `--scope` as `/32` entries, for example after checking them with
`getent ahosts example.com`:

```sh
lantern run --target example.com \
            --scope "example.com, 203.0.113.10/32, 203.0.113.11/32"
```

This pins the hostname check to the addresses you intended. The model and tool
counts depend on the instruction and the target. `--dry-run` prints an estimate
before a real run.

**When the engagement authorizes active testing:**

```sh
lantern run --target 10.10.5.4 --scope 10.10.5.0/24 --offensive
```

`--offensive` enables the tools marked as active in the tool table, including
`sqlmap`, `hydra`, `nuclei`, and `msfconsole`. Each call remains scope-checked
and is logged with its full argument array.

Common variations:

```sh
lantern run ... --roles researcher,pentester   # subset of the fixed pipeline
lantern run ... --steps 4                      # cap model steps per role
lantern run ... --interactive                  # roles may ask a question
LANTERN_OPERATOR_ANSWER="yes" lantern run ...  # answer unattended
lantern run ... --autonomous --workers 2       # goal/intent engine
lantern "Check TLS and headers on example.com, defensive only"
lantern "Assess shop.example.com for the OWASP Top 10"
lantern "Assess example.com" --pipeline        # fixed pipeline from a prompt
lantern chat                                   # autonomous conversational UI
```

Prompt-first runs (`lantern "..."`) and `lantern chat` infer the target and a
narrow scope from the instruction. Explicit `--target` and `--scope` on
`lantern run` take precedence. The full instruction is stored with the flow.
The goal pass uses it, and fixed-pipeline roles see its beginning, so a
35-section framework fits within the 6,000-token working set. Before anything
runs, an intent card summarizes what Lantern understood.

A prompt can narrow `--offensive`, but it cannot enable it. If the instruction
asks for exploitation without the flag, Lantern performs reconnaissance and
reports that the flag is required. If the flag is set and the prompt is
defensive only, the prompt takes precedence. This rule also applies to text
the agent retrieves from a page, not only to operator input.

Within that limit, a prompt can influence the fixed pipeline's budget. Roles
named by the instruction's vocabulary are selected unless `--roles` is passed
explicitly. A role whose territory the instruction repeatedly mentions can
earn up to four additional tool-calling steps over its default; the
`roles` and `step budget` lines in the intent card report the result. A single
mention of a topic such as GraphQL, IAM roles, Kerberoasting, JWT, or
container escape is enough to direct the pentester role's attention there.
Repeating keywords cannot create an unbounded budget, and an explicit
`--steps` value remains the hard ceiling. This budget shaping applies when the
fixed pipeline is used (`lantern run` or `--pipeline`).

The autonomous engine has its own controls. `--workers` sets how many intents
run concurrently, `--rounds` caps planner rounds, `--intent-turns` caps model
turns for one intent, and `--noise-ms` spaces tool calls to the same host. A
goal closes only when a finding or observed fact is backed by a live captured
exchange; `lantern graph <flow-id>` and `lantern evidence <flow-id>` expose the
graphs and captures.

The instruction can also shape how the model is told to reason. Lantern
detects an engagement profile from the same vocabulary (web application, API,
internal Active Directory, cloud, or network) and adds a short profile-specific
addendum to the system prompt. The addendum names the appropriate taxonomy
(OWASP, MITRE ATT&CK, CIS, or the standard used by that engagement type) and
lists checks this build cannot perform. This lets the model report a missing
capability instead of describing a GraphQL or IAM-policy check it did not
perform. Instructions without a strong signal receive no addendum.

`chat` provides the same engine in a full-screen terminal interface. It keeps
the conversation in the session transcript while showing status, current role
or worker, tool activity, and an input line. `/target`, `/scope`, `/roles`,
`/offensive`, `/dry-run`, and `/steps` configure the session. `/auto on` and
`/auto off` switch between the autonomous engine and the fixed pipeline; the
default is autonomous. Any other input is treated as an instruction. If the instruction requests active testing and the session does
not permit it, an inline approval card appears: `1` allows it for one flow,
while `2` or Esc keeps reconnaissance. A line typed during a flow steers the
next model call: it joins the working set and cross-role memory, so the running
worker and later planners can act on it. Esc or Ctrl-C cancels the in-flight
model or tool call, and the flow reports `aborted` with the work completed so
far. Roles cannot pause for questions in chat, so flows run non-interactively
there.

## 5. Reading the results

```sh
lantern flows                       # ID, status, target, created, and scope
lantern graph flw_...               # goals, assets, and exploration nodes
lantern evidence flw_...            # captured request/response evidence
lantern evidence flw_... --id 7     # one exchange in full
lantern reports                     # published reports, newest first
lantern report flw_1a0eb8865620000  # Markdown to stdout
lantern report flw_1a0eb8865620000 --out report.md
```

Each completed flow also publishes a report at
`reports/<target>/<timestamp>_<flow>.md` in a source checkout (gitignored),
or `~/lantern-reports/...` for an installed build. The report is assembled
from the database and records what the run actually did: status, model steps,
tool invocations, token usage, and context peak. Rendering does not make a
model call:

```
- Status: completed

## Summary

0 finding(s), 0 tool invocation(s), 2 model step(s), 2,468 in / 112 out tokens.

Context peaked at 91 of 6,000 tokens: 0 summarization(s), 0 budget stop(s).
```

## 6. Token and context output

```
model   : 2,468 in / 112 out tokens - $0.0008
context : peak 91 / 6,000 tokens, 0 summarization(s), 0 budget stop(s)
```

Tokens come from the endpoint's usage block, so the token line is always
printed. Cost is printed only when token prices are configured:

```sh
export LANTERN_PRICE_INPUT_PER_MTOK=0.27   # USD per million input tokens
export LANTERN_PRICE_OUTPUT_PER_MTOK=1.10  # USD per million output tokens
```

Without these variables, the token line appears without a cost. A
`--dry-run` reports an estimate based on message and tool-schema counts; no
request is sent.

Use the following table when interpreting the output:

| Output | Action |
|---|---|
| `budget stop(s)` above 0 | A role reached `LANTERN_TOKEN_BUDGET` before finishing. Increase the budget. |
| Frequent `summarization(s)` | The working set is being compressed often. Increase the budget if the model's context is inexpensive. |
| Cost is higher than expected | Use fewer roles (`--roles`), a lower `--steps` value, or a less expensive model. |
| `usage not reported` | The endpoint does not report token usage per call, so the token count is unavailable. |

The defaults used by these lines are:

| Setting | Default | Basis |
|---|---|---|
| Steps per role | orchestrator 1, planner 1, researcher 6, coder 2, pentester 6, reflector 1 (17 maximum) | The reference read-only run used 16 of the 17 available steps. |
| Context budget | 6,000 tokens (compress at 4,500, keep 1,500) | A call starts at 721-3,193 tokens before the conversation, depending on the role. Each role pays only for the schemas of the tools in its focus list (`Registry::defs_for`), not the full registry. `cargo test -p lantern-agent --test measure_prompts -- --nocapture` prints the current per-role numbers. |
| `LANTERN_TASK_TIMEOUT_SECS` | 120 seconds for the sandboxed analysis script | The longest recorded script took 33 ms and produced no timeouts. This is a safety limit, not a target. |

The first run with a real key establishes the cost baseline. Use the table
above to adjust settings from measured values.

## 7. Ongoing operation

```sh
lantern gc      # compress artifacts, prune traces and logs, vacuum when low on space
lantern delete flw_abc123 --yes   # remove one flow immediately, without waiting for retention
```

`/new` in `lantern chat` starts a fresh session without leaving chat. It
clears the target, scope, roles, offensive setting, dry-run setting, and step
limit for the next engagement, without changing any recorded flow.
`/delete <flow-id> yes` removes a flow from chat in the same way as the CLI
command. See [Sessions: create, switch, read, update,
delete](README.md#sessions-create-switch-read-update-delete) for the full
session lifecycle.

The precedence order is **environment > files in `~/.config/lantern` > preset
defaults**.

| Goal | Action |
|---|---|
| Change the provider permanently | Run `lantern setup` again, or set `LANTERN_LLM_PROVIDER=groq`. |
| Override only the model | `LANTERN_LLM_MODEL=llama-3.3-70b-versatile lantern run ...` |
| Share configuration across machines | Point `LANTERN_CONFIG_DIR` at a shared directory. |
| Run without a key | Use the `ollama` or `custom` provider. |
| Work offline | Set `LANTERN_OFFLINE=1`. Network steps are skipped, and `--dry-run` still works. |

Run state is stored under `~/.local/share/lantern`: the SQLite database,
audit traces, logs, artifacts, and per-flow working directories. Reports are
published separately under `reports/<target>/` in a checkout (gitignored),
or `~/lantern-reports/<target>/` for an installed build, named for the target
and creation time. `lantern reports [--open]` lists them. `LANTERN_DATA_ROOT`
moves the state root, and `LANTERN_REPORTS_DIR` moves the report folder.
`lantern reports` prints the report folder, and `lantern doctor` prints the
state root and current usage.
