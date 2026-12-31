# The TUI

`lantern chat` is the full-screen terminal interface for the same engine
that prompt-first runs use — sessions persist, flows stream live, and every
keystroke has one obvious route. This page is the deep-dive; the quick tour
lives in [Getting Started](getting-started.md).

```sh
lantern chat                # start or resume
lantern chat -c             # resume the most recent session
lantern chat --session ses_...   # resume a specific one
```

## The layout

```
┌─────────────────────────────────────────────┬──────────────┐
│ transcript                                  │ sidebar      │
│  You    assess finbank.bi this evening      │  TEAM        │
│  Lantern Decomposing goals…                 │  worker-     │
│  ✓ http_probe · 65ms · 200 OK               │  owa-spray   │
│  ✓ tls_inspect · 112ms · mail cert          │  worker-     │
│  ⋮                                          │  mysql-plane │
│                                             │  ACTIVITY    │
├─────────────────────────────────────────────┤  elapsed     │
│ composer                                    │  tokens      │
└─────────────────────────────────────────────┴──────────────┘
```

- The **transcript** renders assistant prose as markdown: headings,
  emphasis, inline code, links, quotes, rules, bullet/ordered/task lists,
  and fenced code in its own band. Malformed markdown is shown as data,
  never interpreted as styling that could break the layout.
- The **TEAM sidebar** repeats what the activity bar shows — the active
  role or worker, current action, live step and token counts, elapsed time —
  which matters most when you have scrolled back through a busy run.
- The **composer** grows one row per wrapped or explicit line, up to eight
  visual lines, then scrolls internally. Enter sends; Shift+Enter or Ctrl+J
  inserts a newline; a pasted multi-line prompt keeps its line structure.

## Sessions

A chat session is a persisted conversation, not just live settings: its
title, working configuration (`target`, `scope`, `roles`, `offensive`,
`dry-run`, `steps`), and full transcript live in SQLite. Leave and resume
freely.

```sh
lantern session list --limit 20
lantern session new --title "Q1 finbank assessment"
lantern session show ses_...
lantern session rename ses_... "new title"
lantern session delete ses_... --yes
lantern session export ses_... --out session.md
```

Inside chat, `/sessions` (aliases `/resume`, `/continue`) opens a picker of
sessions, newest first: ↑/↓ to choose, Enter to switch, `n` for a new
session, `d` twice to delete, typing to filter, Esc to close. `/new [title]`
starts a new session immediately; the old one keeps its transcript.

Housekeeping is automatic: repeated `lantern chat` launches reuse the
welcome-only placeholder instead of accumulating empty `Untitled` rows, and
a session with a user turn, a tool event, a target, a scope, or a custom
title is never pruned.

## Streaming

Model text arrives as tokens and renders as it arrives — one open block per
actor, with a caret while the block is still being written. The rules that
keep a multi-worker run readable:

- **Tool calls** appear with their primary argument
  (`http_probe http://127.0.0.1:8765/`), then get replaced in place by the
  result: `✓ tool · 65ms · 200 OK`.
- **Tool re-runs collapse** into one counted row keyed on (worker, tool,
  target): `xss_probe ×3`. Re-runs against *different* targets keep separate
  rows, so grouping never hides which host was tested.
- **Thinking** renders as a single collapsed line while streaming;
  `ctrl+t` expands it.
- **Delegated sub-tasks** nest under their parent:
  `↳ researcher delegates: "..."`, tools indented one level, closed by
  `↳ ✓ sub-task done · N step(s)`.
- **Autonomous runs** show goal decomposition, new intents, worker claims,
  recorded facts, findings, and goal proofs as they happen.
- Scrolling up never yanks you back to the tail; follow re-engages only on
  your own actions (End, submitting a line, session switch).

## The worker view

A busy run streams several workers at once into one transcript. When you
need to read a single worker's story, click its row in the **TEAM**
sidebar — the transcript narrows to that worker's stream, marked with a
`▸` on the sidebar row and a `▸ worker-owa-spray — esc=main` badge in the
header. The stream renders exactly like the main transcript: same
markdown, same tool rows with timing, same collapsing — only the filter
differs.

| Action | Result |
|---|---|
| click a TEAM row | enter that worker's stream |
| click the same row again | return to the main transcript |
| `ctrl+tab` | cycle to the next worker (or enter the first from the main view) |
| `Esc` | return to the main transcript |

Entering and leaving announces itself in the transcript as a system line
(`viewing worker-owa-spray — Esc or click again returns to the main
session`), so a recording of the session shows when you were reading a
worker and when you were reading the room. The view is transient — it is
a lens on the live transcript, not a separate session, and nothing you
see there is filtered out of the flow record.

## Tool grouping and expansion

`ctrl+o` expands grouped tool output — the accumulated results of collapsed
re-run rows — and collapses it again. `ctrl+x` copies. The transcript's
links open in the browser on click.

## The command palette

Typing `/` opens the palette: a filter over every implemented command.
Up/Down moves, Enter or Tab completes the highlighted command into the
composer (the **next** Enter sends it), a click completes without running,
Esc dismisses. A command typed in full dispatches immediately, and a partial
name with arguments is normalized — `/tar example.com` becomes
`/target example.com`.

The commands that shape a session:

| Command | Action |
|---|---|
| `/target <host>` | set the session target |
| `/scope <hosts>` | set the session scope (comma-separated) |
| `/offensive on` / `off` | the active-testing grant for this session |
| `/auto on` / `off` | autonomous engine vs fixed pipeline (default: autonomous) |
| `/steps <n>` | cap steps per role |
| `/model`, `/models`, `/effort` | model and reasoning-effort control |
| `/status`, `/memory`, `/skills` | state rollups |
| `/flows`, `/reports`, `/delete <id> yes` | flow history |
| `/new`, `/sessions`, `/rename`, `/delete-session` | session lifecycle |
| `/clear`, `/help`, `/quit` | the rest |

> [!TIP]
> When an instruction requests active testing and the session doesn't permit
> it, an inline approval card appears: `1` allows it for one flow, `2` or
> Esc keeps reconnaissance. The grant is per-flow — the session default
> never silently changes.

## `@files` and bash mode

- **`@path` mentions** expand inline with the file's contents — drop a scope
  file or a findings JSON straight into the prompt. A prompt token that
  names an existing file (e.g. an engagement host list) also loads its hosts
  into the session scope automatically.
- **`!command`** runs a shell command and shows the result; **`!!command`**
  runs it and inserts the output into the composer for the model to see.
  Same escape hatches you'd expect, same audit trail as everything else.

## Steering, aborting, editing

- **Steering:** a line typed while a flow runs joins the working set and
  cross-role memory, so the running worker and later planners act on it.
  `alt+enter`/`alt+up` manage the steering vs follow-up queues, with queue
  depths shown in the activity bar.
- **Aborting:** Esc aborts the in-flight model or tool call and restores
  queued text; the flow reports `aborted` with the work completed so far.
  `ctrl+c` clears first, and a second press exits. `ctrl+d` exits only when
  the composer is empty.
- **Editing:** full readline-grade composition — word moves and deletes,
  kill ring (`ctrl+y` / `alt+y`), jump-to-char, external editor, suspend,
  mouse click/drag/selection with word double-click, and history that
  behaves at the visual-line boundaries.

Keybindings are named and rebindable: `/hotkeys` shows the map, and
`keybindings.json` rebinds actions. Kitty keyboard negotiation is supported.

## Model and effort

`ctrl+p` cycles models; `/model` shows or switches; `/models` discovers
what each configured endpoint serves; `/effort` sets reasoning effort
(`off` through `max`, or `default`) and persists it. The setting applies to
every role and worker in the session.

## A chat flow, end to end

```
$ lantern chat
/ target finbank.bi
/ scope finbank.bi, www.finbank.bi
/ offensive on
/ Assess the Exchange and PRTG surfaces; stay lockout-safe
```

The flow decomposes into goals, workers spawn with domain names
(`worker-owa-spray`, `worker-prtg-login`), tools stream with results, and
the TEAM sidebar tracks each one. When goals are proven through the
live-traffic evidence gate, the flow closes and the report path prints.
That sequence — target, scope, grant, instruction — is the whole ceremony;
everything after it is Lantern's job.
