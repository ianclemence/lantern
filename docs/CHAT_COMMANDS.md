# Chat command wiring

How a keystroke becomes an action in `lantern chat`, and how that compares
with Codex and the installed OpenCode CLI. The goal is that every command has
one obvious route, Enter does what it says, and deleting a session never
leaves a surprising placeholder behind.

## Entry points

```text
main.rs
  Cli (clap)
    ├─ prompt-first: `lantern "…"`  -> run::prompt_first
    ├─ `lantern run`                -> run::run
    ├─ `lantern chat`               -> chat::run -> chat::ui_loop
    └─ other subcommands            -> misc / hunt / extras / prefs / …
```

`chat::run` checks that stdin is a terminal, loads the session, then runs
`ui_loop` on a blocking thread. Flows run on their own thread and send
`ProgressEvent`s into the UI.

## Key routing order

`chat::handle_key` is a single dispatcher with overlays first:

1. **Approval card** (`ui.approval`) owns every key.
2. **Session picker** (`ui.session_picker`) owns every key.
3. **Help overlay** (`ui.show_help`) owns every key.
4. **Composer and palette** handle the rest.

That order matters: an overlay must never leak a key into the composer. The
tests around `approval_keys_decide_or_move`, the session picker tests, and the
help tests pin it.

## Command palette

Typing `/` opens the palette. The palette is a filter over `COMMANDS` in
`crates/lantern-cli/src/chat.rs`.

| Key | Action |
|---|---|
| Up / Down | Move the selection |
| Enter | **Run the highlighted command immediately** |
| Tab | Complete the highlighted command into the composer |
| Esc | Dismiss the palette and clear the line |

A command with `needs_args: true` is the one exception to immediate Enter: it
is completed with a trailing space (`/target `) so the operator can type the
argument. Running it with no argument can only print a usage notice.

A partial name plus an argument is normalized to the selected command before
dispatch: `/tar example.com` runs `/target example.com`, not an unknown `tar`.
This is the Codex rule: Enter dispatches, Tab completes. It is covered by
`enter_runs_the_highlighted_command_and_tab_completes_it`.

## Slash commands

| Command | Arguments | Action |
|---|---|---|
| `/help` | none | Open the key/command overlay |
| `/target` | host or URL | Set the session target |
| `/scope` | comma-separated hosts/CIDRs | Set the session scope |
| `/roles` | role list or `clear` | Set the fixed pipeline roles |
| `/offensive` | `on` / `off` | Set the active-testing grant for this session |
| `/dry-run` | `on` / `off` | Use the scripted provider |
| `/steps` | number or `clear` | Cap steps per role |
| `/auto` | `on` / `off` | Switch autonomous vs fixed pipeline |
| `/effort` | level or `default` | Set and persist reasoning effort |
| `/model` | `[provider:]model` | Show or switch the model |
| `/models` | none | Discover models from configured endpoints |
| `/status` | none | Session, flow, finding, memory rollup |
| `/memory` | none | Memory counts by layer |
| `/skills` | none | List embedded skills |
| `/new` | `[title]` | Start or reuse an empty session |
| `/sessions`, `/resume`, `/continue` | none | Open the session picker |
| `/rename` | title | Rename the current session |
| `/delete-session` | `[id]` | Delete the current or named session |
| `/flows` | none | List recent flows |
| `/reports` | none | List published reports |
| `/delete` | `flow-id yes` | Delete a flow |
| `/clear` | none | Clear the transcript |
| `/quit` | none | Exit chat |

`run_command` is the single dispatch table for these. A command that is listed
in `COMMANDS` but absent from `run_command` fails the
`palette_lists_every_implemented_command` test.

## Session lifecycle

### Startup

`ui_loop` resolves the active session in this order:

1. `--session <id>` (explicit)
2. `-c` / `--continue` (most recently updated)
3. otherwise, an existing welcome-only placeholder is reused
4. otherwise, a new `Untitled` row is created

After resolving, `prune_pristine_sessions` removes *other* welcome-only
placeholders. This is what stops repeated `lantern chat` launches from
accumulating empty `Untitled` rows.

A session is **pristine** only when all of these hold:

- title is `Untitled` or `New session`
- no target and no scope
- transcript is empty or exactly one assistant welcome entry

A session with a user turn, a tool event, a target, a scope, or a custom title
is never pruned.

### New session

`/new` reuses the current row when it is pristine, optionally renaming it.
Otherwise it creates a new row. Repeated `/new` on an empty session therefore
does not create a pile of duplicates.

### Delete current session

Codex deletes the current thread and returns to its command center. Lantern
does the equivalent:

1. delete the row;
2. switch to the newest surviving session;
3. if the database is empty, create a row named `New session`;
4. prune any other welcome-only placeholders.

Deleting a non-current session simply removes it and prunes other empty
placeholders. The old behavior created a new `Untitled` row every time the
current session was deleted, which made the delete look like it had failed.

Covered by:

- `deleting_the_current_session_switches_to_the_newest_remaining`
- `deleting_the_only_session_creates_a_clearly_new_row`
- `pristine_placeholders_are_pruned_but_real_sessions_survive`
- `new_session_reuses_a_pristine_current_session`

## Session picker

`/sessions` opens a filterable list. The picker owns the keyboard:

| Key | Action |
|---|---|
| Up / Down | Move |
| Enter | Switch to the selected session |
| `n` | New session |
| `d` twice | Delete the selected session |
| Esc | Clear the filter, then close |
| typing | Filter by title, target, or id |

Deleting from the picker calls the same `delete_session` path, so the
current-session and placeholder rules are identical.

## Codex and OpenCode comparison

### Codex

- Commands are a `SlashCommand` enum with a presentation order, descriptions,
  inline-argument support, and availability rules.
- The slash popup's **Enter dispatches** the selected command; **Tab completes**
  it. A command that needs arguments opens its own argument UI.
- `/delete` asks for confirmation, deletes the thread, then returns to the
  command center instead of creating a fresh thread.
- The composer has explicit submit keys, queue-vs-submit semantics, paste
  handling, and a separate argument popup.

Lantern now matches the part that caused the visible bugs: Enter dispatches,
Tab completes, and deleting the current session switches to a real surviving
session instead of manufacturing an `Untitled` one.

### OpenCode CLI (installed v2.3.2)

- TUI command names found in the installed binary include `/help`, `/new`,
  `/model`, `/sessions`, `/editor`, and `/exit`.
- Its CLI exposes `session` management and `--continue` / `--session`, matching
  the same session-continuity model Lantern uses.
- The binary is a single compiled artifact, so the comparison here is
  behavioral rather than source-level.

## How to add a command

1. Add a `PaletteCmd` to `COMMANDS` with `name`, `desc`, and `needs_args`.
2. Add the matching arm to `run_command`.
3. Add the command to `docs/CHAT_COMMANDS.md`.
4. Extend `palette_lists_every_implemented_command` if the command needs a
   dry-run argument.
5. Add a behavior test, not just a listing test.

The runtime rule is unchanged: a chat command can change session settings,
but scope and the active-testing gate are still enforced by every tool call.
