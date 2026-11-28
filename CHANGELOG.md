# Changelog

All notable changes to lantern are recorded here. The release script reads the
entry for the version being released, so the heading format matters:
`## [X.Y.Z] - YYYY-MM-DD`.

## [0.1.17] - 2026-11-28

### Added

- **A live, streaming transcript.** Each model step, tool call (with its
  arguments), tool result (with duration) and delegated sub-task now arrives
  as its own progress event and is rendered while it happens. Model text from
  consecutive steps accumulates into one streamed block with a blinking caret;
  a running tool shows an animated braille spinner and is replaced in place by
  its result (`✓ tool · 142ms · 200 OK`). The activity bar above the composer
  shows a sliding pulse, the active role, action, step/tool/token counts and
  elapsed time.
- `lantern reports [--open]` and `/reports` in chat list published reports.
  Reports now live in `~/lantern-reports/<target>/<timestamp>_<flow>.md`
  instead of being buried under the hidden data root. `LANTERN_REPORTS_DIR`
  overrides the location.

### Changed

- Restyled the TUI after the ratatui showcase conventions: rounded panels,
  aligned role gutters, quiet user-message bands, key-hint badges, status
  pills, a subtle selection highlight in the palette and session picker, and
  a structured sidebar (`TARGET`, `SCOPE`, `RUNNING`, `ACTIVITY`, `LAST RUN`,
  `BUDGET`, `KEYS`).
- Role progress is quieter: `planner started` / `planner finished` rather than
  duplicated glyphs, and default intent/offensive notices are only shown when
  the instruction actually changes them.

### Fixed

- The running tool line no longer leaves a stale "running" entry after it
  finishes; results replace the live line in place.
- Deleting a flow removes its published report from the new location as well
  as the legacy `reports/<flow>.md`.

## [0.1.16] - 2026-11-28

### Changed

- **Prompt-first is now the only conversational entry point.** The separate
  `lantern ask` subcommand is gone. Use `lantern "assess example.com"` (flags
  such as `--dry-run`, `--offensive`, `--steps`, `--target`, `--scope` work
  after the instruction) or `lantern chat`. Target, a narrow scope and the
  roles implied by the instruction are inferred automatically; explicit flags
  still win.
- In chat, a bare instruction also infers the target/scope (`assess
  example.com` just runs). `/target` and `/scope` remain overrides.
- Palette Enter now **completes** a partially typed command (`/sta` →
  `/status`) instead of executing it; only an exact command name, or one with
  its argument, runs.

### Fixed

- **TUI corruption and ghost text.** Stderr tracing logs were writing over the
  alternate screen mid-frame, and panes were not cleared between frames. Chat
  and prompt-first runs now keep file logging but disable the console layer,
  and the whole surface is cleared before each draw.
- The chat welcome and help explain that the target is inferred.

## [0.1.15] - 2026-11-28

### Fixed

- **Typing and Enter are reliable again.** The event loop drained input with
  `event::poll(Duration::ZERO)`, which dropped the first event of each burst.
  It now reads one event per timed poll (50 ms), so every key and Enter reaches
  the composer. Verified in a real tmux terminal with fast multi-character
  input, command submission and session switching.
- **Session slash commands are wired into the palette.** `/sessions`,
  `/resume`, `/continue`, `/rename` and `/delete-session` were implemented but
  missing from the command table, so Enter rejected them as “no matching
  command”. All five are now listed and resolve.
- The session picker accepts typed filters (title, target or id); a refused
  switch/new no longer leaves the picker holding the keyboard; help dismisses
  on any key; wide picker rows no longer run the id into the timestamp.

## [0.1.14] - 2026-11-28

### Added

- **Persistent chat sessions**, modelled on OpenCode's session lifecycle:
  - `lantern chat` creates a new session per launch; `/new [title]` starts one
    while keeping the previous conversation in history.
  - `/sessions` (aliases `/resume`, `/continue`) opens a picker; ↑↓ choose,
    Enter switch, `n` new, `d` twice to delete, Esc close. Switching restores
    the saved transcript and working configuration.
  - `/rename <title>` and `/delete-session [id]`; deleting the current session
    creates a fresh one.
  - CLI: `lantern session list|new|show|rename|delete|export`,
    `lantern chat -c` (most recent) and `lantern chat --session ses_...`.
  - Schema v5 stores session title, target, scope, roles, mode, steps and
    transcript in SQLite; flows started from chat record their session id.
- `lantern status` reports the session count.

### Fixed

- Documentation/tool consistency: engagement-profile prompts now describe the
  GraphQL/OpenAPI, BloodHound and cloud-bucket tools accurately; README role
  and tool tables include skill/triage tools and the persisted-session
  lifecycle; GETTING_STARTED no longer pins a stale build size/version.
- CLI output no longer panics on a closed pipe (`lantern session show | head`).
- Host-tool listings no longer print the offensive gate twice.

## [0.1.13] - 2026-11-28

### Fixed

- **Paste now works.** The alternate screen enables crossterm bracketed paste,
  handles `Event::Paste` (previously dropped by the event match), drains all
  queued events before redrawing instead of one event per frame, and inserts
  the payload at the cursor without submitting. Multi-line paste is flattened
  to one line, tabs become spaces, control characters are stripped, and the
  payload is truncated at a UTF-8 boundary at the instruction cap.
- **Responsive layout for phone-sized terminals** (Termius/mobile SSH):
  breakpoints at 72 and 92 columns, a compact one-line header, no sidebar
  below 92 columns, a shorter composer that never sacrifices the input line,
  full-width palettes and modals, and wrapped/scrollable help.
- Help is scrollable on short terminals (↑↓/PgUp/PgDn/Home/End).
- Narrow transcript entries drop the role label column so the message keeps
  readable width.

### Added

- Fuzzy command search (subsequence, fzf-style): `/mdl` finds `model`,
  `/st` finds `status`/`steps`; prefix matches sort first.

## [0.1.12] - 2026-11-28

### Fixed

- **Command palette scrolling.** The palette now uses ratatui's stateful
  `ListState`, so the list shifts to keep the selected command visible instead
  of letting the highlight move off-screen. Its height follows the available
  space, the title shows the visible window (`10–18 of 18`), and PgUp/PgDn,
  the mouse wheel and Up/Down all move through long lists.
- **Disappearing cursor.** The input cursor is now positioned at the end of the
  frame, after every overlay, so a palette, transcript repaint or sidebar draw
  cannot hide it. It is intentionally suppressed only while the help or
  approval modal owns the screen.
- **Transcript scrolling.** Added a right-edge scrollbar (`ScrollbarState`),
  mouse-wheel scrolling, and kept PgUp/PgDn/Home/End with a follow indicator.

## [0.1.11] - 2026-11-28

### Changed

- **`lantern chat` rebuilt as a full-screen ratatui interface.** A status header
  (brand, model#effort, target, scope, mode, live role/steps/tools/timer), a
  scrollable transcript, an operation sidebar (target/scope, activity trail,
  last-run usage and report, budget, key map), and a rounded composer with a
  placeholder. Adds a command palette overlay, a centred approval modal, a help
  overlay (`?`/F1), PgUp/PgDn/Home/End transcript navigation with a follow mode,
  a running spinner, and graceful handling of a failed flow worker. Every
  session command, steering behavior and safety gate is unchanged.

## [0.1.10] - 2026-11-28

### Changed

- The reverse-engineering tool's name appears only inside its skill, where its
  installation and usage belong. README, changelog and the skill index describe
  it generically.

## [0.1.9] - 2026-11-28

### Changed

- Documentation and embedded skill text no longer name upstream repositories;
  all required credits, licenses and change notices live only in
  `THIRD_PARTY_NOTICES.md`.

## [0.1.8] - 2026-11-28

### Added

- **Full offensive-security library port.** All 85 skills and their 126
  companion files (references, scripts, templates), all 16 command playbooks,
  the 85-entry report corpus index and the evaluation fixtures are embedded
  and served by `skill_list`/`skill_load` and `lantern skills list|show`.
  `skill_load` now accepts nested companion paths and the runtime gives skill
  results room in the working set instead of the 700-character tool clip.
  Required credit, license and change notice are recorded in
  `THIRD_PARTY_NOTICES.md`.
- **Engagement state and scope**: `lantern engagement init|list|show`,
  `lantern scope import` for JSON and text scope documents (fail-closed on
  ambiguous entries), persisted under the data root with an evidence folder.
- **Recon inventory**: `lantern recon NAME --manifest FILE [--live]` builds a
  deduplicated, ranked inventory, maps every asset to its attack classes, and
  writes `inventory.json` plus `arsenal.md`. Live mode performs one bounded
  HTTP GET per URL (title/server/status); no crawling or active testing.
- **Validation and reporting**: `lantern verify-findings` applies the
  seven-question gate, scope membership, evidence quality, duplicate
  fingerprints and severity discipline, and records verdicts in the
  engagement; `lantern draft` renders `report.md`; `lantern metrics` reports
  coverage and findings; `lantern chain` orders findings by severity and
  dependency.
- **Offline evaluation**: `lantern eval` runs the embedded classifier and
  gate fixtures and fails on a mismatch.
- **Credential scanning**: `lantern token-scan FILE` reports credential-shaped
  strings with redacted values.
- **Program intelligence**: `lantern intel program <handle>` reads HackerOne
  structured scope with read-only API credentials;
  `lantern intel duplicates <query>` searches the embedded corpus and skill
  descriptions for a known duplicate pattern.
- **Autopilot**: `lantern autopilot` runs an auto-classified focused hunt.
- `lantern skills list` shows 105 entries (4 core skills, 85 ported playbooks,
  16 command playbooks).

### Changed

- Version 0.1.8; layout of `skills list` groups core, ported and command
  playbooks.

## [0.1.7] - 2026-11-28

### Changed

- **The 20% free-space floor is now off by default.** `LANTERN_DISK_FLOOR_PERCENT`
  defaults to `0`; the guard still exists and can be re-enabled with any value
  from `1` to `50`. The data-root cap, log cap and vacuum thresholds are
  unchanged and remain the primary storage controls.
- The generation provider table now covers the same providers the rest of the
  fleet uses: DeepSeek, OpenAI, Anthropic, Gemini, OpenRouter, Groq, Mistral,
  xAI, Qwen/DashScope, Moonshot/Kimi, Zhipu/GLM, NVIDIA NIM, Shengsuanyun,
  vLLM and Ollama.

### Added

- **`lantern update`**: fetching, verifying and installing a published release.
  The checksum list must carry a valid Ed25519 signature under a key embedded
  in the binary; the binary must hash to the signed entry; the staged binary
  must report the tag's version; the swap is atomic and keeps `lantern.prev`
  for rollback. A release that fails verification is refused, never replaced
  by a source build. `--check`, `--dry-run`, `--force`, `--version` and
  `--notes` are available.
- **`lantern verify`**: prove that the running binary is byte-identical to the
  signed asset of its own release, without changing anything.
- **`lantern-release`** crate: `keygen`, `checksums`, `sign` and `verify`, with
  the verification logic shared by the signer and the updater so the two cannot
  drift.
- **`scripts/release.sh`**: build each architecture, sign the checksum list,
  verify it exactly as `lantern update` will, check the binary's reported
  version, tag, publish through `gh`, prune old release builds, and clear the
  Rust cache when the card is genuinely tight.
- **Built-in skills**, embedded in the binary and loaded on demand through
  `skill_list` / `skill_load` (progressive disclosure: the prompt carries an
  index, not the bodies):
  - `security-audit`: source-first audit methodology — reconnaissance, a
    coverage ledger, coverage-led hunting, candidate validation, independent
    record verification, structured findings and target-neutral reporting,
    with companion material for memory safety, AI/LLM targets, web protocols,
    client-side code, supply chain, cloud/deployment, RPC/messaging, resource
    exhaustion, data isolation, desktop/mobile/local IPC and validation.
  - `reverse-engineering`: how to use a local reverse-engineering engine for
    shipped binaries,
    firmware, archives, JavaScript/Electron apps, Android packages and managed
    assemblies, and how to convert its Evidence into lantern findings.
  - `socratic-tutor`: structured operator training with a skill map, spaced
    review and a final assessment.
- **`offensive-testing`** skill: an authorised adversary-simulation workflow
  with a seven-question triage gate and per-class playbooks covering web
  application and client-side classes, API and modern stacks (GraphQL, gRPC,
  IDOR, shadow APIs, Next.js/Node/Spring/ASP.NET/Laravel/SharePoint), identity
  protocols, cloud/IAM/Kubernetes/CI-CD/supply chain, mobile and endpoint,
  AI/agentic systems (prompt injection, tool abuse, RAG and memory poisoning,
  model supply chain), and validation/reporting.
- **Engagement features**: `lantern hunt <class>` runs a focused flow with the
  matching playbook; `lantern triage` applies the seven-question gate to a
  candidate (also available to the agent as `triage_finding`); `lantern
  surface` ranks an attack-surface inventory and maps each entry to playbook
  classes; `lantern diff` reports what a recon snapshot added or removed;
  `lantern classify` maps one asset to its classes.
- **`lantern skills`** (`list`, `show`) and **`lantern audit`**
  (`validate-findings`, `validate-ledger`) to inspect the built-in skills and
  validate the audit artifacts against the embedded report schema.
- **Layered memory** (L0 → L1 → L2 → L3): every role and tool appends raw
  observations; a consolidation pass distils them into durable atoms with
  priority and provenance, groups them into scenes, and refreshes a persona
  profile. Extraction is incremental (a per-scope cursor), semantic duplicates
  are suppressed, and retrieval fuses keyword and vector ranks (Reciprocal Rank
  Fusion) with a small priority/recency lift. `lantern memory` exposes
  `list`, `search`, `stats`, `consolidate`, `export` and `forget`.
- **Reasoning effort**: `/effort` in `lantern chat` (also `/thinking` and
  `/variants`), `lantern model effort`, and `LANTERN_EFFORT`. One normalized
  level maps to each provider's documented control: DeepSeek `thinking` +
  `reasoning_effort`, OpenAI-compatible `reasoning_effort`, OpenRouter
  `reasoning.effort`, Qwen `enable_thinking` + `thinking_budget`,
  Moonshot/Zhipu `thinking`, and Anthropic adaptive `thinking` +
  `output_config.effort` (or a manual `budget_tokens` on 4.5-generation
  models).
- **Live model discovery**, mirroring the fleet's provider picker: each
  configured provider is asked for its own model list, results are cached for
  six hours and keyed to the credential that fetched them, failures are cached
  briefly, and the curated catalog is used — marked `catalog` — only when a
  provider cannot be reached. `lantern model` / `lantern model list` show the
  source; `lantern model use provider:model` switches and persists.
- **CLI surfaces**: `lantern status` (one-screen readiness and usage rollup),
  `lantern version` (build and platform detail), `lantern state export|import`
  (flows, findings, events and memory as one JSON document) and `lantern
  memory`.
- Kaya-style chat chrome: the status line carries the model and effort, the
  footer carries the same command/quit hints, and the `/` palette lists the
  same categories of session controls.

### Fixed

- Embedding-provider failures fall back to keyword retrieval without
  poisoning later calls for the rest of the process.
- Schema migration from v3 adds the layered-memory columns without touching a
  fresh database or failing on an already-migrated one.
