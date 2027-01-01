# Fixed-defect mapping

The CHANGELOG records 125 fixed-defect items. Each row maps to either a
property test that generates inputs or a documented counterexample: the old
broken behavior and the rule that replaced it. Property tests live in the
`bug_properties.rs` and `invariants.rs` suites or in their crate module.

| ID | Release | Fixed item | Property test or documented counterexample |
|---:|---|---|---|
| 001 | [0.7.21] - 2026-12-30 | Salvage turn and evidence bonus: the +2-turns bonus never actually extended | counterexample: a +2-turn bonus did not extend the live worker budget; regression test pins bonus extension |
| 002 | [0.7.21] - 2026-12-30 | Evidence backfill surfaced: facts and findings auto-bound to the last | counterexample: evidence was bound silently; facts and findings now mark auto-bound evidence |
| 003 | [0.7.21] - 2026-12-30 | Beacon collector validates its boundary: host_id charset + traversal check, | counterexample: beacon host_id accepted traversal and malformed auth; charset and prefix checks now reject it |
| 004 | [0.7.21] - 2026-12-30 | Chat transcript history survives: eviction archives up to 2,000 entries and | counterexample: evicted transcript entries were lost; an archived envelope now keeps up to 2,000 entries |
| 005 | [0.7.21] - 2026-12-30 | Scope DNS-metadata exemption tightened to canonical shapes (`_dmarc`, | property: scope_metadata_exemption_is_only_canonical |
| 006 | [0.7.21] - 2026-12-30 | Disk-budget reserve is a CAS loop; concurrent reserves can no longer | counterexample: concurrent reserve calls overshot the cap; CAS loop keeps reserved <= cap |
| 007 | [0.7.21] - 2026-12-30 | The daemon attaches finished jobs to the flow the job itself created | counterexample: daemon guessed the latest flow; it now uses the flow id returned by the run |
| 008 | [0.7.21] - 2026-12-30 | LLM stream failures retry like the non-stream path: connection errors and | counterexample: a pre-first-line stream failure did not retry; it now retries without duplicating deltas |
| 009 | [0.7.21] - 2026-12-30 | Anthropic non-streaming chat keeps thinking blocks (both paths converge). | counterexample: non-stream chat dropped thinking blocks; both paths now keep them |
| 010 | [0.7.21] - 2026-12-30 | Beacon ingest/status no longer demand `--offensive`: only `beacon_deploy` | counterexample: read-only beacon commands demanded --offensive; only deploy does |
| 011 | [0.7.20] - 2026-12-29 | **Doubled tool-argument streams on cumulative providers** | property: openai_stream_payload_sequence_assembles_regardless_of_grouping |
| 012 | [0.7.20] - 2026-12-29 | **Workspace test build for the no_std wasm core**: the Umber-Finch panic | counterexample: host wasm test build hit duplicate panic/read symbols; target gating fixed it |
| 013 | [0.7.20] - 2026-12-29 | **125 runner specs silently inactive**: specs written with `args` as a | counterexample: string args were dropped by serde; every spec now uses argv arrays |
| 014 | [0.7.20] - 2026-12-29 | Pentester role default step budget 6 → 14: six steps routinely cut the | counterexample: a 6-step budget cut the pentester off mid-verification; default is now 14 |
| 015 | [0.7.19] - 2026-12-16 | **Streaming render defects from the QA hunt.** Tool-call deltas were | property: rendering_is_total_and_width_bounded |
| 016 | [0.7.19] - 2026-12-16 | **Provider exhaustion no longer fails the flow.** When the model | property: transient_and_exhausted_classification_is_case_insensitive |
| 017 | [0.7.19] - 2026-12-16 | **Classified findings dedupe by apex domain.** The same classified issue | counterexample: sibling hosts produced 17 copies; classified findings now merge by apex host |
| 018 | [0.7.19] - 2026-12-16 | **SQLi boolean verdict anchored to baseline.** `sqli_probe` compared | counterexample: literal-search params false-positived; TRUE now matches baseline and FALSE differs |
| 019 | [0.7.19] - 2026-12-16 | **Token efficiency.** System prompts now lead with the byte-stable | counterexample: variable preamble led prompts; stable charter and cache markers now lead |
| 020 | [0.7.19] - 2026-12-16 | **Thinking flood coalesced.** Consecutive collapsed thinking from one | counterexample: each thinking turn made a row; consecutive thinking now coalesces |
| 021 | [0.7.18] - 2026-12-16 | **Streaming markdown rendering.** Tables now render as aligned columns | property: rendering_is_total_and_width_bounded |
| 022 | [0.7.18] - 2026-12-16 | **Viewport no longer yanked to the tail while streaming.** Transcript | counterexample: stream events yanked a scrolled viewport to the tail; follow re-engages only on operator action |
| 023 | [0.7.18] - 2026-12-16 | **User messages are labelled "You"** instead of the previous all-caps | counterexample: messages used an all-caps gutter label; they now read You |
| 024 | [0.7.17] - 2026-12-16 | **Session picker skipped every other row.** Kitty key-release events | property: normalize_key_matches_labelled_parsed_binding |
| 025 | [0.7.17] - 2026-12-16 | **Session picker `n`/`d` shortcuts** fired even mid-filter, making any | counterexample: typing n or d mid-filter moved the picker; shortcuts act only on an empty query |
| 026 | [0.7.17] - 2026-12-16 | **Palette selection** now resets when the query text changes (typing or | property: palette_search_is_stable |
| 027 | [0.7.17] - 2026-12-16 | **Mouse wheel** now drives the session picker while it is open (it | counterexample: wheel scrolled behind the open session picker; it now drives the picker |
| 028 | [0.7.16] - 2026-12-16 | **Assessment prompts no longer fall through to conversational refusals.** | property: inferred_scope_always_contains_the_target |
| 029 | [0.7.16] - 2026-12-16 | **Scope-from-file in chat.** A prompt token naming an existing file | counterexample: a scope file was not loaded from a prompt token; existing files now load scope and @path expands |
| 030 | [0.7.16] - 2026-12-16 | **Stream overdraw while scrolled up.** Appending to an older worker | counterexample: appending to an old block painted over scrolled rows; non-tail blocks are sealed |
| 031 | [0.7.15] - 2026-12-16 | **Streaming rendering slop.** Interleaved workers fragmented streamed | property: tool_finish_replaces_the_running_row |
| 032 | [0.7.15] - 2026-12-16 | **`js_analyze` no longer follows source maps by default.** Every JS | counterexample: js_analyze always fetched .map; it now reports the URL and follows only when asked |
| 033 | [0.7.15] - 2026-12-16 | **Duplicate header findings.** Prompts now enforce one finding per | counterexample: missing-header sets made a finding per sibling host; prompts now enforce one per issue and asset |
| 034 | [0.7.15] - 2026-12-16 | **Report layout.** Goals render as per-goal subsections (status, goal, | property: report_is_complete |
| 035 | [0.7.14] - 2026-12-16 | **Stale selection anchor** after line kills with an empty-selection | property: composer_cursor_boundary_under_full_op_algebra |
| 036 | [0.7.14] - 2026-12-16 | **Thinking-only streams suppressed the final answer text**; only text | counterexample: reasoning-only deltas suppressed final text; only text deltas mark a step streamed |
| 037 | [0.7.14] - 2026-12-16 | **Stream accumulators**: OpenAI-compat calls without an `index` folded | property: openai_stream_payload_sequence_assembles_regardless_of_grouping |
| 038 | [0.7.14] - 2026-12-16 | **Tool-call placeholder rows** merged two streaming calls and orphaned | property: tool_finish_replaces_the_running_row |
| 039 | [0.7.14] - 2026-12-16 | **Wrap-cache blindness**: length-only fingerprints froze same-length | property: incremental_cache_matches_a_full_rebuild |
| 040 | [0.7.14] - 2026-12-16 | **Post-abort steering loss**: lines typed during the abort window were | counterexample: lines typed during abort were dropped; they are rescued as follow-ups |
| 041 | [0.7.14] - 2026-12-16 | **Compaction failure** left a permanent "compacting…" row; the terminal | counterexample: compaction failure left a permanent row; completion is always emitted |
| 042 | [0.7.14] - 2026-12-16 | **Slash dispatch** was case-sensitive while completion was not | counterexample: /STATUS was treated as prose; slash dispatch is case-insensitive |
| 043 | [0.7.14] - 2026-12-16 | **History encoding** collided on a literal control character; control | counterexample: a literal control character collided in history encoding; non-newline controls are stripped |
| 044 | [0.7.13] - 2026-12-14 | **The no-progress early stop actually runs.** `autonomy.rs` declared | counterexample: no-progress rounds were never compared; two stalled rounds now stop the loop |
| 045 | [0.7.13] - 2026-12-14 | **Unit test:** `a_loop_with_no_progress_stops_after_two_rounds` proves a | counterexample: the original no-progress stop test was the regression counterexample |
| 046 | [0.7.12] - 2026-12-14 | **Portable host-tool tests.** `offensive_gate_refuses_without_flag` accepts a | counterexample: host tests assumed nmap/wlan0 on CI; tests now accept PATH/interface differences |
| 047 | [0.7.12] - 2026-12-14 | **Sandbox tests skip when `bwrap` cannot create namespaces.** The | counterexample: bwrap namespace refusal failed tests; the probe now skips on refusal |
| 048 | [0.7.12] - 2026-12-14 | **GitHub Actions CI.** `.github/workflows/ci.yml` runs | counterexample: CI lacked fmt/test/eval gates; workflow now runs all three |
| 049 | [0.7.6] - 2026-12-13 | **Prompt capability drift.** The web-app and API addenda no longer claim the | property: capability_matrix_only_names_real_tools |
| 050 | [0.7.5] - 2026-12-01 | **Partial runs stay partial.** The outer flow wrapper no longer overwrites | counterexample: the wrapper flattened partial to completed; partial status is preserved |
| 051 | [0.7.5] - 2026-12-01 | **Outcome panel no longer dumps a wall of repeated warnings.** Warnings are | counterexample: repeated warnings formed a wall; warnings are deduplicated and counted |
| 052 | [0.7.4] - 2026-12-01 | **A goal is proven only by evidence of its own class.** Proof scoring now | property: a_limitation_never_scores_as_proof |
| 053 | [0.7.4] - 2026-12-01 | **A run with open goals is `partial`, not `completed`.** `completed` is | counterexample: open goals still returned completed; completed now requires all goals proven or blocked |
| 054 | [0.7.4] - 2026-12-01 | **The round budget is a base, not a completion verdict.** While goals remain | counterexample: budget exhaustion ended a run while goals remained; status is now partial |
| 055 | [0.7.2] - 2026-12-01 | **Flow deletion is 3.5× faster.** Explicit child deletes with foreign keys | property: delete_cascade_is_exact |
| 056 | [0.7.0] - 2026-12-01 | **Probe reports quote the tool call.** A one-probe flow now records | counterexample: a one-probe flow omitted the tool call; the report now quotes it |
| 057 | [0.7.0] - 2026-12-01 | **SMTP implicit TLS and capability parsing.** Port 465/`--implicit-tls` reads | counterexample: port 465 did not imply implicit TLS; 465 and --implicit-tls now both do |
| 058 | [0.7.0] - 2026-12-01 | **Raw SSLv3 verdict.** When OpenSSL cannot send SSLv3, a raw ClientHello is | counterexample: an OpenSSL SSLv3 send failure became unknown; a raw ClientHello now yields a verdict |
| 059 | [0.7.0] - 2026-12-01 | **Redaction covers more shapes.** Query-string secrets, URL userinfo, known | property: redaction_removes_registered_secret |
| 060 | [0.7.0] - 2026-12-01 | **Report rendering is 162× faster at 1,000 findings.** The old attack-path | property: report_is_complete |
| 061 | [0.7.0] - 2026-12-01 | **README and repository description.** The "evidence-first" label is removed; | counterexample: README claimed evidence-first without a gate; wording now matches behavior |
| 062 | [0.6.11] - 2026-12-01 | **`tls_versions` exposes a primary `traffic_id`.** The per-version ids remain | counterexample: tls_versions had only per-version traffic ids; a primary traffic_id is now exposed |
| 063 | [0.6.9] - 2026-12-01 | **Goal decomposition no longer truncates the directive at 250 tokens.** Every | property: directive_condensing_keeps_prefix_and_marks_truncation |
| 064 | [0.6.9] - 2026-12-01 | **Reports separate findings from limitations and engine warnings.** An | property: event_limitation_markers_always_classify_as_limitations |
| 065 | [0.6.9] - 2026-12-01 | **Evidence redaction.** Captured request/response text masks assignment | property: redaction_removes_registered_secret |
| 066 | [0.6.9] - 2026-12-01 | **Scope hygiene.** Inferred scopes fold `www` to the apex and include both the | property: wildcard_matches_apex_and_subdomains_only |
| 067 | [0.6.9] - 2026-12-01 | **Planner and cost control.** Intents are deduplicated on a normalized key; | property: intent_key_is_idempotent |
| 068 | [0.6.9] - 2026-12-01 | **Finding dedup classes.** Django debug disclosure, public database ports, | counterexample: alias titles created duplicate findings; title classes now collapse |
| 069 | [0.6.8] - 2026-12-01 | **Goal decomposition cannot leave a flow with zero goals.** The fallback now | property: explicit_goals_are_unique |
| 070 | [0.6.8] - 2026-12-01 | **Thinking-mode budgets.** Goal decomposition, planner rounds, and workers | counterexample: thinking budgets were unbounded per call; each phase now carries a budget |
| 071 | [0.6.7] - 2026-12-01 | **Semantic finding deduplication.** Titles that describe the same | counterexample: semantically equal titles duplicated; normalized title keys now merge |
| 072 | [0.6.6] - 2026-12-01 | **Resolved IPs carry hostname provenance.** When an in-scope hostname | counterexample: an IP lost its hostname provenance; resolved addresses now retain it |
| 073 | [0.6.6] - 2026-12-01 | **Thinking-mode replies round-trip.** Assistant `reasoning_content` is now | property: openai_stream_payload_sequence_assembles_regardless_of_grouping |
| 074 | [0.6.6] - 2026-12-01 | **Reachability failures are limitations, not warnings.** Connection | property: event_limitation_markers_always_classify_as_limitations |
| 075 | [0.6.5] - 2026-12-01 | **Responsive multi-line composer.** The prompt box grows one row per wrapped | property: composer_cursor_boundary_under_full_op_algebra |
| 076 | [0.6.5] - 2026-12-01 | **Port scans accept the full TCP range.** `port_scan` now accepts 1-65535 | counterexample: port_scan rejected ports above 1024; it now accepts 1-65535 |
| 077 | [0.6.5] - 2026-12-01 | **Status line names the real actor.** A worker tool event after a planner | counterexample: a worker event was attributed to the planner; the status line names the real actor |
| 078 | [0.6.5] - 2026-12-01 | **Finding rows use finding IDs and one evidence count.** New findings emit | counterexample: new findings lacked stable ids; rows now show finding ids and one evidence count |
| 079 | [0.6.5] - 2026-12-01 | **Finding evidence is bounded and host-matched.** A report binds at most five | property: proof_requires_matching_live_traffic |
| 080 | [0.6.5] - 2026-12-01 | **Turn-limit warnings are only emitted when no evidence was produced.** A | counterexample: turn-limit warnings appeared even with evidence; they now require no evidence |
| 081 | [0.6.5] - 2026-12-01 | **Worker guidance for scope and transport.** Workers use in-scope hostnames | counterexample: workers used raw IPs; guidance now prefers in-scope hostnames |
| 082 | [0.6.4] - 2026-11-30 | **Command popup completion flow.** Enter, Tab, or a click on a palette row | counterexample: Enter/Tab/click completion paths diverged; all select the same palette row |
| 083 | [0.6.4] - 2026-11-30 | **Mouse clicks select palette rows.** Clicking a row completes it without | counterexample: clicking a palette row left it incomplete; click now completes it |
| 084 | [0.6.2] - 2026-11-30 | **Palette Enter runs the highlighted command.** Tab completes; Enter | counterexample: Enter completed instead of running; Enter runs, Tab completes |
| 085 | [0.6.2] - 2026-11-30 | **Deleting the current session no longer manufactures an `Untitled` row.** | counterexample: deleting the active session made Untitled; it now selects a real neighbor or empty state |
| 086 | [0.6.2] - 2026-11-30 | **Welcome-only sessions are reused and pruned.** A new `chat` launch reuses | counterexample: empty welcome sessions accumulated; they are reused and pruned |
| 087 | [0.6.1] - 2026-11-30 | **A finding proves only a goal it actually supports.** Live captured traffic | property: proof_requires_matching_live_traffic |
| 088 | [0.6.0] - 2026-11-30 | **Subdomain scope inference.** An instruction that says “and its subdomains” | property: inferred_scope_always_contains_the_target |
| 089 | [0.6.0] - 2026-11-30 | **Fail-closed proof matching.** Facts that record a testing limitation | property: a_limitation_never_scores_as_proof |
| 090 | [0.6.0] - 2026-11-30 | **Orphan tool replies after context trimming.** The autonomous worker now | property: summarizing_never_leaves_an_orphan_and_keeps_recent |
| 091 | [0.6.0] - 2026-11-30 | **`ask_operator` is hidden from non-interactive workers**, so chat runs no | counterexample: non-interactive workers saw ask_operator; it is now hidden |
| 092 | [0.6.0] - 2026-11-30 | The report now labels the context peak as request tokens with the | property: report_is_complete |
| 093 | [0.5.1] - 2026-11-30 | `lantern status` reports the full skill library (`4 core + 99 library`) | counterexample: status omitted core skills; status now reports the embedded library counts |
| 094 | [0.5.1] - 2026-11-30 | `lantern session list` uses the full 46-character session id column, so | property: session_rows_keep_the_full_id_and_clip_the_title |
| 095 | [0.5.1] - 2026-11-30 | Removed the near-duplicate `bb-local-toolkit` playbook. Its only unique | counterexample: bb-local-toolkit duplicated rules; it was removed and unique rules moved |
| 096 | [0.5.0] - 2026-11-30 | Consolidated the duplicate header-to-JSON helpers in `http_probe` and | counterexample: http_probe duplicated header helpers; they now have one implementation |
| 097 | [0.5.0] - 2026-11-30 | Capped crawl form and error lists so a hostile page cannot grow one tool | counterexample: hostile pages could grow form/error lists; both are capped |
| 098 | [0.4.0] - 2026-11-30 | Sanitized the four upstream playbooks that carried engagement-derived | counterexample: upstream playbooks leaked engagement data; they were sanitized |
| 099 | [0.4.0] - 2026-11-30 | Dropped the upstream `STUDY.md`: it described a 146-skill snapshot, was | counterexample: STUDY.md carried a stale 146-skill snapshot; it was removed |
| 100 | [0.4.0] - 2026-11-30 | Corrected the embedded-skill contract test and the README count for the | counterexample: embedded-skill count drifted; contract test and README now match |
| 101 | [0.2.4] - 2026-11-30 | Esc and Ctrl-C cancel the fixed pipeline's role, delegated, summarization, | counterexample: cancel did not reach an in-flight model/tool call; Esc/Ctrl-C now cancel all loops |
| 102 | [0.2.3] - 2026-11-29 | Esc and Ctrl-C now cancel an in-flight model or tool call in both the | counterexample: cancellation only stopped the loop after a step; in-flight calls now cancel |
| 103 | [0.2.3] - 2026-11-29 | Typing while an autonomous flow runs now steers the next model call and is | counterexample: input typed during an autonomous flow was ignored; it now steers the next model call |
| 104 | [0.2.3] - 2026-11-29 | The chat UI marks flows left `running` by a process that ended before it | counterexample: flows left running by a dead process looked live; chat now marks them interrupted |
| 105 | [0.2.1] - 2026-11-29 | Dry-run goal text uses the target rather than repeating the operator | property: inferred_scope_always_contains_the_target |
| 106 | [0.2.0] - 2026-11-29 | A partial finding is no longer possible: the finding row, traffic bindings, | property: finding_evidence_is_all_or_nothing |
| 107 | [0.1.17] - 2026-11-28 | The running tool line no longer leaves a stale "running" entry after it | property: tool_finish_replaces_the_running_row |
| 108 | [0.1.17] - 2026-11-28 | Deleting a flow removes its published report from the new location as well | property: delete_cascade_is_exact |
| 109 | [0.1.16] - 2026-11-28 | **Terminal corruption and stale text.** Stderr tracing logs were writing | counterexample: stderr logs wrote through the alternate screen; logs now go to the log file |
| 110 | [0.1.16] - 2026-11-28 | The chat welcome and help explain that the target is inferred. | counterexample: welcome/help did not say target inference can fail; copy now explains it |
| 111 | [0.1.15] - 2026-11-28 | **Typing and Enter input.** The event loop drained input with | property: composer_cursor_boundary_under_full_op_algebra |
| 112 | [0.1.15] - 2026-11-28 | **Session slash commands are wired into the palette.** `/sessions`, | counterexample: /sessions etc were missing from palette; all commands now share the palette path |
| 113 | [0.1.15] - 2026-11-28 | The session picker accepts typed filters for title, target, or ID. A failed | property: palette_search_is_stable |
| 114 | [0.1.14] - 2026-11-28 | Documentation/tool consistency: engagement-profile prompts now describe the | property: capability_matrix_only_names_real_tools |
| 115 | [0.1.14] - 2026-11-28 | CLI output no longer panics on a closed pipe (`lantern session show \| head`). | counterexample: closed stdout panicked; CLI writes now ignore broken-pipe errors |
| 116 | [0.1.14] - 2026-11-28 | Host-tool listings no longer print the offensive gate twice. | counterexample: host listings printed the offensive gate twice; the duplicate was removed |
| 117 | [0.1.13] - 2026-11-28 | **Paste support.** The alternate screen enables crossterm bracketed paste | property: paste_keeps_lines_drops_controls_and_is_bounded |
| 118 | [0.1.13] - 2026-11-28 | **Responsive layout for phone-sized terminals** (Termius/mobile SSH): | property: rendering_is_total_and_width_bounded |
| 119 | [0.1.13] - 2026-11-28 | Help is scrollable on short terminals (↑↓/PgUp/PgDn/Home/End). | counterexample: help taller than the terminal clipped; it now scrolls with arrow/PgUp/PgDn/Home/End |
| 120 | [0.1.13] - 2026-11-28 | Narrow transcript entries drop the role label column so the message keeps | property: rendering_is_total_and_width_bounded |
| 121 | [0.1.12] - 2026-11-28 | **Command palette scrolling.** The palette now uses ratatui's stateful | counterexample: long palettes clipped; palette windows now scroll statefully |
| 122 | [0.1.12] - 2026-11-28 | **Disappearing cursor.** The input cursor is now positioned at the end of the | property: composer_cursor_is_always_a_char_boundary |
| 123 | [0.1.12] - 2026-11-28 | **Transcript scrolling.** Added a right-edge scrollbar (`ScrollbarState`), | counterexample: long transcripts could not scroll; a right-edge scrollbar and scroll keys were added |
| 124 | [0.1.7] - 2026-11-28 | Embedding-provider failures fall back to keyword retrieval without | property: memory_caches_follow_add_update_touch_and_forget |
| 125 | [0.1.7] - 2026-11-28 | Schema migration from v3 adds the layered-memory columns without touching a | property: reopening_is_idempotent |

## Remaining implicit enum and parser variants

| Parser | Variants or aliases | Proof |
|---|---|---|
| `FlowStatus` | created, running, completed, failed, aborted, partial | `every_stored_enum_variant_round_trips_and_has_no_implicit_aliases` |
| `Severity` | info, low, medium, high, critical | `every_stored_enum_variant_round_trips_and_has_no_implicit_aliases`, `severity_normalization_is_total_and_prefix_driven` |
| `NodeState` | open, running, done, blocked, confirmed | `every_stored_enum_variant_round_trips_and_has_no_implicit_aliases` |
| `QueueStatus` | pending, running, done, failed | `every_stored_enum_variant_round_trips_and_has_no_implicit_aliases`, `claiming_queued_jobs_is_ordered_and_exclusive` |
| `RoleId` | orchestrator, planner, researcher, coder, pentester, reflector | `role_parsers_accept_only_canonical_names` |
| `Phase` | init, decompose, assess, verify, report, done | `phase_parsers_accept_only_canonical_names` |
| `Dialect` | openai, deepseek, openrouter, qwen, thinking_toggle, no_reasoning | `dialect_parsers_accept_only_canonical_names` |
| `Effort` | off/none/false/0, minimal/min, low, medium/med/default/auto, high, xhigh/x-high, max/ultra | `effort_aliases_map_to_one_canonical_variant` |
| `parse_target` | provider:model and provider/model, unknown keeps current provider | `model_targets_keep_unknown_slashes_in_the_model` |
| `parse_intent` | offensive, defensive, hints, boosts, contract | `parse_intent_is_deterministic`, `offensive_resolution_is_monotone`, `step_boosts_are_bounded_and_unique` |
| `severity_norm` | critical, high, medium, low, fallback info | `severity_normalization_is_total_and_prefix_driven` |
| `extract` findings | envelope, array, single object, fenced or prose | `finding_json_round_trips_through_prose_and_fences`, `finding_extraction_is_bounded_for_arbitrary_payloads` |
| `extract_json` | object or array after arbitrary prose | `extract_json_finds_objects_and_arrays_after_prose` |
| `Scope::parse` | host, wildcard, IPv4/IPv6 CIDR, metadata labels | `ipv4_membership_is_exact`, `ipv6_membership_is_exact`, `scope_metadata_exemption_is_only_canonical` |
| `safe_slug` | trimmed lowercase slug or rejection | `safe_slug_is_canonical_or_rejected` |
