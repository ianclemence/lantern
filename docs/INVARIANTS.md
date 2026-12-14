# Invariants behind the fixes

Every fixed defect in `CHANGELOG.md` with an expressible invariant is
represented by a test that states the general rule the defect violated. Pure
functions use `proptest`; lifecycle and terminal behavior use model-based or
scenario tests where a generator would only re-create the same state machine.
Terminal/process-boundary defects (alternate-screen corruption, closed pipes,
pty input bursts) are covered by the pty verification described in the
changelog and the existing UI tests, not by a generator. Test names are exact
and can be run individually.

## Map

| Fixed defect | Invariant | Test |
|---|---|---|
| CIDR scope bypass (`69341b2`) | A CIDR target is allowed iff the whole target range is inside one declared network; a plain address is allowed iff the reference bit test says so. | `cidr_target_is_a_subset`, `ipv4_membership_is_exact`, `ipv6_membership_is_exact` |
| Scope render drift | Re-parsing `Scope::render()` accepts exactly the same probes as the original. | `render_round_trip_preserves_membership` |
| Wildcard over-match | `*.example.com` covers the apex and true subdomains, never `notexample.com` or `example.com.evil`. | `wildcard_matches_apex_and_subdomains_only` |
| URL/port/trailing-dot shape | A URL, a port, or the DNS root dot never changes scope membership. | `fqdn_and_url_shapes_do_not_change_membership` |
| Flow-id collision (`c43acbf`) | The id encoding is injective over `(millis, pid, counter)` and preserves tuple order as text order. | `id_encoding_is_injective`, `id_order_matches_tuple_order` |
| Partial finding (`0.2.0`) | A finding row, every same-flow exchange binding, and every same-flow asset anchor are written together; invalid or cross-flow refs are never bound. | `finding_evidence_is_all_or_nothing` |
| Duplicate finding (`0.2.0`) | Same normalized title on the same asset is one finding; a second report binds new evidence. | `duplicate_findings_merge_and_bind_new_evidence` |
| Fail-closed proof (`0.2.0`) | A finding proves a goal only with a bound exchange whose host matches the finding asset. | `proof_requires_matching_live_traffic` |
| Delete cascade (`0.2.0`) | Deleting one flow leaves no owned row in any table and leaves a sibling flow unchanged. | `delete_cascade_is_exact` |
| Delete report (`0.1.17`) | Deletion removes the published report and the legacy report file. | `delete_flow_removes_the_published_and_legacy_reports` |
| Stale running tool (`0.1.17`) | A finish event replaces the running row in place; the entry ring never exceeds its cap. | `tool_finish_replaces_the_running_row`, `entry_ring_never_exceeds_cap` |
| Typing/Enter (`0.1.15`) | No edit sequence leaves the byte cursor past the end or inside a UTF-8 character. | `composer_cursor_is_always_a_char_boundary` |
| Approval default (`2779ea3`) | A freshly raised active-testing card selects deny; Esc denies and Enter cannot silently allow. | `approval_card_defaults_to_deny_not_allow`, `approval_keys_decide_or_move` |
| Empty reasoning reply (`bf397e5`) | A blank completion is retried once with more budget; a second blank is an error, never an empty plan. | `complete_asks_again_when_thinking_eats_the_whole_budget`, `complete_reports_a_model_that_never_answers` |
| Report counters (`bf397e5`) | A report quotes the measured steps and tool calls, falling back to rows only for older flows. | `summary_quotes_the_counters_recorded_at_completion`, `summary_falls_back_to_the_rows_when_no_counters_were_recorded` |
| Delegation bounds (`058bd8a`, `85657a6`) | A delegated task cannot use a tool the parent lacks, cannot delegate again, and cannot exceed the shared step budget; its events render nested. | `delegation_cannot_grant_a_tool_the_parent_does_not_have`, `delegation_cannot_delegate_itself`, `total_delegate_budget_is_enforced_across_calls`, `delegation_renders_as_a_distinct_nested_block` |
| Palette drift (`0.1.15`) | Every command that can run is listed; an exact no-argument command runs, a command that needs arguments completes instead. | `palette_lists_every_implemented_command` |
| Paste (`0.1.13`) | Paste is one line, control-free, and never exceeds the byte cap; it is an edit, never a submit. | `paste_is_flat_control_free_and_bounded` |
| Palette scrolling (`0.1.12`) | Search is deterministic and returns only matching commands; the selected row stays visible. | `palette_search_is_stable`, `palette_window_keeps_the_selection_visible` |
| Session persistence (`0.1.14`) | Every transcript field survives a JSON round-trip. | `transcript_json_round_trips` |
| Embedding failure (`0.1.7`) | A dead embedder degrades to keyword recall and is not retried for the rest of the process. | `a_dead_embedder_falls_back_to_keywords_once` |
| Schema migration (`0.1.7`) | Reopening a database is idempotent, leaves `user_version` current, and keeps every flow. | `reopening_is_idempotent` |
| Retention (`0.1.7`) | Compression and deletion touch only expired artifacts and never remove live ones. | `compress_then_delete_artifacts`, `artifacts_expiry_query` |
| Orphan tool reply (`bf397e5`) | A rendered window starts with the system prompt, never a bare tool reply, and keeps every request/reply pair. | `render_keeps_the_system_prompt_and_never_opens_with_a_reply`, `summarizing_never_leaves_an_orphan_and_keeps_recent` |
| Context budget | The rendered request fits the configured token budget. | `render_stays_inside_the_budget` |
| Tool-output clipping | A clipped string keeps the tail and never splits UTF-8. | `clip_keeps_the_tail_and_never_splits_utf8` |
| HTTP body cap | A body is never buffered past the cap; truncation is reported exactly when the body is larger. | `every_body_cap_pair_is_bounded` |
| Secret masking | A masked secret never contains the full secret. | `mask_never_returns_the_full_secret` |
| Dry-run goal (`0.2.1`) | A scripted goal names the target, not the operator instruction. | `a_scripted_run_creates_goals_intents_and_traces` |
| Abort (`0.2.3`, `0.2.4`) | An abort cancels an in-flight model call and is checked before the next call. | `abort_cancels_an_in_flight_model_call`, `abort_is_honoured_before_the_next_model_call` |
| Steering (`0.2.3`) | A queued line reaches the next model call and is drained from the queue. | `steering_reaches_the_next_model_call` |
| Interrupted flow (`0.2.3`) | Startup marks only `running` flows aborted, blocks their claimed intents, and is idempotent. | `interrupted_flows_are_abandoned` |
| Offensive resolution | A stated restraint wins over the flag; a request without the flag stays defensive. | `offensive_resolution_is_monotone` |
| Inferred target | The inferred scope always contains the inferred target. | `inferred_scope_always_contains_the_target` |
| Finding extraction | Arbitrary text never panics, never invents a finding, and every returned finding is bounded and in the stored vocabulary. | `extraction_is_total_and_bounded`, `extraction_never_invents` |
| Report completeness | A report contains every finding, every bound exchange, and every retest; an empty flow says so. | `report_is_complete` |
| Report repeatability | Writing the same report twice targets the same file and leaves a valid report. | `report_write_is_repeatable` |
| Subdomain scope inference (`0.6.0`) | An instruction naming subdomains widens the inferred scope to a wildcard that contains the apex and every subdomain; an IP never becomes a wildcard. | `subdomain_language_widens_the_inferred_scope`, `inferred_scope_always_contains_the_target` |
| Limitation-as-proof (`0.6.0`) | A fact containing a limitation marker is never proof, and an accepted fact scores at least the positive-evidence threshold. | `a_limitation_never_scores_as_proof`, `limitation_facts_cannot_prove_a_goal` |
| Orphan tool reply (`0.6.0`) | After any context-budget cut, the first message is the system prompt and every `tool` reply is preceded by the assistant call that requested it. | `every_budget_cut_keeps_tool_pairs`, `trimming_never_leaves_an_orphaned_tool_reply` |
| Missing security headers (`0.6.0`) | A 200 response missing X-Content-Type-Options, Referrer-Policy or Permissions-Policy becomes an informational finding bound to its traffic; no missing-header list means no finding. | `missing_security_headers_become_an_informational_finding` |
| Markdown safety (`0.6.0`) | Arbitrary text renders without panic and no rendered line exceeds the requested column; fences never leak as source markers. | `rendering_is_total_and_width_bounded`, `fenced_code_never_leaks_a_marker` |
| Report location (`0.6.0`) | A source checkout publishes into its gitignored `reports/` directory; an explicit `LANTERN_REPORTS_DIR` always wins; the path resolver never changes the file name. | `published_reports_are_visible_and_named_for_the_target` |
| Structured autonomous rows | Model-step counters never enter the transcript; a tool call is one row from start to finish; a worker finish merges with its start; repeated findings keep the first title. | `autonomous_events_render_as_typed_rows`, `repeated_findings_keep_their_title` |
| Incremental transcript cache | An incremental cache update produces exactly the same total as a from-scratch rebuild after streaming, tool, finding, system, and ring-drop operations. | `incremental_cache_matches_a_full_rebuild` |
| Non-HTTP evidence (`0.6.9`) | A PostgreSQL startup/auth exchange and an SMTP banner/EHLO/STARTTLS transcript are stored as traffic with a `traffic_id`; the PostgreSQL parser never panics on arbitrary bytes and the StartupMessage length always matches its bytes. | `parses_sasl_mechanisms`, `parses_cleartext_and_md5`, `parses_error_response`, `startup_length_always_matches`, `auth_parser_never_panics` |
| TLS version pinning (`0.6.9`) | A version-pinned ClientHello distinguishes a server refusal from client policy, and the default handshake reports the negotiated version, cipher, and chain result. | `classifies_errors_for_the_report`, `version_table_is_ordered_and_complete` |
| Incomplete TLS chain (NMB A1) | An HTTP request that fails strict verification is retried once with an explicitly marked diagnostic client; the app response is usable and `tls_verified=false` is never silent. | `only_deterministic_reads_are_cacheable`, `a_mod_ssl_400_is_not_the_application_layer` |
| Scope `*.www` (NMB A7) | A suggested scope folds `www` to the apex, covers the target and apex, and never emits `*.www.`; an explicit narrow wildcard produces a warning. | `suggested_scope_always_covers_its_target_and_never_keeps_www_wildcard`, `warns_about_a_wildcard_that_cannot_cover_the_apex` |
| Full directive goals (`0.6.9`) | Every explicit `host:port` and named class in a directive becomes a goal even when it appears far past the old 250-token clip; an existing goal with the same port covers it. | `explicit_goal_extraction_survives_far_past_250_tokens`, `an_existing_goal_covers_its_port` |
| Canary proof (`0.6.9`) | A canary verdict is `Present` only on exact substring containment, `NotConfigured` without a response or marker, and redaction is idempotent and removes assignment/Bearer secrets. | `contains_is_exactly_substring`, `verdict_never_reports_absent_without_text`, `redaction_removes_registered_secret` |
| IDOR proof (`0.6.9`) | The attacker session proves access only after the victim session returns the canary; a response without the marker is not proof; no canary means no verdict. | `idor_probe_only_proves_access_with_a_canary`, `idor_probe_proves_access_when_attacker_gets_the_canary`, `idor_probe_refuses_without_a_canary` |
| SQLi controls (`0.6.9`) | Injection is reported only on a control difference (boolean, time, or canary); a generic 500 alone is a symptom, and token normalization is idempotent. | `sqli_probe_requires_a_control_difference`, `sqli_probe_does_not_call_a_generic_error_injection`, `normalization_is_idempotent` |
| Report honesty (`0.6.9`) | A connection/TLS failure is a limitation, not an engine warning; an abandoned goal reads `blocked — retest required`; zero findings without an app-layer exchange says "surface not reached," not "secure". | `classifies_limitations_separately_from_engine_warnings`, `zero_findings_without_http_is_not_a_security_verdict`, `a_mod_ssl_400_is_not_the_application_layer` |
| Planner dedup (`0.6.9`) | Case and punctuation do not create a second intent; a different host does. | `intent_dedup_ignores_case_and_punctuation_but_not_host` |
| Tool-result cache (`0.6.9`) | Only deterministic read-only calls are cached; POST, SQLi, and IDOR probes always run again. A per-host request budget refuses the over-budget request and counts hosts independently. | `only_deterministic_reads_are_cacheable`, `per_host_request_budget_stops_a_runaway_planner` |
| Probe finding binding (`0.6.10`) | A probe finding is written only with the probe's own captured traffic; the all-or-nothing writer refuses a traffic id from another flow. | `finding_evidence_is_all_or_nothing`, `proof_requires_matching_live_traffic` |
| Probe report counter (`0.7.0`) | A one-probe flow records one tool invocation, never zero. | `probe_report_counts_the_tool_call` |
| Service probes (`0.7.0`) | MySQL/Redis/SSH/Docker/Kubelet/LDAP/RDP parsers are total over arbitrary bytes; each probe captures a traffic id and never submits a credential or data command. | `mysql_parser_never_panics`, `http_parser_never_panics`, `ssh_parser_never_panics`, `ldap_and_rdp_parsers_never_panic`, `redis_ping_distinguishes_auth`, `docker_probe_detects_anonymous_version` |
| SSLv3 raw verdict (`0.7.0`) | When the local TLS stack cannot send SSLv3, a raw ClientHello makes the server's fatal alert the verdict instead of a client limitation; a fatal alert is a refusal, a ServerHello is acceptance. | `raw_ssl3_clienthello_is_well_formed`, `raw_alert_classifies_protocol_refusal` |
| SMTP implicit TLS (`0.7.0`) | On port 465 (or `implicit_tls`), the banner/EHLO/STARTTLS/AUTH transcript is read over TLS; capability parsing uses the 3-digit code separator, not a space. | `smtp_tls_local_server_reports_auth_mechanisms` |
| Redaction coverage (`0.7.0`) | Query secrets, URL userinfo, known token prefixes, and cookie values are removed; structural fields and idempotence survive. | `redacts_query_url_cookie_and_prefixed_tokens` |
| Cost controls (`0.7.0`) | The flow-wide network cap refuses the over-budget operation; adaptive workers never exceed open intents; a flow stops when every goal is proven or blocked. | `flow_wide_request_budget_stops_across_hosts`, `all_goals_answered_only_when_every_goal_is_proven_or_blocked` |
| Causal attack graph (`0.7.0`) | A disclosure edge exists only from a disclosure/header finding to a database/auth surface on the same host; peers have no invented edge and the report is O(n) in findings, not O(n²). | `causal_graph_links_a_disclosure_to_the_database_it_names`, `causal_graph_does_not_invent_edges_between_peers` |
| Site diagnosis (`0.7.0`) | Every DNS/TCP/TLS/HTTP combination yields a non-empty layer verdict; a successful HTTP response is "reachable" even when the chain is unverified. | `classifies_each_layer`, `verdict_is_total` |
| Composer scroll (`0.7.0`) | Scrolling the prompt changes only the visible window, never the caret; typing returns to caret-follow; wheel-over-prompt scrolls the prompt, not the transcript. | `composer_scrolls_inside_the_prompt_without_moving_the_caret`, `mouse_wheel_over_the_composer_scrolls_the_prompt_not_the_transcript` |
| Secret grammar (`0.7.2`) | A token is classified as a known prefix, JWT, high-entropy opaque value, or not-secret; safe structural values (`True`, a database name, a timestamp) are counterexamples. | `secret_classifier_has_useful_counterexamples` |
| Goal-evidence class (`0.7.4`) | Only evidence from the goal's own class (ports/TLS/files/auth/DNS/injection/versions) can prove it; cross-class keyword overlap is rejected. | `port_goal_is_not_proven_by_a_tls_fact`, `goal_class_separates_tls_auth_files_and_injection` |
| Partial runs (`0.7.4`) | A flow with any open goal is `partial`; `completed` requires every goal proven or blocked. The outer wrapper never flattens `partial` back to `completed`. | `open_goals_make_the_flow_partial_not_completed`, `outer_wrapper_does_not_flatten_partial_to_completed` |
| Prompt caret (`0.7.5`) | Up/Down move the caret by visual line; at the first/last line they fall back to history; Home/End are visual-line operations; clicking maps a cell to a byte boundary. | `vertical_movement_follows_visual_lines_and_preserves_column`, `up_at_first_line_falls_back_to_history_not_wrap`, `click_maps_to_a_byte_and_double_click_selects_a_word`, `home_and_end_are_visual_line_operations` |
| Prompt selection (`0.7.5`) | Shift/arrow and drag extend a selection; typing or backspace replaces/deletes it; the released selection remains. | `selection_replaces_and_deletes_cleanly`, `drag_extends_and_release_keeps_the_selection` |
| Outcome panel (`0.7.5`) | Warnings are grouped in first-seen order; the flow id and report path are shortened so they fit a narrow chat panel; a partial run never reads completed. | `warnings_are_grouped_in_first_seen_order`, `report_label_keeps_target_and_file`, `flow_id_is_shortened_for_the_outcome_panel`, `outer_wrapper_does_not_flatten_partial_to_completed` |
| No-progress guard (`0.7.13`) | Two consecutive rounds with no new fact, finding, completed intent, or claimed intent stop the autonomous extension early and emit the reason. | `a_loop_with_no_progress_stops_after_two_rounds` |
| SSO probe (`0.7.11`) | A test `redirect_uri` replaces the existing query parameter rather than duplicating it; `oauth_redirect` accepts only a 3xx `Location`/body that points at the test host; `saml_metadata` flags `WantAssertionsSigned="false"` and a missing signing key. | `query_parameter_is_replaced_not_duplicated`, `saml_metadata_flags_unsigned_assertions_and_missing_key`, `oauth_probe_flags_an_accepted_foreign_redirect_uri`, `oauth_probe_accepts_a_rejected_redirect_uri`, `saml_probe_reports_weak_metadata` |
| Injection diff (`0.7.10`) | XSS is `executable` only for an unescaped tag in an HTML/JS response; SSTI is `evaluated` only when the computed `49` appears and the literal payload does not; auth `bypass` requires the canary in the test response (or an identical body) and a successful authorized baseline. | `xss_probe_requires_an_unescaped_reflection`, `xss_probe_rejects_an_escaped_reflection`, `ssti_probe_requires_the_computed_result`, `ssti_probe_rejects_a_literal_echo`, `auth_compare_denies_when_the_test_session_is_rejected`, `auth_compare_flags_a_bypass_when_the_canary_leaks` |
| Reproduce-twice (`0.7.9`) | A finding whose bound exchange replays identically twice stays `open`; a non-matching or failed replay becomes `needs-review`; the body hash is stable and distinguishes bodies. | `a_reproducible_finding_stays_open`, `an_unreproducible_finding_is_downgraded`, `hash_is_stable_and_distinguishes_bodies`, `two_matching_replays_confirm`, `one_mismatched_replay_denies` |
| Trace (`0.7.9`) | The export carries the flow, checkpoint, events, findings, goals, and traffic; replay lists the checkpoint and events in order; an unknown flow errors. | `export_contains_flow_checkpoint_and_events`, `replay_is_chronological_and_names_the_phase`, `unknown_flow_is_an_error` |
| Model retry (`0.7.8`) | A transient 429/5xx/timeout is retried with backoff; a 400/401 is not; `RetryPolicy::immediate` never sleeps. | `transient_errors_are_classified`, `transient_model_failure_is_retried`, `permanent_model_failure_is_not_retried`, `backoff_grows_then_caps` |
| Model routing (`0.7.8`) | Decompose/plan route to the fast model and work/validate to the strong model; the override is per request, not global. | `call_class_routes_to_fast_or_strong_model`, `cheap_classes_are_the_planning_ones` |
| Structured output (`0.7.8`) | A prose reply is retried once and a fenced JSON object is parsed. | `complete_json_retries_prose_and_parses_a_fence` |
| Strict evidence (`0.7.8`) | Only an open finding with no bound traffic is downgraded to `needs-review`; a bound finding stays `open`; the gate is idempotent. | `strict_evidence_downgrades_only_unbacked_findings` |
| SBOM (`0.7.8`) | A `Cargo.lock` becomes a sorted `lantern-sbom/v1` inventory. | `sbom_lists_lock_packages_sorted` |
| Supervisor checkpoint (`0.7.7`) | Phases are totally ordered; a checkpoint round-trips through storage; a late completion cannot rewind an earlier one; `done` has no next phase. | `phases_are_ordered_and_parsed`, `checkpoint_round_trips_and_only_moves_forward`, `done_has_no_next_phase` |
| Resumable flow (`0.7.7`) | A finished flow checkpoints at `done`; resuming reuses the flow id, never re-runs goal decomposition, and a flow that already assessed writes the report with zero replayed steps; an unknown flow is an error; open goals keep the resumed run `partial`. | `autonomous_flow_reaches_done_and_resume_does_not_duplicate_goals`, `resume_from_assess_skips_the_assessment_and_writes_the_report`, `resuming_an_unknown_flow_is_an_error` |
| JWT analysis (`0.7.6`) | A decoded token with `alg: none`, a remote/embedded key header, a path-shaped `kid`, a missing/expired `exp`, or a privilege claim is flagged; an indecodable token errors; a clean RS/ES token with `exp`/`aud` produces no risk. | `alg_none_and_privilege_claims_are_flagged`, `key_injection_and_kid_shapes_are_flagged`, `garbage_is_rejected` |
| Capability drift (`0.7.6`) | Every role `focus` entry resolves to a native or host tool; a prompt may not deny a capability the registry ships; every native tool named in the capability matrix is registered. | `every_role_focus_entry_is_a_real_tool`, `prompts_do_not_deny_registered_capabilities`, `capability_matrix_only_names_real_tools` |
| Flow delete (`0.7.2`) | Explicit child deletes with foreign keys suspended remove every owned row and restore the pragma; a 10k-exchange flow deletes in under 100 ms. | `delete_flow_removes_every_owned_row_across_every_table`, `probe_storage_scaling` |
| Composer layout | Wrapped and newline-separated prompt text produces bounded visual lines; the box grows to eight lines and then scrolls; paste keeps newlines. | `composer_wraps_and_keeps_a_bounded_height`, `a_multiline_composer_draws_without_panicking`, `paste_keeps_lines_drops_controls_and_is_bounded` |
| Resolved-IP provenance | An IP is allowed only when an in-scope hostname resolved to it in this flow; an out-of-scope hostname never registers its address, and a different IP is still refused. | `resolved_ips_extend_scope_with_provenance` |
| Thinking-mode round-trip | An assistant reply's reasoning content survives the wire message and the next-turn assistant copy. | `reasoning_content_round_trips_on_the_wire` |
| Reachability warnings | A connection failure, timeout, reset, DNS error, or TLS handshake failure is treated as a limitation, not an engine warning; a missing field or panic still warns. | `reachability_failures_are_limitations_not_warnings` |
| Port range | The full 1-65535 TCP range is accepted; an out-of-scope or malformed target still fails. | `parses_ranges_and_defaults` |
| Finding evidence | A finding binds at most five same-flow exchanges whose host matches the finding asset. | `finding_evidence_is_host_matched_and_bounded` |
| Session list format | A full 46-character session id survives the list format; the title is clipped to 40 characters and the row stays single-line. | `session_rows_keep_the_full_id_and_clip_the_title` |
| Tool gate label | The `[requires --offensive]` badge is printed at most once, even when the description already names the flag. | `the_offensive_badge_is_never_printed_twice` |
| Skill library | The complete built-in skill set contains no duplicate name; the command playbook set contains no duplicate name. A command playbook may intentionally alias a skill name. | `skill_names_are_unique_except_command_aliases` |
| Palette completion | Enter, Tab, or a click completes the highlighted command and closes the popup; the next Enter dispatches. A command that needs an argument completes with a trailing space; a partial name with arguments is normalized. | `the_palette_completes_then_the_next_enter_sends`, `clicking_a_palette_row_completes_it_without_running_it` |
| Session deletion | Deleting the current session switches to the newest survivor; only an empty database creates a new row, named `New session`; no `Untitled` replacement is manufactured. | `deleting_the_current_session_switches_to_the_newest_remaining`, `deleting_the_only_session_creates_a_clearly_new_row` |
| Placeholder sessions | A welcome-only default session is reused and pruned; a session with a user turn, target, scope, or custom title is never treated as a placeholder. | `pristine_is_only_a_welcome_only_default_session`, `pristine_placeholders_are_pruned_but_real_sessions_survive`, `new_session_reuses_a_pristine_current_session` |
| Finding relevance | A finding can prove a goal only when it has bound live traffic *and* its title speaks to the goal's property; an unrelated missing-header finding never proves a subdomain, takeover, redirect, or authorization goal. | `an_unrelated_finding_does_not_prove_a_goal`, `a_finding_with_live_traffic_proves_a_goal` |
| Finding class dedup | Different titles that describe the same deterministic issue on the same asset collapse to one class: missing security headers, verbose ASP.NET errors, missing HSTS, and DMARC. | `finding_titles_collapse_to_one_issue_class`, `duplicate_findings_merge_and_bind_new_evidence` |
| Goal fallback | A goal-decomposition reply with no stored goals still leaves exactly one fallback goal built from the instruction. | `goal_decomposition_never_leaves_zero_goals` |

## Counterexamples the properties found

The point of writing the rule rather than replaying the bug is that the
generator can find a case nobody wrote down.

1. **ID encoding was not injective.** The old concatenation mapped
   `(millis=0x1, pid=0x23)` and `(millis=0x12, pid=0x3)` to the same text, so
   a cross-process collision was still possible after the original pid fix.
   The property also showed that variable-width hex is not order-preserving
   (`0xf` sorts after `0x10`). The encoding is now fixed-width
   `millis:016x`, `pid:08x`, `counter:016x`.

2. **A trailing DNS dot put a host out of scope.** `Scope::parse("example.com")`
   rejected `example.com.`, although both name the same host. `add` and
   `allows` now strip the root dot before comparing.

3. **Deleting a flow removed only one report.** The code used
   `[published, legacy].iter().any(...)`: when the published report existed and
   was deleted first, `.any()` short-circuited and the legacy copy survived.
   The deletion test found it; both paths are now removed in a loop.

4. **A finding could bind evidence from another flow.** A traffic or asset id
   from a sibling flow satisfied the foreign key, so the storage API would
   bind it even though the finding belonged to a different flow. The property
   test added a sibling flow's exchange and asset; the write now filters both
   by the finding's `flow_id` and never binds them.

5. **A summary can grow a tiny window.** `apply_summary` is only claimed to
   shrink a window that actually crossed `summarize_at`; below that threshold
   adding a summary can add tokens. The property now states that precondition
   instead of asserting a false rule.

6. **Skill uniqueness is per set.** A command playbook may intentionally share
   a name with a skill (`web3-audit` is both a skill and a command). The
   invariant is no duplicate in the built-in skill set and no duplicate in the
   command set; it still catches the original near-duplicate playbook.

## How to run

```sh
cargo test --workspace
cargo test -p lantern-core --test invariants
cargo test -p lantern-llm --test invariants
cargo test -p lantern-agent --test invariants
```

`PROPTEST_CASES=2000 cargo test ...` raises the search depth. A failing case
prints the minimal shrinking input.
