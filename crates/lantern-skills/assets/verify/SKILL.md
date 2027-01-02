---
name: verify
description: "Formal verification of Lantern ops state transitions and egress classification: stage evidence, blocker actions, secret projections, proxy provenance, and 429 handling."
---

# Verify ops and egress invariants

Run `invariant_check` after every useful target update and before declaring a
campaign or flow complete. The tool checks the active target state, the
evidence secret vault, and any supplied traffic/rate metadata.

## Invariants

1. **Stage never advances without evidence.** `money` and `withdraw` require a
   persisted authenticated account and a persisted balance. A stage with no
   evidence ids is flagged.
2. **Blockers always map to an action.** Every blocker in target memory must
   produce at least one non-stop recommendation from `ops_next`.
3. **Every secret has two forms.** Each discovered secret must have a raw
   content-addressed blob under the campaign vault and a redacted projection
   that does not contain the raw value. Use `${secret:name}` in requests
   instead of copying raw secrets into prompts.
4. **Proxy-required flows record a proxy.** When fail-closed egress is enabled,
   every captured traffic row must carry `proxy_used` metadata, and the exit IP
   should be recorded when known.
5. **A 429 changes behavior.** A rate-limited response must lower the host
   token-bucket rate or rotate egress; repeating the unchanged request is a
   violation.

## Procedure

1. Set the campaign boundary with `campaign action=status` and confirm the
   manifest, target, evidence, and report directories share one root.
2. Call `invariant_check` with the active target after `ops_state` updates.
3. Pass `proxy_required=true` with a traffic row's request headers to check
   proxy provenance.
4. For rate-limit incidents pass `status=429`, `rate_before`, `rate_after`,
   and `rotated` to check the rate-limit invariant.
5. Treat any violation as a blocker: fix the state or evidence, re-run the
   check, and record the result in the campaign evidence index.
