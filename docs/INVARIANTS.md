# Invariants and property tests

Every fixed defect class has a property test that generates inputs and
checks the rule, not one example. The suites live in:

- `crates/lantern-core/tests/bug_properties.rs`
- `crates/lantern-agent/tests/bug_properties.rs`
- `crates/lantern-llm/tests/bug_properties.rs`
- `crates/lantern-cli/src/workspace.rs` tests
- the existing `tests/invariants.rs` files in core, agent, and llm

## Core

- Text clipping keeps valid UTF-8, a suffix of the input, and the byte
  budget.
- Grouped numbers round-trip to the original integer and use three-digit
  groups.
- Authority parsing normalizes case, scheme, userinfo, port, and a trailing
  dot. Bare IPv6 literals resolve.
- Scope metadata exemption accepts only the canonical labels and rejects
  underscore subdomain smuggling.
- Stored state enums have no implicit aliases, round-trip through strings,
  and reject unknown stored values loudly.
- Queue options round-trip, legacy rows default to no options, and job
  claiming is ordered and exclusive.
- Memory caches follow add, update, touch, and forget.

## Agent

- Severity normalization is total and prefix-driven.
- Finding extraction round-trips JSON through prose, fences, one object, or a
  `findings` envelope while keeping bounds.
- Event limitation markers always classify as limitations. Clean messages
  classify as engine warnings.
- Retry backoff is monotonic and capped at eight seconds.
- Transient and provider-exhaustion classifications are case-insensitive.
- Directive condensing preserves the prefix and marks truncation.

## LLM

- JSON extraction finds objects and arrays after arbitrary prose.
- Fencing round-trips JSON and is idempotent.
- Every effort alias maps to one canonical variant; effort budgets grow with
  the level.
- Model targets with an unknown prefix keep slashes and colons in the model
  name.

The property runs found three real gaps and fixed them:

1. A single finding JSON object was ignored unless it sat under `findings`.
2. A model target with a slash in the name and a colon later in the model
   was parsed as the current provider.
3. Zero-argument tests must live outside `proptest!` blocks.

Run the suites with:

```sh
cargo test -p lantern-core --test bug_properties
cargo test -p lantern-agent --test bug_properties
cargo test -p lantern-llm --test bug_properties
```

## Operational invariants

- Stage never advances without evidence: `money` and `withdraw` require an
  authenticated account and a recorded balance, and advanced stages carry
  evidence ids.
- Every target blocker maps to a next action from `ops_next`.
- Every extracted secret has a raw content-addressed blob and a redacted
  projection whose text does not contain the raw secret.
- Proxy-required flows record `proxy_used` (and known exit IP) on captured
  traffic rows.
- A 429 response lowers the per-host rate or rotates egress.

Run `invariant_check` or the verify skill to check these before a campaign is
declared complete. Regression fixtures live in
`crates/lantern-core/tests/regression_fixtures.rs` and the Cloudflare body
filter replay in `http_request` tests.
