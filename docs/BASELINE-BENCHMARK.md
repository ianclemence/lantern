# Baseline benchmark

## Previous live campaign baseline

Recorded across the abandoned NALA / Yellow Card / SendWave campaign at
Lantern 0.12.0 with the configured model:

| Metric | Baseline |
|---|---:|
| Tool calls | 784 |
| Model steps | 629 |
| Input tokens | 5,578,746 |
| Output tokens | 316,630 |
| Wall time | ~36 minutes |
| Findings emitted | 10 |
| Authenticated accounts / takeovers | 0 |
| Findings per 1,000 tokens | 0.0017 |

The blocker was not the number of requests; it was retention and routing.
Secrets were redacted before reuse, blocker bodies were truncated, and the
mission accepted header findings as success.

## Deterministic hot-path benchmark after the 0.13 changes

Measured in release mode with median samples on this host:

- `classify_response_with_headers` on a 208,057-byte body with Cloudflare
  headers: **3.822 ms** median.
- `redact_secrets` on the same body: **3.204 ms** median.
- `extract_secrets` on the same body: **2.262 ms** median.
- `EvidenceVault::register_secrets_from` for a `.env` body: **0.020 ms**
  median.
- `TargetState::merge_patch` plus serialization: **0.006 ms** median.

The per-call work removed on the hot path:

- `extract_secrets` compiled ten regular expressions on every call; they are
  now cached once with `OnceLock`.
- `capture_http` loaded and rewrote the secret map four times per request;
  secrets are now extracted in one batch and raw bodies are written once by
  content hash.
- `Registry::execute` linearly searched the tool list and rebuilt the JSON
  schema several times per call; lookup is an indexed `RwLock<HashMap>` and
  schemas are cached once per tool.
- `ContextWindow::tokens` and `render` recounted every message (O(n) on each
  access, O(n^2) per turn); token counts are now incremental.
- Target migration scanned and parsed every target JSON on each load and
  save; migration now runs once per workspace root.
- Secret substitution read `secrets.json` for every request; values are now
  cached in `ToolCtx` and invalidated when new secrets are captured.
- Response classification built two full-body lowercase/concatenated copies
  and parsed JSON error codes for normal payloads; it now builds one search
  buffer and only parses error codes when error-shaped markers are present.

## System prompt overhead

Measured by `cargo test -p lantern-agent --test measure_prompts -- --nocapture`:

| Role | Before | After | Change |
|---|---:|---:|---:|
| Orchestrator | 2,819 tokens | 2,421 tokens | -398 (-14.1%) |
| Planner | 2,820 tokens | 2,422 tokens | -398 (-14.1%) |
| Researcher | 5,807 tokens | 5,543 tokens | -264 (-4.5%) |
| Coder | 5,349 tokens | 4,935 tokens | -414 (-7.7%) |
| Pentester | 8,611 tokens | 8,009 tokens | -602 (-7.0%) |
| Reflector | 3,348 tokens | 2,950 tokens | -398 (-11.9%) |

The reduction holds even though the registry grew from 121 to 130+ tools and
the researcher/pentester focus gained the new discovery, browser, evidence,
gRPC, OIDC and leak-lookup tools. Static prompt sections and skill indexes are
cached, index descriptions are capped at 40 characters, and the duplicated
catalog/policy prose was tightened.

## New campaign benchmark

The Tanzania broker campaign metrics are appended after the Lantern run in
`lantern-workspace/campaigns/tz-brokers-2027/reports/benchmark.json`.
