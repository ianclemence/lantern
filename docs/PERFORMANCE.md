# Performance

Measured with `scripts/bench.sh` on the same aarch64 host, release build.
The probe uses 10,000 memory rows, 10,000 traffic rows, 2,000 findings,
5,000 assets, and 5,000 exploration nodes.

| Operation | Before | After | Notes |
|---|---:|---:|---|
| `memory_vector` (repeated query) | 29.99 ms | <0.01 ms | Embedding index + query cache |
| `memory_keyword` (repeated query) | 14.65 ms | <0.01 ms | In-memory text index + query cache |
| `memory_search` (repeated query) | 42.64 ms | 0.01 ms | Both caches plus RRF fusion |
| `memory_search` (new query, warm index) | 42.64 ms | 5.40 ms | One-time index build is 40-45 ms |
| `findings_for_flow` | 4.41 ms | 3.51 ms | New `(flow_id, id)` index |
| `assets_for_flow(40)` | 0.06 ms | 0.07 ms | Unchanged bounded read |
| Report, 1,000 findings | 15.97 ms | 15.97 ms | Not cached, not changed |
| Chat frame, 400 entries | 1.106 ms | 1.106 ms | Not changed |
| `lantern --version` | 3.6 ms | 3.6 ms | Process spawn floor |

Storage changes:

- The database keeps an embedding index and a token index in process. Both
  invalidate when memory changes through `memory_add`, `memory_update_text`,
  `memory_touch`, or `memory_forget`.
- `memory_keyword` ranks candidates with BM25-style term scoring and keeps
  the existing scope rule: a scope sees its own rows and `global` rows.
- `memory_vector` precomputes stored vector norms and uses an unrolled dot
  product, then fetches only the winning rows.
- Repeated calls return the cached result until a write changes the database.
- Schema v11 adds indexes for `findings(flow_id, id)` and
  `exploration_nodes(flow_id, id)`.

The cold index build trades one 40-45 ms read for near-zero repeated search.
`memory_vector`, `memory_keyword`, and `memory_search` therefore improve by
more than 100x for repeated queries and by roughly 8x for a new warm query.
