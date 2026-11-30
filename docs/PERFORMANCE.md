# Performance: measured, not asserted

This page records the hot paths that were actually measured and the change
that moved each one. Numbers are medians from release builds on the target
reference device (4-core aarch64, 8 GB RAM, warm page cache). "Before" is commit
`29a8bdf` (v0.2.4) unless noted; "after" is the change described here.

Reproduce with `scripts/bench.sh`.

## Results

| Path | Workload | Before | After | Speedup |
|---|---|---:|---:|---:|
| `memory_add` dedup lookup | 10k memories in one scope | 11.52 ms | 0.04 ms | **288×** |
| `traffic_for_flow(100)` | 10k captured exchanges | 12.33 ms | 0.24 ms | **51×** |
| `assets_for_flow(40)` (graph brief) | 5k assets | 7.77 ms | 0.06 ms | **129×** |
| `delete_flow` cascade | 10k traffic, 2k findings, 5k assets/nodes | 2,931 ms | 169.5 ms | **17×** |
| `report::build` | 1k findings, each with evidence and a retest | 59.27 ms | 14.12 ms | **4.2×** |
| chat transcript frame | 400 entries × ~1.5 KB, 120×40 terminal | 14.03 ms | 0.723 ms | **19.4×** |
| chat streaming cache update | 400 entries, one grows | 45.36 ms | 0.122 ms | **371.8×** |
| chat live streaming frame | 400 entries, one grows | 35.86 ms | 0.857 ms | **41.8×** |
| `memory_vector` | 10k embedded memories | 41.25 ms | 23.27 ms | **1.8×** |
| `memory_search` (keyword + vector) | 10k embedded memories | 57.16 ms | 38.32 ms | **1.5×** |

The first frame after a transcript change is slower (it builds the wrap
cache); the 0.73 ms figure is the steady-state frame the 50 ms UI tick
actually pays. The 0.6.0 markdown probe (400 long assistant entries, all
rendered as markdown) measured a **0.723 ms** steady-state median and a
**35.9 ms** worst case on the frame that builds the cache. That cost is paid
once per cache build, not per tick; 0.6.4 removes it from the streaming path
entirely by updating only the entry that changed.

## What changed

### Storage indexes that match the queries

The schema had indexes for the parent side of every relation but not the
child side. That made foreign-key cascades quadratic and made `ORDER BY id
DESC` sort every traffic row.

- `traffic(flow_id, id DESC)` — `traffic_for_flow` is a newest-N query, not a
  `created_at` range; the old index could not satisfy the order.
- `finding_traffic(traffic_id)`, `finding_assets(asset_id)`,
  `finding_retests(traffic_id)` — deleting a traffic or asset row cascaded
  through a scan of the child table.
- `exploration_edges(src_id)` — the primary key starts with `flow_id`, so
  deleting a node scanned the edge table by source.
- `artifacts(flow_id)` — `report::build` used `all_artifacts()` and filtered
  in Rust; it now asks for one flow.
- `assets(flow_id, id)` — the graph brief reads 40 assets, not all of them.
- `memory(scope, kind, lower(trim(text)))` — the dedup lookup is an expression
  match; without an expression index every `remember` scanned its whole scope,
  which is quadratic over a flow's lifetime.

Schema version 7 adds these with `CREATE INDEX IF NOT EXISTS`; opening an old
database creates them in place and keeps every row. The first open after the
upgrade pays the one-time index build; later opens only run the version check.

### One query per relation, not one per row

`report::build` asked `traffic_for_finding` and `retests_for_finding` inside
the per-finding loop: two queries per finding. It now runs one query for all
bindings and one for all retests, groups them by finding id, and renders from
the maps.

### Only the visible terminal lines are styled

The chat draw loop re-wrapped every transcript entry on every 50 ms tick,
including 400-entry sessions. It now caches the wrapped pieces keyed by a
content fingerprint (width, entry kind/status/tag, and text length) and builds
styled `Line`s only for the lines inside the scroll viewport. The fingerprint
is O(entries), not O(bytes), because transcript text only grows by streaming
or is replaced together with a status change.

### Only the changed transcript entry is re-rendered

The 0.6.0 cache was rebuilt from scratch whenever any entry changed. During
streaming that meant every token re-parsed all 400 entries: the first-frame
probe measured a **35.9 ms** worst case and the same cost repeated per token.

0.6.4 adds a per-entry fingerprint and an incremental cache. A streamed token
re-renders only the entry that grew; a tool finish re-renders only that tool
row; an entry-ring drop shifts the cache and renders the one new row.

Measured on the reference device with the release `probe_incremental_vs_full_rebuild`
probe (400 entries, last entry grows, 120-column cache):

```text
incremental     0.122 ms
full rebuild   45.364 ms
speedup        371.8x
```

The live frame probe, including the visible-window draw, measured **0.857 ms**
median after the change versus the **35.9 ms** first-frame rebuild previously
paid per token. The property test
`incremental_cache_matches_a_full_rebuild` checks the incremental total against
a from-scratch rebuild after streaming, tool, finding, system, and ring-drop
operations.

### Markdown is parsed once per change, not once per frame

The 0.6.0 transcript renderer turns assistant prose into styled spans
(headings, lists, quotes, code, inline emphasis). It runs while the wrap cache
is rebuilt, which already happens only when an entry's text or status changes
or the terminal width changes. Steady-state frames still reuse the cached
lines; a streaming token that changes the length rebuilds only that entry's
wrap cache. The renderer itself is a single pass with no regex compilation and
no full-document tree, and it never allocates a line wider than the viewport.

### Scoring reads only the vector

`memory_vector` used to deserialize every memory row (text, metadata, scene)
just to score its embedding, then throw all but `limit` rows away. It now
reads `id, embedding`, keeps the best `limit` with `select_nth_unstable_by`,
and fetches the full rows only for those ids.

## What did not change

The dominant cost of a live assessment is provider latency and network round
trips, not the local engine. A CLI command is already 3–12 ms, and a model
call is hundreds to thousands of milliseconds. No local optimization can make
an end-to-end model-bound run 100× faster without changing what it does. The
measurements above are the local work the engine controls; they are reported
separately so the claim stays empirical.
