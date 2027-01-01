

pub const SCHEMA_VERSION: i64 = 11;

pub const DDL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS flows (
    id         TEXT PRIMARY KEY,
    target     TEXT NOT NULL,
    scope      TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'created',
    options    TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    session_id TEXT
);

-- One durable checkpoint per flow: the last phase the supervisor completed.
-- A resumed run reads this row instead of restarting the assessment, and the
-- phase ordering lives in `lantern_agent::graph`.
CREATE TABLE IF NOT EXISTS flow_checkpoints (
    flow_id    TEXT PRIMARY KEY REFERENCES flows(id) ON DELETE CASCADE,
    phase      TEXT NOT NULL DEFAULT 'init',
    rounds     INTEGER NOT NULL DEFAULT 0,
    steps      INTEGER NOT NULL DEFAULT 0,
    note       TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL
);

-- One row per conversational session. A session owns no flows directly (the
-- flow's options carry the session id when a run starts from one), but it
-- owns the transcript and the operator's working configuration, so switching
-- back restores the conversation exactly where it stopped.
CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,
    title       TEXT NOT NULL DEFAULT 'Untitled',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    target      TEXT,
    scope       TEXT,
    roles       TEXT,
    offensive   INTEGER NOT NULL DEFAULT 0,
    dry_run     INTEGER NOT NULL DEFAULT 0,
    steps       INTEGER,
    transcript  TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_sessions_updated ON sessions(updated_at DESC);

CREATE TABLE IF NOT EXISTS tasks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id     TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    parent_id   INTEGER,
    role        TEXT NOT NULL,
    kind        TEXT NOT NULL,
    input       TEXT NOT NULL DEFAULT '{}',
    output      TEXT,
    status      TEXT NOT NULL DEFAULT 'queued',
    attempts    INTEGER NOT NULL DEFAULT 0,
    error       TEXT,
    created_at  INTEGER NOT NULL,
    started_at  INTEGER,
    finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_tasks_flow ON tasks(flow_id, status);

CREATE TABLE IF NOT EXISTS events (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id TEXT,
    task_id INTEGER,
    ts      INTEGER NOT NULL,
    level   TEXT NOT NULL,
    kind    TEXT NOT NULL,
    message TEXT NOT NULL,
    data    TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_flow ON events(flow_id, ts);

CREATE TABLE IF NOT EXISTS commands (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id     TEXT,
    ts          INTEGER NOT NULL,
    tool        TEXT NOT NULL,
    binary      TEXT NOT NULL,
    args        TEXT NOT NULL,
    cwd         TEXT NOT NULL,
    exit_code   INTEGER,
    timed_out   INTEGER NOT NULL DEFAULT 0,
    truncated   INTEGER NOT NULL DEFAULT 0,
    bytes_out   INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    stdout_path TEXT,
    stderr_path TEXT,
    -- DNS A/AAAA records resolved for the target immediately before this
    -- command ran, as a JSON string array. Lets a post-hoc review catch a
    -- hostname that resolved to something other than what the operator
    -- scoped (DNS drift / rebinding) between scope declaration and execution.
    -- NULL for targets that were already IP literals or CIDR ranges, which
    -- need no resolution.
    resolved_ips TEXT
);
CREATE INDEX IF NOT EXISTS idx_commands_flow ON commands(flow_id, ts);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id     TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    ts          INTEGER NOT NULL,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    asset       TEXT NOT NULL,
    port        INTEGER,
    proto       TEXT,
    description TEXT NOT NULL DEFAULT '',
    evidence    TEXT,
    remediation TEXT,
    confidence  REAL,
    judge       TEXT,
    status      TEXT NOT NULL DEFAULT 'open'
);
CREATE INDEX IF NOT EXISTS idx_findings_flow ON findings(flow_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_flow_id ON findings(flow_id, id);

CREATE TABLE IF NOT EXISTS artifacts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id     TEXT,
    kind        TEXT NOT NULL,
    path        TEXT NOT NULL,
    bytes       INTEGER NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    compressed  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_artifacts_expiry ON artifacts(expires_at);
CREATE INDEX IF NOT EXISTS idx_artifacts_flow ON artifacts(flow_id);

-- L1 memory: distilled, durable statements. The columns after created_at are
-- the layered-memory additions (priority, scene, provenance, version); the
-- same table keeps old rows readable after the schema-4 migration.
CREATE TABLE IF NOT EXISTS memory (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scope       TEXT NOT NULL DEFAULT 'global',
    kind        TEXT NOT NULL,
    text        TEXT NOT NULL,
    embedding   BLOB,
    hits        INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL,
    priority    INTEGER NOT NULL DEFAULT 50,
    scene       TEXT NOT NULL DEFAULT '',
    source_ids  TEXT NOT NULL DEFAULT '',
    metadata    TEXT NOT NULL DEFAULT '{}',
    updated_at  INTEGER NOT NULL DEFAULT 0,
    version     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_memory_scope ON memory(scope);
CREATE INDEX IF NOT EXISTS idx_memory_scene ON memory(scope, scene);
CREATE INDEX IF NOT EXISTS idx_memory_priority ON memory(scope, priority DESC, updated_at DESC);
-- The dedup lookup compares `lower(trim(text))`; without this expression
-- index every `remember` scans the whole scope, which is quadratic over a
-- flow's lifetime.
CREATE INDEX IF NOT EXISTS idx_memory_dedup ON memory(scope, kind, lower(trim(text)));

-- L0: the raw observation stream. Roles and tools append here while a flow
-- runs; consolidation reads it, turns useful fragments into L1, and advances
-- a per-scope cursor so nothing is distilled twice.
CREATE TABLE IF NOT EXISTS memory_l0 (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scope      TEXT NOT NULL,
    flow_id    TEXT,
    role       TEXT NOT NULL,
    text       TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memory_l0_scope ON memory_l0(scope, id);

-- L2: one row per scene (a project/target/objective thread), with a summary
-- composed from the L1 records that belong to it.
CREATE TABLE IF NOT EXISTS memory_scenes (
    scope      TEXT NOT NULL,
    name       TEXT NOT NULL,
    summary    TEXT NOT NULL,
    priority   INTEGER NOT NULL DEFAULT 50,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (scope, name)
);

-- L3: the persona/operating profile synthesized from the scene layer.
CREATE TABLE IF NOT EXISTS memory_persona (
    scope      TEXT PRIMARY KEY,
    text       TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(
    text,
    tokenize = 'unicode61'
);

CREATE TABLE IF NOT EXISTS knowledge (
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    rel TEXT NOT NULL,
    ts  INTEGER NOT NULL,
    PRIMARY KEY (src, dst, rel)
);

-- `lantern daemon`'s work queue: one row per flow the operator scheduled to
-- run unattended. The daemon polls for 'pending' rows, claims one at a time
-- (never concurrently - the same single-connection-behind-a-mutex reasoning
-- as the rest of this database), and runs it through the exact same
-- `run_flow` path `lantern run` uses.
CREATE TABLE IF NOT EXISTS queue (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target      TEXT NOT NULL,
    scope       TEXT NOT NULL,
    roles       TEXT,
    offensive   INTEGER NOT NULL DEFAULT 0,
    dry_run     INTEGER NOT NULL DEFAULT 0,
    steps       INTEGER,
    options     TEXT,
    status      TEXT NOT NULL DEFAULT 'pending',
    flow_id     TEXT,
    error       TEXT,
    created_at  INTEGER NOT NULL,
    started_at  INTEGER,
    finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_queue_status ON queue(status, created_at);

-- ---------------------------------------------------------------------------
-- v6: the asset graph, the exploration graph, and evidence-backed findings.
--
-- A flow owns both graphs. Assets are what exists; exploration nodes are what
-- was tried and what it produced. Edges and anchors preserve the lineage so a
-- report can explain not only a finding, but the path that found it.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS assets (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id    TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,
    value      TEXT NOT NULL,
    parent_id  INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    attrs      TEXT NOT NULL DEFAULT '{}',
    source     TEXT NOT NULL DEFAULT 'tool',
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    UNIQUE (flow_id, kind, value)
);
CREATE INDEX IF NOT EXISTS idx_assets_flow ON assets(flow_id, kind);
CREATE INDEX IF NOT EXISTS idx_assets_flow_id ON assets(flow_id, id);
CREATE INDEX IF NOT EXISTS idx_assets_parent ON assets(parent_id);

CREATE TABLE IF NOT EXISTS goals (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id    TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    text       TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'open',
    priority   INTEGER NOT NULL DEFAULT 5,
    proof      TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_goals_flow ON goals(flow_id, status);

CREATE TABLE IF NOT EXISTS exploration_nodes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id    TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    goal_id    INTEGER REFERENCES goals(id) ON DELETE SET NULL,
    parent_id  INTEGER REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    kind       TEXT NOT NULL,
    state      TEXT NOT NULL DEFAULT 'open',
    title      TEXT NOT NULL,
    payload    TEXT NOT NULL DEFAULT '{}',
    origin     TEXT NOT NULL DEFAULT 'agent',
    worker     TEXT,
    attempts   INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nodes_flow ON exploration_nodes(flow_id, kind, state);
CREATE INDEX IF NOT EXISTS idx_nodes_flow_id ON exploration_nodes(flow_id, id);
CREATE INDEX IF NOT EXISTS idx_nodes_goal ON exploration_nodes(goal_id);
CREATE INDEX IF NOT EXISTS idx_nodes_parent ON exploration_nodes(parent_id);

CREATE TABLE IF NOT EXISTS exploration_edges (
    flow_id TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    src_id  INTEGER NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    dst_id  INTEGER NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    rel     TEXT NOT NULL,
    PRIMARY KEY (flow_id, src_id, rel, dst_id)
);
CREATE INDEX IF NOT EXISTS idx_edges_flow ON exploration_edges(flow_id);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON exploration_edges(dst_id, rel);
CREATE INDEX IF NOT EXISTS idx_edges_src ON exploration_edges(src_id);

CREATE TABLE IF NOT EXISTS exploration_anchors (
    node_id  INTEGER NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_anchors_asset ON exploration_anchors(asset_id);

CREATE TABLE IF NOT EXISTS constraints (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id    TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,
    text       TEXT NOT NULL,
    origin     TEXT NOT NULL DEFAULT 'goals',
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_constraints_flow ON constraints(flow_id, kind);

-- One captured HTTP exchange. Bodies are bounded at capture time; the hashes
-- let a finding prove which exact exchange it quotes even if the row is later
-- compacted or the target changes.
CREATE TABLE IF NOT EXISTS traffic (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id          TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    node_id          INTEGER REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    source           TEXT NOT NULL DEFAULT 'tool',
    method           TEXT NOT NULL,
    url              TEXT NOT NULL,
    request_headers  TEXT NOT NULL DEFAULT '{}',
    request_body     TEXT NOT NULL DEFAULT '',
    status           INTEGER NOT NULL DEFAULT 0,
    response_headers TEXT NOT NULL DEFAULT '{}',
    response_body    TEXT NOT NULL DEFAULT '',
    content_type     TEXT NOT NULL DEFAULT '',
    request_hash     TEXT NOT NULL DEFAULT '',
    response_hash    TEXT NOT NULL DEFAULT '',
    request_bytes    INTEGER NOT NULL DEFAULT 0,
    response_bytes   INTEGER NOT NULL DEFAULT 0,
    truncated        INTEGER NOT NULL DEFAULT 0,
    created_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traffic_flow ON traffic(flow_id, created_at);
CREATE INDEX IF NOT EXISTS idx_traffic_node ON traffic(node_id);
-- `traffic_for_flow` reads the newest N by id. The `(flow_id, created_at)`
-- index cannot satisfy that order, so SQLite used to sort every row.
CREATE INDEX IF NOT EXISTS idx_traffic_flow_id ON traffic(flow_id, id DESC);

CREATE TABLE IF NOT EXISTS finding_traffic (
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    traffic_id INTEGER NOT NULL REFERENCES traffic(id) ON DELETE CASCADE,
    role       TEXT NOT NULL DEFAULT 'supporting',
    note       TEXT NOT NULL DEFAULT '',
    position   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (finding_id, traffic_id)
);
CREATE INDEX IF NOT EXISTS idx_finding_traffic ON finding_traffic(finding_id, position);
-- The primary key covers finding_id; deleting a traffic or asset row cascades
-- through the other column, so each needs its own index or the cascade scans.
CREATE INDEX IF NOT EXISTS idx_finding_traffic_traffic ON finding_traffic(traffic_id);

CREATE TABLE IF NOT EXISTS finding_assets (
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    asset_id   INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    PRIMARY KEY (finding_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_finding_assets_finding ON finding_assets(finding_id);
CREATE INDEX IF NOT EXISTS idx_finding_assets_asset ON finding_assets(asset_id);

CREATE TABLE IF NOT EXISTS finding_retests (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    status     TEXT NOT NULL DEFAULT 'completed',
    verdict    TEXT NOT NULL DEFAULT 'inconclusive',
    notes      TEXT NOT NULL DEFAULT '',
    traffic_id INTEGER REFERENCES traffic(id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_retests_finding ON finding_retests(finding_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_retests_traffic ON finding_retests(traffic_id);

CREATE TABLE IF NOT EXISTS phish_events (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign         TEXT NOT NULL,
    kind             TEXT NOT NULL,
    marker           TEXT NOT NULL DEFAULT '',
    username         TEXT NOT NULL DEFAULT '',
    password_present INTEGER NOT NULL DEFAULT 0,
    user_agent       TEXT NOT NULL DEFAULT '',
    source           TEXT NOT NULL DEFAULT '',
    ts               INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_phish_events_campaign ON phish_events(campaign, id);

CREATE TABLE IF NOT EXISTS beacon_checkins (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id     TEXT NOT NULL,
    fingerprint TEXT NOT NULL DEFAULT '',
    body        TEXT NOT NULL DEFAULT '',
    ts          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_beacon_checkins_host ON beacon_checkins(host_id, id DESC);
"#;

pub const PRAGMAS: &[(&str, &str)] = &[
    ("journal_mode", "WAL"),
    ("synchronous", "NORMAL"),
    ("auto_vacuum", "INCREMENTAL"),
    ("foreign_keys", "ON"),
    ("temp_store", "MEMORY"),
    ("busy_timeout", "5000"),
];
