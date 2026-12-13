//! Asset graph, exploration graph, evidence capture and goal proofs.
//!
//! These methods are deliberately small and explicit. The autonomous engine
//! reads the graph at every planning round, so the queries it needs most often
//! (open intents, open goals, recent facts) have narrow indexes instead of
//! scanning a JSON payload.

use crate::error::Result;
use crate::storage::models::{
    Asset, ExplorationNode, Finding, FindingEvidence, Goal, NewFinding, NewTraffic, TrafficEvidence,
};
use crate::storage::Db;
use crate::timeutil;
use rusqlite::{params, OptionalExtension, Row};
use serde_json::{json, Value};

fn asset_from_row(r: &Row<'_>) -> rusqlite::Result<Asset> {
    Ok(Asset {
        id: r.get(0)?,
        flow_id: r.get(1)?,
        kind: r.get(2)?,
        value: r.get(3)?,
        parent_id: r.get(4)?,
        attrs: serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_else(|_| json!({})),
        source: r.get(6)?,
        first_seen: r.get(7)?,
        last_seen: r.get(8)?,
    })
}

fn goal_from_row(r: &Row<'_>) -> rusqlite::Result<Goal> {
    Ok(Goal {
        id: r.get(0)?,
        flow_id: r.get(1)?,
        text: r.get(2)?,
        status: r.get(3)?,
        priority: r.get(4)?,
        proof: r.get(5)?,
        created_at: r.get(6)?,
        updated_at: r.get(7)?,
    })
}

fn node_from_row(r: &Row<'_>) -> rusqlite::Result<ExplorationNode> {
    Ok(ExplorationNode {
        id: r.get(0)?,
        flow_id: r.get(1)?,
        goal_id: r.get(2)?,
        parent_id: r.get(3)?,
        kind: r.get(4)?,
        state: r.get(5)?,
        title: r.get(6)?,
        payload: serde_json::from_str(&r.get::<_, String>(7)?).unwrap_or_else(|_| json!({})),
        origin: r.get(8)?,
        worker: r.get(9)?,
        attempts: r.get(10)?,
        created_at: r.get(11)?,
        updated_at: r.get(12)?,
    })
}

const NODE_COLUMNS: &str = "id, flow_id, goal_id, parent_id, kind, state, title, payload, origin, worker, attempts, created_at, updated_at";
const TRAFFIC_COLUMNS: &str = "id, flow_id, node_id, source, method, url, request_headers, request_body, status, response_headers, response_body, content_type, request_hash, response_hash, request_bytes, response_bytes, truncated, created_at";

fn traffic_from_row(r: &Row<'_>) -> rusqlite::Result<TrafficEvidence> {
    traffic_from_row_offset(r, 0)
}

fn traffic_from_row_offset(r: &Row<'_>, o: usize) -> rusqlite::Result<TrafficEvidence> {
    Ok(TrafficEvidence {
        id: r.get(o)?,
        flow_id: r.get(o + 1)?,
        node_id: r.get(o + 2)?,
        source: r.get(o + 3)?,
        method: r.get(o + 4)?,
        url: r.get(o + 5)?,
        request_headers: serde_json::from_str(&r.get::<_, String>(o + 6)?)
            .unwrap_or_else(|_| json!({})),
        request_body: r.get(o + 7)?,
        status: r.get(o + 8)?,
        response_headers: serde_json::from_str(&r.get::<_, String>(o + 9)?)
            .unwrap_or_else(|_| json!({})),
        response_body: r.get(o + 10)?,
        content_type: r.get(o + 11)?,
        request_hash: r.get(o + 12)?,
        response_hash: r.get(o + 13)?,
        request_bytes: r.get(o + 14)?,
        response_bytes: r.get(o + 15)?,
        truncated: r.get::<_, i64>(o + 16)? != 0,
        created_at: r.get(o + 17)?,
    })
}

impl Db {
    // ---------------------------------------------------------------- assets

    /// Insert or refresh one asset. The unique key is (flow, kind, value).
    pub fn upsert_asset(
        &self,
        flow_id: &str,
        kind: &str,
        value: &str,
        parent_id: Option<i64>,
        attrs: &Value,
        source: &str,
    ) -> Result<Asset> {
        let value = value.trim();
        if value.is_empty() {
            return Err(crate::CoreError::Other("asset value is empty".into()));
        }
        let now = timeutil::now();
        self.with(|c| {
            c.execute(
                "INSERT INTO assets (flow_id, kind, value, parent_id, attrs, source, first_seen, last_seen)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?7)
                 ON CONFLICT(flow_id, kind, value) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    attrs = excluded.attrs,
                    parent_id = COALESCE(assets.parent_id, excluded.parent_id)",
                params![flow_id, kind, value, parent_id, attrs.to_string(), source, now],
            )?;
            let id: i64 = c.query_row(
                "SELECT id FROM assets WHERE flow_id=?1 AND kind=?2 AND value=?3",
                params![flow_id, kind, value],
                |r| r.get(0),
            )?;
            Ok(id)
        })?;
        self.asset(flow_id, kind, value)?
            .ok_or_else(|| crate::CoreError::Other("asset disappeared after upsert".into()))
    }

    pub fn asset(&self, flow_id: &str, kind: &str, value: &str) -> Result<Option<Asset>> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT id, flow_id, kind, value, parent_id, attrs, source, first_seen, last_seen FROM assets WHERE flow_id=?1 AND kind=?2 AND value=?3",
                params![flow_id, kind, value],
                asset_from_row,
            )
            .optional()?)
        })
    }

    pub fn assets_for_flow(&self, flow_id: &str) -> Result<Vec<Asset>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, flow_id, kind, value, parent_id, attrs, source, first_seen, last_seen
                 FROM assets WHERE flow_id=?1 ORDER BY id",
            )?;
            let rows = st.query_map(params![flow_id], asset_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    /// The first `limit` assets, for a prompt brief that only quotes a few.
    pub fn assets_for_flow_limited(&self, flow_id: &str, limit: i64) -> Result<Vec<Asset>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, flow_id, kind, value, parent_id, attrs, source, first_seen, last_seen
                 FROM assets WHERE flow_id=?1 ORDER BY id LIMIT ?2",
            )?;
            let rows = st.query_map(params![flow_id, limit.clamp(1, 1000)], asset_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    // ----------------------------------------------------------------- goals

    pub fn add_goal(&self, flow_id: &str, text: &str, priority: i64) -> Result<Goal> {
        let text = crate::text_clip(text.trim(), 500);
        if text.is_empty() {
            return Err(crate::CoreError::Other("goal text is empty".into()));
        }
        let now = timeutil::now();
        let id = self.with(|c| {
            c.execute(
                "INSERT INTO goals (flow_id, text, priority, created_at, updated_at)
                 VALUES (?1,?2,?3,?4,?4)",
                params![flow_id, text, priority.clamp(0, 10), now],
            )?;
            Ok::<i64, crate::CoreError>(c.last_insert_rowid())
        })?;
        self.goal(id)?
            .ok_or_else(|| crate::CoreError::Other("goal disappeared after insert".into()))
    }

    pub fn goal(&self, id: i64) -> Result<Option<Goal>> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT id, flow_id, text, status, priority, proof, created_at, updated_at
                 FROM goals WHERE id=?1",
                params![id],
                goal_from_row,
            )
            .optional()?)
        })
    }

    pub fn goals_for_flow(&self, flow_id: &str) -> Result<Vec<Goal>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, flow_id, text, status, priority, proof, created_at, updated_at
                 FROM goals WHERE flow_id=?1 ORDER BY priority DESC, id",
            )?;
            let rows = st.query_map(params![flow_id], goal_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn set_goal_status(&self, id: i64, status: &str, proof: Option<&str>) -> Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE goals SET status=?1, proof=?2, updated_at=?3 WHERE id=?4",
                params![status, proof, timeutil::now(), id],
            )?;
            Ok(())
        })
    }

    pub fn open_goal_count(&self, flow_id: &str) -> Result<i64> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM goals WHERE flow_id=?1 AND status='open'",
                params![flow_id],
                |r| r.get(0),
            )?)
        })
    }

    // ------------------------------------------------------- exploration nodes

    #[allow(clippy::too_many_arguments)]
    pub fn add_node(
        &self,
        flow_id: &str,
        goal_id: Option<i64>,
        parent_id: Option<i64>,
        kind: &str,
        state: &str,
        title: &str,
        payload: &Value,
        origin: &str,
        worker: Option<&str>,
    ) -> Result<ExplorationNode> {
        let title = crate::text_clip(title.trim(), 500);
        if title.is_empty() {
            return Err(crate::CoreError::Other("node title is empty".into()));
        }
        let now = timeutil::now();
        let id = self.with(|c| {
            c.execute(
                "INSERT INTO exploration_nodes
                 (flow_id, goal_id, parent_id, kind, state, title, payload, origin, worker, created_at, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?10)",
                params![
                    flow_id, goal_id, parent_id, kind, state, title,
                    payload.to_string(), origin, worker, now
                ],
            )?;
            Ok::<i64, crate::CoreError>(c.last_insert_rowid())
        })?;
        self.node(id)?
            .ok_or_else(|| crate::CoreError::Other("node disappeared after insert".into()))
    }

    pub fn node(&self, id: i64) -> Result<Option<ExplorationNode>> {
        self.with(|c| {
            Ok(c.query_row(
                &format!("SELECT {NODE_COLUMNS} FROM exploration_nodes WHERE id=?1"),
                params![id],
                node_from_row,
            )
            .optional()?)
        })
    }

    pub fn set_node_state(&self, id: i64, state: &str) -> Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE exploration_nodes SET state=?1, updated_at=?2 WHERE id=?3",
                params![state, timeutil::now(), id],
            )?;
            Ok(())
        })
    }

    pub fn nodes_for_flow(
        &self,
        flow_id: &str,
        kind: Option<&str>,
        state: Option<&str>,
        limit: i64,
    ) -> Result<Vec<ExplorationNode>> {
        self.with(|c| {
            let limit = limit.clamp(1, 1000);
            let mut sql = format!("SELECT {NODE_COLUMNS} FROM exploration_nodes WHERE flow_id=?1");
            match (kind, state) {
                (Some(_), Some(_)) => sql.push_str(" AND kind=?2 AND state=?3"),
                (Some(_), None) => sql.push_str(" AND kind=?2"),
                (None, Some(_)) => sql.push_str(" AND state=?2"),
                (None, None) => {}
            }
            let mut st = match (kind, state) {
                (Some(k), Some(s)) => {
                    sql.push_str(" ORDER BY id DESC LIMIT ?4");
                    let mut st = c.prepare(&sql)?;
                    let rows = st.query_map(params![flow_id, k, s, limit], node_from_row)?;
                    return Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?);
                }
                (Some(k), None) => {
                    sql.push_str(" ORDER BY id DESC LIMIT ?3");
                    let mut st = c.prepare(&sql)?;
                    let rows = st.query_map(params![flow_id, k, limit], node_from_row)?;
                    return Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?);
                }
                (None, Some(s)) => {
                    sql.push_str(" ORDER BY id DESC LIMIT ?3");
                    let mut st = c.prepare(&sql)?;
                    let rows = st.query_map(params![flow_id, s, limit], node_from_row)?;
                    return Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?);
                }
                (None, None) => {
                    sql.push_str(" ORDER BY id DESC LIMIT ?2");
                    let mut st = c.prepare(&sql)?;
                    let rows = st.query_map(params![flow_id, limit], node_from_row)?;
                    return Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?);
                }
            };
            #[allow(unreachable_code)]
            {
                let _ = &mut st;
                Ok(Vec::new())
            }
        })
    }

    /// Atomically claim the highest-priority open intent. The database mutex
    /// makes the select/update pair safe inside one process; WAL and the
    /// transaction below make it safe across processes as well.
    pub fn claim_next_intent(
        &self,
        flow_id: &str,
        worker: &str,
    ) -> Result<Option<ExplorationNode>> {
        self.with(|c| {
            c.execute("BEGIN IMMEDIATE", [])?;
            let id: Option<i64> = c
                .query_row(
                    "SELECT id FROM exploration_nodes
                     WHERE flow_id=?1 AND kind='intent' AND state='open'
                     ORDER BY json_extract(payload, '$.priority') DESC, id
                     LIMIT 1",
                    params![flow_id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(id) = id else {
                c.execute("COMMIT", [])?;
                return Ok(None);
            };
            c.execute(
                "UPDATE exploration_nodes
                 SET state='running', worker=?1, attempts=attempts+1, updated_at=?2
                 WHERE id=?3 AND state='open'",
                params![worker, timeutil::now(), id],
            )?;
            let node = c.query_row(
                &format!("SELECT {NODE_COLUMNS} FROM exploration_nodes WHERE id=?1"),
                params![id],
                node_from_row,
            )?;
            c.execute("COMMIT", [])?;
            Ok(Some(node))
        })
    }

    pub fn link_nodes(&self, flow_id: &str, src: i64, dst: i64, rel: &str) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT OR IGNORE INTO exploration_edges (flow_id, src_id, dst_id, rel)
                 VALUES (?1,?2,?3,?4)",
                params![flow_id, src, dst, rel],
            )?;
            Ok(())
        })
    }

    pub fn anchor_node(&self, node_id: i64, asset_id: i64) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT OR IGNORE INTO exploration_anchors (node_id, asset_id) VALUES (?1,?2)",
                params![node_id, asset_id],
            )?;
            Ok(())
        })
    }

    pub fn node_anchor_assets(&self, node_id: i64) -> Result<Vec<Asset>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT a.id, a.flow_id, a.kind, a.value, a.parent_id, a.attrs, a.source, a.first_seen, a.last_seen
                 FROM assets a JOIN exploration_anchors x ON x.asset_id=a.id
                 WHERE x.node_id=?1 ORDER BY a.id",
            )?;
            let rows = st.query_map(params![node_id], asset_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn add_constraint(
        &self,
        flow_id: &str,
        kind: &str,
        text: &str,
        origin: &str,
    ) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO constraints (flow_id, kind, text, origin, created_at)
                 VALUES (?1,?2,?3,?4,?5)",
                params![flow_id, kind, text, origin, timeutil::now()],
            )?;
            Ok(())
        })
    }

    pub fn constraints_for_flow(&self, flow_id: &str) -> Result<Vec<(String, String)>> {
        self.with(|c| {
            let mut st =
                c.prepare("SELECT kind, text FROM constraints WHERE flow_id=?1 ORDER BY id")?;
            let rows = st.query_map(params![flow_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    // --------------------------------------------------------------- evidence

    pub fn add_traffic(&self, flow_id: &str, t: &NewTraffic) -> Result<TrafficEvidence> {
        let id = self.with(|c| {
            c.execute(
                "INSERT INTO traffic
                 (flow_id, node_id, source, method, url, request_headers, request_body,
                  status, response_headers, response_body, content_type, request_hash,
                  response_hash, request_bytes, response_bytes, truncated, created_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
                params![
                    flow_id,
                    t.node_id,
                    t.source,
                    t.method,
                    t.url,
                    t.request_headers.to_string(),
                    t.request_body,
                    t.status,
                    t.response_headers.to_string(),
                    t.response_body,
                    t.content_type,
                    t.request_hash,
                    t.response_hash,
                    t.request_bytes,
                    t.response_bytes,
                    i64::from(t.truncated),
                    timeutil::now()
                ],
            )?;
            Ok::<i64, crate::CoreError>(c.last_insert_rowid())
        })?;
        self.traffic(id)?
            .ok_or_else(|| crate::CoreError::Other("traffic row disappeared after insert".into()))
    }

    pub fn traffic(&self, id: i64) -> Result<Option<TrafficEvidence>> {
        self.with(|c| {
            Ok(c.query_row(
                &format!("SELECT {TRAFFIC_COLUMNS} FROM traffic WHERE id=?1"),
                params![id],
                traffic_from_row,
            )
            .optional()?)
        })
    }

    pub fn traffic_for_flow(&self, flow_id: &str, limit: i64) -> Result<Vec<TrafficEvidence>> {
        self.with(|c| {
            let mut st = c.prepare(&format!(
                "SELECT {TRAFFIC_COLUMNS} FROM traffic WHERE flow_id=?1 ORDER BY id DESC LIMIT ?2"
            ))?;
            let rows = st.query_map(params![flow_id, limit.clamp(1, 500)], traffic_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn link_finding_traffic(
        &self,
        finding_id: i64,
        traffic_id: i64,
        role: &str,
        note: &str,
    ) -> Result<()> {
        self.with(|c| {
            let position: i64 = c.query_row(
                "SELECT COALESCE(MAX(position), -1) + 1 FROM finding_traffic WHERE finding_id=?1",
                params![finding_id],
                |r| r.get(0),
            )?;
            c.execute(
                "INSERT OR IGNORE INTO finding_traffic
                 (finding_id, traffic_id, role, note, position)
                 VALUES (?1,?2,?3,?4,?5)",
                params![finding_id, traffic_id, role, note, position],
            )?;
            Ok(())
        })
    }

    pub fn traffic_for_finding(&self, finding_id: i64) -> Result<Vec<TrafficEvidence>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT t.id, t.flow_id, t.node_id, t.source, t.method, t.url, t.request_headers,
                        t.request_body, t.status, t.response_headers, t.response_body,
                        t.content_type, t.request_hash, t.response_hash, t.request_bytes,
                        t.response_bytes, t.truncated, t.created_at
                 FROM traffic t JOIN finding_traffic ft ON ft.traffic_id=t.id
                 WHERE ft.finding_id=?1 ORDER BY ft.position, t.id",
            )?;
            let rows = st.query_map(params![finding_id], traffic_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    /// Every captured exchange bound to any finding in a flow, in binding
    /// order. The report renders the whole flow at once; asking per finding
    /// issued two queries for every row.
    pub fn traffic_for_flow_findings(&self, flow_id: &str) -> Result<Vec<(i64, TrafficEvidence)>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT ft.finding_id, t.id, t.flow_id, t.node_id, t.source, t.method, t.url,
                        t.request_headers, t.request_body, t.status, t.response_headers,
                        t.response_body, t.content_type, t.request_hash, t.response_hash,
                        t.request_bytes, t.response_bytes, t.truncated, t.created_at
                 FROM finding_traffic ft
                 JOIN traffic t ON t.id = ft.traffic_id
                 JOIN findings f ON f.id = ft.finding_id
                 WHERE f.flow_id = ?1
                 ORDER BY ft.finding_id, ft.position, t.id",
            )?;
            let rows = st.query_map(params![flow_id], |r| {
                Ok((r.get(0)?, traffic_from_row_offset(r, 1)?))
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn finding_evidence(&self, finding_id: i64) -> Result<Vec<FindingEvidence>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT finding_id, traffic_id, role, note, position
                 FROM finding_traffic WHERE finding_id=?1 ORDER BY position",
            )?;
            let rows = st.query_map(params![finding_id], |r| {
                Ok(FindingEvidence {
                    finding_id: r.get(0)?,
                    traffic_id: r.get(1)?,
                    role: r.get(2)?,
                    note: r.get(3)?,
                    position: r.get(4)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    /// Findings linked to one captured exchange, for the evidence browser.
    pub fn finding_evidence_for_traffic(&self, traffic_id: i64) -> Result<Vec<(i64, String)>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT f.id, f.title FROM findings f
                 JOIN finding_traffic ft ON ft.finding_id=f.id
                 WHERE ft.traffic_id=?1 ORDER BY f.id",
            )?;
            let rows = st.query_map(params![traffic_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn link_finding_asset(&self, finding_id: i64, asset_id: i64) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT OR IGNORE INTO finding_assets (finding_id, asset_id) VALUES (?1,?2)",
                params![finding_id, asset_id],
            )?;
            Ok(())
        })
    }

    pub fn assets_for_finding(&self, finding_id: i64) -> Result<Vec<Asset>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT a.id, a.flow_id, a.kind, a.value, a.parent_id, a.attrs, a.source, a.first_seen, a.last_seen
                 FROM assets a JOIN finding_assets x ON x.asset_id=a.id WHERE x.finding_id=?1",
            )?;
            let rows = st.query_map(params![finding_id], asset_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn retests_for_finding(&self, finding_id: i64) -> Result<Vec<(String, String, i64)>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT verdict, notes, created_at FROM finding_retests
                 WHERE finding_id=?1 ORDER BY id",
            )?;
            let rows = st.query_map(params![finding_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    /// Every retest for every finding in a flow, grouped by finding id.
    pub fn retests_for_flow(&self, flow_id: &str) -> Result<Vec<(i64, String, String, i64)>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT r.finding_id, r.verdict, r.notes, r.created_at
                 FROM finding_retests r
                 JOIN findings f ON f.id = r.finding_id
                 WHERE f.flow_id = ?1
                 ORDER BY r.finding_id, r.id",
            )?;
            let rows = st.query_map(params![flow_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn add_retest(
        &self,
        finding_id: i64,
        verdict: &str,
        notes: &str,
        traffic_id: Option<i64>,
    ) -> Result<i64> {
        self.with(|c| {
            c.execute(
                "INSERT INTO finding_retests (finding_id, verdict, notes, traffic_id, created_at)
                 VALUES (?1,?2,?3,?4,?5)",
                params![finding_id, verdict, notes, traffic_id, timeutil::now()],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    /// True when the finding has at least one bound exchange from a live
    /// capture in this flow. An empty capture is not proof.
    pub fn finding_has_live_evidence(&self, finding: &Finding) -> Result<bool> {
        let linked = self.traffic_for_finding(finding.id)?;
        if linked.is_empty() {
            return Ok(false);
        }
        let want = host_of(&finding.asset);
        if want.is_empty() {
            return Ok(true);
        }
        Ok(linked
            .iter()
            .any(|t| host_of(&t.url) == want || host_of(&t.url).ends_with(&format!(".{want}"))))
    }

    /// Record a finding and its evidence in one transaction. A partial
    /// finding is never visible: either the row, every traffic binding and
    /// every asset anchor are written, or nothing is.
    pub fn record_finding_with_evidence(
        &self,
        flow_id: &str,
        finding: &NewFinding,
        traffic_refs: &[(i64, String, String)],
        asset_ids: &[i64],
    ) -> Result<i64> {
        self.with(|c| {
            c.execute("BEGIN IMMEDIATE", [])?;
            let result = (|| -> rusqlite::Result<i64> {
                c.execute(
                    "INSERT INTO findings
                     (flow_id, ts, title, severity, asset, port, proto, description, evidence,
                      remediation, confidence, judge, status)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,'open')",
                    params![
                        flow_id,
                        timeutil::now(),
                        finding.title,
                        finding.severity,
                        finding.asset,
                        finding.port,
                        finding.proto,
                        finding.description,
                        finding.evidence,
                        finding.remediation,
                        finding.confidence,
                        finding.judge,
                    ],
                )?;
                let id = c.last_insert_rowid();
                for (position, (traffic_id, role, note)) in traffic_refs.iter().enumerate() {
                    // The binding must name an exchange from this flow. An
                    // id from another flow still satisfies the foreign key,
                    // so the ownership check has to be explicit here.
                    c.execute(
                        "INSERT OR IGNORE INTO finding_traffic
                         (finding_id, traffic_id, role, note, position)
                         SELECT ?1,?2,?3,?4,?5
                         WHERE EXISTS (
                             SELECT 1 FROM traffic WHERE id=?2 AND flow_id=?6
                         )",
                        params![id, traffic_id, role, note, position as i64, flow_id],
                    )?;
                }
                for asset_id in asset_ids {
                    c.execute(
                        "INSERT OR IGNORE INTO finding_assets (finding_id, asset_id)
                         SELECT ?1,?2
                         WHERE EXISTS (
                             SELECT 1 FROM assets WHERE id=?2 AND flow_id=?3
                         )",
                        params![id, asset_id, flow_id],
                    )?;
                }
                Ok(id)
            })();
            match result {
                Ok(id) => {
                    c.execute("COMMIT", [])?;
                    Ok(id)
                }
                Err(e) => {
                    let _ = c.execute("ROLLBACK", []);
                    Err(e.into())
                }
            }
        })
    }
}

/// Extract a comparable host from a URL or a bare host/IP.
pub fn host_of(raw: &str) -> String {
    let s = raw.trim();
    let s = s.split("://").nth(1).unwrap_or(s);
    let authority = s.split('/').next().unwrap_or(s);
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = host.split(':').next().unwrap_or(host);
    host.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Paths};
    use crate::storage::models::NewFinding;
    use serde_json::json;

    fn db() -> (Db, String) {
        let root = std::env::temp_dir().join(format!(
            "lantern-graph-{}-{}",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("t")
                .replace("::", "_")
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::load().unwrap();
        config.paths = Paths::new(root);
        config.paths.ensure().unwrap();
        let db = Db::open(&config.paths.db()).unwrap();
        db.create_flow("flw_g", "example.com", "example.com", &json!({}))
            .unwrap();
        (db, "flw_g".into())
    }

    fn traffic(url: &str) -> NewTraffic {
        NewTraffic {
            node_id: None,
            source: "http_probe".into(),
            method: "GET".into(),
            url: url.into(),
            request_headers: json!({"host": host_of(url)}),
            request_body: String::new(),
            status: 200,
            response_headers: json!({"content-type": "text/html"}),
            response_body: "ok".into(),
            content_type: "text/html".into(),
            request_hash: "a".into(),
            response_hash: "b".into(),
            request_bytes: 0,
            response_bytes: 2,
            truncated: false,
        }
    }

    fn finding() -> NewFinding {
        NewFinding {
            title: "Missing HSTS".into(),
            severity: "low".into(),
            asset: "example.com".into(),
            port: None,
            proto: None,
            description: "No HSTS".into(),
            evidence: None,
            remediation: None,
            confidence: Some(0.8),
            judge: None,
        }
    }

    #[test]
    fn asset_upsert_is_idempotent() {
        let (db, flow) = db();
        let a = db
            .upsert_asset(&flow, "host", "example.com", None, &json!({}), "seed")
            .unwrap();
        let b = db
            .upsert_asset(&flow, "host", "example.com", None, &json!({"x": 1}), "tool")
            .unwrap();
        assert_eq!(a.id, b.id);
        assert_eq!(db.assets_for_flow(&flow).unwrap().len(), 1);
        assert_eq!(b.attrs["x"], 1);
    }

    #[test]
    fn goal_closure_requires_bound_live_traffic() {
        let (db, flow) = db();
        let finding_id = db.add_finding(&flow, &finding()).unwrap();
        let f = db.findings_for_flow(&flow).unwrap().remove(0);
        assert!(
            !db.finding_has_live_evidence(&f).unwrap(),
            "unbound finding is not proof"
        );
        let t = db
            .add_traffic(&flow, &traffic("https://example.com/"))
            .unwrap();
        db.link_finding_traffic(finding_id, t.id, "proof", "headers")
            .unwrap();
        assert!(db.finding_has_live_evidence(&f).unwrap());
    }

    #[test]
    fn intent_claims_are_atomic_and_ordered() {
        let (db, flow) = db();
        db.add_node(
            &flow,
            None,
            None,
            "intent",
            "open",
            "low",
            &json!({"priority": 1}),
            "planner",
            None,
        )
        .unwrap();
        db.add_node(
            &flow,
            None,
            None,
            "intent",
            "open",
            "high",
            &json!({"priority": 9}),
            "planner",
            None,
        )
        .unwrap();
        let first = db.claim_next_intent(&flow, "w1").unwrap().unwrap();
        assert_eq!(first.title, "high");
        let second = db.claim_next_intent(&flow, "w2").unwrap().unwrap();
        assert_eq!(second.title, "low");
        assert!(db.claim_next_intent(&flow, "w3").unwrap().is_none());
    }

    #[test]
    fn strict_evidence_downgrades_only_unbacked_findings() {
        let (db, flow) = db();
        let backed = db.add_finding(&flow, &finding()).unwrap();
        let unbacked = db.add_finding(&flow, &finding()).unwrap();
        let t = db
            .add_traffic(&flow, &traffic("https://example.com/"))
            .unwrap();
        db.link_finding_traffic(backed, t.id, "proof", "headers")
            .unwrap();

        assert_eq!(
            db.mark_unverified_findings_needs_review(&flow).unwrap(),
            1,
            "only the finding without bound traffic changes"
        );
        let rows = db.findings_for_flow(&flow).unwrap();
        let status = |id: i64| {
            rows.iter()
                .find(|f| f.id == id)
                .map(|f| f.status.clone())
                .expect("finding present")
        };
        assert_eq!(status(backed), "open");
        assert_eq!(status(unbacked), "needs-review");
        assert_eq!(
            db.mark_unverified_findings_needs_review(&flow).unwrap(),
            0,
            "the gate is idempotent"
        );
    }
}
