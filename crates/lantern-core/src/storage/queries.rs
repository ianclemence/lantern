

use super::models::*;
use super::{decode_embedding, dot_fast, encode_embedding, norm_fast, CachedEmbedding, Db, EmbeddingIndex, IndexedRow, Posting, TextIndex};
use crate::error::Result;
use crate::timeutil;
use rusqlite::{params, OptionalExtension, Row};

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct Stats {
    pub flows: i64,
    pub running_flows: i64,
    pub tasks: i64,
    pub commands: i64,
    pub findings: i64,
    pub open_findings: i64,
    pub memory_rows: i64,
    pub events: i64,
    pub artifacts: i64,
    pub artifact_bytes: i64,
}

fn tokenize(raw: &str) -> Vec<String> {
    raw.split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() > 1)
        .map(|t| t.to_lowercase())
        .collect()
}

fn scope_matches(scope: &str, candidate: &str) -> bool {
    candidate == scope || candidate == "global"
}

impl TextIndex {
    fn search(&self, scope: &str, tokens: &[String], limit: usize) -> Vec<i64> {
        if limit == 0 || self.rows.is_empty() || tokens.is_empty() {
            return Vec::new();
        }
        let total = self.rows.len() as f64;
        let mut scores: std::collections::HashMap<usize, f64> = std::collections::HashMap::new();
        for token in tokens {
            let Some(postings) = self.postings.get(token) else {
                continue;
            };
            let df = postings.len() as f64;
            let idf = ((total - df + 0.5) / (df + 0.5) + 1.0).ln().max(0.0);
            for posting in postings {
                let row = &self.rows[posting.row];
                if !scope_matches(scope, &row.scope) {
                    continue;
                }
                let tf = f64::from(posting.tf);
                let denom = tf + 1.2 * (0.25 + 0.75 * row.len / self.avg_len);
                *scores.entry(posting.row).or_insert(0.0) += idf * tf * 2.2 / denom.max(f64::MIN_POSITIVE);
            }
        }
        let mut ranked: Vec<(usize, f64)> = scores.into_iter().collect();
        ranked.sort_unstable_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    let ra = &self.rows[a.0];
                    let rb = &self.rows[b.0];
                    rb.priority
                        .cmp(&ra.priority)
                        .then_with(|| rb.updated_at.cmp(&ra.updated_at))
                        .then_with(|| rb.created_at.cmp(&ra.created_at))
                        .then_with(|| ra.id.cmp(&rb.id))
                })
        });
        ranked.truncate(limit);
        ranked.into_iter().map(|(i, _)| self.rows[i].id).collect()
    }
}

impl Db {
    fn one<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        map: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Option<T>> {
        self.with(|c| Ok(c.query_row(sql, params, map).optional()?))
    }

    pub fn create_flow(
        &self,
        id: &str,
        target: &str,
        scope: &str,
        options: &serde_json::Value,
    ) -> Result<Flow> {
        let now = timeutil::now();
        self.with(|c| {
            c.execute(
                "INSERT INTO flows (id, target, scope, status, options, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![
                    id,
                    target,
                    scope,
                    FlowStatus::Created.as_str(),
                    options.to_string(),
                    now
                ],
            )?;
            Ok(())
        })?;
        self.get_flow(id)?
            .ok_or_else(|| crate::CoreError::Other("flow disappeared".into()))
    }

    fn flow_from_row(r: &Row<'_>) -> rusqlite::Result<Flow> {
        let opts: String = r.get(4)?;
        Ok(Flow {
            id: r.get(0)?,
            target: r.get(1)?,
            scope: r.get(2)?,
            status: super::parse_state_cell(r.get(3)?, FlowStatus::parse)?,
            options: serde_json::from_str(&opts).unwrap_or(serde_json::Value::Null),
            created_at: r.get(5)?,
            updated_at: r.get(6)?,
        })
    }

    pub fn get_flow(&self, id: &str) -> Result<Option<Flow>> {
        self.one(
            "SELECT id, target, scope, status, options, created_at, updated_at
             FROM flows WHERE id = ?1",
            params![id],
            Self::flow_from_row,
        )
    }

    pub fn list_flows(&self, limit: i64) -> Result<Vec<Flow>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, target, scope, status, options, created_at, updated_at
                 FROM flows ORDER BY created_at DESC LIMIT ?1",
            )?;
            let rows = st.query_map(params![limit], Self::flow_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn set_flow_status(&self, id: &str, status: FlowStatus) -> Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE flows SET status = ?1, updated_at = ?2 WHERE id = ?3",
                params![status.as_str(), timeutil::now(), id],
            )?;
            Ok(())
        })
    }

    pub fn abandon_interrupted_flows(&self) -> Result<usize> {
        let ids: Vec<String> = self.with(|c| {
            let mut st = c.prepare("SELECT id FROM flows WHERE status = 'running'")?;
            let rows = st.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })?;
        for id in &ids {
            self.set_flow_status(id, FlowStatus::Aborted)?;

            self.with(|c| {
                c.execute(
                    "UPDATE exploration_nodes SET state = 'blocked', updated_at = ?1
                     WHERE flow_id = ?2 AND state = 'running'",
                    params![timeutil::now(), id],
                )?;
                Ok(())
            })?;
            self.add_event(
                Some(id),
                None,
                "warn",
                "flow",
                "flow interrupted: the process ended before it could finish",
                None,
            )?;
        }
        Ok(ids.len())
    }

    fn update_flow_options(
        &self,
        id: &str,
        mutate: impl FnOnce(&mut serde_json::Value),
    ) -> Result<()> {
        let mut options = self
            .get_flow(id)?
            .ok_or_else(|| crate::CoreError::Other(format!("no such flow: {id}")))?
            .options;
        if !options.is_object() {
            options = serde_json::json!({});
        }
        mutate(&mut options);
        self.with(|c| {
            c.execute(
                "UPDATE flows SET options = ?1, updated_at = ?2 WHERE id = ?3",
                params![options.to_string(), timeutil::now(), id],
            )?;
            Ok(())
        })
    }

    pub fn set_flow_stats(&self, id: &str, steps: usize, tool_calls: usize) -> Result<()> {
        self.update_flow_options(id, |options| {
            options["steps"] = serde_json::json!(steps);
            options["tool_calls"] = serde_json::json!(tool_calls);
        })
    }

    pub fn set_flow_footprint(&self, id: &str, footprint: &serde_json::Value) -> Result<()> {
        self.update_flow_options(id, |options| {
            options["footprint"] = footprint.clone();
        })
    }

    pub fn save_flow_checkpoint(
        &self,
        flow_id: &str,
        phase: &str,
        rounds: i64,
        steps: i64,
        note: &str,
    ) -> Result<()> {
        let now = timeutil::now();
        self.with(|c| {
            c.execute(
                "INSERT INTO flow_checkpoints
                    (flow_id, phase, rounds, steps, note, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6)
                 ON CONFLICT(flow_id) DO UPDATE SET
                    phase=excluded.phase,
                    rounds=excluded.rounds,
                    steps=excluded.steps,
                    note=excluded.note,
                    updated_at=excluded.updated_at",
                params![flow_id, phase, rounds, steps, note, now],
            )?;
            Ok(())
        })
    }

    pub fn flow_checkpoint(&self, flow_id: &str) -> Result<Option<FlowCheckpoint>> {
        self.one(
            "SELECT flow_id, phase, rounds, steps, note, updated_at
             FROM flow_checkpoints WHERE flow_id=?1",
            params![flow_id],
            |r| {
                Ok(FlowCheckpoint {
                    flow_id: r.get(0)?,
                    phase: r.get(1)?,
                    rounds: r.get(2)?,
                    steps: r.get(3)?,
                    note: r.get(4)?,
                    updated_at: r.get(5)?,
                })
            },
        )
    }

    pub fn delete_flow_checkpoint(&self, flow_id: &str) -> Result<()> {
        self.with(|c| {
            c.execute(
                "DELETE FROM flow_checkpoints WHERE flow_id=?1",
                params![flow_id],
            )?;
            Ok(())
        })
    }

    pub fn mark_unverified_findings_needs_review(&self, flow_id: &str) -> Result<usize> {
        self.with(|c| {
            Ok(c.execute(
                "UPDATE findings
                 SET status = 'needs-review'
                 WHERE flow_id = ?1 AND status = 'open'
                   AND id NOT IN (SELECT finding_id FROM finding_traffic)",
                params![flow_id],
            )?)
        })
    }

    pub fn mark_finding_reproduced(&self, id: i64, note: &str) -> Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE findings SET judge = ?2 WHERE id = ?1",
                params![id, note],
            )?;
            Ok(())
        })
    }

    pub fn mark_finding_needs_review(&self, id: i64, note: &str) -> Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE findings SET status = 'needs-review', judge = ?2 WHERE id = ?1",
                params![id, note],
            )?;
            Ok(())
        })
    }

    pub fn insert_task(
        &self,
        flow_id: &str,
        role: &str,
        kind: &str,
        input: &serde_json::Value,
    ) -> Result<i64> {
        self.with(|c| {
            c.execute(
                "INSERT INTO tasks (flow_id, role, kind, input, status, created_at)
                 VALUES (?1, ?2, ?3, ?4, 'queued', ?5)",
                params![flow_id, role, kind, input.to_string(), timeutil::now()],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn task_started(&self, id: i64) -> Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE tasks SET status='running', started_at=?1, attempts=attempts+1 WHERE id=?2",
                params![timeutil::now(), id],
            )?;
            Ok(())
        })
    }

    pub fn task_finished(
        &self,
        id: i64,
        status: &str,
        output: Option<&serde_json::Value>,
        error: Option<&str>,
    ) -> Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE tasks SET status=?1, output=?2, error=?3, finished_at=?4 WHERE id=?5",
                params![
                    status,
                    output.map(|v| v.to_string()),
                    error,
                    timeutil::now(),
                    id
                ],
            )?;
            Ok(())
        })
    }

    fn task_from_row(r: &Row<'_>) -> rusqlite::Result<TaskRow> {
        let input: String = r.get(4)?;
        let output: Option<String> = r.get(5)?;
        Ok(TaskRow {
            id: r.get(0)?,
            flow_id: r.get(1)?,
            role: r.get(2)?,
            kind: r.get(3)?,
            input: serde_json::from_str(&input).unwrap_or(serde_json::Value::Null),
            output: output.and_then(|s| serde_json::from_str(&s).ok()),
            status: r.get(6)?,
            error: r.get(7)?,
            created_at: r.get(8)?,
            started_at: r.get(9)?,
            finished_at: r.get(10)?,
        })
    }

    pub fn tasks_for_flow(&self, flow_id: &str) -> Result<Vec<TaskRow>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, flow_id, role, kind, input, output, status, error,
                        created_at, started_at, finished_at
                 FROM tasks WHERE flow_id = ?1 ORDER BY id",
            )?;
            let rows = st.query_map(params![flow_id], Self::task_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn add_event(
        &self,
        flow_id: Option<&str>,
        task_id: Option<i64>,
        level: &str,
        kind: &str,
        message: &str,
        data: Option<&serde_json::Value>,
    ) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO events (flow_id, task_id, ts, level, kind, message, data)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    flow_id,
                    task_id,
                    timeutil::now(),
                    level,
                    kind,
                    message,
                    data.map(|v| v.to_string())
                ],
            )?;
            Ok(())
        })
    }

    pub fn events_for_flow(&self, flow_id: &str) -> Result<Vec<EventRow>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, flow_id, ts, level, kind, message FROM events
                 WHERE flow_id = ?1 ORDER BY id",
            )?;
            let rows = st.query_map(params![flow_id], |r| {
                Ok(EventRow {
                    id: r.get(0)?,
                    flow_id: r.get(1)?,
                    ts: r.get(2)?,
                    level: r.get(3)?,
                    kind: r.get(4)?,
                    message: r.get(5)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn add_phish_event(
        &self,
        campaign: &str,
        kind: &str,
        marker: &str,
        username: &str,
        password_present: bool,
        user_agent: &str,
        source: &str,
    ) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO phish_events
                 (campaign, kind, marker, username, password_present, user_agent, source, ts)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    campaign,
                    kind,
                    marker,
                    username,
                    password_present as i64,
                    user_agent,
                    source,
                    timeutil::now()
                ],
            )?;
            Ok(())
        })
    }

    pub fn phish_events(&self, campaign: &str) -> Result<Vec<PhishEventRow>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT campaign, kind, marker, username, password_present, user_agent, source, ts
                 FROM phish_events
                 WHERE ?1 = '' OR campaign = ?1
                 ORDER BY id",
            )?;
            let rows = st.query_map(params![campaign], |r| {
                Ok(PhishEventRow {
                    campaign: r.get(0)?,
                    kind: r.get(1)?,
                    marker: r.get(2)?,
                    username: r.get(3)?,
                    password_present: r.get::<_, i64>(4)? != 0,
                    user_agent: r.get(5)?,
                    source: r.get(6)?,
                    ts: r.get(7)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn add_beacon_checkin(&self, host_id: &str, fingerprint: &str, body: &str) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO beacon_checkins (host_id, fingerprint, body, ts)
                 VALUES (?1, ?2, ?3, ?4)",
                params![host_id, fingerprint, body, timeutil::now()],
            )?;
            Ok(())
        })
    }

    pub fn latest_beacon_checkins(&self) -> Result<Vec<BeaconCheckinRow>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT host_id, fingerprint, body, ts FROM beacon_checkins
                 WHERE id IN (SELECT MAX(id) FROM beacon_checkins GROUP BY host_id)
                 ORDER BY host_id",
            )?;
            let rows = st.query_map([], |r| {
                Ok(BeaconCheckinRow {
                    host_id: r.get(0)?,
                    fingerprint: r.get(1)?,
                    body: r.get(2)?,
                    ts: r.get(3)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn add_command(&self, c: &CommandRow) -> Result<i64> {
        self.with(|conn| {
            conn.execute(
                "INSERT INTO commands
                 (flow_id, ts, tool, binary, args, cwd, exit_code, timed_out, truncated,
                  bytes_out, duration_ms, stdout_path, stderr_path, resolved_ips)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                params![
                    c.flow_id,
                    c.ts,
                    c.tool,
                    c.binary,
                    serde_json::to_string(&c.args).unwrap_or_else(|_| "[]".into()),
                    c.cwd,
                    c.exit_code,
                    c.timed_out as i64,
                    c.truncated as i64,
                    c.bytes_out,
                    c.duration_ms,
                    c.stdout_path,
                    c.stderr_path,
                    serde_json::to_string(&c.resolved_ips).unwrap_or_else(|_| "[]".into()),
                ],
            )?;
            Ok(conn.last_insert_rowid())
        })
    }

    fn command_from_row(r: &Row<'_>) -> rusqlite::Result<CommandRow> {
        let args: String = r.get(5)?;
        let resolved_ips: Option<String> = r.get(14).unwrap_or(None);
        Ok(CommandRow {
            id: r.get(0)?,
            flow_id: r.get(1)?,
            ts: r.get(2)?,
            tool: r.get(3)?,
            binary: r.get(4)?,
            args: serde_json::from_str(&args).unwrap_or_default(),
            cwd: r.get(6)?,
            exit_code: r.get(7)?,
            timed_out: r.get(8)?,
            truncated: r.get(9)?,
            bytes_out: r.get(10)?,
            duration_ms: r.get(11)?,
            stdout_path: r.get(12)?,
            stderr_path: r.get(13)?,
            resolved_ips: resolved_ips
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default(),
        })
    }

    pub fn commands_for_flow(&self, flow_id: &str) -> Result<Vec<CommandRow>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, flow_id, ts, tool, binary, args, cwd, exit_code, timed_out,
                        truncated, bytes_out, duration_ms, stdout_path, stderr_path, resolved_ips
                 FROM commands WHERE flow_id = ?1 ORDER BY id",
            )?;
            let rows = st.query_map(params![flow_id], Self::command_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn add_finding(&self, flow_id: &str, f: &NewFinding) -> Result<i64> {
        self.with(|c| {
            c.execute(
                "INSERT INTO findings
                 (flow_id, ts, title, severity, asset, port, proto, description, evidence,
                  remediation, confidence, judge, status)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,'open')",
                params![
                    flow_id,
                    timeutil::now(),
                    f.title,
                    f.severity.as_str(),
                    f.asset,
                    f.port,
                    f.proto,
                    f.description,
                    f.evidence,
                    f.remediation,
                    f.confidence,
                    f.judge
                ],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    fn finding_from_row(r: &Row<'_>) -> rusqlite::Result<Finding> {
        Ok(Finding {
            id: r.get(0)?,
            flow_id: r.get(1)?,
            ts: r.get(2)?,
            title: r.get(3)?,
            severity: super::parse_state_cell(r.get(4)?, Severity::parse)?,
            asset: r.get(5)?,
            port: r.get(6)?,
            proto: r.get(7)?,
            description: r.get(8)?,
            evidence: r.get(9)?,
            remediation: r.get(10)?,
            confidence: r.get(11)?,
            judge: r.get(12)?,
            status: r.get(13)?,
        })
    }

    pub fn finding(&self, id: i64) -> Result<Option<Finding>> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT id, flow_id, ts, title, severity, asset, port, proto, description,
                        evidence, remediation, confidence, judge, status
                 FROM findings WHERE id = ?1",
                params![id],
                Self::finding_from_row,
            )
            .optional()?)
        })
    }

    pub fn finding_keys_for_flow(
        &self,
        flow_id: &str,
    ) -> Result<Vec<(i64, String, String, String)>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, title, asset, description FROM findings WHERE flow_id = ?1 ORDER BY id",
            )?;
            let rows = st.query_map(params![flow_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn findings_for_flow(&self, flow_id: &str) -> Result<Vec<Finding>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, flow_id, ts, title, severity, asset, port, proto, description,
                        evidence, remediation, confidence, judge, status
                 FROM findings WHERE flow_id = ?1
                 ORDER BY id",
            )?;
            let mut rows = st
                .query_map(params![flow_id], Self::finding_from_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows.sort_by_key(|f| (f.severity.rank(), f.id));
            Ok(rows)
        })
    }

    pub fn set_finding_status(&self, id: i64, status: &str) -> Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE findings SET status=?1 WHERE id=?2",
                params![status, id],
            )?;
            Ok(())
        })
    }

    pub fn judge_finding(&self, id: i64, judge: &str, confidence: f64) -> Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE findings SET judge=?1, confidence=?2 WHERE id=?3",
                params![judge, confidence.clamp(0.0, 1.0), id],
            )?;
            Ok(())
        })
    }

    pub fn add_artifact(
        &self,
        flow_id: Option<&str>,
        kind: &str,
        path: &str,
        bytes: u64,
        expires_at: i64,
    ) -> Result<i64> {
        self.with(|c| {
            c.execute(
                "INSERT INTO artifacts (flow_id, kind, path, bytes, created_at, expires_at, compressed)
                 VALUES (?1,?2,?3,?4,?5,?6,0)",
                params![flow_id, kind, path, bytes as i64, timeutil::now(), expires_at],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    fn artifact_from_row(r: &Row<'_>) -> rusqlite::Result<ArtifactRow> {
        Ok(ArtifactRow {
            id: r.get(0)?,
            flow_id: r.get(1)?,
            kind: r.get(2)?,
            path: r.get(3)?,
            bytes: r.get(4)?,
            created_at: r.get(5)?,
            expires_at: r.get(6)?,
            compressed: r.get::<_, i64>(7)? != 0,
        })
    }

    pub fn artifacts_expired(&self, before: i64) -> Result<Vec<ArtifactRow>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, flow_id, kind, path, bytes, created_at, expires_at, compressed
                 FROM artifacts WHERE expires_at <= ?1 ORDER BY expires_at",
            )?;
            let rows = st.query_map(params![before], Self::artifact_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn artifacts_for_flow(&self, flow_id: &str) -> Result<Vec<ArtifactRow>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, flow_id, kind, path, bytes, created_at, expires_at, compressed
                 FROM artifacts WHERE flow_id = ?1 ORDER BY created_at",
            )?;
            let rows = st.query_map(params![flow_id], Self::artifact_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn all_artifacts(&self) -> Result<Vec<ArtifactRow>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, flow_id, kind, path, bytes, created_at, expires_at, compressed
                 FROM artifacts ORDER BY created_at",
            )?;
            let rows = st.query_map([], Self::artifact_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn update_artifact(&self, id: i64, path: &str, bytes: u64, compressed: bool) -> Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE artifacts SET path=?1, bytes=?2, compressed=?3 WHERE id=?4",
                params![path, bytes as i64, compressed as i64, id],
            )?;
            Ok(())
        })
    }

    pub fn delete_artifact(&self, id: i64) -> Result<()> {
        self.with(|c| {
            c.execute("DELETE FROM artifacts WHERE id=?1", params![id])?;
            Ok(())
        })
    }

    pub fn delete_flow(&self, flow_id: &str) -> Result<Option<DeleteSummary>> {
        self.with(|c| {
            if c.query_row("SELECT 1 FROM flows WHERE id=?1", params![flow_id], |_| {
                Ok(())
            })
            .optional()?
            .is_none()
            {
                return Ok(None);
            }

            let artifacts: Vec<ArtifactRow> = {
                let mut st = c.prepare(
                    "SELECT id, flow_id, kind, path, bytes, created_at, expires_at, compressed
                     FROM artifacts WHERE flow_id = ?1",
                )?;
                let rows = st.query_map(params![flow_id], Self::artifact_from_row)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            c.execute("PRAGMA foreign_keys=OFF", [])?;
            c.execute("BEGIN", [])?;
            let result = (|| -> rusqlite::Result<(usize, usize)> {

                c.execute(
                    "DELETE FROM finding_traffic
                     WHERE finding_id IN (SELECT id FROM findings WHERE flow_id=?1)",
                    params![flow_id],
                )?;
                c.execute(
                    "DELETE FROM finding_assets
                     WHERE finding_id IN (SELECT id FROM findings WHERE flow_id=?1)
                        OR asset_id IN (SELECT id FROM assets WHERE flow_id=?1)",
                    params![flow_id],
                )?;
                c.execute(
                    "DELETE FROM finding_retests
                     WHERE finding_id IN (SELECT id FROM findings WHERE flow_id=?1)",
                    params![flow_id],
                )?;
                c.execute("DELETE FROM findings WHERE flow_id=?1", params![flow_id])?;
                c.execute("DELETE FROM traffic WHERE flow_id=?1", params![flow_id])?;
                c.execute(
                    "DELETE FROM exploration_anchors
                     WHERE node_id IN (SELECT id FROM exploration_nodes WHERE flow_id=?1)
                        OR asset_id IN (SELECT id FROM assets WHERE flow_id=?1)",
                    params![flow_id],
                )?;
                c.execute(
                    "DELETE FROM exploration_edges WHERE flow_id=?1",
                    params![flow_id],
                )?;
                c.execute(
                    "DELETE FROM exploration_nodes WHERE flow_id=?1",
                    params![flow_id],
                )?;
                c.execute("DELETE FROM assets WHERE flow_id=?1", params![flow_id])?;
                c.execute("DELETE FROM goals WHERE flow_id=?1", params![flow_id])?;
                c.execute("DELETE FROM constraints WHERE flow_id=?1", params![flow_id])?;
                c.execute(
                    "DELETE FROM flow_checkpoints WHERE flow_id=?1",
                    params![flow_id],
                )?;
                c.execute("DELETE FROM tasks WHERE flow_id=?1", params![flow_id])?;
                let commands =
                    c.execute("DELETE FROM commands WHERE flow_id=?1", params![flow_id])?;
                let events = c.execute("DELETE FROM events WHERE flow_id=?1", params![flow_id])?;
                c.execute("DELETE FROM artifacts WHERE flow_id=?1", params![flow_id])?;
                c.execute("DELETE FROM flows WHERE id=?1", params![flow_id])?;
                Ok((commands, events))
            })();

            let restored = c.execute("PRAGMA foreign_keys=ON", []).is_ok();
            match result {
                Ok((commands, events)) if restored => {
                    c.execute("COMMIT", [])?;
                    Ok(Some(DeleteSummary {
                        commands,
                        events,
                        artifacts,
                    }))
                }
                Ok(_) => {
                    let _ = c.execute("ROLLBACK", []);
                    Err(crate::CoreError::Other(
                        "could not restore foreign_keys after delete".into(),
                    ))
                }
                Err(e) => {
                    let _ = c.execute("ROLLBACK", []);
                    Err(e.into())
                }
            }
        })
    }

    fn session_from_row(r: &Row<'_>) -> rusqlite::Result<SessionRow> {
        Ok(SessionRow {
            id: r.get(0)?,
            title: r.get(1)?,
            created_at: r.get(2)?,
            updated_at: r.get(3)?,
            target: r.get(4)?,
            scope: r.get(5)?,
            roles: r.get(6)?,
            offensive: r.get::<_, i64>(7)? != 0,
            dry_run: r.get::<_, i64>(8)? != 0,
            steps: r.get::<_, Option<i64>>(9)?.map(|n| n.max(0) as usize),
            transcript: r.get(10)?,
        })
    }

    const SESSION_COLUMNS: &'static str =
        "id, title, created_at, updated_at, target, scope, roles, offensive, dry_run, steps, transcript";

    pub fn create_session(&self, title: &str) -> Result<SessionRow> {
        let id = crate::ids::new_session();
        let now = timeutil::now();
        self.with(|c| {
            c.execute(
                "INSERT INTO sessions (id, title, created_at, updated_at, transcript)
                 VALUES (?1, ?2, ?3, ?3, '[]')",
                params![id, title, now],
            )?;
            Ok(())
        })?;
        self.get_session(&id)?
            .ok_or_else(|| crate::CoreError::Other("session disappeared".into()))
    }

    pub fn get_session(&self, id: &str) -> Result<Option<SessionRow>> {
        self.with(|c| {
            Ok(c.query_row(
                &format!(
                    "SELECT {} FROM sessions WHERE id = ?1",
                    Self::SESSION_COLUMNS
                ),
                params![id],
                Self::session_from_row,
            )
            .optional()?)
        })
    }

    pub fn list_sessions(&self, limit: i64) -> Result<Vec<SessionRow>> {
        self.with(|c| {
            let mut st = c.prepare(&format!(
                "SELECT {} FROM sessions ORDER BY updated_at DESC LIMIT ?1",
                Self::SESSION_COLUMNS
            ))?;
            let rows = st.query_map(params![limit.max(1)], Self::session_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn latest_session(&self) -> Result<Option<SessionRow>> {
        Ok(self.list_sessions(1)?.into_iter().next())
    }

    pub fn update_session(&self, s: &SessionRow) -> Result<()> {
        let now = timeutil::now();
        self.with(|c| {
            c.execute(
                "UPDATE sessions SET title=?2, updated_at=?3, target=?4, scope=?5,
                    roles=?6, offensive=?7, dry_run=?8, steps=?9, transcript=?10
                 WHERE id=?1",
                params![
                    s.id,
                    s.title,
                    now,
                    s.target,
                    s.scope,
                    s.roles,
                    if s.offensive { 1 } else { 0 },
                    if s.dry_run { 1 } else { 0 },
                    s.steps.map(|n| n as i64),
                    s.transcript
                ],
            )?;
            Ok(())
        })
    }

    pub fn rename_session(&self, id: &str, title: &str) -> Result<bool> {
        let now = timeutil::now();
        self.with(|c| {
            let n = c.execute(
                "UPDATE sessions SET title=?2, updated_at=?3 WHERE id=?1",
                params![id, title, now],
            )?;
            Ok(n > 0)
        })
    }

    pub fn delete_session(&self, id: &str) -> Result<bool> {
        self.with(|c| {
            let n = c.execute("DELETE FROM sessions WHERE id=?1", params![id])?;
            Ok(n > 0)
        })
    }

    pub fn session_count(&self) -> Result<i64> {
        self.with(|c| Ok(c.query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))?))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn memory_add_full(
        &self,
        scope: &str,
        kind: &str,
        text: &str,
        embedding: Option<&[f32]>,
        priority: i64,
        scene: &str,
        source_ids: &str,
        metadata: &str,
    ) -> Result<i64> {
        let blob = embedding.map(encode_embedding);
        let now = timeutil::now();
        let priority = priority.clamp(0, 100);
        let (id, inserted) = self.with(|c| {
            let existing: Option<i64> = c
                .query_row(
                    "SELECT id FROM memory
                     WHERE scope = ?1 AND kind = ?2
                       AND lower(trim(text)) = lower(trim(?3))
                     LIMIT 1",
                    params![scope, kind, text],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(id) = existing {
                c.execute(
                    "UPDATE memory
                     SET hits = hits + 1,
                         priority = MAX(priority, ?2),
                         updated_at = ?3,
                         version = version + 1
                     WHERE id = ?1",
                    params![id, priority, now],
                )?;
                return Ok((id, false));
            }
            c.execute(
                "INSERT INTO memory
                    (scope, kind, text, embedding, hits, created_at, priority, scene,
                     source_ids, metadata, updated_at, version)
                 VALUES (?1,?2,?3,?4,0,?5,?6,?7,?8,?9,?5,0)",
                params![scope, kind, text, blob, now, priority, scene, source_ids, metadata],
            )?;
            let id = c.last_insert_rowid();
            c.execute(
                "INSERT INTO memory_fts (rowid, text) VALUES (?1, ?2)",
                params![id, text],
            )?;
            Ok((id, true))
        })?;
        self.invalidate_memory_cache(inserted, true);
        Ok(id)
    }

    pub fn memory_add(
        &self,
        scope: &str,
        kind: &str,
        text: &str,
        embedding: Option<&[f32]>,
    ) -> Result<i64> {
        self.memory_add_full(scope, kind, text, embedding, 50, "", "", "{}")
    }

    fn memory_from_row(r: &Row<'_>) -> rusqlite::Result<MemoryRow> {
        Ok(MemoryRow {
            id: r.get(0)?,
            scope: r.get(1)?,
            kind: r.get(2)?,
            text: r.get(3)?,
            hits: r.get(4)?,
            created_at: r.get(5)?,
            priority: r.get(6)?,
            scene: r.get(7)?,
            updated_at: r.get(8)?,
            score: None,
        })
    }

    const MEMORY_COLUMNS: &'static str =
        "m.id, m.scope, m.kind, m.text, m.hits, m.created_at, m.priority, m.scene, m.updated_at";

    fn memory_rows_by_ids(&self, ids: &[i64]) -> Result<Vec<MemoryRow>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut rows = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(400) {
            let placeholders = std::iter::repeat("?")
                .take(chunk.len())
                .collect::<Vec<_>>()
                .join(",");
            let mut part = self.with(|c| {
                let mut st = c.prepare(&format!(
                    "SELECT {} FROM memory m WHERE m.id IN ({placeholders})",
                    Self::MEMORY_COLUMNS
                ))?;
                let rows = st.query_map(
                    rusqlite::params_from_iter(chunk.iter()),
                    Self::memory_from_row,
                )?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })?;
            rows.append(&mut part);
        }
        Ok(rows)
    }

    fn keyword_like(&self, scope: &str, query: &str, limit: i64) -> Result<Vec<MemoryRow>> {
        let like = format!("%{}%", query.replace('%', "").replace('_', ""));
        self.with(|c| {
            let mut st = c.prepare(&format!(
                "SELECT {} FROM memory m
                 WHERE (m.scope = ?1 OR m.scope = 'global') AND m.text LIKE ?2
                 ORDER BY m.priority DESC, m.created_at DESC LIMIT ?3",
                Self::MEMORY_COLUMNS
            ))?;
            let rows = st.query_map(params![scope, like, limit], Self::memory_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    fn text_index(&self) -> Result<std::sync::Arc<TextIndex>> {
        {
            let cache = self.memory_cache_lock();
            if let Some(index) = &cache.text {
                return Ok(index.clone());
            }
        }
        let raw: Vec<(i64, String, String, i64, i64, i64)> = self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, scope, text, priority, created_at, updated_at
                 FROM memory ORDER BY id",
            )?;
            let rows = st.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })?;
        let mut rows = Vec::with_capacity(raw.len());
        let mut postings: std::collections::HashMap<String, Vec<Posting>> =
            std::collections::HashMap::new();
        let mut total_len = 0usize;
        for (index, (id, scope, text, priority, created_at, updated_at)) in
            raw.into_iter().enumerate()
        {
            let tokens = tokenize(&text);
            let len = tokens.len();
            total_len += len;
            let mut counts: std::collections::HashMap<String, u32> =
                std::collections::HashMap::new();
            for token in tokens {
                *counts.entry(token).or_default() += 1;
            }
            for (token, tf) in counts {
                postings
                    .entry(token)
                    .or_default()
                    .push(Posting { row: index, tf });
            }
            rows.push(IndexedRow {
                id,
                scope,
                priority,
                created_at,
                updated_at,
                len: len as f64,
            });
        }
        let avg_len = if rows.is_empty() {
            1.0
        } else {
            (total_len as f64 / rows.len() as f64).max(1.0)
        };
        let index = std::sync::Arc::new(TextIndex {
            rows,
            postings,
            avg_len,
        });
        self.memory_cache_lock().text = Some(index.clone());
        Ok(index)
    }

    pub fn memory_keyword(&self, scope: &str, query: &str, limit: i64) -> Result<Vec<MemoryRow>> {
        let limit = limit.clamp(0, 1_000);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let key = (scope.to_string(), query.to_string(), limit);
        {
            let cache = self.memory_cache_lock();
            if let Some(rows) = cache.keyword.get(&key) {
                return Ok(rows.clone());
            }
        }
        let tokens = tokenize(query);
        let rows = if tokens.is_empty() {
            self.keyword_like(scope, query, limit)?
        } else {
            let index = self.text_index()?;
            let ids = index.search(scope, &tokens, limit as usize);
            if ids.is_empty() {
                self.keyword_like(scope, query, limit)?
            } else {
                let mut fetched = self.memory_rows_by_ids(&ids)?;
                let order: std::collections::HashMap<i64, usize> = ids
                    .iter()
                    .enumerate()
                    .map(|(rank, id)| (*id, rank))
                    .collect();
                fetched.sort_by_key(|row| order.get(&row.id).copied().unwrap_or(usize::MAX));
                fetched
            }
        };
        {
            let mut cache = self.memory_cache_lock();
            if cache.keyword.len() >= 512 {
                cache.keyword.clear();
            }
            cache.keyword.insert(key, rows.clone());
        }
        Ok(rows)
    }

    fn embedding_index(&self) -> Result<std::sync::Arc<EmbeddingIndex>> {
        {
            let cache = self.memory_cache_lock();
            if let Some(index) = &cache.embeddings {
                return Ok(index.clone());
            }
        }
        let raw: Vec<(i64, String, Vec<u8>)> = self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, scope, embedding FROM memory
                 WHERE embedding IS NOT NULL ORDER BY id",
            )?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })?;
        let mut rows = Vec::new();
        let mut scopes: std::collections::HashMap<String, Vec<usize>> =
            std::collections::HashMap::new();
        for (id, scope, blob) in raw {
            let Some(values) = decode_embedding(&blob) else {
                continue;
            };
            if values.is_empty() {
                continue;
            }
            let norm = norm_fast(&values);
            let index = rows.len();
            scopes.entry(scope).or_default().push(index);
            rows.push(CachedEmbedding {
                id,
                norm,
                values,
            });
        }
        let index = std::sync::Arc::new(EmbeddingIndex { rows, scopes });
        self.memory_cache_lock().embeddings = Some(index.clone());
        Ok(index)
    }

    pub fn memory_vector(
        &self,
        scope: &str,
        query_vec: &[f32],
        limit: i64,
    ) -> Result<Vec<MemoryRow>> {
        let limit = limit.clamp(0, 1_000) as usize;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let key = (
            scope.to_string(),
            query_vec.iter().map(|v| v.to_bits()).collect::<Vec<u32>>(),
            limit as i64,
        );
        {
            let cache = self.memory_cache_lock();
            if let Some(rows) = cache.vector.get(&key) {
                return Ok(rows.clone());
            }
        }
        let index = self.embedding_index()?;
        let qnorm = norm_fast(query_vec);
        let mut scored: Vec<(i64, f32)> = Vec::new();
        if qnorm > 0.0 && qnorm.is_finite() {
            let empty = Vec::new();
            let local = index.scopes.get(scope).unwrap_or(&empty);
            let global = if scope == "global" {
                &empty
            } else {
                index.scopes.get("global").unwrap_or(&empty)
            };
            for &row_index in local.iter().chain(global.iter()) {
                let row = &index.rows[row_index];
                if row.values.len() != query_vec.len() || row.norm == 0.0 {
                    continue;
                }
                let score = dot_fast(query_vec, &row.values) / (qnorm * row.norm);
                if score > 0.0 {
                    scored.push((row.id, score));
                }
            }
        }
        if scored.len() > limit {
            let cmp = |a: &(i64, f32), b: &(i64, f32)| {
                b.1.partial_cmp(&a.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.0.cmp(&b.0))
            };
            scored.select_nth_unstable_by(limit - 1, cmp);
            scored.truncate(limit);
        }
        scored.sort_unstable_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        let ids: Vec<i64> = scored.iter().map(|(id, _)| *id).collect();
        let mut rows = self.memory_rows_by_ids(&ids)?;
        let scores: std::collections::HashMap<i64, f32> = scored.into_iter().collect();
        for row in &mut rows {
            row.score = scores.get(&row.id).map(|s| f64::from(*s));
        }
        rows.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.id.cmp(&b.id))
        });
        {
            let mut cache = self.memory_cache_lock();
            if cache.vector.len() >= 256 {
                cache.vector.clear();
            }
            cache.vector.insert(key, rows.clone());
        }
        Ok(rows)
    }

    pub fn memory_search(
        &self,
        scope: &str,
        query: &str,
        query_vec: Option<&[f32]>,
        limit: i64,
    ) -> Result<Vec<MemoryRow>> {
        const RRF_K: f64 = 60.0;
        if query.trim().is_empty() {
            return self.memory_recent(scope, limit);
        }
        let pool = (limit.max(1) * 3).max(12);
        let keyword = self.memory_keyword(scope, query, pool).unwrap_or_default();
        let vector = match query_vec {
            Some(v) => self.memory_vector(scope, v, pool).unwrap_or_default(),
            None => Vec::new(),
        };
        let now = timeutil::now();
        let mut fused: std::collections::HashMap<i64, (MemoryRow, f64)> =
            std::collections::HashMap::new();
        for (rank, row) in keyword.into_iter().enumerate() {
            let entry = fused.entry(row.id).or_insert_with(|| (row, 0.0));
            entry.1 += 1.0 / (RRF_K + rank as f64 + 1.0);
        }
        for (rank, row) in vector.into_iter().enumerate() {
            let entry = fused.entry(row.id).or_insert_with(|| (row, 0.0));
            entry.1 += 1.0 / (RRF_K + rank as f64 + 1.0);
        }
        let mut out: Vec<MemoryRow> = fused
            .into_values()
            .map(|(mut row, base)| {
                let age_days =
                    ((now - row.updated_at.max(row.created_at)).max(0) as f64) / 86_400.0;
                let recency = 0.05 * (-age_days / 30.0).exp();
                let priority = (row.priority.clamp(0, 100) as f64) / 2_000.0;
                row.score = Some(base + recency + priority);
                row
            })
            .collect();
        out.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        out.truncate(limit.max(0) as usize);
        Ok(out)
    }

    pub fn memory_forget(&self, scope: &str) -> Result<usize> {
        let removed = self.with(|c| {
            c.execute(
                "DELETE FROM memory_fts WHERE rowid IN (SELECT id FROM memory WHERE scope = ?1)",
                params![scope],
            )?;
            let removed = c.execute("DELETE FROM memory WHERE scope = ?1", params![scope])?;
            c.execute("DELETE FROM memory_scenes WHERE scope = ?1", params![scope])?;
            c.execute(
                "DELETE FROM memory_persona WHERE scope = ?1",
                params![scope],
            )?;
            c.execute("DELETE FROM memory_l0 WHERE scope = ?1", params![scope])?;
            c.execute(
                "DELETE FROM meta WHERE key = ?1",
                params![format!("memory_l0_cursor:{scope}")],
            )?;
            Ok(removed)
        })?;
        self.invalidate_memory_cache(true, true);
        Ok(removed)
    }

    pub fn memory_all(&self, limit: i64) -> Result<Vec<MemoryRow>> {
        self.with(|c| {
            let mut st = c.prepare(&format!(
                "SELECT {} FROM memory m ORDER BY m.updated_at DESC LIMIT ?1",
                Self::MEMORY_COLUMNS
            ))?;
            let rows = st.query_map(params![limit], Self::memory_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn memory_recent(&self, scope: &str, limit: i64) -> Result<Vec<MemoryRow>> {
        self.with(|c| {
            let mut st = c.prepare(&format!(
                "SELECT {} FROM memory m
                 WHERE m.scope = ?1 OR m.scope = 'global'
                 ORDER BY m.priority DESC, m.updated_at DESC LIMIT ?2",
                Self::MEMORY_COLUMNS
            ))?;
            let rows = st.query_map(params![scope, limit], Self::memory_from_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn memory_touch(&self, id: i64) -> Result<()> {
        self.with(|c| {
            c.execute("UPDATE memory SET hits = hits + 1 WHERE id=?1", params![id])?;
            Ok(())
        })?;
        self.invalidate_memory_cache(false, false);
        Ok(())
    }

    pub fn memory_get(&self, id: i64) -> Result<Option<MemoryRow>> {
        self.with(|c| {
            let st = c.prepare(&format!(
                "SELECT {} FROM memory m WHERE m.id=?1",
                Self::MEMORY_COLUMNS
            ));
            let mut st = st?;
            let row = st
                .query_row(params![id], |r| {
                    Ok(MemoryRow {
                        id: r.get(0)?,
                        scope: r.get(1)?,
                        kind: r.get(2)?,
                        text: r.get(3)?,
                        hits: r.get(4)?,
                        created_at: r.get(5)?,
                        priority: r.get(6)?,
                        scene: r.get(7)?,
                        updated_at: r.get(8)?,
                        score: None,
                    })
                })
                .optional()?;
            Ok(row)
        })
    }

    pub fn memory_update_text(&self, id: i64, text: &str) -> Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE memory SET text=?1, updated_at=unixepoch() WHERE id=?2",
                params![text, id],
            )?;
            c.execute("UPDATE memory_fts SET text=?1 WHERE rowid=?2", params![text, id])?;
            Ok(())
        })?;
        self.invalidate_memory_cache(false, true);
        Ok(())
    }

    pub fn memory_count(&self) -> Result<i64> {
        self.with(|c| Ok(c.query_row("SELECT COUNT(*) FROM memory", [], |r| r.get(0))?))
    }

    pub fn memory_with_embeddings(&self) -> Result<i64> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM memory WHERE embedding IS NOT NULL",
                [],
                |r| r.get(0),
            )?)
        })
    }

    pub fn memory_l0_add(
        &self,
        scope: &str,
        flow_id: Option<&str>,
        role: &str,
        text: &str,
    ) -> Result<i64> {
        self.with(|c| {
            c.execute(
                "INSERT INTO memory_l0 (scope, flow_id, role, text, created_at)
                 VALUES (?1,?2,?3,?4,?5)",
                params![scope, flow_id, role, text, timeutil::now()],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn memory_l0_after(&self, scope: &str, after_id: i64, limit: i64) -> Result<Vec<L0Row>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, scope, flow_id, role, text, created_at
                 FROM memory_l0 WHERE scope = ?1 AND id > ?2
                 ORDER BY id ASC LIMIT ?3",
            )?;
            let rows = st.query_map(params![scope, after_id, limit], |r| {
                Ok(L0Row {
                    id: r.get(0)?,
                    scope: r.get(1)?,
                    flow_id: r.get(2)?,
                    role: r.get(3)?,
                    text: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn memory_l0_for_flow(&self, flow_id: &str) -> Result<Vec<L0Row>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, scope, flow_id, role, text, created_at
                 FROM memory_l0 WHERE flow_id = ?1
                 ORDER BY id ASC",
            )?;
            let rows = st.query_map(params![flow_id], |r| {
                Ok(L0Row {
                    id: r.get(0)?,
                    scope: r.get(1)?,
                    flow_id: r.get(2)?,
                    role: r.get(3)?,
                    text: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn memory_l0_count(&self, scope: &str) -> Result<i64> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM memory_l0 WHERE scope = ?1",
                params![scope],
                |r| r.get(0),
            )?)
        })
    }

    pub fn memory_cursor(&self, scope: &str) -> Result<i64> {
        let key = format!("memory_l0_cursor:{scope}");
        self.with(|c| {
            let value: Option<String> = c
                .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                    r.get(0)
                })
                .optional()?;
            Ok(value.and_then(|v| v.parse().ok()).unwrap_or(0))
        })
    }

    pub fn set_memory_cursor(&self, scope: &str, value: i64) -> Result<()> {
        let key = format!("memory_l0_cursor:{scope}");
        self.with(|c| {
            c.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value.to_string()],
            )?;
            Ok(())
        })
    }

    pub fn memory_scene_upsert(
        &self,
        scope: &str,
        name: &str,
        summary: &str,
        priority: i64,
    ) -> Result<()> {
        let now = timeutil::now();
        self.with(|c| {
            c.execute(
                "INSERT INTO memory_scenes (scope, name, summary, priority, created_at, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?5)
                 ON CONFLICT(scope, name) DO UPDATE SET
                    summary = excluded.summary,
                    priority = MAX(memory_scenes.priority, excluded.priority),
                    updated_at = excluded.updated_at",
                params![scope, name, summary, priority.clamp(0, 100), now],
            )?;
            Ok(())
        })
    }

    pub fn memory_scenes(&self, scope: &str, limit: i64) -> Result<Vec<SceneRow>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT name, summary, priority, updated_at FROM memory_scenes
                 WHERE scope = ?1 ORDER BY priority DESC, updated_at DESC LIMIT ?2",
            )?;
            let rows = st.query_map(params![scope, limit], |r| {
                Ok(SceneRow {
                    name: r.get(0)?,
                    summary: r.get(1)?,
                    priority: r.get(2)?,
                    updated_at: r.get(3)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn memory_scene_count(&self, scope: &str) -> Result<i64> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM memory_scenes WHERE scope = ?1",
                params![scope],
                |r| r.get(0),
            )?)
        })
    }

    pub fn memory_persona(&self, scope: &str) -> Result<Option<String>> {
        self.with(|c| {
            let value: Option<String> = c
                .query_row(
                    "SELECT text FROM memory_persona WHERE scope = ?1",
                    params![scope],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(value)
        })
    }

    pub fn memory_persona_updated(&self, scope: &str) -> Result<Option<i64>> {
        self.with(|c| {
            let value: Option<i64> = c
                .query_row(
                    "SELECT updated_at FROM memory_persona WHERE scope = ?1",
                    params![scope],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(value)
        })
    }

    pub fn set_memory_persona(&self, scope: &str, text: &str) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO memory_persona (scope, text, updated_at) VALUES (?1,?2,?3)
                 ON CONFLICT(scope) DO UPDATE SET text = excluded.text, updated_at = excluded.updated_at",
                params![scope, text, timeutil::now()],
            )?;
            Ok(())
        })
    }

    pub fn memory_stats(&self) -> Result<MemoryStats> {
        self.with(|c| {
            let mut stats = MemoryStats::default();
            stats.l1 = c.query_row("SELECT COUNT(*) FROM memory", [], |r| r.get(0))?;
            stats.embedded = c.query_row(
                "SELECT COUNT(*) FROM memory WHERE embedding IS NOT NULL",
                [],
                |r| r.get(0),
            )?;
            stats.l0 = c.query_row("SELECT COUNT(*) FROM memory_l0", [], |r| r.get(0))?;
            stats.scenes = c.query_row("SELECT COUNT(*) FROM memory_scenes", [], |r| r.get(0))?;
            stats.personas =
                c.query_row("SELECT COUNT(*) FROM memory_persona", [], |r| r.get(0))?;
            let mut st = c.prepare(
                "SELECT kind, COUNT(*) FROM memory GROUP BY kind ORDER BY COUNT(*) DESC",
            )?;
            let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
            for row in rows {
                stats.by_kind.push(row?);
            }
            Ok(stats)
        })
    }

    pub fn link(&self, src: &str, dst: &str, rel: &str) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT OR IGNORE INTO knowledge (src, dst, rel, ts) VALUES (?1,?2,?3,?4)",
                params![src, dst, rel, timeutil::now()],
            )?;
            Ok(())
        })
    }

    pub fn links_from(&self, src: &str) -> Result<Vec<(String, String)>> {
        self.with(|c| {
            let mut st = c.prepare("SELECT dst, rel FROM knowledge WHERE src = ?1")?;
            let rows = st.query_map(params![src], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn stats(&self) -> Result<Stats> {
        self.with(|c| {
            let mut s = Stats::default();
            s.flows = c.query_row("SELECT COUNT(*) FROM flows", [], |r| r.get(0))?;
            s.running_flows = c.query_row(
                "SELECT COUNT(*) FROM flows WHERE status IN ('created','running')",
                [],
                |r| r.get(0),
            )?;
            s.tasks = c.query_row("SELECT COUNT(*) FROM tasks", [], |r| r.get(0))?;
            s.commands = c.query_row("SELECT COUNT(*) FROM commands", [], |r| r.get(0))?;
            s.findings = c.query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0))?;
            s.open_findings = c.query_row(
                "SELECT COUNT(*) FROM findings WHERE status='open'",
                [],
                |r| r.get(0),
            )?;
            s.memory_rows = c.query_row("SELECT COUNT(*) FROM memory", [], |r| r.get(0))?;
            s.events = c.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
            s.artifacts = c.query_row("SELECT COUNT(*) FROM artifacts", [], |r| r.get(0))?;
            s.artifact_bytes =
                c.query_row("SELECT COALESCE(SUM(bytes),0) FROM artifacts", [], |r| {
                    r.get(0)
                })?;
            Ok(s)
        })
    }

    fn queue_from_row(r: &Row<'_>) -> rusqlite::Result<QueueJob> {
        let options: Option<String> = r.get(7)?;
        Ok(QueueJob {
            id: r.get(0)?,
            target: r.get(1)?,
            scope: r.get(2)?,
            roles: r.get(3)?,
            offensive: r.get::<_, i64>(4)? != 0,
            dry_run: r.get::<_, i64>(5)? != 0,
            steps: r.get(6)?,
            options: options.and_then(|s| serde_json::from_str(&s).ok()),
            status: super::parse_state_cell(r.get(8)?, QueueStatus::parse)?,
            flow_id: r.get(9)?,
            error: r.get(10)?,
            created_at: r.get(11)?,
            started_at: r.get(12)?,
            finished_at: r.get(13)?,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &self,
        target: &str,
        scope: &str,
        roles: Option<&str>,
        offensive: bool,
        dry_run: bool,
        steps: Option<i64>,
        options: Option<&serde_json::Value>,
    ) -> Result<QueueJob> {
        let now = timeutil::now();
        let id = self.with(|c| {
            c.execute(
                "INSERT INTO queue (target, scope, roles, offensive, dry_run, steps, options, status, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    target,
                    scope,
                    roles,
                    offensive as i64,
                    dry_run as i64,
                    steps,
                    options.map(|v| v.to_string()),
                    QueueStatus::Pending.as_str(),
                    now
                ],
            )?;
            Ok(c.last_insert_rowid())
        })?;
        self.get_queue_job(id)?
            .ok_or_else(|| crate::CoreError::Other("queued job disappeared".into()))
    }

    pub fn get_queue_job(&self, id: i64) -> Result<Option<QueueJob>> {
        self.one(
            "SELECT id, target, scope, roles, offensive, dry_run, steps, options, status, flow_id,
                    error, created_at, started_at, finished_at
             FROM queue WHERE id = ?1",
            params![id],
            Self::queue_from_row,
        )
    }

    pub fn list_queue(&self, status: Option<QueueStatus>) -> Result<Vec<QueueJob>> {
        self.with(|c| {
            let mut st = match status {
                Some(_) => c.prepare(
                    "SELECT id, target, scope, roles, offensive, dry_run, steps, options, status, flow_id,
                            error, created_at, started_at, finished_at
                     FROM queue WHERE status = ?1 ORDER BY created_at DESC",
                )?,
                None => c.prepare(
                    "SELECT id, target, scope, roles, offensive, dry_run, steps, options, status, flow_id,
                            error, created_at, started_at, finished_at
                     FROM queue ORDER BY created_at DESC",
                )?,
            };
            let rows = match status {
                Some(s) => st.query_map(params![s.as_str()], Self::queue_from_row)?,
                None => st.query_map([], Self::queue_from_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub fn claim_next_queued(&self) -> Result<Option<QueueJob>> {
        self.with(|c| {
            let id: Option<i64> = c
                .query_row(
                    "SELECT id FROM queue WHERE status = 'pending' ORDER BY created_at ASC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(id) = id else { return Ok(None) };
            c.execute(
                "UPDATE queue SET status = ?2, started_at = ?3 WHERE id = ?1",
                params![id, QueueStatus::Running.as_str(), timeutil::now()],
            )?;
            let mut st = c.prepare(
                "SELECT id, target, scope, roles, offensive, dry_run, steps, options, status, flow_id,
                        error, created_at, started_at, finished_at
                 FROM queue WHERE id = ?1",
            )?;
            Ok(Some(st.query_row(params![id], Self::queue_from_row)?))
        })
    }

    pub fn finish_queue_job(
        &self,
        id: i64,
        flow_id: Option<&str>,
        error: Option<&str>,
    ) -> Result<()> {
        let status = if error.is_some() {
            QueueStatus::Failed
        } else {
            QueueStatus::Done
        };
        self.with(|c| {
            c.execute(
                "UPDATE queue SET status = ?1, flow_id = ?2, error = ?3, finished_at = ?4 WHERE id = ?5",
                params![status.as_str(), flow_id, error, timeutil::now(), id],
            )?;
            Ok(())
        })
    }

    pub fn remove_queue_job(&self, id: i64) -> Result<bool> {
        self.with(|c| {
            let status: Option<String> = c
                .query_row("SELECT status FROM queue WHERE id=?1", params![id], |r| {
                    r.get(0)
                })
                .optional()?;
            let Some(stored) = status else {
                return Ok(false);
            };
            match QueueStatus::parse(&stored) {
                Some(QueueStatus::Running) => Err(crate::CoreError::Other(format!(
                    "job {id} is currently running"
                ))),
                _ => {
                    c.execute("DELETE FROM queue WHERE id=?1", params![id])?;
                    Ok(true)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Db;

    fn db(name: &str) -> Db {
        let dir = std::env::temp_dir().join(format!("lantern-q-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        Db::open(&dir.join("t.db")).expect("open")
    }

    #[test]
    fn flow_stats_merge_into_options() {
        let db = db("stats");
        db.create_flow(
            "flw_s",
            "example.com",
            "example.com",
            &serde_json::json!({"offensive": true}),
        )
        .unwrap();
        db.set_flow_stats("flw_s", 11, 15).unwrap();

        let f = db.get_flow("flw_s").unwrap().expect("flow");
        assert_eq!(f.options["steps"], 11);
        assert_eq!(f.options["tool_calls"], 15);
        assert_eq!(f.options["offensive"], true, "existing options survive");

        assert!(db.set_flow_stats("flw_missing", 1, 1).is_err());
    }

    #[test]
    fn interrupted_flows_are_abandoned() {
        let db = db("interrupted");
        db.create_flow(
            "flw_run",
            "example.com",
            "example.com",
            &serde_json::json!({}),
        )
        .unwrap();
        db.set_flow_status("flw_run", FlowStatus::Running).unwrap();
        db.create_flow(
            "flw_done",
            "example.com",
            "example.com",
            &serde_json::json!({}),
        )
        .unwrap();
        db.set_flow_status("flw_done", FlowStatus::Completed)
            .unwrap();
        let node = db
            .add_node(
                "flw_run",
                None,
                None,
                "intent",
                NodeState::Running,
                "stale intent",
                &serde_json::json!({}),
                "planner",
                Some("worker-1"),
            )
            .unwrap();

        assert_eq!(db.abandon_interrupted_flows().unwrap(), 1);
        assert_eq!(
            db.get_flow("flw_run").unwrap().unwrap().status,
            FlowStatus::Aborted
        );
        assert_eq!(
            db.get_flow("flw_done").unwrap().unwrap().status,
            FlowStatus::Completed
        );
        assert_eq!(
            db.node(node.id).unwrap().unwrap().state,
            NodeState::Blocked,
            "a claimed intent from a dead process is not left running"
        );
        assert_eq!(
            db.abandon_interrupted_flows().unwrap(),
            0,
            "recovery is idempotent"
        );
    }

    #[test]
    fn flow_task_finding_lifecycle() {
        let db = db("lifecycle");
        let f = db
            .create_flow(
                "flw_1",
                "192.168.0.107",
                "192.168.0.0/24",
                &serde_json::json!({}),
            )
            .unwrap();
        assert_eq!(f.status, FlowStatus::Created);

        let t = db
            .insert_task(&f.id, "planner", "recon", &serde_json::json!({"k": 1}))
            .unwrap();
        db.task_started(t).unwrap();
        db.task_finished(t, "done", Some(&serde_json::json!({"ok": true})), None)
            .unwrap();
        let tasks = db.tasks_for_flow(&f.id).unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].status, "done");
        assert_eq!(tasks[0].output, Some(serde_json::json!({"ok": true})));

        let fid = db
            .add_finding(
                &f.id,
                &NewFinding {
                    title: "OpenSSH exposed".into(),
                    severity: Severity::Medium,
                    asset: "192.168.0.107".into(),
                    port: Some(22),
                    proto: Some("tcp".into()),
                    description: "ssh on 22".into(),
                    evidence: Some("SSH-2.0-OpenSSH_8.9".into()),
                    remediation: None,
                    confidence: Some(0.8),
                    judge: Some("manual review".into()),
                },
            )
            .unwrap();
        assert!(fid > 0);
        let mut fs = db.findings_for_flow(&f.id).unwrap();
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].severity, Severity::Medium);

        db.add_finding(
            &f.id,
            &NewFinding {
                title: "critical".into(),
                severity: Severity::Critical,
                asset: "x".into(),
                port: None,
                proto: None,
                description: String::new(),
                evidence: None,
                remediation: None,
                confidence: None,
                judge: None,
            },
        )
        .unwrap();
        fs = db.findings_for_flow(&f.id).unwrap();
        assert_eq!(fs[0].severity, Severity::Critical);

        db.set_flow_status(&f.id, FlowStatus::Completed).unwrap();
        assert_eq!(
            db.get_flow(&f.id).unwrap().unwrap().status,
            FlowStatus::Completed
        );
    }

    #[test]
    fn command_audit_is_recorded() {
        let db = db("audit");
        let f = db
            .create_flow("flw_2", "h", "h", &serde_json::json!({}))
            .unwrap();
        let id = db
            .add_command(&CommandRow {
                id: 0,
                flow_id: Some(f.id.clone()),
                ts: 0,
                tool: "port_scan".into(),
                binary: "lantern".into(),
                args: vec!["--help".into()],
                cwd: "/tmp".into(),
                exit_code: Some(0),
                timed_out: false,
                truncated: false,
                bytes_out: 12,
                duration_ms: 3,
                stdout_path: None,
                stderr_path: None,
                resolved_ips: vec!["10.0.0.5".into()],
            })
            .unwrap();
        assert!(id > 0);
        let rows = db.commands_for_flow(&f.id).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].args, vec!["--help"]);
        assert_eq!(rows[0].exit_code, Some(0));
        assert_eq!(rows[0].resolved_ips, vec!["10.0.0.5".to_string()]);
    }

    #[test]
    fn memory_keyword_and_vector() {
        let db = db("memory");
        db.memory_add("global", "note", "nmap found port 22 open on host", None)
            .unwrap();
        let v = [1.0f32, 0.0, 0.0];
        db.memory_add("flow:1", "result", "http 404 on /admin", Some(&v))
            .unwrap();

        let hits = db.memory_keyword("flow:1", "port nmap", 10).unwrap();
        assert!(!hits.is_empty(), "FTS/LIKE fallback should match");

        let near = db.memory_vector("flow:1", &[1.0, 0.0, 0.0], 10).unwrap();
        assert_eq!(near.len(), 1);
        assert!(near[0].score.unwrap() > 0.99);

        let far = db.memory_vector("flow:1", &[0.0, 1.0, 0.0], 10).unwrap();
        assert!(far.is_empty());

        assert_eq!(db.memory_count().unwrap(), 2);
        assert_eq!(db.memory_with_embeddings().unwrap(), 1);
    }

    #[test]
    fn artifacts_expiry_query() {
        let db = db("artifacts");
        db.add_artifact(Some("flw_1"), "scan", "/tmp/a.txt", 10, 100)
            .unwrap();
        db.add_artifact(Some("flw_1"), "scan", "/tmp/b.txt", 20, 1_000_000)
            .unwrap();
        assert_eq!(db.artifacts_expired(500).unwrap().len(), 1);
        assert_eq!(db.all_artifacts().unwrap().len(), 2);
    }

    #[test]
    fn delete_flow_removes_every_owned_row_across_every_table() {
        let db = db("delete");
        db.create_flow(
            "flw_d",
            "example.com",
            "example.com",
            &serde_json::json!({}),
        )
        .unwrap();
        db.add_command(&CommandRow {
            id: 0,
            flow_id: Some("flw_d".into()),
            ts: 0,
            tool: "port_scan".into(),
            binary: "lantern".into(),
            args: vec![],
            cwd: "/tmp".into(),
            exit_code: Some(0),
            timed_out: false,
            truncated: false,
            bytes_out: 0,
            duration_ms: 0,
            stdout_path: None,
            stderr_path: None,
            resolved_ips: vec![],
        })
        .unwrap();
        db.add_event(Some("flw_d"), None, "info", "tool", "ran port_scan", None)
            .unwrap();
        db.add_artifact(
            Some("flw_d"),
            "scan",
            "/tmp/flw_d-out.txt",
            10,
            999_999_999_999,
        )
        .unwrap();
        db.add_finding(
            "flw_d",
            &NewFinding {
                title: "x".into(),
                severity: Severity::Low,
                asset: "example.com".into(),
                port: None,
                proto: None,
                description: "x".into(),
                evidence: None,
                remediation: None,
                confidence: None,
                judge: None,
            },
        )
        .unwrap();
        db.save_flow_checkpoint("flw_d", "assess", 0, 3, "test")
            .unwrap();

        let summary = db.delete_flow("flw_d").unwrap().expect("flow existed");
        assert_eq!(summary.commands, 1);
        assert_eq!(summary.events, 1);
        assert_eq!(summary.artifacts.len(), 1);
        assert_eq!(summary.artifacts[0].path, "/tmp/flw_d-out.txt");

        assert!(db.get_flow("flw_d").unwrap().is_none());
        assert!(db.commands_for_flow("flw_d").unwrap().is_empty());
        assert!(db.events_for_flow("flw_d").unwrap().is_empty());
        assert!(db.all_artifacts().unwrap().is_empty());
        assert!(
            db.findings_for_flow("flw_d").unwrap().is_empty(),
            "cascades via the FK"
        );
        assert!(
            db.tasks_for_flow("flw_d").unwrap().is_empty(),
            "cascades via the FK"
        );
        assert!(
            db.flow_checkpoint("flw_d").unwrap().is_none(),
            "the supervisor checkpoint is removed with the flow"
        );
    }

    #[test]
    fn deleting_a_flow_that_does_not_exist_is_a_clean_none() {
        let db = db("delete-missing");
        assert!(db.delete_flow("flw_never_existed").unwrap().is_none());
    }

    #[test]
    fn deleting_one_flow_never_touches_another() {
        let db = db("delete-isolated");
        db.create_flow(
            "flw_keep",
            "a.example.com",
            "a.example.com",
            &serde_json::json!({}),
        )
        .unwrap();
        db.create_flow(
            "flw_gone",
            "b.example.com",
            "b.example.com",
            &serde_json::json!({}),
        )
        .unwrap();
        db.add_event(Some("flw_keep"), None, "info", "tool", "kept", None)
            .unwrap();
        db.add_event(Some("flw_gone"), None, "info", "tool", "gone", None)
            .unwrap();

        db.delete_flow("flw_gone").unwrap();

        assert!(db.get_flow("flw_keep").unwrap().is_some());
        assert_eq!(db.events_for_flow("flw_keep").unwrap().len(), 1);
        assert!(db.get_flow("flw_gone").unwrap().is_none());
    }

    #[test]
    fn queue_jobs_are_claimed_oldest_first_and_exactly_once() {
        let db = db("queue-order");
        let a = db
            .enqueue(
                "a.example.com",
                "a.example.com",
                None,
                false,
                false,
                None,
                None,
            )
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let b = db
            .enqueue(
                "b.example.com",
                "b.example.com",
                Some("researcher"),
                true,
                false,
                Some(4),
                None,
            )
            .unwrap();
        assert_eq!(a.status, QueueStatus::Pending);
        assert_eq!(b.roles.as_deref(), Some("researcher"));
        assert!(b.offensive);
        assert_eq!(b.steps, Some(4));

        let claimed = db.claim_next_queued().unwrap().expect("a job");
        assert_eq!(claimed.id, a.id, "oldest first");
        assert_eq!(claimed.status, QueueStatus::Running);
        assert!(claimed.started_at.is_some());

        let next = db.claim_next_queued().unwrap().expect("b job");
        assert_eq!(next.id, b.id);
        assert!(
            db.claim_next_queued().unwrap().is_none(),
            "nothing left pending"
        );
    }

    #[test]
    fn finishing_a_job_records_success_or_failure() {
        let db = db("queue-finish");
        let job = db
            .enqueue(
                "x.example.com",
                "x.example.com",
                None,
                false,
                false,
                None,
                None,
            )
            .unwrap();
        db.claim_next_queued().unwrap();
        db.finish_queue_job(job.id, Some("flw_abc"), None).unwrap();
        let done = db.get_queue_job(job.id).unwrap().unwrap();
        assert_eq!(done.status, QueueStatus::Done);
        assert_eq!(done.flow_id.as_deref(), Some("flw_abc"));
        assert!(done.error.is_none());
        assert!(done.finished_at.is_some());

        let job2 = db
            .enqueue(
                "y.example.com",
                "y.example.com",
                None,
                false,
                false,
                None,
                None,
            )
            .unwrap();
        db.claim_next_queued().unwrap();
        db.finish_queue_job(job2.id, None, Some("boom")).unwrap();
        let failed = db.get_queue_job(job2.id).unwrap().unwrap();
        assert_eq!(failed.status, QueueStatus::Failed);
        assert_eq!(failed.error.as_deref(), Some("boom"));
    }

    #[test]
    fn removing_a_running_job_is_refused() {
        let db = db("queue-remove");
        let job = db
            .enqueue(
                "z.example.com",
                "z.example.com",
                None,
                false,
                false,
                None,
                None,
            )
            .unwrap();
        assert!(
            db.remove_queue_job(job.id).unwrap(),
            "pending job removes cleanly"
        );
        assert!(db.get_queue_job(job.id).unwrap().is_none());

        let job2 = db
            .enqueue(
                "w.example.com",
                "w.example.com",
                None,
                false,
                false,
                None,
                None,
            )
            .unwrap();
        db.claim_next_queued().unwrap();
        let err = db.remove_queue_job(job2.id).unwrap_err();
        assert!(err.to_string().contains("running"), "{err}");
        assert!(db.get_queue_job(job2.id).unwrap().is_some(), "still there");

        assert!(
            !db.remove_queue_job(999_999).unwrap(),
            "missing id is a clean false"
        );
    }

    #[test]
    fn enqueue_stores_options_and_the_claim_returns_them() {
        let db = db("queue-options");
        let job = db
            .enqueue(
                "o.example.com",
                "o.example.com",
                None,
                false,
                true,
                None,
                Some(&serde_json::json!({"autonomous": true, "workers": 5})),
            )
            .unwrap();
        assert_eq!(job.options.as_ref().unwrap()["workers"], 5);

        let claimed = db.claim_next_queued().unwrap().expect("claimed");
        assert_eq!(claimed.id, job.id);
        assert_eq!(
            claimed.options.as_ref().unwrap()["autonomous"],
            serde_json::Value::Bool(true)
        );

        let legacy = db
            .enqueue("l.example.com", "l.example.com", None, false, false, None, None)
            .unwrap();
        assert!(legacy.options.is_none(), "a legacy row has no options");
    }

    #[test]
    fn list_queue_filters_by_status() {
        let db = db("queue-list");
        let a = db
            .enqueue(
                "a.example.com",
                "a.example.com",
                None,
                false,
                false,
                None,
                None,
            )
            .unwrap();
        let _b = db
            .enqueue(
                "b.example.com",
                "b.example.com",
                None,
                false,
                false,
                None,
                None,
            )
            .unwrap();
        db.claim_next_queued().unwrap();
        db.finish_queue_job(a.id, Some("flw_a"), None).unwrap();

        assert_eq!(db.list_queue(None).unwrap().len(), 2);
        assert_eq!(
            db.list_queue(Some(QueueStatus::Done)).unwrap().len(),
            1
        );
        assert_eq!(
            db.list_queue(Some(QueueStatus::Pending)).unwrap().len(),
            1
        );
    }
}
