//! The supervisor graph.
//!
//! One durable state machine now orders every flow. The role pipeline and the
//! autonomous goal engine are *node implementations* behind this ordering: the
//! supervisor decides which phase runs next and records the last completed
//! phase per flow, so an interrupted run resumes from that phase instead of
//! restarting the assessment.
//!
//! ```text
//! init -> decompose -> assess -> verify -> report -> done
//! ```
//!
//! `decompose` is the plan/goal step, `assess` is the tool-driven work,
//! `verify` is the proof pass, and `report` renders the outcome. The backend
//! (roles or autonomy) decides how much of `assess`/`verify` it can do; this
//! module only owns ordering and persistence.

use anyhow::Result;
use lantern_core::storage::Db;

/// The nodes of the supervisor graph, in execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    Init,
    Decompose,
    Assess,
    Verify,
    Report,
    Done,
}

impl Phase {
    pub const ALL: [Phase; 6] = [
        Phase::Init,
        Phase::Decompose,
        Phase::Assess,
        Phase::Verify,
        Phase::Report,
        Phase::Done,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Init => "init",
            Phase::Decompose => "decompose",
            Phase::Assess => "assess",
            Phase::Verify => "verify",
            Phase::Report => "report",
            Phase::Done => "done",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        let want = text.trim().to_ascii_lowercase();
        Phase::ALL.into_iter().find(|p| p.as_str() == want)
    }

    pub fn order(self) -> u8 {
        match self {
            Phase::Init => 0,
            Phase::Decompose => 1,
            Phase::Assess => 2,
            Phase::Verify => 3,
            Phase::Report => 4,
            Phase::Done => 5,
        }
    }

    /// The node after this one, or `None` at `done`.
    pub fn next(self) -> Option<Phase> {
        match self {
            Phase::Init => Some(Phase::Decompose),
            Phase::Decompose => Some(Phase::Assess),
            Phase::Assess => Some(Phase::Verify),
            Phase::Verify => Some(Phase::Report),
            Phase::Report => Some(Phase::Done),
            Phase::Done => None,
        }
    }
}

/// The persisted form of the supervisor's position in the graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub phase: Phase,
    pub rounds: i64,
    pub steps: i64,
    pub note: String,
}

impl Default for Checkpoint {
    fn default() -> Self {
        Self {
            phase: Phase::Init,
            rounds: 0,
            steps: 0,
            note: String::new(),
        }
    }
}

/// A flow's supervisor: reads the checkpoint once, then advances it forward.
pub struct Supervisor {
    pub flow_id: String,
    pub checkpoint: Checkpoint,
}

impl Supervisor {
    /// Load the stored checkpoint, or start at `init` for a new flow.
    pub fn load_or_start(db: &Db, flow_id: &str) -> Result<Self> {
        let checkpoint = match db.flow_checkpoint(flow_id)? {
            Some(row) => Checkpoint {
                // An unknown phase string (an older/newer build) restarts the
                // ordering at `init` rather than guessing a skip.
                phase: Phase::parse(&row.phase).unwrap_or(Phase::Init),
                rounds: row.rounds,
                steps: row.steps,
                note: row.note,
            },
            None => Checkpoint::default(),
        };
        Ok(Self {
            flow_id: flow_id.to_string(),
            checkpoint,
        })
    }

    /// The last completed phase.
    pub fn at(&self) -> Phase {
        self.checkpoint.phase
    }

    /// True when `phase` has not been completed yet.
    pub fn needs(&self, phase: Phase) -> bool {
        phase.order() > self.at().order()
    }

    /// The phase a resumed run should enter next, or `None` when the flow has
    /// already reached `done`.
    pub fn resume_at(&self) -> Option<Phase> {
        self.at().next()
    }

    /// True when the assessment (decompose + assess) has not been recorded, so
    /// a resumed run still has to execute tools.
    pub fn needs_assessment(&self) -> bool {
        self.needs(Phase::Decompose)
    }

    /// Record a completed phase. Only forward moves are written, so a resume
    /// cannot rewind a checkpoint or duplicate a later phase.
    pub fn complete(
        &mut self,
        db: &Db,
        phase: Phase,
        rounds: i64,
        steps: i64,
        note: &str,
    ) -> Result<()> {
        if phase.order() <= self.at().order() {
            return Ok(());
        }
        db.save_flow_checkpoint(&self.flow_id, phase.as_str(), rounds, steps, note)?;
        self.checkpoint = Checkpoint {
            phase,
            rounds,
            steps,
            note: note.to_string(),
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_core::config::{Config, Paths};

    fn db() -> Db {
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
        Db::open(&config.paths.db()).unwrap()
    }

    #[test]
    fn phases_are_ordered_and_parsed() {
        assert!(Phase::Init < Phase::Decompose);
        assert!(Phase::Assess < Phase::Done);
        assert_eq!(Phase::parse("ASSESS"), Some(Phase::Assess));
        assert_eq!(Phase::parse("nope"), None);
        assert_eq!(Phase::Report.next(), Some(Phase::Done));
        assert_eq!(Phase::Done.next(), None);
    }

    #[test]
    fn checkpoint_round_trips_and_only_moves_forward() {
        let db = db();
        db.create_flow(
            "flw_g",
            "example.com",
            "example.com",
            &serde_json::json!({}),
        )
        .unwrap();
        let mut sup = Supervisor::load_or_start(&db, "flw_g").unwrap();
        assert_eq!(sup.at(), Phase::Init);
        assert!(sup.needs_assessment());
        sup.complete(&db, Phase::Assess, 2, 11, "assessed").unwrap();
        assert!(!sup.needs_assessment());
        assert_eq!(sup.resume_at(), Some(Phase::Verify));

        // Re-load from storage: the checkpoint is durable.
        let loaded = Supervisor::load_or_start(&db, "flw_g").unwrap();
        assert_eq!(loaded.at(), Phase::Assess);
        assert_eq!(loaded.checkpoint.steps, 11);

        // A late `Decompose` cannot rewind `Assess`.
        let mut loaded = loaded;
        loaded
            .complete(&db, Phase::Decompose, 0, 0, "stale")
            .unwrap();
        assert_eq!(loaded.at(), Phase::Assess);
    }

    #[test]
    fn done_has_no_next_phase() {
        let db = db();
        db.create_flow(
            "flw_done",
            "example.com",
            "example.com",
            &serde_json::json!({}),
        )
        .unwrap();
        let mut sup = Supervisor::load_or_start(&db, "flw_done").unwrap();
        sup.complete(&db, Phase::Done, 1, 1, "finished").unwrap();
        assert_eq!(sup.resume_at(), None);
        assert!(!sup.needs(Phase::Report));
    }
}
