

use serde::{Deserialize, Serialize};

macro_rules! str_enum {
    ($name:ident { $($variant:ident => $label:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        pub enum $name {
            $(
                #[serde(rename = $label)]
                $variant,
            )+
        }

        impl $name {
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)+
                }
            }

            pub fn parse(raw: &str) -> Option<Self> {
                Some(match raw {
                    $($label => Self::$variant,)+
                    _ => return None,
                })
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

str_enum!(FlowStatus {
    Created => "created",
    Running => "running",
    Completed => "completed",
    Failed => "failed",
    Aborted => "aborted",
    Partial => "partial",
});

str_enum!(Severity {
    Info => "info",
    Low => "low",
    Medium => "medium",
    High => "high",
    Critical => "critical",
});

str_enum!(NodeState {
    Open => "open",
    Running => "running",
    Done => "done",
    Blocked => "blocked",
    Confirmed => "confirmed",
});

str_enum!(QueueStatus {
    Pending => "pending",
    Running => "running",
    Done => "done",
    Failed => "failed",
});

impl Severity {
    pub fn rank(self) -> u8 {
        match self {
            Self::Critical => 0,
            Self::High => 1,
            Self::Medium => 2,
            Self::Low => 3,
            Self::Info => 4,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Flow {
    pub id: String,
    pub target: String,
    pub scope: String,
    pub status: FlowStatus,
    pub options: serde_json::Value,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowCheckpoint {
    pub flow_id: String,
    pub phase: String,
    pub rounds: i64,
    pub steps: i64,
    pub note: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRow {
    pub id: String,
    pub title: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub target: Option<String>,
    pub scope: Option<String>,
    pub roles: Option<String>,
    pub offensive: bool,
    pub dry_run: bool,
    pub steps: Option<usize>,

    pub transcript: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRow {
    pub id: i64,
    pub flow_id: String,
    pub role: String,
    pub kind: String,
    pub input: serde_json::Value,
    pub output: Option<serde_json::Value>,
    pub status: String,
    pub error: Option<String>,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandRow {
    pub id: i64,
    pub flow_id: Option<String>,
    pub ts: i64,
    pub tool: String,
    pub binary: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub truncated: bool,
    pub bytes_out: i64,
    pub duration_ms: i64,
    pub stdout_path: Option<String>,
    pub stderr_path: Option<String>,

    pub resolved_ips: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: i64,
    pub flow_id: String,
    pub ts: i64,
    pub title: String,
    
    pub severity: Severity,
    pub asset: String,
    pub port: Option<i64>,
    pub proto: Option<String>,
    pub description: String,
    pub evidence: Option<String>,
    pub remediation: Option<String>,
    pub confidence: Option<f64>,
    pub judge: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewFinding {
    pub title: String,
    pub severity: Severity,
    pub asset: String,
    pub port: Option<i64>,
    pub proto: Option<String>,
    pub description: String,
    pub evidence: Option<String>,
    pub remediation: Option<String>,
    pub confidence: Option<f64>,
    pub judge: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRow {
    pub id: i64,
    pub flow_id: Option<String>,
    pub kind: String,
    pub path: String,
    pub bytes: i64,
    pub created_at: i64,
    pub expires_at: i64,
    pub compressed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteSummary {
    pub commands: usize,
    pub events: usize,
    pub artifacts: Vec<ArtifactRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRow {
    pub id: i64,
    pub scope: String,
    pub kind: String,
    pub text: String,
    pub hits: i64,
    pub created_at: i64,

    pub priority: i64,
    
    #[serde(default)]
    pub scene: String,
    
    pub updated_at: i64,
    
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L0Row {
    pub id: i64,
    pub scope: String,
    pub flow_id: Option<String>,
    pub role: String,
    pub text: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SceneRow {
    pub name: String,
    pub summary: String,
    pub priority: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemoryStats {
    pub l0: i64,
    pub l1: i64,
    pub scenes: i64,
    pub personas: i64,
    pub embedded: i64,
    pub by_kind: Vec<(String, i64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRow {
    pub id: i64,
    pub flow_id: Option<String>,
    pub ts: i64,
    pub level: String,
    pub kind: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhishEventRow {
    pub campaign: String,
    pub kind: String,
    pub marker: String,
    pub username: String,
    pub password_present: bool,
    pub user_agent: String,
    pub source: String,
    pub ts: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeaconCheckinRow {
    pub host_id: String,
    pub fingerprint: String,
    pub body: String,
    pub ts: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueJob {
    pub id: i64,
    pub target: String,
    pub scope: String,
    pub roles: Option<String>,
    pub offensive: bool,
    pub dry_run: bool,
    pub steps: Option<i64>,
    pub options: Option<serde_json::Value>,
    pub status: QueueStatus,
    pub flow_id: Option<String>,
    pub error: Option<String>,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    pub id: i64,
    pub flow_id: String,
    pub kind: String,
    pub value: String,
    pub parent_id: Option<i64>,
    pub attrs: serde_json::Value,
    pub source: String,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Goal {
    pub id: i64,
    pub flow_id: String,
    pub text: String,
    pub status: String,
    pub priority: i64,
    pub proof: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplorationNode {
    pub id: i64,
    pub flow_id: String,
    pub goal_id: Option<i64>,
    pub parent_id: Option<i64>,
    pub kind: String,
    pub state: NodeState,
    pub title: String,
    pub payload: serde_json::Value,
    pub origin: String,
    pub worker: Option<String>,
    pub attempts: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficEvidence {
    pub id: i64,
    pub flow_id: String,
    pub node_id: Option<i64>,
    pub source: String,
    pub method: String,
    pub url: String,
    pub request_headers: serde_json::Value,
    pub request_body: String,
    pub status: i64,
    pub response_headers: serde_json::Value,
    pub response_body: String,
    pub content_type: String,
    pub request_hash: String,
    pub response_hash: String,
    pub request_bytes: i64,
    pub response_bytes: i64,
    pub truncated: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingEvidence {
    pub finding_id: i64,
    pub traffic_id: i64,
    pub role: String,
    pub note: String,
    pub position: i64,
}

#[derive(Debug, Clone)]
pub struct NewTraffic {
    pub node_id: Option<i64>,
    pub source: String,
    pub method: String,
    pub url: String,
    pub request_headers: serde_json::Value,
    pub request_body: String,
    pub status: i64,
    pub response_headers: serde_json::Value,
    pub response_body: String,
    pub content_type: String,
    pub request_hash: String,
    pub response_hash: String,
    pub request_bytes: i64,
    pub response_bytes: i64,
    pub truncated: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_round_trip_through_their_stored_strings() {
        for status in [
            FlowStatus::Created,
            FlowStatus::Running,
            FlowStatus::Completed,
            FlowStatus::Failed,
            FlowStatus::Aborted,
            FlowStatus::Partial,
        ] {
            assert_eq!(FlowStatus::parse(status.as_str()), Some(status));
            assert_eq!(
                serde_json::to_string(&status).unwrap(),
                format!("\"{}\"", status.as_str())
            );
            assert_eq!(status.to_string(), status.as_str());
        }

        for severity in [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert_eq!(Severity::parse(severity.as_str()), Some(severity));
            assert_eq!(
                serde_json::to_string(&severity).unwrap(),
                format!("\"{}\"", severity.as_str())
            );
            assert_eq!(severity.to_string(), severity.as_str());
        }

        for state in [
            NodeState::Open,
            NodeState::Running,
            NodeState::Done,
            NodeState::Blocked,
            NodeState::Confirmed,
        ] {
            assert_eq!(NodeState::parse(state.as_str()), Some(state));
            assert_eq!(
                serde_json::to_string(&state).unwrap(),
                format!("\"{}\"", state.as_str())
            );
            assert_eq!(state.to_string(), state.as_str());
        }

        for status in [
            QueueStatus::Pending,
            QueueStatus::Running,
            QueueStatus::Done,
            QueueStatus::Failed,
        ] {
            assert_eq!(QueueStatus::parse(status.as_str()), Some(status));
            assert_eq!(
                serde_json::to_string(&status).unwrap(),
                format!("\"{}\"", status.as_str())
            );
            assert_eq!(status.to_string(), status.as_str());
        }
    }

    #[test]
    fn unknown_state_strings_do_not_parse() {
        assert_eq!(FlowStatus::parse("done"), None);
        assert_eq!(FlowStatus::parse("Completed"), None);
        assert_eq!(FlowStatus::parse(""), None);
        assert_eq!(Severity::parse("urgent"), None);
        assert_eq!(NodeState::parse("closed"), None);
        assert_eq!(QueueStatus::parse("queued"), None);
    }

    #[test]
    fn severity_rank_matches_the_old_sql_case_order() {
        assert!(Severity::Critical.rank() < Severity::High.rank());
        assert!(Severity::High.rank() < Severity::Medium.rank());
        assert!(Severity::Medium.rank() < Severity::Low.rank());
        assert!(Severity::Low.rank() < Severity::Info.rank());
        assert_eq!(Severity::Info.rank(), 4);
    }
}
