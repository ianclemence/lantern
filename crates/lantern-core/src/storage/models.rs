

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Flow {
    pub id: String,
    pub target: String,
    pub scope: String,
    pub status: String,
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
    
    pub severity: String,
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
    pub severity: String,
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
    pub status: String,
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
    pub state: String,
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
