//! Lantern agent runtime: roles, prompts, the tool-calling loop, review and
//! deterministic reporting. Cross-role memory lives in `lantern-tools` so
//! prompts and the memory tools read one store.
//!
//! The crate has no HTTP server and no threads of its own - everything runs on
//! the caller's tokio runtime so the device stays responsive.

pub mod autonomy;
pub mod ctx;
pub mod findings;
pub mod graph;
pub mod intent;
pub mod jev;
pub mod memory_extract;
pub mod prompts;
pub mod provider;
pub mod report;
pub mod roles;
pub mod router;
pub mod runtime;
pub mod verify;

pub use ctx::{AgentCtx, Footprint};
pub use jev::{JevClient, JevConfig};
pub use provider::provider_for;
pub use roles::RoleId;
pub use runtime::{run_flow, FlowOptions, FlowOutcome, ProgressEvent, ProgressSink, RoleOutcome};
