//! Outpost collectors: typed observations and coverage.
//!
//! Collectors report facts, not risk. Each collector runs bounded, read-only,
//! and never executes discovered binaries (DETECTION_ENGINE_SPEC.md).
//! Credential collectors are metadata-only and never open secret files.

pub mod agent_config;
pub mod credential;
pub mod editors;
pub mod fs_safe;
pub mod homebrew;
pub mod model;
pub mod node;
pub mod posture;
pub mod process;
pub mod python;
pub mod rust;
pub mod sys_osquery;
pub mod tools;

pub use agent_config::{
    AdapterStatus, AgentConfigCollector, AgentConfigFact, AgentConfigOutput, AgentFamily,
    McpServerFact, McpTransport, PermissionMode,
};
pub use credential::{
    CredentialCollector, CredentialOutput, EnvFileMetadata, OwnerClass, SshKeyMetadata,
};
pub use editors::{EditorsCollector, EditorsOutput};
pub use homebrew::{HomebrewCollector, HomebrewOutput};
pub use model::{
    CollectorContext, DEFAULT_MAX_ENTRIES, DiscoveredAsset, MAX_CONFIG_BYTES, MAX_LABEL_BYTES,
};
pub use node::{NodeCollector, NodeOutput};
pub use posture::{FileVaultState, GatekeeperState, PostureCollector, PostureOutput};
pub use python::{PythonCollector, PythonOutput};
pub use rust::{RustCollector, RustOutput};
pub use sys_osquery::{OsqueryCollector, OsqueryOutput, PersistenceItem, PersistenceObservation};
pub use tools::{ToolsCollector, ToolsOutput};

/// Asset classification from the shared domain model.
pub use outpost_core::asset::AssetKind;
/// Confidence scale from the shared domain model.
pub use outpost_core::severity::Confidence;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("collector error: {0}")]
    Collector(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}
