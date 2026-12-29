//! Chronological activity events (scans, finding transitions, settings changes).

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    ScanCompleted,
    ScanPartial,
    FindingOpened,
    FindingAcknowledged,
    FindingSuppressed,
    FindingResolved,
    SettingChanged,
    DaemonStarted,
    DaemonStopped,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activity {
    pub id: crate::ids::ActivityId,
    pub kind: ActivityKind,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub related_id: Option<String>,
    pub sanitized_summary: String,
}
