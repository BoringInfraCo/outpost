//! Scan record and related enums.

use serde::{Deserialize, Serialize};

/// What started the scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanTrigger {
    Manual,
    Scheduled,
    Recheck,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanState {
    Queued,
    Running,
    Completed,
    Partial,
    Failed,
    Cancelled,
}

/// One completed or in-progress scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scan {
    pub id: crate::ids::ScanId,
    pub trigger: ScanTrigger,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub ended_at: Option<chrono::DateTime<chrono::Utc>>,
    pub state: ScanState,
    pub ruleset_version: String,
    pub intel_snapshot: Option<String>,
    pub generation: u64,
    pub collector_count: u32,
    pub completed_collectors: u32,
}

impl Scan {
    pub fn progress_percent(&self) -> Option<u8> {
        if self.collector_count == 0 {
            return None;
        }
        Some(((self.completed_collectors as f64 / self.collector_count as f64) * 100.0) as u8)
    }
}
