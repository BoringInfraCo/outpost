//! Per-collector coverage status. A failed collector cannot clear findings
//! (TECHNICAL_ARCHITECTURE.md scan pipeline).

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Complete,
    Partial,
    Denied,
    Unsupported,
    Error,
    Skipped,
}

impl CoverageStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CoverageStatus::Complete => "complete",
            CoverageStatus::Partial => "partial",
            CoverageStatus::Denied => "denied",
            CoverageStatus::Unsupported => "unsupported",
            CoverageStatus::Error => "error",
            CoverageStatus::Skipped => "skipped",
        }
    }

    /// True when the collector returned usable data for its declared scope.
    pub fn is_complete(self) -> bool {
        matches!(self, CoverageStatus::Complete)
    }
}

/// Result of a single collector run within a scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorCoverage {
    pub collector_id: String,
    pub status: CoverageStatus,
    pub scope: String,
    pub reason_code: Option<String>,
    pub observed_at: chrono::DateTime<chrono::Utc>,
    pub duration_ms: u64,
    pub error: Option<String>,
}
