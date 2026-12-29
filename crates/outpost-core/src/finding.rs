//! A deterministic detection finding: rule + evidence, never a verdict of safety.

use serde::{Deserialize, Serialize};

use crate::ids::{AssetId, FindingId};
use crate::severity::{Confidence, Severity};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: FindingId,
    pub fingerprint: String,
    pub rule_id: String,
    pub rule_version: u32,
    pub asset_id: Option<AssetId>,
    pub severity: Severity,
    pub confidence: Confidence,
    pub lifecycle: crate::lifecycle::FindingLifecycle,
    pub coverage_status: crate::coverage::CoverageStatus,
    pub title: String,
    pub summary: String,
    pub evidence_refs: Vec<String>, // sanitized references only
    pub guidance_id: Option<String>,
    pub first_seen: chrono::DateTime<chrono::Utc>,
    pub last_seen: chrono::DateTime<chrono::Utc>,
    pub last_verified_at: Option<chrono::DateTime<chrono::Utc>>,
    pub suppression_until: Option<chrono::DateTime<chrono::Utc>>,
    /// Reason supplied by the user when acknowledging (not for suppression).
    #[serde(default)]
    pub acknowledgement_reason: Option<String>,
    /// Bounded reason code supplied by the user when suppressing.
    #[serde(default)]
    pub suppression_reason: Option<String>,
    /// When the finding was resolved by an authoritative negative or withdrawal.
    #[serde(default)]
    pub resolved_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Machine-readable resolution reason (e.g. authoritative_negative, source_withdrawn).
    #[serde(default)]
    pub resolved_reason: Option<String>,
}

/// Lightweight list item for paginated findings views.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingSummary {
    pub id: FindingId,
    pub fingerprint: String,
    pub rule_id: String,
    pub rule_version: u32,
    pub asset_id: Option<AssetId>,
    pub severity: Severity,
    pub confidence: Confidence,
    pub lifecycle: crate::lifecycle::FindingLifecycle,
    pub coverage_status: crate::coverage::CoverageStatus,
    pub title: String,
    pub last_seen: chrono::DateTime<chrono::Utc>,
}
