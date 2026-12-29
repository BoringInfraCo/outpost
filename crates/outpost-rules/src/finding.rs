//! A finding emitted by rule evaluation, ready for lifecycle reconciliation.

use outpost_core::severity::{Confidence, Severity};
use serde::{Deserialize, Serialize};

use crate::pack::RuleCategory;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleFinding {
    pub rule_id: String,
    pub rule_version: u32,
    pub fingerprint: String,
    pub category: RuleCategory,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    pub summary: String,
    /// Sanitized references only; never raw secrets, paths or command args.
    pub evidence_refs: Vec<String>,
    pub guidance_id: String,
    /// Stable asset identity used for storage linkage. Never exported verbatim.
    pub asset_key: Option<String>,
    /// Collector that observed the fact backing this finding (for coverage).
    pub origin_collector: Option<String>,
}
