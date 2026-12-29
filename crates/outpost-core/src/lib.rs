//! Outpost shared domain model.
//!
//! Pure Rust, no IO, no unsafe. These types are the stable contract shared by
//! the daemon, CLI, MCP adapter and Rune desktop. Serde representations are
//! versioned; schema changes require a migration/compatibility note.

pub mod activity;
pub mod advisory;
pub mod asset;
pub mod coverage;
pub mod finding;
pub mod guidance;
pub mod ids;
pub mod lifecycle;
pub mod scan;
pub mod settings;
pub mod severity;

pub use activity::{Activity, ActivityKind};
pub use advisory::{Advisory, AdvisoryEvent, AdvisoryRange, AdvisorySource};
pub use asset::{Asset, AssetKind};
pub use coverage::{CollectorCoverage, CoverageStatus};
pub use finding::{Finding, FindingSummary};
pub use guidance::{Guidance, guidance, guidance_exists};
pub use ids::{ActivityId, AssetId, FindingId, ScanId};
pub use lifecycle::FindingLifecycle;
pub use scan::{Scan, ScanState, ScanTrigger};
pub use settings::{Settings, SettingsKey};
pub use severity::{Confidence, Severity};

/// Current version of the on-disk / IPC domain schema.
pub const DOMAIN_SCHEMA_VERSION: u64 = 1;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::Cursor;

    #[test]
    fn cursor_round_trip_preserves_generation() {
        let cursor = Cursor::new(7, "finding-abc");
        assert_eq!(cursor.generation(), Some(7));
        assert!(!cursor.to_string().is_empty());
    }

    #[test]
    fn cursor_default_is_empty() {
        let cursor = Cursor::default();
        assert_eq!(cursor.generation(), None);
    }

    #[test]
    fn severity_rank_orders_most_severe_first() {
        assert!(Severity::Critical.rank() < Severity::High.rank());
        assert!(Severity::High.rank() < Severity::Medium.rank());
        assert!(Severity::Unknown.rank() == 5);
        assert!(Severity::Critical.is_actionable());
        assert!(Severity::High.is_actionable());
        assert!(Severity::Medium.is_actionable());
        assert!(!Severity::Info.is_actionable());
        assert!(!Severity::Unknown.is_actionable());
    }

    #[test]
    fn finding_default_lifecycle_is_open() {
        assert_eq!(FindingLifecycle::default(), FindingLifecycle::Open);
        assert!(FindingLifecycle::Open.is_open());
        assert!(!FindingLifecycle::Resolved.is_open());
    }

    #[test]
    fn scan_progress_is_none_without_collectors() {
        let scan = Scan {
            id: ScanId::new(),
            trigger: ScanTrigger::Manual,
            started_at: chrono::Utc::now(),
            ended_at: None,
            state: ScanState::Running,
            ruleset_version: "0".into(),
            intel_snapshot: None,
            generation: 1,
            collector_count: 0,
            completed_collectors: 0,
        };
        assert!(scan.progress_percent().is_none());
    }
}
