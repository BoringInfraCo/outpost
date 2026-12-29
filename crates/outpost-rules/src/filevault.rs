//! Rule: `system.filevault.disabled`.
//!
//! Authoritative FileVault disabled state produces a Medium finding.
//! Unknown/never checked states produce no finding (unknown is not negative).

use chrono::Utc;
use outpost_collectors::posture::FileVaultState;
use outpost_core::{
    Finding, FindingLifecycle,
    ids::FindingId,
    severity::{Confidence, Severity},
};
use serde::{Deserialize, Serialize};

use crate::finding::RuleFinding;
use crate::pack::RuleCategory;

/// Rule ID for the FileVault check.
pub const RULE_ID: &str = "system.filevault.disabled";
pub const RULE_VERSION: u32 = 1;

pub const TITLE: &str = "FileVault is disabled";
pub const SUMMARY: &str = "FileVault full-disk encryption is not enabled on this workstation.";

/// Input to the rule: normalized posture output.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FilevaultInput {
    pub filevault: FileVaultState,
}

/// Output of the rule: whether a finding should be raised.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FilevaultOutput {
    pub finding: bool,
    pub fingerprint: String,
}

/// The `system.filevault.disabled` rule: pure, deterministic predicate.
#[derive(Clone, Debug, Default)]
pub struct FilevaultDisabledRule;

impl FilevaultDisabledRule {
    /// Evaluate the rule against posture input.
    ///
    /// Returns `None` when the state is unknown (no finding — unknown is not
    /// negative). Returns `Some(output)` when FileVault is authoritatively
    /// disabled.
    pub fn evaluate(&self, input: &FilevaultInput) -> Option<FilevaultOutput> {
        if input.filevault != FileVaultState::Disabled {
            return None;
        }

        let fingerprint = Self::fingerprint();
        Some(FilevaultOutput {
            finding: true,
            fingerprint,
        })
    }

    /// Compute the versioned finding fingerprint.
    ///
    /// Fingerprint = versioned hash(rule ID + rule version + condition
    /// identity), excludes timestamps/severity (TECHNICAL_ARCHITECTURE.md).
    fn fingerprint() -> String {
        crate::fingerprint::fingerprint(RULE_ID, RULE_VERSION, "filevault.disabled")
    }

    /// Public fingerprint accessor for tests/comparison.
    pub fn condition_fingerprint() -> String {
        Self::fingerprint()
    }

    /// Build the structured rule finding used by the scan pipeline.
    pub fn evaluate_finding(&self, input: &FilevaultInput) -> Option<RuleFinding> {
        let output = self.evaluate(input)?;
        Some(RuleFinding {
            rule_id: RULE_ID.to_string(),
            rule_version: RULE_VERSION,
            fingerprint: output.fingerprint,
            category: RuleCategory::System,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: TITLE.to_string(),
            summary: SUMMARY.to_string(),
            evidence_refs: vec![format!("rule:{RULE_ID}:filevault_state=disabled")],
            guidance_id: "enable_filevault".to_string(),
            asset_key: None,
            origin_collector: Some("sys.posture".to_string()),
        })
    }

    /// Build a `Finding` from the rule output.
    pub fn to_finding(&self, output: &FilevaultOutput) -> Finding {
        Finding {
            id: FindingId::new(),
            fingerprint: output.fingerprint.clone(),
            rule_id: RULE_ID.to_string(),
            rule_version: RULE_VERSION,
            asset_id: None,
            severity: Severity::Medium,
            confidence: Confidence::High,
            lifecycle: FindingLifecycle::Open,
            coverage_status: outpost_core::coverage::CoverageStatus::Complete,
            title: TITLE.to_string(),
            summary: SUMMARY.to_string(),
            evidence_refs: vec![format!("rule:{RULE_ID}:filevault_state=disabled")],
            guidance_id: Some("enable_filevault".to_string()),
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            last_verified_at: Some(Utc::now()),
            suppression_until: None,
            acknowledgement_reason: None,
            suppression_reason: None,
            resolved_at: None,
            resolved_reason: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_produces_finding() {
        let rule = FilevaultDisabledRule;
        let input = FilevaultInput {
            filevault: FileVaultState::Disabled,
        };
        let output = rule.evaluate(&input).unwrap();
        assert!(output.finding);
        assert!(!output.fingerprint.is_empty());
    }

    #[test]
    fn enabled_produces_no_finding() {
        let rule = FilevaultDisabledRule;
        let input = FilevaultInput {
            filevault: FileVaultState::Enabled,
        };
        assert!(rule.evaluate(&input).is_none());
    }

    #[test]
    fn unknown_produces_no_finding() {
        let rule = FilevaultDisabledRule;
        let input = FilevaultInput {
            filevault: FileVaultState::Unknown,
        };
        assert!(rule.evaluate(&input).is_none());
    }

    #[test]
    fn fingerprint_is_deterministic() {
        let rule = FilevaultDisabledRule;
        let input = FilevaultInput {
            filevault: FileVaultState::Disabled,
        };
        let f1 = rule.evaluate(&input).unwrap().fingerprint;
        let f2 = rule.evaluate(&input).unwrap().fingerprint;
        assert_eq!(f1, f2);
    }
}
