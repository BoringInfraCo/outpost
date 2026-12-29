//! Rule: `system.gatekeeper.disabled`.
//!
//! Authoritative Gatekeeper disabled state produces a High finding. Unknown
//! states never produce a finding (unknown is not negative).

use outpost_collectors::posture::GatekeeperState;
use outpost_core::severity::{Confidence, Severity};
use serde::{Deserialize, Serialize};

use crate::finding::RuleFinding;
use crate::pack::RuleCategory;

pub const RULE_ID: &str = "system.gatekeeper.disabled";
pub const RULE_VERSION: u32 = 1;
pub const TITLE: &str = "Gatekeeper is disabled";
pub const SUMMARY: &str = "Gatekeeper assessment protections are disabled. Review whether this was intentional; Outpost does not change system settings.";
pub const GUIDANCE_ID: &str = "enable_gatekeeper";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatekeeperInput {
    pub gatekeeper: GatekeeperState,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatekeeperOutput {
    pub finding: bool,
    pub fingerprint: String,
}

#[derive(Clone, Debug, Default)]
pub struct GatekeeperDisabledRule;

impl GatekeeperDisabledRule {
    pub fn evaluate(&self, input: &GatekeeperInput) -> Option<GatekeeperOutput> {
        if input.gatekeeper != GatekeeperState::Disabled {
            return None;
        }
        Some(GatekeeperOutput {
            finding: true,
            fingerprint: Self::fingerprint(),
        })
    }

    pub fn fingerprint() -> String {
        crate::fingerprint::fingerprint(RULE_ID, RULE_VERSION, "gatekeeper.disabled")
    }

    pub fn evaluate_finding(&self, input: &GatekeeperInput) -> Option<RuleFinding> {
        let output = self.evaluate(input)?;
        Some(RuleFinding {
            rule_id: RULE_ID.to_string(),
            rule_version: RULE_VERSION,
            fingerprint: output.fingerprint,
            category: RuleCategory::System,
            severity: Severity::High,
            confidence: Confidence::High,
            title: TITLE.to_string(),
            summary: SUMMARY.to_string(),
            evidence_refs: vec![format!("rule:{RULE_ID}:gatekeeper_state=disabled")],
            guidance_id: GUIDANCE_ID.to_string(),
            asset_key: None,
            origin_collector: Some("sys.posture".to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_produces_high_finding() {
        let finding = GatekeeperDisabledRule
            .evaluate_finding(&GatekeeperInput {
                gatekeeper: GatekeeperState::Disabled,
            })
            .unwrap();
        assert_eq!(finding.rule_id, RULE_ID);
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.confidence, Confidence::High);
        assert_eq!(finding.guidance_id, "enable_gatekeeper");
        assert!(
            finding
                .evidence_refs
                .iter()
                .any(|r| r.contains("gatekeeper_state=disabled"))
        );
    }

    #[test]
    fn enabled_and_unknown_do_not_fire() {
        for state in [GatekeeperState::Enabled, GatekeeperState::Unknown] {
            assert!(
                GatekeeperDisabledRule
                    .evaluate_finding(&GatekeeperInput { gatekeeper: state })
                    .is_none()
            );
        }
    }

    #[test]
    fn fingerprint_is_deterministic() {
        let a = GatekeeperDisabledRule::fingerprint();
        let b = GatekeeperDisabledRule::fingerprint();
        assert_eq!(a, b);
        assert_ne!(
            a,
            crate::filevault::FilevaultDisabledRule::condition_fingerprint()
        );
    }
}
