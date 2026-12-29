//! Rules for `system.listener.nonloopback` and `system.persistence.changed`.
//!
//! Facts come from the osquery collectors (`sys.listeners` /
//! `sys.persistence`, R4/U02) via the daemon pipeline. Evaluation is
//! authoritative only when the backing collector reported complete
//! coverage; first-scan persistence facts are Baseline and never fire.

use outpost_core::severity::{Confidence, Severity};
use serde::{Deserialize, Serialize};

use crate::finding::RuleFinding;
use crate::fingerprint::{fingerprint, sanitize_label};
use crate::pack::RuleCategory;

pub const LISTENER_RULE_ID: &str = "system.listener.nonloopback";
pub const LISTENER_RULE_VERSION: u32 = 1;
pub const PERSISTENCE_RULE_ID: &str = "system.persistence.changed";
pub const PERSISTENCE_RULE_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindClass {
    Loopback,
    NonLoopback,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerFact {
    pub label: String,
    pub bind_class: BindClass,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceChange {
    Baseline,
    New,
    Changed,
    Removed,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceFact {
    pub label: String,
    pub change: PersistenceChange,
}

/// Pure predicate for `system.listener.nonloopback`. Reports observable
/// non-loopback bindings only — never external exposure claims.
pub fn evaluate_listeners(facts: &[ListenerFact]) -> Vec<RuleFinding> {
    let mut findings = Vec::new();
    for fact in facts {
        if fact.bind_class != BindClass::NonLoopback {
            continue;
        }
        let Some(label) = sanitize_label(&fact.label) else {
            continue;
        };
        findings.push(RuleFinding {
            rule_id: LISTENER_RULE_ID.to_string(),
            rule_version: LISTENER_RULE_VERSION,
            fingerprint: fingerprint(
                LISTENER_RULE_ID,
                LISTENER_RULE_VERSION,
                &format!("listener|{label}|{}", fact.port),
            ),
            category: RuleCategory::System,
            severity: Severity::Info,
            confidence: Confidence::Medium,
            title: format!("Service {label} listens on a non-loopback address"),
            summary: format!(
                "User-visible listener metadata reports {label} bound to a non-loopback interface on port {}. Review whether this is intended; Outpost does not claim external exposure.",
                fact.port
            ),
            evidence_refs: vec![
                format!("rule:{LISTENER_RULE_ID}:label={label}"),
                format!("rule:{LISTENER_RULE_ID}:bind_class=non_loopback"),
                format!("rule:{LISTENER_RULE_ID}:port={}", fact.port),
            ],
            guidance_id: "review_listener".to_string(),
            asset_key: Some(format!("listener|{label}|{}", fact.port)),
            origin_collector: Some("sys.listeners".to_string()),
        });
    }
    findings
}

/// Pure predicate for `system.persistence.changed`. First baseline items are
/// never reported as new activity; only `New`/`Changed` fire.
pub fn evaluate_persistence(facts: &[PersistenceFact]) -> Vec<RuleFinding> {
    let mut findings = Vec::new();
    for fact in facts {
        if !matches!(
            fact.change,
            PersistenceChange::New | PersistenceChange::Changed
        ) {
            continue;
        }
        let Some(label) = sanitize_label(&fact.label) else {
            continue;
        };
        let change = if fact.change == PersistenceChange::New {
            "new"
        } else {
            "changed"
        };
        findings.push(RuleFinding {
            rule_id: PERSISTENCE_RULE_ID.to_string(),
            rule_version: PERSISTENCE_RULE_VERSION,
            fingerprint: fingerprint(
                PERSISTENCE_RULE_ID,
                PERSISTENCE_RULE_VERSION,
                &format!("persistence|{label}"),
            ),
            category: RuleCategory::System,
            severity: Severity::Info,
            confidence: Confidence::Medium,
            title: format!("User launch item {label} is {change} since baseline"),
            summary: format!(
                "User launch item metadata reports {label} as {change} relative to the first completed baseline. Review provenance; this is not malware detection."
            ),
            evidence_refs: vec![
                format!("rule:{PERSISTENCE_RULE_ID}:label={label}"),
                format!("rule:{PERSISTENCE_RULE_ID}:change={change}"),
            ],
            guidance_id: "review_persistence".to_string(),
            asset_key: Some(format!("persistence|{label}")),
            origin_collector: Some("sys.persistence".to_string()),
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_nonloopback_fires_loopback_and_unknown_do_not() {
        let findings = evaluate_listeners(&[
            ListenerFact {
                label: "dev.server".into(),
                bind_class: BindClass::NonLoopback,
                port: 8080,
            },
            ListenerFact {
                label: "local.db".into(),
                bind_class: BindClass::Loopback,
                port: 5432,
            },
            ListenerFact {
                label: "mystery".into(),
                bind_class: BindClass::Unknown,
                port: 9000,
            },
        ]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, LISTENER_RULE_ID);
        assert_eq!(findings[0].guidance_id, "review_listener");
        assert!(
            findings[0]
                .summary
                .contains("does not claim external exposure")
        );
    }

    #[test]
    fn persistence_baseline_and_removed_do_not_fire() {
        let findings = evaluate_persistence(&[
            PersistenceFact {
                label: "dev.helper".into(),
                change: PersistenceChange::Baseline,
            },
            PersistenceFact {
                label: "old.agent".into(),
                change: PersistenceChange::Removed,
            },
            PersistenceFact {
                label: "new.agent".into(),
                change: PersistenceChange::New,
            },
            PersistenceFact {
                label: "changed.agent".into(),
                change: PersistenceChange::Changed,
            },
            PersistenceFact {
                label: "unknown.agent".into(),
                change: PersistenceChange::Unknown,
            },
        ]);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.rule_id == PERSISTENCE_RULE_ID));
        assert!(
            findings
                .iter()
                .all(|f| f.summary.contains("not malware detection"))
        );
    }

    #[test]
    fn invalid_labels_are_skipped() {
        let findings = evaluate_listeners(&[ListenerFact {
            label: "/Users/dev/Library/LaunchAgents/x.plist".into(),
            bind_class: BindClass::NonLoopback,
            port: 8080,
        }]);
        assert!(findings.is_empty());
    }
}
