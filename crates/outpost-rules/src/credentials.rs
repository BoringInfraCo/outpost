//! Metadata-only credential hygiene rules:
//! `credential.env.permissions` and `credential.ssh.permissions`.
//!
//! Facts contain only location labels, permission bits and owner class. No
//! file contents, secret values, or absolute paths are accepted or emitted.

use outpost_core::severity::{Confidence, Severity};
use serde::{Deserialize, Serialize};

use crate::finding::RuleFinding;
use crate::fingerprint::{fingerprint, sanitize_label};
use crate::pack::RuleCategory;

pub const ENV_RULE_ID: &str = "credential.env.permissions";
pub const ENV_RULE_VERSION: u32 = 1;
pub const ENV_GUIDANCE_ID: &str = "restrict_env_access";

pub const SSH_RULE_ID: &str = "credential.ssh.permissions";
pub const SSH_RULE_VERSION: u32 = 1;
pub const SSH_GUIDANCE_ID: &str = "restrict_ssh_key_permissions";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerClass {
    SameUser,
    Other,
    Unknown,
}

impl OwnerClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            OwnerClass::SameUser => "same_user",
            OwnerClass::Other => "other",
            OwnerClass::Unknown => "unknown",
        }
    }
}

/// Metadata for one `.env` regular file under an approved project root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvFileFact {
    /// User-relative label such as `project_root_0/.env` (never an absolute path).
    pub location_label: String,
    /// Permission bits (`mode & 0o777` is evaluated).
    pub mode: u32,
    pub owner_class: OwnerClass,
}

/// Metadata for one conventional SSH private key file (never opened).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyFact {
    /// User-relative label such as `ssh.id_ed25519` (never an absolute path).
    pub location_label: String,
    pub mode: u32,
    pub owner_class: OwnerClass,
}

fn mode_string(mode: u32) -> String {
    format!("0o{:03o}", mode & 0o777)
}

/// Evaluate `credential.env.permissions`: group/other read bits on an approved
/// project `.env` regular file.
pub fn evaluate_env_permissions(facts: &[EnvFileFact]) -> Vec<RuleFinding> {
    let mut findings = Vec::new();
    for fact in facts {
        let Some(label) = sanitize_label(&fact.location_label) else {
            continue;
        };
        let mode = fact.mode & 0o777;
        // Group or other read bits (0o044). Execute/write-only bits are not
        // readability and are out of scope for this rule.
        if mode & 0o044 == 0 {
            continue;
        }
        findings.push(RuleFinding {
            rule_id: ENV_RULE_ID.to_string(),
            rule_version: ENV_RULE_VERSION,
            fingerprint: fingerprint(
                ENV_RULE_ID,
                ENV_RULE_VERSION,
                &format!("env|{label}"),
            ),
            category: RuleCategory::SecretExposure,
            severity: Severity::Medium,
            confidence: Confidence::High,
            title: "Project .env file is readable by other users".to_string(),
            summary: format!(
                "Environment file metadata at {label} shows mode {}, granting group or other read access. Outpost never reads file contents.",
                mode_string(mode)
            ),
            evidence_refs: vec![
                format!("rule:{ENV_RULE_ID}:location_label={label}"),
                format!("rule:{ENV_RULE_ID}:mode={}", mode_string(mode)),
                format!(
                    "rule:{ENV_RULE_ID}:owner_class={}",
                    fact.owner_class.as_str()
                ),
            ],
            guidance_id: ENV_GUIDANCE_ID.to_string(),
            asset_key: Some(format!("env|{label}")),
            origin_collector: Some("cred.metadata".to_string()),
        });
    }
    findings
}

/// Evaluate `credential.ssh.permissions`: any group/other access bit on a
/// conventional private-key file identified by filename metadata.
pub fn evaluate_ssh_permissions(facts: &[SshKeyFact]) -> Vec<RuleFinding> {
    let mut findings = Vec::new();
    for fact in facts {
        let Some(label) = sanitize_label(&fact.location_label) else {
            continue;
        };
        let mode = fact.mode & 0o777;
        if mode & 0o077 == 0 {
            continue;
        }
        findings.push(RuleFinding {
            rule_id: SSH_RULE_ID.to_string(),
            rule_version: SSH_RULE_VERSION,
            fingerprint: fingerprint(
                SSH_RULE_ID,
                SSH_RULE_VERSION,
                &format!("ssh|{label}"),
            ),
            category: RuleCategory::SecretExposure,
            severity: Severity::High,
            confidence: Confidence::High,
            title: "SSH private key permissions are too broad".to_string(),
            summary: format!(
                "Private key metadata at {label} shows mode {}, granting group or other access. Outpost never reads key contents.",
                mode_string(mode)
            ),
            evidence_refs: vec![
                format!("rule:{SSH_RULE_ID}:location_label={label}"),
                format!("rule:{SSH_RULE_ID}:mode={}", mode_string(mode)),
                format!(
                    "rule:{SSH_RULE_ID}:owner_class={}",
                    fact.owner_class.as_str()
                ),
            ],
            guidance_id: SSH_GUIDANCE_ID.to_string(),
            asset_key: Some(format!("ssh|{label}")),
            origin_collector: Some("cred.metadata".to_string()),
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(label: &str, mode: u32, owner_class: OwnerClass) -> EnvFileFact {
        EnvFileFact {
            location_label: label.into(),
            mode,
            owner_class,
        }
    }

    fn ssh(label: &str, mode: u32) -> SshKeyFact {
        SshKeyFact {
            location_label: label.into(),
            mode,
            owner_class: OwnerClass::SameUser,
        }
    }

    #[test]
    fn env_positive_group_or_other_read() {
        let findings = evaluate_env_permissions(&[
            env("project_root_0/.env", 0o644, OwnerClass::SameUser),
            env("project_root_1/.env", 0o640, OwnerClass::SameUser),
            env("project_root_2/.env", 0o604, OwnerClass::SameUser),
        ]);
        assert_eq!(findings.len(), 3);
        for f in &findings {
            assert_eq!(f.rule_id, ENV_RULE_ID);
            assert_eq!(f.severity, Severity::Medium);
            assert_eq!(f.guidance_id, ENV_GUIDANCE_ID);
            assert!(f.evidence_refs.iter().any(|r| r.contains("mode=0o")));
        }
    }

    #[test]
    fn env_negative_owner_only_and_write_only_bits() {
        let findings = evaluate_env_permissions(&[
            env("project_root_0/.env", 0o600, OwnerClass::SameUser),
            env("project_root_0/.env", 0o400, OwnerClass::SameUser),
            // Group/other write or execute without read is not readability.
            env("project_root_0/.env", 0o622, OwnerClass::SameUser),
            env("project_root_0/.env", 0o611, OwnerClass::SameUser),
            env("project_root_0/.env", 0, OwnerClass::Unknown),
        ]);
        assert!(findings.is_empty());
    }

    #[test]
    fn env_boundary_mode_string_masks_high_bits() {
        let findings =
            evaluate_env_permissions(&[env("project_root_0/.env", 0o100644, OwnerClass::Other)]);
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0]
                .evidence_refs
                .iter()
                .any(|r| r.contains("0o644"))
        );
        assert!(
            findings[0]
                .evidence_refs
                .iter()
                .any(|r| r.contains("owner_class=other"))
        );
    }

    #[test]
    fn absolute_or_traversal_labels_are_rejected() {
        let findings = evaluate_env_permissions(&[
            env("/Users/synthetic/project/.env", 0o644, OwnerClass::SameUser),
            env("../other/.env", 0o644, OwnerClass::SameUser),
            env("~/project/.env", 0o644, OwnerClass::SameUser),
        ]);
        assert!(findings.is_empty());
    }

    #[test]
    fn ssh_positive_group_or_other_access() {
        let findings = evaluate_ssh_permissions(&[
            ssh("ssh.id_ed25519", 0o640),
            ssh("ssh.id_rsa", 0o604),
            ssh("ssh.id_ecdsa", 0o644),
            ssh("ssh.id_dsa", 0o610),
        ]);
        assert_eq!(findings.len(), 4);
        for f in &findings {
            assert_eq!(f.rule_id, SSH_RULE_ID);
            assert_eq!(f.severity, Severity::High);
            assert_eq!(f.guidance_id, SSH_GUIDANCE_ID);
        }
    }

    #[test]
    fn ssh_negative_owner_only() {
        let findings = evaluate_ssh_permissions(&[
            ssh("ssh.id_ed25519", 0o600),
            ssh("ssh.id_rsa", 0o400),
            ssh("ssh.id_ecdsa", 0o700),
        ]);
        assert!(findings.is_empty());
    }

    #[test]
    fn fingerprints_are_stable_and_unique_per_location() {
        let facts = [ssh("ssh.id_ed25519", 0o644), ssh("ssh.id_rsa", 0o644)];
        let a = evaluate_ssh_permissions(&facts);
        let b = evaluate_ssh_permissions(&facts);
        assert_eq!(a, b);
        assert_ne!(a[0].fingerprint, a[1].fingerprint);
        // Fingerprint does not depend on mode.
        let c = evaluate_ssh_permissions(&[ssh("ssh.id_ed25519", 0o604)]);
        assert_eq!(a[0].fingerprint, c[0].fingerprint);
    }

    #[test]
    fn outputs_contain_no_secret_canaries_or_paths() {
        let canary = "CANARY_SECRET_VALUE_123";
        let facts = [env("project_root_0/.env", 0o644, OwnerClass::SameUser)];
        let findings = evaluate_env_permissions(&facts);
        let serialized = serde_json::to_string(&findings).unwrap();
        assert!(!serialized.contains(canary));
        assert!(!serialized.contains("/Users/"));
        assert!(!serialized.contains("HOME="));
        // A label smuggling a canary/whitespace is rejected entirely.
        let bad = evaluate_env_permissions(&[env(canary, 0o644, OwnerClass::SameUser)]);
        assert!(bad.is_empty());
    }
}
