//! Reviewed, versioned rule pack metadata.
//!
//! Rules are bundled with the application. Startup validation rejects unknown
//! rule IDs, duplicate IDs, missing guidance, empty collector requirements and
//! invalid versions (DETECTION_ENGINE_SPEC.md).

use outpost_core::{
    guidance_exists,
    severity::{Confidence, Severity},
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    System,
    SecretExposure,
    Agent,
    Advisory,
    Toolchain,
}

impl RuleCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleCategory::System => "system",
            RuleCategory::SecretExposure => "secret_exposure",
            RuleCategory::Agent => "agent",
            RuleCategory::Advisory => "advisory",
            RuleCategory::Toolchain => "toolchain",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RuleDescriptor {
    pub id: &'static str,
    pub version: u32,
    pub title: &'static str,
    pub category: RuleCategory,
    /// Collector IDs whose *complete* coverage is required before a negative
    /// evaluation is authoritative enough to resolve prior findings.
    pub requires: &'static [&'static str],
    pub requires_intel: bool,
    pub supported_platform: &'static str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub predicate_id: &'static str,
    pub evidence_fields: &'static [&'static str],
    pub guidance_id: &'static str,
    pub references: &'static [&'static str],
    /// `false` while the backing collector is unavailable (U02 osquery); the
    /// descriptor is still validated, but evaluation is never authoritative.
    pub active: bool,
}

pub const RULE_PACK: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "system.filevault.disabled",
        version: 1,
        title: "FileVault is disabled",
        category: RuleCategory::System,
        requires: &["sys.posture"],
        requires_intel: false,
        supported_platform: "macos",
        severity: Severity::Medium,
        confidence: Confidence::High,
        predicate_id: "filevault_disabled",
        evidence_fields: &["filevault_state"],
        guidance_id: "enable_filevault",
        references: &["docs/DETECTION_ENGINE_SPEC.md"],
        active: true,
    },
    RuleDescriptor {
        id: "system.gatekeeper.disabled",
        version: 1,
        title: "Gatekeeper is disabled",
        category: RuleCategory::System,
        requires: &["sys.posture"],
        requires_intel: false,
        supported_platform: "macos",
        severity: Severity::High,
        confidence: Confidence::High,
        predicate_id: "gatekeeper_disabled",
        evidence_fields: &["gatekeeper_state"],
        guidance_id: "enable_gatekeeper",
        references: &["docs/DETECTION_ENGINE_SPEC.md"],
        active: true,
    },
    RuleDescriptor {
        id: "credential.env.permissions",
        version: 1,
        title: "Project .env file is readable by other users",
        category: RuleCategory::SecretExposure,
        requires: &["cred.metadata"],
        requires_intel: false,
        supported_platform: "macos",
        severity: Severity::Medium,
        confidence: Confidence::High,
        predicate_id: "env_group_or_other_readable",
        evidence_fields: &["location_label", "mode", "owner_class"],
        guidance_id: "restrict_env_access",
        references: &[
            "docs/DETECTION_ENGINE_SPEC.md",
            "docs/SECURITY_AND_PRIVACY.md",
        ],
        active: true,
    },
    RuleDescriptor {
        id: "credential.ssh.permissions",
        version: 1,
        title: "SSH private key permissions are too broad",
        category: RuleCategory::SecretExposure,
        requires: &["cred.metadata"],
        requires_intel: false,
        supported_platform: "macos",
        severity: Severity::High,
        confidence: Confidence::High,
        predicate_id: "ssh_key_group_or_other_accessible",
        evidence_fields: &["location_label", "mode", "owner_class"],
        guidance_id: "restrict_ssh_key_permissions",
        references: &[
            "docs/DETECTION_ENGINE_SPEC.md",
            "docs/SECURITY_AND_PRIVACY.md",
        ],
        active: true,
    },
    RuleDescriptor {
        id: "agent.permission.permissive",
        version: 1,
        title: "Agent declares an unrestricted permission mode",
        category: RuleCategory::Agent,
        requires: &["agent.config"],
        requires_intel: false,
        supported_platform: "macos",
        severity: Severity::High,
        confidence: Confidence::High,
        predicate_id: "agent_declared_unrestricted",
        evidence_fields: &[
            "family",
            "source_label",
            "declared_permission_mode",
            "adapter_status",
        ],
        guidance_id: "review_agent_permissions",
        references: &[
            "docs/DETECTION_ENGINE_SPEC.md",
            "docs/AGENT_INTEGRATION_SPEC.md",
        ],
        active: true,
    },
    RuleDescriptor {
        id: "agent.mcp.remote.unreviewed",
        version: 1,
        title: "Declared remote MCP server has not been reviewed",
        category: RuleCategory::Agent,
        requires: &["agent.config"],
        requires_intel: false,
        supported_platform: "macos",
        severity: Severity::Low,
        confidence: Confidence::High,
        predicate_id: "mcp_remote_unreviewed",
        evidence_fields: &["family", "source_label", "server_label", "transport_class"],
        guidance_id: "review_remote_mcp",
        references: &[
            "docs/DETECTION_ENGINE_SPEC.md",
            "docs/AGENT_INTEGRATION_SPEC.md",
        ],
        active: true,
    },
    RuleDescriptor {
        id: "agent.mcp.local.unreviewed",
        version: 1,
        title: "Declared local MCP server has not been reviewed",
        category: RuleCategory::Agent,
        requires: &["agent.config"],
        requires_intel: false,
        supported_platform: "macos",
        severity: Severity::Info,
        confidence: Confidence::High,
        predicate_id: "mcp_local_unreviewed",
        evidence_fields: &["family", "source_label", "server_label", "transport_class"],
        guidance_id: "review_local_mcp",
        references: &[
            "docs/DETECTION_ENGINE_SPEC.md",
            "docs/AGENT_INTEGRATION_SPEC.md",
        ],
        active: true,
    },
    RuleDescriptor {
        id: "toolchain.advisory.affected",
        version: 1,
        title: "Installed package matches a cached advisory",
        category: RuleCategory::Advisory,
        requires: &["dev.homebrew", "dev.node", "dev.python", "dev.rust"],
        requires_intel: true,
        supported_platform: "macos",
        severity: Severity::Unknown,
        confidence: Confidence::High,
        predicate_id: "toolchain_advisory_exact_match",
        evidence_fields: &[
            "ecosystem",
            "name",
            "version",
            "advisory_source",
            "advisory_id",
        ],
        guidance_id: "update_affected_package",
        references: &["docs/DETECTION_ENGINE_SPEC.md"],
        active: true,
    },
    RuleDescriptor {
        id: "editor.extension.advisory",
        version: 1,
        title: "Installed editor extension matches a curated advisory",
        category: RuleCategory::Advisory,
        requires: &["dev.editors"],
        requires_intel: true,
        supported_platform: "macos",
        severity: Severity::Unknown,
        confidence: Confidence::High,
        predicate_id: "editor_extension_curated_match",
        evidence_fields: &["editor", "publisher", "name", "version", "advisory_id"],
        guidance_id: "update_extension",
        references: &["docs/DETECTION_ENGINE_SPEC.md"],
        active: true,
    },
    // R4 (U02 resolved): collectors run the pinned, verified osquery
    // binary. Evaluation is authoritative only when the backing
    // collector reports complete coverage for the scan.
    RuleDescriptor {
        id: "system.listener.nonloopback",
        version: 1,
        title: "User-visible service listens on a non-loopback address",
        category: RuleCategory::System,
        requires: &["sys.listeners"],
        requires_intel: false,
        supported_platform: "macos",
        severity: Severity::Info,
        confidence: Confidence::Medium,
        predicate_id: "listener_nonloopback_new",
        evidence_fields: &["label", "bind_class", "port"],
        guidance_id: "review_listener",
        references: &["docs/DETECTION_ENGINE_SPEC.md"],
        active: true,
    },
    RuleDescriptor {
        id: "system.persistence.changed",
        version: 1,
        title: "User launch item changed since first completed baseline",
        category: RuleCategory::System,
        requires: &["sys.persistence"],
        requires_intel: false,
        supported_platform: "macos",
        severity: Severity::Info,
        confidence: Confidence::Medium,
        predicate_id: "persistence_changed_from_baseline",
        evidence_fields: &["label", "change"],
        guidance_id: "review_persistence",
        references: &["docs/DETECTION_ENGINE_SPEC.md"],
        active: true,
    },
];

/// Look up a rule descriptor by stable ID.
pub fn descriptor(id: &str) -> Option<&'static RuleDescriptor> {
    RULE_PACK.iter().find(|d| d.id == id)
}

/// Validate the bundled rule pack. Returns a human-readable error string on
/// the first violation.
pub fn validate_rule_pack() -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    for d in RULE_PACK {
        if d.id.is_empty() || d.id.len() > 64 {
            return Err("invalid rule id".into());
        }
        if !seen.insert(d.id) {
            return Err(format!("duplicate rule id: {}", d.id));
        }
        if d.version == 0 {
            return Err(format!("invalid rule version: {}", d.id));
        }
        if d.requires.is_empty() {
            return Err(format!("rule has no collector requirements: {}", d.id));
        }
        if d.predicate_id.is_empty() || d.evidence_fields.is_empty() {
            return Err(format!("rule metadata incomplete: {}", d.id));
        }
        if !guidance_exists(d.guidance_id) {
            return Err(format!(
                "rule {} references unknown guidance {}",
                d.id, d.guidance_id
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_pack_is_valid_and_ids_are_unique() {
        validate_rule_pack().unwrap();
        assert_eq!(RULE_PACK.len(), 11);
        assert!(descriptor("system.filevault.disabled").is_some());
        assert!(descriptor("missing.rule").is_none());
    }

    #[test]
    fn active_rules_match_r4_scope() {
        let active: Vec<&str> = RULE_PACK
            .iter()
            .filter(|d| d.active)
            .map(|d| d.id)
            .collect();
        assert_eq!(active.len(), 11);
        for id in [
            "credential.env.permissions",
            "credential.ssh.permissions",
            "agent.permission.permissive",
            "agent.mcp.remote.unreviewed",
            "agent.mcp.local.unreviewed",
            "toolchain.advisory.affected",
            "editor.extension.advisory",
            "system.listener.nonloopback",
            "system.persistence.changed",
        ] {
            assert!(active.contains(&id), "missing active rule {id}");
        }
    }

    #[test]
    fn guidance_ids_all_exist() {
        for d in RULE_PACK {
            assert!(guidance_exists(d.guidance_id), "{}", d.id);
        }
    }
}
