//! Rule engine: evaluates the reviewed rule pack against normalized facts.
//!
//! Pure deterministic evaluation — no IO, no clock dependence. Rules that
//! depend on a collector only become an authoritative negative when every
//! required collector reported `complete` coverage this scan (and, for
//! advisory rules, a local intel cache is present and no match was
//! indeterminate).

use std::collections::BTreeSet;

use outpost_collectors::posture::PostureOutput;
use outpost_core::Advisory;
use serde::{Deserialize, Serialize};

use crate::advisories::{
    AdvisoryMatches, ExtensionAsset, ToolchainAsset, evaluate_editor_advisories,
    evaluate_toolchain_advisories,
};
use crate::agents::{AgentFact, McpServerFact, evaluate_agent_permissions, evaluate_mcp_servers};
use crate::credentials::{
    EnvFileFact, SshKeyFact, evaluate_env_permissions, evaluate_ssh_permissions,
};
use crate::filevault::{FilevaultDisabledRule, FilevaultInput};
use crate::finding::RuleFinding;
use crate::gatekeeper::{GatekeeperDisabledRule, GatekeeperInput};
use crate::pack::{RULE_PACK, descriptor};
use crate::system::{ListenerFact, PersistenceFact};

/// Inputs for a full rule-pack evaluation. Empty vectors mean "no facts
/// observed"; whether that is an authoritative negative is governed by
/// `complete_collectors`.
#[derive(Clone, Debug, Default)]
pub struct RuleInputs {
    pub posture: Option<PostureOutput>,
    pub env_files: Vec<EnvFileFact>,
    pub ssh_keys: Vec<SshKeyFact>,
    pub agents: Vec<AgentFact>,
    pub mcp_servers: Vec<McpServerFact>,
    pub toolchain_assets: Vec<ToolchainAsset>,
    pub editor_assets: Vec<ExtensionAsset>,
    pub advisories: Vec<Advisory>,
    /// Collector IDs whose coverage for this scan is `complete`.
    pub complete_collectors: BTreeSet<String>,
    /// True when at least one cached advisory source is present. Advisory
    /// rules are never authoritative without cached data.
    pub intel_available: bool,
    /// osquery-backed system facts (R4). Authoritative only when the
    /// matching collector (`sys.listeners` / `sys.persistence`)
    /// reported complete coverage.
    pub listeners: Vec<ListenerFact>,
    pub persistence: Vec<PersistenceFact>,
}

impl RuleInputs {
    pub fn mark_complete(&mut self, collector_id: &str) {
        self.complete_collectors.insert(collector_id.to_string());
    }
}

/// Per-rule authoritative status for lifecycle reconciliation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluatedRule {
    pub rule_id: String,
    pub rule_version: u32,
    /// True only when a negative evaluation is authoritative enough to resolve
    /// prior findings for this rule.
    pub authoritative: bool,
}

/// Result of evaluating the complete rule pack.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evaluation {
    pub findings: Vec<RuleFinding>,
    pub evaluated: Vec<EvaluatedRule>,
    pub indeterminate_rules: Vec<String>,
}

/// The pure rule engine. Holds stateless reviewed rule implementations.
#[derive(Clone, Debug, Default)]
pub struct RuleEngine {
    filevault_rule: FilevaultDisabledRule,
    gatekeeper_rule: GatekeeperDisabledRule,
}

impl RuleEngine {
    pub fn new() -> Self {
        Self {
            filevault_rule: FilevaultDisabledRule,
            gatekeeper_rule: GatekeeperDisabledRule,
        }
    }

    pub fn filevault_rule(&self) -> &FilevaultDisabledRule {
        &self.filevault_rule
    }

    /// Evaluate the rule pack against `posture` only. Kept for compatibility
    /// with R1 callers and tests; prefer `evaluate_all`.
    pub fn evaluate(&self, posture: &PostureOutput) -> Vec<RuleFinding> {
        let mut inputs = RuleInputs {
            posture: Some(posture.clone()),
            ..RuleInputs::default()
        };
        inputs.mark_complete("sys.posture");
        self.evaluate_all(&inputs).findings
    }

    /// Evaluate every active rule and compute authoritative-negative status
    /// for the full reviewed rule pack (including inactive pending rules).
    pub fn evaluate_all(&self, inputs: &RuleInputs) -> Evaluation {
        let mut findings: Vec<RuleFinding> = Vec::new();
        let mut indeterminate: BTreeSet<String> = BTreeSet::new();

        if let Some(posture) = &inputs.posture {
            if let Some(f) = self.filevault_rule.evaluate_finding(&FilevaultInput {
                filevault: posture.filevault,
            }) {
                findings.push(f);
            }
            if let Some(f) = self.gatekeeper_rule.evaluate_finding(&GatekeeperInput {
                gatekeeper: posture.gatekeeper,
            }) {
                findings.push(f);
            }
        }

        findings.extend(evaluate_env_permissions(&inputs.env_files));
        findings.extend(evaluate_ssh_permissions(&inputs.ssh_keys));
        findings.extend(evaluate_agent_permissions(&inputs.agents));
        findings.extend(evaluate_mcp_servers(&inputs.mcp_servers));

        let AdvisoryMatches {
            findings: toolchain_findings,
            indeterminate: toolchain_indeterminate,
        } = evaluate_toolchain_advisories(&inputs.toolchain_assets, &inputs.advisories);
        if toolchain_indeterminate {
            indeterminate.insert(crate::advisories::TOOLCHAIN_RULE_ID.to_string());
        }
        findings.extend(toolchain_findings);

        let AdvisoryMatches {
            findings: editor_findings,
            indeterminate: editor_indeterminate,
        } = evaluate_editor_advisories(&inputs.editor_assets, &inputs.advisories);
        if editor_indeterminate {
            indeterminate.insert(crate::advisories::EDITOR_RULE_ID.to_string());
        }
        findings.extend(editor_findings);

        findings.extend(crate::system::evaluate_listeners(&inputs.listeners));
        findings.extend(crate::system::evaluate_persistence(&inputs.persistence));

        findings.sort_by(|a, b| {
            a.rule_id
                .cmp(&b.rule_id)
                .then(a.fingerprint.cmp(&b.fingerprint))
                .then(a.title.cmp(&b.title))
                .then(a.evidence_refs.cmp(&b.evidence_refs))
        });
        findings.dedup_by(|a, b| a.rule_id == b.rule_id && a.fingerprint == b.fingerprint);

        let mut evaluated = Vec::with_capacity(RULE_PACK.len());
        for d in RULE_PACK {
            let requires_complete = d
                .requires
                .iter()
                .all(|c| inputs.complete_collectors.contains(*c));
            let authoritative = d.active
                && requires_complete
                && (!d.requires_intel || inputs.intel_available)
                && !indeterminate.contains(d.id);
            evaluated.push(EvaluatedRule {
                rule_id: d.id.to_string(),
                rule_version: d.version,
                authoritative,
            });
        }

        Evaluation {
            findings,
            evaluated,
            indeterminate_rules: indeterminate.into_iter().collect(),
        }
    }

    /// Returns the active rule IDs evaluated by this engine.
    pub fn rule_ids(&self) -> Vec<String> {
        RULE_PACK
            .iter()
            .filter(|d| d.active)
            .map(|d| d.id.to_string())
            .collect()
    }

    /// Look up metadata for an evaluated rule (for tests/CLI diagnostics).
    pub fn rule_descriptor(&self, id: &str) -> Option<&'static crate::pack::RuleDescriptor> {
        descriptor(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use outpost_collectors::posture::{FileVaultState, GatekeeperState};
    use outpost_core::advisory::{Advisory, AdvisorySource};
    use outpost_core::severity::Severity;

    fn posture(filevault: FileVaultState, gatekeeper: GatekeeperState) -> PostureOutput {
        PostureOutput {
            os_version: Some("26.7.4".to_string()),
            os_build: Some("25G429".to_string()),
            filevault,
            gatekeeper,
        }
    }

    fn complete_inputs() -> RuleInputs {
        let mut inputs = RuleInputs::default();
        for id in [
            "sys.posture",
            "cred.metadata",
            "agent.config",
            "dev.homebrew",
            "dev.node",
            "dev.python",
            "dev.rust",
            "dev.editors",
        ] {
            inputs.mark_complete(id);
        }
        inputs.intel_available = true;
        inputs
    }

    #[test]
    fn engine_evaluates_filevault_disabled() {
        let engine = RuleEngine::new();
        let posture = posture(FileVaultState::Disabled, GatekeeperState::Enabled);
        let findings = engine.evaluate(&posture);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "system.filevault.disabled");
    }

    #[test]
    fn engine_evaluates_filevault_enabled_no_finding() {
        let engine = RuleEngine::new();
        let posture = posture(FileVaultState::Enabled, GatekeeperState::Enabled);
        let findings = engine.evaluate(&posture);
        assert!(findings.is_empty());
    }

    #[test]
    fn engine_rule_ids_are_the_eleven_active_rules() {
        let engine = RuleEngine::new();
        let ids = engine.rule_ids();
        assert_eq!(ids.len(), 11);
        assert!(ids.contains(&"system.filevault.disabled".to_string()));
        assert!(ids.contains(&"system.listener.nonloopback".to_string()));
        assert!(ids.contains(&"system.persistence.changed".to_string()));
    }

    #[test]
    fn unknown_posture_is_not_negative_but_is_authoritative() {
        let engine = RuleEngine::new();
        let mut inputs = complete_inputs();
        inputs.posture = Some(posture(FileVaultState::Unknown, GatekeeperState::Unknown));
        let eval = engine.evaluate_all(&inputs);
        assert!(eval.findings.is_empty());
        let fv = eval
            .evaluated
            .iter()
            .find(|r| r.rule_id == "system.filevault.disabled")
            .unwrap();
        assert!(fv.authoritative);
        // System rules are not authoritative without their osquery
        // collectors marked complete (complete_inputs omits sys.*).
        for id in ["system.listener.nonloopback", "system.persistence.changed"] {
            let r = eval.evaluated.iter().find(|r| r.rule_id == id).unwrap();
            assert!(!r.authoritative);
        }
    }

    #[test]
    fn missing_collector_or_intel_prevents_authoritative_negative() {
        let engine = RuleEngine::new();
        let mut inputs = complete_inputs();
        inputs.complete_collectors.remove("agent.config");
        inputs.intel_available = false;
        let eval = engine.evaluate_all(&inputs);
        for rule in [
            "agent.permission.permissive",
            "agent.mcp.remote.unreviewed",
            "agent.mcp.local.unreviewed",
            "toolchain.advisory.affected",
            "editor.extension.advisory",
        ] {
            let r = eval.evaluated.iter().find(|r| r.rule_id == rule).unwrap();
            assert!(!r.authoritative, "{rule} should not be authoritative");
        }
        let cred = eval
            .evaluated
            .iter()
            .find(|r| r.rule_id == "credential.env.permissions")
            .unwrap();
        assert!(cred.authoritative);
    }

    #[test]
    fn indeterminate_advisory_blocks_authoritative_negative() {
        let engine = RuleEngine::new();
        let mut inputs = complete_inputs();
        inputs.toolchain_assets.push(ToolchainAsset {
            asset_key: "npm:left-pad@unknown".into(),
            origin_collector: "dev.node".into(),
            ecosystem: "npm".into(),
            canonical_name: "left-pad".into(),
            version: None,
            location_label: "node.global".into(),
        });
        inputs.advisories.push(Advisory {
            source: AdvisorySource::Osv,
            source_id: "OSV-TEST-0001".into(),
            aliases: vec![],
            ecosystem: "npm".into(),
            canonical_name: "left-pad".into(),
            version_range: None,
            severity: Some("high".into()),
            published: None,
            modified: None,
            withdrawn: None,
            ref_url: None,
            attribution: None,
            fetched_at: Utc::now(),
            ranges: vec![],
            affected_versions: vec!["1.0.0".into()],
        });
        let eval = engine.evaluate_all(&inputs);
        assert_eq!(
            eval.indeterminate_rules,
            vec!["toolchain.advisory.affected"]
        );
        let r = eval
            .evaluated
            .iter()
            .find(|r| r.rule_id == "toolchain.advisory.affected")
            .unwrap();
        assert!(!r.authoritative);
        // Editor rule is unaffected and stays authoritative.
        let e = eval
            .evaluated
            .iter()
            .find(|r| r.rule_id == "editor.extension.advisory")
            .unwrap();
        assert!(e.authoritative);
    }

    #[test]
    fn full_inputs_produce_expected_pack_findings_and_are_deterministic() {
        let engine = RuleEngine::new();
        let mut inputs = complete_inputs();
        inputs.posture = Some(posture(FileVaultState::Disabled, GatekeeperState::Disabled));
        inputs.env_files.push(EnvFileFact {
            location_label: "project_root_0/.env".into(),
            mode: 0o644,
            owner_class: crate::credentials::OwnerClass::SameUser,
        });
        inputs.ssh_keys.push(SshKeyFact {
            location_label: "ssh.id_ed25519".into(),
            mode: 0o644,
            owner_class: crate::credentials::OwnerClass::SameUser,
        });
        inputs.agents.push(AgentFact {
            family: "codex".into(),
            source_label: "agent.codex.config".into(),
            permission_mode: crate::agents::DeclaredPermissionMode::Unrestricted,
            adapter_status: crate::agents::AdapterStatus::Supported,
        });
        inputs.mcp_servers.push(McpServerFact {
            server_id: "00000000-0000-4000-8000-000000000001".into(),
            agent_family: "codex".into(),
            source_label: "agent.codex.config".into(),
            label: "remote-tools".into(),
            transport: crate::agents::McpTransport::Remote,
            reviewed: false,
        });
        let eval = engine.evaluate_all(&inputs);
        let rules: Vec<&str> = eval.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(
            rules,
            vec![
                "agent.mcp.remote.unreviewed",
                "agent.permission.permissive",
                "credential.env.permissions",
                "credential.ssh.permissions",
                "system.filevault.disabled",
                "system.gatekeeper.disabled",
            ]
        );
        assert!(eval.findings.iter().any(|f| f.severity == Severity::High));
        // Every rule whose collectors are complete (and intel allows)
        // must be authoritative; advisory rules have no intel here.
        for r in &eval.evaluated {
            let d = descriptor(&r.rule_id).unwrap();
            let requires_ok = d
                .requires
                .iter()
                .all(|c| inputs.complete_collectors.contains(*c));
            if d.active && requires_ok && (!d.requires_intel || inputs.intel_available) {
                assert!(r.authoritative, "{} should be authoritative", r.rule_id);
            }
        }
        // Deterministic repeat.
        let again = engine.evaluate_all(&inputs);
        assert_eq!(eval, again);
    }
}
