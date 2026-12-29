//! Agent configuration rules backed by allowlisted local adapters:
//! `agent.permission.permissive`, `agent.mcp.remote.unreviewed`,
//! `agent.mcp.local.unreviewed`.
//!
//! Facts are declared configuration metadata only. No environment variables,
//! command arguments, headers, URLs, prompts or raw configs are accepted.

use outpost_core::severity::{Confidence, Severity};
use serde::{Deserialize, Serialize};

use crate::finding::RuleFinding;
use crate::fingerprint::{fingerprint, sanitize_label};
use crate::pack::RuleCategory;

pub const PERMISSION_RULE_ID: &str = "agent.permission.permissive";
pub const PERMISSION_RULE_VERSION: u32 = 1;
pub const REMOTE_MCP_RULE_ID: &str = "agent.mcp.remote.unreviewed";
pub const REMOTE_MCP_RULE_VERSION: u32 = 1;
pub const LOCAL_MCP_RULE_ID: &str = "agent.mcp.local.unreviewed";
pub const LOCAL_MCP_RULE_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclaredPermissionMode {
    Restricted,
    Unrestricted,
    Unknown,
}

impl DeclaredPermissionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeclaredPermissionMode::Restricted => "restricted",
            DeclaredPermissionMode::Unrestricted => "unrestricted",
            DeclaredPermissionMode::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterStatus {
    Supported,
    Partial,
    Unsupported,
}

impl AdapterStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            AdapterStatus::Supported => "supported",
            AdapterStatus::Partial => "partial",
            AdapterStatus::Unsupported => "unsupported",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransport {
    Local,
    Remote,
    Unknown,
}

impl McpTransport {
    pub fn as_str(&self) -> &'static str {
        match self {
            McpTransport::Local => "local",
            McpTransport::Remote => "remote",
            McpTransport::Unknown => "unknown",
        }
    }
}

/// One recognized agent configuration adapter result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentFact {
    /// Allowlisted adapter family (e.g. `codex`, `claude_code`, `opencode`, `cursor`).
    pub family: String,
    /// User-relative sanitized source label (never an absolute path).
    pub source_label: String,
    pub permission_mode: DeclaredPermissionMode,
    pub adapter_status: AdapterStatus,
}

/// One declared MCP server. Transport class only — never command/args/URL/env.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerFact {
    pub server_id: String,
    pub agent_family: String,
    pub source_label: String,
    /// Sanitized server label/name from the client config.
    pub label: String,
    pub transport: McpTransport,
    /// Explicit local review mark from storage (not an authorization).
    pub reviewed: bool,
}

fn sanitize_family(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 32 {
        return None;
    }
    if !lower
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return None;
    }
    Some(lower)
}

/// Evaluate `agent.permission.permissive`.
///
/// Fires only for a *supported* adapter that explicitly declares an
/// unrestricted mode. This is declared configuration, not effective sandbox
/// state.
pub fn evaluate_agent_permissions(facts: &[AgentFact]) -> Vec<RuleFinding> {
    let mut findings = Vec::new();
    for fact in facts {
        if fact.adapter_status != AdapterStatus::Supported
            || fact.permission_mode != DeclaredPermissionMode::Unrestricted
        {
            continue;
        }
        let Some(family) = sanitize_family(&fact.family) else {
            continue;
        };
        let Some(source_label) = sanitize_label(&fact.source_label) else {
            continue;
        };
        findings.push(RuleFinding {
            rule_id: PERMISSION_RULE_ID.to_string(),
            rule_version: PERMISSION_RULE_VERSION,
            fingerprint: fingerprint(
                PERMISSION_RULE_ID,
                PERMISSION_RULE_VERSION,
                &format!("agent.permission|{family}|{source_label}"),
            ),
            category: RuleCategory::Agent,
            severity: Severity::High,
            confidence: Confidence::High,
            title: format!("Agent {family} declares an unrestricted permission mode"),
            summary: format!(
                "The {family} configuration at {source_label} explicitly declares an unrestricted or bypass mode. This is declared configuration only and is not verified effective sandbox state."
            ),
            evidence_refs: vec![
                format!("rule:{PERMISSION_RULE_ID}:family={family}"),
                format!("rule:{PERMISSION_RULE_ID}:source_label={source_label}"),
                format!(
                    "rule:{PERMISSION_RULE_ID}:declared_permission_mode={}",
                    fact.permission_mode.as_str()
                ),
                format!(
                    "rule:{PERMISSION_RULE_ID}:adapter_status={}",
                    fact.adapter_status.as_str()
                ),
                format!("rule:{PERMISSION_RULE_ID}:scope=declared_configuration_only"),
            ],
            guidance_id: "review_agent_permissions".to_string(),
            asset_key: Some(format!("agent|{family}|{source_label}")),
            origin_collector: Some("agent.config".to_string()),
        });
    }
    findings
}

/// Evaluate `agent.mcp.remote.unreviewed` and `agent.mcp.local.unreviewed`.
///
/// Reviewed servers produce no finding (authoritative negative when the
/// adapter coverage is complete). Unknown transports are never guessed.
pub fn evaluate_mcp_servers(facts: &[McpServerFact]) -> Vec<RuleFinding> {
    let mut findings = Vec::new();
    for fact in facts {
        if fact.reviewed || fact.transport == McpTransport::Unknown {
            continue;
        }
        let Some(family) = sanitize_family(&fact.agent_family) else {
            continue;
        };
        let Some(source_label) = sanitize_label(&fact.source_label) else {
            continue;
        };
        let Some(label) = sanitize_label(&fact.label) else {
            continue;
        };
        let (rule_id, rule_version, severity, guidance_id, title, summary) = match fact.transport {
            McpTransport::Remote => (
                REMOTE_MCP_RULE_ID,
                REMOTE_MCP_RULE_VERSION,
                Severity::Low,
                "review_remote_mcp",
                format!("Remote MCP server '{label}' declared by {family} has not been reviewed"),
                format!(
                    "The {family} configuration at {source_label} declares a remote MCP server. Outpost never connects to remote MCP endpoints; review the publisher and intended scope."
                ),
            ),
            McpTransport::Local => (
                LOCAL_MCP_RULE_ID,
                LOCAL_MCP_RULE_VERSION,
                Severity::Info,
                "review_local_mcp",
                format!("Local MCP server '{label}' declared by {family} has not been reviewed"),
                format!(
                    "The {family} configuration at {source_label} declares a local command MCP server. No command arguments are stored; review the publisher or source before enabling."
                ),
            ),
            McpTransport::Unknown => continue,
        };
        findings.push(RuleFinding {
            rule_id: rule_id.to_string(),
            rule_version,
            fingerprint: fingerprint(
                rule_id,
                rule_version,
                &format!(
                    "mcp.{}|{family}|{source_label}|{label}",
                    fact.transport.as_str()
                ),
            ),
            category: RuleCategory::Agent,
            severity,
            confidence: Confidence::High,
            title,
            summary,
            evidence_refs: vec![
                format!("rule:{rule_id}:family={family}"),
                format!("rule:{rule_id}:source_label={source_label}"),
                format!("rule:{rule_id}:server_label={label}"),
                format!("rule:{rule_id}:transport_class={}", fact.transport.as_str()),
                format!("rule:{rule_id}:reviewed=false"),
            ],
            guidance_id: guidance_id.to_string(),
            asset_key: Some(format!("mcp|{family}|{label}")),
            origin_collector: Some("agent.config".to_string()),
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(family: &str, mode: DeclaredPermissionMode, status: AdapterStatus) -> AgentFact {
        AgentFact {
            family: family.into(),
            source_label: format!("agent.{family}.config"),
            permission_mode: mode,
            adapter_status: status,
        }
    }

    fn server(family: &str, label: &str, transport: McpTransport, reviewed: bool) -> McpServerFact {
        McpServerFact {
            server_id: "00000000-0000-4000-8000-000000000123".into(),
            agent_family: family.into(),
            source_label: format!("agent.{family}.config"),
            label: label.into(),
            transport,
            reviewed,
        }
    }

    #[test]
    fn permissive_supported_agent_fires_high() {
        let findings = evaluate_agent_permissions(&[
            agent(
                "codex",
                DeclaredPermissionMode::Unrestricted,
                AdapterStatus::Supported,
            ),
            agent(
                "claude_code",
                DeclaredPermissionMode::Restricted,
                AdapterStatus::Supported,
            ),
            agent(
                "opencode",
                DeclaredPermissionMode::Unknown,
                AdapterStatus::Supported,
            ),
        ]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, PERMISSION_RULE_ID);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].guidance_id, "review_agent_permissions");
        assert!(findings[0].summary.contains("declared configuration only"));
        assert!(
            findings[0]
                .evidence_refs
                .iter()
                .any(|r| r.contains("scope=declared_configuration_only"))
        );
    }

    #[test]
    fn permissive_partial_or_unsupported_adapter_never_fires() {
        let findings = evaluate_agent_permissions(&[
            agent(
                "codex",
                DeclaredPermissionMode::Unrestricted,
                AdapterStatus::Partial,
            ),
            agent(
                "cursor",
                DeclaredPermissionMode::Unrestricted,
                AdapterStatus::Unsupported,
            ),
        ]);
        assert!(findings.is_empty());
    }

    #[test]
    fn remote_and_local_unreviewed_mcp_servers_fire() {
        let findings = evaluate_mcp_servers(&[
            server("claude_code", "remote-tools", McpTransport::Remote, false),
            server("cursor", "local-lint", McpTransport::Local, false),
        ]);
        assert_eq!(findings.len(), 2);
        let remote = findings
            .iter()
            .find(|f| f.rule_id == REMOTE_MCP_RULE_ID)
            .unwrap();
        let local = findings
            .iter()
            .find(|f| f.rule_id == LOCAL_MCP_RULE_ID)
            .unwrap();
        assert_eq!(remote.severity, Severity::Low);
        assert_eq!(remote.guidance_id, "review_remote_mcp");
        assert_eq!(local.severity, Severity::Info);
        assert_eq!(local.guidance_id, "review_local_mcp");
        assert!(local.summary.contains("No command arguments are stored"));
        assert_eq!(
            findings,
            evaluate_mcp_servers(&[
                server("claude_code", "remote-tools", McpTransport::Remote, false),
                server("cursor", "local-lint", McpTransport::Local, false),
            ])
        );
    }

    #[test]
    fn reviewed_or_unknown_transport_servers_do_not_fire() {
        let findings = evaluate_mcp_servers(&[
            server("codex", "reviewed-remote", McpTransport::Remote, true),
            server("codex", "reviewed-local", McpTransport::Local, true),
            server("codex", "mystery", McpTransport::Unknown, false),
        ]);
        assert!(findings.is_empty());
    }

    #[test]
    fn malformed_labels_and_canaries_are_rejected() {
        let mut bad = server(
            "codex",
            "CANARY_SECRET_VALUE_123",
            McpTransport::Remote,
            false,
        );
        bad.label = "has space CANARY_SECRET_VALUE_123".into();
        let findings = evaluate_mcp_servers(&[bad]);
        assert!(findings.is_empty());

        let mut abs = agent(
            "codex",
            DeclaredPermissionMode::Unrestricted,
            AdapterStatus::Supported,
        );
        abs.source_label = "/Users/dev/.codex/config.toml".into();
        assert!(evaluate_agent_permissions(&[abs]).is_empty());

        let findings = evaluate_agent_permissions(&[agent(
            "codex",
            DeclaredPermissionMode::Unrestricted,
            AdapterStatus::Supported,
        )]);
        let serialized = serde_json::to_string(&findings).unwrap();
        assert!(!serialized.contains("CANARY"));
        assert!(!serialized.contains("/Users/"));
    }

    #[test]
    fn review_changes_lifecycle_state_but_not_fingerprint() {
        let unreviewed =
            evaluate_mcp_servers(&[server("codex", "tools", McpTransport::Remote, false)]);
        let reviewed =
            evaluate_mcp_servers(&[server("codex", "tools", McpTransport::Remote, true)]);
        assert_eq!(unreviewed.len(), 1);
        assert!(reviewed.is_empty());
        // Fingerprint uses transport/family/label, independent of review state.
        let expected = fingerprint(
            REMOTE_MCP_RULE_ID,
            REMOTE_MCP_RULE_VERSION,
            "mcp.remote|codex|agent.codex.config|tools",
        );
        assert_eq!(unreviewed[0].fingerprint, expected);
    }
}
