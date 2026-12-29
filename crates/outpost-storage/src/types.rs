//! Public storage DTOs returned by and passed to `Database` repository methods.
//!
//! These types are storage-facing contracts for the daemon. They contain only
//! sanitized metadata already projected by collectors/rules: no raw configs,
//! command arguments, secret values or absolute user paths.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use outpost_core::{
    Activity, AdvisorySource, Asset, AssetId, CollectorCoverage, Confidence, CoverageStatus,
    FindingId, FindingLifecycle, FindingSummary, Scan, ScanId, Severity,
};
use serde::{Deserialize, Serialize};

/// One observation to persist. `id` is generated when `None`; `scan_id` is
/// always taken from the enclosing `ScanCommit::scan`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservationRecord {
    pub id: Option<String>,
    pub asset_id: Option<AssetId>,
    pub collector_id: String,
    pub field: String,
    pub typed_value: String,
    pub observed_at: DateTime<Utc>,
}

/// A positive finding emitted by rule evaluation for this scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedFinding {
    pub fingerprint: String,
    pub rule_id: String,
    pub rule_version: u32,
    pub asset_id: Option<AssetId>,
    pub severity: Severity,
    pub confidence: Confidence,
    pub coverage_status: CoverageStatus,
    pub title: String,
    pub summary: String,
    pub evidence_refs: Vec<String>,
    pub guidance_id: Option<String>,
}

/// Result of evaluating one rule for this scan. `authoritative == true` means
/// the rule evaluated authoritatively negative (its required collectors were
/// complete and its predicate was definitively negative). Only such rules may
/// resolve previously open findings for the same rule id + version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedRule {
    pub rule_id: String,
    pub rule_version: u32,
    pub authoritative: bool,
}

/// Detected agent client metadata. `id` is the stable stored identity; when
/// updating an existing agent `first_seen` is preserved from storage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRecord {
    pub id: String,
    pub family: String,
    pub source_label: String,
    pub adapter_status: String,
    pub confidence: Confidence,
    pub permission_mode: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// Declared MCP server metadata. `id` may be `None`; storage then derives a
/// stable id from `(agent_id, family, label)`. When an explicit id is supplied
/// for an already-known `(agent_id, family, label)`, the stored id is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpServerRecord {
    pub id: Option<String>,
    pub agent_id: String,
    pub family: String,
    pub label: String,
    pub transport: String,
}

/// Everything persisted by a single scan commit. Applied in one IMMEDIATE
/// transaction by [`crate::Database::commit_scan`].
#[derive(Clone, Debug)]
pub struct ScanCommit {
    pub scan: Scan,
    pub coverage: Vec<CollectorCoverage>,
    pub assets: Vec<Asset>,
    pub observations: Vec<ObservationRecord>,
    pub observed_findings: Vec<ObservedFinding>,
    pub evaluated_rules: Vec<EvaluatedRule>,
    pub agents: Vec<AgentRecord>,
    pub mcp_servers: Vec<McpServerRecord>,
}

/// Summary of what a scan commit changed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanCommitResult {
    /// Atomically assigned generation (`MAX(scans.generation) + 1`).
    pub generation: u64,
    /// Findings that entered `open` (new, reopened from resolved, expired
    /// suppression, or reopened after material change while acknowledged).
    pub opened: Vec<FindingId>,
    /// Findings transitioned to `resolved` with `resolved_reason =
    /// authoritative_negative`.
    pub resolved: Vec<FindingId>,
    /// Existing observed findings refreshed without entering `open`.
    pub updated: Vec<FindingId>,
    /// Previously active findings not observed this scan that were left
    /// intact because their rule was not authoritatively negative this scan
    /// (missing evaluation, non-authoritative, or degraded coverage).
    pub stale: usize,
}

/// A scan with its collector coverage rows (ordered by collector id).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanDetail {
    pub scan: Scan,
    pub coverage: Vec<CollectorCoverage>,
}

/// Lifecycle filter for `findings.list`. `state = None` or `All` returns all
/// lifecycles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStateFilter {
    Open,
    Acknowledged,
    Suppressed,
    Resolved,
    All,
}

/// Fixed category filter mapped to allowlisted rule-id prefixes:
/// - `SecretExposure`: `credential.`
/// - `Agent`: `agent.`
/// - `Toolchain`: `toolchain.` or `editor.`
/// - `System`: `system.`
/// - `Advisory`: `toolchain.advisory.` or `editor.extension.advisory`
///   (a subset of `Toolchain`; both filters match advisory findings)
/// - `Other`: any rule id outside the prefixes above.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    SecretExposure,
    Agent,
    Toolchain,
    System,
    Advisory,
    Other,
}

/// Filter/pagination parameters for [`crate::Database::list_findings`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FindingFilter {
    pub severity: Option<Severity>,
    pub state: Option<FindingStateFilter>,
    pub category: Option<FindingCategory>,
    /// Opaque cursor `generation:id`, bound to the latest scan generation.
    pub cursor: Option<String>,
    /// 1..=100; default 50. Out-of-range values are rejected.
    pub limit: Option<u32>,
}

/// One row of `findings.list`: the core `FindingSummary` flattened into the
/// serialized object plus list-view fields (`summary` text, `guidance_id`,
/// `first_seen`, and lifecycle metadata).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingListItem {
    #[serde(flatten)]
    pub finding: FindingSummary,
    pub summary: String,
    pub guidance_id: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub acknowledgement_reason: Option<String>,
    pub suppression_reason: Option<String>,
    pub suppression_until: Option<DateTime<Utc>>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub resolved_reason: Option<String>,
}

/// One page of findings ordered by `id ASC`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingPage {
    pub items: Vec<FindingListItem>,
    pub next_cursor: Option<String>,
}

/// Immutable finding lifecycle/history row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingHistoryEntry {
    pub id: String,
    pub finding_id: FindingId,
    pub scan_id: Option<ScanId>,
    pub lifecycle: FindingLifecycle,
    pub coverage_status: CoverageStatus,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    pub summary: String,
    pub evidence_refs: Vec<String>,
    pub reason: Option<String>,
    pub observed_at: DateTime<Utc>,
}

/// One page of activity events, newest first (`timestamp DESC, id DESC`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityPage {
    pub items: Vec<Activity>,
    pub next_cursor: Option<String>,
}

/// One page of inventory assets ordered by `id ASC`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryPage {
    pub items: Vec<Asset>,
    pub next_cursor: Option<String>,
}

/// A declared MCP server plus local review metadata. Review is local UI
/// acknowledgement state only; it is not authorization or a security verdict.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerView {
    pub id: String,
    pub agent_id: String,
    pub family: String,
    pub label: String,
    pub transport: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub reviewed: bool,
    pub reviewed_at: Option<DateTime<Utc>>,
}

/// Agent metadata with its declared MCP servers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentView {
    #[serde(flatten)]
    pub agent: AgentRecord,
    pub mcp_servers: Vec<McpServerView>,
}

/// Typed settings map, always containing every allowlisted key with its
/// current value (or documented default).
pub type SettingsMap = BTreeMap<String, serde_json::Value>;

/// Cache state for one advisory source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelSourceStatus {
    pub source: String,
    /// `"ok"` for a committed refresh, `"error"` for a failed refresh (cached
    /// advisories are preserved).
    pub status: String,
    pub fetched_at: Option<DateTime<Utc>>,
    pub record_count: u32,
    pub stale_after: Option<DateTime<Utc>>,
    /// True when `fetched_at` is missing or `stale_after` is missing or
    /// `now >= stale_after`.
    pub stale: bool,
    pub last_error: Option<String>,
}

/// Aggregate intel cache state. `mode` is `"offline"` when no source has ever
/// been fetched, `"stale"` when any tracked source is stale, and `"cached"`
/// otherwise. The daemon never contacts the network implicitly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelStatus {
    pub mode: String,
    pub last_refresh: Option<DateTime<Utc>>,
    pub sources: Vec<IntelSourceStatus>,
}

/// Non-secret storage diagnostics for doctor/diagnostics views.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostics {
    pub schema_version: u64,
    pub latest_generation: u64,
    pub scans_count: u64,
    pub findings_count: u64,
    pub assets_count: u64,
    pub advisories_count: u64,
    pub quick_check_ok: bool,
}

/// Allowed setting keys (stable wire names).
pub const SETTING_BACKGROUND_MONITORING: &str = "background_monitoring";
pub const SETTING_PAUSED: &str = "paused";
pub const SETTING_NOTIFICATIONS: &str = "notifications";
pub const SETTING_ADVISORY_UPDATES: &str = "advisory_updates";
pub const SETTING_PACKAGE_LOOKUP_CONSENT: &str = "package_lookup_consent";
pub const SETTING_DATA_RETENTION_DAYS: &str = "data_retention_days";
pub const SETTING_ONBOARDING_COMPLETED: &str = "onboarding_completed";

/// Suppression reasons accepted by [`crate::Database::suppress_finding`].
pub const SUPPRESSION_REASONS: &[&str] = &[
    "accepted_risk",
    "not_applicable",
    "temporary_mitigation",
    "compensating_control",
];

/// Resolved advisory source re-export helper for callers matching evidence
/// refs (`advisory:<source>:<source_id>`).
pub fn advisory_evidence_ref(source: AdvisorySource, source_id: &str) -> String {
    format!("advisory:{}:{}", source.as_str(), source_id)
}

/// Source of a finding resolution: authoritative negative rule evaluation.
pub const RESOLVED_REASON_AUTHORITATIVE_NEGATIVE: &str = "authoritative_negative";
/// Source of a finding resolution: upstream advisory withdrawal.
pub const RESOLVED_REASON_SOURCE_WITHDRAWN: &str = "source_withdrawn";
/// History reason for lifecycle creation.
pub const HISTORY_REASON_OPENED: &str = "opened";
/// History reason for a positive finding reappearing after resolution.
pub const HISTORY_REASON_REOPENED: &str = "reopened";
/// History reason for reopening an acknowledged finding on material change.
pub const HISTORY_REASON_MATERIAL_CHANGE: &str = "material_change";
/// History reason for an expired suppression reopening a still-positive finding.
pub const HISTORY_REASON_SUPPRESSION_EXPIRED: &str = "suppression_expired";
/// History reason for archiving a duplicate fingerprint during v1 -> v2 migration.
pub const HISTORY_REASON_MIGRATION_DUPLICATE: &str = "migration_duplicate";
/// History reason for an acknowledgement action.
pub const HISTORY_REASON_ACKNOWLEDGED: &str = "acknowledged";
/// History reason for a suppression action.
pub const HISTORY_REASON_SUPPRESSED: &str = "suppressed";
