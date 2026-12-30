//! Scan pipeline: collectors → rules → `Database::commit_scan`.
//!
//! The pipeline is the daemon's single writer path: one scan collects typed
//! facts from all supported collectors, evaluates the reviewed rule pack,
//! and persists everything (scan, coverage, assets, observations, agents,
//! findings with lifecycle reconciliation) in one storage transaction.
//!
//! Lifecycle (R3): `start_scan` registers one active scan and runs the
//! synchronous work on a blocking thread; further starts coalesce onto the
//! active scan instead of queueing unbounded work. `request_cancel` (set
//! when the user pauses background work) aborts the active scan before
//! commit; nothing is persisted for a cancelled scan.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use outpost_collectors::{
    agent_config::{
        AdapterStatus, AgentConfigCollector, AgentFamily, McpTransport, PermissionMode,
    },
    credential::{CredentialCollector, OwnerClass as CredOwnerClass},
    editors::EditorsCollector,
    homebrew::HomebrewCollector,
    model::{CollectorContext, DiscoveredAsset},
    node::NodeCollector,
    posture::PostureCollector,
    python::PythonCollector,
    rust::RustCollector,
    sys_osquery::{BindClass as ObservedBindClass, OsqueryCollector},
    tools::ToolsCollector,
};
use outpost_core::{
    AdvisorySource, Asset, AssetId, CollectorCoverage, CoverageStatus, Finding, FindingId, ScanId,
    scan::{Scan, ScanState, ScanTrigger},
};
use outpost_intel::{AdvisoryFetcher, IntelConsent, IntelError, LiveFetcher};
use outpost_rules::{
    advisories::{ExtensionAsset, ToolchainAsset},
    credentials::{EnvFileFact, OwnerClass as RuleOwnerClass, SshKeyFact},
    engine::{RuleEngine, RuleInputs},
    finding::RuleFinding,
    system::{
        BindClass as RuleBindClass, ListenerFact, PersistenceChange as RulePersistenceChange,
        PersistenceFact,
    },
    version::{MatchOutcome, advisory_matches_asset, normalize_ecosystem, normalize_package_name},
};
use outpost_storage::{
    AgentRecord, EvaluatedRule as StorageEvaluatedRule, FindingFilter, FindingHistoryEntry,
    FindingPage, IntelStatus, InventoryPage, McpServerRecord, ObservationRecord, ObservedFinding,
    ScanCommit, ScanDetail, SettingsMap,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::Error;

/// Collectors executed by every scan (R3 native collectors + R4 osquery).
/// The osquery-backed collectors report `unsupported` coverage (never
/// silently omitted) when no verified binary is locatable.
pub const ACTIVE_COLLECTORS: [&str; 12] = [
    "sys.posture",
    "dev.homebrew",
    "dev.node",
    "dev.python",
    "dev.rust",
    "dev.editors",
    "dev.tools",
    "agent.config",
    "cred.metadata",
    "sys.apps",
    "sys.listeners",
    "sys.persistence",
];

/// osquery-backed collectors currently unavailable because no verified
/// binary could be located. Empty in packaged builds (binary bundled).
pub fn unsupported_collectors() -> Vec<&'static str> {
    if outpost_collectors::sys_osquery::locate_binary().is_none() {
        vec!["sys.apps", "sys.listeners", "sys.persistence"]
    } else {
        Vec::new()
    }
}

/// Advisory sources refreshed by scheduled intel updates.
const INTEL_SOURCES: [AdvisorySource; 3] = [
    AdvisorySource::Osv,
    AdvisorySource::GitHubAdvisory,
    AdvisorySource::CisaKev,
];

/// How long a fetched intel source stays fresh before a scheduled refresh
/// is due (TTL target 24h; storage marks sources stale after 72h).
const INTEL_REFRESH_AFTER_SECS: i64 = 24 * 60 * 60;

#[derive(Clone, Debug)]
struct ActiveScan {
    finished: u32,
    scan_id: ScanId,
    trigger: ScanTrigger,
    started_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
struct ScanOutcome {
    scan_id: ScanId,
    state: &'static str,
    generation: u64,
}

struct Inner {
    storage: Arc<outpost_storage::Database>,
    rules: RuleEngine,
    fetcher: Arc<dyn AdvisoryFetcher + Send + Sync>,
    active: Mutex<Option<ActiveScan>>,
    outcome: Mutex<Option<ScanOutcome>>,
    cancel: AtomicBool,
    intel_active: AtomicBool,
}

/// The scan pipeline. Cheap to clone; all state is behind `Arc`.
#[derive(Clone)]
pub struct ScanPipeline {
    inner: Arc<Inner>,
}

/// Result of a synchronously completed scan.
#[derive(Clone, Debug)]
pub struct ScanResult {
    pub scan_id: ScanId,
    pub state: ScanState,
    pub generation: u64,
    pub coverage: Vec<CollectorCoverage>,
    pub opened_count: usize,
    pub resolved_count: usize,
    pub updated_count: usize,
    pub stale_count: usize,
    pub observed_count: usize,
}

/// Acknowledgement of an async scan start (running or coalesced).
#[derive(Clone, Debug)]
pub struct StartScanData {
    pub scan_id: ScanId,
    pub state: String,
    pub generation: u64,
    pub coalesced: bool,
}

/// Flat scan view shared by `status.get` / `scan.get` responses.
#[derive(Clone, Debug)]
pub struct ScanViewData {
    pub id: ScanId,
    pub state: String,
    pub generation: u64,
    pub trigger: String,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub collector_count: u32,
    pub completed_collectors: u32,
    pub coverage: Vec<CollectorCoverage>,
}

/// Everything `status.get` reports, assembled from storage + live state.
#[derive(Clone, Debug)]
pub struct StatusData {
    pub generation: u64,
    pub scan: Option<ScanViewData>,
    pub counts_active: u64,
    pub counts_open: u64,
    pub counts: serde_json::Value,
    pub intel: IntelStatus,
    pub paused: bool,
    pub background_monitoring: bool,
    pub onboarding_completed: bool,
    pub first_run: bool,
}

/// Outcome of one advisory-source refresh attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefreshOutcome {
    Updated {
        source: AdvisorySource,
        record_count: usize,
        fetched_at: DateTime<Utc>,
        stale_after: Option<DateTime<Utc>>,
    },
    Failed {
        source: AdvisorySource,
        code: String,
    },
}

/// Decision returned by one scheduler tick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TickAction {
    Idle,
    StartScheduledScan,
    RefreshIntel(AdvisorySource),
}

/// Result of a cache-only dependency match (`intel.match_dependency`).
#[derive(Clone, Debug)]
pub struct MatchData {
    pub outcome: String,
    pub advisories: Vec<MatchRef>,
}

#[derive(Clone, Debug)]
pub struct MatchRef {
    pub source: String,
    pub source_id: String,
    pub severity: Option<String>,
    pub ref_url: Option<String>,
}

fn family_str(family: AgentFamily) -> &'static str {
    match family {
        AgentFamily::Codex => "codex",
        AgentFamily::ClaudeCode => "claude_code",
        AgentFamily::OpenCode => "opencode",
        AgentFamily::Cursor => "cursor",
    }
}

fn permission_mode_str(mode: PermissionMode) -> &'static str {
    match mode {
        PermissionMode::Unrestricted => "unrestricted",
        PermissionMode::Restricted => "restricted",
        PermissionMode::Unknown => "unknown",
    }
}

fn adapter_status_str(status: AdapterStatus) -> &'static str {
    match status {
        AdapterStatus::Supported => "supported",
        AdapterStatus::Partial => "partial",
        AdapterStatus::Unsupported => "unsupported",
    }
}

fn transport_str(transport: McpTransport) -> &'static str {
    match transport {
        McpTransport::Local => "local",
        McpTransport::Remote => "remote",
        McpTransport::Unknown => "unknown",
    }
}

/// Stable text identity for an agent config source, bounded well under the
/// storage id limit (family + short hash of the source label).
fn agent_id_for(family: AgentFamily, source_label: &str) -> String {
    let family = family_str(family);
    let digest = Sha256::digest(format!("{family}\u{1f}{source_label}").as_bytes());
    let suffix: String = digest[..6].iter().map(|b| format!("{b:02x}")).collect();
    format!("agent-{family}-{suffix}")
}

/// Deterministic asset identity: canonical identity plus install location,
/// hashed (TECHNICAL_ARCHITECTURE.md: local asset ID derivation). Stable
/// across scans so storage upserts instead of duplicating rows.
fn deterministic_asset_id(asset: &DiscoveredAsset) -> AssetId {
    let kind = match asset.kind {
        outpost_core::AssetKind::Tool => "tool",
        outpost_core::AssetKind::Runtime => "runtime",
        outpost_core::AssetKind::Package => "package",
        outpost_core::AssetKind::Extension => "extension",
        outpost_core::AssetKind::Agent => "agent",
        outpost_core::AssetKind::McpServer => "mcp_server",
        outpost_core::AssetKind::System => "system",
    };
    let identity = [
        kind,
        asset.ecosystem.as_deref().unwrap_or(""),
        &asset.canonical_name,
        &asset.source,
        &asset.location_label,
    ]
    .join("\u{1f}");
    let digest = Sha256::digest(identity.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    AssetId::from(Uuid::from_bytes(bytes))
}

fn setting_bool(settings: &SettingsMap, key: &str) -> bool {
    matches!(settings.get(key), Some(serde_json::Value::Bool(true)))
}

/// True when a scheduled scan is due: never scanned, or the interval has
/// elapsed since the last scan started.
pub fn scheduled_due(
    last_started: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    interval: Duration,
) -> bool {
    match last_started {
        None => true,
        Some(last) => {
            now.signed_duration_since(last)
                >= chrono::Duration::from_std(interval).unwrap_or_default()
        }
    }
}

/// Scheduler gate: background monitoring enabled, not paused, no active
/// scan, and due. Manual scans are never gated by pause.
pub fn should_run_scheduled(
    background_monitoring: bool,
    paused: bool,
    scan_active: bool,
    due: bool,
) -> bool {
    background_monitoring && !paused && !scan_active && due
}

fn intel_error_code(err: &IntelError) -> &'static str {
    match err {
        IntelError::InputTooLarge { .. } => "input_too_large",
        IntelError::DepthExceeded { .. } => "depth_exceeded",
        IntelError::TooManyRecords { .. } => "too_many_records",
        IntelError::LimitExceeded { .. } => "limit_exceeded",
        IntelError::MalformedJson { .. } => "malformed_json",
        IntelError::InvalidShape { .. } => "invalid_shape",
        IntelError::InvalidField { .. } => "invalid_field",
        IntelError::UnsupportedSource(_) => "unsupported_source",
        IntelError::ConsentRequired => "consent_required",
        IntelError::UnsupportedLiveFetch(_) => "unsupported_live_fetch",
        IntelError::NoFixtureData(_) => "no_fixture_data",
        IntelError::Timeout { .. } => "timeout",
        IntelError::ResponseTooLarge { .. } => "response_too_large",
        IntelError::ProviderFailed { .. } => "provider_failed",
        IntelError::ProcessSpawn(_) => "process_spawn",
    }
}

impl ScanPipeline {
    pub fn new(storage: outpost_storage::Database) -> Self {
        Self::with_fetcher(storage, Arc::new(LiveFetcher::new()))
    }

    /// Constructor with an injectable advisory fetcher (tests use fixtures;
    /// production uses the consent-gated live fetcher).
    pub fn with_fetcher(
        storage: outpost_storage::Database,
        fetcher: Arc<dyn AdvisoryFetcher + Send + Sync>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                storage: Arc::new(storage),
                rules: RuleEngine::new(),
                fetcher,
                active: Mutex::new(None),
                outcome: Mutex::new(None),
                cancel: AtomicBool::new(false),
                intel_active: AtomicBool::new(false),
            }),
        }
    }

    pub fn storage(&self) -> &outpost_storage::Database {
        &self.inner.storage
    }

    fn lock_active(&self) -> std::sync::MutexGuard<'_, Option<ActiveScan>> {
        self.inner
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_outcome(&self) -> std::sync::MutexGuard<'_, Option<ScanOutcome>> {
        self.inner
            .outcome
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn is_scan_active(&self) -> bool {
        self.lock_active().is_some()
    }

    pub fn active_scan_id(&self) -> Option<ScanId> {
        self.lock_active().as_ref().map(|a| a.scan_id)
    }

    /// Request cooperative cancellation of the active scan (pause). The
    /// running pipeline aborts before commit and persists nothing.
    pub fn request_cancel(&self) {
        self.inner.cancel.store(true, Ordering::SeqCst);
    }

    fn cancel_requested(&self) -> bool {
        self.inner.cancel.load(Ordering::SeqCst)
    }

    /// Run a complete scan synchronously (used by tests and the async path).
    pub fn run_scan(&self, trigger: ScanTrigger) -> Result<ScanResult, Error> {
        self.run_with_id(ScanId::new(), trigger)
    }

    /// Start a scan on a blocking thread. If a scan is already active the
    /// request coalesces onto it (same scan id, `coalesced = true`) instead
    /// of queueing unbounded work.
    pub fn start_scan(&self, trigger: ScanTrigger) -> StartScanData {
        {
            let active = self.lock_active();
            if let Some(existing) = active.as_ref() {
                return StartScanData {
                    scan_id: existing.scan_id,
                    state: "running".to_string(),
                    generation: self.latest_generation().unwrap_or(0),
                    coalesced: true,
                };
            }
        }
        let scan_id = ScanId::new();
        let started_at = Utc::now();
        {
            let mut active = self.lock_active();
            if let Some(existing) = active.as_ref() {
                return StartScanData {
                    scan_id: existing.scan_id,
                    state: "running".to_string(),
                    generation: self.latest_generation().unwrap_or(0),
                    coalesced: true,
                };
            }
            *active = Some(ActiveScan {
                finished: 0,
                scan_id,
                trigger,
                started_at,
            });
        }
        self.inner.cancel.store(false, Ordering::SeqCst);
        let worker = self.clone();
        tokio::task::spawn_blocking(move || {
            let outcome = match worker.run_with_id(scan_id, trigger) {
                Ok(result) => ScanOutcome {
                    scan_id,
                    state: "completed",
                    generation: result.generation,
                },
                Err(Error::Cancelled) => ScanOutcome {
                    scan_id,
                    state: "cancelled",
                    generation: worker.latest_generation().unwrap_or(0),
                },
                Err(err) => {
                    tracing::error!(%err, %scan_id, "scan failed");
                    ScanOutcome {
                        scan_id,
                        state: "failed",
                        generation: worker.latest_generation().unwrap_or(0),
                    }
                }
            };
            worker.finish_active(scan_id, outcome);
        });
        StartScanData {
            scan_id,
            state: "running".to_string(),
            generation: self.latest_generation().unwrap_or(0),
            coalesced: false,
        }
    }

    fn finish_active(&self, scan_id: ScanId, outcome: ScanOutcome) {
        {
            let mut active = self.lock_active();
            if active.as_ref().is_some_and(|a| a.scan_id == scan_id) {
                *active = None;
            }
        }
        *self.lock_outcome() = Some(outcome);
    }

    /// Recheck one finding: verify it exists, then start a (coalesced) scan.
    /// Resolution happens only through the normal commit reconciliation on
    /// authoritative evidence — never optimistically here.
    pub fn recheck(&self, finding_id: FindingId) -> Result<StartScanData, Error> {
        match self.inner.storage.get_finding(finding_id) {
            Ok(_) => Ok(self.start_scan(ScanTrigger::Recheck)),
            Err(outpost_storage::Error::NotFound(_)) => Err(Error::Storage(
                outpost_storage::Error::NotFound("finding".into()),
            )),
            Err(e) => Err(Error::Storage(e)),
        }
    }

    pub fn latest_generation(&self) -> Result<u64, Error> {
        Ok(self.inner.storage.latest_generation()?)
    }

    fn run_with_id(&self, scan_id: ScanId, trigger: ScanTrigger) -> Result<ScanResult, Error> {
        let started_at = Utc::now();
        let ctx = CollectorContext::default();

        // Record completed attempts separately from successful coverage.
        let progress = |finished| {
            if let Some(active) = self.lock_active().as_mut().filter(|s| s.scan_id == scan_id) {
                active.finished = finished;
            }
        };
        // --- Phase 1: collect ---
        let (posture, posture_cov) = PostureCollector.collect(scan_id);
        progress(1);
        let (homebrew, homebrew_cov) = HomebrewCollector::new().collect(&ctx);
        progress(2);
        let (node, node_cov) = NodeCollector.collect(&ctx);
        progress(3);
        let (python, python_cov) = PythonCollector.collect(&ctx);
        progress(4);
        let (rust, rust_cov) = RustCollector.collect(&ctx);
        progress(5);
        let (editors, editors_cov) = EditorsCollector.collect(&ctx);
        progress(6);
        let (tools, tools_cov) = ToolsCollector::new().collect(&ctx);
        progress(7);
        let (agent_cfg, agent_cfg_cov) = AgentConfigCollector.collect(&ctx);
        progress(8);
        let (cred, cred_cov) = CredentialCollector.collect(&ctx);
        progress(9);
        let (osq, osq_cov) = OsqueryCollector::new().collect(&ctx);
        progress(ACTIVE_COLLECTORS.len() as u32);
        let mut coverage = vec![
            posture_cov,
            homebrew_cov,
            node_cov,
            python_cov,
            rust_cov,
            editors_cov,
            tools_cov,
            agent_cfg_cov,
            cred_cov,
        ];
        coverage.extend(osq_cov);

        // Persistence baseline: previous scan's launch items. When the
        // baseline cannot be loaded, downgrade sys.persistence coverage
        // so classification can never be authoritative (fail closed:
        // partial/unknown, never a false baseline).
        let persistence_previous = self
            .inner
            .storage
            .latest_observations("sys.persistence", "launch_item");
        if persistence_previous.is_err() {
            for c in coverage
                .iter_mut()
                .filter(|c| c.collector_id == "sys.persistence")
            {
                if c.status != CoverageStatus::Unsupported {
                    c.status = CoverageStatus::Partial;
                }
                c.reason_code = Some(match &c.reason_code {
                    Some(existing) => format!("{existing},baseline_unavailable"),
                    None => "baseline_unavailable".to_string(),
                });
            }
        }
        if self.cancel_requested() {
            return Err(Error::Cancelled);
        }

        let mut complete_collectors: BTreeSet<String> = BTreeSet::new();
        for c in &coverage {
            if c.status == CoverageStatus::Complete {
                complete_collectors.insert(c.collector_id.clone());
            }
        }

        // --- Phase 2: load review state + advisory cache ---
        let reviewed_servers = self.reviewed_server_keys()?;
        let (advisories, intel_available, intel_snapshot) = self.load_intel();

        // --- Phase 3: build rule inputs ---
        let mut inputs = RuleInputs {
            posture: Some(posture.clone()),
            complete_collectors: complete_collectors.clone(),
            intel_available,
            advisories,
            ..RuleInputs::default()
        };

        inputs.env_files = cred
            .env_files
            .iter()
            .map(|ef| EnvFileFact {
                location_label: ef.location_label.clone(),
                mode: ef.mode,
                owner_class: match ef.owner_class {
                    CredOwnerClass::SameUser => RuleOwnerClass::SameUser,
                    CredOwnerClass::Other => RuleOwnerClass::Other,
                    CredOwnerClass::Unknown => RuleOwnerClass::Unknown,
                },
            })
            .collect();
        inputs.ssh_keys = cred
            .ssh_keys
            .iter()
            .map(|sk| SshKeyFact {
                location_label: sk.location_label.clone(),
                mode: sk.mode,
                owner_class: match sk.owner_class {
                    CredOwnerClass::SameUser => RuleOwnerClass::SameUser,
                    CredOwnerClass::Other => RuleOwnerClass::Other,
                    CredOwnerClass::Unknown => RuleOwnerClass::Unknown,
                },
            })
            .collect();

        inputs.agents = agent_cfg
            .agents
            .iter()
            .map(|a| outpost_rules::agents::AgentFact {
                family: family_str(a.family).to_string(),
                source_label: a.source_label.clone(),
                permission_mode: match a.permission_mode {
                    PermissionMode::Unrestricted => {
                        outpost_rules::agents::DeclaredPermissionMode::Unrestricted
                    }
                    PermissionMode::Restricted => {
                        outpost_rules::agents::DeclaredPermissionMode::Restricted
                    }
                    PermissionMode::Unknown => {
                        outpost_rules::agents::DeclaredPermissionMode::Unknown
                    }
                },
                adapter_status: match a.status {
                    AdapterStatus::Supported => outpost_rules::agents::AdapterStatus::Supported,
                    AdapterStatus::Partial => outpost_rules::agents::AdapterStatus::Partial,
                    AdapterStatus::Unsupported => outpost_rules::agents::AdapterStatus::Unsupported,
                },
            })
            .collect();

        inputs.mcp_servers = agent_cfg
            .mcp_servers
            .iter()
            .map(|s| {
                let family = family_str(s.family);
                outpost_rules::agents::McpServerFact {
                    server_id: format!("{}:{}", s.source_label, s.label),
                    agent_family: family.to_string(),
                    source_label: s.source_label.clone(),
                    label: s.label.clone(),
                    transport: match s.transport {
                        McpTransport::Local => outpost_rules::agents::McpTransport::Local,
                        McpTransport::Remote => outpost_rules::agents::McpTransport::Remote,
                        McpTransport::Unknown => outpost_rules::agents::McpTransport::Unknown,
                    },
                    reviewed: reviewed_servers.contains(&(family.to_string(), s.label.clone())),
                }
            })
            .collect();

        let mut toolchain_assets: Vec<ToolchainAsset> = Vec::new();
        for (collector_id, discovered) in [
            ("dev.homebrew", &homebrew.assets),
            ("dev.node", &node.assets),
            ("dev.python", &python.assets),
            ("dev.rust", &rust.assets),
        ] {
            toolchain_assets.extend(discovered_to_toolchain(collector_id, discovered));
        }
        inputs.toolchain_assets = toolchain_assets;

        for a in &editors.assets {
            let (publisher, name) = match a.canonical_name.split_once('.') {
                Some((publisher, name)) => (publisher.to_string(), name.to_string()),
                None => (a.canonical_name.clone(), a.canonical_name.clone()),
            };
            inputs.editor_assets.push(ExtensionAsset {
                asset_key: format!(
                    "{}:{}",
                    a.canonical_name,
                    a.version.as_deref().unwrap_or("unknown")
                ),
                origin_collector: "dev.editors".to_string(),
                ecosystem: a.ecosystem.clone().unwrap_or_else(|| "vscode".to_string()),
                publisher,
                name,
                version: a.version.clone(),
                location_label: a.location_label.clone(),
            });
        }

        inputs.listeners = osq
            .listeners
            .iter()
            .map(|l| ListenerFact {
                label: l.label.clone(),
                bind_class: match l.bind_class {
                    ObservedBindClass::Loopback => RuleBindClass::Loopback,
                    ObservedBindClass::NonLoopback => RuleBindClass::NonLoopback,
                    ObservedBindClass::Unknown => RuleBindClass::Unknown,
                },
                port: l.port,
            })
            .collect();

        if let Ok(previous_values) = &persistence_previous {
            let previous: Vec<(String, String)> = previous_values
                .iter()
                .filter_map(|v| {
                    let (label, hash) = v.rsplit_once(";program_hash=")?;
                    Some((label.to_string(), hash.to_string()))
                })
                .collect();
            inputs.persistence = outpost_collectors::sys_osquery::classify_persistence(
                &previous,
                &osq.persistence_items,
            )
            .iter()
            .map(|o| PersistenceFact {
                label: o.label.clone(),
                change: match o.change {
                    outpost_collectors::sys_osquery::PersistenceChange::Baseline => {
                        RulePersistenceChange::Baseline
                    }
                    outpost_collectors::sys_osquery::PersistenceChange::New => {
                        RulePersistenceChange::New
                    }
                    outpost_collectors::sys_osquery::PersistenceChange::Changed => {
                        RulePersistenceChange::Changed
                    }
                    outpost_collectors::sys_osquery::PersistenceChange::Removed => {
                        RulePersistenceChange::Removed
                    }
                    outpost_collectors::sys_osquery::PersistenceChange::Unknown => {
                        RulePersistenceChange::Unknown
                    }
                },
            })
            .collect();
        }

        // --- Phase 4: evaluate ---
        let evaluation = self.inner.rules.evaluate_all(&inputs);
        if self.cancel_requested() {
            return Err(Error::Cancelled);
        }

        // --- Phase 5: build commit ---
        let now = Utc::now();
        let mut assets: Vec<Asset> = Vec::new();
        for discovered in [
            &homebrew.assets,
            &node.assets,
            &python.assets,
            &rust.assets,
            &editors.assets,
            &tools.assets,
            &osq.apps,
        ] {
            for d in discovered.iter() {
                assets.push(Asset {
                    id: deterministic_asset_id(d),
                    kind: d.kind,
                    ecosystem: d.ecosystem.clone(),
                    canonical_name: d.canonical_name.clone(),
                    version: d.version.clone(),
                    source: d.source.clone(),
                    location_label: d.location_label.clone(),
                    first_seen: now,
                    last_seen: now,
                    confidence: d.confidence,
                });
            }
        }

        let mut observations: Vec<ObservationRecord> = Vec::new();
        if let Some(version) = &posture.os_version {
            observations.push(ObservationRecord {
                id: None,
                asset_id: None,
                collector_id: "sys.posture".to_string(),
                field: "os_version".to_string(),
                typed_value: version.clone(),
                observed_at: now,
            });
        }
        if let Some(build) = &posture.os_build {
            observations.push(ObservationRecord {
                id: None,
                asset_id: None,
                collector_id: "sys.posture".to_string(),
                field: "os_build".to_string(),
                typed_value: build.clone(),
                observed_at: now,
            });
        }
        observations.push(ObservationRecord {
            id: None,
            asset_id: None,
            collector_id: "sys.posture".to_string(),
            field: "filevault_state".to_string(),
            typed_value: format!("{:?}", posture.filevault).to_ascii_lowercase(),
            observed_at: now,
        });
        observations.push(ObservationRecord {
            id: None,
            asset_id: None,
            collector_id: "sys.posture".to_string(),
            field: "gatekeeper_state".to_string(),
            typed_value: format!("{:?}", posture.gatekeeper).to_ascii_lowercase(),
            observed_at: now,
        });
        for ef in &cred.env_files {
            observations.push(ObservationRecord {
                id: None,
                asset_id: None,
                collector_id: "cred.metadata".to_string(),
                field: "env_file".to_string(),
                typed_value: format!(
                    "{};mode={:o};owner={:?}",
                    ef.location_label, ef.mode, ef.owner_class
                ),
                observed_at: now,
            });
        }
        for sk in &cred.ssh_keys {
            observations.push(ObservationRecord {
                id: None,
                asset_id: None,
                collector_id: "cred.metadata".to_string(),
                field: "ssh_key".to_string(),
                typed_value: format!(
                    "{};mode={:o};owner={:?}",
                    sk.location_label, sk.mode, sk.owner_class
                ),
                observed_at: now,
            });
        }
        for agent in &agent_cfg.agents {
            observations.push(ObservationRecord {
                id: None,
                asset_id: None,
                collector_id: "agent.config".to_string(),
                field: "declared_permission_mode".to_string(),
                typed_value: permission_mode_str(agent.permission_mode).to_string(),
                observed_at: now,
            });
        }
        for item in &osq.persistence_items {
            observations.push(ObservationRecord {
                id: None,
                asset_id: None,
                collector_id: "sys.persistence".to_string(),
                field: "launch_item".to_string(),
                typed_value: format!("{};program_hash={}", item.label, item.program_hash),
                observed_at: now,
            });
        }
        for listener in &osq.listeners {
            observations.push(ObservationRecord {
                id: None,
                asset_id: None,
                collector_id: "sys.listeners".to_string(),
                field: "listener".to_string(),
                typed_value: format!(
                    "{};port={};bind={}",
                    listener.label,
                    listener.port,
                    listener.bind_class.as_str()
                ),
                observed_at: now,
            });
        }

        let agents: Vec<AgentRecord> = agent_cfg
            .agents
            .iter()
            .map(|a| AgentRecord {
                id: agent_id_for(a.family, &a.source_label),
                family: family_str(a.family).to_string(),
                source_label: a.source_label.clone(),
                adapter_status: adapter_status_str(a.status).to_string(),
                confidence: a.confidence,
                permission_mode: permission_mode_str(a.permission_mode).to_string(),
                first_seen: now,
                last_seen: now,
            })
            .collect();

        let mcp_servers: Vec<McpServerRecord> = agent_cfg
            .mcp_servers
            .iter()
            .map(|s| McpServerRecord {
                id: None,
                agent_id: agent_id_for(s.family, &s.source_label),
                family: family_str(s.family).to_string(),
                label: s.label.clone(),
                transport: transport_str(s.transport).to_string(),
            })
            .collect();

        let observed_findings: Vec<ObservedFinding> = evaluation
            .findings
            .iter()
            .map(|rf| self.rule_finding(rf, &complete_collectors))
            .collect();

        let evaluated_rules: Vec<StorageEvaluatedRule> = evaluation
            .evaluated
            .iter()
            .map(|r| StorageEvaluatedRule {
                rule_id: r.rule_id.clone(),
                rule_version: r.rule_version,
                authoritative: r.authoritative,
            })
            .collect();

        let completed_collectors = coverage
            .iter()
            .filter(|c| c.status == CoverageStatus::Complete)
            .count() as u32;

        let scan = Scan {
            id: scan_id,
            trigger,
            started_at,
            ended_at: Some(now),
            state: ScanState::Completed,
            ruleset_version: "3".to_string(),
            intel_snapshot,
            generation: self.latest_generation().unwrap_or(0) + 1,
            collector_count: coverage.len() as u32,
            completed_collectors,
        };

        let observed_count = observed_findings.len();
        let result = self.inner.storage.commit_scan(&ScanCommit {
            scan,
            coverage: coverage.clone(),
            assets,
            observations,
            observed_findings,
            evaluated_rules,
            agents,
            mcp_servers,
        })?;

        // First completed scan finishes onboarding (best-effort; the scan
        // itself already committed successfully, so never fail here).
        let onboarding_done = matches!(self.inner.storage.get_settings(), Ok(map) if setting_bool(&map, "onboarding_completed"));
        if !onboarding_done
            && let Err(err) = self.inner.storage.update_setting(
                "onboarding_completed",
                serde_json::Value::Bool(true),
                Utc::now(),
            )
        {
            tracing::warn!(%err, "failed to record onboarding completion");
        }

        Ok(ScanResult {
            scan_id,
            state: ScanState::Completed,
            generation: result.generation,
            coverage,
            opened_count: result.opened.len(),
            resolved_count: result.resolved.len(),
            updated_count: result.updated.len(),
            stale_count: result.stale,
            observed_count,
        })
    }

    fn rule_finding(
        &self,
        rf: &RuleFinding,
        complete_collectors: &BTreeSet<String>,
    ) -> ObservedFinding {
        let coverage_status = match self.inner.rules.rule_descriptor(&rf.rule_id) {
            Some(descriptor)
                if descriptor
                    .requires
                    .iter()
                    .all(|c| complete_collectors.contains(*c)) =>
            {
                CoverageStatus::Complete
            }
            Some(_) => CoverageStatus::Partial,
            None => CoverageStatus::Complete,
        };
        ObservedFinding {
            fingerprint: rf.fingerprint.clone(),
            rule_id: rf.rule_id.clone(),
            rule_version: rf.rule_version,
            asset_id: None,
            severity: rf.severity,
            confidence: rf.confidence,
            coverage_status,
            title: rf.title.clone(),
            summary: rf.summary.clone(),
            evidence_refs: rf.evidence_refs.clone(),
            guidance_id: Some(rf.guidance_id.clone()),
        }
    }

    /// `(family, label)` keys of MCP servers the user has reviewed.
    fn reviewed_server_keys(&self) -> Result<BTreeSet<(String, String)>, Error> {
        let mut keys = BTreeSet::new();
        for agent in self.inner.storage.list_agents()? {
            for server in agent.mcp_servers {
                if server.reviewed {
                    keys.insert((server.family, server.label));
                }
            }
        }
        Ok(keys)
    }

    /// Load cached advisories for evaluation. Any storage failure degrades
    /// to "no intel" (advisory rules stay non-authoritative) rather than
    /// failing the whole scan; local rules still run.
    fn load_intel(&self) -> (Vec<outpost_core::Advisory>, bool, Option<String>) {
        let status = match self.inner.storage.intel_status(Utc::now()) {
            Ok(status) => status,
            Err(err) => {
                tracing::warn!(%err, "intel status unavailable; scanning without cache");
                return (Vec::new(), false, None);
            }
        };
        let snapshot = status.last_refresh.map(|t| t.to_rfc3339());
        match self.inner.storage.list_advisories() {
            Ok(advisories) => {
                let available = status.sources.iter().any(|s| s.fetched_at.is_some());
                (advisories, available, snapshot)
            }
            Err(err) => {
                tracing::warn!(%err, "advisory cache unavailable; scanning without cache");
                (Vec::new(), false, snapshot)
            }
        }
    }

    fn stored_scan_view(detail: &ScanDetail) -> ScanViewData {
        let scan = &detail.scan;
        ScanViewData {
            id: scan.id,
            state: match scan.state {
                ScanState::Queued => "queued".to_string(),
                ScanState::Running => "running".to_string(),
                ScanState::Completed => "completed".to_string(),
                ScanState::Partial => "partial".to_string(),
                ScanState::Failed => "failed".to_string(),
                ScanState::Cancelled => "cancelled".to_string(),
            },
            generation: scan.generation,
            trigger: match scan.trigger {
                ScanTrigger::Manual => "manual".to_string(),
                ScanTrigger::Scheduled => "scheduled".to_string(),
                ScanTrigger::Recheck => "recheck".to_string(),
            },
            started_at: scan.started_at,
            ended_at: scan.ended_at,
            collector_count: scan.collector_count,
            completed_collectors: scan.completed_collectors,
            coverage: detail.coverage.clone(),
        }
    }

    fn active_scan_view(&self, active: &ActiveScan) -> ScanViewData {
        ScanViewData {
            id: active.scan_id,
            state: "running".to_string(),
            generation: self.latest_generation().unwrap_or(0),
            trigger: match active.trigger {
                ScanTrigger::Manual => "manual".to_string(),
                ScanTrigger::Scheduled => "scheduled".to_string(),
                ScanTrigger::Recheck => "recheck".to_string(),
            },
            started_at: active.started_at,
            ended_at: None,
            collector_count: ACTIVE_COLLECTORS.len() as u32,
            completed_collectors: active.finished,
            coverage: Vec::new(),
        }
    }

    /// Assemble the `status.get` payload from storage plus live scan state.
    pub fn status_snapshot(&self) -> Result<StatusData, Error> {
        let generation = self.inner.storage.latest_generation()?;
        let latest = self.inner.storage.get_latest_scan()?;
        let scan = {
            let active = self.lock_active();
            match active.as_ref() {
                Some(active) => Some(self.active_scan_view(active)),
                None => latest.as_ref().map(Self::stored_scan_view),
            }
        };
        let counts = self.inner.storage.finding_counts()?;
        if generation != self.inner.storage.latest_generation()? {
            return Err(Error::Daemon(
                "generation changed while reading status".into(),
            ));
        }
        let counts_active = counts["total"].as_u64().unwrap();
        let counts_open = counts["open"].as_u64().unwrap();
        let intel = self.inner.storage.intel_status(Utc::now())?;
        let settings = self.inner.storage.get_settings()?;
        let onboarding_completed = setting_bool(&settings, "onboarding_completed");
        Ok(StatusData {
            generation,
            scan,
            counts_active,
            counts_open,
            counts,
            intel,
            paused: setting_bool(&settings, "paused"),
            background_monitoring: setting_bool(&settings, "background_monitoring"),
            onboarding_completed,
            first_run: generation == 0 && !onboarding_completed,
        })
    }

    /// Resolve one scan by id: active (running), finished outcome without a
    /// stored row (failed/cancelled), or the stored scan + coverage.
    pub fn scan_view(&self, scan_id: ScanId) -> Result<Option<ScanViewData>, Error> {
        {
            let active = self.lock_active();
            if let Some(active) = active.as_ref()
                && active.scan_id == scan_id
            {
                return Ok(Some(self.active_scan_view(active)));
            }
        }
        if let Some(detail) = self.inner.storage.get_scan(scan_id)? {
            return Ok(Some(Self::stored_scan_view(&detail)));
        }
        let outcome = self.lock_outcome().clone();
        match outcome {
            Some(outcome) if outcome.scan_id == scan_id => Ok(Some(ScanViewData {
                id: scan_id,
                state: outcome.state.to_string(),
                generation: outcome.generation,
                trigger: "manual".to_string(),
                started_at: Utc::now(),
                ended_at: Some(Utc::now()),
                collector_count: 0,
                completed_collectors: 0,
                coverage: Vec::new(),
            })),
            _ => Ok(None),
        }
    }

    // --- Repository pass-throughs (validation lives in storage) ---

    pub fn list_findings(&self, filter: &FindingFilter) -> Result<FindingPage, Error> {
        Ok(self.inner.storage.list_findings(filter)?)
    }

    pub fn get_finding(&self, id: FindingId) -> Result<(Finding, Vec<FindingHistoryEntry>), Error> {
        Ok(self.inner.storage.get_finding(id)?)
    }

    pub fn acknowledge_finding(&self, id: FindingId, reason: &str) -> Result<Finding, Error> {
        Ok(self
            .inner
            .storage
            .acknowledge_finding(id, reason, Utc::now())?)
    }

    pub fn suppress_finding(
        &self,
        id: FindingId,
        reason: &str,
        until: DateTime<Utc>,
    ) -> Result<Finding, Error> {
        Ok(self
            .inner
            .storage
            .suppress_finding(id, reason, until, Utc::now())?)
    }

    pub fn list_inventory(
        &self,
        kind: Option<outpost_core::AssetKind>,
        ecosystem: Option<String>,
        cursor: Option<String>,
        limit: Option<u32>,
    ) -> Result<InventoryPage, Error> {
        Ok(self
            .inner
            .storage
            .list_inventory(kind, ecosystem, cursor, limit)?)
    }

    pub fn list_agents(&self) -> Result<Vec<outpost_storage::AgentView>, Error> {
        Ok(self.inner.storage.list_agents()?)
    }

    pub fn list_activity(
        &self,
        kind: Option<outpost_core::ActivityKind>,
        cursor: Option<String>,
        limit: Option<u32>,
    ) -> Result<outpost_storage::ActivityPage, Error> {
        Ok(self.inner.storage.list_activity(kind, cursor, limit)?)
    }

    pub fn review_agent_server(
        &self,
        server_id: &str,
        reviewed: bool,
    ) -> Result<outpost_storage::McpServerView, Error> {
        Ok(self
            .inner
            .storage
            .review_agent_server(server_id, reviewed, Utc::now())?)
    }

    pub fn get_settings(&self) -> Result<SettingsMap, Error> {
        Ok(self.inner.storage.get_settings()?)
    }

    /// Update one allowlisted setting. Pausing requests cancellation of any
    /// active scan; resuming clears the cancel flag for the next start.
    pub fn update_setting(
        &self,
        key: &str,
        value: serde_json::Value,
    ) -> Result<SettingsMap, Error> {
        let map = self.inner.storage.update_setting(key, value, Utc::now())?;
        if key == "paused" {
            if setting_bool(&map, "paused") {
                self.request_cancel();
            } else {
                self.inner.cancel.store(false, Ordering::SeqCst);
            }
        }
        Ok(map)
    }

    pub fn intel_status(&self) -> Result<IntelStatus, Error> {
        Ok(self.inner.storage.intel_status(Utc::now())?)
    }

    /// GitHub returns a page, not an exhaustive source snapshot. An omitted
    /// advisory is never evidence of withdrawal. Explicitly withdrawn rows
    /// are excluded by the rule engine during the next complete evaluation.
    pub fn refresh_intel(
        &self,
        source: AdvisorySource,
        consent: IntelConsent,
    ) -> Result<RefreshOutcome, Error> {
        if self.inner.intel_active.swap(true, Ordering::SeqCst) {
            return Ok(RefreshOutcome::Failed {
                source,
                code: "already_running".to_string(),
            });
        }
        let result = self.refresh_intel_inner(source, consent);
        self.inner.intel_active.store(false, Ordering::SeqCst);
        result
    }

    fn refresh_intel_inner(
        &self,
        source: AdvisorySource,
        consent: IntelConsent,
    ) -> Result<RefreshOutcome, Error> {
        let now = Utc::now();
        match self.inner.fetcher.fetch(source, &consent, now) {
            Ok(feed) => {
                let storage = &self.inner.storage;
                let write = if feed.source != source {
                    Err(outpost_storage::Error::Validation("source mismatch".into()))
                } else if source == AdvisorySource::GitHubAdvisory {
                    storage.merge_github_page(
                        &feed.advisories,
                        feed.fetched_at,
                        now,
                        outpost_intel::MAX_RECORDS,
                    )
                } else {
                    storage.replace_source_advisories(
                        source,
                        &feed.advisories,
                        feed.fetched_at,
                        now,
                    )
                };
                let status = match write {
                    Ok(status) => status,
                    Err(outpost_storage::Error::Validation(_)) => {
                        let code = "unsafe_refresh";
                        storage.record_intel_failure(source, code, now)?;
                        return Ok(RefreshOutcome::Failed {
                            source,
                            code: code.into(),
                        });
                    }
                    Err(err) => return Err(err.into()),
                };
                Ok(RefreshOutcome::Updated {
                    source,
                    record_count: status.record_count as usize,
                    fetched_at: feed.fetched_at,
                    stale_after: status.stale_after,
                })
            }
            Err(err) => {
                let code = intel_error_code(&err);
                self.inner.storage.record_intel_failure(source, code, now)?;
                Ok(RefreshOutcome::Failed {
                    source,
                    code: code.to_string(),
                })
            }
        }
    }

    /// Cache-only exact dependency match. Returns `unknown` when no cache
    /// data covers the identity or the version cannot be interpreted —
    /// never a network lookup, never a manufactured clean result.
    pub fn match_dependency(
        &self,
        ecosystem: &str,
        name: &str,
        version: &str,
    ) -> Result<MatchData, Error> {
        let unknown = || MatchData {
            outcome: "unknown".to_string(),
            advisories: Vec::new(),
        };
        let Some(eco) = normalize_ecosystem(ecosystem) else {
            return Ok(unknown());
        };
        let Some(canonical) = normalize_package_name(eco, name) else {
            return Ok(unknown());
        };
        let advisories = self.inner.storage.advisories_for(eco, &canonical)?;
        let mut affected: Vec<MatchRef> = Vec::new();
        let mut indeterminate = false;
        for advisory in &advisories {
            match advisory_matches_asset(advisory, eco, &canonical, Some(version)) {
                MatchOutcome::Match => affected.push(MatchRef {
                    source: advisory.source.as_str().to_string(),
                    source_id: advisory.source_id.clone(),
                    severity: advisory.severity.clone(),
                    ref_url: advisory.ref_url.clone(),
                }),
                MatchOutcome::Indeterminate => indeterminate = true,
                MatchOutcome::NoMatch => {}
            }
        }
        let outcome = if !affected.is_empty() {
            "affected".to_string()
        } else if indeterminate || advisories.is_empty() {
            "unknown".to_string()
        } else {
            "no_match".to_string()
        };
        Ok(MatchData {
            outcome,
            advisories: affected,
        })
    }

    /// One scheduler decision. Reads settings + latest scan; performs no
    /// scan/refresh itself (the caller executes the action).
    pub fn scheduled_tick(
        &self,
        now: DateTime<Utc>,
        interval: Duration,
    ) -> Result<TickAction, Error> {
        let settings = self.inner.storage.get_settings()?;
        let last_started = self
            .inner
            .storage
            .get_latest_scan()?
            .map(|detail| detail.scan.started_at);
        if should_run_scheduled(
            setting_bool(&settings, "background_monitoring"),
            setting_bool(&settings, "paused"),
            self.is_scan_active(),
            scheduled_due(last_started, now, interval),
        ) {
            return Ok(TickAction::StartScheduledScan);
        }
        if setting_bool(&settings, "advisory_updates")
            && !self.inner.intel_active.load(Ordering::SeqCst)
        {
            let status = self.inner.storage.intel_status(now)?;
            for source in INTEL_SOURCES {
                let due = match status.sources.iter().find(|s| s.source == source.as_str()) {
                    None => true,
                    Some(s) => match s.fetched_at {
                        None => true,
                        Some(fetched) => {
                            now.signed_duration_since(fetched).num_seconds()
                                >= INTEL_REFRESH_AFTER_SECS
                        }
                    },
                };
                if due {
                    return Ok(TickAction::RefreshIntel(source));
                }
            }
        }
        Ok(TickAction::Idle)
    }

    /// Non-secret daemon diagnostics for `diagnostics.get` / doctor.
    pub fn diagnostics(&self) -> Result<serde_json::Value, Error> {
        let diag = self.inner.storage.diagnostics()?;
        let latest = self.inner.storage.get_latest_scan()?;
        let intel_mode = self
            .intel_status()
            .map(|status| status.mode)
            .unwrap_or_else(|_| "unknown".to_string());
        Ok(serde_json::json!({
            "daemon": "running",
            "schema_version": diag.schema_version,
            "last_scan": latest.as_ref().map(|d| d.scan.id.to_string()),
            "last_generation": diag.latest_generation,
            "generation": diag.latest_generation,
            "scans_count": diag.scans_count,
            "findings_count": diag.findings_count,
            "assets_count": diag.assets_count,
            "advisories_count": diag.advisories_count,
            "quick_check_ok": diag.quick_check_ok,
            "intel_mode": intel_mode,
            "collectors": ACTIVE_COLLECTORS,
            "unsupported_collectors": unsupported_collectors()
                .iter()
                .map(|id| serde_json::json!({
                    "id": id,
                    "status": "unsupported",
                    "reason": "osquery_unavailable"
                }))
                .collect::<Vec<_>>(),
            "rules": self.inner.rules.rule_ids(),
            "service_mode": if std::env::var_os("OUTPOST_SESSION_CHILD").is_some() { "session_only" } else { outpost_platform_macos::service_mode(
                outpost_platform_macos::bundled_app(),
                outpost_platform_macos::background_status(),
            ) },
            "background_status": outpost_platform_macos::background_status().as_str(),
            "bundled_app": outpost_platform_macos::bundled_app(),
            "paused": setting_bool(&self.inner.storage.get_settings()?, "paused"),
            "scan_active": self.is_scan_active(),
        }))
    }
}

/// Convert discovered assets to rule-engine toolchain inputs.
fn discovered_to_toolchain(
    origin_collector: &str,
    assets: &[DiscoveredAsset],
) -> Vec<ToolchainAsset> {
    assets
        .iter()
        .map(|a| ToolchainAsset {
            asset_key: format!(
                "{}:{}",
                a.canonical_name,
                a.version.as_deref().unwrap_or("unknown")
            ),
            origin_collector: origin_collector.to_string(),
            ecosystem: a.ecosystem.clone().unwrap_or_else(|| "unknown".to_string()),
            canonical_name: a.canonical_name.clone(),
            version: a.version.clone(),
            location_label: a.location_label.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;
    use outpost_core::Confidence;

    fn test_pipeline() -> (tempfile::TempDir, ScanPipeline) {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = outpost_storage::Database::open(Some(dir.path())).expect("temp db");
        (dir, ScanPipeline::new(db))
    }

    #[test]
    fn scheduled_due_never_scanned_and_interval_elapsed() {
        let now = Utc::now();
        let interval = Duration::from_secs(3600);
        assert!(scheduled_due(None, now, interval));
        assert!(scheduled_due(
            Some(now - ChronoDuration::hours(2)),
            now,
            interval
        ));
        assert!(!scheduled_due(
            Some(now - ChronoDuration::minutes(30)),
            now,
            interval
        ));
        // Clock skew (last scan in the future) is not due.
        assert!(!scheduled_due(
            Some(now + ChronoDuration::hours(1)),
            now,
            interval
        ));
    }

    #[test]
    fn scheduled_gate_requires_enabled_unpaused_idle_and_due() {
        assert!(should_run_scheduled(true, false, false, true));
        assert!(!should_run_scheduled(false, false, false, true));
        assert!(!should_run_scheduled(true, true, false, true));
        assert!(!should_run_scheduled(true, false, true, true));
        assert!(!should_run_scheduled(true, false, false, false));
    }

    #[test]
    fn scheduled_tick_respects_background_and_pause_settings() {
        let (_dir, pipeline) = test_pipeline();
        let now = Utc::now();
        let interval = Duration::from_secs(60);

        // Background off (default): idle even though due.
        assert_eq!(
            pipeline.scheduled_tick(now, interval).unwrap(),
            TickAction::Idle
        );

        pipeline
            .update_setting("background_monitoring", serde_json::json!(true))
            .unwrap();
        assert_eq!(
            pipeline.scheduled_tick(now, interval).unwrap(),
            TickAction::StartScheduledScan
        );

        pipeline
            .update_setting("paused", serde_json::json!(true))
            .unwrap();
        assert_eq!(
            pipeline.scheduled_tick(now, interval).unwrap(),
            TickAction::Idle
        );

        pipeline
            .update_setting("paused", serde_json::json!(false))
            .unwrap();
        assert_eq!(
            pipeline.scheduled_tick(now, interval).unwrap(),
            TickAction::StartScheduledScan
        );
    }

    #[test]
    fn cancel_before_scan_aborts_without_committing() {
        let (_dir, pipeline) = test_pipeline();
        pipeline.request_cancel();
        let err = pipeline.run_scan(ScanTrigger::Manual).unwrap_err();
        assert!(
            matches!(err, Error::Cancelled),
            "expected Cancelled, got {err:?}"
        );
        assert_eq!(pipeline.latest_generation().unwrap(), 0);
    }

    #[tokio::test]
    async fn start_scan_coalesces_onto_active_scan() {
        let (_dir, pipeline) = test_pipeline();
        let active_id = ScanId::new();
        {
            let mut active = pipeline.lock_active();
            *active = Some(ActiveScan {
                finished: 0,
                scan_id: active_id,
                trigger: ScanTrigger::Manual,
                started_at: Utc::now(),
            });
        }
        let started = pipeline.start_scan(ScanTrigger::Manual);
        assert!(started.coalesced);
        assert_eq!(started.scan_id, active_id);
        assert_eq!(started.state, "running");
        pipeline.finish_active(
            active_id,
            ScanOutcome {
                scan_id: active_id,
                state: "cancelled",
                generation: 0,
            },
        );
        assert!(!pipeline.is_scan_active());
    }

    #[test]
    fn deterministic_asset_identity_is_stable_and_location_sensitive() {
        let base = DiscoveredAsset {
            kind: outpost_core::AssetKind::Tool,
            ecosystem: Some("homebrew".to_string()),
            canonical_name: "ripgrep".to_string(),
            version: Some("14.0.0".to_string()),
            source: "homebrew".to_string(),
            location_label: "homebrew.cellar".to_string(),
            confidence: Confidence::High,
        };
        let mut moved = base.clone();
        moved.location_label = "homebrew.other".to_string();
        let mut renamed = base.clone();
        renamed.canonical_name = "fd".to_string();

        assert_eq!(deterministic_asset_id(&base), deterministic_asset_id(&base));
        assert_ne!(
            deterministic_asset_id(&base),
            deterministic_asset_id(&moved)
        );
        assert_ne!(
            deterministic_asset_id(&base),
            deterministic_asset_id(&renamed)
        );
    }

    #[test]
    fn agent_ids_are_stable_and_bounded() {
        let a = agent_id_for(AgentFamily::ClaudeCode, "claude.settings.json");
        let b = agent_id_for(AgentFamily::ClaudeCode, "claude.settings.json");
        let c = agent_id_for(AgentFamily::Codex, "claude.settings.json");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.len() <= 128, "agent id must fit storage limits: {a}");
        assert!(a.starts_with("agent-claude_code-"), "{a}");
    }

    #[test]
    fn match_dependency_unknown_without_cache() {
        let (_dir, pipeline) = test_pipeline();
        let data = pipeline
            .match_dependency("pypi", "requests", "2.0.0")
            .unwrap();
        assert_eq!(data.outcome, "unknown");
        assert!(data.advisories.is_empty());
        // Unsupported ecosystems are unknown, never an error or a clean pass.
        let data = pipeline.match_dependency("cobol", "x", "1").unwrap();
        assert_eq!(data.outcome, "unknown");
    }
}
