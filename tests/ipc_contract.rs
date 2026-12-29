//! Shared protocol v1 contract fixtures.
//!
//! Seeds a deterministic synthetic database (no real collectors, no network,
//! no user files) and serves it through the real `DaemonServer` IPC path. The
//! resulting `result` payloads are committed under `tests/fixtures/ipc/` and
//! decoded by both the Rust surface checks here and the Swift `OutpostKit`
//! contract tests.
//!
//! Regenerate fixtures intentionally:
//!   OUTPOST_UPDATE_IPC_FIXTURES=1 cargo test --test ipc_contract

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use outpost_core::{
    ActivityKind, Asset, AssetKind, CollectorCoverage, Confidence, CoverageStatus, Scan, ScanId,
    ScanState, ScanTrigger, Severity,
    ids::{AssetId, FindingId},
};
use outpost_daemon::{DaemonServer, ScanPipeline};
use outpost_ipc::{
    framing::{read_frame, write_frame},
    protocol::{PROTOCOL_VERSION, ProtocolError, Request, Response},
};
use outpost_storage::{
    AgentRecord, Database, EvaluatedRule, McpServerRecord, ObservedFinding, ScanCommit,
    types::{SETTING_ONBOARDING_COMPLETED, SETTING_PAUSED},
};
use serde_json::{Value, json};
use tempfile::TempDir;

fn fixed(ts: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(ts)
        .expect("valid fixture timestamp")
        .with_timezone(&Utc)
}

fn parse_scan_id(s: &str) -> ScanId {
    serde_json::from_value(json!(s)).expect("valid fixture scan id")
}

fn parse_asset_id(s: &str) -> AssetId {
    serde_json::from_value(json!(s)).expect("valid fixture asset id")
}

struct SeededDaemon {
    runtime: tokio::runtime::Runtime,
    socket: PathBuf,
    scan_id: ScanId,
    _dir: TempDir,
}

impl SeededDaemon {
    fn start() -> Self {
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Database::open(Some(dir.path())).expect("temp database");
        let scan_id = parse_scan_id("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");

        let scan_start = fixed("2026-12-22T18:00:00+00:00");
        let scan_end = fixed("2026-12-22T18:00:02+00:00");
        let first_seen = fixed("2026-12-01T09:00:00+00:00");

        let posture_asset = parse_asset_id("11111111-1111-4111-8111-111111111111");
        let codex_asset = parse_asset_id("22222222-2222-4222-8222-222222222222");
        let claude_asset = parse_asset_id("33333333-3333-4333-8333-333333333333");
        let requests_asset = parse_asset_id("44444444-4444-4444-8444-444444444444");
        let node_asset = parse_asset_id("55555555-5555-4555-8555-555555555555");
        let git_asset = parse_asset_id("66666666-6666-4666-8666-666666666666");
        let extension_asset = parse_asset_id("77777777-7777-4777-8777-777777777777");

        let coverage = vec![
            coverage(
                "sys.posture",
                CoverageStatus::Complete,
                "FileVault, Gatekeeper and system posture",
                None,
                scan_end,
            ),
            coverage(
                "dev.homebrew",
                CoverageStatus::Complete,
                "Homebrew formulae and casks",
                None,
                scan_end,
            ),
            coverage(
                "dev.node",
                CoverageStatus::Complete,
                "Node runtimes and global packages",
                None,
                scan_end,
            ),
            coverage(
                "dev.python",
                CoverageStatus::Partial,
                "Python runtimes and environments",
                Some("unreadable_directory"),
                scan_end,
            ),
            coverage(
                "dev.rust",
                CoverageStatus::Complete,
                "Rust toolchains",
                None,
                scan_end,
            ),
            coverage(
                "dev.editors",
                CoverageStatus::Complete,
                "Editor extensions",
                None,
                scan_end,
            ),
            coverage(
                "agent.config",
                CoverageStatus::Denied,
                "Declared agent configuration and MCP servers",
                Some("permission_denied"),
                scan_end,
            ),
            coverage(
                "cred.metadata",
                CoverageStatus::Skipped,
                "Credential file metadata",
                Some("no_approved_project_roots"),
                scan_end,
            ),
            coverage(
                "sys.apps",
                CoverageStatus::Unsupported,
                "Installed applications via osquery",
                Some("osquery_unavailable"),
                scan_end,
            ),
            coverage(
                "sys.listeners",
                CoverageStatus::Unsupported,
                "Non-loopback listeners via osquery",
                Some("osquery_unavailable"),
                scan_end,
            ),
            coverage(
                "sys.persistence",
                CoverageStatus::Complete,
                "User launch item changes",
                None,
                scan_end,
            ),
        ];

        let assets = vec![
            Asset {
                id: posture_asset,
                kind: AssetKind::System,
                ecosystem: None,
                canonical_name: "system.posture".into(),
                version: None,
                source: "sys.posture".into(),
                location_label: "system.posture".into(),
                first_seen,
                last_seen: scan_end,
                confidence: Confidence::High,
            },
            Asset {
                id: codex_asset,
                kind: AssetKind::Agent,
                ecosystem: None,
                canonical_name: "codex".into(),
                version: None,
                source: "agent.config".into(),
                location_label: "codex.config".into(),
                first_seen,
                last_seen: scan_end,
                confidence: Confidence::High,
            },
            Asset {
                id: claude_asset,
                kind: AssetKind::Agent,
                ecosystem: None,
                canonical_name: "claude_code".into(),
                version: None,
                source: "agent.config".into(),
                location_label: "claude.user".into(),
                first_seen,
                last_seen: scan_end,
                confidence: Confidence::Medium,
            },
            Asset {
                id: requests_asset,
                kind: AssetKind::Package,
                ecosystem: Some("pypi".into()),
                canonical_name: "requests".into(),
                version: Some("2.31.0".into()),
                source: "pip.global".into(),
                location_label: "python.site_packages".into(),
                first_seen,
                last_seen: scan_end,
                confidence: Confidence::Medium,
            },
            Asset {
                id: node_asset,
                kind: AssetKind::Runtime,
                ecosystem: Some("node".into()),
                canonical_name: "node".into(),
                version: Some("20.11.1".into()),
                source: "nvm".into(),
                location_label: "node.nvm".into(),
                first_seen,
                last_seen: scan_end,
                confidence: Confidence::High,
            },
            Asset {
                id: git_asset,
                kind: AssetKind::Tool,
                ecosystem: Some("homebrew".into()),
                canonical_name: "git".into(),
                version: None,
                source: "homebrew".into(),
                location_label: "homebrew.cellar".into(),
                first_seen,
                last_seen: scan_end,
                confidence: Confidence::Medium,
            },
            Asset {
                id: extension_asset,
                kind: AssetKind::Extension,
                ecosystem: None,
                canonical_name: "ms-python.python".into(),
                version: Some("2026.4.0".into()),
                source: "vs_code".into(),
                location_label: "editors.vscode_extensions".into(),
                first_seen,
                last_seen: scan_end,
                confidence: Confidence::High,
            },
        ];

        let observed_findings = vec![
            ObservedFinding {
                fingerprint: "rule:system.filevault.disabled:filevault=disabled".into(),
                rule_id: "system.filevault.disabled".into(),
                rule_version: 1,
                asset_id: Some(posture_asset),
                severity: Severity::High,
                confidence: Confidence::High,
                coverage_status: CoverageStatus::Complete,
                title: "FileVault disk encryption is not enabled".into(),
                summary: "FileVault is reported disabled for the current macOS installation. Disk encryption protects local data at rest.".into(),
                evidence_refs: vec![
                    "collector=sys.posture".into(),
                    "filevault_state=disabled".into(),
                    "rule=system.filevault.disabled@1".into(),
                ],
                guidance_id: Some("enable_filevault".into()),
            },
            ObservedFinding {
                fingerprint: "rule:agent.permission.permissive:family=codex".into(),
                rule_id: "agent.permission.permissive".into(),
                rule_version: 1,
                asset_id: Some(codex_asset),
                severity: Severity::Medium,
                confidence: Confidence::Medium,
                coverage_status: CoverageStatus::Denied,
                title: "Agent declares an unrestricted permission mode".into(),
                summary: "A Codex configuration declares a permissive approval mode. Outpost reports declared configuration only, not effective sandbox state.".into(),
                evidence_refs: vec![
                    "collector=agent.config".into(),
                    "declared_permission_mode=unrestricted".into(),
                    "family=codex".into(),
                    "source_label=codex.config".into(),
                ],
                guidance_id: Some("review_agent_permissions".into()),
            },
            ObservedFinding {
                fingerprint: "rule:agent.mcp.remote.unreviewed:family=claude_code".into(),
                rule_id: "agent.mcp.remote.unreviewed".into(),
                rule_version: 1,
                asset_id: Some(claude_asset),
                severity: Severity::Unknown,
                confidence: Confidence::Unknown,
                coverage_status: CoverageStatus::Denied,
                title: "Declared remote MCP server is unreviewed".into(),
                summary: "An agent configuration declares a remote MCP server that has not been marked reviewed. Coverage for this agent source was denied; prior finding evidence is preserved.".into(),
                evidence_refs: vec![
                    "collector=agent.config".into(),
                    "family=claude_code".into(),
                    "reason_code=permission_denied".into(),
                    "source_label=claude.user".into(),
                ],
                guidance_id: Some("review_remote_mcp".into()),
            },
            ObservedFinding {
                fingerprint: "rule:toolchain.advisory.affected:pypi=requests@2.31.0".into(),
                rule_id: "toolchain.advisory.affected".into(),
                rule_version: 1,
                asset_id: Some(requests_asset),
                severity: Severity::Low,
                confidence: Confidence::Medium,
                coverage_status: CoverageStatus::Complete,
                title: "Installed package version matches a cached advisory".into(),
                summary: "An installed Python package version matches a locally cached advisory record. Advisory data may be stale.".into(),
                evidence_refs: vec![
                    "advisory:osv:OSV-2026-FIXTURE-1".into(),
                    "canonical_name=requests".into(),
                    "ecosystem=pypi".into(),
                    "version=2.31.0".into(),
                ],
                guidance_id: Some("update_affected_package".into()),
            },
        ];

        let evaluated_rules = vec![
            EvaluatedRule {
                rule_id: "system.filevault.disabled".into(),
                rule_version: 1,
                authoritative: false,
            },
            EvaluatedRule {
                rule_id: "agent.permission.permissive".into(),
                rule_version: 1,
                authoritative: false,
            },
            EvaluatedRule {
                rule_id: "agent.mcp.remote.unreviewed".into(),
                rule_version: 1,
                authoritative: false,
            },
            EvaluatedRule {
                rule_id: "toolchain.advisory.affected".into(),
                rule_version: 1,
                authoritative: false,
            },
        ];

        let codex_agent_id = "agent-codex-codex_config".to_string();
        let claude_agent_id = "agent-claude_code-claude_user".to_string();
        let agents = vec![
            AgentRecord {
                id: codex_agent_id.clone(),
                family: "codex".into(),
                source_label: "codex.config".into(),
                adapter_status: "supported".into(),
                confidence: Confidence::High,
                permission_mode: "unrestricted".into(),
                first_seen,
                last_seen: scan_end,
            },
            AgentRecord {
                id: claude_agent_id.clone(),
                family: "claude_code".into(),
                source_label: "claude.user".into(),
                adapter_status: "supported".into(),
                confidence: Confidence::Medium,
                permission_mode: "unknown".into(),
                first_seen,
                last_seen: scan_end,
            },
        ];
        let mcp_servers = vec![
            McpServerRecord {
                id: Some("mcp-codex-docs".into()),
                agent_id: codex_agent_id.clone(),
                family: "codex".into(),
                label: "docs-search".into(),
                transport: "local".into(),
            },
            McpServerRecord {
                id: Some("mcp-codex-demo".into()),
                agent_id: codex_agent_id,
                family: "codex".into(),
                label: "demo-remote".into(),
                transport: "remote".into(),
            },
            McpServerRecord {
                id: Some("mcp-claude-remote".into()),
                agent_id: claude_agent_id,
                family: "claude_code".into(),
                label: "catalog-remote".into(),
                transport: "remote".into(),
            },
        ];

        let commit = ScanCommit {
            scan: Scan {
                id: scan_id,
                trigger: ScanTrigger::Manual,
                started_at: scan_start,
                ended_at: Some(scan_end),
                state: ScanState::Completed,
                ruleset_version: "1".into(),
                intel_snapshot: None,
                generation: 0,
                collector_count: 11,
                completed_collectors: 6,
            },
            coverage,
            assets,
            observations: Vec::new(),
            observed_findings,
            evaluated_rules,
            agents,
            mcp_servers,
        };
        db.commit_scan(&commit).expect("seed scan commit");

        db.record_activity(
            ActivityKind::DaemonStarted,
            None,
            "Daemon started",
            fixed("2026-12-22T17:59:00+00:00"),
        )
        .expect("seed activity");
        db.update_setting(
            SETTING_ONBOARDING_COMPLETED,
            json!(true),
            fixed("2026-12-22T17:59:30+00:00"),
        )
        .expect("seed onboarding");
        db.update_setting(
            SETTING_PAUSED,
            json!(false),
            fixed("2026-12-22T17:59:31+00:00"),
        )
        .expect("seed pause state");

        let pipeline = ScanPipeline::new(db);
        let socket = dir.path().join("d.sock");
        {
            let server_pipeline = pipeline.clone();
            let server_socket = socket.clone();
            runtime.block_on(async move {
                let server = DaemonServer::bind(&server_socket)
                    .await
                    .expect("bind fixture daemon");
                tokio::spawn(server.run(server_pipeline));
            });
        }
        wait_for_socket(&socket);

        Self {
            runtime,
            socket,
            scan_id,
            _dir: dir,
        }
    }

    fn call(&self, method: &str, params: Value) -> Response {
        let socket = self.socket.clone();
        self.runtime.block_on(async move {
            let mut stream = tokio::net::UnixStream::connect(&socket)
                .await
                .expect("connect fixture daemon");
            let request = Request {
                protocol_version: PROTOCOL_VERSION,
                request_id: format!("fixture-{method}"),
                method: method.to_string(),
                params,
            };
            write_frame(&mut stream, &request)
                .await
                .expect("write frame");
            read_frame(&mut stream).await.expect("read frame")
        })
    }

    fn result(&self, method: &str, params: Value) -> Value {
        let response = self.call(method, params);
        assert!(response.ok, "{method} failed: {:?}", response.error);
        response.result.expect("result present")
    }
}

fn coverage(
    collector_id: &str,
    status: CoverageStatus,
    scope: &str,
    reason_code: Option<&str>,
    observed_at: DateTime<Utc>,
) -> CollectorCoverage {
    CollectorCoverage {
        collector_id: collector_id.into(),
        status,
        scope: scope.into(),
        reason_code: reason_code.map(str::to_string),
        observed_at,
        duration_ms: 12,
        error: None,
    }
}

fn wait_for_socket(socket: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if std::os::unix::net::UnixStream::connect(socket).is_ok() {
            return;
        }
        assert!(Instant::now() < deadline, "fixture daemon never came up");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ipc")
        .join(name)
}

fn assert_same_shape(live: &Value, fixture: &Value, path: &str) {
    match (live, fixture) {
        (Value::Null, Value::Null)
        | (Value::Bool(_), Value::Bool(_))
        | (Value::Number(_), Value::Number(_))
        | (Value::String(_), Value::String(_)) => {}
        (Value::Array(live_items), Value::Array(fixture_items)) => {
            assert_eq!(
                live_items.len(),
                fixture_items.len(),
                "array length mismatch at {path}: live={live} fixture={fixture}"
            );
            if let (Some(l), Some(f)) = (live_items.first(), fixture_items.first()) {
                assert_same_shape(l, f, &format!("{path}[0]"));
            }
        }
        (Value::Object(live_map), Value::Object(fixture_map)) => {
            let live_keys: Vec<&String> = live_map.keys().collect();
            let fixture_keys: Vec<&String> = fixture_map.keys().collect();
            assert_eq!(
                live_keys, fixture_keys,
                "object key mismatch at {path}: live={live} fixture={fixture}"
            );
            for key in live_keys {
                assert_same_shape(&live_map[key], &fixture_map[key], &format!("{path}.{key}"));
            }
        }
        _ => panic!("shape mismatch at {path}: live={live} fixture={fixture}"),
    }
}

#[test]
fn shared_ipc_fixtures_match_live_daemon_contract() {
    let daemon = SeededDaemon::start();
    let update = std::env::var_os("OUTPOST_UPDATE_IPC_FIXTURES").is_some();

    // Finding ids are generated UUIDs and `opened` is sorted by id, so a
    // fixed index is not deterministic across runs. Select a stable rule.
    let findings = daemon.result("findings.list", json!({ "state": "open", "limit": 100 }));
    let filevault_id = findings["items"]
        .as_array()
        .expect("findings items")
        .iter()
        .find(|item| item["rule_id"] == "system.filevault.disabled")
        .and_then(|item| item["id"].as_str())
        .expect("seeded FileVault finding")
        .to_string();

    let calls: Vec<(&str, &str, Value)> = vec![
        ("status_get.json", "status.get", json!({})),
        (
            "scan_get.json",
            "scan.get",
            json!({ "scan_id": daemon.scan_id.to_string() }),
        ),
        (
            "findings_list.json",
            "findings.list",
            json!({ "state": "open", "limit": 100 }),
        ),
        (
            "findings_get.json",
            "findings.get",
            json!({ "finding_id": filevault_id }),
        ),
        (
            "inventory_list.json",
            "inventory.list",
            json!({ "limit": 100 }),
        ),
        ("agents_list.json", "agents.list", json!({})),
        (
            "activity_list.json",
            "activity.list",
            json!({ "limit": 50 }),
        ),
        ("settings_get.json", "settings.get", json!({})),
        ("intel_status.json", "intel.status", json!({})),
        ("diagnostics_get.json", "diagnostics.get", json!({})),
    ];

    for (file, method, params) in calls {
        let live = daemon.result(method, params);
        let path = fixture_path(file);
        if update {
            std::fs::create_dir_all(path.parent().expect("fixture parent"))
                .expect("mkdir fixtures");
            let mut pretty = serde_json::to_string_pretty(&live).expect("serialize fixture");
            pretty.push('\n');
            std::fs::write(&path, pretty).expect("write fixture");
            continue;
        }
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|err| {
            panic!(
                "missing fixture {} ({err}); run OUTPOST_UPDATE_IPC_FIXTURES=1 cargo test --test ipc_contract",
                path.display()
            )
        });
        let fixture: Value = serde_json::from_str(&raw).expect("valid fixture JSON");
        assert_same_shape(&live, &fixture, method);
    }

    assert!(
        !update,
        "fixtures regenerated; review changes under tests/fixtures/ipc"
    );
}

#[test]
fn protocol_error_envelope_is_explicit_for_missing_finding() {
    let daemon = SeededDaemon::start();
    let response = daemon.call(
        "findings.get",
        json!({ "finding_id": "99999999-9999-4999-8999-999999999999" }),
    );
    assert!(!response.ok);
    assert_eq!(response.error, Some(ProtocolError::NotFound));
    assert!(response.result.is_none());
}
