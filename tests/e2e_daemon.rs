//! End-to-end tests against a live in-process daemon.
//!
//! Each test spawns its own daemon server on an isolated temporary socket
//! and database (no shared `~/Library/Application Support/Outpost` state,
//! no manually started daemon, no network: intel uses fixture feeds).
//! Scans run against the test machine's real user-level metadata
//! collectors, so assertions check cross-client consistency (generation,
//! IDs, counts) rather than specific machine findings.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use outpost_core::AdvisorySource;
use outpost_daemon::{DaemonServer, ScanPipeline};
use outpost_intel::FixtureFetcher;
use outpost_ipc::{
    framing::{read_frame, write_frame},
    protocol::{PROTOCOL_VERSION, ProtocolError, Request, Response},
};
use outpost_storage::Database;
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};

const OSV_FIXTURE: &[u8] =
    include_bytes!("../crates/outpost-intel/tests/fixtures/osv_response.json");

struct TestDaemon {
    runtime: tokio::runtime::Runtime,
    socket: PathBuf,
    pipeline: ScanPipeline,
    _dir: TempDir,
}

impl TestDaemon {
    fn start() -> Self {
        Self::start_with_fetcher(Arc::new(FixtureFetcher::new()))
    }

    fn start_with_fetcher(fetcher: Arc<dyn outpost_intel::AdvisoryFetcher + Send + Sync>) -> Self {
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let dir = tempdir().expect("tempdir");
        let socket = dir.path().join("d.sock");
        let db = Database::open(Some(dir.path())).expect("temp database");
        let pipeline = ScanPipeline::with_fetcher(db, fetcher);
        let server_pipeline = pipeline.clone();
        let server_socket = socket.clone();
        runtime.block_on(async move {
            let server = DaemonServer::bind(&server_socket)
                .await
                .expect("bind test socket");
            tokio::spawn(server.run(server_pipeline));
        });
        wait_for_socket(&socket);
        Self {
            runtime,
            socket,
            pipeline,
            _dir: dir,
        }
    }

    fn call(&self, method: &str, params: Value) -> Response {
        let socket = self.socket.clone();
        self.runtime.block_on(async move {
            let mut stream = tokio::net::UnixStream::connect(&socket)
                .await
                .expect("connect test daemon");
            let request = Request {
                protocol_version: PROTOCOL_VERSION,
                request_id: format!(
                    "e2e-{}",
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0)
                ),
                method: method.to_string(),
                params,
            };
            write_frame(&mut stream, &request)
                .await
                .expect("write frame");
            read_frame(&mut stream).await.expect("read frame")
        })
    }

    fn call_ok(&self, method: &str, params: Value) -> Value {
        let response = self.call(method, params);
        assert!(
            response.ok,
            "{method} should succeed, got error {:?}",
            response.error
        );
        response.result.expect("result present")
    }

    /// Start a scan over IPC and poll `scan.get` until it reaches a
    /// terminal state. Returns the terminal scan view.
    fn scan_to_completion(&self) -> Value {
        let started = self.call_ok("scan.start", json!({ "trigger": "manual" }));
        let scan_id = started
            .get("scan_id")
            .and_then(Value::as_str)
            .expect("scan_id present")
            .to_string();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let view = self.call_ok("scan.get", json!({ "scan_id": scan_id }));
            let state = view.get("state").and_then(Value::as_str).unwrap_or("");
            if matches!(state, "completed" | "failed" | "cancelled" | "partial") {
                assert_eq!(state, "completed", "scan should complete: {view}");
                return view;
            }
            assert!(
                Instant::now() < deadline,
                "scan {scan_id} did not finish in time (state={state})"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn wait_for_socket(socket: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if std::os::unix::net::UnixStream::connect(socket).is_ok() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "test daemon socket never came up"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn status_scan_findings_share_one_generation() {
    let daemon = TestDaemon::start();

    // First run: no scans yet, onboarding pending, nothing paused.
    let status = daemon.call_ok("status.get", json!({}));
    assert_eq!(
        status.get("daemon").and_then(Value::as_str),
        Some("running")
    );
    assert_eq!(status.get("first_run"), Some(&json!(true)));
    assert_eq!(status.get("paused"), Some(&json!(false)));
    assert_eq!(status.get("generation").and_then(Value::as_u64), Some(0));

    let view = daemon.scan_to_completion();
    let generation = view
        .get("generation")
        .and_then(Value::as_u64)
        .expect("generation");
    assert_eq!(generation, 1);
    let scan_id = view
        .get("scan_id")
        .and_then(Value::as_str)
        .expect("scan_id");

    // Same generation + scan visible via status; onboarding finished.
    let status = daemon.call_ok("status.get", json!({}));
    assert_eq!(status.get("generation").and_then(Value::as_u64), Some(1));
    assert_eq!(status.get("first_run"), Some(&json!(false)));
    assert_eq!(
        status
            .get("scan")
            .and_then(|s| s.get("id"))
            .and_then(Value::as_str),
        Some(scan_id)
    );
    let coverage = status
        .get("coverage")
        .and_then(Value::as_object)
        .expect("coverage");
    assert_eq!(coverage["by_collector"].as_array().unwrap().len(), 12);
    assert_eq!(
        coverage["totals"]
            .as_object()
            .unwrap()
            .values()
            .map(|n| n.as_u64().unwrap())
            .sum::<u64>(),
        12
    );
    assert_eq!(status["status_contract"], 2);
    assert_eq!(status["daemon_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        status["daemon_build"],
        include_str!("../BUILD_NUMBER")
            .trim()
            .parse::<u64>()
            .unwrap()
    );
    let counts = &status["counts"];
    assert_eq!(
        counts["severity"]
            .as_object()
            .unwrap()
            .values()
            .map(|n| n.as_u64().unwrap())
            .sum::<u64>(),
        counts["open"].as_u64().unwrap()
    );
    assert_eq!(
        counts["actionable"],
        ["critical", "high", "medium"]
            .iter()
            .filter_map(|s| counts["severity"][s].as_u64())
            .sum::<u64>()
    );

    // Findings list matches the active count reported by status.
    let active = status
        .get("counts")
        .and_then(|c| c.get("findings"))
        .and_then(Value::as_u64)
        .expect("active count");
    let page = daemon.call_ok("findings.list", json!({ "limit": 100 }));
    let items = page.get("items").and_then(Value::as_array).expect("items");
    assert_eq!(items.len() as u64, active.min(100));

    // Detail round-trip for a real finding; typed errors otherwise.
    if let Some(item) = items.first() {
        let finding_id = item.get("id").and_then(Value::as_str).expect("finding id");
        let detail = daemon.call_ok("findings.get", json!({ "finding_id": finding_id }));
        assert!(
            detail.get("finding").is_some(),
            "detail carries finding: {detail}"
        );
        assert!(detail.get("history").is_some(), "detail carries history");
    }
    let missing = daemon.call(
        "findings.get",
        json!({ "finding_id": "00000000-0000-4000-8000-000000000000" }),
    );
    assert_eq!(missing.error, Some(ProtocolError::NotFound));
    let malformed = daemon.call("findings.get", json!({ "finding_id": "not-a-uuid" }));
    assert_eq!(malformed.error, Some(ProtocolError::InvalidRequest));
}

#[test]
fn settings_roundtrip_allowlist_and_pause_gate() {
    let daemon = TestDaemon::start();

    let got = daemon.call_ok("settings.get", json!({}));
    let settings = got
        .get("settings")
        .and_then(Value::as_object)
        .expect("settings");
    assert_eq!(settings.get("paused"), Some(&json!(false)));
    assert_eq!(settings.get("notifications"), Some(&json!(false)));
    assert_eq!(settings.get("data_retention_days"), Some(&json!(30)));

    let updated = daemon.call_ok(
        "settings.update",
        json!({ "key": "notifications", "value": true }),
    );
    assert_eq!(updated.get("value"), Some(&json!(true)));

    // Unknown keys and wrong-typed values are rejected, never stored.
    for params in [
        json!({ "key": "test_setting", "value": { "enabled": true } }),
        json!({ "key": "notifications", "value": "yes" }),
        json!({ "key": "notifications" }),
        json!({ "key": "notifications", "value": true, "sql": "select 1" }),
    ] {
        let resp = daemon.call("settings.update", params);
        assert!(!resp.ok, "settings.update should reject: {resp:?}");
        assert_eq!(resp.error, Some(ProtocolError::InvalidRequest));
    }

    // Unknown params on any method are rejected too.
    let resp = daemon.call("status.get", json!({ "surprise": 1 }));
    assert_eq!(resp.error, Some(ProtocolError::InvalidRequest));

    // Pausing blocks scheduled work but manual scans still run (journey 5).
    daemon.call_ok("settings.update", json!({ "key": "paused", "value": true }));
    let status = daemon.call_ok("status.get", json!({}));
    assert_eq!(status.get("paused"), Some(&json!(true)));
    let tick = daemon
        .pipeline
        .scheduled_tick(chrono::Utc::now(), Duration::from_secs(60))
        .expect("tick");
    assert_eq!(tick, outpost_daemon::TickAction::Idle);
    daemon.scan_to_completion();
}

#[test]
fn ack_suppress_lifecycle_roundtrip() {
    let daemon = TestDaemon::start();
    daemon.scan_to_completion();

    let page = daemon.call_ok("findings.list", json!({ "limit": 100 }));
    let items = page.get("items").and_then(Value::as_array).expect("items");
    let Some(first) = items.first().cloned() else {
        // No findings on this machine: lifecycle calls still type-check.
        let resp = daemon.call(
            "finding.ack",
            json!({ "finding_id": "00000000-0000-4000-8000-000000000000", "reason": "x" }),
        );
        assert_eq!(resp.error, Some(ProtocolError::NotFound));
        return;
    };
    let finding_id = first
        .get("id")
        .and_then(Value::as_str)
        .expect("id")
        .to_string();

    let acked = daemon.call_ok(
        "finding.ack",
        json!({ "finding_id": finding_id, "reason": "accepted for this test" }),
    );
    assert_eq!(
        acked.get("lifecycle").and_then(Value::as_str),
        Some("acknowledged")
    );

    // Bad suppression reason / past expiry are rejected by storage validation.
    let future = (chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339();
    for params in [
        json!({ "finding_id": finding_id, "reason": "bogus_reason", "until": future }),
        json!({ "finding_id": finding_id, "reason": "accepted_risk", "until": "2000-01-01T00:00:00Z" }),
        json!({ "finding_id": finding_id, "reason": "accepted_risk", "until": "not-a-date" }),
    ] {
        let resp = daemon.call("finding.suppress", params);
        assert!(
            !resp.ok && resp.error == Some(ProtocolError::InvalidRequest),
            "{resp:?}"
        );
    }

    let suppressed = daemon.call_ok(
        "finding.suppress",
        json!({ "finding_id": finding_id, "reason": "accepted_risk", "until": (chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339() }),
    );
    assert_eq!(
        suppressed.get("lifecycle").and_then(Value::as_str),
        Some("suppressed")
    );

    let detail = daemon.call_ok("findings.get", json!({ "finding_id": finding_id }));
    let finding = detail.get("finding").expect("finding");
    assert_eq!(
        finding.get("lifecycle").and_then(Value::as_str),
        Some("suppressed")
    );
    assert_eq!(
        finding.get("suppression_reason").and_then(Value::as_str),
        Some("accepted_risk")
    );
    let history = detail
        .get("history")
        .and_then(Value::as_array)
        .expect("history");
    assert!(
        history.len() >= 3,
        "opened + acknowledged + suppressed: {history:?}"
    );
}

#[test]
fn intel_fixture_refresh_and_cache_only_match() {
    let mut fetcher = FixtureFetcher::new();
    fetcher.set_feed(AdvisorySource::Osv, OSV_FIXTURE.to_vec());
    let daemon = TestDaemon::start_with_fetcher(Arc::new(fetcher));

    let status = daemon.call_ok("intel.status", json!({}));
    assert_eq!(status.get("mode").and_then(Value::as_str), Some("offline"));

    // Consent is mandatory.
    let refused = daemon.call("intel.update", json!({ "source": "osv", "consent": false }));
    assert_eq!(refused.error, Some(ProtocolError::InvalidRequest));
    let bad_source = daemon.call("intel.update", json!({ "source": "nvd", "consent": true }));
    assert_eq!(bad_source.error, Some(ProtocolError::InvalidRequest));

    let updated = daemon.call_ok("intel.update", json!({ "source": "osv", "consent": true }));
    assert_eq!(
        updated.get("status").and_then(Value::as_str),
        Some("updated")
    );
    assert!(
        updated
            .get("record_count")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            > 0,
        "fixture advisories cached: {updated}"
    );

    // Feed free-text canaries never reach storage (S06).
    let cached = daemon
        .pipeline
        .storage()
        .list_advisories()
        .expect("cached advisories");
    let serialized = serde_json::to_string(&cached).expect("serialize cached");
    assert!(!serialized.contains("CANARY"), "canary leaked into cache");

    // Cache-only exact match: affected version vs fixed version vs unknown.
    let hit = daemon.call_ok(
        "intel.match_dependency",
        json!({ "ecosystem": "pypi", "name": "Demo.Package__Name", "version": "1.0.0" }),
    );
    assert_eq!(
        hit.get("match").and_then(Value::as_str),
        Some("affected"),
        "{hit}"
    );

    // Exact-version-only advisory: a different version is a definitive miss.
    let miss = daemon.call_ok(
        "intel.match_dependency",
        json!({ "ecosystem": "npm", "name": "demo-pkg", "version": "2.0.0" }),
    );
    assert_eq!(
        miss.get("match").and_then(Value::as_str),
        Some("no_match"),
        "{miss}"
    );

    // Mixed ranges incl. an uninterpretable range type stay fail-closed
    // unknown for an out-of-range version, never a manufactured clean pass.
    let indeterminate = daemon.call_ok(
        "intel.match_dependency",
        json!({ "ecosystem": "pypi", "name": "demo-package-name", "version": "3.0.0" }),
    );
    assert_eq!(
        indeterminate.get("match").and_then(Value::as_str),
        Some("unknown"),
        "{indeterminate}"
    );

    let unknown = daemon.call_ok(
        "intel.match_dependency",
        json!({ "ecosystem": "pypi", "name": "never-cached-pkg", "version": "1.0.0" }),
    );
    assert_eq!(
        unknown.get("match").and_then(Value::as_str),
        Some("unknown"),
        "{unknown}"
    );

    // A scan with intel available completes and advances generation.
    let view = daemon.scan_to_completion();
    assert_eq!(view.get("generation").and_then(Value::as_u64), Some(1));
}

#[test]
fn diagnostics_and_typed_errors() {
    let daemon = TestDaemon::start();

    let diag = daemon.call_ok("diagnostics.get", json!({}));
    assert_eq!(diag.get("daemon").and_then(Value::as_str), Some("running"));
    assert_eq!(diag.get("schema_version").and_then(Value::as_u64), Some(3));
    assert_eq!(
        diag.get("collectors")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(12)
    );
    assert_eq!(
        diag.get("unsupported_collectors")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(3)
    );
    assert_eq!(
        diag.get("rules").and_then(Value::as_array).map(Vec::len),
        Some(11)
    );

    let unknown_method = daemon.call("nope.nope", json!({}));
    assert_eq!(unknown_method.error, Some(ProtocolError::InvalidRequest));

    let bad_scan = daemon.call("scan.get", json!({ "scan_id": "junk" }));
    assert_eq!(bad_scan.error, Some(ProtocolError::InvalidRequest));
    let missing_scan = daemon.call(
        "scan.get",
        json!({ "scan_id": "00000000-0000-4000-8000-000000000000" }),
    );
    assert_eq!(missing_scan.error, Some(ProtocolError::NotFound));

    // Malformed JSON frames get a typed rejection, not a silent hang (S03).
    let mut stream = std::os::unix::net::UnixStream::connect(&daemon.socket)
        .expect("connect for malformed frame");
    let payload = b"this is not json";
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .expect("write prefix");
    stream.write_all(payload).expect("write payload");
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).expect("read prefix");
    let len = u32::from_be_bytes(prefix) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).expect("read body");
    let response: Response = serde_json::from_slice(&body).expect("typed response");
    assert!(!response.ok);
    assert_eq!(response.error, Some(ProtocolError::InvalidRequest));
}
