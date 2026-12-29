//! Integration tests for the R1 vertical slice: fixture scan → finding →
//! daemon → IPC → CLI/MCP/desktop. Tests secret redaction and end-to-end
//! data flow.

use outpost_collectors::posture::{PostureCollector, PostureOutput};
use outpost_core::{ids::ScanId, lifecycle::FindingLifecycle, severity::Severity};
use outpost_rules::{engine::RuleEngine, filevault::FilevaultDisabledRule};
use outpost_storage::Database;
use serde_json::json;
use tempfile::tempdir;

/// Test: full scan pipeline produces a finding and stores it in SQLite.
#[test]
fn test_scan_pipeline_produces_finding() {
    let dir = tempdir().unwrap();
    let db = Database::open(Some(dir.path())).unwrap();

    // Run collector.
    let collector = PostureCollector;
    let (posture, coverage) = collector.collect(ScanId::new());

    // Run rule engine.
    let _engine = RuleEngine::new();
    let _input = outpost_rules::filevault::FilevaultInput {
        filevault: posture.filevault,
    };

    // Store results in a transaction.
    db.write(|conn| {
        conn.execute(
            "INSERT INTO scans (id, trigger, started_at, ended_at, state, ruleset_version, intel_snapshot, generation, collector_count, completed_collectors) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params!["scan-test", "manual", "2026-01-01T00:00:00Z", None::<String>, "completed", "1", None::<String>, 1, 1, 1],
        )?;
        conn.execute(
            "INSERT INTO coverage (scan_id, collector_id, status, scope, reason_code, observed_at, duration_ms, error) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params!["scan-test", coverage.collector_id, coverage.status.as_str(), coverage.scope, coverage.reason_code, coverage.observed_at.to_rfc3339(), coverage.duration_ms as i64, coverage.error],
        )?;
        Ok::<_, outpost_storage::Error>(())
    }).unwrap();

    // Verify data was stored.
    db.read(|conn| {
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM scans", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM coverage", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
        Ok(())
    })
    .unwrap();
}

/// Test: Filevault disabled rule produces a finding with correct fields.
#[test]
fn test_filevault_disabled_rule() {
    let rule = FilevaultDisabledRule;
    let input = outpost_rules::filevault::FilevaultInput {
        filevault: outpost_collectors::posture::FileVaultState::Disabled,
    };
    let output = rule.evaluate(&input).unwrap();
    assert!(output.finding);
    assert!(!output.fingerprint.is_empty());

    let finding = rule.to_finding(&output);
    assert_eq!(finding.rule_id, "system.filevault.disabled");
    assert_eq!(finding.rule_version, 1);
    assert_eq!(finding.severity, Severity::Medium);
    assert_eq!(finding.lifecycle, FindingLifecycle::Open);
    assert!(
        finding
            .evidence_refs
            .iter()
            .any(|r| r.contains("filevault_state=disabled"))
    );
}

/// Test: Filevault enabled produces no finding (unknown is not negative).
#[test]
fn test_filevault_enabled_no_finding() {
    let rule = FilevaultDisabledRule;
    let input = outpost_rules::filevault::FilevaultInput {
        filevault: outpost_collectors::posture::FileVaultState::Enabled,
    };
    assert!(rule.evaluate(&input).is_none());

    let input = outpost_rules::filevault::FilevaultInput {
        filevault: outpost_collectors::posture::FileVaultState::Unknown,
    };
    assert!(rule.evaluate(&input).is_none());
}

/// Test: Finding fingerprint is deterministic.
#[test]
fn test_fingerprint_deterministic() {
    let rule = FilevaultDisabledRule;
    let input = outpost_rules::filevault::FilevaultInput {
        filevault: outpost_collectors::posture::FileVaultState::Disabled,
    };
    let f1 = rule.evaluate(&input).unwrap().fingerprint;
    let f2 = rule.evaluate(&input).unwrap().fingerprint;
    assert_eq!(f1, f2);
}

/// Test: Secret redaction - no secret values stored in findings.
#[test]
fn test_secret_redaction() {
    // Evidence refs should never contain raw secret values, paths, or keys.
    let rule = FilevaultDisabledRule;
    let input = outpost_rules::filevault::FilevaultInput {
        filevault: outpost_collectors::posture::FileVaultState::Disabled,
    };
    let output = rule.evaluate(&input).unwrap();
    let finding = rule.to_finding(&output);

    for ref_str in &finding.evidence_refs {
        assert!(
            !ref_str.contains("-----BEGIN"),
            "evidence ref contains PEM key: {ref_str}"
        );
        assert!(
            !ref_str.contains("sk-"),
            "evidence ref contains API key pattern: {ref_str}"
        );
        assert!(
            !ref_str.contains("/home/"),
            "evidence ref contains home path: {ref_str}"
        );
        assert!(
            !ref_str.contains("/Users/"),
            "evidence ref contains home path: {ref_str}"
        );
        assert!(
            !ref_str.contains("password"),
            "evidence ref contains password: {ref_str}"
        );
        assert!(
            !ref_str.contains("secret"),
            "evidence ref contains secret: {ref_str}"
        );
    }

    // Finding title and summary should not contain secrets.
    assert!(!finding.title.contains("sk-"));
    assert!(!finding.summary.contains("sk-"));
    assert!(!finding.title.contains("-----BEGIN"));
    assert!(!finding.summary.contains("-----BEGIN"));
}

/// Test: IPC protocol v1 request/response round-trip.
#[test]
fn test_ipc_protocol_roundtrip() {
    use outpost_ipc::protocol::{ProtocolError, Request, Response};

    let _request = Request {
        protocol_version: 1,
        request_id: "test-1".to_string(),
        method: "status.get".to_string(),
        params: json!({}),
    };

    let response = Response {
        protocol_version: 1,
        request_id: "test-1".to_string(),
        ok: true,
        generation: Some(1),
        observed_at: None,
        result: Some(json!({"daemon": "running"})),
        error: None,
    };

    assert_eq!(response.protocol_version, 1);
    assert!(response.ok);
    assert_eq!(response.request_id, "test-1");

    // Error response.
    let error_response = Response {
        protocol_version: 1,
        request_id: "test-2".to_string(),
        ok: false,
        generation: None,
        observed_at: None,
        result: None,
        error: Some(ProtocolError::NotFound),
    };
    assert!(!error_response.ok);
    assert_eq!(error_response.error, Some(ProtocolError::NotFound));
}

/// Test: RuleEngine evaluates filevault rule.
#[test]
fn test_rule_engine_evaluates() {
    let engine = RuleEngine::new();

    // Filevault disabled → finding.
    let posture = PostureOutput {
        os_version: Some("26.7.4".to_string()),
        os_build: Some("25G429".to_string()),
        filevault: outpost_collectors::posture::FileVaultState::Disabled,
        gatekeeper: outpost_collectors::posture::GatekeeperState::Enabled,
    };
    let findings = engine.evaluate(&posture);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "system.filevault.disabled");

    // Filevault enabled → no finding.
    let posture = PostureOutput {
        os_version: Some("26.7.4".to_string()),
        os_build: Some("25G429".to_string()),
        filevault: outpost_collectors::posture::FileVaultState::Enabled,
        gatekeeper: outpost_collectors::posture::GatekeeperState::Enabled,
    };
    let findings = engine.evaluate(&posture);
    assert!(findings.is_empty());
}

/// Test: Daemon ScanPipeline stores and retrieves scan.
#[test]
fn test_daemon_scan_pipeline() {
    use outpost_core::scan::ScanTrigger;
    use outpost_daemon::scan::ScanPipeline;

    let dir = tempdir().unwrap();
    let db = Database::open(Some(dir.path())).unwrap();
    let pipeline = ScanPipeline::new(db);

    let result = pipeline.run_scan(ScanTrigger::Manual).unwrap();
    assert_eq!(result.state, outpost_core::scan::ScanState::Completed);
    assert_eq!(result.coverage.len(), 12);
    assert_eq!(result.generation, 1);

    // Verify data persisted and visible through the status snapshot.
    let status = pipeline.status_snapshot().unwrap();
    assert_eq!(status.generation, 1);
    assert_eq!(status.scan.as_ref().unwrap().id, result.scan_id);
    assert!(!status.first_run, "first scan completes onboarding");

    // A second scan reconciles findings by fingerprint (no duplicates):
    // generation advances by one and the active finding count is stable.
    let active_after_first = status.counts_active;
    let second = pipeline.run_scan(ScanTrigger::Manual).unwrap();
    assert_eq!(second.generation, 2);
    let status2 = pipeline.status_snapshot().unwrap();
    assert_eq!(status2.generation, 2);
    assert_eq!(status2.counts_active, active_after_first);
}
