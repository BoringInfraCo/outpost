//! In-crate storage tests: schema v2, v1 migration, lifecycle, pagination,
//! agents, settings, intel cache, diagnostics and canary hygiene.

use std::os::unix::fs::PermissionsExt;

use chrono::{DateTime, Duration, Utc};
use outpost_core::{
    ActivityKind, Advisory, AdvisoryEvent, AdvisoryRange, AdvisorySource, Asset, AssetId,
    AssetKind, CollectorCoverage, Confidence, CoverageStatus, FindingId, FindingLifecycle, Scan,
    ScanId, ScanState, ScanTrigger, Severity,
};
use rusqlite::{Connection, params};
use uuid::Uuid;

use crate::*;

fn t(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn t0() -> DateTime<Utc> {
    t("2026-12-23T10:00:00Z")
}

fn open_db() -> (tempfile::TempDir, Database) {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(Some(dir.path())).unwrap();
    (dir, db)
}

fn cov(id: &str, status: CoverageStatus, at: DateTime<Utc>) -> CollectorCoverage {
    CollectorCoverage {
        collector_id: id.to_string(),
        status,
        scope: "test-scope".to_string(),
        reason_code: None,
        observed_at: at,
        duration_ms: 5,
        error: None,
    }
}

fn scan_at(at: DateTime<Utc>, state: ScanState) -> Scan {
    Scan {
        id: ScanId::new(),
        trigger: ScanTrigger::Manual,
        started_at: at - Duration::seconds(1),
        ended_at: Some(at),
        state,
        ruleset_version: "1".to_string(),
        intel_snapshot: None,
        generation: 999, // ignored; storage assigns generation atomically
        collector_count: 1,
        completed_collectors: 1,
    }
}

fn clean_commit(at: DateTime<Utc>) -> ScanCommit {
    ScanCommit {
        scan: scan_at(at, ScanState::Completed),
        coverage: vec![cov("sys.posture", CoverageStatus::Complete, at)],
        assets: Vec::new(),
        observations: Vec::new(),
        observed_findings: Vec::new(),
        evaluated_rules: Vec::new(),
        agents: Vec::new(),
        mcp_servers: Vec::new(),
    }
}

fn obs(fp: &str, rule: &str, severity: Severity, evidence: &[&str]) -> ObservedFinding {
    ObservedFinding {
        fingerprint: fp.to_string(),
        rule_id: rule.to_string(),
        rule_version: 1,
        asset_id: None,
        severity,
        confidence: Confidence::High,
        coverage_status: CoverageStatus::Complete,
        title: format!("Synthetic finding for {rule}"),
        summary: format!("Synthetic summary for {rule}"),
        evidence_refs: evidence.iter().map(|s| s.to_string()).collect(),
        guidance_id: Some("review_agent_permissions".to_string()),
    }
}

fn ev(rule: &str, version: u32, authoritative: bool) -> EvaluatedRule {
    EvaluatedRule {
        rule_id: rule.to_string(),
        rule_version: version,
        authoritative,
    }
}

fn asset(id: u128, kind: AssetKind, eco: Option<&str>, name: &str, at: DateTime<Utc>) -> Asset {
    Asset {
        id: AssetId::from(Uuid::from_u128(id)),
        kind,
        ecosystem: eco.map(str::to_string),
        canonical_name: name.to_string(),
        version: Some("1.0.0".to_string()),
        source: "fixture".to_string(),
        location_label: format!("fixture:{name}"),
        first_seen: at,
        last_seen: at,
        confidence: Confidence::High,
    }
}

fn enable_foreign_keys(conn: &Connection) {
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
}

/// Create a v1 database file in `dir` with the given rows, then close it.
fn create_v1_db(dir: &std::path::Path, seed: impl FnOnce(&Connection)) {
    let db_path = dir.join("outpost.sqlite3");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(include_str!("sql/schema_v1.sql"))
        .unwrap();
    enable_foreign_keys(&conn);
    seed(&conn);
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
}

fn v1_finding(
    conn: &Connection,
    id: &str,
    fp: &str,
    rule: &str,
    severity: &str,
    last_seen: &str,
    evidence: &str,
) {
    conn.execute(
        "INSERT INTO findings (id, fingerprint, rule_id, rule_version, asset_id, severity, confidence, lifecycle, coverage_status, title, summary, evidence_refs, guidance_id, first_seen, last_seen, last_verified_at, suppression_until)
         VALUES (?1, ?2, ?3, 1, NULL, ?4, 'high', 'open', 'complete', ?5, 'v1 summary', ?6, NULL, '2025-01-01T00:00:00Z', ?7, ?7, NULL)",
        params![id, fp, rule, severity, format!("v1 title {id}"), evidence, last_seen],
    )
    .unwrap();
}

// ---------------------------------------------------------------------------
// Schema, permissions, migration
// ---------------------------------------------------------------------------

#[test]
fn fresh_database_is_schema_v3_and_private() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(Some(dir.path())).unwrap();
    assert_eq!(SCHEMA_VERSION, 3);
    assert_eq!(db.schema_version().unwrap(), 3);

    let dir_mode = std::fs::symlink_metadata(dir.path())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(dir_mode & 0o777, 0o700);
    let db_mode = std::fs::symlink_metadata(db.path())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(db_mode & 0o777, 0o600);
    for suffix in ["-wal", "-shm"] {
        let p = format!("{}{}", db.path().display(), suffix);
        if let Ok(meta) = std::fs::symlink_metadata(&p) {
            assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{suffix}");
        }
    }

    let names: Vec<String> = {
        let mut stmt = db
            .read(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT name FROM sqlite_master WHERE type IN ('table','index') ORDER BY name",
                )?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                Ok(out)
            })
            .unwrap();
        stmt.sort();
        stmt
    };
    for expected in [
        "finding_history",
        "agents",
        "agent_servers",
        "agent_server_reviews",
        "intel_sources",
        "idx_findings_fingerprint",
        "idx_findings_rule",
        "idx_history_finding",
        "idx_observations_scan",
        "idx_agent_servers_identity",
    ] {
        assert!(names.iter().any(|n| n == expected), "missing {expected}");
    }

    // Reopen succeeds and stays v3.
    drop(db);
    let db2 = Database::open(Some(dir.path())).unwrap();
    assert_eq!(db2.schema_version().unwrap(), 3);
}

#[test]
fn symlinked_directory_or_database_is_rejected_and_existing_perms_tightened() {
    let root = tempfile::tempdir().unwrap();

    // Symlinked directory.
    let real_dir = root.path().join("real");
    std::fs::create_dir(&real_dir).unwrap();
    let link_dir = root.path().join("linkdir");
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
    assert!(matches!(
        Database::open(Some(&link_dir)),
        Err(Error::Corrupt)
    ));

    // Symlinked database file.
    let victim = root.path().join("victim.db");
    std::fs::write(&victim, b"not a database").unwrap();
    let dir = root.path().join("dbdir");
    std::fs::create_dir(&dir).unwrap();
    std::os::unix::fs::symlink(&victim, dir.join("outpost.sqlite3")).unwrap();
    assert!(matches!(Database::open(Some(&dir)), Err(Error::Corrupt)));

    // Existing regular database is tightened to 0600.
    let dir2 = root.path().join("dbdir2");
    let db = Database::open(Some(&dir2)).unwrap();
    let path = db.path().to_path_buf();
    drop(db);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let db = Database::open(Some(&dir2)).unwrap();
    let mode = std::fs::symlink_metadata(&path)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    drop(db);
}

#[test]
fn v1_database_migrates_with_backup_dedupe_and_preserves_data() {
    let dir = tempfile::tempdir().unwrap();

    // A pre-existing symlink at the backup path must be replaced, not followed.
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, b"victim-untouched").unwrap();
    std::os::unix::fs::symlink(&victim, dir.path().join("outpost.sqlite3.bak.v1")).unwrap();

    create_v1_db(dir.path(), |conn| {
        // Duplicate fingerprint "dup": newest last_seen f-new must survive.
        v1_finding(
            conn,
            "f-old",
            "dup",
            "system.filevault.disabled",
            "medium",
            "2026-01-01T00:00:00Z",
            "[\"a\"]",
        );
        v1_finding(
            conn,
            "f-mid",
            "dup",
            "system.filevault.disabled",
            "low",
            "2026-01-02T00:00:00Z",
            "[\"mid\"]",
        );
        v1_finding(
            conn,
            "f-new",
            "dup",
            "system.filevault.disabled",
            "high",
            "2026-01-03T00:00:00Z",
            "[\"b\"]",
        );
        // Tie on last_seen: lexicographically greatest id ("tie-b") survives.
        v1_finding(
            conn,
            "tie-a",
            "tie",
            "system.gatekeeper.disabled",
            "high",
            "2026-01-05T00:00:00Z",
            "[\"tie-a\"]",
        );
        v1_finding(
            conn,
            "tie-b",
            "tie",
            "system.gatekeeper.disabled",
            "high",
            "2026-01-05T00:00:00Z",
            "[\"tie-b\"]",
        );
        // Unique fingerprint stays untouched.
        v1_finding(
            conn,
            "solo",
            "solo",
            "credential.env.permissions",
            "medium",
            "2026-01-04T00:00:00Z",
            "[\"solo\"]",
        );
        conn.execute(
            "INSERT INTO scans (id, trigger, started_at, ended_at, state, ruleset_version, intel_snapshot, generation, collector_count, completed_collectors)
             VALUES ('11111111-1111-1111-1111-111111111111', 'manual', '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z', 'completed', '1', NULL, 1, 1, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO advisories (source, source_id, aliases, ecosystem, canonical_name, version_range, severity, published, modified, withdrawn, ref_url, attribution, fetched_at)
             VALUES ('osv', 'LEGACY-1', '[\"CVE-0000-0001\"]', 'npm', 'legacy-pkg', '<1.0.0', 'high', NULL, NULL, NULL, NULL, 'fixture', '2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('background_monitoring', 'true')",
            [],
        )
        .unwrap();
    });

    // Migration fails first when a conflicting legacy table exists, and leaves
    // v1 intact (see next test). Here it should succeed cleanly.
    let db = Database::open(Some(dir.path())).unwrap();
    assert_eq!(db.schema_version().unwrap(), 3);

    // Backup is a regular 0600 SQLite file containing v1 data; victim untouched.
    let backup = dir.path().join("outpost.sqlite3.bak.v1");
    let backup_meta = std::fs::symlink_metadata(&backup).unwrap();
    assert!(!backup_meta.file_type().is_symlink());
    assert!(backup_meta.is_file());
    assert_eq!(backup_meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read(&victim).unwrap(), b"victim-untouched");
    {
        let bconn = Connection::open(&backup).unwrap();
        let v: String = bconn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(v, "1");
        let count: i64 = bconn
            .query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 6);
    }

    // Findings deduplicated: keepers f-new, tie-b, solo.
    let remaining: Vec<String> = db
        .read(|conn| {
            let mut stmt = conn.prepare("SELECT id FROM findings ORDER BY id")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
        .unwrap();
    assert_eq!(remaining, vec!["f-new", "solo", "tie-b"]);

    // Keepers retain the v1 content (highest last_seen row).
    let keeper = db
        .read(|conn| {
            let (severity, evidence): (String, String) = conn.query_row(
                "SELECT severity, evidence_refs FROM findings WHERE id = 'f-new'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            Ok((severity, evidence))
        })
        .unwrap();
    assert_eq!(keeper, ("high".to_string(), "[\"b\"]".to_string()));

    // Archived duplicates in finding_history with reason migration_duplicate.
    let history: Vec<(String, String, String, String, String)> = db
        .read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT h.id, h.finding_id, h.reason, h.evidence_refs, h.observed_at
                 FROM finding_history h ORDER BY h.id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
        .unwrap();
    assert_eq!(
        history,
        vec![
            (
                "f-mid".into(),
                "f-new".into(),
                "migration_duplicate".into(),
                "[\"mid\"]".into(),
                "2026-01-02T00:00:00Z".into()
            ),
            (
                "f-old".into(),
                "f-new".into(),
                "migration_duplicate".into(),
                "[\"a\"]".into(),
                "2026-01-01T00:00:00Z".into()
            ),
            (
                "tie-a".into(),
                "tie-b".into(),
                "migration_duplicate".into(),
                "[\"tie-a\"]".into(),
                "2026-01-05T00:00:00Z".into()
            ),
        ]
    );

    // Unique index exists and is enforced.
    let dup_insert = db.write(|conn| {
        conn.execute(
            "INSERT INTO findings (id, fingerprint, rule_id, rule_version, severity, confidence, lifecycle, coverage_status, title, summary, evidence_refs, first_seen, last_seen)
             VALUES ('dup-id', 'solo', 'x', 1, 'low', 'low', 'open', 'complete', 't', 's', '[]', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
            [],
        )?;
        Ok(())
    });
    assert!(dup_insert.is_err());

    // New finding columns and advisory JSON columns exist with defaults.
    let (ack, sup, resolved): (Option<String>, Option<String>, Option<String>) = db
        .read(|conn| {
            Ok(conn.query_row(
                "SELECT acknowledgement_reason, suppression_reason, resolved_at FROM findings WHERE id = 'solo'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .unwrap();
    assert_eq!((ack, sup, resolved), (None, None, None));
    let (ranges, versions): (String, String) = db
        .read(|conn| {
            Ok(conn.query_row(
                "SELECT ranges_json, versions_json FROM advisories WHERE source_id = 'LEGACY-1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert_eq!(ranges, "[]");
    assert_eq!(versions, "[]");

    // Pre-existing v1 scan and settings data survive.
    assert_eq!(db.get_latest_scan().unwrap().unwrap().scan.generation, 1);
    let settings = db.get_settings().unwrap();
    assert_eq!(
        settings.get("background_monitoring"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        settings.get("data_retention_days"),
        Some(&serde_json::json!(30))
    );

    // Legacy advisory loads with empty structured ranges/versions.
    let advisories = db.list_advisories().unwrap();
    assert_eq!(advisories.len(), 1);
    assert_eq!(advisories[0].source_id, "LEGACY-1");
    assert!(advisories[0].ranges.is_empty());
    assert!(advisories[0].affected_versions.is_empty());

    // Reopen is idempotent.
    drop(db);
    let db2 = Database::open(Some(dir.path())).unwrap();
    assert_eq!(db2.schema_version().unwrap(), 3);
}

#[test]
fn migration_failure_rolls_back_and_leaves_v1_intact() {
    let dir = tempfile::tempdir().unwrap();
    create_v1_db(dir.path(), |conn| {
        v1_finding(
            conn,
            "f1",
            "fp1",
            "system.filevault.disabled",
            "medium",
            "2026-01-01T00:00:00Z",
            "[]",
        );
        // Conflicting legacy table makes the migration INSERT into history fail
        // after ALTER TABLE statements have already executed in the tx.
        conn.execute("CREATE TABLE finding_history (x INTEGER)", [])
            .unwrap();
    });

    let err = match Database::open(Some(dir.path())) {
        Ok(_) => panic!("migration should fail"),
        Err(e) => e,
    };
    assert!(matches!(err, Error::Migration(_)), "got {err:?}");
    assert!(!err.to_string().contains("fp1"));

    // Backup was written (0600) before migration.
    let backup = dir.path().join("outpost.sqlite3.bak.v1");
    let meta = std::fs::symlink_metadata(&backup).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    // v1 database is untouched: no new columns/index, version still 1, row intact.
    let conn = Connection::open(dir.path().join("outpost.sqlite3")).unwrap();
    let version: String = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(version, "1");
    let cols: Vec<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(findings)").unwrap();
        stmt.query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    assert!(!cols.iter().any(|c| c == "acknowledgement_reason"));
    assert!(!cols.iter().any(|c| c == "suppression_reason"));
    let idx: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_findings_fingerprint'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(idx, 0);
    let finding_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0))
        .unwrap();
    assert_eq!(finding_count, 1);
    let advisories_cols: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('advisories') WHERE name='ranges_json'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(advisories_cols, 0);
    drop(conn);

    // Removing the conflicting table allows a later retry to migrate.
    let conn = Connection::open(dir.path().join("outpost.sqlite3")).unwrap();
    conn.execute("DROP TABLE finding_history", []).unwrap();
    drop(conn);
    let db = Database::open(Some(dir.path())).unwrap();
    assert_eq!(db.schema_version().unwrap(), 3);
}

#[test]
fn migration_retry_after_fixing_conflict_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    create_v1_db(dir.path(), |conn| {
        v1_finding(
            conn,
            "aaaaaaaa-0000-0000-0000-000000000001",
            "fp1",
            "system.filevault.disabled",
            "medium",
            "2026-01-01T00:00:00Z",
            "[]",
        );
        conn.execute("CREATE TABLE finding_history (x INTEGER)", [])
            .unwrap();
    });
    assert!(matches!(
        Database::open(Some(dir.path())),
        Err(Error::Migration(_))
    ));
    {
        let conn = Connection::open(dir.path().join("outpost.sqlite3")).unwrap();
        conn.execute("DROP TABLE finding_history", []).unwrap();
    }
    let db = Database::open(Some(dir.path())).unwrap();
    let id = FindingId(Uuid::parse_str("aaaaaaaa-0000-0000-0000-000000000001").unwrap());
    let (finding, history) = db.get_finding(id).unwrap();
    assert_eq!(finding.fingerprint, "fp1");
    assert!(history.is_empty());
}

// ---------------------------------------------------------------------------
// Scan commit, scan detail, assets/observations, atomicity
// ---------------------------------------------------------------------------

#[test]
fn scan_commit_persists_scan_coverage_assets_observations() {
    let (_dir, db) = open_db();
    let now = t0();

    let mut commit = clean_commit(now);
    commit.scan.trigger = ScanTrigger::Scheduled;
    let mut denied = cov("a.collector", CoverageStatus::Denied, now);
    denied.reason_code = Some("TCC".into());
    denied.error = Some("permission denied".into());
    denied.duration_ms = 42;
    commit.coverage = vec![cov("z.collector", CoverageStatus::Complete, now), denied];

    let res = db.commit_scan(&commit).unwrap();
    assert_eq!(res.generation, 1, "generation is assigned atomically");
    assert!(res.opened.is_empty() && res.resolved.is_empty() && res.updated.is_empty());
    assert_eq!(res.stale, 0);
    assert_eq!(db.latest_generation().unwrap(), 1);

    let detail = db.get_latest_scan().unwrap().unwrap();
    assert_eq!(detail.scan.id, commit.scan.id);
    assert_eq!(detail.scan.trigger, ScanTrigger::Scheduled);
    assert_eq!(detail.scan.state, ScanState::Completed);
    assert_eq!(detail.scan.generation, 1);
    assert_eq!(detail.scan.started_at, commit.scan.started_at);
    assert_eq!(detail.scan.ended_at, Some(now));
    assert_eq!(detail.coverage.len(), 2);
    assert_eq!(detail.coverage[0].collector_id, "a.collector");
    assert_eq!(detail.coverage[0].status, CoverageStatus::Denied);
    assert_eq!(detail.coverage[0].reason_code.as_deref(), Some("TCC"));
    assert_eq!(
        detail.coverage[0].error.as_deref(),
        Some("permission denied")
    );
    assert_eq!(detail.coverage[0].duration_ms, 42);
    assert_eq!(detail.coverage[1].collector_id, "z.collector");
    assert_eq!(detail.coverage[1].status, CoverageStatus::Complete);
    assert_eq!(db.get_scan(commit.scan.id).unwrap(), Some(detail));
    assert!(db.get_scan(ScanId::new()).unwrap().is_none());

    // Denied coverage yields ScanPartial activity, never scan_completed.
    let activity = db.list_activity(None, None, None).unwrap();
    assert_eq!(activity.items[0].kind, ActivityKind::ScanPartial);
    assert!(
        activity.items[0]
            .sanitized_summary
            .starts_with("Scan partial:")
    );
    assert_eq!(
        activity.items[0].related_id.as_deref(),
        Some(commit.scan.id.to_string().as_str())
    );
    let _ = &activity.items[0].related_id;

    // Second commit: assets + observations (generated and explicit ids).
    let later = now + Duration::hours(1);
    let mut c2 = clean_commit(later);
    let a = asset(0xA1, AssetKind::Package, Some("npm"), "left-pad", later);
    c2.assets = vec![a.clone()];
    c2.observations = vec![
        ObservationRecord {
            id: None,
            asset_id: Some(a.id),
            collector_id: "dev.node".into(),
            field: "version".into(),
            typed_value: "\"1.3.0\"".into(),
            observed_at: later,
        },
        ObservationRecord {
            id: Some("obs-fixed".into()),
            asset_id: None,
            collector_id: "sys.posture".into(),
            field: "filevault".into(),
            typed_value: "\"disabled\"".into(),
            observed_at: later,
        },
    ];
    let res2 = db.commit_scan(&c2).unwrap();
    assert_eq!(res2.generation, 2);
    assert_eq!(db.latest_generation().unwrap(), 2);
    assert_eq!(db.get_latest_scan().unwrap().unwrap().scan.id, c2.scan.id);
    assert_eq!(
        db.get_scan(commit.scan.id)
            .unwrap()
            .unwrap()
            .scan
            .generation,
        1
    );

    let (obs_count, fixed_value, generated_id_valid): (i64, Option<String>, bool) = db
        .read(|conn| {
            let count: i64 =
                conn.query_row("SELECT COUNT(*) FROM observations", [], |r| r.get(0))?;
            let fixed: Option<String> = conn
                .query_row(
                    "SELECT typed_value FROM observations WHERE id = 'obs-fixed'",
                    [],
                    |r| r.get(0),
                )
                .ok();
            let generated: Option<String> = conn
                .query_row(
                    "SELECT id FROM observations WHERE id != 'obs-fixed'",
                    [],
                    |r| r.get(0),
                )
                .ok();
            let valid = generated
                .as_deref()
                .and_then(|s| Uuid::parse_str(s).ok())
                .is_some();
            Ok((count, fixed, valid))
        })
        .unwrap();
    assert_eq!(obs_count, 2);
    assert_eq!(fixed_value.as_deref(), Some("\"disabled\""));
    assert!(generated_id_valid);

    let assets = db.list_inventory(None, None, None, None).unwrap();
    assert_eq!(assets.items, vec![a]);

    // Activity for clean second scan is ScanCompleted.
    let activity2 = db.list_activity(None, None, None).unwrap();
    assert_eq!(activity2.items[0].kind, ActivityKind::ScanCompleted);
    assert!(
        activity2.items[0]
            .sanitized_summary
            .starts_with("Scan completed:")
    );
}

#[test]
fn latest_observations_reads_only_latest_scan() {
    let (_dir, db) = open_db();
    let now = t0();
    assert!(
        db.latest_observations("sys.persistence", "launch_item")
            .unwrap()
            .is_empty()
    );

    let obs = |value: &str, at: chrono::DateTime<chrono::Utc>| ObservationRecord {
        id: None,
        asset_id: None,
        collector_id: "sys.persistence".into(),
        field: "launch_item".into(),
        typed_value: value.into(),
        observed_at: at,
    };
    let mut c1 = clean_commit(now);
    c1.observations = vec![obs("b-item", now), obs("a-item", now)];
    db.commit_scan(&c1).unwrap();
    assert_eq!(
        db.latest_observations("sys.persistence", "launch_item")
            .unwrap(),
        vec!["a-item".to_string(), "b-item".to_string()]
    );

    let later = now + Duration::hours(1);
    let mut c2 = clean_commit(later);
    c2.observations = vec![obs("c-item", later)];
    db.commit_scan(&c2).unwrap();
    assert_eq!(
        db.latest_observations("sys.persistence", "launch_item")
            .unwrap(),
        vec!["c-item".to_string()],
        "only the latest committed scan contributes"
    );
    assert!(
        db.latest_observations("sys.persistence", "other_field")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn scan_commit_is_atomic_on_failure() {
    let (_dir, db) = open_db();
    let now = t0();

    // FK failure mid-transaction (observation references unknown asset).
    let mut bad = clean_commit(now);
    bad.observations = vec![ObservationRecord {
        id: None,
        asset_id: Some(AssetId::from(Uuid::from_u128(0xDEAD))),
        collector_id: "dev.node".into(),
        field: "version".into(),
        typed_value: "\"1\"".into(),
        observed_at: now,
    }];
    assert!(db.commit_scan(&bad).is_err());
    assert_eq!(db.latest_generation().unwrap(), 0);
    assert!(db.get_latest_scan().unwrap().is_none());
    assert_eq!(db.diagnostics().unwrap().scans_count, 0);
    assert_eq!(db.diagnostics().unwrap().latest_generation, 0);
    assert!(db.list_activity(None, None, None).unwrap().items.is_empty());

    // Duplicate observed fingerprint within one commit is rejected up front.
    let mut dup = clean_commit(now);
    dup.observed_findings = vec![
        obs(
            "same-fp",
            "system.filevault.disabled",
            Severity::Medium,
            &["a"],
        ),
        obs(
            "same-fp",
            "system.filevault.disabled",
            Severity::Medium,
            &["a"],
        ),
    ];
    assert!(matches!(db.commit_scan(&dup), Err(Error::Validation(_))));
    assert_eq!(db.diagnostics().unwrap().scans_count, 0);

    // MCP server for unknown agent is rejected and rolls back everything.
    let mut bad_agent = clean_commit(now);
    bad_agent.observed_findings = vec![obs(
        "fp-rollback",
        "system.filevault.disabled",
        Severity::Medium,
        &["a"],
    )];
    bad_agent.mcp_servers = vec![McpServerRecord {
        id: None,
        agent_id: "missing-agent".into(),
        family: "codex".into(),
        label: "remote".into(),
        transport: "remote".into(),
    }];
    assert!(matches!(
        db.commit_scan(&bad_agent),
        Err(Error::Validation(_))
    ));
    let d = db.diagnostics().unwrap();
    assert_eq!((d.scans_count, d.findings_count, d.assets_count), (0, 0, 0));
}

#[test]
fn asset_upsert_preserves_first_seen_and_updates_fields() {
    let (_dir, db) = open_db();
    let now = t0();
    let id = AssetId::from(Uuid::from_u128(0xA1));
    let mut c1 = clean_commit(now);
    c1.assets = vec![asset(0xA1, AssetKind::Tool, Some("cargo"), "ripgrep", now)];
    db.commit_scan(&c1).unwrap();

    let later = now + Duration::days(2);
    let mut updated = asset(0xA1, AssetKind::Tool, Some("cargo"), "ripgrep", later);
    updated.version = Some("14.1.1".into());
    updated.location_label = "cargo:bin".into();
    updated.confidence = Confidence::Medium;
    updated.first_seen = later; // must not overwrite stored first_seen
    let mut c2 = clean_commit(later);
    c2.assets = vec![updated];
    db.commit_scan(&c2).unwrap();

    let page = db.list_inventory(None, None, None, None).unwrap();
    assert_eq!(page.items.len(), 1);
    let a = &page.items[0];
    assert_eq!(a.id, id);
    assert_eq!(a.version.as_deref(), Some("14.1.1"));
    assert_eq!(a.location_label, "cargo:bin");
    assert_eq!(a.confidence, Confidence::Medium);
    assert_eq!(a.first_seen, now);
    assert_eq!(a.last_seen, later);
}

// ---------------------------------------------------------------------------
// Finding lifecycle
// ---------------------------------------------------------------------------

#[test]
fn positive_seen_updates_stable_id_without_duplicate_history() {
    let (_dir, db) = open_db();
    let now = t0();
    let rule = "system.filevault.disabled";

    let mut c1 = clean_commit(now);
    c1.observed_findings = vec![obs(
        "fp-fv",
        rule,
        Severity::Medium,
        &["filevault_state=disabled"],
    )];
    let r1 = db.commit_scan(&c1).unwrap();
    assert_eq!(r1.generation, 1);
    assert_eq!(r1.opened.len(), 1);
    assert!(r1.resolved.is_empty() && r1.updated.is_empty());
    assert_eq!(r1.stale, 0);
    let id = r1.opened[0];

    let (f1, h1) = db.get_finding(id).unwrap();
    assert_eq!(f1.lifecycle, FindingLifecycle::Open);
    assert_eq!(f1.first_seen, now);
    assert_eq!(f1.last_seen, now);
    assert_eq!(f1.last_verified_at, Some(now));
    assert_eq!(f1.rule_id, rule);
    assert_eq!(f1.rule_version, 1);
    assert_eq!(f1.severity, Severity::Medium);
    assert_eq!(f1.confidence, Confidence::High);
    assert_eq!(f1.coverage_status, CoverageStatus::Complete);
    assert_eq!(
        f1.evidence_refs,
        vec!["filevault_state=disabled".to_string()]
    );
    assert_eq!(f1.guidance_id.as_deref(), Some("review_agent_permissions"));
    assert!(f1.suppression_until.is_none());
    assert!(f1.acknowledgement_reason.is_none());
    assert!(f1.suppression_reason.is_none());
    assert!(f1.resolved_at.is_none() && f1.resolved_reason.is_none());
    assert_eq!(h1.len(), 1);
    assert_eq!(h1[0].reason.as_deref(), Some(HISTORY_REASON_OPENED));
    assert_eq!(h1[0].lifecycle, FindingLifecycle::Open);
    assert_eq!(h1[0].finding_id, id);
    assert_eq!(h1[0].scan_id, Some(c1.scan.id));
    assert_eq!(h1[0].observed_at, now);

    // Next scan: same fingerprint, non-material title/summary change only.
    let t1 = now + Duration::hours(1);
    let mut c2 = clean_commit(t1);
    let mut o2 = obs(
        "fp-fv",
        rule,
        Severity::Medium,
        &["filevault_state=disabled"],
    );
    o2.title = "Updated title".into();
    o2.summary = "Updated summary".into();
    c2.observed_findings = vec![o2];
    c2.evaluated_rules = vec![ev(rule, 1, false)];
    let r2 = db.commit_scan(&c2).unwrap();
    assert_eq!(r2.generation, 2);
    assert!(r2.opened.is_empty());
    assert!(r2.resolved.is_empty());
    assert_eq!(r2.updated, vec![id]);
    assert_eq!(r2.stale, 0);

    let (f2, h2) = db.get_finding(id).unwrap();
    assert_eq!(f2.id, id, "finding id is stable across scans");
    assert_eq!(f2.first_seen, now, "first_seen preserved");
    assert_eq!(f2.last_seen, t1);
    assert_eq!(f2.last_verified_at, Some(t1));
    assert_eq!(f2.title, "Updated title");
    assert_eq!(f2.lifecycle, FindingLifecycle::Open);
    assert_eq!(h2.len(), 1, "unchanged repeat scan appends no history");
    assert_eq!(db.diagnostics().unwrap().findings_count, 1);

    // FindingOpened is recorded once; ScanCompleted for each scan.
    let acts = db.list_activity(None, None, None).unwrap().items;
    let opened: Vec<_> = acts
        .iter()
        .filter(|a| a.kind == ActivityKind::FindingOpened)
        .collect();
    assert_eq!(opened.len(), 1);
    assert_eq!(
        opened[0].sanitized_summary,
        format!("Finding opened: {rule}")
    );
    assert_eq!(
        opened[0].related_id.as_deref(),
        Some(id.to_string().as_str())
    );
    let completed = acts
        .iter()
        .filter(|a| a.kind == ActivityKind::ScanCompleted)
        .count();
    assert_eq!(completed, 2);
}

#[test]
fn acknowledged_is_preserved_until_material_change_reopens() {
    let (_dir, db) = open_db();
    let now = t0();
    let rule = "credential.env.permissions";

    let mut c1 = clean_commit(now);
    c1.observed_findings = vec![obs("fp-env", rule, Severity::Medium, &["env:mode=0644"])];
    let id = db.commit_scan(&c1).unwrap().opened[0];

    let acked = db
        .acknowledge_finding(
            id,
            "  accepted for this workspace  ",
            now + Duration::minutes(1),
        )
        .unwrap();
    assert_eq!(acked.lifecycle, FindingLifecycle::Acknowledged);
    assert_eq!(
        acked.acknowledgement_reason.as_deref(),
        Some("accepted for this workspace")
    );

    let (_, history) = db.get_finding(id).unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(
        history[1].reason.as_deref(),
        Some(HISTORY_REASON_ACKNOWLEDGED)
    );
    assert_eq!(history[1].lifecycle, FindingLifecycle::Acknowledged);
    assert!(history[1].scan_id.is_none());
    let ack_acts: Vec<_> = db
        .list_activity(Some(ActivityKind::FindingAcknowledged), None, None)
        .unwrap()
        .items;
    assert_eq!(ack_acts.len(), 1);
    assert_eq!(
        ack_acts[0].sanitized_summary,
        format!("Finding acknowledged: {rule}")
    );

    // Repeating the identical acknowledgement is idempotent (no new history/activity).
    let acked_again = db
        .acknowledge_finding(
            id,
            "accepted for this workspace",
            now + Duration::minutes(2),
        )
        .unwrap();
    assert_eq!(acked_again.lifecycle, FindingLifecycle::Acknowledged);
    assert_eq!(db.get_finding(id).unwrap().1.len(), 2);
    assert_eq!(
        db.list_activity(Some(ActivityKind::FindingAcknowledged), None, None)
            .unwrap()
            .items
            .len(),
        1
    );

    // Non-material repeat scan preserves acknowledgement and does not add history.
    let t1 = now + Duration::hours(1);
    let mut c2 = clean_commit(t1);
    let mut o2 = obs("fp-env", rule, Severity::Medium, &["env:mode=0644"]);
    o2.title = "Renamed title".into();
    c2.observed_findings = vec![o2];
    let r2 = db.commit_scan(&c2).unwrap();
    assert_eq!(r2.updated, vec![id]);
    assert!(r2.opened.is_empty());
    let (f2, h2) = db.get_finding(id).unwrap();
    assert_eq!(f2.lifecycle, FindingLifecycle::Acknowledged);
    assert_eq!(
        f2.acknowledgement_reason.as_deref(),
        Some("accepted for this workspace")
    );
    assert_eq!(f2.last_seen, t1);
    assert_eq!(h2.len(), 2);

    // Material evidence change reopens even while acknowledged.
    let t2 = now + Duration::hours(2);
    let mut c3 = clean_commit(t2);
    c3.observed_findings = vec![obs("fp-env", rule, Severity::Medium, &["env:mode=0600"])];
    let r3 = db.commit_scan(&c3).unwrap();
    assert_eq!(r3.opened, vec![id]);
    assert!(r3.updated.is_empty());
    let (f3, h3) = db.get_finding(id).unwrap();
    assert_eq!(f3.lifecycle, FindingLifecycle::Open);
    assert!(f3.acknowledgement_reason.is_none());
    assert_eq!(f3.evidence_refs, vec!["env:mode=0600".to_string()]);
    assert_eq!(h3.len(), 3);
    assert_eq!(
        h3[2].reason.as_deref(),
        Some(HISTORY_REASON_MATERIAL_CHANGE)
    );
    assert_eq!(h3[2].lifecycle, FindingLifecycle::Open);
    let reopened: Vec<_> = db
        .list_activity(Some(ActivityKind::FindingOpened), None, None)
        .unwrap()
        .items;
    assert!(
        reopened
            .iter()
            .any(|a| a.sanitized_summary == format!("Finding reopened: {rule} (material change)"))
    );

    // Material severity change also reopens an acknowledged finding.
    db.acknowledge_finding(id, "risk accepted", t2 + Duration::minutes(1))
        .unwrap();
    let t3 = t2 + Duration::hours(1);
    let mut c4 = clean_commit(t3);
    c4.observed_findings = vec![obs("fp-env", rule, Severity::High, &["env:mode=0600"])];
    let r4 = db.commit_scan(&c4).unwrap();
    assert_eq!(r4.opened, vec![id]);
    let (f4, h4) = db.get_finding(id).unwrap();
    assert_eq!(f4.lifecycle, FindingLifecycle::Open);
    assert_eq!(f4.severity, Severity::High);
    assert!(f4.acknowledgement_reason.is_none());
    assert_eq!(
        h4.last().unwrap().reason.as_deref(),
        Some(HISTORY_REASON_MATERIAL_CHANGE)
    );
}

#[test]
fn authoritative_negative_resolves_and_positive_reopens_same_id() {
    let (_dir, db) = open_db();
    let now = t0();
    let rule = "system.gatekeeper.disabled";
    let fp = "fp-gk";

    let mut c1 = clean_commit(now);
    c1.observed_findings = vec![obs(fp, rule, Severity::High, &["gatekeeper=disabled"])];
    let id = db.commit_scan(&c1).unwrap().opened[0];

    // Next scan: rule evaluated authoritatively negative, finding not emitted.
    let t1 = now + Duration::hours(1);
    let mut c2 = clean_commit(t1);
    c2.evaluated_rules = vec![ev(rule, 1, true)];
    let r2 = db.commit_scan(&c2).unwrap();
    assert_eq!(r2.resolved, vec![id]);
    assert!(r2.opened.is_empty() && r2.updated.is_empty());
    assert_eq!(r2.stale, 0);

    let (f2, h2) = db.get_finding(id).unwrap();
    assert_eq!(f2.lifecycle, FindingLifecycle::Resolved);
    assert_eq!(f2.resolved_at, Some(t1));
    assert_eq!(
        f2.resolved_reason.as_deref(),
        Some(RESOLVED_REASON_AUTHORITATIVE_NEGATIVE)
    );
    assert_eq!(
        f2.last_seen, now,
        "resolution does not fabricate a positive observation"
    );
    assert_eq!(h2.len(), 2);
    assert_eq!(
        h2[1].reason.as_deref(),
        Some(RESOLVED_REASON_AUTHORITATIVE_NEGATIVE)
    );
    assert_eq!(h2[1].lifecycle, FindingLifecycle::Resolved);
    assert_eq!(h2[1].scan_id, Some(c2.scan.id));
    assert_eq!(h2[1].observed_at, t1);
    let resolved_acts: Vec<_> = db
        .list_activity(Some(ActivityKind::FindingResolved), None, None)
        .unwrap()
        .items;
    assert_eq!(resolved_acts.len(), 1);
    assert_eq!(
        resolved_acts[0].sanitized_summary,
        format!("Finding resolved: {rule} (authoritative negative)")
    );

    // Another negative scan leaves the resolved finding untouched.
    let t2 = t1 + Duration::hours(1);
    let mut c3 = clean_commit(t2);
    c3.evaluated_rules = vec![ev(rule, 1, true)];
    let r3 = db.commit_scan(&c3).unwrap();
    assert!(r3.resolved.is_empty());
    assert!(r3.opened.is_empty() && r3.updated.is_empty());
    assert_eq!(r3.stale, 0);
    assert_eq!(db.get_finding(id).unwrap().1.len(), 2);

    // Positive again reopens the same finding id and clears resolution fields.
    let t3 = t2 + Duration::hours(1);
    let mut c4 = clean_commit(t3);
    c4.observed_findings = vec![obs(fp, rule, Severity::High, &["gatekeeper=disabled"])];
    let r4 = db.commit_scan(&c4).unwrap();
    assert_eq!(r4.opened, vec![id]);
    let (f4, h4) = db.get_finding(id).unwrap();
    assert_eq!(f4.lifecycle, FindingLifecycle::Open);
    assert!(f4.resolved_at.is_none() && f4.resolved_reason.is_none());
    assert_eq!(f4.first_seen, now);
    assert_eq!(f4.last_seen, t3);
    assert_eq!(h4.len(), 3);
    assert_eq!(h4[2].reason.as_deref(), Some(HISTORY_REASON_REOPENED));
    assert_eq!(h4[2].lifecycle, FindingLifecycle::Open);
    assert_eq!(h4[2].scan_id, Some(c4.scan.id));
    assert_eq!(db.diagnostics().unwrap().findings_count, 1);
}

#[test]
fn non_authoritative_missing_or_wrong_version_rule_never_resolves() {
    let (_dir, db) = open_db();
    let now = t0();
    let rule = "system.filevault.disabled";

    let mut c1 = clean_commit(now);
    c1.observed_findings = vec![obs(
        "fp-filevault",
        rule,
        Severity::High,
        &["system:filevault"],
    )];
    c1.evaluated_rules = vec![ev(rule, 1, false)];
    let id = db.commit_scan(&c1).unwrap().opened[0];

    // Non-authoritative evaluation.
    let t1 = now + Duration::hours(1);
    let mut c2 = clean_commit(t1);
    c2.evaluated_rules = vec![ev(rule, 1, false)];
    let r2 = db.commit_scan(&c2).unwrap();
    assert!(r2.resolved.is_empty());
    assert_eq!(r2.stale, 1);
    let (f2, h2) = db.get_finding(id).unwrap();
    assert_eq!(f2.lifecycle, FindingLifecycle::Open);
    assert_eq!(f2.coverage_status, CoverageStatus::Complete);
    assert_eq!(f2.last_seen, now);
    assert_eq!(h2.len(), 1);

    // Rule missing entirely.
    let t2 = t1 + Duration::hours(1);
    let c3 = clean_commit(t2);
    let r3 = db.commit_scan(&c3).unwrap();
    assert!(r3.resolved.is_empty());
    assert_eq!(r3.stale, 1);
    let f3 = db.get_finding(id).unwrap().0;
    assert_eq!(f3.lifecycle, FindingLifecycle::Open);
    assert_eq!(f3.coverage_status, CoverageStatus::Complete);

    // Authoritative negative for a different rule version does not match.
    let t3 = t2 + Duration::hours(1);
    let mut c4 = clean_commit(t3);
    c4.evaluated_rules = vec![ev(rule, 2, true)];
    let r4 = db.commit_scan(&c4).unwrap();
    assert!(r4.resolved.is_empty());
    assert_eq!(r4.stale, 1);
    let f4 = db.get_finding(id).unwrap().0;
    assert_eq!(f4.lifecycle, FindingLifecycle::Open);
    assert_eq!(f4.coverage_status, CoverageStatus::Complete);

    // Authoritative negative but degraded collector coverage: never resolves.
    let t4 = t3 + Duration::hours(1);
    let mut c5 = clean_commit(t4);
    c5.scan.state = ScanState::Partial;
    let mut denied = cov("sys.posture", CoverageStatus::Denied, t4);
    denied.reason_code = Some("TCC".into());
    c5.coverage = vec![denied];
    c5.evaluated_rules = vec![ev(rule, 1, true)];
    let r5 = db.commit_scan(&c5).unwrap();
    assert!(r5.resolved.is_empty());
    assert_eq!(r5.stale, 1);
    let (f5, h5) = db.get_finding(id).unwrap();
    assert_eq!(f5.lifecycle, FindingLifecycle::Open);
    assert_eq!(
        f5.coverage_status,
        CoverageStatus::Partial,
        "degraded coverage marks stale finding partial"
    );
    assert_eq!(
        h5.len(),
        1,
        "coverage marking is not a lifecycle history event"
    );

    // Clean authoritative negative finally resolves.
    let t5 = t4 + Duration::hours(1);
    let mut c6 = clean_commit(t5);
    c6.evaluated_rules = vec![ev(rule, 1, true)];
    let r6 = db.commit_scan(&c6).unwrap();
    assert_eq!(r6.resolved, vec![id]);
    let f6 = db.get_finding(id).unwrap().0;
    assert_eq!(f6.lifecycle, FindingLifecycle::Resolved);
    assert_eq!(
        f6.resolved_reason.as_deref(),
        Some(RESOLVED_REASON_AUTHORITATIVE_NEGATIVE)
    );
    assert_eq!(f6.coverage_status, CoverageStatus::Complete);
}

#[test]
fn failed_scan_blocks_resolution_other_rule_partial_does_not() {
    let (_dir, db) = open_db();
    let now = t0();
    let rule_a = "system.filevault.disabled";
    let rule_b = "system.gatekeeper.disabled";

    let mut c1 = clean_commit(now);
    c1.observed_findings = vec![
        obs("fp-a", rule_a, Severity::Medium, &["a"]),
        obs("fp-b", rule_b, Severity::High, &["b"]),
    ];
    let r1 = db.commit_scan(&c1).unwrap();
    assert_eq!(r1.opened.len(), 2);
    let (id_a, id_b) = {
        let all = db.list_findings(&FindingFilter::default()).unwrap().items;
        let find = |fp: &str| {
            all.iter()
                .find(|i| i.finding.fingerprint == fp)
                .unwrap()
                .finding
                .id
        };
        (find("fp-a"), find("fp-b"))
    };

    // Scan 2: A authoritatively negative, B re-observed with partial coverage.
    // A resolves on its own rule's authoritative negative (ADR 0002 per-rule
    // semantics); B's degraded observation does not fence unrelated rules.
    let t1 = now + Duration::hours(1);
    let mut c2 = clean_commit(t1);
    let mut b_partial = obs("fp-b", rule_b, Severity::High, &["b"]);
    b_partial.coverage_status = CoverageStatus::Partial;
    c2.observed_findings = vec![b_partial];
    c2.evaluated_rules = vec![ev(rule_a, 1, true), ev(rule_b, 1, false)];
    let r2 = db.commit_scan(&c2).unwrap();
    assert_eq!(r2.resolved, vec![id_a]);
    assert_eq!(r2.stale, 0);
    assert_eq!(r2.updated, vec![id_b]);
    let (fa, ha) = db.get_finding(id_a).unwrap();
    assert_eq!(fa.lifecycle, FindingLifecycle::Resolved);
    assert_eq!(fa.coverage_status, CoverageStatus::Complete);
    assert_eq!(ha.len(), 2);
    let fb = db.get_finding(id_b).unwrap().0;
    assert_eq!(fb.lifecycle, FindingLifecycle::Open);
    assert_eq!(fb.coverage_status, CoverageStatus::Partial);
    let partial_acts: Vec<_> = db
        .list_activity(Some(ActivityKind::ScanPartial), None, None)
        .unwrap()
        .items;
    assert_eq!(partial_acts.len(), 1);

    // Scan 3: Failed state with all coverage marked complete still fences resolution.
    let t2 = t1 + Duration::hours(1);
    let mut c3 = clean_commit(t2);
    c3.scan.state = ScanState::Failed;
    c3.evaluated_rules = vec![ev(rule_a, 1, true), ev(rule_b, 1, true)];
    let r3 = db.commit_scan(&c3).unwrap();
    assert!(r3.resolved.is_empty());
    // Only B is still active (A resolved in scan 2); the Failed scan fences B.
    assert_eq!(r3.stale, 1);
    assert_eq!(
        db.get_finding(id_a).unwrap().0.lifecycle,
        FindingLifecycle::Resolved
    );
    assert_eq!(
        db.get_finding(id_b).unwrap().0.lifecycle,
        FindingLifecycle::Open
    );
    assert_eq!(
        db.get_finding(id_a).unwrap().0.coverage_status,
        CoverageStatus::Complete
    );
    assert_eq!(
        db.get_finding(id_b).unwrap().0.coverage_status,
        CoverageStatus::Partial
    );

    // Scan 4: clean scan resolves the remaining finding (B).
    let t3 = t2 + Duration::hours(1);
    let mut c4 = clean_commit(t3);
    c4.evaluated_rules = vec![ev(rule_a, 1, true), ev(rule_b, 1, true)];
    let r4 = db.commit_scan(&c4).unwrap();
    assert_eq!(r4.resolved.len(), 1);
    assert!(r4.resolved.contains(&id_b) && !r4.resolved.contains(&id_a));
    assert_eq!(r4.stale, 0);
}

#[test]
fn suppression_preserved_until_expiry_and_validation() {
    let (_dir, db) = open_db();
    let now = t0();
    let rule = "credential.ssh.permissions";

    let mut c1 = clean_commit(now);
    c1.observed_findings = vec![obs("fp-ssh", rule, Severity::High, &["ssh.mode=0644"])];
    let id = db.commit_scan(&c1).unwrap().opened[0];

    // Validation failures leave the finding Open.
    let valid_until = now + Duration::days(10);
    for bad_reason in [
        "",
        "because",
        "accepted",
        "ACCEPTED_RISK",
        "accepted_risk ",
        "temporary",
    ] {
        let err = db
            .suppress_finding(id, bad_reason, valid_until, now)
            .unwrap_err();
        assert!(
            matches!(err, Error::Validation(_)),
            "reason {bad_reason:?} => {err:?}"
        );
    }
    assert!(matches!(
        db.suppress_finding(id, "accepted_risk", now, now),
        Err(Error::Validation(_))
    ));
    assert!(matches!(
        db.suppress_finding(id, "accepted_risk", now - Duration::seconds(1), now),
        Err(Error::Validation(_))
    ));
    assert!(matches!(
        db.suppress_finding(id, "accepted_risk", now + Duration::days(366), now),
        Err(Error::Validation(_))
    ));
    let over_limit = db.suppress_finding(
        id,
        "accepted_risk",
        now + Duration::days(365) + Duration::seconds(1),
        now,
    );
    assert!(matches!(over_limit, Err(Error::Validation(_))));
    assert_eq!(
        db.get_finding(id).unwrap().0.lifecycle,
        FindingLifecycle::Open
    );
    assert!(matches!(
        db.suppress_finding(FindingId::new(), "accepted_risk", valid_until, now),
        Err(Error::NotFound(_))
    ));

    // Max allowed expiry (exactly 365 days) works with each allowlisted reason.
    let until = valid_until;
    let suppressed = db
        .suppress_finding(id, "accepted_risk", until, now)
        .unwrap();
    assert_eq!(suppressed.lifecycle, FindingLifecycle::Suppressed);
    assert_eq!(
        suppressed.suppression_reason.as_deref(),
        Some("accepted_risk")
    );
    assert_eq!(suppressed.suppression_until, Some(until));
    assert!(suppressed.acknowledgement_reason.is_none());
    assert!(suppressed.resolved_at.is_none());
    let (_, h) = db.get_finding(id).unwrap();
    assert_eq!(h.len(), 2);
    assert_eq!(h[1].reason.as_deref(), Some(HISTORY_REASON_SUPPRESSED));
    assert_eq!(h[1].lifecycle, FindingLifecycle::Suppressed);
    let sup_acts: Vec<_> = db
        .list_activity(Some(ActivityKind::FindingSuppressed), None, None)
        .unwrap()
        .items;
    assert_eq!(sup_acts.len(), 1);
    assert_eq!(
        sup_acts[0].sanitized_summary,
        format!("Finding suppressed: {rule}")
    );

    // Acknowledge is rejected while suppressed.
    assert!(matches!(
        db.acknowledge_finding(id, "trying ack", now + Duration::minutes(1)),
        Err(Error::InvalidState(_))
    ));

    // Positive with material change before expiry: suppression preserved, history notes material change.
    let t1 = now + Duration::days(1);
    let mut c2 = clean_commit(t1);
    c2.observed_findings = vec![obs("fp-ssh", rule, Severity::Critical, &["ssh.mode=0640"])];
    let r2 = db.commit_scan(&c2).unwrap();
    assert_eq!(r2.updated, vec![id]);
    assert!(r2.opened.is_empty());
    let (f2, h2) = db.get_finding(id).unwrap();
    assert_eq!(f2.lifecycle, FindingLifecycle::Suppressed);
    assert_eq!(f2.suppression_reason.as_deref(), Some("accepted_risk"));
    assert_eq!(f2.suppression_until, Some(until));
    assert_eq!(f2.severity, Severity::Critical);
    assert_eq!(h2.len(), 3);
    assert_eq!(
        h2[2].reason.as_deref(),
        Some(HISTORY_REASON_MATERIAL_CHANGE)
    );
    assert_eq!(h2[2].lifecycle, FindingLifecycle::Suppressed);

    // Positive, unchanged, still suppressed before expiry: no new history.
    let t2 = now + Duration::days(5);
    let mut c3 = clean_commit(t2);
    c3.observed_findings = vec![obs("fp-ssh", rule, Severity::Critical, &["ssh.mode=0640"])];
    let r3 = db.commit_scan(&c3).unwrap();
    assert_eq!(r3.updated, vec![id]);
    let (f3, h3) = db.get_finding(id).unwrap();
    assert_eq!(f3.lifecycle, FindingLifecycle::Suppressed);
    assert_eq!(h3.len(), 3);
    assert_eq!(f3.last_seen, t2);

    // At exactly suppression_until (<= now) a still-positive finding reopens.
    let t3 = until;
    let mut c4 = clean_commit(t3);
    c4.observed_findings = vec![obs("fp-ssh", rule, Severity::Critical, &["ssh.mode=0640"])];
    let r4 = db.commit_scan(&c4).unwrap();
    assert_eq!(r4.opened, vec![id]);
    assert!(r4.updated.is_empty());
    let (f4, h4) = db.get_finding(id).unwrap();
    assert_eq!(f4.lifecycle, FindingLifecycle::Open);
    assert!(f4.suppression_reason.is_none());
    assert!(f4.suppression_until.is_none());
    assert_eq!(h4.len(), 4);
    assert_eq!(
        h4[3].reason.as_deref(),
        Some(HISTORY_REASON_SUPPRESSION_EXPIRED)
    );
    assert_eq!(h4[3].lifecycle, FindingLifecycle::Open);
    let opened: Vec<_> = db
        .list_activity(Some(ActivityKind::FindingOpened), None, None)
        .unwrap()
        .items;
    assert!(opened.iter().any(|a| {
        a.sanitized_summary == format!("Finding reopened: {rule} (suppression expired)")
    }));

    // Expired suppression on a scan where the finding is not positive stays open
    // only via authoritative negative resolution.
    db.suppress_finding(id, "temporary_mitigation", t3 + Duration::days(1), t3)
        .unwrap();
    let t4 = t3 + Duration::days(2);
    let mut c5 = clean_commit(t4);
    c5.evaluated_rules = vec![ev(rule, 1, true)];
    let r5 = db.commit_scan(&c5).unwrap();
    assert_eq!(r5.resolved, vec![id]);
    let f5 = db.get_finding(id).unwrap().0;
    assert_eq!(f5.lifecycle, FindingLifecycle::Resolved);
    assert!(f5.suppression_until.is_none() && f5.suppression_reason.is_none());
    assert!(matches!(
        db.suppress_finding(id, "compensating_control", t4 + Duration::days(1), t4),
        Err(Error::InvalidState(_))
    ));
    assert!(matches!(
        db.acknowledge_finding(id, "nope", t4 + Duration::minutes(1)),
        Err(Error::InvalidState(_))
    ));
}

#[test]
fn acknowledge_validation_and_allowlisted_reasons() {
    let (_dir, db) = open_db();
    let now = t0();
    let mut c1 = clean_commit(now);
    c1.observed_findings = vec![obs(
        "fp-ack",
        "agent.permission.permissive",
        Severity::High,
        &["mode=permissive"],
    )];
    let id = db.commit_scan(&c1).unwrap().opened[0];

    for bad in ["", "   ", "bad\nline", "bad\tline"] {
        assert!(matches!(
            db.acknowledge_finding(id, bad, now + Duration::minutes(1)),
            Err(Error::Validation(_))
        ));
    }
    let long = "a".repeat(257);
    assert!(matches!(
        db.acknowledge_finding(id, &long, now + Duration::minutes(1)),
        Err(Error::Validation(_))
    ));
    assert!(matches!(
        db.acknowledge_finding(FindingId::new(), "valid reason", now),
        Err(Error::NotFound(_))
    ));

    let max = "a".repeat(256);
    let f = db
        .acknowledge_finding(id, &max, now + Duration::minutes(1))
        .unwrap();
    assert_eq!(f.acknowledgement_reason.as_deref(), Some(max.as_str()));

    // Every documented suppression reason is accepted.
    for reason in SUPPRESSION_REASONS {
        let t = now + Duration::minutes(2);
        let s = db
            .suppress_finding(id, reason, t + Duration::days(1), t)
            .unwrap();
        assert_eq!(s.suppression_reason.as_deref(), Some(*reason));
        // Back to open by expiry for the next iteration.
        let tp = t + Duration::days(2);
        let mut c = clean_commit(tp);
        c.observed_findings = vec![obs(
            "fp-ack",
            "agent.permission.permissive",
            Severity::High,
            &["mode=permissive"],
        )];
        // Re-acknowledging isn't needed; just validate state accepted.
        let _ = c;
        db.acknowledge_finding(id, "cleanup", tp).ok();
        // Suppressed cannot be acked; wait for expiry via commit instead.
        let mut ce = clean_commit(tp);
        ce.observed_findings = vec![obs(
            "fp-ack",
            "agent.permission.permissive",
            Severity::High,
            &["mode=permissive"],
        )];
        db.commit_scan(&ce).unwrap();
    }
}

#[test]
fn withdrawn_advisory_resolves_only_exact_matching_advisory_findings() {
    let (_dir, db) = open_db();
    let now = t0();
    let mut c1 = clean_commit(now);
    c1.observed_findings = vec![
        obs(
            "fp-adv1",
            "toolchain.advisory.affected",
            Severity::High,
            &["advisory:osv:GHSA-1", "ecosystem=npm"],
        ),
        obs(
            "fp-adv2",
            "editor.extension.advisory",
            Severity::Medium,
            &["advisory:osv:GHSA-2"],
        ),
        obs(
            "fp-adv3",
            "toolchain.advisory.affected",
            Severity::High,
            &["advisory:github_advisory:GHSA-1"],
        ),
        obs(
            "fp-adv4",
            "toolchain.advisory.affected",
            Severity::High,
            &["advisory:osv:GHSA-1-extra"],
        ),
        obs(
            "fp-other",
            "credential.env.permissions",
            Severity::Medium,
            &["advisory:osv:GHSA-1"],
        ),
    ];
    let r1 = db.commit_scan(&c1).unwrap();
    let id_by_fp = |fp: &str| -> FindingId {
        let page = db.list_findings(&FindingFilter::default()).unwrap();
        page.items
            .into_iter()
            .find(|i| i.finding.fingerprint == fp)
            .unwrap()
            .finding
            .id
    };
    let id_adv1 = id_by_fp("fp-adv1");
    let id_adv2 = id_by_fp("fp-adv2");
    let id_adv3 = id_by_fp("fp-adv3");
    let id_adv4 = id_by_fp("fp-adv4");
    let id_other = id_by_fp("fp-other");
    assert_eq!(r1.opened.len(), 5);
    let (_, h_before) = db.get_finding(id_adv1).unwrap();
    assert_eq!(h_before.len(), 1);

    let t1 = now + Duration::hours(1);
    let resolved = db
        .resolve_withdrawn_advisory(AdvisorySource::Osv, "GHSA-1", t1)
        .unwrap();
    assert_eq!(resolved, vec![id_adv1]);

    let (f1, h1) = db.get_finding(id_adv1).unwrap();
    assert_eq!(f1.lifecycle, FindingLifecycle::Resolved);
    assert_eq!(f1.resolved_at, Some(t1));
    assert_eq!(
        f1.resolved_reason.as_deref(),
        Some(RESOLVED_REASON_SOURCE_WITHDRAWN)
    );
    assert_eq!(h1.len(), 2);
    assert_eq!(
        h1[1].reason.as_deref(),
        Some(RESOLVED_REASON_SOURCE_WITHDRAWN)
    );
    assert_eq!(h1[1].lifecycle, FindingLifecycle::Resolved);
    assert_eq!(h1[1].observed_at, t1);
    assert!(h1[1].scan_id.is_none());

    for untouched in [id_adv2, id_adv3, id_adv4, id_other] {
        let (f, h) = db.get_finding(untouched).unwrap();
        assert_eq!(f.lifecycle, FindingLifecycle::Open);
        assert!(f.resolved_at.is_none() && f.resolved_reason.is_none());
        assert_eq!(h.len(), 1);
    }

    let acts: Vec<_> = db
        .list_activity(Some(ActivityKind::FindingResolved), None, None)
        .unwrap()
        .items;
    assert_eq!(acts.len(), 1);
    assert_eq!(
        acts[0].sanitized_summary,
        "Finding resolved: toolchain.advisory.affected (advisory withdrawn)"
    );
    assert_eq!(
        acts[0].related_id.as_deref(),
        Some(id_adv1.to_string().as_str())
    );

    // Idempotent / unknown advisory / already-resolved findings untouched.
    let later = t1 + Duration::minutes(5);
    assert!(
        db.resolve_withdrawn_advisory(AdvisorySource::Osv, "GHSA-1", later)
            .unwrap()
            .is_empty()
    );
    assert!(
        db.resolve_withdrawn_advisory(AdvisorySource::Osv, "GHSA-UNKNOWN", later)
            .unwrap()
            .is_empty()
    );
    assert_eq!(db.get_finding(id_adv1).unwrap().0.resolved_at, Some(t1));

    // Same source_id from a different source resolves only its own finding.
    let resolved3 = db
        .resolve_withdrawn_advisory(AdvisorySource::GitHubAdvisory, "GHSA-1", later)
        .unwrap();
    assert_eq!(resolved3, vec![id_adv3]);
    assert_eq!(
        db.get_finding(id_adv3)
            .unwrap()
            .0
            .resolved_reason
            .as_deref(),
        Some(RESOLVED_REASON_SOURCE_WITHDRAWN)
    );

    // Editor advisory finding resolves through the editor rule as well.
    let resolved2 = db
        .resolve_withdrawn_advisory(AdvisorySource::Osv, "GHSA-2", later)
        .unwrap();
    assert_eq!(resolved2, vec![id_adv2]);
    assert_eq!(
        db.get_finding(id_other).unwrap().0.lifecycle,
        FindingLifecycle::Open
    );

    assert!(matches!(
        db.resolve_withdrawn_advisory(AdvisorySource::Osv, "bad\nid", later),
        Err(Error::Validation(_))
    ));
    assert!(matches!(
        db.resolve_withdrawn_advisory(AdvisorySource::Osv, "", later),
        Err(Error::Validation(_))
    ));
}

// ---------------------------------------------------------------------------
// Findings list filtering / pagination
// ---------------------------------------------------------------------------

#[test]
fn findings_list_filters_pagination_and_generation_cursors() {
    let (_dir, db) = open_db();
    let now = t0();
    let mut c1 = clean_commit(now);
    c1.observed_findings = vec![
        obs(
            "fp-cred",
            "credential.env.permissions",
            Severity::High,
            &["env:mode=0644"],
        ),
        obs(
            "fp-agent",
            "agent.permission.permissive",
            Severity::High,
            &["mode=permissive"],
        ),
        obs(
            "fp-tool",
            "toolchain.advisory.affected",
            Severity::Medium,
            &["advisory:osv:GHSA-1"],
        ),
        obs(
            "fp-editor",
            "editor.extension.advisory",
            Severity::Medium,
            &["advisory:osv:GHSA-2"],
        ),
        obs(
            "fp-sys",
            "system.filevault.disabled",
            Severity::Medium,
            &["filevault=disabled"],
        ),
        obs("fp-other", "vendor.custom.rule", Severity::Low, &["custom"]),
    ];
    let r1 = db.commit_scan(&c1).unwrap();
    assert_eq!(r1.generation, 1);
    assert_eq!(r1.opened.len(), 6);

    let all = db.list_findings(&FindingFilter::default()).unwrap();
    assert_eq!(all.items.len(), 6);
    assert!(all.next_cursor.is_none());
    let ids: Vec<String> = all.items.iter().map(|i| i.finding.id.to_string()).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted, "ordered by id ASC");

    let cred = all
        .items
        .iter()
        .find(|i| i.finding.rule_id == "credential.env.permissions")
        .unwrap();
    assert_eq!(
        cred.summary,
        "Synthetic summary for credential.env.permissions"
    );
    assert_eq!(
        cred.guidance_id.as_deref(),
        Some("review_agent_permissions")
    );
    assert_eq!(cred.first_seen, now);
    assert_eq!(cred.finding.last_seen, now);
    assert_eq!(cred.finding.rule_version, 1);
    assert_eq!(cred.finding.severity, Severity::High);
    assert_eq!(cred.finding.lifecycle, FindingLifecycle::Open);
    assert!(cred.acknowledgement_reason.is_none());
    assert!(cred.resolved_at.is_none() && cred.resolved_reason.is_none());
    assert!(cred.suppression_until.is_none());
    let json = serde_json::to_value(cred).unwrap();
    assert!(json.get("id").is_some());
    assert!(json.get("rule_id").is_some());
    assert!(json.get("summary").is_some());
    assert!(json.get("guidance_id").is_some());
    assert!(json.get("first_seen").is_some());
    assert!(
        json.get("finding").is_none(),
        "FindingSummary fields are flattened"
    );

    let rules = |filter: FindingFilter| -> Vec<String> {
        let mut v: Vec<String> = db
            .list_findings(&filter)
            .unwrap()
            .items
            .into_iter()
            .map(|i| i.finding.rule_id)
            .collect();
        v.sort();
        v
    };
    assert_eq!(
        rules(FindingFilter {
            category: Some(FindingCategory::SecretExposure),
            ..Default::default()
        }),
        vec!["credential.env.permissions"]
    );
    assert_eq!(
        rules(FindingFilter {
            category: Some(FindingCategory::Agent),
            ..Default::default()
        }),
        vec!["agent.permission.permissive"]
    );
    assert_eq!(
        rules(FindingFilter {
            category: Some(FindingCategory::Toolchain),
            ..Default::default()
        }),
        vec!["editor.extension.advisory", "toolchain.advisory.affected"]
    );
    assert_eq!(
        rules(FindingFilter {
            category: Some(FindingCategory::Advisory),
            ..Default::default()
        }),
        vec!["editor.extension.advisory", "toolchain.advisory.affected"]
    );
    assert_eq!(
        rules(FindingFilter {
            category: Some(FindingCategory::System),
            ..Default::default()
        }),
        vec!["system.filevault.disabled"]
    );
    assert_eq!(
        rules(FindingFilter {
            category: Some(FindingCategory::Other),
            ..Default::default()
        }),
        vec!["vendor.custom.rule"]
    );
    assert_eq!(
        rules(FindingFilter {
            severity: Some(Severity::High),
            ..Default::default()
        }),
        vec!["agent.permission.permissive", "credential.env.permissions"]
    );
    assert_eq!(
        rules(FindingFilter {
            severity: Some(Severity::Low),
            ..Default::default()
        }),
        vec!["vendor.custom.rule"]
    );
    assert_eq!(
        rules(FindingFilter {
            state: Some(FindingStateFilter::Open),
            ..Default::default()
        })
        .len(),
        6
    );
    assert!(
        rules(FindingFilter {
            state: Some(FindingStateFilter::Acknowledged),
            ..Default::default()
        })
        .is_empty()
    );
    assert_eq!(
        rules(FindingFilter {
            state: Some(FindingStateFilter::All),
            ..Default::default()
        })
        .len(),
        6
    );

    // Acknowledge one finding and filter by state.
    db.acknowledge_finding(
        cred.finding.id,
        "known workspace",
        now + Duration::minutes(1),
    )
    .unwrap();
    assert_eq!(
        rules(FindingFilter {
            state: Some(FindingStateFilter::Acknowledged),
            ..Default::default()
        }),
        vec!["credential.env.permissions"]
    );
    assert_eq!(
        rules(FindingFilter {
            state: Some(FindingStateFilter::Open),
            ..Default::default()
        })
        .len(),
        5
    );

    // Pagination with limit 2: three pages, IDs exactly match full sorted list.
    let mut seen: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let page = db
            .list_findings(&FindingFilter {
                cursor: cursor.clone(),
                limit: Some(2),
                ..Default::default()
            })
            .unwrap();
        pages += 1;
        assert!(page.items.len() <= 2);
        for item in &page.items {
            seen.push(item.finding.id.to_string());
        }
        match page.next_cursor {
            Some(next) => {
                assert!(next.starts_with("1:"));
                // Cursor embeds the last returned item's id.
                assert!(next.ends_with(&page.items.last().unwrap().finding.id.to_string()));
                cursor = Some(next);
            }
            None => break,
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(seen, ids);

    // Filter + pagination.
    let p1 = db
        .list_findings(&FindingFilter {
            severity: Some(Severity::High),
            limit: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(p1.items.len(), 1);
    let cur = p1.next_cursor.clone().unwrap();
    let p2 = db
        .list_findings(&FindingFilter {
            severity: Some(Severity::High),
            limit: Some(1),
            cursor: Some(cur),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(p2.items.len(), 1);
    assert_ne!(p1.items[0].finding.id, p2.items[0].finding.id);
    assert!(p2.next_cursor.is_none());

    // Validation failures.
    for bad_limit in [Some(0), Some(101), Some(u32::MAX)] {
        assert!(matches!(
            db.list_findings(&FindingFilter {
                limit: bad_limit,
                ..Default::default()
            }),
            Err(Error::Validation(_))
        ));
    }
    for bad_cursor in ["nope", "1:", ":abc", "x:abc", "1:a:b"] {
        let res = db.list_findings(&FindingFilter {
            cursor: Some(bad_cursor.into()),
            ..Default::default()
        });
        assert!(
            matches!(res, Err(Error::Validation(_))),
            "cursor {bad_cursor:?} => {res:?}"
        );
    }
    let first_id = ids[0].clone();
    assert!(matches!(
        db.list_findings(&FindingFilter {
            cursor: Some(format!("999:{first_id}")),
            ..Default::default()
        }),
        Err(Error::StaleCursor)
    ));

    // New scan bumps generation: old-generation cursor is stale, new works.
    let t1 = now + Duration::hours(1);
    let c2 = clean_commit(t1);
    db.commit_scan(&c2).unwrap();
    assert!(matches!(
        db.list_findings(&FindingFilter {
            cursor: Some(format!("1:{first_id}")),
            ..Default::default()
        }),
        Err(Error::StaleCursor)
    ));
    let fresh = db
        .list_findings(&FindingFilter {
            limit: Some(5),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(fresh.items.len(), 5);
    let next = fresh.next_cursor.clone().unwrap();
    assert!(next.starts_with("2:"));
    let tail = db
        .list_findings(&FindingFilter {
            cursor: Some(next),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(tail.items.len(), 1);
    assert!(tail.next_cursor.is_none());
}

// ---------------------------------------------------------------------------
// Inventory pagination
// ---------------------------------------------------------------------------

#[test]
fn inventory_filters_pagination_and_cursors() {
    let (_dir, db) = open_db();
    let now = t0();
    let mut c1 = clean_commit(now);
    c1.assets = vec![
        asset(1, AssetKind::Package, Some("npm"), "alpha", now),
        asset(2, AssetKind::Package, Some("npm"), "beta", now),
        asset(3, AssetKind::Tool, Some("cargo"), "gamma", now),
        asset(4, AssetKind::Extension, Some("vscode"), "delta", now),
        asset(5, AssetKind::Runtime, Some("node"), "epsilon", now),
    ];
    db.commit_scan(&c1).unwrap();

    let all = db.list_inventory(None, None, None, None).unwrap();
    assert_eq!(all.items.len(), 5);
    let ids: Vec<String> = all.items.iter().map(|a| a.id.to_string()).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted, "ordered by id ASC");
    assert!(all.next_cursor.is_none());

    // Pagination limit 2 -> 2 + 2 + 1.
    let mut seen = Vec::new();
    let mut cursor = None;
    let mut pages = 0;
    loop {
        let page = db.list_inventory(None, None, cursor, Some(2)).unwrap();
        pages += 1;
        for a in &page.items {
            seen.push(a.id.to_string());
        }
        match page.next_cursor {
            Some(next) => {
                assert!(next.starts_with("1:"));
                assert!(next.ends_with(&page.items.last().unwrap().id.to_string()));
                cursor = Some(next);
            }
            None => break,
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(seen, ids);

    // Filters.
    let packages = db
        .list_inventory(Some(AssetKind::Package), None, None, None)
        .unwrap();
    assert_eq!(packages.items.len(), 2);
    assert!(packages.items.iter().all(|a| a.kind == AssetKind::Package));
    let npm = db
        .list_inventory(None, Some("npm".into()), None, None)
        .unwrap();
    assert_eq!(npm.items.len(), 2);
    assert!(
        npm.items
            .iter()
            .all(|a| a.ecosystem.as_deref() == Some("npm"))
    );
    let npm_tools = db
        .list_inventory(Some(AssetKind::Tool), Some("npm".into()), None, None)
        .unwrap();
    assert!(npm_tools.items.is_empty());
    let cargo = db
        .list_inventory(Some(AssetKind::Tool), Some("cargo".into()), None, None)
        .unwrap();
    assert_eq!(cargo.items.len(), 1);
    assert_eq!(cargo.items[0].canonical_name, "gamma");
    assert!(matches!(
        db.list_inventory(None, Some("  ".into()), None, None),
        Err(Error::Validation(_))
    ));

    // Cursor/limit validation.
    for bad_limit in [Some(0), Some(101)] {
        assert!(matches!(
            db.list_inventory(None, None, None, bad_limit),
            Err(Error::Validation(_))
        ));
    }
    for bad_cursor in ["bad", "1:", ":x", "a:b"] {
        assert!(matches!(
            db.list_inventory(None, None, Some(bad_cursor.into()), None),
            Err(Error::Validation(_))
        ));
    }
    let first = ids[0].clone();
    assert!(matches!(
        db.list_inventory(None, None, Some(format!("9:{first}")), None),
        Err(Error::StaleCursor)
    ));

    // Filtered pagination with cursor.
    let p1 = db
        .list_inventory(Some(AssetKind::Package), None, None, Some(1))
        .unwrap();
    assert_eq!(p1.items.len(), 1);
    let p2 = db
        .list_inventory(
            Some(AssetKind::Package),
            None,
            p1.next_cursor.clone(),
            Some(1),
        )
        .unwrap();
    assert_eq!(p2.items.len(), 1);
    assert_ne!(p1.items[0].id, p2.items[0].id);
    assert!(p2.next_cursor.is_none());

    // New scan bumps generation -> old cursor stale, new cursor generation 2.
    let t1 = now + Duration::hours(1);
    db.commit_scan(&clean_commit(t1)).unwrap();
    assert!(matches!(
        db.list_inventory(None, None, Some(format!("1:{first}")), None),
        Err(Error::StaleCursor)
    ));
    let fresh = db.list_inventory(None, None, None, Some(3)).unwrap();
    let next = fresh.next_cursor.clone().unwrap();
    assert!(next.starts_with("2:"));
    let rest = db.list_inventory(None, None, Some(next), None).unwrap();
    assert_eq!(rest.items.len(), 2);
}

// ---------------------------------------------------------------------------
// Activity
// ---------------------------------------------------------------------------

#[test]
fn activity_record_validation_ordering_filters_and_cursors() {
    let (_dir, db) = open_db();
    let now = t0();

    let a0 = db
        .record_activity(ActivityKind::DaemonStarted, None, "  Daemon started  ", now)
        .unwrap();
    assert_eq!(a0.kind, ActivityKind::DaemonStarted);
    assert_eq!(a0.sanitized_summary, "Daemon started");
    assert_eq!(a0.timestamp, now);
    assert!(a0.related_id.is_none());
    assert_ne!(a0.id.0, Uuid::nil());

    let a1 = db
        .record_activity(
            ActivityKind::SettingChanged,
            Some("notifications".into()),
            "Setting updated: notifications",
            now + Duration::minutes(1),
        )
        .unwrap();
    let a2 = db
        .record_activity(
            ActivityKind::DaemonStopped,
            None,
            "Daemon stopped",
            now + Duration::minutes(2),
        )
        .unwrap();

    let page = db.list_activity(None, None, None).unwrap();
    assert_eq!(page.items.len(), 3);
    assert_eq!(page.items[0].id, a2.id);
    assert_eq!(page.items[1].id, a1.id);
    assert_eq!(page.items[2].id, a0.id);
    assert_eq!(page.items[1].related_id.as_deref(), Some("notifications"));
    assert!(page.next_cursor.is_none());

    let filtered = db
        .list_activity(Some(ActivityKind::SettingChanged), None, None)
        .unwrap();
    assert_eq!(filtered.items.len(), 1);
    assert_eq!(filtered.items[0].id, a1.id);
    assert!(
        db.list_activity(Some(ActivityKind::FindingResolved), None, None)
            .unwrap()
            .items
            .is_empty()
    );

    // Pagination newest first with limit 1: cursor embeds generation:timestamp:id.
    let p1 = db.list_activity(None, None, Some(1)).unwrap();
    assert_eq!(p1.items.len(), 1);
    assert_eq!(p1.items[0].id, a2.id);
    let cur1 = p1.next_cursor.clone().unwrap();
    assert!(cur1.starts_with("0:"));
    assert!(cur1.ends_with(&a2.id.to_string()));
    let p2 = db.list_activity(None, None, Some(1)).unwrap();
    let _ = p2;
    let page2 = db.list_activity(None, Some(cur1.clone()), Some(1)).unwrap();
    assert_eq!(page2.items.len(), 1);
    assert_eq!(page2.items[0].id, a1.id);
    let page3 = db
        .list_activity(None, page2.next_cursor.clone(), Some(1))
        .unwrap();
    assert_eq!(page3.items.len(), 1);
    assert_eq!(page3.items[0].id, a0.id);
    assert!(page3.next_cursor.is_none());

    // Filtered pagination.
    let f1 = db
        .list_activity(Some(ActivityKind::SettingChanged), None, Some(1))
        .unwrap();
    assert_eq!(f1.items.len(), 1);

    // Validation.
    for bad_limit in [Some(0), Some(101)] {
        assert!(matches!(
            db.list_activity(None, None, bad_limit),
            Err(Error::Validation(_))
        ));
    }
    for bad_cursor in [
        "x",
        "0:not-a-timestamp:id",
        "0:2026-12-23T10:00:00Z:",
        "a:2026-12-23T10:00:00Z:id",
    ] {
        assert!(
            matches!(
                db.list_activity(None, Some(bad_cursor.into()), None),
                Err(Error::Validation(_))
            ),
            "cursor {bad_cursor}"
        );
    }
    for (reason, related) in [
        ("", None),
        ("   ", None),
        ("bad\nline", None),
        ("bad\x07", None),
    ] {
        assert!(matches!(
            db.record_activity(ActivityKind::DaemonStarted, related, reason, now),
            Err(Error::Validation(_))
        ));
    }
    let long = "x".repeat(513);
    assert!(matches!(
        db.record_activity(ActivityKind::DaemonStarted, None, &long, now),
        Err(Error::Validation(_))
    ));
    assert!(matches!(
        db.record_activity(
            ActivityKind::DaemonStarted,
            Some("bad\nid".into()),
            "ok",
            now
        ),
        Err(Error::Validation(_))
    ));

    // Same-timestamp tie ordering: id DESC.
    let tie_time = now + Duration::hours(1);
    let t_a = db
        .record_activity(ActivityKind::ScanCompleted, None, "Tie A", tie_time)
        .unwrap();
    let t_b = db
        .record_activity(ActivityKind::ScanCompleted, None, "Tie B", tie_time)
        .unwrap();
    let tied: Vec<_> = db
        .list_activity(Some(ActivityKind::ScanCompleted), None, None)
        .unwrap()
        .items;
    assert_eq!(tied.len(), 2);
    let mut expected = vec![t_a.id.to_string(), t_b.id.to_string()];
    expected.sort();
    expected.reverse();
    let got: Vec<String> = tied.iter().map(|a| a.id.to_string()).collect();
    assert_eq!(got, expected);

    // Generation bump makes old cursor stale; new cursor carries generation 1.
    let mut c = clean_commit(now + Duration::hours(2));
    c.observed_findings = vec![obs(
        "fp-act",
        "system.filevault.disabled",
        Severity::Medium,
        &["a"],
    )];
    db.commit_scan(&c).unwrap();
    assert!(matches!(
        db.list_activity(None, Some(cur1), None),
        Err(Error::StaleCursor)
    ));
    let fresh = db.list_activity(None, None, Some(1)).unwrap();
    let next = fresh.next_cursor.clone().unwrap();
    assert!(next.starts_with("1:"));
    let next_page = db.list_activity(None, Some(next), Some(1)).unwrap();
    assert_eq!(next_page.items.len(), 1);
}

// ---------------------------------------------------------------------------
// Agents and MCP server review
// ---------------------------------------------------------------------------

fn agent_rec(
    id: &str,
    family: &str,
    label: &str,
    status: &str,
    confidence: Confidence,
    perm: &str,
    at: DateTime<Utc>,
) -> AgentRecord {
    AgentRecord {
        id: id.to_string(),
        family: family.to_string(),
        source_label: label.to_string(),
        adapter_status: status.to_string(),
        confidence,
        permission_mode: perm.to_string(),
        first_seen: at,
        last_seen: at,
    }
}

#[test]
fn agents_and_mcp_servers_upsert_and_review_metadata() {
    let (_dir, db) = open_db();
    let now = t0();

    let mut c1 = clean_commit(now);
    c1.agents = vec![
        agent_rec(
            "codex:user",
            "codex",
            "user-global",
            "ok",
            Confidence::High,
            "permissive",
            now,
        ),
        agent_rec(
            "claude:user",
            "claude_code",
            "user-global",
            "ok",
            Confidence::Medium,
            "unknown",
            now,
        ),
    ];
    c1.mcp_servers = vec![
        McpServerRecord {
            id: None,
            agent_id: "codex:user".into(),
            family: "codex".into(),
            label: "remote-docs".into(),
            transport: "remote".into(),
        },
        McpServerRecord {
            id: Some("srv-local".into()),
            agent_id: "codex:user".into(),
            family: "codex".into(),
            label: "local-tool".into(),
            transport: "local".into(),
        },
        McpServerRecord {
            id: Some("srv-unstable-1".into()),
            agent_id: "claude:user".into(),
            family: "claude_code".into(),
            label: "claude-remote".into(),
            transport: "remote".into(),
        },
    ];
    db.commit_scan(&c1).unwrap();

    let views = db.list_agents().unwrap();
    assert_eq!(views.len(), 2);
    assert_eq!(views[0].agent.family, "claude_code");
    assert_eq!(views[1].agent.family, "codex");
    assert_eq!(views[0].agent.id, "claude:user");
    assert_eq!(views[1].agent.permission_mode, "permissive");
    assert_eq!(views[0].agent.confidence, Confidence::Medium);
    assert_eq!(views[0].agent.source_label, "user-global");
    assert_eq!(views[0].agent.adapter_status, "ok");
    assert_eq!(views[0].agent.first_seen, now);
    assert_eq!(views[0].agent.last_seen, now);

    // Servers ordered by label per agent.
    let codex_servers = &views[1].mcp_servers;
    assert_eq!(codex_servers.len(), 2);
    assert_eq!(codex_servers[0].label, "local-tool");
    assert_eq!(codex_servers[0].id, "srv-local");
    assert_eq!(codex_servers[0].transport, "local");
    assert_eq!(codex_servers[1].label, "remote-docs");
    assert_eq!(codex_servers[1].id, "mcp:codex:user:codex:remote-docs");
    assert_eq!(codex_servers[1].transport, "remote");
    assert_eq!(codex_servers[1].first_seen, now);
    assert_eq!(codex_servers[1].last_seen, now);
    for s in codex_servers {
        assert!(!s.reviewed);
        assert!(s.reviewed_at.is_none());
    }
    let claude_servers = &views[0].mcp_servers;
    assert_eq!(claude_servers.len(), 1);
    assert_eq!(claude_servers[0].id, "srv-unstable-1");
    assert!(!claude_servers[0].reviewed);

    // Review the remote codex server.
    let reviewed_at = now + Duration::minutes(5);
    let reviewed = db
        .review_agent_server("mcp:codex:user:codex:remote-docs", true, reviewed_at)
        .unwrap();
    assert!(reviewed.reviewed);
    assert_eq!(reviewed.reviewed_at, Some(reviewed_at));
    assert_eq!(reviewed.label, "remote-docs");
    assert_eq!(reviewed.agent_id, "codex:user");
    // Other servers unaffected.
    let views = db.list_agents().unwrap();
    assert!(!views[0].mcp_servers[0].reviewed);
    assert!(views[1].mcp_servers[1].reviewed);
    assert_eq!(views[1].mcp_servers[1].reviewed_at, Some(reviewed_at));
    assert!(!views[1].mcp_servers[0].reviewed);

    // Validation / not found.
    assert!(matches!(
        db.review_agent_server("does-not-exist", true, reviewed_at),
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        db.review_agent_server("", true, reviewed_at),
        Err(Error::Validation(_))
    ));
    assert!(matches!(
        db.review_agent_server("bad\nid", true, reviewed_at),
        Err(Error::Validation(_))
    ));

    // Second scan upserts: first_seen preserved, fields/last_seen updated,
    // unstable collector ids do not duplicate servers, reviews preserved.
    let t1 = now + Duration::hours(2);
    let mut c2 = clean_commit(t1);
    c2.agents = vec![
        agent_rec(
            "codex:user",
            "codex",
            "project",
            "ok",
            Confidence::Medium,
            "restricted",
            t1,
        ),
        agent_rec(
            "claude:user",
            "claude_code",
            "user-global",
            "partial",
            Confidence::Low,
            "unknown",
            t1,
        ),
    ];
    c2.mcp_servers = vec![
        McpServerRecord {
            id: None,
            agent_id: "codex:user".into(),
            family: "codex".into(),
            label: "remote-docs".into(),
            transport: "remote".into(),
        },
        McpServerRecord {
            id: Some("srv-local".into()),
            agent_id: "codex:user".into(),
            family: "codex".into(),
            label: "local-tool".into(),
            transport: "remote".into(),
        },
        McpServerRecord {
            id: Some("srv-unstable-2".into()),
            agent_id: "claude:user".into(),
            family: "claude_code".into(),
            label: "claude-remote".into(),
            transport: "remote".into(),
        },
    ];
    db.commit_scan(&c2).unwrap();

    let views = db.list_agents().unwrap();
    assert_eq!(views.len(), 2);
    let claude = &views[0];
    assert_eq!(claude.agent.first_seen, now, "agent first_seen preserved");
    assert_eq!(claude.agent.last_seen, t1);
    assert_eq!(claude.agent.adapter_status, "partial");
    assert_eq!(claude.agent.confidence, Confidence::Low);
    assert_eq!(
        claude.mcp_servers.len(),
        1,
        "unstable server id must not duplicate row"
    );
    assert_eq!(
        claude.mcp_servers[0].id, "srv-unstable-1",
        "stored server id preserved"
    );
    assert_eq!(claude.mcp_servers[0].first_seen, now);
    assert_eq!(claude.mcp_servers[0].last_seen, t1);

    let codex = &views[1];
    assert_eq!(codex.agent.first_seen, now);
    assert_eq!(codex.agent.last_seen, t1);
    assert_eq!(codex.agent.source_label, "project");
    assert_eq!(codex.agent.permission_mode, "restricted");
    assert_eq!(codex.mcp_servers.len(), 2);
    assert_eq!(codex.mcp_servers[0].label, "local-tool");
    assert_eq!(codex.mcp_servers[0].transport, "remote");
    assert_eq!(codex.mcp_servers[0].first_seen, now);
    assert_eq!(codex.mcp_servers[0].last_seen, t1);
    assert_eq!(codex.mcp_servers[1].label, "remote-docs");
    assert!(
        codex.mcp_servers[1].reviewed,
        "review state survives re-scan"
    );
    assert_eq!(codex.mcp_servers[1].reviewed_at, Some(reviewed_at));
    assert_eq!(codex.mcp_servers[1].first_seen, now);
    assert_eq!(codex.mcp_servers[1].last_seen, t1);

    // Unreview sets flag false and updates reviewed_at.
    let un_reviewed_at = t1 + Duration::minutes(1);
    let unreviewed = db
        .review_agent_server("mcp:codex:user:codex:remote-docs", false, un_reviewed_at)
        .unwrap();
    assert!(!unreviewed.reviewed);
    assert_eq!(unreviewed.reviewed_at, Some(un_reviewed_at));

    // Unknown agent reference is rejected.
    let mut bad = clean_commit(t1 + Duration::minutes(2));
    bad.mcp_servers = vec![McpServerRecord {
        id: None,
        agent_id: "ghost".into(),
        family: "codex".into(),
        label: "x".into(),
        transport: "local".into(),
    }];
    assert!(matches!(db.commit_scan(&bad), Err(Error::Validation(_))));
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

#[test]
fn settings_defaults_allowlist_validation_and_activity() {
    let (dir, db) = open_db();
    let now = t0();

    let defaults = db.get_settings().unwrap();
    assert_eq!(defaults.len(), 7);
    for key in [
        SETTING_BACKGROUND_MONITORING,
        SETTING_PAUSED,
        SETTING_NOTIFICATIONS,
        SETTING_ADVISORY_UPDATES,
        SETTING_PACKAGE_LOOKUP_CONSENT,
        SETTING_ONBOARDING_COMPLETED,
    ] {
        assert_eq!(defaults.get(key), Some(&serde_json::json!(false)), "{key}");
    }
    assert_eq!(
        defaults.get(SETTING_DATA_RETENTION_DAYS),
        Some(&serde_json::json!(30))
    );

    let updated = db
        .update_setting(SETTING_BACKGROUND_MONITORING, serde_json::json!(true), now)
        .unwrap();
    assert_eq!(
        updated.get(SETTING_BACKGROUND_MONITORING),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        updated.get(SETTING_NOTIFICATIONS),
        Some(&serde_json::json!(false))
    );

    let acts = db
        .list_activity(Some(ActivityKind::SettingChanged), None, None)
        .unwrap();
    assert_eq!(acts.items.len(), 1);
    assert_eq!(
        acts.items[0].sanitized_summary,
        "Setting updated: background_monitoring"
    );
    assert_eq!(acts.items[0].timestamp, now);
    assert!(acts.items[0].related_id.is_none());

    // Invalid keys/values are rejected and leave settings + activity untouched.
    let bad_cases: Vec<(&str, serde_json::Value)> = vec![
        ("unknown_key", serde_json::json!(true)),
        (SETTING_BACKGROUND_MONITORING, serde_json::json!("true")),
        (SETTING_BACKGROUND_MONITORING, serde_json::json!(1)),
        (SETTING_BACKGROUND_MONITORING, serde_json::json!(null)),
        (SETTING_NOTIFICATIONS, serde_json::json!({"enabled": true})),
        (SETTING_DATA_RETENTION_DAYS, serde_json::json!(0)),
        (SETTING_DATA_RETENTION_DAYS, serde_json::json!(366)),
        (SETTING_DATA_RETENTION_DAYS, serde_json::json!(-5)),
        (SETTING_DATA_RETENTION_DAYS, serde_json::json!(30.5)),
        (SETTING_DATA_RETENTION_DAYS, serde_json::json!("30")),
        (SETTING_DATA_RETENTION_DAYS, serde_json::json!(null)),
    ];
    for (key, value) in bad_cases {
        let res = db.update_setting(key, value.clone(), now + Duration::minutes(1));
        assert!(
            matches!(res, Err(Error::Validation(_))),
            "{key}={value} => {res:?}"
        );
    }
    assert_eq!(db.get_settings().unwrap(), updated);
    assert_eq!(
        db.list_activity(Some(ActivityKind::SettingChanged), None, None)
            .unwrap()
            .items
            .len(),
        1
    );

    // Remaining allowlisted keys and retention boundaries 1 and 365.
    db.update_setting(
        SETTING_NOTIFICATIONS,
        serde_json::json!(true),
        now + Duration::minutes(2),
    )
    .unwrap();
    db.update_setting(
        SETTING_ADVISORY_UPDATES,
        serde_json::json!(true),
        now + Duration::minutes(3),
    )
    .unwrap();
    db.update_setting(
        SETTING_PACKAGE_LOOKUP_CONSENT,
        serde_json::json!(true),
        now + Duration::minutes(4),
    )
    .unwrap();
    let s = db
        .update_setting(
            SETTING_DATA_RETENTION_DAYS,
            serde_json::json!(1),
            now + Duration::minutes(5),
        )
        .unwrap();
    assert_eq!(
        s.get(SETTING_DATA_RETENTION_DAYS),
        Some(&serde_json::json!(1))
    );
    let s = db
        .update_setting(
            SETTING_DATA_RETENTION_DAYS,
            serde_json::json!(365),
            now + Duration::minutes(6),
        )
        .unwrap();
    assert_eq!(
        s.get(SETTING_DATA_RETENTION_DAYS),
        Some(&serde_json::json!(365))
    );
    let s = db
        .update_setting(
            SETTING_DATA_RETENTION_DAYS,
            serde_json::json!(90),
            now + Duration::minutes(7),
        )
        .unwrap();
    assert_eq!(
        s.get(SETTING_DATA_RETENTION_DAYS),
        Some(&serde_json::json!(90))
    );

    // Typed JSON is stored in the settings table (not coerced strings).
    let stored: String = db
        .read(|conn| {
            Ok(conn.query_row(
                "SELECT value FROM settings WHERE key = 'data_retention_days'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(stored, "90");
    let stored_bool: String = db
        .read(|conn| {
            Ok(conn.query_row(
                "SELECT value FROM settings WHERE key = 'background_monitoring'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(stored_bool, "true");

    // Persisted across reopen; activity recorded per accepted update.
    assert_eq!(
        db.list_activity(Some(ActivityKind::SettingChanged), None, None)
            .unwrap()
            .items
            .len(),
        7
    );
    drop(db);
    let db = Database::open(Some(dir.path())).unwrap();
    let reloaded = db.get_settings().unwrap();
    assert_eq!(
        reloaded.get(SETTING_BACKGROUND_MONITORING),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        reloaded.get(SETTING_NOTIFICATIONS),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        reloaded.get(SETTING_ADVISORY_UPDATES),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        reloaded.get(SETTING_PACKAGE_LOOKUP_CONSENT),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        reloaded.get(SETTING_DATA_RETENTION_DAYS),
        Some(&serde_json::json!(90))
    );
}

// ---------------------------------------------------------------------------
// Intel cache
// ---------------------------------------------------------------------------

fn advisory(
    source: AdvisorySource,
    id: &str,
    eco: &str,
    name: &str,
    at: DateTime<Utc>,
) -> Advisory {
    Advisory {
        source,
        source_id: id.to_string(),
        aliases: vec!["CVE-2021-23337".to_string()],
        ecosystem: eco.to_string(),
        canonical_name: name.to_string(),
        version_range: Some("<4.17.21".to_string()),
        severity: Some("high".to_string()),
        published: Some(at - Duration::days(1)),
        modified: Some(at),
        withdrawn: None,
        ref_url: Some("https://example.invalid/advisory/1".to_string()),
        attribution: Some("fixture".to_string()),
        fetched_at: at,
        ranges: vec![AdvisoryRange {
            range_type: "SEMVER".to_string(),
            events: vec![
                AdvisoryEvent {
                    kind: "introduced".to_string(),
                    value: "0".to_string(),
                },
                AdvisoryEvent {
                    kind: "fixed".to_string(),
                    value: "4.17.21".to_string(),
                },
            ],
        }],
        affected_versions: Vec::new(),
    }
}

#[test]
fn intel_replace_status_staleness_failure_and_queries() {
    let (_dir, db) = open_db();
    let now = t0();

    let status0 = db.intel_status(now).unwrap();
    assert_eq!(status0.mode, "offline");
    assert!(status0.last_refresh.is_none());
    assert!(status0.sources.is_empty());
    assert!(db.list_advisories().unwrap().is_empty());

    let mut a1 = advisory(AdvisorySource::Osv, "GHSA-1", "npm", "lodash", now);
    a1.withdrawn = None;
    let mut a2 = advisory(AdvisorySource::Osv, "PYSEC-1", "PyPI", "requests", now);
    a2.withdrawn = Some(now - Duration::hours(1));
    a2.affected_versions = vec!["2.0.0".to_string(), "2.0.1".to_string()];
    a2.ranges.clear();
    a2.version_range = None;
    a2.aliases = vec!["CVE-2023-0001".to_string(), "PYSEC-1".to_string()];

    let st = db
        .replace_source_advisories(AdvisorySource::Osv, &[a2.clone(), a1.clone()], now, now)
        .unwrap();
    assert_eq!(st.source, "osv");
    assert_eq!(st.status, "ok");
    assert_eq!(st.fetched_at, Some(now));
    assert_eq!(st.record_count, 2);
    assert_eq!(st.stale_after, Some(now + Duration::hours(72)));
    assert!(!st.stale);
    assert!(st.last_error.is_none());

    let status = db.intel_status(now).unwrap();
    assert_eq!(status.mode, "cached");
    assert_eq!(status.last_refresh, Some(now));
    assert_eq!(status.sources.len(), 1);
    assert_eq!(status.sources[0], st);

    // Staleness boundary: fresh before 72h, stale exactly at 72h.
    let just_before = db
        .intel_status(now + Duration::hours(72) - Duration::seconds(1))
        .unwrap();
    assert_eq!(just_before.mode, "cached");
    assert!(!just_before.sources[0].stale);
    let at_boundary = db.intel_status(now + Duration::hours(72)).unwrap();
    assert_eq!(at_boundary.mode, "stale");
    assert!(at_boundary.sources[0].stale);

    // Full round trip of normalized fields; ordered by source_id.
    let all = db.list_advisories().unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].source_id, "GHSA-1");
    assert_eq!(all[1].source_id, "PYSEC-1");
    assert_eq!(all[0], a1);
    assert_eq!(all[1], a2);

    assert_eq!(
        db.advisories_for("npm", "lodash").unwrap(),
        vec![a1.clone()]
    );
    assert_eq!(
        db.advisories_for("PyPI", "requests").unwrap(),
        vec![a2.clone()]
    );
    assert!(db.advisories_for("npm", "requests").unwrap().is_empty());
    assert!(db.advisories_for("pypi", "requests").unwrap().is_empty());
    assert!(db.advisories_for("npm", "Lodash").unwrap().is_empty());

    // Replace source with a different record set (old rows removed).
    let t1 = now + Duration::hours(1);
    let a3 = advisory(AdvisorySource::Osv, "GHSA-3", "npm", "minimist", t1);
    let st = db
        .replace_source_advisories(AdvisorySource::Osv, std::slice::from_ref(&a3), t1, t1)
        .unwrap();
    assert_eq!(st.record_count, 1);
    assert_eq!(st.fetched_at, Some(t1));
    assert_eq!(st.stale_after, Some(t1 + Duration::hours(72)));
    let all = db.list_advisories().unwrap();
    assert_eq!(all, vec![a3.clone()]);

    // Source isolation: replacing GitHub advisories leaves OSV cache intact.
    let g1 = advisory(
        AdvisorySource::GitHubAdvisory,
        "GHSA-STRANGE",
        "pip",
        "django",
        t1,
    );
    db.replace_source_advisories(
        AdvisorySource::GitHubAdvisory,
        std::slice::from_ref(&g1),
        t1,
        t1,
    )
    .unwrap();
    let status = db.intel_status(t1).unwrap();
    assert_eq!(status.mode, "cached");
    assert_eq!(status.sources.len(), 2);
    assert_eq!(status.sources[0].source, "github_advisory");
    assert_eq!(status.sources[1].source, "osv");
    assert_eq!(db.list_advisories().unwrap(), vec![g1.clone(), a3.clone()]);
    assert_eq!(
        db.advisories_for("npm", "minimist").unwrap(),
        vec![a3.clone()]
    );

    // Validation: source mismatch / duplicate ids / empty ids are rejected
    // atomically, leaving existing cache untouched.
    let mismatch = advisory(AdvisorySource::GitHubAdvisory, "X", "npm", "x", t1);
    assert!(matches!(
        db.replace_source_advisories(AdvisorySource::Osv, &[mismatch], t1, t1),
        Err(Error::Validation(_))
    ));
    let mut blank = advisory(AdvisorySource::Osv, "  ", "npm", "x", t1);
    blank.source_id = "  ".into();
    assert!(matches!(
        db.replace_source_advisories(AdvisorySource::Osv, &[blank], t1, t1),
        Err(Error::Validation(_))
    ));
    let dup1 = advisory(AdvisorySource::Osv, "DUP", "npm", "a", t1);
    // Exact duplicate identity (source id + ecosystem + package) is rejected;
    // the same source id for a different package is legal since schema v3.
    let dup2 = advisory(AdvisorySource::Osv, "DUP", "npm", "a", t1);
    assert!(matches!(
        db.replace_source_advisories(AdvisorySource::Osv, &[dup1, dup2], t1, t1),
        Err(Error::Validation(_))
    ));
    assert_eq!(db.list_advisories().unwrap(), vec![g1.clone(), a3.clone()]);
    assert_eq!(db.intel_status(t1).unwrap().sources[1].status, "ok");

    // Failure preserves cached advisories and previous fetch metadata.
    let failure_time = t1 + Duration::minutes(30);
    let failed = db
        .record_intel_failure(AdvisorySource::Osv, "timeout", failure_time)
        .unwrap();
    assert_eq!(failed.status, "error");
    assert_eq!(failed.last_error.as_deref(), Some("timeout"));
    assert_eq!(failed.fetched_at, Some(t1));
    assert_eq!(failed.stale_after, Some(t1 + Duration::hours(72)));
    assert_eq!(failed.record_count, 1);
    assert!(!failed.stale);
    assert_eq!(db.list_advisories().unwrap(), vec![g1.clone(), a3.clone()]);
    let status = db.intel_status(failure_time).unwrap();
    assert_eq!(status.mode, "cached");
    assert_eq!(status.sources[1].status, "error");
    assert_eq!(status.sources[1].last_error.as_deref(), Some("timeout"));
    assert_eq!(status.last_refresh, Some(t1));

    // Failure for an uncached source marks it stale with no rows.
    let failed_nvd = db
        .record_intel_failure(AdvisorySource::Nvd, "dns_error", failure_time)
        .unwrap();
    assert_eq!(failed_nvd.status, "error");
    assert!(failed_nvd.fetched_at.is_none());
    assert_eq!(failed_nvd.record_count, 0);
    assert!(failed_nvd.stale);
    assert_eq!(failed_nvd.last_error.as_deref(), Some("dns_error"));
    assert_eq!(db.list_advisories().unwrap(), vec![g1.clone(), a3.clone()]);

    // Successful replace clears error state.
    let t2 = failure_time + Duration::minutes(10);
    let a4 = advisory(AdvisorySource::Osv, "GHSA-4", "npm", "axios", t2);
    let st = db
        .replace_source_advisories(AdvisorySource::Osv, std::slice::from_ref(&a4), t2, t2)
        .unwrap();
    assert_eq!(st.status, "ok");
    assert!(st.last_error.is_none());
    assert_eq!(st.record_count, 1);

    // Validated empty feed replaces source authoritatively.
    let st = db
        .replace_source_advisories(AdvisorySource::Osv, &[], t2 + Duration::minutes(1), t2)
        .unwrap();
    assert_eq!(st.status, "ok");
    assert_eq!(st.record_count, 0);
    assert_eq!(st.fetched_at, Some(t2 + Duration::minutes(1)));
    assert!(st.stale_after.is_some());
    assert!(!st.stale);
    assert_eq!(db.advisories_for("npm", "minimist").unwrap(), Vec::new());
    assert_eq!(db.advisories_for("pip", "django").unwrap(), vec![g1]);

    // Failure error-code validation.
    for bad in ["", "   ", "bad\ncode"] {
        assert!(matches!(
            db.record_intel_failure(AdvisorySource::Osv, bad, t2),
            Err(Error::Validation(_))
        ));
    }
    let long = "e".repeat(65);
    assert!(matches!(
        db.record_intel_failure(AdvisorySource::Osv, &long, t2),
        Err(Error::Validation(_))
    ));
}

// ---------------------------------------------------------------------------
// Diagnostics, canary hygiene
// ---------------------------------------------------------------------------

#[test]
fn diagnostics_report_non_secret_counts_and_quick_check() {
    let (_dir, db) = open_db();
    let d0 = db.diagnostics().unwrap();
    assert_eq!(d0.schema_version, 3);
    assert_eq!(d0.latest_generation, 0);
    assert_eq!(d0.scans_count, 0);
    assert_eq!(d0.findings_count, 0);
    assert_eq!(d0.assets_count, 0);
    assert_eq!(d0.advisories_count, 0);
    assert!(d0.quick_check_ok);

    let now = t0();
    let mut c = clean_commit(now);
    c.assets = vec![asset(1, AssetKind::Tool, Some("cargo"), "rg", now)];
    c.observed_findings = vec![obs(
        "fp-diag",
        "system.filevault.disabled",
        Severity::Medium,
        &["a"],
    )];
    db.commit_scan(&c).unwrap();
    db.replace_source_advisories(
        AdvisorySource::Curated,
        &[
            advisory(AdvisorySource::Curated, "CUR-1", "editor", "ext.one", now),
            advisory(AdvisorySource::Curated, "CUR-2", "editor", "ext.two", now),
        ],
        now,
        now,
    )
    .unwrap();
    let d = db.diagnostics().unwrap();
    assert_eq!(d.schema_version, 3);
    assert_eq!(d.latest_generation, 1);
    assert_eq!(d.scans_count, 1);
    assert_eq!(d.findings_count, 1);
    assert_eq!(d.assets_count, 1);
    assert_eq!(d.advisories_count, 2);
    assert!(d.quick_check_ok);
    let json = serde_json::to_value(&d).unwrap();
    assert_eq!(json["schema_version"], 3);
}

#[test]
fn rejected_inputs_do_not_persist_canary_or_echo_it_in_errors() {
    let (_dir, db) = open_db();
    let now = t0();
    let canary = "CANARY_DO_NOT_STORE_9f3b2c";

    // Unknown setting key named with the canary + canary value.
    let e1 = db
        .update_setting(canary, serde_json::json!({"secret": canary}), now)
        .unwrap_err();
    assert!(matches!(e1, Error::Validation(_)));
    assert!(!e1.to_string().contains(canary));
    // Bad typed value carrying the canary.
    let e2 = db
        .update_setting(
            SETTING_BACKGROUND_MONITORING,
            serde_json::json!(canary),
            now,
        )
        .unwrap_err();
    assert!(matches!(e2, Error::Validation(_)));
    assert!(!e2.to_string().contains(canary));
    // Invalid suppression reason carrying the canary (need a real finding).
    let mut c = clean_commit(now);
    c.observed_findings = vec![obs(
        "fp-canary",
        "system.filevault.disabled",
        Severity::Medium,
        &["safe=1"],
    )];
    let id = db.commit_scan(&c).unwrap().opened[0];
    let e3 = db
        .suppress_finding(id, canary, now + Duration::days(1), now)
        .unwrap_err();
    assert!(matches!(e3, Error::Validation(_)));
    assert!(!e3.to_string().contains(canary));
    // Unknown server id containing canary is a generic NotFound.
    let e4 = db.review_agent_server(canary, true, now).unwrap_err();
    assert!(matches!(e4, Error::NotFound(_)));
    assert!(!e4.to_string().contains(canary));

    // Dump every row of every user table; the canary never reached disk.
    let dump: String = db
        .read(|conn| {
            let tables: Vec<String> = {
                let mut stmt = conn.prepare(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
                )?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                out
            };
            let mut all = String::new();
            for table in tables {
                let sql = format!("SELECT * FROM \"{}\"", table.replace('"', "\"\""));
                let mut stmt = conn.prepare(&sql)?;
                let col_count = stmt.column_count();
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    for i in 0..col_count {
                        all.push_str(&format!("{:?}|", row.get_ref(i)?));
                    }
                    all.push('\n');
                }
            }
            Ok(all)
        })
        .unwrap();
    assert!(!dump.is_empty());
    assert!(!dump.contains(canary), "canary leaked into database rows");
}

#[test]
fn generated_activity_summaries_exclude_finding_title_summary_and_evidence() {
    let (_dir, db) = open_db();
    let now = t0();
    let canary = "CANARY_FINDING_TEXT_44c1";
    let rule = "system.filevault.disabled";

    // Storage persists sanitized rule output (title/summary/evidence/history),
    // but generated activity summaries must only carry bounded rule labels.
    let mut c = clean_commit(now);
    let mut o = obs("fp-canary2", rule, Severity::Medium, &[canary]);
    o.title = format!("Title {canary}");
    o.summary = format!("Summary {canary}");
    c.observed_findings = vec![o.clone()];
    let id = db.commit_scan(&c).unwrap().opened[0];
    db.acknowledge_finding(id, "known", now + Duration::minutes(1))
        .unwrap();
    db.suppress_finding(
        id,
        "temporary_mitigation",
        now + Duration::days(1),
        now + Duration::minutes(2),
    )
    .unwrap();
    let mut c2 = clean_commit(now + Duration::hours(1));
    c2.evaluated_rules = vec![ev(rule, 1, true)];
    // Expire suppression via an authoritative negative? Suppressed + negative
    // still resolves only through authoritative rule evaluation.
    db.commit_scan(&c2).unwrap();

    let acts = db.list_activity(None, None, None).unwrap().items;
    assert!(!acts.is_empty());
    for a in &acts {
        assert!(
            !a.sanitized_summary.contains(canary),
            "activity leak: {}",
            a.sanitized_summary
        );
        assert!(a.sanitized_summary.len() <= 512);
        assert!(!a.sanitized_summary.chars().any(|ch| ch.is_control()));
    }
    // History snapshot still captures the sanitized finding fields passed in.
    let (finding, history) = db.get_finding(id).unwrap();
    assert_eq!(finding.title, format!("Title {canary}"));
    assert!(history.iter().any(|h| h.title == format!("Title {canary}")));

    // A rule id with control chars is rejected before it can reach storage or
    // inject newlines into summaries.
    let mut weird = clean_commit(now + Duration::hours(2));
    weird.observed_findings = vec![obs("fp-weird", "vendor.rule\nFAKE", Severity::Low, &["x"])];
    assert!(matches!(db.commit_scan(&weird), Err(Error::Validation(_))));
    for a in db.list_activity(None, None, None).unwrap().items {
        assert!(!a.sanitized_summary.contains('\n'));
    }
}

#[test]
fn v2_to_v3_migration_preserves_advisories_and_allows_multi_package_vuln() {
    // Build a v2 database by hand, then reopen through Database::open.
    let dir = tempfile::tempdir().unwrap();
    {
        let conn = Connection::open(dir.path().join("outpost.sqlite3")).unwrap();
        conn.execute_batch(include_str!("sql/schema_v2.sql"))
            .unwrap();
        conn.execute(
            "INSERT INTO advisories (source, source_id, aliases, ecosystem, canonical_name, version_range, severity, published, modified, withdrawn, ref_url, attribution, fetched_at, ranges_json, versions_json)
             VALUES ('osv', 'GHSA-1', '[]', 'pypi', 'demo-package-name', NULL, 'high', NULL, NULL, NULL, NULL, 'test', '2026-01-01T00:00:00Z', '[]', '[]')",
            [],
        )
        .unwrap();
    }
    let db = Database::open(Some(dir.path())).unwrap();
    assert_eq!(db.schema_version().unwrap(), 3);
    let kept = db.list_advisories().unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].source_id, "GHSA-1");
    assert!(dir.path().join("outpost.sqlite3.bak.v2").exists());

    // One vulnerability id covering two packages replaces atomically.
    let now = t0();
    let mk = |ecosystem: &str, canonical_name: &str| Advisory {
        source: AdvisorySource::Osv,
        source_id: "GHSA-9".to_string(),
        aliases: Vec::new(),
        ecosystem: ecosystem.to_string(),
        canonical_name: canonical_name.to_string(),
        version_range: None,
        severity: Some("high".to_string()),
        published: None,
        modified: None,
        withdrawn: None,
        ref_url: None,
        attribution: Some("test".to_string()),
        fetched_at: now,
        ranges: Vec::new(),
        affected_versions: vec!["1.0.0".to_string()],
    };
    let status = db
        .replace_source_advisories(
            AdvisorySource::Osv,
            &[mk("pypi", "pkg-a"), mk("npm", "pkg-b")],
            now,
            now,
        )
        .unwrap();
    assert_eq!(status.record_count, 2);
    assert_eq!(db.list_advisories().unwrap().len(), 2);
    assert_eq!(db.advisories_for("npm", "pkg-b").unwrap().len(), 1);

    // The exact duplicate identity is still rejected.
    let dup = db.replace_source_advisories(
        AdvisorySource::Osv,
        &[mk("pypi", "pkg-a"), mk("pypi", "pkg-a")],
        now,
        now,
    );
    assert!(matches!(dup, Err(Error::Validation(_))), "{dup:?}");
}

#[test]
fn retention_prunes_old_scans_and_activity_keeps_latest() {
    let (_dir, db) = open_db();
    let first = clean_commit(t0());
    let first_id = first.scan.id;
    db.commit_scan(&first).unwrap();
    assert_eq!(db.diagnostics().unwrap().scans_count, 1);

    // 31 days later with the default 30-day retention: the first scan (and
    // its activity row) is pruned; the new latest scan is kept.
    let second = clean_commit(t0() + Duration::days(31));
    let second_id = second.scan.id;
    db.commit_scan(&second).unwrap();

    assert_eq!(db.diagnostics().unwrap().scans_count, 1);
    assert!(db.get_scan(first_id).unwrap().is_none());
    assert!(db.get_scan(second_id).unwrap().is_some());
    let activity = db
        .list_activity(Some(ActivityKind::ScanCompleted), None, None)
        .unwrap();
    assert!(
        activity
            .items
            .iter()
            .all(|a| a.timestamp >= t0() + Duration::days(1)),
        "stale activity rows must be pruned: {:?}",
        activity
            .items
            .iter()
            .map(|a| a.timestamp)
            .collect::<Vec<_>>()
    );
}

#[test]
fn resolved_findings_pruned_after_90_days_unresolved_evidence_kept() {
    let (_dir, db) = open_db();
    let now = t0();
    let rule = "system.gatekeeper.disabled";

    // Finding A opens, then resolves authoritatively an hour later.
    // Finding B opens at the same time and is never resolved.
    let mut c1 = clean_commit(now);
    c1.observed_findings = vec![
        obs(
            "fp-resolved",
            rule,
            Severity::High,
            &["gatekeeper=disabled"],
        ),
        obs(
            "fp-unresolved",
            "system.filevault.disabled",
            Severity::Medium,
            &["filevault=disabled"],
        ),
    ];
    let opened = db.commit_scan(&c1).unwrap().opened;
    assert_eq!(opened.len(), 2);
    // `opened` is sorted by id; identify findings by rule instead.
    let mut resolved_id = opened[0];
    let mut unresolved_id = opened[1];
    for id in &opened {
        if db.get_finding(*id).unwrap().0.rule_id == "system.filevault.disabled" {
            unresolved_id = *id;
        } else {
            resolved_id = *id;
        }
    }

    let t1 = now + Duration::hours(1);
    let mut c2 = clean_commit(t1);
    c2.evaluated_rules = vec![ev(rule, 1, true)];
    db.commit_scan(&c2).unwrap();
    assert_eq!(
        db.get_finding(resolved_id).unwrap().0.lifecycle,
        FindingLifecycle::Resolved
    );

    // 91 days after resolution, a new scan commit prunes the resolved
    // finding (and its history) but must keep the unresolved finding
    // and its evidence intact.
    let t2 = t1 + Duration::days(91);
    db.commit_scan(&clean_commit(t2)).unwrap();

    assert!(matches!(
        db.get_finding(resolved_id),
        Err(Error::NotFound(_))
    ));
    let (kept, kept_history) = db.get_finding(unresolved_id).unwrap();
    assert_eq!(kept.lifecycle, FindingLifecycle::Open);
    assert!(!kept_history.is_empty());
    assert_eq!(db.diagnostics().unwrap().findings_count, 1);
}

mod rc7_storage;
