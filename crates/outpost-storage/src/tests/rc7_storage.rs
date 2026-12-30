//! REL05/REL09. Faults are confined to disposable, synthetic SQLite fixtures.
use super::*;
use rusqlite::{ErrorCode, OpenFlags};
use std::fs;

const NAME: &str = "outpost.sqlite3";

fn seed(db: &Database) -> FindingId {
    db.update_setting(SETTING_PAUSED, serde_json::json!(true), t0())
        .unwrap();
    let mut scan = clean_commit(t0());
    scan.observed_findings.push(obs(
        "fixture-fingerprint",
        "system.filevault.disabled",
        Severity::Medium,
        &["synthetic-observation"],
    ));
    let result = db.commit_scan(&scan).unwrap();
    assert_eq!(result.generation, 1);
    result.opened[0]
}

fn assert_preserved(db: &Database, id: FindingId) {
    let diagnostics = db.diagnostics().unwrap();
    assert!(diagnostics.quick_check_ok);
    assert_eq!(diagnostics.latest_generation, 1);
    assert_eq!(diagnostics.scans_count, 1);
    assert_eq!(diagnostics.findings_count, 1);
    assert_eq!(diagnostics.assets_count, 0);
    assert_eq!(db.get_settings().unwrap()[SETTING_PAUSED], true);
    let (finding, history) = db.get_finding(id).unwrap();
    assert_eq!(finding.lifecycle, FindingLifecycle::Open);
    assert_eq!(history.len(), 1);
}

#[test]
fn sqlite_full_rolls_back_scan_preserves_prior_finding_and_allows_retry() {
    let (dir, db) = open_db();
    let id = seed(&db);
    let before = db.list_activity(None, None, None).unwrap();
    // Make the next page allocation return SQLITE_FULL. Do not fill a volume.
    db.write(|conn| {
        let pages: i64 = conn.pragma_query_value(None, "page_count", |r| r.get(0))?;
        conn.pragma_update(None, "max_page_count", pages)?;
        Ok(())
    })
    .unwrap();

    let next = t0() + Duration::seconds(10);
    let mut scan = clean_commit(next);
    scan.evaluated_rules
        .push(ev("system.filevault.disabled", 1, true));
    scan.assets = (1..=256)
        .map(|i| {
            asset(
                i,
                AssetKind::Tool,
                Some("cargo"),
                &format!("tool-{i}"),
                next,
            )
        })
        .collect();
    let err = db.commit_scan(&scan).unwrap_err();
    assert!(
        matches!(&err, Error::Sqlite(e) if e.sqlite_error_code() == Some(ErrorCode::DiskFull)),
        "{err:?}"
    );
    assert_preserved(&db, id);
    assert_eq!(db.list_activity(None, None, None).unwrap(), before);
    drop(db);

    let db = Database::open(Some(dir.path())).unwrap();
    assert_preserved(&db, id);
    assert_eq!(db.list_activity(None, None, None).unwrap(), before);
    let success = db.commit_scan(&scan).unwrap();
    assert_eq!(success.generation, 2);
    assert_eq!(success.resolved, [id]);
    assert_eq!(db.diagnostics().unwrap().assets_count, 256);
    assert!(db.diagnostics().unwrap().quick_check_ok);
}

#[test]
fn damaged_header_and_truncated_image_are_rejected_without_silent_reset() {
    let (dir, db) = open_db();
    let id = seed(&db);
    drop(db); // Finish the WAL checkpoint before taking the test image.
    let original = fs::read(dir.path().join(NAME)).unwrap();
    let mut damaged = original.clone();
    damaged[..16].fill(0x55);
    for bytes in [damaged, original[..original.len() / 2].to_vec()] {
        let bad = tempfile::tempdir().unwrap();
        fs::write(bad.path().join(NAME), &bytes).unwrap();
        assert!(matches!(
            Database::open(Some(bad.path())),
            Err(Error::Corrupt | Error::Sqlite(_))
        ));
        assert_eq!(fs::read(bad.path().join(NAME)).unwrap(), bytes);
    }
    // Restore into a different directory. Keep the source image intact.
    let recovery = tempfile::tempdir().unwrap();
    fs::copy(dir.path().join(NAME), recovery.path().join(NAME)).unwrap();
    let db = Database::open(Some(recovery.path())).unwrap();
    assert_preserved(&db, id);
    assert_eq!(
        db.commit_scan(&clean_commit(t0() + Duration::seconds(10)))
            .unwrap()
            .generation,
        2
    );
    assert_eq!(fs::read(dir.path().join(NAME)).unwrap(), original);
}

#[test]
fn incompatible_schema_rejects_rollback_without_replacing_or_migrating_state() {
    for version in ["4", "invalid"] {
        let (dir, db) = open_db();
        seed(&db);
        db.write(|conn| {
            conn.execute(
                "UPDATE meta SET value=?1 WHERE key='schema_version'",
                [version],
            )?;
            Ok(())
        })
        .unwrap();
        drop(db);
        let before = fs::read(dir.path().join(NAME)).unwrap();
        assert!(matches!(
            Database::open(Some(dir.path())),
            Err(Error::Corrupt)
        ));
        assert_eq!(fs::read(dir.path().join(NAME)).unwrap(), before);
    }
}

#[test]
fn restore_previous_schema_from_private_migration_backup_and_upgrade_again() {
    let dir = tempfile::tempdir().unwrap();
    {
        let conn = Connection::open(dir.path().join(NAME)).unwrap();
        conn.execute_batch(include_str!("../sql/schema_v2.sql"))
            .unwrap();
        conn.execute(
            "INSERT INTO settings (key,value) VALUES ('paused','true')",
            [],
        )
        .unwrap();
    }
    let db = Database::open(Some(dir.path())).unwrap();
    assert_eq!(db.schema_version().unwrap(), 3);
    db.update_setting(SETTING_PAUSED, serde_json::json!(false), t0())
        .unwrap();
    drop(db);

    let backup = dir.path().join("outpost.sqlite3.bak.v2");
    let meta = fs::symlink_metadata(&backup).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let original = fs::read(&backup).unwrap();
    let rollback = tempfile::tempdir().unwrap();
    let restored = rollback.path().join(NAME);
    fs::copy(&backup, &restored).unwrap();
    {
        let conn =
            Connection::open_with_flags(&restored, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        for (sql, expected) in [
            ("PRAGMA integrity_check", "ok"),
            ("SELECT value FROM meta WHERE key='schema_version'", "2"),
            ("SELECT value FROM settings WHERE key='paused'", "true"),
        ] {
            assert_eq!(
                conn.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap(),
                expected
            );
        }
    }
    let db = Database::open(Some(rollback.path())).unwrap();
    assert_eq!(db.schema_version().unwrap(), 3);
    assert_eq!(db.get_settings().unwrap()[SETTING_PAUSED], true);
    assert!(db.diagnostics().unwrap().quick_check_ok);
    assert_eq!(fs::read(&backup).unwrap(), original);
}
