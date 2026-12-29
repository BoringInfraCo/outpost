//! SQLite storage: single writer, migrations, transactions.
//!
//! Database lives at `~/Library/Application Support/Outpost/` with a 0700
//! directory and 0600 DB/WAL/SHM files. Ownership and symlink safety are
//! verified before opening (SECURITY_AND_PRIVACY.md). One writer via a
//! `Mutex<Connection>`; all access goes through `Database`.
//!
//! Schema v3 is applied directly to fresh databases; existing v1/v2 databases
//! are backed up to a 0600 `outpost.sqlite3.bak.v{n}` file in the same directory
//! and migrated step by step (v1 -> v2 -> v3) in IMMEDIATE transactions. On
//! failure the transaction is rolled back (original intact) and a typed
//! [`Error::Migration`] is returned. v3 widens the advisories primary key to
//! (source, source_id, ecosystem, canonical_name) because one upstream
//! vulnerability can affect several packages.

use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use thiserror::Error;

/// Current on-disk schema version.
pub const SCHEMA_VERSION: u64 = 3;

#[derive(Debug, Error)]
pub enum Error {
    #[error("storage not implemented: {0}")]
    NotImplemented(String),
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("corrupt database")]
    Corrupt,
    /// Invalid caller input (bad reason, limit, cursor syntax, setting value...).
    #[error("validation: {0}")]
    Validation(String),
    /// The requested state transition is not allowed for the current row.
    #[error("invalid state: {0}")]
    InvalidState(String),
    /// Cursor belongs to an older generation; client should restart listing.
    #[error("stale cursor")]
    StaleCursor,
    /// Schema creation or v1 -> v2 migration failed (transaction rolled back).
    #[error("migration: {0}")]
    Migration(String),
}

/// Default application support directory: `~/Library/Application Support/Outpost`.
fn app_support_dir() -> Result<PathBuf, Error> {
    std::env::home_dir()
        .map(|p| p.join("Library/Application Support/Outpost"))
        .ok_or_else(|| Error::NotImplemented("cannot locate home directory".into()))
}

/// Create/validate the database directory: 0700, not a symlink, a directory.
fn ensure_private_dir(dir: &Path) -> Result<(), Error> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(Error::Corrupt);
            }
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir)?;
            let meta = std::fs::symlink_metadata(dir)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(Error::Corrupt);
            }
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

/// Reject symlinked/non-regular database sidecar paths before SQLite opens
/// them, and tighten permissions to 0600 afterwards.
fn verify_db_paths(db_path: &Path) -> Result<(), Error> {
    for suffix in ["", "-wal", "-shm"] {
        let candidate = if suffix.is_empty() {
            db_path.to_path_buf()
        } else {
            PathBuf::from(format!("{}{}", db_path.display(), suffix))
        };
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(Error::Corrupt);
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn harden_db_files(db_path: &Path) -> Result<(), Error> {
    for suffix in ["", "-wal", "-shm"] {
        let candidate = if suffix.is_empty() {
            db_path.to_path_buf()
        } else {
            PathBuf::from(format!("{}{}", db_path.display(), suffix))
        };
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(Error::Corrupt);
                }
                std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o600))?;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Open (creating if needed) the Outpost SQLite database.
///
/// Verifies directory ownership/mode and absence of symlink targets before
/// opening, per SECURITY_AND_PRIVACY.md.
pub struct Database {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl Database {
    pub fn open(path: Option<&Path>) -> Result<Self, Error> {
        let dir = match path {
            Some(p) => p.to_path_buf(),
            None => app_support_dir()?,
        };

        ensure_private_dir(&dir)?;

        let db_path = dir.join("outpost.sqlite3");
        verify_db_paths(&db_path)?;

        // Create new database files with 0600 from the start (no 0644 window).
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&db_path)
        {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }

        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;

        // Strict pragmas before any schema access.
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA synchronous = NORMAL;",
        )?;
        harden_db_files(&db_path)?;

        // Determine schema version from the meta table. A file with no tables
        // at all (new or interrupted first open) is initialized as fresh v2.
        let meta_exists: bool = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='meta'",
            [],
            |row| row.get::<_, i64>(0).map(|v| v > 0),
        )?;
        let user_tables: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |row| row.get(0),
        )?;

        let version: Option<u64> = if meta_exists {
            let raw: Option<String> = conn
                .query_row(
                    "SELECT value FROM meta WHERE key = 'schema_version'",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            match raw {
                Some(v) => Some(v.parse::<u64>().map_err(|_| Error::Corrupt)?),
                None => return Err(Error::Corrupt),
            }
        } else {
            None
        };

        match version {
            None => {
                if user_tables != 0 {
                    return Err(Error::Corrupt);
                }
                let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
                tx.execute_batch(include_str!("sql/schema_v3.sql"))
                    .map_err(|e| Error::Migration(format!("schema v3 creation failed: {e}")))?;
                tx.commit()
                    .map_err(|e| Error::Migration(format!("schema v3 commit failed: {e}")))?;
            }
            Some(1) => {
                migrate_v1_to_v2(&conn, &dir)?;
                migrate_v2_to_v3(&conn, &dir)?;
            }
            Some(2) => migrate_v2_to_v3(&conn, &dir)?,
            Some(v) if v == SCHEMA_VERSION => {}
            Some(v) if v > SCHEMA_VERSION => return Err(Error::Corrupt),
            Some(_) => return Err(Error::Corrupt),
        }

        harden_db_files(&db_path)?;

        Ok(Self {
            conn: Mutex::new(conn),
            path: db_path,
        })
    }

    /// Execute a closure with exclusive access to the single writer connection.
    pub fn write<F, T>(&self, f: F) -> Result<T, Error>
    where
        F: FnOnce(&Connection) -> Result<T, Error>,
    {
        let conn = self.lock_conn()?;
        f(&conn)
    }

    /// Execute a read-only query with shared access.
    pub fn read<F, T>(&self, f: F) -> Result<T, Error>
    where
        F: FnOnce(&Connection) -> Result<T, Error>,
    {
        let conn = self.lock_conn()?;
        f(&conn)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Current schema version recorded in `meta` (should equal
    /// [`SCHEMA_VERSION`] after a successful open).
    pub fn schema_version(&self) -> Result<u64, Error> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let raw = raw.ok_or(Error::Corrupt)?;
        raw.parse::<u64>().map_err(|_| Error::Corrupt)
    }

    /// Latest committed scan generation, or 0 when no scan exists.
    pub fn latest_generation(&self) -> Result<u64, Error> {
        let conn = self.lock_conn()?;
        latest_generation_on(&conn)
    }

    pub(crate) fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>, Error> {
        self.conn
            .lock()
            .map_err(|_| Error::InvalidState("storage lock poisoned".into()))
    }
}

pub(crate) fn latest_generation_on(conn: &Connection) -> Result<u64, Error> {
    let max: Option<i64> =
        conn.query_row("SELECT MAX(generation) FROM scans", [], |row| row.get(0))?;
    Ok(max.unwrap_or(0).max(0) as u64)
}

/// Write a consistent snapshot of the v1 database to
/// `<dir>/outpost.sqlite3.bak.v1` with 0600 permissions.
///
/// `VACUUM INTO` includes committed WAL contents. The snapshot is written into
/// a private temp directory and atomically renamed over the target, so an
/// existing symlink at the target is replaced rather than followed and a
/// failed backup never leaves a truncated file behind.
fn migrate_v2_to_v3(conn: &Connection, dir: &Path) -> Result<(), Error> {
    if let Err(e) = write_db_backup(conn, dir, 2) {
        return Err(match e {
            Error::Migration(_) => e,
            _ => Error::Migration("v2 backup failed".into()),
        });
    }

    let run = || -> Result<(), Error> {
        let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        tx.execute_batch(include_str!("sql/migrate_v2_to_v3.sql"))?;
        tx.execute_batch("UPDATE meta SET value = '3' WHERE key = 'schema_version';")?;
        tx.commit()?;
        Ok(())
    };

    run().map_err(|e| match e {
        Error::Migration(_) => e,
        other => Error::Migration(format!("schema migration v2 -> v3 failed: {other}")),
    })
}

fn write_db_backup(conn: &Connection, dir: &Path, from_version: u64) -> Result<(), Error> {
    let backup_name = format!("outpost.sqlite3.bak.v{from_version}");
    let target = dir.join(&backup_name);
    if let Ok(meta) = std::fs::symlink_metadata(&target)
        && meta.is_dir()
    {
        return Err(Error::Migration(
            "v1 backup target path is a directory".into(),
        ));
    }

    let tmp_dir = dir.join(format!(".v{from_version}-backup-{}", uuid::Uuid::new_v4()));
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(&tmp_dir)?;
    let tmp_file = tmp_dir.join(&backup_name);

    let result = (|| -> Result<(), Error> {
        let tmp_file_str = tmp_file
            .to_str()
            .ok_or_else(|| Error::Migration("v1 backup path is not valid UTF-8".into()))?;
        let escaped = tmp_file_str.replace('\'', "''");
        conn.execute_batch(&format!("VACUUM INTO '{escaped}'"))
            .map_err(|e| Error::Migration(format!("v{from_version} backup failed: {e}")))?;
        std::fs::set_permissions(&tmp_file, std::fs::Permissions::from_mode(0o600))?;
        {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&tmp_file)?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp_file, &target)?;
        let meta = std::fs::symlink_metadata(&target)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(Error::Migration("v1 backup target is invalid".into()));
        }
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))?;
        if let Ok(dir_handle) = std::fs::File::open(dir) {
            let _ = dir_handle.sync_all();
        }
        Ok(())
    })();

    let _ = std::fs::remove_file(&tmp_file);
    let _ = std::fs::remove_dir(&tmp_dir);
    result
}

struct FindingRow {
    id: String,
    lifecycle: String,
    coverage_status: String,
    severity: String,
    confidence: String,
    title: String,
    summary: String,
    evidence_refs: String,
    last_seen: String,
}

/// Migration v1 -> v2. Backup first, then one IMMEDIATE transaction covering
/// DDL, fingerprint dedupe (archive duplicates to history, delete them),
/// unique index creation and metadata update. Any error rolls back fully.
fn migrate_v1_to_v2(conn: &Connection, dir: &Path) -> Result<(), Error> {
    if let Err(e) = write_db_backup(conn, dir, 1) {
        return Err(match e {
            Error::Migration(_) => e,
            _ => Error::Migration("v1 backup failed".into()),
        });
    }

    let run = || -> Result<(), Error> {
        let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        tx.execute_batch(include_str!("sql/migrate_v1_to_v2.sql"))?;
        dedupe_findings(&tx)?;
        tx.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);
             UPDATE meta SET value = '2' WHERE key = 'schema_version';",
        )?;
        tx.commit()?;
        Ok(())
    };

    run().map_err(|e| match e {
        Error::Migration(_) => e,
        other => Error::Migration(format!("schema migration v1 -> v2 failed: {other}")),
    })
}

/// Archive duplicate-fingerprint findings into `finding_history` with reason
/// `migration_duplicate`, then delete the duplicates.
///
/// Keeper: newest `last_seen` (SQLite `julianday` ordering), ties broken by
/// lexicographically greatest `id`. Archived rows use the duplicate's own
/// finding id as the history row id and reference the surviving finding via
/// `finding_id` (the history FK requires an existing finding).
fn dedupe_findings(tx: &Transaction<'_>) -> Result<(), Error> {
    let fingerprints: Vec<String> = {
        let mut stmt = tx
            .prepare("SELECT fingerprint FROM findings GROUP BY fingerprint HAVING COUNT(*) > 1")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };

    for fingerprint in fingerprints {
        let rows: Vec<FindingRow> = {
            let mut stmt = tx.prepare(
                "SELECT id, lifecycle, coverage_status, severity, confidence, title, summary, evidence_refs, last_seen
                 FROM findings WHERE fingerprint = ?1
                 ORDER BY COALESCE(julianday(last_seen), 0) DESC, last_seen DESC, id DESC",
            )?;
            let mapped = stmt.query_map(params![&fingerprint], |row| {
                Ok(FindingRow {
                    id: row.get(0)?,
                    lifecycle: row.get(1)?,
                    coverage_status: row.get(2)?,
                    severity: row.get(3)?,
                    confidence: row.get(4)?,
                    title: row.get(5)?,
                    summary: row.get(6)?,
                    evidence_refs: row.get(7)?,
                    last_seen: row.get(8)?,
                })
            })?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row?);
            }
            out
        };

        let Some(keeper) = rows.first() else {
            continue;
        };
        for dup in rows.iter().skip(1) {
            tx.execute(
                "INSERT INTO finding_history
                   (id, finding_id, scan_id, lifecycle, coverage_status, severity, confidence, title, summary, evidence_refs, reason, observed_at)
                 VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    dup.id,
                    keeper.id,
                    dup.lifecycle,
                    dup.coverage_status,
                    dup.severity,
                    dup.confidence,
                    dup.title,
                    dup.summary,
                    dup.evidence_refs,
                    crate::types::HISTORY_REASON_MIGRATION_DUPLICATE,
                    dup.last_seen,
                ],
            )?;
            tx.execute("DELETE FROM findings WHERE id = ?1", params![dup.id])?;
        }
    }
    Ok(())
}
