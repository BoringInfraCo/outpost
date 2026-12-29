//! Outpost daemon: scan pipeline, SQLite storage, IPC server.
//!
//! Runs as the current user, owns the single SQLite writer, and serves
//! protocol v1 over a private Unix domain socket. No privileged helper.
//! A background scheduler runs bounded scans only while the user has
//! enabled background monitoring and not paused it (R3 lifecycle); manual
//! scans remain available at any time. One daemon instance at a time is
//! enforced with a pid lock file beside the database.

pub mod scan;
mod server;

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use outpost_core::{ActivityKind, ScanTrigger};
use outpost_intel::IntelConsent;

pub use scan::{ScanPipeline, TickAction};
pub use server::DaemonServer;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("daemon error: {0}")]
    Daemon(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("storage: {0}")]
    Storage(#[from] outpost_storage::Error),
    #[error("ipc: {0}")]
    Ipc(#[from] outpost_ipc::Error),
    #[error("scan cancelled")]
    Cancelled,
    #[error("not implemented: {0}")]
    NotImplemented(String),
}

/// Default scheduled-scan interval: 6 hours (RELIABILITY_ENGINEERING.md).
pub const DEFAULT_SCHEDULE_INTERVAL_SECS: u64 = 6 * 60 * 60;
/// Scheduler tick cadence.
const SCHEDULER_TICK_SECS: u64 = 30;

/// Absolute `OUTPOST_DATA_DIR` override for isolated development/tests.
/// Relative or empty values are ignored (same-user threat model applies).
fn data_dir_override() -> Option<PathBuf> {
    std::env::var_os("OUTPOST_DATA_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// Scheduled interval override via `OUTPOST_SCHEDULE_INTERVAL_SECS`
/// (clamped to 5s..=7d); defaults to [`DEFAULT_SCHEDULE_INTERVAL_SECS`].
fn schedule_interval() -> Duration {
    let secs = std::env::var("OUTPOST_SCHEDULE_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v >= 5)
        .map(|v| v.min(7 * 24 * 60 * 60))
        .unwrap_or(DEFAULT_SCHEDULE_INTERVAL_SECS);
    Duration::from_secs(secs)
}

/// Enforce a single daemon instance with an exclusive pid lock file beside
/// the database. A live holder pid refuses startup; a stale lock (dead pid)
/// is reclaimed. The returned file must be kept alive for the process life.
fn acquire_instance_lock(db_path: &Path) -> Result<File, Error> {
    let lock_path = db_path
        .parent()
        .map(|d| d.join("daemon.lock"))
        .ok_or_else(|| Error::Daemon("database path has no parent directory".into()))?;
    for attempt in 0..2 {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&lock_path)
        {
            Ok(mut file) => {
                let _ = writeln!(file, "{}", std::process::id());
                return Ok(file);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let holder = read_lock_pid(&lock_path);
                let alive = holder.is_some_and(pid_alive);
                if alive {
                    return Err(Error::Daemon(format!(
                        "another outpost-daemon is already running (pid {})",
                        holder.unwrap_or_default()
                    )));
                }
                if attempt == 1 {
                    return Err(Error::Daemon(
                        "daemon lock is held by an unresponsive holder".into(),
                    ));
                }
                // Stale lock from a dead holder: reclaim and retry once.
                let _ = std::fs::remove_file(&lock_path);
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(Error::Daemon(
        "could not acquire daemon instance lock".into(),
    ))
}

fn read_lock_pid(lock_path: &Path) -> Option<i64> {
    std::fs::read_to_string(lock_path)
        .ok()?
        .trim()
        .parse::<i64>()
        .ok()
}

fn pid_alive(pid: i64) -> bool {
    if pid <= 1 {
        return false;
    }
    // SAFETY: kill(pid, 0) only probes existence/permissions; no signal sent.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Background scheduler: every tick, start a scheduled scan when background
/// monitoring is enabled, not paused, and the interval elapsed; otherwise
/// refresh one due advisory source when advisory updates are opted in.
async fn run_scheduler(pipeline: ScanPipeline, interval: Duration) {
    let mut ticker = tokio::time::interval(Duration::from_secs(SCHEDULER_TICK_SECS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        let action = match pipeline.scheduled_tick(Utc::now(), interval) {
            Ok(action) => action,
            Err(err) => {
                tracing::warn!(%err, "scheduler tick failed; will retry");
                continue;
            }
        };
        match action {
            TickAction::Idle => {}
            TickAction::StartScheduledScan => {
                let started = pipeline.start_scan(ScanTrigger::Scheduled);
                tracing::info!(scan_id = %started.scan_id, coalesced = started.coalesced, "scheduled scan started");
            }
            TickAction::RefreshIntel(source) => {
                let worker = pipeline.clone();
                let outcome = tokio::task::spawn_blocking(move || {
                    worker.refresh_intel(source, IntelConsent::network_update_only())
                })
                .await;
                match outcome {
                    Ok(Ok(result)) => {
                        tracing::info!(source = source.as_str(), status = ?result, "scheduled intel refresh finished");
                    }
                    Ok(Err(err)) => {
                        tracing::warn!(%err, source = source.as_str(), "scheduled intel refresh failed");
                    }
                    Err(join_err) => {
                        tracing::error!(%join_err, "intel refresh task panicked");
                    }
                }
            }
        }
    }
}

pub async fn run(socket_path: &Path) -> Result<(), Error> {
    tracing::info!("outpost-daemon starting");

    // Open storage (creates DB if needed). Uses
    // ~/Library/Application Support/Outpost/ by default;
    // OUTPOST_DATA_DIR overrides for isolated development/tests.
    let storage = match data_dir_override() {
        Some(dir) => outpost_storage::Database::open(Some(&dir))?,
        None => outpost_storage::Database::open(None)?,
    };
    tracing::info!("storage opened at {:?}", storage.path());

    // Single-instance lock beside the database; keep the handle alive.
    let _instance_lock = acquire_instance_lock(storage.path())?;

    let _ = storage.record_activity(
        ActivityKind::DaemonStarted,
        None,
        "Daemon started",
        Utc::now(),
    );

    let pipeline = ScanPipeline::new(storage);

    let interval = schedule_interval();
    tracing::info!(interval_secs = interval.as_secs(), "scheduler armed");
    tokio::spawn(run_scheduler(pipeline.clone(), interval));

    let server = DaemonServer::bind(socket_path).await?;
    tracing::info!("daemon IPC server bound to {:?}", socket_path);

    server.run(pipeline).await?;

    Ok(())
}
