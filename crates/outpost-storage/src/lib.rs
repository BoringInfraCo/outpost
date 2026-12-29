//! Outpost SQLite storage: single writer, migrations, transactions.
//!
//! Database lives at `~/Library/Application Support/Outpost/` with a 0700
//! directory and 0600 DB/WAL/SHM files. One writer via `Database::write()` /
//! repository methods on [`Database`]. Schema version 2 adds finding lifecycle
//! metadata/history, agent and MCP metadata, typed settings and intel cache
//! state; v1 databases are migrated transactionally after a 0600 backup.

mod codec;
pub mod db;
mod repo_activity;
mod repo_findings;
mod repo_intel;
mod repo_inventory;
mod repo_scans;
mod repo_settings;
pub mod types;

pub use db::{Database, Error, SCHEMA_VERSION};
pub use types::*;

#[cfg(test)]
mod tests;
