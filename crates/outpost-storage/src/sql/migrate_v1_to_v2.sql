-- Outpost schema migration v1 -> v2 (DDL portion).
-- Executed inside one IMMEDIATE transaction by `Database::migrate_v1_to_v2`.
-- Duplicate-fingerprint archiving and creation of the unique fingerprint index
-- happen in Rust between this batch and the metadata update.
-- Do not add PRAGMA statements here: SQLite forbids some of them inside a tx.

ALTER TABLE advisories ADD COLUMN ranges_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE advisories ADD COLUMN versions_json TEXT NOT NULL DEFAULT '[]';

ALTER TABLE findings ADD COLUMN acknowledgement_reason TEXT;
ALTER TABLE findings ADD COLUMN suppression_reason TEXT;
ALTER TABLE findings ADD COLUMN resolved_at TEXT;
ALTER TABLE findings ADD COLUMN resolved_reason TEXT;

CREATE TABLE IF NOT EXISTS finding_history (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL,
  scan_id TEXT,
  lifecycle TEXT NOT NULL,
  coverage_status TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  evidence_refs TEXT NOT NULL,
  reason TEXT,
  observed_at TEXT NOT NULL,
  FOREIGN KEY (finding_id) REFERENCES findings(id)
);

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  family TEXT NOT NULL,
  source_label TEXT NOT NULL,
  adapter_status TEXT NOT NULL,
  confidence TEXT NOT NULL,
  permission_mode TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_servers (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  family TEXT NOT NULL,
  label TEXT NOT NULL,
  transport TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  FOREIGN KEY (agent_id) REFERENCES agents(id)
);

CREATE TABLE IF NOT EXISTS agent_server_reviews (
  family TEXT NOT NULL,
  label TEXT NOT NULL,
  reviewed INTEGER NOT NULL,
  reviewed_at TEXT NOT NULL,
  PRIMARY KEY (family, label)
);

CREATE TABLE IF NOT EXISTS intel_sources (
  source TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  fetched_at TEXT,
  record_count INTEGER NOT NULL DEFAULT 0,
  stale_after TEXT,
  last_error TEXT
);

CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings(rule_id);
CREATE INDEX IF NOT EXISTS idx_observations_scan ON observations(scan_id);
CREATE INDEX IF NOT EXISTS idx_observations_asset ON observations(asset_id);
CREATE INDEX IF NOT EXISTS idx_history_finding ON finding_history(finding_id);
CREATE INDEX IF NOT EXISTS idx_agent_servers_agent ON agent_servers(agent_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_servers_identity ON agent_servers(agent_id, family, label);
CREATE INDEX IF NOT EXISTS idx_agent_servers_label ON agent_servers(family, label);
CREATE INDEX IF NOT EXISTS idx_scans_generation ON scans(generation);
CREATE INDEX IF NOT EXISTS idx_advisories_lookup ON advisories(ecosystem, canonical_name);
