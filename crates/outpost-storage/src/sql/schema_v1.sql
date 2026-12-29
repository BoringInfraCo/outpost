-- Outpost database schema v1
-- Applied on first creation of a fresh database.

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  trigger TEXT NOT NULL,
  started_at TEXT NOT NULL,
  ended_at TEXT,
  state TEXT NOT NULL,
  ruleset_version TEXT NOT NULL,
  intel_snapshot TEXT,
  generation INTEGER NOT NULL,
  collector_count INTEGER NOT NULL DEFAULT 0,
  completed_collectors INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS coverage (
  scan_id TEXT NOT NULL,
  collector_id TEXT NOT NULL,
  status TEXT NOT NULL,
  scope TEXT NOT NULL,
  reason_code TEXT,
  observed_at TEXT NOT NULL,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  PRIMARY KEY (scan_id, collector_id),
  FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  ecosystem TEXT,
  canonical_name TEXT NOT NULL,
  version TEXT,
  source TEXT NOT NULL,
  location_label TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  confidence TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS observations (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL,
  asset_id TEXT,
  collector_id TEXT NOT NULL,
  field TEXT NOT NULL,
  typed_value TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  FOREIGN KEY (scan_id) REFERENCES scans(id),
  FOREIGN KEY (asset_id) REFERENCES assets(id)
);

CREATE TABLE IF NOT EXISTS advisories (
  source TEXT NOT NULL,
  source_id TEXT NOT NULL,
  aliases TEXT NOT NULL DEFAULT '[]',
  ecosystem TEXT NOT NULL,
  canonical_name TEXT NOT NULL,
  version_range TEXT,
  severity TEXT,
  published TEXT,
  modified TEXT,
  withdrawn TEXT,
  ref_url TEXT,
  attribution TEXT,
  fetched_at TEXT NOT NULL,
  PRIMARY KEY (source, source_id)
);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  rule_version INTEGER NOT NULL,
  asset_id TEXT,
  severity TEXT NOT NULL,
  confidence TEXT NOT NULL,
  lifecycle TEXT NOT NULL,
  coverage_status TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  evidence_refs TEXT NOT NULL DEFAULT '[]',
  guidance_id TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  last_verified_at TEXT,
  suppression_until TEXT,
  FOREIGN KEY (asset_id) REFERENCES assets(id)
);

CREATE TABLE IF NOT EXISTS activity (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  timestamp TEXT NOT NULL,
  related_id TEXT,
  sanitized_summary TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset_id);
CREATE INDEX IF NOT EXISTS idx_findings_lifecycle ON findings(lifecycle);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_coverage_scan ON coverage(scan_id);
CREATE INDEX IF NOT EXISTS idx_activity_time ON activity(timestamp);

INSERT INTO meta (key, value) VALUES ('schema_version', '1');
