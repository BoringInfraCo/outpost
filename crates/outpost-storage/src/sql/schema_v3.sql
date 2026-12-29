-- Outpost database schema v2
-- Applied on first creation of a fresh database (or via the v1 -> v2 migration).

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
  ranges_json TEXT NOT NULL DEFAULT '[]',
  versions_json TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY (source, source_id, ecosystem, canonical_name)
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
  acknowledgement_reason TEXT,
  suppression_reason TEXT,
  resolved_at TEXT,
  resolved_reason TEXT,
  FOREIGN KEY (asset_id) REFERENCES assets(id)
);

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

CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);
CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset_id);
CREATE INDEX IF NOT EXISTS idx_findings_lifecycle ON findings(lifecycle);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings(rule_id);
CREATE INDEX IF NOT EXISTS idx_coverage_scan ON coverage(scan_id);
CREATE INDEX IF NOT EXISTS idx_observations_scan ON observations(scan_id);
CREATE INDEX IF NOT EXISTS idx_observations_asset ON observations(asset_id);
CREATE INDEX IF NOT EXISTS idx_history_finding ON finding_history(finding_id);
CREATE INDEX IF NOT EXISTS idx_activity_time ON activity(timestamp);
CREATE INDEX IF NOT EXISTS idx_agent_servers_agent ON agent_servers(agent_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_servers_identity ON agent_servers(agent_id, family, label);
CREATE INDEX IF NOT EXISTS idx_agent_servers_label ON agent_servers(family, label);
CREATE INDEX IF NOT EXISTS idx_scans_generation ON scans(generation);
CREATE INDEX IF NOT EXISTS idx_advisories_lookup ON advisories(ecosystem, canonical_name);

INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', '3');
