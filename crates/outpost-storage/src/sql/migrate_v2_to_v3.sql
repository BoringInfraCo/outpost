-- Outpost schema migration v2 -> v3 (DDL portion).
-- Executed inside one IMMEDIATE transaction by `Database::migrate_v2_to_v3`.
-- One upstream vulnerability can affect several packages (e.g. one OSV entry
-- covering many ecosystems), so advisory identity includes the package:
-- PRIMARY KEY (source, source_id, ecosystem, canonical_name). Nothing
-- references advisories, so rebuilding the table is safe.
-- Do not add PRAGMA statements here: SQLite forbids some of them inside a tx.

CREATE TABLE advisories_v3 (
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

INSERT INTO advisories_v3
  (source, source_id, aliases, ecosystem, canonical_name, version_range, severity,
   published, modified, withdrawn, ref_url, attribution, fetched_at, ranges_json, versions_json)
SELECT source, source_id, aliases, ecosystem, canonical_name, version_range, severity,
       published, modified, withdrawn, ref_url, attribution, fetched_at, ranges_json, versions_json
FROM advisories;

DROP TABLE advisories;
ALTER TABLE advisories_v3 RENAME TO advisories;

CREATE INDEX IF NOT EXISTS idx_advisories_lookup ON advisories(ecosystem, canonical_name);
