//! Advisory cache and intel source state repository methods.
//!
//! Feed content is untrusted data: only typed fields are persisted (no
//! descriptions/HTML/payloads). Replacements are atomic per source and a
//! failed refresh never clears previously cached advisories.

use chrono::{DateTime, Duration, Utc};
use outpost_core::{Advisory, AdvisoryRange, AdvisorySource, FindingId};
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};

use crate::codec::{
    advisory_source_parse, bounded_label, ts_fmt, ts_fmt_opt, ts_parse, ts_parse_opt, validate_text,
};
use crate::db::{Database, Error};
use crate::repo_findings::{FINDING_COLUMNS, RawFinding, resolve_finding_row};
use crate::types::{IntelSourceStatus, IntelStatus, RESOLVED_REASON_SOURCE_WITHDRAWN};

/// Proposed stale threshold for cached advisory feeds.
pub(crate) const STALE_AFTER_HOURS: i64 = 72;

const ADVISORY_COLUMNS: &str = "source, source_id, aliases, ecosystem, canonical_name, \
 version_range, severity, published, modified, withdrawn, ref_url, attribution, fetched_at, \
 ranges_json, versions_json";

fn advisory_from_row(row: &Row<'_>) -> Result<Advisory, Error> {
    let source_raw: String = row.get(0)?;
    let source_id: String = row.get(1)?;
    let aliases_raw: String = row.get(2)?;
    let ecosystem: String = row.get(3)?;
    let canonical_name: String = row.get(4)?;
    let version_range: Option<String> = row.get(5)?;
    let severity: Option<String> = row.get(6)?;
    let published: Option<String> = row.get(7)?;
    let modified: Option<String> = row.get(8)?;
    let withdrawn: Option<String> = row.get(9)?;
    let ref_url: Option<String> = row.get(10)?;
    let attribution: Option<String> = row.get(11)?;
    let fetched_at: String = row.get(12)?;
    let ranges_raw: String = row.get(13)?;
    let versions_raw: String = row.get(14)?;

    let aliases: Vec<String> = serde_json::from_str(&aliases_raw).map_err(|_| Error::Corrupt)?;
    let ranges: Vec<AdvisoryRange> =
        serde_json::from_str(&ranges_raw).map_err(|_| Error::Corrupt)?;
    let affected_versions: Vec<String> =
        serde_json::from_str(&versions_raw).map_err(|_| Error::Corrupt)?;

    Ok(Advisory {
        source: advisory_source_parse(&source_raw)?,
        source_id,
        aliases,
        ecosystem,
        canonical_name,
        version_range,
        severity,
        published: ts_parse_opt(published)?,
        modified: ts_parse_opt(modified)?,
        withdrawn: ts_parse_opt(withdrawn)?,
        ref_url,
        attribution,
        fetched_at: ts_parse(&fetched_at)?,
        ranges,
        affected_versions,
    })
}

fn query_advisories(
    conn: &Connection,
    tail_sql: &str,
    values: &[&dyn rusqlite::ToSql],
) -> Result<Vec<Advisory>, Error> {
    let sql = format!("SELECT {ADVISORY_COLUMNS} FROM advisories {tail_sql}");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(values)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(advisory_from_row(row)?);
    }
    Ok(out)
}

fn source_status_row(row: &Row<'_>, now: &DateTime<Utc>) -> Result<IntelSourceStatus, Error> {
    let source: String = row.get(0)?;
    let status: String = row.get(1)?;
    let fetched_raw: Option<String> = row.get(2)?;
    let record_count: i64 = row.get(3)?;
    let stale_after_raw: Option<String> = row.get(4)?;
    let last_error: Option<String> = row.get(5)?;
    let fetched_at = ts_parse_opt(fetched_raw)?;
    let stale_after = ts_parse_opt(stale_after_raw)?;
    let stale = match (fetched_at, stale_after) {
        (Some(_), Some(stale_after)) => *now >= stale_after,
        _ => true,
    };
    Ok(IntelSourceStatus {
        source,
        status,
        fetched_at,
        record_count: u32::try_from(record_count.max(0)).map_err(|_| Error::Corrupt)?,
        stale_after,
        stale,
        last_error,
    })
}

fn load_source_status(
    conn: &Connection,
    source: AdvisorySource,
    now: &DateTime<Utc>,
) -> Result<IntelSourceStatus, Error> {
    let mut stmt = conn.prepare(
        "SELECT source, status, fetched_at, record_count, stale_after, last_error
         FROM intel_sources WHERE source = ?1",
    )?;
    let mut rows = stmt.query(params![source.as_str()])?;
    match rows.next()? {
        Some(row) => source_status_row(row, now),
        None => Err(Error::Corrupt),
    }
}

impl Database {
    /// Atomically replace all cached advisories for `source`.
    ///
    /// Callers must validate the feed before calling. An empty slice still
    /// replaces the source (a validated, authoritative empty feed). Rows are
    /// inserted with `fetched_at`, `stale_after = fetched_at + 72h`, and the
    /// source is marked `status = "ok"` with `last_error = NULL`.
    pub fn replace_source_advisories(
        &self,
        source: AdvisorySource,
        advisories: &[Advisory],
        fetched_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<IntelSourceStatus, Error> {
        self.store_advisories(source, advisories, fetched_at, now, None)
    }

    /// Merge a single non-authoritative GitHub page. Never evict older
    /// identities to satisfy the bound. A rejected page rolls back in full.
    pub fn merge_github_page(
        &self,
        advisories: &[Advisory],
        fetched_at: DateTime<Utc>,
        now: DateTime<Utc>,
        limit: usize,
    ) -> Result<IntelSourceStatus, Error> {
        if advisories.is_empty() || advisories.len() > limit {
            return Err(Error::Validation("unsafe GitHub page size".into()));
        }
        self.store_advisories(
            AdvisorySource::GitHubAdvisory,
            advisories,
            fetched_at,
            now,
            Some(limit),
        )
    }

    fn store_advisories(
        &self,
        source: AdvisorySource,
        advisories: &[Advisory],
        fetched_at: DateTime<Utc>,
        now: DateTime<Utc>,
        merge_limit: Option<usize>,
    ) -> Result<IntelSourceStatus, Error> {
        let mut seen_ids = std::collections::HashSet::new();
        for adv in advisories {
            if adv.source != source {
                return Err(Error::Validation(
                    "advisory source does not match replacement source".into(),
                ));
            }
            validate_text("advisory source id", &adv.source_id, 1, 256)?;
            validate_text("advisory ecosystem", &adv.ecosystem, 1, 128)?;
            validate_text("advisory canonical name", &adv.canonical_name, 1, 512)?;
            // Advisory identity includes the package: one upstream
            // vulnerability id can cover several affected packages.
            if !seen_ids.insert((
                adv.source_id.as_str(),
                adv.ecosystem.as_str(),
                adv.canonical_name.as_str(),
            )) {
                return Err(Error::Validation(
                    "duplicate advisory identity in replacement".into(),
                ));
            }
        }

        let conn = self.lock_conn()?;
        let tx = rusqlite::Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
        if merge_limit.is_none() {
            tx.execute(
                "DELETE FROM advisories WHERE source = ?1",
                params![source.as_str()],
            )?;
        }
        {
            let mut stmt = tx.prepare(
                "INSERT INTO advisories
                   (source, source_id, aliases, ecosystem, canonical_name, version_range, severity,
                    published, modified, withdrawn, ref_url, attribution, fetched_at, ranges_json, versions_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                 ON CONFLICT(source, source_id, ecosystem, canonical_name) DO UPDATE SET
                   aliases = excluded.aliases,
                   ecosystem = excluded.ecosystem,
                   canonical_name = excluded.canonical_name,
                   version_range = excluded.version_range,
                   severity = excluded.severity,
                   published = excluded.published,
                   modified = excluded.modified,
                   withdrawn = excluded.withdrawn,
                   ref_url = excluded.ref_url,
                   attribution = excluded.attribution,
                   fetched_at = excluded.fetched_at,
                   ranges_json = excluded.ranges_json,
                   versions_json = excluded.versions_json",
            )?;
            for adv in advisories {
                let aliases = serde_json::to_string(&adv.aliases)
                    .map_err(|_| Error::Validation("invalid advisory aliases".into()))?;
                let ranges = serde_json::to_string(&adv.ranges)
                    .map_err(|_| Error::Validation("invalid advisory ranges".into()))?;
                let versions = serde_json::to_string(&adv.affected_versions)
                    .map_err(|_| Error::Validation("invalid advisory versions".into()))?;
                stmt.execute(params![
                    source.as_str(),
                    adv.source_id,
                    aliases,
                    adv.ecosystem,
                    adv.canonical_name,
                    adv.version_range,
                    adv.severity,
                    ts_fmt_opt(&adv.published),
                    ts_fmt_opt(&adv.modified),
                    ts_fmt_opt(&adv.withdrawn),
                    adv.ref_url,
                    adv.attribution,
                    ts_fmt(&fetched_at),
                    ranges,
                    versions,
                ])?;
            }
        }
        // Retained rows keep their original observation time. The source
        // expires with its oldest record, while refresh scheduling uses
        // the latest successful fetch time. Timestamps are UTC via ts_fmt.
        let (count, oldest) = if let Some(limit) = merge_limit {
            let (count, oldest): (i64, String) = tx.query_row(
                "SELECT COUNT(*), MIN(fetched_at) FROM advisories WHERE source = ?1",
                [source.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let count = usize::try_from(count).map_err(|_| Error::Corrupt)?;
            if count > limit {
                return Err(Error::Validation("GitHub cache limit exceeded".into()));
            }
            (count, ts_parse(&oldest)?)
        } else {
            (advisories.len(), fetched_at)
        };
        let stale_after = oldest
            .checked_add_signed(Duration::hours(STALE_AFTER_HOURS))
            .ok_or_else(|| Error::Validation("fetched_at out of range".into()))?;
        tx.execute(
            "INSERT INTO intel_sources (source, status, fetched_at, record_count, stale_after, last_error)
             VALUES (?1, 'ok', ?2, ?3, ?4, NULL)
             ON CONFLICT(source) DO UPDATE SET
               status = 'ok',
               fetched_at = excluded.fetched_at,
               record_count = excluded.record_count,
               stale_after = excluded.stale_after,
               last_error = NULL",
            params![
                source.as_str(),
                ts_fmt(&fetched_at),
                count as i64,
                ts_fmt(&stale_after),
            ],
        )?;
        tx.commit()?;
        load_source_status(&conn, source, &now)
    }

    /// Record a refresh failure for `source`. Existing cached advisories and
    /// the previous `fetched_at`/`stale_after`/`record_count` are preserved;
    /// only `status = "error"` and `last_error = error_code` change.
    pub fn record_intel_failure(
        &self,
        source: AdvisorySource,
        error_code: &str,
        now: DateTime<Utc>,
    ) -> Result<IntelSourceStatus, Error> {
        let error_code = validate_text("intel error code", error_code, 1, 64)?;
        let conn = self.lock_conn()?;
        let tx = rusqlite::Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM intel_sources WHERE source = ?1",
                params![source.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_some() {
            tx.execute(
                "UPDATE intel_sources SET status = 'error', last_error = ?2 WHERE source = ?1",
                params![source.as_str(), error_code],
            )?;
        } else {
            let count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM advisories WHERE source = ?1",
                params![source.as_str()],
                |row| row.get(0),
            )?;
            tx.execute(
                "INSERT INTO intel_sources (source, status, fetched_at, record_count, stale_after, last_error)
                 VALUES (?1, 'error', NULL, ?2, NULL, ?3)",
                params![source.as_str(), count, error_code],
            )?;
        }
        tx.commit()?;
        load_source_status(&conn, source, &now)
    }

    /// Aggregate cache freshness state. `mode`: `"offline"` when no source has
    /// ever been fetched, `"stale"` when any source is stale, else `"cached"`.
    /// Stale per source: missing `fetched_at`/`stale_after` or `now >= stale_after`.
    pub fn intel_status(&self, now: DateTime<Utc>) -> Result<IntelStatus, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT source, status, fetched_at, record_count, stale_after, last_error
             FROM intel_sources ORDER BY source ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut sources = Vec::new();
        let mut last_refresh: Option<DateTime<Utc>> = None;
        while let Some(row) = rows.next()? {
            let status = source_status_row(row, &now)?;
            if let Some(fetched) = status.fetched_at {
                last_refresh = Some(match last_refresh {
                    Some(prev) if prev >= fetched => prev,
                    _ => fetched,
                });
            }
            sources.push(status);
        }
        let any_fetched = sources.iter().any(|s| s.fetched_at.is_some());
        let any_stale = sources.iter().any(|s| s.stale);
        let mode = if !any_fetched {
            "offline"
        } else if any_stale {
            "stale"
        } else {
            "cached"
        };
        Ok(IntelStatus {
            mode: mode.to_string(),
            last_refresh,
            sources,
        })
    }

    /// All cached advisories ordered by `(source, source_id)`.
    pub fn list_advisories(&self) -> Result<Vec<Advisory>, Error> {
        let conn = self.lock_conn()?;
        query_advisories(
            &conn,
            "ORDER BY source ASC, source_id ASC, ecosystem ASC, canonical_name ASC",
            &[],
        )
    }

    /// Cached advisories matching exact `(ecosystem, canonical_name)` identity,
    /// ordered by `(source, source_id)`. Version-range matching is the caller's
    /// responsibility (ecosystem-aware), never lexical SQL comparison.
    pub fn advisories_for(
        &self,
        ecosystem: &str,
        canonical_name: &str,
    ) -> Result<Vec<Advisory>, Error> {
        let conn = self.lock_conn()?;
        query_advisories(
            &conn,
            "WHERE ecosystem = ?1 AND canonical_name = ?2 ORDER BY source ASC, source_id ASC, ecosystem ASC, canonical_name ASC",
            &[&ecosystem, &canonical_name],
        )
    }

    /// Resolve active advisory findings whose evidence contains the exact ref
    /// `advisory:<source>:<source_id>`. Only `toolchain.advisory.affected` and
    /// `editor.extension.advisory` findings are candidates; other findings and
    /// other advisory findings are preserved. Sets `resolved_reason =
    /// "source_withdrawn"`, appends history and activity, returns resolved ids.
    pub fn resolve_withdrawn_advisory(
        &self,
        source: AdvisorySource,
        source_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<FindingId>, Error> {
        let source_id = validate_text("advisory source id", source_id, 1, 256)?;
        let target_ref = format!("advisory:{}:{}", source.as_str(), source_id);

        let conn = self.lock_conn()?;
        let tx = rusqlite::Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;

        let mut findings = Vec::new();
        {
            let sql = format!(
                "SELECT {FINDING_COLUMNS} FROM findings
                 WHERE lifecycle != 'resolved'
                   AND rule_id IN ('toolchain.advisory.affected', 'editor.extension.advisory')
                 ORDER BY id ASC"
            );
            let mut stmt = tx.prepare(&sql)?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let raw = RawFinding::from_row(row)?;
                let finding = raw.into_finding()?;
                if finding.evidence_refs.iter().any(|r| r == &target_ref) {
                    findings.push(finding);
                }
            }
        }

        let mut resolved = Vec::new();
        for mut finding in findings {
            let summary = format!(
                "Finding resolved: {} (advisory withdrawn)",
                bounded_label(&finding.rule_id)
            );
            resolve_finding_row(
                &tx,
                &mut finding,
                RESOLVED_REASON_SOURCE_WITHDRAWN,
                &summary,
                &now,
            )?;
            resolved.push(finding.id);
        }
        tx.commit()?;
        Ok(resolved)
    }
}
