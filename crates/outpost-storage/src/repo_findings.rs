//! Finding queries, lifecycle actions and history.

use chrono::{DateTime, Duration, Utc};
use outpost_core::{
    ActivityKind, AssetId, Finding, FindingId, FindingLifecycle, FindingSummary, ScanId,
};
use rusqlite::{
    Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params, params_from_iter,
    types::Value,
};
use uuid::Uuid;

use crate::codec::{
    bounded_label, confidence_parse, confidence_str, coverage_parse, coverage_str, lifecycle_parse,
    lifecycle_str, parse_generation_cursor, resolve_limit, severity_parse, severity_str, ts_fmt,
    ts_fmt_opt, ts_parse, ts_parse_opt,
};
use crate::db::{Database, Error, latest_generation_on};
use crate::repo_activity::insert_activity;
use crate::types::{
    FindingCategory, FindingFilter, FindingHistoryEntry, FindingListItem, FindingPage,
    FindingStateFilter, HISTORY_REASON_ACKNOWLEDGED, HISTORY_REASON_SUPPRESSED,
    SUPPRESSION_REASONS,
};

pub(crate) const FINDING_COLUMNS: &str = "id, fingerprint, rule_id, rule_version, asset_id, \
 severity, confidence, lifecycle, coverage_status, title, summary, evidence_refs, guidance_id, \
 first_seen, last_seen, last_verified_at, suppression_until, acknowledgement_reason, \
 suppression_reason, resolved_at, resolved_reason";

/// Raw string row for `findings`; converted with explicit codecs so corrupt
/// rows surface as `Error::Corrupt` rather than panics.
pub(crate) struct RawFinding {
    id: String,
    fingerprint: String,
    rule_id: String,
    rule_version: i64,
    asset_id: Option<String>,
    severity: String,
    confidence: String,
    lifecycle: String,
    coverage_status: String,
    title: String,
    summary: String,
    evidence_refs: String,
    guidance_id: Option<String>,
    first_seen: String,
    last_seen: String,
    last_verified_at: Option<String>,
    suppression_until: Option<String>,
    acknowledgement_reason: Option<String>,
    suppression_reason: Option<String>,
    resolved_at: Option<String>,
    resolved_reason: Option<String>,
}

impl RawFinding {
    pub(crate) fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            fingerprint: row.get(1)?,
            rule_id: row.get(2)?,
            rule_version: row.get(3)?,
            asset_id: row.get(4)?,
            severity: row.get(5)?,
            confidence: row.get(6)?,
            lifecycle: row.get(7)?,
            coverage_status: row.get(8)?,
            title: row.get(9)?,
            summary: row.get(10)?,
            evidence_refs: row.get(11)?,
            guidance_id: row.get(12)?,
            first_seen: row.get(13)?,
            last_seen: row.get(14)?,
            last_verified_at: row.get(15)?,
            suppression_until: row.get(16)?,
            acknowledgement_reason: row.get(17)?,
            suppression_reason: row.get(18)?,
            resolved_at: row.get(19)?,
            resolved_reason: row.get(20)?,
        })
    }

    pub(crate) fn into_finding(self) -> Result<Finding, Error> {
        let id = FindingId(parse_uuid(&self.id)?);
        let asset_id = match self.asset_id {
            Some(v) => Some(AssetId(parse_uuid(&v)?)),
            None => None,
        };
        let rule_version = u32::try_from(self.rule_version).map_err(|_| Error::Corrupt)?;
        let evidence_refs: Vec<String> =
            serde_json::from_str(&self.evidence_refs).map_err(|_| Error::Corrupt)?;
        Ok(Finding {
            id,
            fingerprint: self.fingerprint,
            rule_id: self.rule_id,
            rule_version,
            asset_id,
            severity: severity_parse(&self.severity)?,
            confidence: confidence_parse(&self.confidence)?,
            lifecycle: lifecycle_parse(&self.lifecycle)?,
            coverage_status: coverage_parse(&self.coverage_status)?,
            title: self.title,
            summary: self.summary,
            evidence_refs,
            guidance_id: self.guidance_id,
            first_seen: ts_parse(&self.first_seen)?,
            last_seen: ts_parse(&self.last_seen)?,
            last_verified_at: ts_parse_opt(self.last_verified_at)?,
            suppression_until: ts_parse_opt(self.suppression_until)?,
            acknowledgement_reason: self.acknowledgement_reason,
            suppression_reason: self.suppression_reason,
            resolved_at: ts_parse_opt(self.resolved_at)?,
            resolved_reason: self.resolved_reason,
        })
    }

    fn into_list_item(self) -> Result<FindingListItem, Error> {
        let _: Vec<String> =
            serde_json::from_str(&self.evidence_refs).map_err(|_| Error::Corrupt)?;
        let summary = FindingSummary {
            id: FindingId(parse_uuid(&self.id)?),
            fingerprint: self.fingerprint.clone(),
            rule_id: self.rule_id.clone(),
            rule_version: u32::try_from(self.rule_version).map_err(|_| Error::Corrupt)?,
            asset_id: match &self.asset_id {
                Some(v) => Some(AssetId(parse_uuid(v)?)),
                None => None,
            },
            severity: severity_parse(&self.severity)?,
            confidence: confidence_parse(&self.confidence)?,
            lifecycle: lifecycle_parse(&self.lifecycle)?,
            coverage_status: coverage_parse(&self.coverage_status)?,
            title: self.title.clone(),
            last_seen: ts_parse(&self.last_seen)?,
        };
        Ok(FindingListItem {
            finding: summary,
            summary: self.summary,
            guidance_id: self.guidance_id,
            first_seen: ts_parse(&self.first_seen)?,
            acknowledgement_reason: self.acknowledgement_reason,
            suppression_reason: self.suppression_reason,
            suppression_until: ts_parse_opt(self.suppression_until)?,
            resolved_at: ts_parse_opt(self.resolved_at)?,
            resolved_reason: self.resolved_reason,
        })
    }
}

pub(crate) fn parse_uuid(s: &str) -> Result<Uuid, Error> {
    Uuid::parse_str(s).map_err(|_| Error::Corrupt)
}

pub(crate) fn load_finding_by_id(
    conn: &Connection,
    id: FindingId,
) -> Result<Option<Finding>, Error> {
    let sql = format!("SELECT {FINDING_COLUMNS} FROM findings WHERE id = ?1");
    let raw = conn
        .query_row(&sql, params![id.to_string()], RawFinding::from_row)
        .optional()?;
    raw.map(RawFinding::into_finding).transpose()
}

pub(crate) fn load_finding_by_fingerprint(
    conn: &Connection,
    fingerprint: &str,
) -> Result<Option<Finding>, Error> {
    let sql = format!("SELECT {FINDING_COLUMNS} FROM findings WHERE fingerprint = ?1");
    let raw = conn
        .query_row(&sql, params![fingerprint], RawFinding::from_row)
        .optional()?;
    raw.map(RawFinding::into_finding).transpose()
}

/// Append an immutable history row capturing the finding's current state.
pub(crate) fn append_history(
    conn: &Connection,
    finding: &Finding,
    scan_id: Option<ScanId>,
    reason: &str,
    observed_at: &DateTime<Utc>,
) -> Result<(), Error> {
    let evidence = serde_json::to_string(&finding.evidence_refs)
        .map_err(|_| Error::Validation("invalid evidence refs".into()))?;
    conn.execute(
        "INSERT INTO finding_history
           (id, finding_id, scan_id, lifecycle, coverage_status, severity, confidence, title, summary, evidence_refs, reason, observed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            Uuid::new_v4().to_string(),
            finding.id.to_string(),
            scan_id.map(|s| s.to_string()),
            lifecycle_str(finding.lifecycle),
            coverage_str(finding.coverage_status),
            severity_str(finding.severity),
            confidence_str(finding.confidence),
            finding.title,
            finding.summary,
            evidence,
            reason,
            ts_fmt(observed_at),
        ],
    )?;
    Ok(())
}

impl Database {
    /// Counts for status summaries: `(active, open)` where active counts
    /// Count every lifecycle and all open severities in one SQLite snapshot.
    pub fn finding_counts(&self) -> Result<serde_json::Value, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT lifecycle, severity, COUNT(*) FROM findings GROUP BY lifecycle, severity",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as u64,
            ))
        })?;
        let mut counts = FindingCounts::default();
        for row in rows {
            let (state, severity, n) = row?;
            counts.add(&state, &severity, n)?;
        }
        Ok(counts.json())
    }

    /// Paginated finding list ordered by id ASC. Cursor is generation-bound
    /// (`generation:id`) to the latest scan generation; a cursor from an older
    /// generation returns `Error::StaleCursor`.
    pub fn list_findings(&self, filter: &FindingFilter) -> Result<FindingPage, Error> {
        let limit = resolve_limit(filter.limit)? as i64;
        let parsed_cursor = match &filter.cursor {
            Some(c) => Some(parse_generation_cursor(c)?),
            None => None,
        };

        let conn = self.lock_conn()?;
        let latest_generation = latest_generation_on(&conn)?;
        if let Some((generation, _)) = &parsed_cursor
            && *generation != latest_generation
        {
            return Err(Error::StaleCursor);
        }

        let mut sql = format!("SELECT {FINDING_COLUMNS} FROM findings WHERE 1=1");
        let mut values: Vec<Value> = Vec::new();

        if let Some(severity) = filter.severity {
            sql.push_str(" AND severity = ?");
            values.push(Value::Text(severity_str(severity).to_string()));
        }
        match filter.state {
            Some(FindingStateFilter::Open) => {
                sql.push_str(" AND lifecycle = ?");
                values.push(Value::Text("open".into()));
            }
            Some(FindingStateFilter::Acknowledged) => {
                sql.push_str(" AND lifecycle = ?");
                values.push(Value::Text("acknowledged".into()));
            }
            Some(FindingStateFilter::Suppressed) => {
                sql.push_str(" AND lifecycle = ?");
                values.push(Value::Text("suppressed".into()));
            }
            Some(FindingStateFilter::Resolved) => {
                sql.push_str(" AND lifecycle = ?");
                values.push(Value::Text("resolved".into()));
            }
            Some(FindingStateFilter::All) | None => {}
        }
        // Category clauses are fixed literals; no caller text is interpolated.
        match filter.category {
            Some(FindingCategory::SecretExposure) => {
                sql.push_str(" AND rule_id GLOB 'credential.*'");
            }
            Some(FindingCategory::Agent) => {
                sql.push_str(" AND rule_id GLOB 'agent.*'");
            }
            Some(FindingCategory::Toolchain) => {
                sql.push_str(" AND (rule_id GLOB 'toolchain.*' OR rule_id GLOB 'editor.*')");
            }
            Some(FindingCategory::System) => {
                sql.push_str(" AND rule_id GLOB 'system.*'");
            }
            Some(FindingCategory::Advisory) => {
                sql.push_str(
                    " AND (rule_id GLOB 'toolchain.advisory.*' OR rule_id = 'editor.extension.advisory')",
                );
            }
            Some(FindingCategory::Other) => {
                sql.push_str(
                    " AND NOT (rule_id GLOB 'credential.*' OR rule_id GLOB 'agent.*' \
                     OR rule_id GLOB 'toolchain.*' OR rule_id GLOB 'editor.*' \
                     OR rule_id GLOB 'system.*')",
                );
            }
            None => {}
        }
        if let Some((_, after_id)) = &parsed_cursor {
            sql.push_str(" AND id > ?");
            values.push(Value::Text(after_id.clone()));
        }
        sql.push_str(" ORDER BY id ASC LIMIT ?");
        values.push(Value::Integer(limit + 1));

        let raws: Vec<RawFinding> = {
            let mut stmt = conn.prepare(&sql)?;
            let mapped = stmt.query_map(params_from_iter(values.iter()), RawFinding::from_row)?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row?);
            }
            out
        };

        let has_more = raws.len() as i64 > limit;
        let mut raws = raws;
        if has_more {
            raws.truncate(limit as usize);
        }
        let next_cursor = if has_more {
            raws.last().map(|r| format!("{latest_generation}:{}", r.id))
        } else {
            None
        };
        let items = raws
            .into_iter()
            .map(RawFinding::into_list_item)
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(FindingPage { items, next_cursor })
    }

    /// Fetch one finding and its immutable history (oldest first).
    pub fn get_finding(&self, id: FindingId) -> Result<(Finding, Vec<FindingHistoryEntry>), Error> {
        let conn = self.lock_conn()?;
        let finding =
            load_finding_by_id(&conn, id)?.ok_or_else(|| Error::NotFound("finding".into()))?;
        let history = load_finding_history(&conn, id)?;
        Ok((finding, history))
    }

    /// Acknowledge an Open or Acknowledged finding with a bounded reason.
    /// Resolved and Suppressed findings are rejected with `InvalidState`.
    pub fn acknowledge_finding(
        &self,
        id: FindingId,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<Finding, Error> {
        let reason = crate::codec::validate_text("acknowledgement reason", reason, 1, 256)?;
        let conn = self.lock_conn()?;
        let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
        let mut finding =
            load_finding_by_id(&tx, id)?.ok_or_else(|| Error::NotFound("finding".into()))?;

        match finding.lifecycle {
            FindingLifecycle::Resolved => {
                return Err(Error::InvalidState(
                    "cannot acknowledge a resolved finding".into(),
                ));
            }
            FindingLifecycle::Suppressed => {
                return Err(Error::InvalidState(
                    "cannot acknowledge a suppressed finding".into(),
                ));
            }
            FindingLifecycle::Open | FindingLifecycle::Acknowledged => {}
        }

        let unchanged = finding.lifecycle == FindingLifecycle::Acknowledged
            && finding.acknowledgement_reason.as_deref() == Some(reason.as_str());
        if unchanged {
            tx.commit()?;
            return Ok(finding);
        }

        finding.lifecycle = FindingLifecycle::Acknowledged;
        finding.acknowledgement_reason = Some(reason);
        finding.suppression_reason = None;
        finding.suppression_until = None;
        finding.resolved_at = None;
        finding.resolved_reason = None;
        update_finding_row(&tx, &finding)?;
        append_history(&tx, &finding, None, HISTORY_REASON_ACKNOWLEDGED, &now)?;
        insert_activity(
            &tx,
            ActivityKind::FindingAcknowledged,
            Some(&finding.id.to_string()),
            &format!("Finding acknowledged: {}", bounded_label(&finding.rule_id)),
            &now,
        )?;
        tx.commit()?;
        Ok(finding)
    }

    /// Suppress a non-Resolved finding with an allowlisted reason and an expiry
    /// strictly in the future and at most 365 days from `now`.
    pub fn suppress_finding(
        &self,
        id: FindingId,
        reason: &str,
        until: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<Finding, Error> {
        if !SUPPRESSION_REASONS.contains(&reason) {
            return Err(Error::Validation(
                "suppression reason must be one of accepted_risk, not_applicable, temporary_mitigation, compensating_control".into(),
            ));
        }
        if until <= now {
            return Err(Error::Validation(
                "suppression expiry must be in the future".into(),
            ));
        }
        let max_until = now
            .checked_add_signed(Duration::days(365))
            .ok_or_else(|| Error::Validation("suppression expiry out of range".into()))?;
        if until > max_until {
            return Err(Error::Validation(
                "suppression expiry must be within 365 days".into(),
            ));
        }

        let conn = self.lock_conn()?;
        let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
        let mut finding =
            load_finding_by_id(&tx, id)?.ok_or_else(|| Error::NotFound("finding".into()))?;
        if finding.lifecycle == FindingLifecycle::Resolved {
            return Err(Error::InvalidState(
                "cannot suppress a resolved finding".into(),
            ));
        }

        finding.lifecycle = FindingLifecycle::Suppressed;
        finding.suppression_reason = Some(reason.to_string());
        finding.suppression_until = Some(until);
        finding.acknowledgement_reason = None;
        finding.resolved_at = None;
        finding.resolved_reason = None;
        update_finding_row(&tx, &finding)?;
        append_history(&tx, &finding, None, HISTORY_REASON_SUPPRESSED, &now)?;
        insert_activity(
            &tx,
            ActivityKind::FindingSuppressed,
            Some(&finding.id.to_string()),
            &format!("Finding suppressed: {}", bounded_label(&finding.rule_id)),
            &now,
        )?;
        tx.commit()?;
        Ok(finding)
    }
}

/// Update all mutable finding columns for an existing row id.
pub(crate) fn update_finding_row(conn: &Connection, f: &Finding) -> Result<(), Error> {
    let evidence = serde_json::to_string(&f.evidence_refs)
        .map_err(|_| Error::Validation("invalid evidence refs".into()))?;
    conn.execute(
        "UPDATE findings SET
           fingerprint = ?2, rule_id = ?3, rule_version = ?4, asset_id = ?5,
           severity = ?6, confidence = ?7, lifecycle = ?8, coverage_status = ?9,
           title = ?10, summary = ?11, evidence_refs = ?12, guidance_id = ?13,
           first_seen = ?14, last_seen = ?15, last_verified_at = ?16,
           suppression_until = ?17, acknowledgement_reason = ?18,
           suppression_reason = ?19, resolved_at = ?20, resolved_reason = ?21
         WHERE id = ?1",
        params![
            f.id.to_string(),
            f.fingerprint,
            f.rule_id,
            f.rule_version as i64,
            f.asset_id.map(|a| a.to_string()),
            severity_str(f.severity),
            confidence_str(f.confidence),
            lifecycle_str(f.lifecycle),
            coverage_str(f.coverage_status),
            f.title,
            f.summary,
            evidence,
            f.guidance_id,
            ts_fmt(&f.first_seen),
            ts_fmt(&f.last_seen),
            ts_fmt_opt(&f.last_verified_at),
            ts_fmt_opt(&f.suppression_until),
            f.acknowledgement_reason,
            f.suppression_reason,
            ts_fmt_opt(&f.resolved_at),
            f.resolved_reason,
        ],
    )?;
    Ok(())
}

fn load_finding_history(
    conn: &Connection,
    id: FindingId,
) -> Result<Vec<FindingHistoryEntry>, Error> {
    let mut stmt = conn.prepare(
        "SELECT id, finding_id, scan_id, lifecycle, coverage_status, severity, confidence,
                title, summary, evidence_refs, reason, observed_at
         FROM finding_history WHERE finding_id = ?1
         ORDER BY observed_at ASC, rowid ASC",
    )?;
    let mapped = stmt.query_map(params![id.to_string()], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, String>(6)?,
            row.get::<_, String>(7)?,
            row.get::<_, String>(8)?,
            row.get::<_, String>(9)?,
            row.get::<_, Option<String>>(10)?,
            row.get::<_, String>(11)?,
        ))
    })?;
    let mut entries = Vec::new();
    for row in mapped {
        let (
            hid,
            finding_id,
            scan_id,
            lifecycle,
            coverage_status,
            severity,
            confidence,
            title,
            summary,
            evidence_refs,
            reason,
            observed_at,
        ) = row?;
        let evidence_refs: Vec<String> =
            serde_json::from_str(&evidence_refs).map_err(|_| Error::Corrupt)?;
        let scan_id = match scan_id {
            Some(v) => Some(ScanId(parse_uuid(&v)?)),
            None => None,
        };
        entries.push(FindingHistoryEntry {
            id: hid,
            finding_id: FindingId(parse_uuid(&finding_id)?),
            scan_id,
            lifecycle: lifecycle_parse(&lifecycle)?,
            coverage_status: coverage_parse(&coverage_status)?,
            severity: severity_parse(&severity)?,
            confidence: confidence_parse(&confidence)?,
            title,
            summary,
            evidence_refs,
            reason,
            observed_at: ts_parse(&observed_at)?,
        });
    }
    Ok(entries)
}

/// Helper used by resolution paths that only need to mark a finding Resolved
/// and record history/activity.
pub(crate) fn resolve_finding_row(
    conn: &Connection,
    finding: &mut Finding,
    reason: &str,
    activity_summary: &str,
    now: &DateTime<Utc>,
) -> Result<(), Error> {
    finding.lifecycle = FindingLifecycle::Resolved;
    finding.resolved_at = Some(*now);
    finding.resolved_reason = Some(reason.to_string());
    finding.acknowledgement_reason = None;
    finding.suppression_reason = None;
    finding.suppression_until = None;
    update_finding_row(conn, finding)?;
    append_history(conn, finding, None, reason, now)?;
    insert_activity(
        conn,
        ActivityKind::FindingResolved,
        Some(&finding.id.to_string()),
        activity_summary,
        now,
    )?;
    Ok(())
}

#[derive(Default)]
struct FindingCounts {
    open: u64,
    acknowledged: u64,
    suppressed: u64,
    resolved: u64,
    severity: std::collections::BTreeMap<String, u64>,
}

impl FindingCounts {
    fn add(&mut self, state: &str, severity: &str, n: u64) -> Result<(), Error> {
        match state {
            "open" => {
                self.open += n;
                let key = match severity {
                    "critical" | "high" | "medium" | "low" | "info" => severity,
                    _ => "unknown",
                };
                *self.severity.entry(key.into()).or_default() += n;
            }
            "acknowledged" => self.acknowledged += n,
            "suppressed" => self.suppressed += n,
            "resolved" => self.resolved += n,
            _ => return Err(Error::Corrupt),
        }
        Ok(())
    }

    fn json(&self) -> serde_json::Value {
        let active = self.open + self.acknowledged + self.suppressed;
        let actionable: u64 = ["critical", "high", "medium"]
            .iter()
            .filter_map(|k| self.severity.get(*k))
            .sum();
        serde_json::json!({"findings":active,"total":active,"open":self.open,
            "acknowledged":self.acknowledged,"suppressed":self.suppressed,"resolved":self.resolved,
            "actionable":actionable,"severity":self.severity})
    }
}

#[test]
fn counts_preserve_lifecycle_unknown_and_mixed_severity() {
    let mut c = FindingCounts::default();
    for severity in ["critical", "high", "medium", "low", "info", "future"] {
        c.add("open", severity, 2).unwrap();
    }
    for state in ["acknowledged", "suppressed", "resolved"] {
        c.add(state, "critical", 3).unwrap();
    }
    let v = c.json();
    assert_eq!(v["open"], 12);
    assert_eq!(v["total"], 18);
    assert_eq!(v["actionable"], 6);
    assert_eq!(v["severity"]["unknown"], 2);
    assert_eq!(v["resolved"], 3);
    assert!(c.add("future", "low", 1).is_err());
}
