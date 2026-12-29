//! Activity log repository methods.

use chrono::{DateTime, Utc};
use outpost_core::{Activity, ActivityId, ActivityKind};
use rusqlite::{Connection, params};

use crate::codec::{
    activity_kind_parse, activity_kind_str, parse_activity_cursor, resolve_limit, sanitize_inline,
    ts_fmt, ts_parse, validate_text,
};
use crate::db::{Database, Error, latest_generation_on};
use crate::types::ActivityPage;

/// Insert an activity row using an already-sanitized summary. Used by internal
/// lifecycle transitions and by the public `record_activity`.
pub(crate) fn insert_activity(
    conn: &Connection,
    kind: ActivityKind,
    related_id: Option<&str>,
    summary: &str,
    now: &DateTime<Utc>,
) -> Result<Activity, Error> {
    let id = ActivityId::new();
    let timestamp = ts_fmt(now);
    let summary = sanitize_inline(summary, 512);
    conn.execute(
        "INSERT INTO activity (id, kind, timestamp, related_id, sanitized_summary)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            id.to_string(),
            activity_kind_str(kind),
            timestamp,
            related_id,
            summary,
        ],
    )?;
    Ok(Activity {
        id,
        kind,
        timestamp: *now,
        related_id: related_id.map(str::to_string),
        sanitized_summary: summary,
    })
}

impl Database {
    /// Record a caller-generated activity event (e.g. daemon started/stopped).
    /// Summary must be 1..=512 trimmed non-control characters; it is stored as
    /// the sanitized summary. No paths or secret values should be passed.
    pub fn record_activity(
        &self,
        kind: ActivityKind,
        related_id: Option<String>,
        summary: &str,
        now: DateTime<Utc>,
    ) -> Result<Activity, Error> {
        let summary = validate_text("activity summary", summary, 1, 512)?;
        let related_id = match related_id {
            Some(v) => Some(validate_text("related id", &v, 1, 128)?),
            None => None,
        };
        let conn = self.lock_conn()?;
        insert_activity(&conn, kind, related_id.as_deref(), &summary, &now)
    }

    /// List activity newest first (`timestamp DESC, id DESC`). Cursor format is
    /// `generation:timestamp:id`, bound to the latest scan generation. Limit is
    /// 1..=100 (default 50).
    pub fn list_activity(
        &self,
        kind: Option<ActivityKind>,
        cursor: Option<String>,
        limit: Option<u32>,
    ) -> Result<ActivityPage, Error> {
        let limit = resolve_limit(limit)? as i64;
        let parsed_cursor = match cursor {
            Some(c) => {
                let (generation, timestamp, id) = parse_activity_cursor(&c)?;
                Some((generation, timestamp, id))
            }
            None => None,
        };
        let conn = self.lock_conn()?;
        let latest_generation = latest_generation_on(&conn)?;
        if let Some((generation, _, _)) = &parsed_cursor
            && *generation != latest_generation
        {
            return Err(Error::StaleCursor);
        }

        let kind_filter = kind.map(activity_kind_str);
        let fetch = limit + 1;
        let mut raw_rows: Vec<(String, String, String, Option<String>, String)>;

        match (&kind_filter, &parsed_cursor) {
            (Some(k), Some((_, ts, id))) => {
                let mut stmt = conn.prepare(
                    "SELECT id, kind, timestamp, related_id, sanitized_summary FROM activity
                     WHERE kind = ?1
                       AND (timestamp < ?2 OR (timestamp = ?2 AND id < ?3))
                     ORDER BY timestamp DESC, id DESC LIMIT ?4",
                )?;
                let mapped = stmt.query_map(params![k, ts, id, fetch], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })?;
                let mut rows = Vec::new();
                for r in mapped {
                    rows.push(r?);
                }
                raw_rows = rows;
            }
            (Some(k), None) => {
                let mut stmt = conn.prepare(
                    "SELECT id, kind, timestamp, related_id, sanitized_summary FROM activity
                     WHERE kind = ?1 ORDER BY timestamp DESC, id DESC LIMIT ?2",
                )?;
                let mapped = stmt.query_map(params![k, fetch], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })?;
                let mut rows = Vec::new();
                for r in mapped {
                    rows.push(r?);
                }
                raw_rows = rows;
            }
            (None, Some((_, ts, id))) => {
                let mut stmt = conn.prepare(
                    "SELECT id, kind, timestamp, related_id, sanitized_summary FROM activity
                     WHERE (timestamp < ?1 OR (timestamp = ?1 AND id < ?2))
                     ORDER BY timestamp DESC, id DESC LIMIT ?3",
                )?;
                let mapped = stmt.query_map(params![ts, id, fetch], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })?;
                let mut rows = Vec::new();
                for r in mapped {
                    rows.push(r?);
                }
                raw_rows = rows;
            }
            (None, None) => {
                let mut stmt = conn.prepare(
                    "SELECT id, kind, timestamp, related_id, sanitized_summary FROM activity
                     ORDER BY timestamp DESC, id DESC LIMIT ?1",
                )?;
                let mapped = stmt.query_map(params![fetch], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })?;
                let mut rows = Vec::new();
                for r in mapped {
                    rows.push(r?);
                }
                raw_rows = rows;
            }
        }

        let has_more = raw_rows.len() as i64 > limit;
        if has_more {
            raw_rows.truncate(limit as usize);
        }
        let next_cursor = if has_more {
            raw_rows
                .last()
                .map(|(id, _, timestamp, _, _)| format!("{latest_generation}:{timestamp}:{id}"))
        } else {
            None
        };

        let mut items = Vec::with_capacity(raw_rows.len());
        for (id, kind, timestamp, related_id, summary) in raw_rows {
            let uuid = uuid::Uuid::parse_str(&id).map_err(|_| Error::Corrupt)?;
            items.push(Activity {
                id: ActivityId(uuid),
                kind: activity_kind_parse(&kind)?,
                timestamp: ts_parse(&timestamp)?,
                related_id,
                sanitized_summary: summary,
            });
        }

        Ok(ActivityPage { items, next_cursor })
    }
}
