//! Inventory and agent/MCP metadata repository methods.

use std::collections::HashMap;

use outpost_core::{Asset, AssetId, AssetKind};
use rusqlite::{
    OptionalExtension, Row, Transaction, TransactionBehavior, params, params_from_iter,
    types::Value,
};

use crate::codec::{
    asset_kind_parse, asset_kind_str, confidence_parse, parse_generation_cursor, resolve_limit,
    ts_fmt, ts_parse, ts_parse_opt, validate_text,
};
use crate::db::{Database, Error, latest_generation_on};
use crate::repo_findings::parse_uuid;
use crate::types::{AgentRecord, AgentView, InventoryPage, McpServerView};

const ASSET_COLUMNS: &str = "id, kind, ecosystem, canonical_name, version, source, location_label, first_seen, last_seen, confidence";

struct RawAsset {
    id: String,
    kind: String,
    ecosystem: Option<String>,
    canonical_name: String,
    version: Option<String>,
    source: String,
    location_label: String,
    first_seen: String,
    last_seen: String,
    confidence: String,
}

impl RawAsset {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            kind: row.get(1)?,
            ecosystem: row.get(2)?,
            canonical_name: row.get(3)?,
            version: row.get(4)?,
            source: row.get(5)?,
            location_label: row.get(6)?,
            first_seen: row.get(7)?,
            last_seen: row.get(8)?,
            confidence: row.get(9)?,
        })
    }

    fn into_asset(self) -> Result<Asset, Error> {
        Ok(Asset {
            id: AssetId(parse_uuid(&self.id)?),
            kind: asset_kind_parse(&self.kind)?,
            ecosystem: self.ecosystem,
            canonical_name: self.canonical_name,
            version: self.version,
            source: self.source,
            location_label: self.location_label,
            first_seen: ts_parse(&self.first_seen)?,
            last_seen: ts_parse(&self.last_seen)?,
            confidence: confidence_parse(&self.confidence)?,
        })
    }
}

impl Database {
    /// Page through assets ordered by `id ASC`. Optional exact filters on kind
    /// and ecosystem. Cursor is generation-bound (`generation:id`) to the latest
    /// scan generation; limit is 1..=100 (default 50).
    pub fn list_inventory(
        &self,
        kind: Option<AssetKind>,
        ecosystem: Option<String>,
        cursor: Option<String>,
        limit: Option<u32>,
    ) -> Result<InventoryPage, Error> {
        let limit = resolve_limit(limit)? as i64;
        let parsed_cursor = match cursor {
            Some(c) => Some(parse_generation_cursor(&c)?),
            None => None,
        };
        if let Some(ecosystem) = &ecosystem {
            validate_text("ecosystem", ecosystem, 1, 128)?;
        }

        let conn = self.lock_conn()?;
        let latest_generation = latest_generation_on(&conn)?;
        if let Some((generation, _)) = &parsed_cursor
            && *generation != latest_generation
        {
            return Err(Error::StaleCursor);
        }

        let mut sql = format!("SELECT {ASSET_COLUMNS} FROM assets WHERE 1=1");
        let mut values: Vec<Value> = Vec::new();
        if let Some(kind) = kind {
            sql.push_str(" AND kind = ?");
            values.push(Value::Text(asset_kind_str(kind).to_string()));
        }
        if let Some(ecosystem) = &ecosystem {
            sql.push_str(" AND ecosystem = ?");
            values.push(Value::Text(ecosystem.clone()));
        }
        if let Some((_, after_id)) = &parsed_cursor {
            sql.push_str(" AND id > ?");
            values.push(Value::Text(after_id.clone()));
        }
        sql.push_str(" ORDER BY id ASC LIMIT ?");
        values.push(Value::Integer(limit + 1));

        let raws: Vec<RawAsset> = {
            let mut stmt = conn.prepare(&sql)?;
            let mapped = stmt.query_map(params_from_iter(values.iter()), RawAsset::from_row)?;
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
            .map(RawAsset::into_asset)
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(InventoryPage { items, next_cursor })
    }

    /// All detected agents with their declared MCP servers and local review
    /// metadata. Ordered by `(family, source_label, id)`; servers by `(label, id)`.
    pub fn list_agents(&self) -> Result<Vec<AgentView>, Error> {
        let conn = self.lock_conn()?;

        let mut agents: Vec<AgentRecord> = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT id, family, source_label, adapter_status, confidence, permission_mode, first_seen, last_seen
                 FROM agents ORDER BY family ASC, source_label ASC, id ASC",
            )?;
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })?;
            for row in mapped {
                let (
                    id,
                    family,
                    source_label,
                    adapter_status,
                    confidence,
                    permission_mode,
                    first_seen,
                    last_seen,
                ) = row?;
                agents.push(AgentRecord {
                    id,
                    family,
                    source_label,
                    adapter_status,
                    confidence: confidence_parse(&confidence)?,
                    permission_mode,
                    first_seen: ts_parse(&first_seen)?,
                    last_seen: ts_parse(&last_seen)?,
                });
            }
        }

        let mut servers_by_agent: HashMap<String, Vec<McpServerView>> = HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT s.id, s.agent_id, s.family, s.label, s.transport, s.first_seen, s.last_seen,
                        r.reviewed, r.reviewed_at
                 FROM agent_servers s
                 LEFT JOIN agent_server_reviews r ON r.family = s.family AND r.label = s.label
                 ORDER BY s.label ASC, s.id ASC",
            )?;
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                ))
            })?;
            for row in mapped {
                let (
                    id,
                    agent_id,
                    family,
                    label,
                    transport,
                    first_seen,
                    last_seen,
                    reviewed,
                    reviewed_at,
                ) = row?;
                let view = server_view_from_raw(
                    id,
                    agent_id.clone(),
                    family,
                    label,
                    transport,
                    first_seen,
                    last_seen,
                    reviewed,
                    reviewed_at,
                )?;
                servers_by_agent.entry(agent_id).or_default().push(view);
            }
        }

        Ok(agents
            .into_iter()
            .map(|agent| {
                let mcp_servers = servers_by_agent.remove(&agent.id).unwrap_or_default();
                AgentView { agent, mcp_servers }
            })
            .collect())
    }

    /// Mark a declared MCP server reviewed/unreviewed. Review is keyed by
    /// `(family, label)` local metadata only (not authorization). Returns
    /// `NotFound` for an unknown server id.
    pub fn review_agent_server(
        &self,
        server_id: &str,
        reviewed: bool,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<McpServerView, Error> {
        let server_id = validate_text("server id", server_id, 1, 1024)?;
        let conn = self.lock_conn()?;
        let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
        let identity: Option<(String, String)> = tx
            .query_row(
                "SELECT family, label FROM agent_servers WHERE id = ?1",
                params![server_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((family, label)) = identity else {
            return Err(Error::NotFound("agent server not found".into()));
        };

        tx.execute(
            "INSERT INTO agent_server_reviews (family, label, reviewed, reviewed_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(family, label) DO UPDATE SET
               reviewed = excluded.reviewed,
               reviewed_at = excluded.reviewed_at",
            params![
                family,
                label,
                if reviewed { 1_i64 } else { 0_i64 },
                ts_fmt(&now)
            ],
        )?;

        let row = tx.query_row(
            "SELECT s.id, s.agent_id, s.family, s.label, s.transport, s.first_seen, s.last_seen,
                    r.reviewed, r.reviewed_at
             FROM agent_servers s
             LEFT JOIN agent_server_reviews r ON r.family = s.family AND r.label = s.label
             WHERE s.id = ?1",
            params![server_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                ))
            },
        )?;
        let view = server_view_from_raw(
            row.0, row.1, row.2, row.3, row.4, row.5, row.6, row.7, row.8,
        )?;
        tx.commit()?;
        Ok(view)
    }
}

#[allow(clippy::too_many_arguments)]
fn server_view_from_raw(
    id: String,
    agent_id: String,
    family: String,
    label: String,
    transport: String,
    first_seen: String,
    last_seen: String,
    reviewed: Option<i64>,
    reviewed_at: Option<String>,
) -> Result<McpServerView, Error> {
    Ok(McpServerView {
        id,
        agent_id,
        family,
        label,
        transport,
        first_seen: ts_parse(&first_seen)?,
        last_seen: ts_parse(&last_seen)?,
        reviewed: reviewed.unwrap_or(0) != 0,
        reviewed_at: ts_parse_opt(reviewed_at)?,
    })
}
