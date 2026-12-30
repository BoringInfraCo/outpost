//! Scan commit transaction, scan queries and storage diagnostics.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use outpost_core::{
    ActivityKind, CollectorCoverage, CoverageStatus, Finding, FindingId, FindingLifecycle, ScanId,
    ScanState,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use uuid::Uuid;

use crate::codec::{
    asset_kind_str, bounded_label, confidence_str, coverage_parse, coverage_str, sanitize_inline,
    scan_state_parse, scan_state_str, trigger_parse, trigger_str, ts_fmt, ts_fmt_opt, ts_parse,
    ts_parse_opt, validate_text,
};
use crate::db::{Database, Error, latest_generation_on};
use crate::repo_activity::insert_activity;
use crate::repo_findings::{
    append_history, load_finding_by_fingerprint, parse_uuid, update_finding_row,
};
use crate::types::{
    Diagnostics, HISTORY_REASON_MATERIAL_CHANGE, HISTORY_REASON_OPENED, HISTORY_REASON_REOPENED,
    HISTORY_REASON_SUPPRESSION_EXPIRED, McpServerRecord, ObservedFinding,
    RESOLVED_REASON_AUTHORITATIVE_NEGATIVE, ScanCommit, ScanCommitResult, ScanDetail,
};

/// A rule-wide negative cannot establish that the advisory for this package
/// was evaluated. Require exact evidence in the most recent successful page.
/// Legacy references lacking package identity are intentionally inconclusive.
fn advisory_evidence_current(
    tx: &Transaction<'_>,
    finding: &Finding,
    started_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<bool, Error> {
    let (eco_key, name_key) = match finding.rule_id.as_str() {
        "toolchain.advisory.affected" => ("ecosystem", "name"),
        "editor.extension.advisory" => ("editor", "extension"),
        _ => return Ok(true),
    };
    let field = |key: &str| {
        let prefix = format!("rule:{}:{key}=", finding.rule_id);
        let mut values = finding
            .evidence_refs
            .iter()
            .filter_map(|r| r.strip_prefix(&prefix));
        let value = values.next()?;
        (values.next().is_none() && !value.is_empty()).then_some(value)
    };
    let (Some((source, id)), Some(eco), Some(name)) = (
        field("advisory").and_then(|v| v.split_once(':')),
        field(eco_key),
        field(name_key),
    ) else {
        return Ok(false);
    };
    // A refresh racing this scan cannot authorize a negative for an earlier snapshot.
    let fetched: Option<String> = tx
        .query_row(
            "SELECT a.fetched_at FROM advisories a JOIN intel_sources s ON s.source = a.source
         WHERE a.source = ?1 AND a.source_id = ?2 AND a.ecosystem = ?3 AND a.canonical_name = ?4
         AND s.status = 'ok' AND a.fetched_at = s.fetched_at",
            params![source, id, eco, name],
            |row| row.get(0),
        )
        .optional()?;
    let Some(at) = fetched else { return Ok(false) };
    let at = ts_parse(&at)?;
    Ok(
        at <= started_at
            && now - at < chrono::Duration::hours(crate::repo_intel::STALE_AFTER_HOURS),
    )
}

fn sort_ids(ids: &mut [FindingId]) {
    ids.sort_by_key(|id| id.to_string());
}

/// Validate commit inputs that would otherwise surface as opaque SQL errors or
/// violate fingerprint identity.
fn validate_commit(commit: &ScanCommit) -> Result<(), Error> {
    validate_text("scan ruleset version", &commit.scan.ruleset_version, 1, 128)?;
    if let Some(snapshot) = &commit.scan.intel_snapshot {
        validate_text("scan intel snapshot", snapshot, 1, 256)?;
    }
    if let Some(ended_at) = commit.scan.ended_at
        && ended_at < commit.scan.started_at
    {
        return Err(Error::Validation(
            "scan ended_at must not be before started_at".into(),
        ));
    }
    let mut seen_fingerprints = HashSet::new();
    for f in &commit.observed_findings {
        validate_text("finding fingerprint", &f.fingerprint, 1, 512)?;
        validate_text("finding rule id", &f.rule_id, 1, 256)?;
        if !seen_fingerprints.insert(f.fingerprint.as_str()) {
            return Err(Error::Validation(
                "duplicate observed finding fingerprint in commit".into(),
            ));
        }
    }
    for r in &commit.evaluated_rules {
        validate_text("evaluated rule id", &r.rule_id, 1, 256)?;
    }
    for c in &commit.coverage {
        validate_text("coverage collector id", &c.collector_id, 1, 128)?;
        validate_text("coverage scope", &c.scope, 1, 256)?;
    }
    for a in &commit.assets {
        validate_text("asset canonical name", &a.canonical_name, 1, 512)?;
        validate_text("asset source", &a.source, 1, 128)?;
        validate_text("asset location label", &a.location_label, 1, 256)?;
    }
    for o in &commit.observations {
        validate_text("observation collector id", &o.collector_id, 1, 128)?;
        validate_text("observation field", &o.field, 1, 128)?;
        if let Some(id) = &o.id {
            validate_text("observation id", id, 1, 128)?;
        }
    }
    for a in &commit.agents {
        validate_text("agent id", &a.id, 1, 128)?;
        validate_text("agent family", &a.family, 1, 128)?;
        validate_text("agent source label", &a.source_label, 1, 256)?;
        validate_text("agent adapter status", &a.adapter_status, 1, 128)?;
        validate_text("agent permission mode", &a.permission_mode, 1, 128)?;
        if a.first_seen > a.last_seen {
            return Err(Error::Validation(
                "agent first_seen must not be after last_seen".into(),
            ));
        }
    }
    for s in &commit.mcp_servers {
        if let Some(id) = &s.id {
            validate_text("mcp server id", id, 1, 1024)?;
        }
        validate_text("mcp server agent id", &s.agent_id, 1, 128)?;
        validate_text("mcp server family", &s.family, 1, 128)?;
        validate_text("mcp server label", &s.label, 1, 256)?;
        validate_text("mcp server transport", &s.transport, 1, 32)?;
    }
    Ok(())
}

fn sorted_evidence(evidence: &[String]) -> Vec<&str> {
    let mut v: Vec<&str> = evidence.iter().map(String::as_str).collect();
    v.sort_unstable();
    v.dedup();
    v
}

struct UpsertAgent<'a> {
    id: &'a str,
    family: &'a str,
    source_label: &'a str,
    adapter_status: &'a str,
    confidence: outpost_core::Confidence,
    permission_mode: &'a str,
    first_seen: &'a DateTime<Utc>,
    last_seen: &'a DateTime<Utc>,
}

fn upsert_agent(tx: &Transaction<'_>, a: &UpsertAgent<'_>) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO agents (id, family, source_label, adapter_status, confidence, permission_mode, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(id) DO UPDATE SET
           family = excluded.family,
           source_label = excluded.source_label,
           adapter_status = excluded.adapter_status,
           confidence = excluded.confidence,
           permission_mode = excluded.permission_mode,
           last_seen = excluded.last_seen",
        params![
            a.id,
            a.family,
            a.source_label,
            a.adapter_status,
            confidence_str(a.confidence),
            a.permission_mode,
            ts_fmt(a.first_seen),
            ts_fmt(a.last_seen),
        ],
    )?;
    Ok(())
}

fn upsert_mcp_server(
    tx: &Transaction<'_>,
    s: &McpServerRecord,
    now: &DateTime<Utc>,
) -> Result<(), Error> {
    let agent_exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM agents WHERE id = ?1",
            params![s.agent_id],
            |row| row.get(0),
        )
        .optional()?;
    if agent_exists.is_none() {
        return Err(Error::Validation(
            "mcp server references an unknown agent".into(),
        ));
    }
    let requested_id =
        s.id.clone()
            .unwrap_or_else(|| format!("mcp:{}:{}:{}", s.agent_id, s.family, s.label));

    // Prefer the explicit server id; otherwise reuse a known row for the same
    // (agent_id, family, label) so collector-chosen ids cannot duplicate rows.
    let existing_by_id: Option<String> = tx
        .query_row(
            "SELECT id FROM agent_servers WHERE id = ?1",
            params![requested_id],
            |row| row.get(0),
        )
        .optional()?;
    if existing_by_id.is_some() {
        tx.execute(
            "UPDATE agent_servers SET agent_id = ?2, family = ?3, label = ?4, transport = ?5, last_seen = ?6 WHERE id = ?1",
            params![
                requested_id,
                s.agent_id,
                s.family,
                s.label,
                s.transport,
                ts_fmt(now),
            ],
        )?;
        return Ok(());
    }

    let existing_by_identity: Option<String> = tx
        .query_row(
            "SELECT id FROM agent_servers WHERE agent_id = ?1 AND family = ?2 AND label = ?3",
            params![s.agent_id, s.family, s.label],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(stored_id) = existing_by_identity {
        tx.execute(
            "UPDATE agent_servers SET transport = ?2, last_seen = ?3 WHERE id = ?1",
            params![stored_id, s.transport, ts_fmt(now)],
        )?;
        return Ok(());
    }

    tx.execute(
        "INSERT INTO agent_servers (id, agent_id, family, label, transport, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            requested_id,
            s.agent_id,
            s.family,
            s.label,
            s.transport,
            ts_fmt(now),
            ts_fmt(now),
        ],
    )?;
    Ok(())
}

fn insert_new_finding(
    tx: &Transaction<'_>,
    scan_id: ScanId,
    obs: &ObservedFinding,
    now: &DateTime<Utc>,
) -> Result<Finding, Error> {
    let finding = Finding {
        id: FindingId::new(),
        fingerprint: obs.fingerprint.clone(),
        rule_id: obs.rule_id.clone(),
        rule_version: obs.rule_version,
        asset_id: obs.asset_id,
        severity: obs.severity,
        confidence: obs.confidence,
        lifecycle: FindingLifecycle::Open,
        coverage_status: obs.coverage_status,
        title: obs.title.clone(),
        summary: obs.summary.clone(),
        evidence_refs: obs.evidence_refs.clone(),
        guidance_id: obs.guidance_id.clone(),
        first_seen: *now,
        last_seen: *now,
        last_verified_at: Some(*now),
        suppression_until: None,
        acknowledgement_reason: None,
        suppression_reason: None,
        resolved_at: None,
        resolved_reason: None,
    };
    let evidence = serde_json::to_string(&finding.evidence_refs)
        .map_err(|_| Error::Validation("invalid evidence refs".into()))?;
    tx.execute(
        "INSERT INTO findings
           (id, fingerprint, rule_id, rule_version, asset_id, severity, confidence, lifecycle, coverage_status,
            title, summary, evidence_refs, guidance_id, first_seen, last_seen, last_verified_at,
            suppression_until, acknowledgement_reason, suppression_reason, resolved_at, resolved_reason)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, NULL, NULL, NULL, NULL, NULL)",
        params![
            finding.id.to_string(),
            finding.fingerprint,
            finding.rule_id,
            finding.rule_version as i64,
            finding.asset_id.map(|a| a.to_string()),
            crate::codec::severity_str(finding.severity),
            confidence_str(finding.confidence),
            "open",
            coverage_str(finding.coverage_status),
            finding.title,
            finding.summary,
            evidence,
            finding.guidance_id,
            ts_fmt(&finding.first_seen),
            ts_fmt(&finding.last_seen),
            ts_fmt_opt(&finding.last_verified_at),
        ],
    )?;
    append_history(tx, &finding, Some(scan_id), HISTORY_REASON_OPENED, now)?;
    insert_activity(
        tx,
        ActivityKind::FindingOpened,
        Some(&finding.id.to_string()),
        &format!("Finding opened: {}", bounded_label(&finding.rule_id)),
        now,
    )?;
    Ok(finding)
}

impl Database {
    /// Persist a full scan in one IMMEDIATE transaction: scan + coverage rows,
    /// asset/observation upserts, agent/MCP metadata upserts, and finding
    /// lifecycle reconciliation according to DETECTION_ENGINE_SPEC.md.
    ///
    /// `commit.scan.generation` is ignored; the stored generation is assigned
    /// atomically as `MAX(scans.generation) + 1` and returned in the result.
    /// Lifecycle "now" is `scan.ended_at.unwrap_or(scan.started_at)`.
    pub fn commit_scan(&self, commit: &ScanCommit) -> Result<ScanCommitResult, Error> {
        validate_commit(commit)?;
        let conn = self.lock_conn()?;
        let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
        let scan = &commit.scan;
        let now = scan.ended_at.unwrap_or(scan.started_at);

        let generation: u64 = tx.query_row(
            "SELECT COALESCE(MAX(generation), 0) + 1 FROM scans",
            [],
            |row| row.get::<_, i64>(0),
        )? as u64;

        tx.execute(
            "INSERT INTO scans (id, trigger, started_at, ended_at, state, ruleset_version, intel_snapshot, generation, collector_count, completed_collectors)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                scan.id.to_string(),
                trigger_str(scan.trigger),
                ts_fmt(&scan.started_at),
                ts_fmt_opt(&scan.ended_at),
                scan_state_str(scan.state),
                scan.ruleset_version,
                scan.intel_snapshot,
                generation as i64,
                scan.collector_count as i64,
                scan.completed_collectors as i64,
            ],
        )?;

        for c in &commit.coverage {
            tx.execute(
                "INSERT INTO coverage (scan_id, collector_id, status, scope, reason_code, observed_at, duration_ms, error)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    scan.id.to_string(),
                    c.collector_id,
                    c.status.as_str(),
                    c.scope,
                    c.reason_code,
                    ts_fmt(&c.observed_at),
                    c.duration_ms as i64,
                    c.error,
                ],
            )?;
        }

        for asset in &commit.assets {
            tx.execute(
                "INSERT INTO assets (id, kind, ecosystem, canonical_name, version, source, location_label, first_seen, last_seen, confidence)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(id) DO UPDATE SET
                   kind = excluded.kind,
                   ecosystem = excluded.ecosystem,
                   canonical_name = excluded.canonical_name,
                   version = excluded.version,
                   source = excluded.source,
                   location_label = excluded.location_label,
                   last_seen = excluded.last_seen,
                   confidence = excluded.confidence",
                params![
                    asset.id.to_string(),
                    asset_kind_str(asset.kind),
                    asset.ecosystem,
                    asset.canonical_name,
                    asset.version,
                    asset.source,
                    asset.location_label,
                    ts_fmt(&asset.first_seen),
                    ts_fmt(&asset.last_seen),
                    confidence_str(asset.confidence),
                ],
            )?;
        }

        for obs in &commit.observations {
            let id = obs.id.clone().unwrap_or_else(|| Uuid::new_v4().to_string());
            tx.execute(
                "INSERT INTO observations (id, scan_id, asset_id, collector_id, field, typed_value, observed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    id,
                    scan.id.to_string(),
                    obs.asset_id.map(|a| a.to_string()),
                    obs.collector_id,
                    obs.field,
                    obs.typed_value,
                    ts_fmt(&obs.observed_at),
                ],
            )?;
        }

        for agent in &commit.agents {
            upsert_agent(
                &tx,
                &UpsertAgent {
                    id: &agent.id,
                    family: &agent.family,
                    source_label: &agent.source_label,
                    adapter_status: &agent.adapter_status,
                    confidence: agent.confidence,
                    permission_mode: &agent.permission_mode,
                    first_seen: &agent.first_seen,
                    last_seen: &agent.last_seen,
                },
            )?;
        }
        for server in &commit.mcp_servers {
            upsert_mcp_server(&tx, server, &now)?;
        }

        // A Partial/Failed scan state fences off all resolution for this scan.
        // Per-collector gaps do not: rule authoritativeness already requires
        // that rule's own collectors to be complete (ADR 0002), so an
        // unrelated collector gap (e.g. no approved credential roots) must
        // not block resolution of findings from complete collectors. The
        // broader `degraded` signal only marks stale findings partial.
        let scan_failed = matches!(scan.state, ScanState::Partial | ScanState::Failed);
        let degraded = scan_failed
            || commit.coverage.iter().any(|c| !c.status.is_complete())
            || commit
                .observed_findings
                .iter()
                .any(|f| !f.coverage_status.is_complete());

        let mut opened: Vec<FindingId> = Vec::new();
        let mut resolved: Vec<FindingId> = Vec::new();
        let mut updated: Vec<FindingId> = Vec::new();
        let mut stale: usize = 0;
        let mut observed_fingerprints: HashSet<&str> = HashSet::new();

        for obs in &commit.observed_findings {
            observed_fingerprints.insert(obs.fingerprint.as_str());
            let existing = load_finding_by_fingerprint(&tx, &obs.fingerprint)?;
            let Some(mut finding) = existing else {
                let created = insert_new_finding(&tx, scan.id, obs, &now)?;
                opened.push(created.id);
                continue;
            };

            let material_change = finding.severity != obs.severity
                || sorted_evidence(&finding.evidence_refs) != sorted_evidence(&obs.evidence_refs);

            // Refresh observed fields; identity and first_seen are preserved.
            finding.fingerprint = obs.fingerprint.clone();
            finding.rule_id = obs.rule_id.clone();
            finding.rule_version = obs.rule_version;
            finding.asset_id = obs.asset_id;
            finding.severity = obs.severity;
            finding.confidence = obs.confidence;
            finding.coverage_status = obs.coverage_status;
            finding.title = obs.title.clone();
            finding.summary = obs.summary.clone();
            finding.evidence_refs = obs.evidence_refs.clone();
            finding.guidance_id = obs.guidance_id.clone();
            finding.last_seen = now;
            finding.last_verified_at = Some(now);

            match finding.lifecycle {
                FindingLifecycle::Resolved => {
                    // Positive after resolution reopens a fresh open cycle.
                    finding.lifecycle = FindingLifecycle::Open;
                    finding.resolved_at = None;
                    finding.resolved_reason = None;
                    finding.acknowledgement_reason = None;
                    finding.suppression_reason = None;
                    finding.suppression_until = None;
                    update_finding_row(&tx, &finding)?;
                    append_history(&tx, &finding, Some(scan.id), HISTORY_REASON_REOPENED, &now)?;
                    insert_activity(
                        &tx,
                        ActivityKind::FindingOpened,
                        Some(&finding.id.to_string()),
                        &format!("Finding reopened: {}", bounded_label(&finding.rule_id)),
                        &now,
                    )?;
                    opened.push(finding.id);
                }
                FindingLifecycle::Suppressed => {
                    let expired = match finding.suppression_until {
                        Some(until) => until <= now,
                        None => true,
                    };
                    if expired {
                        finding.lifecycle = FindingLifecycle::Open;
                        finding.suppression_until = None;
                        finding.suppression_reason = None;
                        finding.acknowledgement_reason = None;
                        update_finding_row(&tx, &finding)?;
                        append_history(
                            &tx,
                            &finding,
                            Some(scan.id),
                            HISTORY_REASON_SUPPRESSION_EXPIRED,
                            &now,
                        )?;
                        insert_activity(
                            &tx,
                            ActivityKind::FindingOpened,
                            Some(&finding.id.to_string()),
                            &format!(
                                "Finding reopened: {} (suppression expired)",
                                bounded_label(&finding.rule_id)
                            ),
                            &now,
                        )?;
                        opened.push(finding.id);
                    } else {
                        // Active suppression is preserved even on material change.
                        update_finding_row(&tx, &finding)?;
                        if material_change {
                            append_history(
                                &tx,
                                &finding,
                                Some(scan.id),
                                HISTORY_REASON_MATERIAL_CHANGE,
                                &now,
                            )?;
                        }
                        updated.push(finding.id);
                    }
                }
                FindingLifecycle::Acknowledged => {
                    if material_change {
                        finding.lifecycle = FindingLifecycle::Open;
                        finding.acknowledgement_reason = None;
                        update_finding_row(&tx, &finding)?;
                        append_history(
                            &tx,
                            &finding,
                            Some(scan.id),
                            HISTORY_REASON_MATERIAL_CHANGE,
                            &now,
                        )?;
                        insert_activity(
                            &tx,
                            ActivityKind::FindingOpened,
                            Some(&finding.id.to_string()),
                            &format!(
                                "Finding reopened: {} (material change)",
                                bounded_label(&finding.rule_id)
                            ),
                            &now,
                        )?;
                        opened.push(finding.id);
                    } else {
                        update_finding_row(&tx, &finding)?;
                        updated.push(finding.id);
                    }
                }
                FindingLifecycle::Open => {
                    update_finding_row(&tx, &finding)?;
                    if material_change {
                        append_history(
                            &tx,
                            &finding,
                            Some(scan.id),
                            HISTORY_REASON_MATERIAL_CHANGE,
                            &now,
                        )?;
                    }
                    updated.push(finding.id);
                }
            }
        }

        // Resolution pass: only findings not observed this scan are candidates.
        // A finding resolves only when its exact rule id + version was evaluated
        // authoritatively negative and the scan itself did not fail.
        let active_ids: Vec<String> = {
            let mut stmt = tx
                .prepare("SELECT id FROM findings WHERE lifecycle != 'resolved' ORDER BY id ASC")?;
            let mapped = stmt.query_map([], |row| row.get::<_, String>(0))?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row?);
            }
            out
        };

        for id_str in active_ids {
            let id = FindingId(parse_uuid(&id_str)?);
            let Some(mut finding) = crate::repo_findings::load_finding_by_id(&tx, id)? else {
                continue;
            };
            if observed_fingerprints.contains(finding.fingerprint.as_str()) {
                continue;
            }
            let authoritative_negative = commit.evaluated_rules.iter().any(|r| {
                r.rule_id == finding.rule_id
                    && r.rule_version == finding.rule_version
                    && r.authoritative
            });
            let missing_evidence = authoritative_negative
                && !scan_failed
                && !advisory_evidence_current(&tx, &finding, scan.started_at, now)?;
            if authoritative_negative && !scan_failed && !missing_evidence {
                finding.lifecycle = FindingLifecycle::Resolved;
                finding.resolved_at = Some(now);
                finding.resolved_reason = Some(RESOLVED_REASON_AUTHORITATIVE_NEGATIVE.to_string());
                finding.acknowledgement_reason = None;
                finding.suppression_reason = None;
                finding.suppression_until = None;
                finding.coverage_status = CoverageStatus::Complete;
                update_finding_row(&tx, &finding)?;
                append_history(
                    &tx,
                    &finding,
                    Some(scan.id),
                    RESOLVED_REASON_AUTHORITATIVE_NEGATIVE,
                    &now,
                )?;
                insert_activity(
                    &tx,
                    ActivityKind::FindingResolved,
                    Some(&finding.id.to_string()),
                    &format!(
                        "Finding resolved: {} (authoritative negative)",
                        bounded_label(&finding.rule_id)
                    ),
                    &now,
                )?;
                resolved.push(finding.id);
            } else {
                // Never resolve on missing/non-authoritative evaluation or a
                // failed scan; mark partial coverage only when degraded.
                stale += 1;
                if (degraded || missing_evidence)
                    && finding.coverage_status != CoverageStatus::Partial
                {
                    finding.coverage_status = CoverageStatus::Partial;
                    update_finding_row(&tx, &finding)?;
                }
            }
        }

        let scan_summary = if scan_failed
            || commit.coverage.iter().any(|c| !c.status.is_complete())
            || commit
                .observed_findings
                .iter()
                .any(|f| !f.coverage_status.is_complete())
        {
            format!(
                "Scan partial: generation {generation}, {} findings observed, {stale} stale",
                commit.observed_findings.len()
            )
        } else {
            format!(
                "Scan completed: generation {generation}, {} findings observed",
                commit.observed_findings.len()
            )
        };
        let scan_kind = if scan_failed
            || commit.coverage.iter().any(|c| !c.status.is_complete())
            || commit
                .observed_findings
                .iter()
                .any(|f| !f.coverage_status.is_complete())
        {
            ActivityKind::ScanPartial
        } else {
            ActivityKind::ScanCompleted
        };
        insert_activity(
            &tx,
            scan_kind,
            Some(&scan.id.to_string()),
            &sanitize_inline(&scan_summary, 512),
            &now,
        )?;

        // Retention (SECURITY_AND_PRIVACY.md): prune scans with their
        // observations/coverage, and activity rows, older than the
        // data_retention_days setting. The latest scan is always kept.
        // Child rows go first because schema v3 has no ON DELETE CASCADE.
        {
            let retention_days: i64 = tx
                .query_row(
                    "SELECT value FROM settings WHERE key = 'data_retention_days'",
                    [],
                    |row| row.get::<_, String>(0),
                )
                .ok()
                .and_then(|v| v.parse::<i64>().ok())
                .filter(|d| (1..=365).contains(d))
                .unwrap_or(30);
            let cutoff = ts_fmt(&(now - chrono::Duration::days(retention_days)));
            let latest: i64 = tx.query_row(
                "SELECT COALESCE(MAX(generation), 0) FROM scans",
                [],
                |row| row.get(0),
            )?;
            tx.execute(
                "DELETE FROM observations WHERE scan_id IN \
                 (SELECT id FROM scans WHERE started_at < ?1 AND generation < ?2)",
                params![cutoff, latest],
            )?;
            tx.execute(
                "DELETE FROM coverage WHERE scan_id IN \
                 (SELECT id FROM scans WHERE started_at < ?1 AND generation < ?2)",
                params![cutoff, latest],
            )?;
            tx.execute(
                "DELETE FROM scans WHERE started_at < ?1 AND generation < ?2",
                params![cutoff, latest],
            )?;
            tx.execute("DELETE FROM activity WHERE timestamp < ?1", params![cutoff])?;

            // Resolved-finding history retention (SECURITY_AND_PRIVACY.md:
            // 90 days). Only findings already resolved by authoritative
            // evidence are pruned, together with their history rows;
            // unresolved findings and their evidence are never touched.
            let resolved_cutoff = ts_fmt(&(now - chrono::Duration::days(90)));
            tx.execute(
                "DELETE FROM finding_history WHERE finding_id IN \
                 (SELECT id FROM findings WHERE lifecycle = 'resolved' \
                  AND resolved_at IS NOT NULL AND resolved_at < ?1)",
                params![resolved_cutoff],
            )?;
            tx.execute(
                "DELETE FROM findings WHERE lifecycle = 'resolved' \
                 AND resolved_at IS NOT NULL AND resolved_at < ?1",
                params![resolved_cutoff],
            )?;
        }

        tx.commit()?;

        sort_ids(&mut opened);
        sort_ids(&mut resolved);
        sort_ids(&mut updated);

        Ok(ScanCommitResult {
            generation,
            opened,
            resolved,
            updated,
            stale,
        })
    }

    /// Fetch a scan and its coverage by id.
    pub fn get_scan(&self, scan_id: ScanId) -> Result<Option<ScanDetail>, Error> {
        let conn = self.lock_conn()?;
        load_scan_detail(&conn, &scan_id.to_string())
    }

    /// Fetch the latest committed scan (highest generation) with coverage.
    pub fn get_latest_scan(&self) -> Result<Option<ScanDetail>, Error> {
        let conn = self.lock_conn()?;
        let id: Option<String> = conn
            .query_row(
                "SELECT id FROM scans ORDER BY generation DESC, started_at DESC, id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match id {
            Some(id) => load_scan_detail(&conn, &id),
            None => Ok(None),
        }
    }

    /// Typed values observed by one collector/field in the latest
    /// committed scan, ordered by value. Used by the daemon to diff
    /// the current persistence baseline against the previous scan
    /// (R4 osquery collectors). Empty when no scan has committed.
    pub fn latest_observations(
        &self,
        collector_id: &str,
        field: &str,
    ) -> Result<Vec<String>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT o.typed_value FROM observations o
             JOIN scans s ON s.id = o.scan_id
             WHERE o.collector_id = ?1 AND o.field = ?2
               AND s.id = (
                 SELECT id FROM scans
                 ORDER BY generation DESC, started_at DESC, id DESC
                 LIMIT 1
               )
             ORDER BY o.typed_value ASC",
        )?;
        let rows = stmt.query_map(rusqlite::params![collector_id, field], |row| {
            row.get::<_, String>(0)
        })?;
        let mut values = Vec::new();
        for row in rows {
            values.push(row?);
        }
        Ok(values)
    }

    /// Non-secret storage diagnostics for doctor views.
    pub fn diagnostics(&self) -> Result<Diagnostics, Error> {
        let conn = self.lock_conn()?;
        let schema_raw: String = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(Error::Corrupt)?;
        let schema_version = schema_raw.parse::<u64>().map_err(|_| Error::Corrupt)?;
        let latest_generation = latest_generation_on(&conn)?;
        let (scans, findings, assets, advisories): (i64, i64, i64, i64) = conn.query_row(
            "SELECT (SELECT COUNT(*) FROM scans), (SELECT COUNT(*) FROM findings),
                    (SELECT COUNT(*) FROM assets), (SELECT COUNT(*) FROM advisories)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        let quick_check_ok =
            match conn.query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0)) {
                Ok(v) => v == "ok",
                Err(_) => false,
            };
        Ok(Diagnostics {
            schema_version,
            latest_generation,
            scans_count: scans.max(0) as u64,
            findings_count: findings.max(0) as u64,
            assets_count: assets.max(0) as u64,
            advisories_count: advisories.max(0) as u64,
            quick_check_ok,
        })
    }
}

fn load_scan_detail(conn: &Connection, scan_id: &str) -> Result<Option<ScanDetail>, Error> {
    let raw = conn
        .query_row(
            "SELECT id, trigger, started_at, ended_at, state, ruleset_version, intel_snapshot,
                    generation, collector_count, completed_collectors
             FROM scans WHERE id = ?1",
            params![scan_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, i64>(9)?,
                ))
            },
        )
        .optional()?;
    let Some((
        id,
        trigger,
        started_at,
        ended_at,
        state,
        ruleset_version,
        intel_snapshot,
        generation,
        collector_count,
        completed_collectors,
    )) = raw
    else {
        return Ok(None);
    };

    let scan = outpost_core::Scan {
        id: ScanId(parse_uuid(&id)?),
        trigger: trigger_parse(&trigger)?,
        started_at: ts_parse(&started_at)?,
        ended_at: ts_parse_opt(ended_at)?,
        state: scan_state_parse(&state)?,
        ruleset_version,
        intel_snapshot,
        generation: u64::try_from(generation).map_err(|_| Error::Corrupt)?,
        collector_count: u32::try_from(collector_count).map_err(|_| Error::Corrupt)?,
        completed_collectors: u32::try_from(completed_collectors).map_err(|_| Error::Corrupt)?,
    };

    let mut stmt = conn.prepare(
        "SELECT collector_id, status, scope, reason_code, observed_at, duration_ms, error
         FROM coverage WHERE scan_id = ?1 ORDER BY collector_id ASC",
    )?;
    let mapped = stmt.query_map(params![id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, Option<String>>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, i64>(5)?,
            row.get::<_, Option<String>>(6)?,
        ))
    })?;
    let mut coverage = Vec::new();
    for row in mapped {
        let (collector_id, status, scope, reason_code, observed_at, duration_ms, error) = row?;
        coverage.push(CollectorCoverage {
            collector_id,
            status: coverage_parse(&status)?,
            scope,
            reason_code,
            observed_at: ts_parse(&observed_at)?,
            duration_ms: u64::try_from(duration_ms).map_err(|_| Error::Corrupt)?,
            error,
        });
    }
    Ok(Some(ScanDetail { scan, coverage }))
}
