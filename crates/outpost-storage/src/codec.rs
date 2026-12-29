//! Internal codecs, validation and cursor helpers.
//!
//! All persisted enums are converted with explicit allowlists here; no enum is
//! stored via `Debug` or free-form user text.

use chrono::{DateTime, SecondsFormat, Utc};
use outpost_core::{
    ActivityKind, AdvisorySource, AssetKind, Confidence, CoverageStatus, FindingLifecycle,
    ScanState, ScanTrigger, Severity,
};

use crate::db::Error;

pub(crate) const DEFAULT_PAGE_LIMIT: u32 = 50;
pub(crate) const MAX_PAGE_LIMIT: u32 = 100;

/// Canonical timestamp format: UTC, 9 fractional digits, `Z` suffix. Fixed
/// width makes lexicographic ordering in SQLite identical to chronological
/// ordering for rows written by this crate.
pub(crate) fn ts_fmt(dt: &DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

pub(crate) fn ts_fmt_opt(dt: &Option<DateTime<Utc>>) -> Option<String> {
    dt.as_ref().map(ts_fmt)
}

pub(crate) fn ts_parse(s: &str) -> Result<DateTime<Utc>, Error> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|_| Error::Corrupt)
}

pub(crate) fn ts_parse_opt(s: Option<String>) -> Result<Option<DateTime<Utc>>, Error> {
    match s {
        Some(v) => Ok(Some(ts_parse(&v)?)),
        None => Ok(None),
    }
}

pub(crate) fn severity_str(s: Severity) -> &'static str {
    s.as_str()
}

pub(crate) fn severity_parse(s: &str) -> Result<Severity, Error> {
    match s {
        "critical" => Ok(Severity::Critical),
        "high" => Ok(Severity::High),
        "medium" => Ok(Severity::Medium),
        "low" => Ok(Severity::Low),
        "info" => Ok(Severity::Info),
        "unknown" => Ok(Severity::Unknown),
        _ => Err(Error::Corrupt),
    }
}

pub(crate) fn confidence_str(c: Confidence) -> &'static str {
    c.as_str()
}

pub(crate) fn confidence_parse(s: &str) -> Result<Confidence, Error> {
    match s {
        "high" => Ok(Confidence::High),
        "medium" => Ok(Confidence::Medium),
        "low" => Ok(Confidence::Low),
        "unknown" => Ok(Confidence::Unknown),
        _ => Err(Error::Corrupt),
    }
}

pub(crate) fn lifecycle_str(l: FindingLifecycle) -> &'static str {
    l.as_str()
}

pub(crate) fn lifecycle_parse(s: &str) -> Result<FindingLifecycle, Error> {
    match s {
        "open" => Ok(FindingLifecycle::Open),
        "acknowledged" => Ok(FindingLifecycle::Acknowledged),
        "suppressed" => Ok(FindingLifecycle::Suppressed),
        "resolved" => Ok(FindingLifecycle::Resolved),
        _ => Err(Error::Corrupt),
    }
}

pub(crate) fn coverage_str(c: CoverageStatus) -> &'static str {
    c.as_str()
}

pub(crate) fn coverage_parse(s: &str) -> Result<CoverageStatus, Error> {
    match s {
        "complete" => Ok(CoverageStatus::Complete),
        "partial" => Ok(CoverageStatus::Partial),
        "denied" => Ok(CoverageStatus::Denied),
        "unsupported" => Ok(CoverageStatus::Unsupported),
        "error" => Ok(CoverageStatus::Error),
        "skipped" => Ok(CoverageStatus::Skipped),
        _ => Err(Error::Corrupt),
    }
}

pub(crate) fn trigger_str(t: ScanTrigger) -> &'static str {
    match t {
        ScanTrigger::Manual => "manual",
        ScanTrigger::Scheduled => "scheduled",
        ScanTrigger::Recheck => "recheck",
    }
}

pub(crate) fn trigger_parse(s: &str) -> Result<ScanTrigger, Error> {
    match s {
        "manual" => Ok(ScanTrigger::Manual),
        "scheduled" => Ok(ScanTrigger::Scheduled),
        "recheck" => Ok(ScanTrigger::Recheck),
        _ => Err(Error::Corrupt),
    }
}

pub(crate) fn scan_state_str(s: ScanState) -> &'static str {
    match s {
        ScanState::Queued => "queued",
        ScanState::Running => "running",
        ScanState::Completed => "completed",
        ScanState::Partial => "partial",
        ScanState::Failed => "failed",
        ScanState::Cancelled => "cancelled",
    }
}

pub(crate) fn scan_state_parse(s: &str) -> Result<ScanState, Error> {
    match s {
        "queued" => Ok(ScanState::Queued),
        "running" => Ok(ScanState::Running),
        "completed" => Ok(ScanState::Completed),
        "partial" => Ok(ScanState::Partial),
        "failed" => Ok(ScanState::Failed),
        "cancelled" => Ok(ScanState::Cancelled),
        _ => Err(Error::Corrupt),
    }
}

pub(crate) fn asset_kind_str(k: AssetKind) -> &'static str {
    match k {
        AssetKind::Tool => "tool",
        AssetKind::Runtime => "runtime",
        AssetKind::Package => "package",
        AssetKind::Extension => "extension",
        AssetKind::Agent => "agent",
        AssetKind::McpServer => "mcp_server",
        AssetKind::System => "system",
    }
}

pub(crate) fn asset_kind_parse(s: &str) -> Result<AssetKind, Error> {
    match s {
        "tool" => Ok(AssetKind::Tool),
        "runtime" => Ok(AssetKind::Runtime),
        "package" => Ok(AssetKind::Package),
        "extension" => Ok(AssetKind::Extension),
        "agent" => Ok(AssetKind::Agent),
        "mcp_server" => Ok(AssetKind::McpServer),
        "system" => Ok(AssetKind::System),
        _ => Err(Error::Corrupt),
    }
}

pub(crate) fn activity_kind_str(k: ActivityKind) -> &'static str {
    match k {
        ActivityKind::ScanCompleted => "scan_completed",
        ActivityKind::ScanPartial => "scan_partial",
        ActivityKind::FindingOpened => "finding_opened",
        ActivityKind::FindingAcknowledged => "finding_acknowledged",
        ActivityKind::FindingSuppressed => "finding_suppressed",
        ActivityKind::FindingResolved => "finding_resolved",
        ActivityKind::SettingChanged => "setting_changed",
        ActivityKind::DaemonStarted => "daemon_started",
        ActivityKind::DaemonStopped => "daemon_stopped",
    }
}

pub(crate) fn activity_kind_parse(s: &str) -> Result<ActivityKind, Error> {
    match s {
        "scan_completed" => Ok(ActivityKind::ScanCompleted),
        "scan_partial" => Ok(ActivityKind::ScanPartial),
        "finding_opened" => Ok(ActivityKind::FindingOpened),
        "finding_acknowledged" => Ok(ActivityKind::FindingAcknowledged),
        "finding_suppressed" => Ok(ActivityKind::FindingSuppressed),
        "finding_resolved" => Ok(ActivityKind::FindingResolved),
        "setting_changed" => Ok(ActivityKind::SettingChanged),
        "daemon_started" => Ok(ActivityKind::DaemonStarted),
        "daemon_stopped" => Ok(ActivityKind::DaemonStopped),
        _ => Err(Error::Corrupt),
    }
}

pub(crate) fn advisory_source_parse(s: &str) -> Result<AdvisorySource, Error> {
    match s {
        "osv" => Ok(AdvisorySource::Osv),
        "github_advisory" => Ok(AdvisorySource::GitHubAdvisory),
        "cisa_kev" => Ok(AdvisorySource::CisaKev),
        "nvd" => Ok(AdvisorySource::Nvd),
        "curated" => Ok(AdvisorySource::Curated),
        _ => Err(Error::Corrupt),
    }
}

/// Resolve an optional limit: default 50, allowed 1..=100. Out-of-range values
/// are a typed validation error rather than silently clamped.
pub(crate) fn resolve_limit(limit: Option<u32>) -> Result<u32, Error> {
    match limit {
        None => Ok(DEFAULT_PAGE_LIMIT),
        Some(n) if (1..=MAX_PAGE_LIMIT).contains(&n) => Ok(n),
        Some(_) => Err(Error::Validation("limit must be between 1 and 100".into())),
    }
}

/// Trim and validate a caller-supplied single-line text field.
pub(crate) fn validate_text(
    field: &str,
    value: &str,
    min_chars: usize,
    max_chars: usize,
) -> Result<String, Error> {
    let trimmed = value.trim();
    let len = trimmed.chars().count();
    if len < min_chars || len > max_chars {
        return Err(Error::Validation(format!(
            "{field} must be {min_chars}..={max_chars} characters"
        )));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(Error::Validation(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Sanitize a value interpolated into an internally generated activity or
/// history summary. Control characters become spaces and length is bounded.
pub(crate) fn sanitize_inline(value: &str, max_chars: usize) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    trimmed.chars().take(max_chars).collect()
}

/// Bounded, control-free label used inside generated activity summaries.
pub(crate) fn bounded_label(value: &str) -> String {
    let s = sanitize_inline(value, 128);
    if s.is_empty() {
        "unknown".to_string()
    } else {
        s
    }
}

/// Parse a `generation:id` cursor. Malformed cursors are a validation error;
/// the caller compares the generation with the latest generation and returns
/// `Error::StaleCursor` on mismatch.
pub(crate) fn parse_generation_cursor(cursor: &str) -> Result<(u64, String), Error> {
    let (gen_str, id) = cursor
        .split_once(':')
        .ok_or_else(|| Error::Validation("invalid cursor".into()))?;
    if id.is_empty() || id.chars().any(|c| c.is_control()) || uuid::Uuid::parse_str(id).is_err() {
        return Err(Error::Validation("invalid cursor".into()));
    }
    let generation: u64 = gen_str
        .parse()
        .map_err(|_| Error::Validation("invalid cursor".into()))?;
    Ok((generation, id.to_string()))
}

/// Parse a `generation:timestamp:id` activity cursor. The timestamp itself
/// contains colons, so the generation ends at the first `:` and the id starts
/// after the last `:`.
pub(crate) fn parse_activity_cursor(cursor: &str) -> Result<(u64, String, String), Error> {
    let first = cursor
        .find(':')
        .ok_or_else(|| Error::Validation("invalid cursor".into()))?;
    let last = cursor
        .rfind(':')
        .ok_or_else(|| Error::Validation("invalid cursor".into()))?;
    if last <= first {
        return Err(Error::Validation("invalid cursor".into()));
    }
    let generation: u64 = cursor[..first]
        .parse()
        .map_err(|_| Error::Validation("invalid cursor".into()))?;
    let timestamp = &cursor[first + 1..last];
    let id = &cursor[last + 1..];
    if id.is_empty()
        || id.chars().any(|c| c.is_control())
        || timestamp.is_empty()
        || timestamp.chars().any(|c| c.is_control())
    {
        return Err(Error::Validation("invalid cursor".into()));
    }
    if uuid::Uuid::parse_str(id).is_err() {
        return Err(Error::Validation("invalid cursor".into()));
    }
    // Reject garbage timestamps early; comparison uses the stored raw string.
    DateTime::parse_from_rfc3339(timestamp)
        .map_err(|_| Error::Validation("invalid cursor".into()))?;
    Ok((generation, timestamp.to_string(), id.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_round_trips() {
        for s in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
            Severity::Unknown,
        ] {
            assert_eq!(severity_parse(severity_str(s)).unwrap(), s);
        }
        for c in [
            Confidence::High,
            Confidence::Medium,
            Confidence::Low,
            Confidence::Unknown,
        ] {
            assert_eq!(confidence_parse(confidence_str(c)).unwrap(), c);
        }
        for l in [
            FindingLifecycle::Open,
            FindingLifecycle::Acknowledged,
            FindingLifecycle::Suppressed,
            FindingLifecycle::Resolved,
        ] {
            assert_eq!(lifecycle_parse(lifecycle_str(l)).unwrap(), l);
        }
        for c in [
            CoverageStatus::Complete,
            CoverageStatus::Partial,
            CoverageStatus::Denied,
            CoverageStatus::Unsupported,
            CoverageStatus::Error,
            CoverageStatus::Skipped,
        ] {
            assert_eq!(coverage_parse(coverage_str(c)).unwrap(), c);
        }
        for t in [
            ScanTrigger::Manual,
            ScanTrigger::Scheduled,
            ScanTrigger::Recheck,
        ] {
            assert_eq!(trigger_parse(trigger_str(t)).unwrap(), t);
        }
        for st in [
            ScanState::Queued,
            ScanState::Running,
            ScanState::Completed,
            ScanState::Partial,
            ScanState::Failed,
            ScanState::Cancelled,
        ] {
            assert_eq!(scan_state_parse(scan_state_str(st)).unwrap(), st);
        }
        for k in [
            AssetKind::Tool,
            AssetKind::Runtime,
            AssetKind::Package,
            AssetKind::Extension,
            AssetKind::Agent,
            AssetKind::McpServer,
            AssetKind::System,
        ] {
            assert_eq!(asset_kind_parse(asset_kind_str(k)).unwrap(), k);
        }
        for k in [
            ActivityKind::ScanCompleted,
            ActivityKind::ScanPartial,
            ActivityKind::FindingOpened,
            ActivityKind::FindingAcknowledged,
            ActivityKind::FindingSuppressed,
            ActivityKind::FindingResolved,
            ActivityKind::SettingChanged,
            ActivityKind::DaemonStarted,
            ActivityKind::DaemonStopped,
        ] {
            assert_eq!(activity_kind_parse(activity_kind_str(k)).unwrap(), k);
        }
        for s in [
            AdvisorySource::Osv,
            AdvisorySource::GitHubAdvisory,
            AdvisorySource::CisaKev,
            AdvisorySource::Nvd,
            AdvisorySource::Curated,
        ] {
            assert_eq!(advisory_source_parse(s.as_str()).unwrap(), s);
        }
    }

    #[test]
    fn cursor_parsing_handles_timestamps_with_colons() {
        let (g, ts, id) = parse_activity_cursor(
            "7:2026-12-23T12:34:56.123456789Z:11111111-2222-3333-4444-555555555555",
        )
        .unwrap();
        assert_eq!(g, 7);
        assert_eq!(ts, "2026-12-23T12:34:56.123456789Z");
        assert_eq!(id, "11111111-2222-3333-4444-555555555555");
        assert!(parse_activity_cursor("garbage").is_err());
        assert!(parse_activity_cursor("7:not-a-time:id").is_err());
    }

    #[test]
    fn generation_cursor_and_limit_validation() {
        assert_eq!(
            parse_generation_cursor("3:11111111-2222-3333-4444-555555555555").unwrap(),
            (3, "11111111-2222-3333-4444-555555555555".to_string())
        );
        assert!(parse_generation_cursor("nope").is_err());
        assert!(parse_generation_cursor("3:abc").is_err());
        assert!(parse_generation_cursor("3:11111111-2222-3333-4444-555555555555:extra").is_err());
        assert_eq!(resolve_limit(None).unwrap(), DEFAULT_PAGE_LIMIT);
        assert_eq!(resolve_limit(Some(100)).unwrap(), 100);
        assert!(matches!(resolve_limit(Some(0)), Err(Error::Validation(_))));
        assert!(matches!(
            resolve_limit(Some(101)),
            Err(Error::Validation(_))
        ));
    }

    #[test]
    fn text_validation_rejects_controls_and_bounds() {
        assert_eq!(validate_text("reason", "  ok  ", 1, 256).unwrap(), "ok");
        assert!(validate_text("reason", "   ", 1, 256).is_err());
        assert!(validate_text("reason", "bad\nline", 1, 256).is_err());
        assert!(validate_text("reason", &"a".repeat(257), 1, 256).is_err());
        assert_eq!(sanitize_inline("a\nb", 10), "a b");
    }
}
