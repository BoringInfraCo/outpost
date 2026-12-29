//! Shared collector contract: context, discovered asset shape and coverage
//! helpers. Collectors report typed facts and coverage, never risk.

use chrono::{DateTime, Utc};
use outpost_core::{
    Confidence,
    asset::AssetKind,
    coverage::{CollectorCoverage, CoverageStatus},
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Fixed per-collector entry cap (DETECTION_ENGINE_SPEC.md).
pub const DEFAULT_MAX_ENTRIES: usize = 10_000;
/// Fixed per-config byte cap: 5 MiB (DETECTION_ENGINE_SPEC.md).
pub const MAX_CONFIG_BYTES: u64 = 5 * 1024 * 1024;
/// Maximum bytes for any persisted label or name.
pub const MAX_LABEL_BYTES: usize = 128;

/// Collector input context. `home` is explicit so tests never touch the real
/// user home. Project roots are user-approved only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectorContext {
    pub home: PathBuf,
    pub approved_project_roots: Vec<PathBuf>,
    pub max_entries: usize,
}

impl Default for CollectorContext {
    fn default() -> Self {
        #[allow(deprecated)]
        let home = std::env::home_dir().unwrap_or_default();
        Self {
            home,
            approved_project_roots: Vec::new(),
            max_entries: DEFAULT_MAX_ENTRIES,
        }
    }
}

impl CollectorContext {
    /// Effective entry cap, always bounded by the fixed maximum.
    pub fn entry_cap(&self) -> usize {
        if self.max_entries == 0 {
            1
        } else {
            self.max_entries.min(DEFAULT_MAX_ENTRIES)
        }
    }
}

/// A collector-discovered asset before storage assigns IDs and timestamps.
/// Storage maps this into `outpost_core::asset::Asset`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredAsset {
    pub kind: AssetKind,
    pub ecosystem: Option<String>,
    pub canonical_name: String,
    pub version: Option<String>,
    pub source: String,
    pub location_label: String,
    pub confidence: Confidence,
}

/// Accumulates partial-coverage reason codes deterministically.
#[derive(Clone, Debug, Default)]
pub(crate) struct CoverageNotes {
    reasons: Vec<String>,
}

impl CoverageNotes {
    pub fn add(&mut self, reason: impl Into<String>) {
        let reason = reason.into();
        if !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
    }

    pub fn reason_string(&self) -> Option<String> {
        if self.reasons.is_empty() {
            None
        } else {
            Some(self.reasons.join(","))
        }
    }

    pub fn finish(
        &self,
        collector_id: &str,
        scope: &str,
        started: DateTime<Utc>,
        force_status: Option<(CoverageStatus, &'static str)>,
    ) -> CollectorCoverage {
        let ended = Utc::now();
        let duration_ms = (ended - started).num_milliseconds().max(0) as u64;
        let (status, reason_code) = match force_status {
            Some((status, reason)) => (status, Some(reason.to_string())),
            None if self.reasons.is_empty() => (CoverageStatus::Complete, None),
            None => (CoverageStatus::Partial, self.reason_string()),
        };
        CollectorCoverage {
            collector_id: collector_id.to_string(),
            status,
            scope: scope.to_string(),
            reason_code,
            observed_at: ended,
            duration_ms,
            error: None,
        }
    }
}

/// Sanitize an untrusted label into inert, bounded, printable text. Control
/// characters are stripped; text is capped at 128 UTF-8 bytes on a boundary.
/// Returns `None` when nothing printable remains.
pub(crate) fn sanitize_label(raw: &str) -> Option<String> {
    let mut filtered = String::new();
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        filtered.push(ch);
    }
    let trimmed = filtered.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(truncate_bytes(trimmed, MAX_LABEL_BYTES))
}

fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Validate a raw filesystem entry name as a bounded printable identifier.
/// Rejects empty, control-containing, and overlong names.
pub(crate) fn validate_name(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_LABEL_BYTES {
        return None;
    }
    if raw.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(raw.to_string())
}

/// Validate a bounded printable version token: no whitespace, controls,
/// path separators, or path components. Preserves the raw version text.
pub(crate) fn validate_version(raw: &str) -> Option<String> {
    let v = raw.trim();
    if v.is_empty() || v.len() > MAX_LABEL_BYTES {
        return None;
    }
    if v == "." || v == ".." {
        return None;
    }
    if !v.chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    let ok = v.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_' | '!' | '~' | ':' | ',')
    });
    if ok { Some(v.to_string()) } else { None }
}

/// Evidence projection safety: true when label is a bounded non-path label.
pub(crate) fn is_safe_location_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_BYTES
        && !label.starts_with('/')
        && !label.contains("..")
        && !label.chars().any(|c| c.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_controls_and_caps() {
        assert_eq!(
            sanitize_label("  hello\nworld\u{1b}  ").as_deref(),
            Some("helloworld")
        );
        assert_eq!(sanitize_label(" \n\t "), None);
        let long = "a".repeat(300);
        let out = sanitize_label(&long).unwrap();
        assert_eq!(out.len(), MAX_LABEL_BYTES);
        // Multi-byte boundary must not panic and must stay valid UTF-8.
        let multibyte = "é".repeat(100);
        let out = sanitize_label(&multibyte).unwrap();
        assert!(out.len() <= MAX_LABEL_BYTES);
        assert!(out.chars().all(|c| c == 'é'));
    }
}
