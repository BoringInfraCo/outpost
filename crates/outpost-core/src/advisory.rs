//! Structured advisory version range data. Source-normalized, never
//! executable; feed content is untrusted data (SECURITY_AND_PRIVACY.md).
//!
//! Mirrors OSV-style range events without depending on a network or SDK.
//! The detection engine interprets these fields with ecosystem-aware
//! version semantics — never lexical string comparison.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisorySource {
    Osv,
    GitHubAdvisory,
    CisaKev,
    Nvd,
    Curated,
}

impl AdvisorySource {
    pub fn as_str(&self) -> &'static str {
        match self {
            AdvisorySource::Osv => "osv",
            AdvisorySource::GitHubAdvisory => "github_advisory",
            AdvisorySource::CisaKev => "cisa_kev",
            AdvisorySource::Nvd => "nvd",
            AdvisorySource::Curated => "curated",
        }
    }

    /// Only these origins are allowlisted for opt-in intel refresh.
    pub fn allowed_origin(&self) -> Option<&'static str> {
        match self {
            AdvisorySource::Osv => Some("https://api.osv.dev"),
            AdvisorySource::GitHubAdvisory => Some("https://github.com"),
            AdvisorySource::CisaKev => Some("https://www.cisa.gov"),
            AdvisorySource::Nvd | AdvisorySource::Curated => None,
        }
    }
}

/// One OSV-style range event (e.g. `introduced` / `fixed` / `last_affected`
/// / `limit`). `value` is a bounded version string or `"0"`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryEvent {
    pub kind: String,
    pub value: String,
}

/// A range of affected versions for one range type (e.g. `SEMVER` or
/// `ECOSYSTEM`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryRange {
    pub range_type: String,
    #[serde(default)]
    pub events: Vec<AdvisoryEvent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    pub source: AdvisorySource,
    pub source_id: String,
    pub aliases: Vec<String>,
    pub ecosystem: String,
    pub canonical_name: String,
    /// Back-compat simple range display; structured ranges are authoritative.
    pub version_range: Option<String>,
    pub severity: Option<String>,
    pub published: Option<chrono::DateTime<chrono::Utc>>,
    pub modified: Option<chrono::DateTime<chrono::Utc>>,
    pub withdrawn: Option<chrono::DateTime<chrono::Utc>>,
    pub ref_url: Option<String>,
    pub attribution: Option<String>,
    pub fetched_at: chrono::DateTime<chrono::Utc>,
    /// Structured OSV-style ranges. Empty for sources that only list exact
    /// affected versions.
    #[serde(default)]
    pub ranges: Vec<AdvisoryRange>,
    /// Exact listed affected versions (if any).
    #[serde(default)]
    pub affected_versions: Vec<String>,
}

impl Advisory {
    pub fn is_withdrawn(&self) -> bool {
        self.withdrawn.is_some()
    }

    /// Stable identity of this advisory record.
    pub fn key(&self) -> String {
        format!("{}:{}", self.source.as_str(), self.source_id)
    }
}
