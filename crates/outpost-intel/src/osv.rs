//! OSV feed parsing and querybatch helpers.
//!
//! Only allowlisted fields survive into [`Advisory`]. `summary`, `details`,
//! `references`, CVSS vectors and unknown fields are never persisted. OSV data
//! licensing per upstream provider is not resolved here (OSS03/U05).

use chrono::{DateTime, Utc};
use outpost_core::{Advisory, AdvisoryEvent, AdvisoryRange, AdvisorySource};
use serde::{Deserialize, Serialize};

use crate::error::IntelError;
use crate::limits::{
    MAX_AFFECTED_PER_VULN, MAX_PACKAGE_QUERIES, MAX_QUERYBATCH_VULNS_PER_QUERY, MAX_RANGE_EVENTS,
    MAX_RANGES, MAX_VERSIONS, check_collection_len, check_record_count, parse_bounded_json,
};
use crate::normalize::{
    bounded_trimmed, canonical_package_name, normalize_aliases, normalize_osv_ecosystem,
    normalize_osv_severity, normalize_query_ecosystem, osv_ref_url, parse_rfc3339, validate_id,
    validate_token, validate_version,
};

/// Attribution for normalized OSV records. Per-provider data licenses remain
/// unresolved (OSS03/U05); only normalized fields are stored.
pub const OSV_ATTRIBUTION: &str = "OSV";

#[derive(Deserialize)]
struct OsvResponseRaw {
    vulns: Vec<OsvVulnRaw>,
}

#[derive(Deserialize)]
struct OsvVulnRaw {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    withdrawn: Option<String>,
    #[serde(default)]
    published: Option<String>,
    #[serde(default)]
    modified: Option<String>,
    #[serde(default)]
    affected: Vec<OsvAffectedRaw>,
    #[serde(default)]
    database_specific: Option<OsvDatabaseSpecificRaw>,
}

#[derive(Deserialize)]
struct OsvDatabaseSpecificRaw {
    #[serde(default)]
    severity: Option<String>,
}

#[derive(Deserialize)]
struct OsvAffectedRaw {
    package: OsvPackageRaw,
    #[serde(default)]
    ranges: Vec<OsvRangeRaw>,
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Deserialize)]
struct OsvPackageRaw {
    ecosystem: String,
    name: String,
}

#[derive(Deserialize)]
struct OsvRangeRaw {
    #[serde(rename = "type")]
    range_type: String,
    #[serde(default)]
    events: Vec<OsvEventRaw>,
}

#[derive(Deserialize)]
struct OsvEventRaw {
    #[serde(default)]
    introduced: Option<String>,
    #[serde(default)]
    fixed: Option<String>,
    #[serde(default)]
    last_affected: Option<String>,
    #[serde(default)]
    limit: Option<String>,
}

/// Parses an OSV response (`{"vulns":[...]}` or a single-vuln detail object is
/// not accepted here) into one [`Advisory`] per vulnerability and affected
/// package. Withdrawn advisories are preserved with their timestamp.
pub fn parse_osv_response(
    bytes: &[u8],
    fetched_at: DateTime<Utc>,
) -> Result<Vec<Advisory>, IntelError> {
    let response: OsvResponseRaw = parse_bounded_json(bytes)?;
    check_record_count(response.vulns.len())?;

    let mut advisories = Vec::new();
    for vuln in &response.vulns {
        let source_id = validate_id(&vuln.id, "id")?;
        let aliases = normalize_aliases(&vuln.aliases)?;
        let published = vuln
            .published
            .as_deref()
            .map(|value| parse_rfc3339(value, "published"))
            .transpose()?;
        let modified = vuln
            .modified
            .as_deref()
            .map(|value| parse_rfc3339(value, "modified"))
            .transpose()?;
        let withdrawn = vuln
            .withdrawn
            .as_deref()
            .map(|value| parse_rfc3339(value, "withdrawn"))
            .transpose()?;
        let severity = vuln
            .database_specific
            .as_ref()
            .and_then(|specific| specific.severity.as_deref())
            .and_then(normalize_osv_severity);
        let ref_url = osv_ref_url(&source_id);

        check_collection_len("affected", vuln.affected.len(), MAX_AFFECTED_PER_VULN)?;
        for affected in &vuln.affected {
            let ecosystem = normalize_osv_ecosystem(&affected.package.ecosystem)?;
            let canonical_name = canonical_package_name(ecosystem, &affected.package.name)?;
            let ranges = normalize_ranges(&affected.ranges)?;
            let affected_versions = normalize_versions(&affected.versions)?;

            let next_count = advisories.len().saturating_add(1);
            check_record_count(next_count)?;
            advisories.push(Advisory {
                source: AdvisorySource::Osv,
                source_id: source_id.clone(),
                aliases: aliases.clone(),
                ecosystem: ecosystem.canonical().to_string(),
                canonical_name,
                version_range: None,
                severity: severity.clone(),
                published,
                modified,
                withdrawn,
                ref_url: ref_url.clone(),
                attribution: Some(OSV_ATTRIBUTION.to_string()),
                fetched_at,
                ranges,
                affected_versions,
            });
        }
    }
    Ok(advisories)
}

fn normalize_ranges(raw: &[OsvRangeRaw]) -> Result<Vec<AdvisoryRange>, IntelError> {
    check_collection_len("ranges", raw.len(), MAX_RANGES)?;
    let mut ranges = Vec::new();
    for range in raw {
        let range_type = bounded_trimmed(&range.range_type, "range_type", 32)?.to_ascii_uppercase();
        let canonical_type = match range_type.as_str() {
            "SEMVER" => "SEMVER",
            "ECOSYSTEM" => "ECOSYSTEM",
            "GIT" => "GIT",
            // Unknown range types are ignored safely rather than guessed.
            _ => continue,
        };
        check_collection_len("range_events", range.events.len(), MAX_RANGE_EVENTS)?;
        let mut events = Vec::with_capacity(range.events.len());
        for event in &range.events {
            events.push(normalize_event(event)?);
        }
        ranges.push(AdvisoryRange {
            range_type: canonical_type.to_string(),
            events,
        });
    }
    Ok(ranges)
}

fn normalize_event(raw: &OsvEventRaw) -> Result<AdvisoryEvent, IntelError> {
    let candidates = [
        ("introduced", raw.introduced.as_deref()),
        ("fixed", raw.fixed.as_deref()),
        ("last_affected", raw.last_affected.as_deref()),
        ("limit", raw.limit.as_deref()),
    ];
    let mut found: Option<(&'static str, &str)> = None;
    for (kind, value) in candidates {
        if let Some(value) = value {
            if found.is_some() {
                return Err(IntelError::InvalidShape {
                    field: "range_event",
                    reason: "event must contain exactly one recognized kind",
                });
            }
            found = Some((kind, value));
        }
    }
    let Some((kind, value)) = found else {
        return Err(IntelError::InvalidShape {
            field: "range_event",
            reason: "event has no recognized kind",
        });
    };
    let value = validate_version(value, "range_event_value")?;
    Ok(AdvisoryEvent {
        kind: kind.to_string(),
        value,
    })
}

fn normalize_versions(raw: &[String]) -> Result<Vec<String>, IntelError> {
    check_collection_len("versions", raw.len(), MAX_VERSIONS)?;
    let mut versions = Vec::new();
    for version in raw {
        let version = validate_version(version, "versions")?;
        if !versions.contains(&version) {
            versions.push(version);
        }
    }
    Ok(versions)
}

/// One consented package identity/version for an OSV querybatch request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageQuery {
    /// Canonical ecosystem (`pypi`, `npm`, `crates.io`, `homebrew`) or common
    /// alias such as `PyPI`/`pip`/`rust`.
    pub ecosystem: String,
    pub name: String,
    pub version: String,
}

#[derive(Serialize)]
struct OsvQueryBatchBody {
    queries: Vec<OsvQueryOwned>,
}

#[derive(Serialize)]
struct OsvQueryOwned {
    package: OsvPackageOwned,
    version: String,
}

#[derive(Serialize)]
struct OsvPackageOwned {
    ecosystem: &'static str,
    name: String,
}

/// Builds a bounded OSV `/v1/querybatch` JSON body from validated package
/// identities. Callers must check [`crate::IntelConsent::package_lookup_consent`]
/// before sending this payload: package names/versions reveal inventory.
pub fn build_osv_querybatch_body(packages: &[PackageQuery]) -> Result<Vec<u8>, IntelError> {
    if packages.is_empty() {
        return Err(IntelError::InvalidField {
            field: "packages",
            reason: "at least one package query is required",
        });
    }
    check_collection_len("packages", packages.len(), MAX_PACKAGE_QUERIES)?;
    let mut queries = Vec::with_capacity(packages.len());
    for package in packages {
        let ecosystem = normalize_query_ecosystem(&package.ecosystem)?;
        let Some(osv_ecosystem) = ecosystem.osv_name() else {
            return Err(IntelError::InvalidField {
                field: "ecosystem",
                reason: "ecosystem is not supported for OSV package queries",
            });
        };
        let name = canonical_package_name(ecosystem, &package.name)?;
        let version = validate_version(&package.version, "version")?;
        queries.push(OsvQueryOwned {
            package: OsvPackageOwned {
                ecosystem: osv_ecosystem,
                name,
            },
            version,
        });
    }
    let body = OsvQueryBatchBody { queries };
    serde_json::to_vec(&body).map_err(|_| IntelError::InvalidShape {
        field: "<root>",
        reason: "failed to encode OSV querybatch body",
    })
}

/// Parsed OSV `/v1/querybatch` response. Querybatch results only reference
/// vulnerability IDs; full advisories require separate detail fetches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsvQueryBatchResponse {
    pub results: Vec<OsvQueryBatchItem>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsvQueryBatchItem {
    pub vulns: Vec<OsvBatchVuln>,
    pub next_page_token: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsvBatchVuln {
    pub id: String,
    pub modified: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct OsvQueryBatchResponseRaw {
    results: Vec<OsvQueryBatchItemRaw>,
}

#[derive(Deserialize)]
struct OsvQueryBatchItemRaw {
    #[serde(default)]
    vulns: Vec<OsvBatchVulnRaw>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct OsvBatchVulnRaw {
    id: String,
    #[serde(default)]
    modified: Option<String>,
}

/// Parses a querybatch response with the same strict bounds as other feeds.
/// `next_page_token` per query is surfaced so callers can paginate rather than
/// silently treating a page as complete.
pub fn parse_osv_querybatch_response(bytes: &[u8]) -> Result<OsvQueryBatchResponse, IntelError> {
    let response: OsvQueryBatchResponseRaw = parse_bounded_json(bytes)?;
    check_collection_len("results", response.results.len(), MAX_PACKAGE_QUERIES)?;
    let mut total_vulns = 0usize;
    let mut results = Vec::with_capacity(response.results.len());
    for item in response.results {
        check_collection_len("vulns", item.vulns.len(), MAX_QUERYBATCH_VULNS_PER_QUERY)?;
        total_vulns = total_vulns.saturating_add(item.vulns.len());
        check_record_count(total_vulns)?;
        let next_page_token = item
            .next_page_token
            .as_deref()
            .map(|token| validate_token(token, "next_page_token", 256))
            .transpose()?;
        let mut vulns = Vec::with_capacity(item.vulns.len());
        for vuln in item.vulns {
            let id = validate_id(&vuln.id, "id")?;
            let modified = vuln
                .modified
                .as_deref()
                .map(|value| parse_rfc3339(value, "modified"))
                .transpose()?;
            vulns.push(OsvBatchVuln { id, modified });
        }
        results.push(OsvQueryBatchItem {
            vulns,
            next_page_token,
        });
    }
    Ok(OsvQueryBatchResponse { results })
}
