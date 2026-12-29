//! GitHub Advisory API feed normalization.
//!
//! One [`Advisory`] is emitted per advisory object and vulnerable package.
//! `summary`/`description` and unknown fields are ignored and never stored.
//! Reference URLs are kept only when they pass the fixed HTTPS allowlist.

use chrono::{DateTime, Utc};
use outpost_core::{Advisory, AdvisorySource};
use serde::Deserialize;

use crate::error::IntelError;
use crate::limits::{
    MAX_IDENTIFIERS, MAX_REFERENCES, MAX_VULNERABILITIES_PER_ADVISORY, check_collection_len,
    check_record_count, parse_bounded_json,
};
use crate::normalize::{
    bounded_trimmed, canonical_package_name, is_valid_cve_id, normalize_github_ecosystem,
    normalize_github_severity, parse_rfc3339, push_unique_alias, validate_allowlisted_url,
    validate_id, validate_version_range,
};

pub const GITHUB_ATTRIBUTION: &str = "GitHub Advisory Database";

#[derive(Deserialize)]
struct GitHubAdvisoryRaw {
    ghsa_id: String,
    #[serde(default)]
    cve_id: Option<String>,
    #[serde(default)]
    identifiers: Vec<GitHubIdentifierRaw>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default)]
    withdrawn_at: Option<String>,
    vulnerabilities: Vec<GitHubVulnerabilityRaw>,
    #[serde(default)]
    references: Vec<GitHubReferenceRaw>,
    #[serde(default)]
    html_url: Option<String>,
}

#[derive(Deserialize)]
struct GitHubIdentifierRaw {
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

#[derive(Deserialize)]
struct GitHubVulnerabilityRaw {
    package: GitHubPackageRaw,
    vulnerable_version_range: String,
}

#[derive(Deserialize)]
struct GitHubPackageRaw {
    ecosystem: String,
    name: String,
}

#[derive(Deserialize)]
struct GitHubReferenceRaw {
    url: String,
}

/// Parses a GitHub Advisory API response array into normalized advisories.
pub fn parse_github_advisory_response(
    bytes: &[u8],
    fetched_at: DateTime<Utc>,
) -> Result<Vec<Advisory>, IntelError> {
    let raws: Vec<GitHubAdvisoryRaw> = parse_bounded_json(bytes)?;
    check_record_count(raws.len())?;

    let mut advisories = Vec::new();
    for raw in &raws {
        let ghsa_id = validate_id(&raw.ghsa_id, "ghsa_id")?;
        let published = raw
            .published_at
            .as_deref()
            .map(|value| parse_rfc3339(value, "published_at"))
            .transpose()?;
        let modified = raw
            .updated_at
            .as_deref()
            .map(|value| parse_rfc3339(value, "updated_at"))
            .transpose()?;
        let withdrawn = raw
            .withdrawn_at
            .as_deref()
            .map(|value| parse_rfc3339(value, "withdrawn_at"))
            .transpose()?;
        let severity = raw.severity.as_deref().and_then(normalize_github_severity);

        let mut aliases = Vec::new();
        push_unique_alias(&mut aliases, ghsa_id.clone())?;
        if let Some(cve) = raw.cve_id.as_deref() {
            let cve = validate_id(cve, "cve_id")?;
            if !is_valid_cve_id(&cve) {
                return Err(IntelError::InvalidField {
                    field: "cve_id",
                    reason: "invalid CVE identifier",
                });
            }
            push_unique_alias(&mut aliases, cve)?;
        }
        check_collection_len("identifiers", raw.identifiers.len(), MAX_IDENTIFIERS)?;
        for identifier in &raw.identifiers {
            // Identifier kind is validated for shape but never stored.
            let _kind = bounded_trimmed(&identifier.kind, "identifier_type", 32)?;
            let value = validate_id(&identifier.value, "identifier_value")?;
            push_unique_alias(&mut aliases, value)?;
        }

        check_collection_len("references", raw.references.len(), MAX_REFERENCES)?;
        let mut ref_url = None;
        for reference in &raw.references {
            if let Some(valid) = validate_allowlisted_url(&reference.url) {
                ref_url = Some(valid);
                break;
            }
        }
        if ref_url.is_none() {
            ref_url = raw.html_url.as_deref().and_then(validate_allowlisted_url);
        }

        check_collection_len(
            "vulnerabilities",
            raw.vulnerabilities.len(),
            MAX_VULNERABILITIES_PER_ADVISORY,
        )?;
        for vulnerability in &raw.vulnerabilities {
            let ecosystem = normalize_github_ecosystem(&vulnerability.package.ecosystem)?;
            let canonical_name = canonical_package_name(ecosystem, &vulnerability.package.name)?;
            let version_range = validate_version_range(&vulnerability.vulnerable_version_range)?;

            check_record_count(advisories.len().saturating_add(1))?;
            advisories.push(Advisory {
                source: AdvisorySource::GitHubAdvisory,
                source_id: ghsa_id.clone(),
                aliases: aliases.clone(),
                ecosystem: ecosystem.canonical().to_string(),
                canonical_name,
                version_range: Some(version_range),
                severity: severity.clone(),
                published,
                modified,
                withdrawn,
                ref_url: ref_url.clone(),
                attribution: Some(GITHUB_ATTRIBUTION.to_string()),
                fetched_at,
                ranges: Vec::new(),
                affected_versions: Vec::new(),
            });
        }
    }
    Ok(advisories)
}
