//! CISA Known Exploited Vulnerabilities (KEV) feed normalization.
//!
//! KEV records carry no version ranges or CVSS score. Each record becomes a
//! CVE-alias advisory with `ecosystem = "cve"`; rules may only use it to raise
//! priority when a local asset already matches the CVE alias. Description,
//! action, notes and other free-text fields are ignored and never stored.

use chrono::{DateTime, NaiveDate, Utc};
use outpost_core::{Advisory, AdvisorySource};
use serde::Deserialize;

use crate::error::IntelError;
use crate::limits::{check_record_count, parse_bounded_json};
use crate::normalize::{CISA_KEV_CATALOG_URL, is_valid_cve_id};

pub const KEV_ATTRIBUTION: &str = "CISA KEV";

#[derive(Deserialize)]
struct KevFeedRaw {
    vulnerabilities: Vec<KevVulnRaw>,
}

#[derive(Deserialize)]
struct KevVulnRaw {
    #[serde(rename = "cveID")]
    cve_id: String,
    // Required for valid KEV shape; contents are deliberately not stored.
    #[serde(rename = "vendorProject")]
    vendor_project: String,
    product: String,
    #[serde(rename = "dateAdded")]
    date_added: String,
}

/// Parses a CISA KEV JSON feed into one CVE advisory per record. Any malformed
/// record fails the whole feed closed; no partial malformed feed is accepted.
pub fn parse_cisa_kev(
    bytes: &[u8],
    fetched_at: DateTime<Utc>,
) -> Result<Vec<Advisory>, IntelError> {
    let feed: KevFeedRaw = parse_bounded_json(bytes)?;
    check_record_count(feed.vulnerabilities.len())?;

    let mut advisories = Vec::with_capacity(feed.vulnerabilities.len());
    for vuln in &feed.vulnerabilities {
        if !is_valid_cve_id(&vuln.cve_id) {
            return Err(IntelError::InvalidField {
                field: "cveID",
                reason: "must match CVE-<year>-<sequence>",
            });
        }
        // `vendorProject`/`product` are required by serde to be strings (shape
        // check), but their content is deliberately ignored and never stored.
        let _ = (&vuln.vendor_project, &vuln.product);
        let published = parse_kev_date(&vuln.date_added)?;

        advisories.push(Advisory {
            source: AdvisorySource::CisaKev,
            source_id: vuln.cve_id.clone(),
            aliases: vec![vuln.cve_id.clone()],
            ecosystem: "cve".to_string(),
            canonical_name: vuln.cve_id.to_ascii_lowercase(),
            version_range: None,
            severity: None,
            published: Some(published),
            modified: None,
            withdrawn: None,
            ref_url: Some(CISA_KEV_CATALOG_URL.to_string()),
            attribution: Some(KEV_ATTRIBUTION.to_string()),
            fetched_at,
            ranges: Vec::new(),
            affected_versions: Vec::new(),
        });
    }
    Ok(advisories)
}

fn parse_kev_date(raw: &str) -> Result<DateTime<Utc>, IntelError> {
    let bytes = raw.as_bytes();
    let shaped = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..].iter().all(u8::is_ascii_digit);
    if !shaped {
        return Err(IntelError::InvalidField {
            field: "dateAdded",
            reason: "must be YYYY-MM-DD",
        });
    }
    let date =
        NaiveDate::parse_from_str(raw, "%Y-%m-%d").map_err(|_| IntelError::InvalidField {
            field: "dateAdded",
            reason: "invalid calendar date",
        })?;
    let midnight = date.and_hms_opt(0, 0, 0).ok_or(IntelError::InvalidField {
        field: "dateAdded",
        reason: "invalid calendar date",
    })?;
    Ok(DateTime::<Utc>::from_naive_utc_and_offset(midnight, Utc))
}
