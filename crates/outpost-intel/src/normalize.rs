//! Canonicalization, allowlists and bounded field validation.
//!
//! Normalization is source/ecosystem aware and never guesses unsupported
//! ecosystems. Package identity and version semantics follow
//! DETECTION_ENGINE_SPEC.md (PEP 503 for PyPI, lowercase npm, trimmed exact
//! crates.io/Homebrew). Feed text is data only: nothing here interprets HTML,
//! links or instructions.

use chrono::{DateTime, Utc};
use outpost_core::AdvisorySource;

use crate::error::IntelError;
use crate::limits::{
    MAX_ALIASES, MAX_ID_BYTES, MAX_NAME_BYTES, MAX_URL_BYTES, MAX_VERSION_BYTES,
    MAX_VERSION_RANGE_BYTES, check_collection_len,
};

/// Fixed origin used for OSV live queries (querybatch POST).
pub const OSV_QUERYBATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
/// Fixed GitHub Advisory REST endpoint. No query/pagination parameters are
/// accepted from callers.
pub const GITHUB_ADVISORY_URL: &str = "https://api.github.com/advisories?per_page=100";
/// Fixed CISA KEV JSON feed endpoint.
pub const CISA_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
/// Canonical public reference for CISA KEV records.
pub const CISA_KEV_CATALOG_URL: &str =
    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";

/// Fixed source endpoint used by live fetchers. `None` for sources without a
/// bounded live endpoint in this crate (NVD is optional enrichment, curated
/// mappings are shipped locally).
pub fn source_url(source: AdvisorySource) -> Option<&'static str> {
    match source {
        AdvisorySource::Osv => Some(OSV_QUERYBATCH_URL),
        AdvisorySource::GitHubAdvisory => Some(GITHUB_ADVISORY_URL),
        AdvisorySource::CisaKev => Some(CISA_KEV_URL),
        AdvisorySource::Nvd | AdvisorySource::Curated => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SupportedEcosystem {
    PyPI,
    Npm,
    CratesIo,
    Homebrew,
    Go,
    Maven,
    RubyGems,
    NuGet,
    Composer,
    Pub,
    Swift,
    Actions,
    Erlang,
}

impl SupportedEcosystem {
    pub(crate) fn canonical(self) -> &'static str {
        match self {
            SupportedEcosystem::PyPI => "pypi",
            SupportedEcosystem::Npm => "npm",
            SupportedEcosystem::CratesIo => "crates.io",
            SupportedEcosystem::Homebrew => "homebrew",
            SupportedEcosystem::Go => "go",
            SupportedEcosystem::Maven => "maven",
            SupportedEcosystem::RubyGems => "rubygems",
            SupportedEcosystem::NuGet => "nuget",
            SupportedEcosystem::Composer => "composer",
            SupportedEcosystem::Pub => "pub",
            SupportedEcosystem::Swift => "swift",
            SupportedEcosystem::Actions => "actions",
            SupportedEcosystem::Erlang => "erlang",
        }
    }

    /// Ecosystem spelling expected by OSV query objects.
    pub(crate) fn osv_name(self) -> Option<&'static str> {
        match self {
            SupportedEcosystem::PyPI => Some("PyPI"),
            SupportedEcosystem::Npm => Some("npm"),
            SupportedEcosystem::CratesIo => Some("crates.io"),
            SupportedEcosystem::Homebrew => Some("Homebrew"),
            _ => None,
        }
    }
}

/// OSV ecosystem allowlist. Only ecosystems Outpost can canonicalize are
/// accepted; anything else fails closed rather than guessing.
pub(crate) fn normalize_osv_ecosystem(raw: &str) -> Result<SupportedEcosystem, IntelError> {
    let s = bounded_trimmed(raw, "ecosystem", MAX_NAME_BYTES)?;
    if s.eq_ignore_ascii_case("pypi") {
        Ok(SupportedEcosystem::PyPI)
    } else if s.eq_ignore_ascii_case("npm") {
        Ok(SupportedEcosystem::Npm)
    } else if s.eq_ignore_ascii_case("crates.io") {
        Ok(SupportedEcosystem::CratesIo)
    } else if s.eq_ignore_ascii_case("homebrew") {
        Ok(SupportedEcosystem::Homebrew)
    } else {
        Err(IntelError::InvalidField {
            field: "ecosystem",
            reason: "unsupported ecosystem",
        })
    }
}

/// GitHub Advisory ecosystem mapping, bounded to known package ecosystems and
/// normalized to lowercase canonical strings. `other` and unknown values are
/// rejected rather than guessed.
pub(crate) fn normalize_github_ecosystem(raw: &str) -> Result<SupportedEcosystem, IntelError> {
    let s = bounded_trimmed(raw, "ecosystem", MAX_NAME_BYTES)?;
    let lower = s.to_ascii_lowercase();
    match lower.as_str() {
        "npm" => Ok(SupportedEcosystem::Npm),
        "pip" | "pypi" => Ok(SupportedEcosystem::PyPI),
        "crates.io" | "cargo" | "rust" => Ok(SupportedEcosystem::CratesIo),
        "homebrew" => Ok(SupportedEcosystem::Homebrew),
        "go" => Ok(SupportedEcosystem::Go),
        "maven" => Ok(SupportedEcosystem::Maven),
        "rubygems" => Ok(SupportedEcosystem::RubyGems),
        "nuget" => Ok(SupportedEcosystem::NuGet),
        "composer" => Ok(SupportedEcosystem::Composer),
        "pub" => Ok(SupportedEcosystem::Pub),
        "swift" => Ok(SupportedEcosystem::Swift),
        "actions" => Ok(SupportedEcosystem::Actions),
        "erlang" => Ok(SupportedEcosystem::Erlang),
        _ => Err(IntelError::InvalidField {
            field: "ecosystem",
            reason: "unsupported ecosystem",
        }),
    }
}

/// Ecosystem input accepted by OSV package queries: the four supported
/// ecosystems, with common aliases normalized first.
pub(crate) fn normalize_query_ecosystem(raw: &str) -> Result<SupportedEcosystem, IntelError> {
    let ecosystem = normalize_github_ecosystem(raw)?;
    if ecosystem.osv_name().is_some() {
        Ok(ecosystem)
    } else {
        Err(IntelError::InvalidField {
            field: "ecosystem",
            reason: "ecosystem is not supported for OSV package queries",
        })
    }
}

/// Canonicalizes a package name for an already validated ecosystem.
pub(crate) fn canonical_package_name(
    ecosystem: SupportedEcosystem,
    raw: &str,
) -> Result<String, IntelError> {
    let s = bounded_trimmed(raw, "package_name", MAX_NAME_BYTES)?;
    match ecosystem {
        SupportedEcosystem::PyPI => canonical_pypi_name(s),
        SupportedEcosystem::Npm => canonical_npm_name(s),
        SupportedEcosystem::CratesIo => {
            if !valid_simple_name(s, |b| b == b'-' || b == b'_') {
                return Err(invalid_package_name());
            }
            Ok(s.to_string())
        }
        SupportedEcosystem::Homebrew => {
            if !valid_simple_name(s, |b| matches!(b, b'@' | b'+' | b'.' | b'-' | b'_')) {
                return Err(invalid_package_name());
            }
            Ok(s.to_string())
        }
        _ => {
            // Unknown per-ecosystem normalization rules are not guessed: keep
            // the trimmed, case-sensitive name only if it uses a bounded safe
            // identifier charset (Go/Maven/Composer paths and coordinates).
            if !valid_simple_name(s, |b| {
                matches!(b, b'.' | b'_' | b'~' | b'@' | b'/' | b'+' | b':' | b'-')
            }) {
                return Err(invalid_package_name());
            }
            Ok(s.to_string())
        }
    }
}

fn invalid_package_name() -> IntelError {
    IntelError::InvalidField {
        field: "package_name",
        reason: "invalid package name for ecosystem",
    }
}

/// PEP 503: runs of `-`, `_`, `.` collapse to `-`, ASCII lowercase.
fn canonical_pypi_name(s: &str) -> Result<String, IntelError> {
    let mut normalized = String::with_capacity(s.len());
    let mut pending_separator = false;
    let mut saw_alphanumeric = false;
    for ch in s.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if saw_alphanumeric {
                pending_separator = true;
            }
            continue;
        }
        if ch.is_ascii_alphanumeric() {
            if pending_separator {
                normalized.push('-');
                pending_separator = false;
            }
            normalized.push(ch.to_ascii_lowercase());
            saw_alphanumeric = true;
        } else {
            return Err(invalid_package_name());
        }
    }
    if !saw_alphanumeric || normalized.is_empty() {
        return Err(invalid_package_name());
    }
    Ok(normalized)
}

/// npm names are trimmed and ASCII lowercased; scoped names keep one `/`.
fn canonical_npm_name(s: &str) -> Result<String, IntelError> {
    let lower = s.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix('@') {
        let mut parts = rest.split('/');
        let scope = parts.next().unwrap_or("");
        let name = parts.next().unwrap_or("");
        if parts.next().is_some() || !valid_npm_segment(scope) || !valid_npm_segment(name) {
            return Err(invalid_package_name());
        }
    } else if lower.contains('/') || !valid_npm_segment(&lower) {
        return Err(invalid_package_name());
    }
    Ok(lower)
}

fn valid_npm_segment(part: &str) -> bool {
    !part.is_empty()
        && part != "."
        && part != ".."
        && part.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_' | b'~')
        })
}

fn valid_simple_name(s: &str, extra: impl Fn(u8) -> bool) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || extra(b))
}

/// Trims surrounding whitespace and rejects control characters and empty or
/// oversized values. Only the trimmed slice is ever stored.
pub(crate) fn bounded_trimmed<'a>(
    raw: &'a str,
    field: &'static str,
    max_bytes: usize,
) -> Result<&'a str, IntelError> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) || raw.chars().any(char::is_control) {
        return Err(IntelError::InvalidField {
            field,
            reason: "contains control characters",
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IntelError::InvalidField {
            field,
            reason: "must not be empty",
        });
    }
    if trimmed.len() > max_bytes {
        return Err(IntelError::InvalidField {
            field,
            reason: "exceeds maximum length",
        });
    }
    Ok(trimmed)
}

pub(crate) fn is_safe_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_ID_BYTES
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Identifiers (OSV IDs, GHSA IDs, aliases) are stored verbatim only when they
/// use the bounded safe charset `[A-Za-z0-9._-]`.
pub(crate) fn validate_id(raw: &str, field: &'static str) -> Result<String, IntelError> {
    if !is_safe_id(raw) {
        return Err(IntelError::InvalidField {
            field,
            reason: "must be a bounded identifier using [A-Za-z0-9._-]",
        });
    }
    Ok(raw.to_string())
}

/// Appends an alias if unseen, enforcing the per-advisory alias bound.
pub(crate) fn push_unique_alias(
    aliases: &mut Vec<String>,
    alias: String,
) -> Result<(), IntelError> {
    if aliases.iter().any(|existing| existing == &alias) {
        return Ok(());
    }
    check_collection_len("aliases", aliases.len() + 1, MAX_ALIASES)?;
    aliases.push(alias);
    Ok(())
}

/// Validates, canonicalizes and caps an alias list, preserving order.
pub(crate) fn normalize_aliases(raw: &[String]) -> Result<Vec<String>, IntelError> {
    check_collection_len("aliases", raw.len(), MAX_ALIASES)?;
    let mut aliases = Vec::with_capacity(raw.len());
    for alias in raw {
        let alias = validate_id(alias, "alias")?;
        push_unique_alias(&mut aliases, alias)?;
    }
    Ok(aliases)
}

/// Bounded version/event value. Allows ecosystem version punctuation only.
pub(crate) fn validate_version(raw: &str, field: &'static str) -> Result<String, IntelError> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) || raw.chars().any(char::is_control) {
        return Err(IntelError::InvalidField {
            field,
            reason: "contains control characters",
        });
    }
    let s = raw.trim();
    if s.is_empty() {
        return Err(IntelError::InvalidField {
            field,
            reason: "must not be empty",
        });
    }
    if s.len() > MAX_VERSION_BYTES {
        return Err(IntelError::InvalidField {
            field,
            reason: "exceeds maximum length",
        });
    }
    if !s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'.' | b'-' | b'_' | b'+' | b'~' | b':' | b'!' | b'*')
    }) {
        return Err(IntelError::InvalidField {
            field,
            reason: "contains characters outside the version allowlist",
        });
    }
    Ok(s.to_string())
}

/// GitHub comparator ranges: comma-separated clauses, each an optional
/// comparator (`<=`, `>=`, `==`, `<`, `>`, `=`) followed by a version token
/// starting with a digit or `*`. Only comparator/version syntax survives.
pub(crate) fn validate_version_range(raw: &str) -> Result<String, IntelError> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) || raw.chars().any(char::is_control) {
        return Err(IntelError::InvalidField {
            field: "version_range",
            reason: "contains control characters",
        });
    }
    let s = raw.trim();
    if s.is_empty() {
        return Err(IntelError::InvalidField {
            field: "version_range",
            reason: "must not be empty",
        });
    }
    if s.len() > MAX_VERSION_RANGE_BYTES {
        return Err(IntelError::InvalidField {
            field: "version_range",
            reason: "exceeds maximum length",
        });
    }
    let clauses: Vec<&str> = s.split(',').collect();
    if clauses.len() > 16 {
        return Err(IntelError::InvalidField {
            field: "version_range",
            reason: "too many comparator clauses",
        });
    }
    for clause in clauses {
        let clause = clause.trim();
        if clause.is_empty() {
            return Err(IntelError::InvalidField {
                field: "version_range",
                reason: "empty comparator clause",
            });
        }
        let rest = clause
            .strip_prefix("<=")
            .or_else(|| clause.strip_prefix(">="))
            .or_else(|| clause.strip_prefix("=="))
            .or_else(|| clause.strip_prefix('<'))
            .or_else(|| clause.strip_prefix('>'))
            .or_else(|| clause.strip_prefix('='))
            .unwrap_or(clause);
        let token = rest.trim_start_matches(' ');
        if token.is_empty() || token.len() > MAX_VERSION_BYTES {
            return Err(IntelError::InvalidField {
                field: "version_range",
                reason: "invalid comparator version",
            });
        }
        if !token.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'-' | b'_' | b'+' | b'~' | b':' | b'!' | b'*')
        }) {
            return Err(IntelError::InvalidField {
                field: "version_range",
                reason: "contains comparator characters outside the allowlist",
            });
        }
        let first = token.as_bytes().first().copied().unwrap_or(0);
        if !(first.is_ascii_digit() || first == b'*') {
            return Err(IntelError::InvalidField {
                field: "version_range",
                reason: "comparator version must start with a digit or *",
            });
        }
    }
    Ok(s.to_string())
}

/// Strict RFC3339 timestamp normalization to UTC. Rejects oversized values.
pub(crate) fn parse_rfc3339(raw: &str, field: &'static str) -> Result<DateTime<Utc>, IntelError> {
    if raw.is_empty() || raw.len() > 64 || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(IntelError::InvalidField {
            field,
            reason: "invalid RFC3339 timestamp",
        });
    }
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| IntelError::InvalidField {
            field,
            reason: "invalid RFC3339 timestamp",
        })
}

/// Only recognized severity labels survive; CVSS vectors/numbers are ignored.
pub(crate) fn normalize_osv_severity(raw: &str) -> Option<String> {
    let label = raw.trim();
    if label.is_empty() || label.len() > 32 {
        return None;
    }
    match label.to_ascii_uppercase().as_str() {
        "LOW" => Some("low".to_string()),
        "MODERATE" => Some("moderate".to_string()),
        "MEDIUM" => Some("medium".to_string()),
        "HIGH" => Some("high".to_string()),
        "CRITICAL" => Some("critical".to_string()),
        _ => None,
    }
}

/// GitHub Advisory severity labels (LOW/MODERATE/HIGH/CRITICAL).
pub(crate) fn normalize_github_severity(raw: &str) -> Option<String> {
    let label = raw.trim();
    if label.is_empty() || label.len() > 32 {
        return None;
    }
    match label.to_ascii_uppercase().as_str() {
        "LOW" => Some("low".to_string()),
        "MODERATE" => Some("moderate".to_string()),
        "HIGH" => Some("high".to_string()),
        "CRITICAL" => Some("critical".to_string()),
        _ => None,
    }
}

/// Synthesizes an OSV reference only from a safe source ID. Callers validate
/// IDs before this point; this remains defensive for any future caller.
pub(crate) fn osv_ref_url(id: &str) -> Option<String> {
    if !is_safe_id(id) {
        return None;
    }
    let candidate = format!("https://osv.dev/vulnerability/{id}");
    validate_allowlisted_url(&candidate)
}

/// Validates a feed-supplied reference URL against the fixed HTTPS host
/// allowlist. Any malformed, non-HTTPS, userinfo, port, control-character or
/// off-allowlist URL returns `None` and is never stored.
pub(crate) fn validate_allowlisted_url(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_URL_BYTES {
        return None;
    }
    if raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return None;
    }
    if raw.bytes().any(|b| {
        matches!(
            b,
            b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
        )
    }) {
        return None;
    }
    if !valid_percent_encoding(raw) {
        return None;
    }
    let rest = raw.strip_prefix("https://")?;
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains(':')
        || authority.contains('[')
        || authority.contains(']')
    {
        return None;
    }
    let after = &rest[auth_end..];
    if !after.starts_with('/') {
        return None;
    }
    // Reject path traversal / encoded separators even on allowlisted hosts.
    let lower_after = after.to_ascii_lowercase();
    if lower_after.contains("..")
        || lower_after.contains("%2e")
        || lower_after.contains("%2f")
        || lower_after.contains("%5c")
    {
        return None;
    }
    match authority {
        "github.com" => {
            let advisories_path = after == "/advisories"
                || after.starts_with("/advisories/")
                || after.starts_with("/advisories?")
                || after.starts_with("/advisories#");
            if advisories_path {
                Some(raw.to_string())
            } else {
                None
            }
        }
        "osv.dev" | "nvd.nist.gov" | "www.cisa.gov" => Some(raw.to_string()),
        _ => None,
    }
}

fn valid_percent_encoding(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    true
}

/// Bounded pagination token charset for OSV querybatch responses.
pub(crate) fn validate_token(
    raw: &str,
    field: &'static str,
    max_bytes: usize,
) -> Result<String, IntelError> {
    if raw.is_empty()
        || raw.len() > max_bytes
        || !raw.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
        })
    {
        return Err(IntelError::InvalidField {
            field,
            reason: "must be a bounded safe token",
        });
    }
    Ok(raw.to_string())
}

/// CVE identifier format used by CISA KEV (`CVE-\d{4}-\d{4,}`).
pub(crate) fn is_valid_cve_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 4 + 4 + 1 + 4 || bytes.len() > 32 {
        return false;
    }
    if &bytes[..4] != b"CVE-" {
        return false;
    }
    let rest = &bytes[4..];
    let Some(separator) = rest.iter().position(|&b| b == b'-') else {
        return false;
    };
    let year = &rest[..separator];
    let sequence = &rest[separator + 1..];
    year.len() == 4
        && year.iter().all(u8::is_ascii_digit)
        && sequence.len() >= 4
        && sequence.iter().all(u8::is_ascii_digit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crypto(name: &str) -> Result<String, IntelError> {
        canonical_package_name(SupportedEcosystem::CratesIo, name)
    }

    #[test]
    fn pypi_pep503_collapses_separators_and_lowercases() {
        assert_eq!(
            canonical_package_name(SupportedEcosystem::PyPI, "  My.Package__Name--X  ").unwrap(),
            "my-package-name-x"
        );
        assert_eq!(
            canonical_package_name(SupportedEcosystem::PyPI, "zope.interface").unwrap(),
            "zope-interface"
        );
        assert!(canonical_package_name(SupportedEcosystem::PyPI, "bad/name").is_err());
        assert!(canonical_package_name(SupportedEcosystem::PyPI, "___").is_err());
    }

    #[test]
    fn npm_names_are_trimmed_lowercased_and_scoped_names_preserved() {
        assert_eq!(
            canonical_package_name(SupportedEcosystem::Npm, "  Lodash ").unwrap(),
            "lodash"
        );
        assert_eq!(
            canonical_package_name(SupportedEcosystem::Npm, " @Scope/Pkg ").unwrap(),
            "@scope/pkg"
        );
        assert!(canonical_package_name(SupportedEcosystem::Npm, "@scope").is_err());
        assert!(canonical_package_name(SupportedEcosystem::Npm, "a/b").is_err());
        assert!(canonical_package_name(SupportedEcosystem::Npm, "bad name").is_err());
    }

    #[test]
    fn crates_and_homebrew_are_trimmed_exact() {
        assert_eq!(crypto("  serde_json  ").unwrap(), "serde_json");
        assert_eq!(crypto("Serde").unwrap(), "Serde");
        assert_eq!(
            canonical_package_name(SupportedEcosystem::Homebrew, " python@3.12 ").unwrap(),
            "python@3.12"
        );
        assert_eq!(
            canonical_package_name(SupportedEcosystem::Homebrew, "libc++").unwrap(),
            "libc++"
        );
        assert!(crypto("bad name").is_err());
    }

    #[test]
    fn ecosystems_are_restricted_and_lowercase_mapped() {
        assert_eq!(normalize_osv_ecosystem("PyPI").unwrap().canonical(), "pypi");
        assert_eq!(
            normalize_osv_ecosystem("Homebrew").unwrap().canonical(),
            "homebrew"
        );
        assert!(normalize_osv_ecosystem("Maven").is_err());
        assert_eq!(
            normalize_github_ecosystem("pip").unwrap().canonical(),
            "pypi"
        );
        assert_eq!(normalize_github_ecosystem("Go").unwrap().canonical(), "go");
        assert!(normalize_github_ecosystem("other").is_err());
        assert!(normalize_github_ecosystem("made-up").is_err());
    }

    #[test]
    fn severity_only_accepts_recognized_labels() {
        assert_eq!(normalize_osv_severity("MEDIUM"), Some("medium".to_string()));
        assert_eq!(
            normalize_osv_severity("CRITICAL"),
            Some("critical".to_string())
        );
        assert_eq!(normalize_osv_severity("CVSS:3.1/AV:N/AC:L"), None);
        assert_eq!(normalize_osv_severity("<b>HIGH</b>"), None);
        assert_eq!(
            normalize_github_severity("MODERATE"),
            Some("moderate".to_string())
        );
        assert_eq!(normalize_github_severity("MEDIUM"), None);
        assert_eq!(normalize_github_severity("unknown"), None);
    }

    #[test]
    fn comparator_ranges_accept_only_syntax() {
        assert_eq!(
            validate_version_range(" >= 1.2.3, < 2.0.0 ").unwrap(),
            ">= 1.2.3, < 2.0.0"
        );
        assert_eq!(validate_version_range("= 1.0.0").unwrap(), "= 1.0.0");
        assert_eq!(validate_version_range("*").unwrap(), "*");
        assert!(validate_version_range("<script>alert(1)</script>").is_err());
        assert!(validate_version_range("<script").is_err());
        assert!(validate_version_range(">= 1.0; rm -rf /").is_err());
        assert!(validate_version_range("").is_err());
        assert!(validate_version_range(&"1".repeat(257)).is_err());
    }

    #[test]
    fn url_allowlist_rejects_malicious_and_accepts_trusted() {
        assert_eq!(
            validate_allowlisted_url("https://github.com/advisories/GHSA-0000-0000-0000"),
            Some("https://github.com/advisories/GHSA-0000-0000-0000".to_string())
        );
        assert_eq!(
            validate_allowlisted_url("https://osv.dev/vulnerability/OSV-TEST-0001"),
            Some("https://osv.dev/vulnerability/OSV-TEST-0001".to_string())
        );
        assert!(
            validate_allowlisted_url("https://nvd.nist.gov/vuln/detail/CVE-2099-00001").is_some()
        );
        assert!(
            validate_allowlisted_url(
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
            )
            .is_some()
        );

        for bad in [
            "http://github.com/advisories/GHSA-0000-0000-0000",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,<script>alert(1)</script>",
            "https://user@github.com/advisories/GHSA-0000-0000-0000",
            "https://github.com@evil.example/advisories/x",
            "https://github.com:443/advisories/x",
            "https://github.com.evil.example/advisories/x",
            "https://evil.example/https://github.com/advisories/x",
            "https://github.com/other/path",
            "https://github.com/advisories/../../evil",
            "https://github.com/advisories/GHSA-1\nSet-Cookie: x",
            "https://osv.dev/%zz",
            " https://osv.dev/vulnerability/x",
        ] {
            assert_eq!(validate_allowlisted_url(bad), None, "accepted {bad}");
        }
    }

    #[test]
    fn cve_format_is_strict() {
        assert!(is_valid_cve_id("CVE-2099-00001"));
        assert!(is_valid_cve_id("CVE-2024-1234"));
        assert!(!is_valid_cve_id("CVE-2099-001"));
        assert!(!is_valid_cve_id("cve-2099-00001"));
        assert!(!is_valid_cve_id("CVE-2099-00001-extra"));
        assert!(!is_valid_cve_id("GHSA-0000-0000-0000"));
        assert!(!is_valid_cve_id(""));
    }

    #[test]
    fn source_url_is_fixed_allowlist_only() {
        assert_eq!(
            source_url(AdvisorySource::GitHubAdvisory),
            Some(GITHUB_ADVISORY_URL)
        );
        assert_eq!(source_url(AdvisorySource::CisaKev), Some(CISA_KEV_URL));
        assert_eq!(source_url(AdvisorySource::Osv), Some(OSV_QUERYBATCH_URL));
        assert_eq!(source_url(AdvisorySource::Nvd), None);
        assert_eq!(source_url(AdvisorySource::Curated), None);
    }
}
