//! Strict bounds applied before and around feed parsing.
//!
//! Feed content is untrusted (SECURITY_AND_PRIVACY.md). Oversized, deeply
//! nested, malformed or bloated input is rejected with typed errors. The
//! pre-parse scanner avoids recursion entirely so deep payloads cannot exhaust
//! the stack.

use serde::de::DeserializeOwned;

use crate::error::IntelError;

/// Maximum feed payload accepted from any provider or fixture (5 MiB).
pub const MAX_INPUT_BYTES: usize = 5 * 1024 * 1024;
/// Maximum top-level records per feed.
pub const MAX_RECORDS: usize = 5000;
/// Maximum JSON container nesting depth.
pub const MAX_JSON_DEPTH: usize = 32;
/// Maximum bytes for identifiers and source IDs.
pub const MAX_ID_BYTES: usize = 256;
/// Maximum bytes for package and ecosystem names.
pub const MAX_NAME_BYTES: usize = 256;
/// Maximum bytes for version strings.
pub const MAX_VERSION_BYTES: usize = 256;
/// Maximum bytes for comparator version ranges.
pub const MAX_VERSION_RANGE_BYTES: usize = 256;
/// Maximum bytes for reference URLs.
pub const MAX_URL_BYTES: usize = 512;
/// Maximum aliases retained per advisory.
pub const MAX_ALIASES: usize = 64;
/// Maximum identifiers accepted per GitHub advisory object.
pub const MAX_IDENTIFIERS: usize = 64;
/// Maximum references accepted per GitHub advisory object.
pub const MAX_REFERENCES: usize = 64;
/// Maximum ranges accepted per affected package.
pub const MAX_RANGES: usize = 32;
/// Maximum events accepted per OSV range.
pub const MAX_RANGE_EVENTS: usize = 256;
/// Maximum exact versions accepted per affected package.
pub const MAX_VERSIONS: usize = 2048;
/// Maximum affected packages accepted per vulnerability record.
pub const MAX_AFFECTED_PER_VULN: usize = 256;
/// Maximum vulnerability entries accepted per GitHub advisory object.
pub const MAX_VULNERABILITIES_PER_ADVISORY: usize = 256;
/// Maximum package queries accepted in one OSV querybatch request.
pub const MAX_PACKAGE_QUERIES: usize = 1000;
/// Maximum vulnerability references accepted per querybatch result.
pub const MAX_QUERYBATCH_VULNS_PER_QUERY: usize = 1000;

/// Rejects payloads larger than [`MAX_INPUT_BYTES`] before any parsing.
pub(crate) fn check_input_len(bytes: &[u8]) -> Result<(), IntelError> {
    if bytes.len() > MAX_INPUT_BYTES {
        Err(IntelError::InputTooLarge {
            actual: bytes.len(),
            limit: MAX_INPUT_BYTES,
        })
    } else {
        Ok(())
    }
}

/// Iterative structural depth check for JSON containers outside strings.
///
/// This is intentionally conservative: malformed input may be reported as
/// too deep, but valid overly-deep JSON is always caught before `serde_json`
/// sees it. Invalid JSON that slips through is rejected by the parser.
pub(crate) fn check_json_depth(bytes: &[u8]) -> Result<(), IntelError> {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;

    for &byte in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_JSON_DEPTH {
                    return Err(IntelError::DepthExceeded {
                        limit: MAX_JSON_DEPTH,
                    });
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

/// Checks input bounds, JSON depth, then deserializes into a typed DTO.
///
/// Serde error text can echo untrusted values, so only the error category and
/// line/column (or a static reason) are returned.
pub(crate) fn parse_bounded_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, IntelError> {
    check_input_len(bytes)?;
    check_json_depth(bytes)?;
    // Validate JSON syntax independently first: a top-level type mismatch can
    // otherwise hide syntax errors behind a serde "invalid type: map" message.
    if let Err(error) = serde_json::from_slice::<serde::de::IgnoredAny>(bytes) {
        return Err(IntelError::MalformedJson {
            line: error.line(),
            column: error.column(),
        });
    }
    serde_json::from_slice::<T>(bytes).map_err(|error| match error.classify() {
        serde_json::error::Category::Data => IntelError::InvalidShape {
            field: "<root>",
            reason: "JSON does not match the expected schema",
        },
        _ => IntelError::MalformedJson {
            line: error.line(),
            column: error.column(),
        },
    })
}

pub(crate) fn check_record_count(actual: usize) -> Result<(), IntelError> {
    if actual > MAX_RECORDS {
        Err(IntelError::TooManyRecords {
            actual,
            limit: MAX_RECORDS,
        })
    } else {
        Ok(())
    }
}

pub(crate) fn check_collection_len(
    field: &'static str,
    actual: usize,
    limit: usize,
) -> Result<(), IntelError> {
    if actual > limit {
        Err(IntelError::LimitExceeded { field, limit })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn depth_scanner_ignores_brackets_inside_strings_and_escapes() {
        let json = br#"{"a":"[[[{{{ deep text \"] still string","b":[1,2]}"#;
        assert!(check_json_depth(json).is_ok());
    }

    #[test]
    fn depth_scanner_rejects_deep_nesting_without_recursion() {
        let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        assert_eq!(
            check_json_depth(deep.as_bytes()),
            Err(IntelError::DepthExceeded {
                limit: MAX_JSON_DEPTH
            })
        );
    }

    #[test]
    fn depth_scanner_accepts_depth_at_limit() {
        let ok = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        assert!(check_json_depth(ok.as_bytes()).is_ok());
        let too_deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        assert_eq!(
            check_json_depth(too_deep.as_bytes()),
            Err(IntelError::DepthExceeded {
                limit: MAX_JSON_DEPTH
            })
        );
    }

    #[test]
    fn oversized_input_is_rejected_before_json_parsing() {
        let bytes = vec![b' '; MAX_INPUT_BYTES + 1];
        assert_eq!(
            parse_bounded_json::<serde_json::Value>(&bytes),
            Err(IntelError::InputTooLarge {
                actual: MAX_INPUT_BYTES + 1,
                limit: MAX_INPUT_BYTES
            })
        );
    }

    #[test]
    fn malformed_json_is_typed() {
        let err = parse_bounded_json::<serde_json::Value>(b"{not json").unwrap_err();
        assert!(matches!(err, IntelError::MalformedJson { .. }));
    }
}
