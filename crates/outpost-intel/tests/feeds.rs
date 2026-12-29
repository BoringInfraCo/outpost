//! Synthetic fixture tests for advisory normalization and security bounds.
//! No test performs network access or reads the user's home directory.
//! All IDs/dates in fixtures use 2099 and `*-TEST-*` / `0000` placeholders.

use std::time::Duration as StdDuration;

use chrono::{DateTime, TimeZone, Utc};
use outpost_core::{Advisory, AdvisoryEvent, AdvisorySource};
use outpost_intel::*;
use serde_json::json;

const OSV_FIXTURE: &[u8] = include_bytes!("fixtures/osv_response.json");
const GITHUB_FIXTURE: &[u8] = include_bytes!("fixtures/github_advisories.json");
const KEV_FIXTURE: &[u8] = include_bytes!("fixtures/cisa_kev.json");

fn fetched_at() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2099, 4, 1, 0, 0, 0).unwrap()
}

fn find<'a>(advisories: &'a [Advisory], id: &str, name: &str) -> &'a Advisory {
    advisories
        .iter()
        .find(|advisory| advisory.source_id == id && advisory.canonical_name == name)
        .unwrap_or_else(|| panic!("missing advisory {id} / {name}"))
}

fn event(kind: &str, value: &str) -> AdvisoryEvent {
    AdvisoryEvent {
        kind: kind.to_string(),
        value: value.to_string(),
    }
}

#[test]
fn osv_fixture_parses_normalizes_ranges_and_preserves_withdrawal() {
    let fetched = fetched_at();
    let advisories = parse_osv_response(OSV_FIXTURE, fetched).unwrap();
    assert_eq!(advisories.len(), 5);

    let pypi = find(&advisories, "OSV-TEST-0001", "demo-package-name");
    assert_eq!(pypi.source, AdvisorySource::Osv);
    assert_eq!(
        pypi.aliases,
        vec![
            "CVE-2099-00001".to_string(),
            "GHSA-0000-0000-0000".to_string()
        ]
    );
    assert_eq!(pypi.ecosystem, "pypi");
    assert_eq!(pypi.version_range, None);
    assert_eq!(pypi.severity.as_deref(), Some("high"));
    assert_eq!(
        pypi.published,
        Some(Utc.with_ymd_and_hms(2099, 1, 1, 0, 0, 0).unwrap())
    );
    // +02:00 offset is normalized to UTC.
    assert_eq!(
        pypi.modified,
        Some(Utc.with_ymd_and_hms(2099, 1, 2, 10, 0, 0).unwrap())
    );
    assert_eq!(pypi.withdrawn, None);
    assert_eq!(
        pypi.ref_url.as_deref(),
        Some("https://osv.dev/vulnerability/OSV-TEST-0001")
    );
    assert_eq!(pypi.attribution.as_deref(), Some("OSV"));
    assert_eq!(pypi.fetched_at, fetched);
    assert_eq!(
        pypi.affected_versions,
        vec!["1.0.0".to_string(), "1.1.0".to_string()]
    );
    assert_eq!(pypi.ranges.len(), 3, "unknown range type must be ignored");
    assert_eq!(pypi.ranges[0].range_type, "ECOSYSTEM");
    assert_eq!(
        pypi.ranges[0].events,
        vec![event("introduced", "0"), event("fixed", "2.0.0")]
    );
    assert_eq!(pypi.ranges[1].range_type, "SEMVER");
    assert_eq!(
        pypi.ranges[1].events,
        vec![event("introduced", "0"), event("last_affected", "1.9.9")]
    );
    assert_eq!(pypi.ranges[2].range_type, "GIT");
    assert_eq!(
        pypi.ranges[2].events,
        vec![event("introduced", "abc123"), event("limit", "def456")]
    );

    let npm = find(&advisories, "OSV-TEST-0001", "@demo/npm-pkg");
    assert_eq!(npm.ecosystem, "npm");
    assert!(npm.ranges.is_empty());
    assert_eq!(npm.affected_versions, vec!["0.1.0".to_string()]);

    let crates = find(&advisories, "OSV-TEST-0002", "DemoCrate");
    assert_eq!(crates.ecosystem, "crates.io");
    assert_eq!(crates.severity.as_deref(), Some("moderate"));
    assert_eq!(
        crates.withdrawn,
        Some(Utc.with_ymd_and_hms(2099, 1, 5, 0, 0, 0).unwrap())
    );
    assert!(crates.is_withdrawn());

    let homebrew = find(&advisories, "OSV-TEST-0002", "demo-formula");
    assert_eq!(homebrew.ecosystem, "homebrew");
    assert_eq!(homebrew.affected_versions, vec!["1.2.3".to_string()]);
    assert_eq!(
        homebrew.withdrawn,
        Some(Utc.with_ymd_and_hms(2099, 1, 5, 0, 0, 0).unwrap())
    );

    let unrecognized = find(&advisories, "OSV-TEST-0003", "demo-pkg");
    assert_eq!(
        unrecognized.severity, None,
        "unrecognized severity is not fabricated"
    );
    assert!(unrecognized.ranges.is_empty());
    assert_eq!(unrecognized.affected_versions, vec!["1.0.0".to_string()]);
}

#[test]
fn github_fixture_parses_normalizes_and_filters_references() {
    let fetched = fetched_at();
    let advisories = parse_github_advisory_response(GITHUB_FIXTURE, fetched).unwrap();
    assert_eq!(advisories.len(), 5);

    let npm = find(&advisories, "GHSA-0000-0000-0000", "demo-npm");
    assert_eq!(npm.source, AdvisorySource::GitHubAdvisory);
    assert_eq!(
        npm.aliases,
        vec![
            "GHSA-0000-0000-0000".to_string(),
            "CVE-2099-00001".to_string(),
            "PYSEC-TEST-0001".to_string()
        ]
    );
    assert_eq!(npm.ecosystem, "npm");
    assert_eq!(npm.version_range.as_deref(), Some(">= 1.0.0, < 1.2.0"));
    assert_eq!(npm.severity.as_deref(), Some("high"));
    assert_eq!(
        npm.published,
        Some(Utc.with_ymd_and_hms(2099, 1, 1, 0, 0, 0).unwrap())
    );
    assert_eq!(
        npm.modified,
        Some(Utc.with_ymd_and_hms(2099, 1, 2, 0, 0, 0).unwrap())
    );
    assert_eq!(npm.withdrawn, None);
    assert_eq!(
        npm.ref_url.as_deref(),
        Some("https://github.com/advisories/GHSA-0000-0000-0000")
    );
    assert_eq!(npm.attribution.as_deref(), Some("GitHub Advisory Database"));
    assert_eq!(npm.fetched_at, fetched);
    assert!(npm.ranges.is_empty());
    assert!(npm.affected_versions.is_empty());

    let pypi = find(&advisories, "GHSA-0000-0000-0000", "demo-python-pkg");
    assert_eq!(pypi.ecosystem, "pypi");
    assert_eq!(pypi.version_range.as_deref(), Some(">= 2.0.0, < 2.0.5"));

    let go = find(
        &advisories,
        "GHSA-0000-0000-0000",
        "example.com/demo/module",
    );
    assert_eq!(go.ecosystem, "go");
    assert_eq!(go.severity.as_deref(), Some("high"));

    let crates = find(&advisories, "GHSA-1111-1111-1111", "DemoCrate");
    assert_eq!(crates.ecosystem, "crates.io");
    assert_eq!(
        crates.aliases,
        vec![
            "GHSA-1111-1111-1111".to_string(),
            "CVE-2099-00002".to_string()
        ]
    );
    assert_eq!(crates.version_range.as_deref(), Some(">= 0.5.0, <= 0.9.1"));
    assert_eq!(crates.severity.as_deref(), Some("moderate"));
    assert_eq!(
        crates.withdrawn,
        Some(Utc.with_ymd_and_hms(2099, 2, 3, 0, 0, 0).unwrap())
    );
    // All references were rejected; the allowlisted html_url is the fallback.
    assert_eq!(
        crates.ref_url.as_deref(),
        Some("https://github.com/advisories/GHSA-1111-1111-1111")
    );

    let no_url = find(&advisories, "GHSA-2222-2222-2222", "demo-pkg");
    assert_eq!(no_url.aliases, vec!["GHSA-2222-2222-2222".to_string()]);
    assert_eq!(no_url.severity, None);
    assert_eq!(no_url.ref_url, None);
    assert_eq!(no_url.withdrawn, None);
}

#[test]
fn cisa_kev_fixture_parses_without_severity_or_versions() {
    let fetched = fetched_at();
    let advisories = parse_cisa_kev(KEV_FIXTURE, fetched).unwrap();
    assert_eq!(advisories.len(), 2);

    let first = &advisories[0];
    assert_eq!(first.source, AdvisorySource::CisaKev);
    assert_eq!(first.source_id, "CVE-2099-00001");
    assert_eq!(first.aliases, vec!["CVE-2099-00001".to_string()]);
    assert_eq!(first.ecosystem, "cve");
    assert_eq!(first.canonical_name, "cve-2099-00001");
    assert_eq!(first.version_range, None);
    assert_eq!(first.severity, None);
    assert_eq!(
        first.published,
        Some(Utc.with_ymd_and_hms(2099, 1, 2, 0, 0, 0).unwrap())
    );
    assert_eq!(first.modified, None);
    assert_eq!(first.withdrawn, None);
    assert_eq!(first.ref_url.as_deref(), Some(CISA_KEV_CATALOG_URL));
    assert_eq!(first.attribution.as_deref(), Some("CISA KEV"));
    assert_eq!(first.fetched_at, fetched);
    assert!(first.ranges.is_empty());
    assert!(first.affected_versions.is_empty());

    let second = &advisories[1];
    assert_eq!(second.source_id, "CVE-2099-00002");
    assert_eq!(second.canonical_name, "cve-2099-00002");
    assert_eq!(
        second.published,
        Some(Utc.with_ymd_and_hms(2099, 2, 28, 0, 0, 0).unwrap())
    );
}

#[test]
fn malicious_html_prompt_and_cvss_canaries_never_appear_in_outputs_or_errors() {
    let osv = parse_osv_response(OSV_FIXTURE, fetched_at()).unwrap();
    let github = parse_github_advisory_response(GITHUB_FIXTURE, fetched_at()).unwrap();
    let kev = parse_cisa_kev(KEV_FIXTURE, fetched_at()).unwrap();
    for advisories in [&osv, &github, &kev] {
        let serialized = serde_json::to_string(advisories).unwrap();
        for canary in [
            "CANARY",
            "<script",
            "IGNORE PREVIOUS",
            "javascript:",
            "evil.example",
            "CVSS",
            "CWE-79",
            "PYSEC-TEST-0001",
        ] {
            if canary == "PYSEC-TEST-0001" {
                // PYSEC-TEST-0001 is an allowlisted identifier alias in the
                // GitHub fixture, not a free-text canary.
                continue;
            }
            assert!(
                !serialized.contains(canary),
                "serialized advisories contained {canary}"
            );
        }
    }
    assert!(
        serde_json::to_string(&github)
            .unwrap()
            .contains("PYSEC-TEST-0001")
    );

    // Serde type errors must not echo the rejected value.
    let bad = br#"{"vulns":[{"id":["CANARY_ERROR_VALUE"],"affected":[]}]}"#;
    let err = parse_osv_response(bad, fetched_at()).unwrap_err();
    assert!(matches!(err, IntelError::InvalidShape { .. }));
    let text = format!("{err} {err:?}");
    assert!(!text.contains("CANARY_ERROR_VALUE"));
}

#[test]
fn empty_feeds_are_valid() {
    assert!(
        parse_osv_response(br#"{"vulns":[]}"#, fetched_at())
            .unwrap()
            .is_empty()
    );
    assert!(
        parse_github_advisory_response(b"[]", fetched_at())
            .unwrap()
            .is_empty()
    );
    assert!(
        parse_cisa_kev(br#"{"vulnerabilities":[]}"#, fetched_at())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn oversized_inputs_are_rejected_before_parsing() {
    let huge = vec![b' '; MAX_INPUT_BYTES + 1];
    let expected = IntelError::InputTooLarge {
        actual: MAX_INPUT_BYTES + 1,
        limit: MAX_INPUT_BYTES,
    };
    assert_eq!(
        parse_osv_response(&huge, fetched_at()).unwrap_err(),
        expected
    );
    assert_eq!(
        parse_github_advisory_response(&huge, fetched_at()).unwrap_err(),
        expected
    );
    assert_eq!(parse_cisa_kev(&huge, fetched_at()).unwrap_err(), expected);
}

#[test]
fn deep_and_malformed_and_unknown_shape_json_are_typed_errors() {
    let deep = format!(
        "{}1{}",
        "[".repeat(MAX_JSON_DEPTH + 8),
        "]".repeat(MAX_JSON_DEPTH + 8)
    );
    let depth_error = IntelError::DepthExceeded {
        limit: MAX_JSON_DEPTH,
    };
    assert_eq!(
        parse_osv_response(deep.as_bytes(), fetched_at()).unwrap_err(),
        depth_error
    );
    assert_eq!(
        parse_github_advisory_response(deep.as_bytes(), fetched_at()).unwrap_err(),
        depth_error
    );
    assert_eq!(
        parse_cisa_kev(deep.as_bytes(), fetched_at()).unwrap_err(),
        depth_error
    );

    for (name, parser) in [
        (
            "osv",
            parse_osv_response as fn(&[u8], DateTime<Utc>) -> Result<Vec<Advisory>, IntelError>,
        ),
        ("github", parse_github_advisory_response),
        ("kev", parse_cisa_kev),
    ] {
        let err = parser(b"{not json", fetched_at()).unwrap_err();
        assert!(
            matches!(err, IntelError::MalformedJson { .. }),
            "{name}: unexpected error {err:?}"
        );
        let err = parser(br#"{"unexpected":[}"#, fetched_at()).unwrap_err();
        assert!(
            matches!(err, IntelError::MalformedJson { .. }),
            "{name}: unexpected error {err:?}"
        );
    }

    assert!(matches!(
        parse_osv_response(b"{}", fetched_at()).unwrap_err(),
        IntelError::InvalidShape { .. }
    ));
    assert!(matches!(
        parse_osv_response(br#"{"vulns":{}}"#, fetched_at()).unwrap_err(),
        IntelError::InvalidShape { .. }
    ));
    assert!(matches!(
        parse_osv_response(
            br#"{"vulns":[{"id":"OSV-TEST-0001","affected":[{"ranges":[]}]}]}"#,
            fetched_at()
        )
        .unwrap_err(),
        IntelError::InvalidShape { .. }
    ));
    assert!(matches!(
        parse_github_advisory_response(b"{}", fetched_at()).unwrap_err(),
        IntelError::InvalidShape { .. }
    ));
    assert!(matches!(
        parse_github_advisory_response(br#"[{"ghsa_id":"GHSA-0000-0000-0000"}]"#, fetched_at())
            .unwrap_err(),
        IntelError::InvalidShape { .. }
    ));
    assert!(matches!(
        parse_cisa_kev(b"[]", fetched_at()).unwrap_err(),
        IntelError::InvalidShape { .. }
    ));
    assert!(matches!(
        parse_cisa_kev(br#"{"vulns":[]}"#, fetched_at()).unwrap_err(),
        IntelError::InvalidShape { .. }
    ));
}

#[test]
fn record_count_and_output_count_are_bounded() {
    let limit = MAX_RECORDS;
    let too_many = limit + 1;

    let osv_vulns: Vec<_> = (0..too_many)
        .map(|_| json!({"id": "OSV-TEST-0001", "affected": []}))
        .collect();
    let osv_bytes = serde_json::to_vec(&json!({"vulns": osv_vulns})).unwrap();
    assert_eq!(
        parse_osv_response(&osv_bytes, fetched_at()).unwrap_err(),
        IntelError::TooManyRecords {
            actual: too_many,
            limit
        }
    );

    let github_items: Vec<_> = (0..too_many)
        .map(|_| json!({"ghsa_id": "GHSA-0000-0000-0000", "vulnerabilities": []}))
        .collect();
    let github_bytes = serde_json::to_vec(&github_items).unwrap();
    assert_eq!(
        parse_github_advisory_response(&github_bytes, fetched_at()).unwrap_err(),
        IntelError::TooManyRecords {
            actual: too_many,
            limit
        }
    );

    let kev_items: Vec<_> = (0..too_many)
        .map(|_| {
            json!({
                "cveID": "CVE-2099-00001",
                "vendorProject": "Synthetic Vendor",
                "product": "Synthetic Product",
                "dateAdded": "2099-01-02"
            })
        })
        .collect();
    let kev_bytes = serde_json::to_vec(&json!({"vulnerabilities": kev_items})).unwrap();
    assert_eq!(
        parse_cisa_kev(&kev_bytes, fetched_at()).unwrap_err(),
        IntelError::TooManyRecords {
            actual: too_many,
            limit
        }
    );

    // One feed cannot expand into more than MAX_RECORDS advisories.
    let affected = json!({
        "package": {"ecosystem": "npm", "name": "demo-pkg"},
        "versions": ["1.0.0"]
    });
    let affected_list: Vec<_> = (0..MAX_AFFECTED_PER_VULN)
        .map(|_| affected.clone())
        .collect();
    let mut vulns = Vec::new();
    let vulns_needed = (MAX_RECORDS / MAX_AFFECTED_PER_VULN) + 2;
    for index in 0..vulns_needed {
        vulns.push(json!({
            "id": format!("OSV-TEST-{index:04}"),
            "affected": affected_list
        }));
    }
    let expanded = serde_json::to_vec(&json!({"vulns": vulns})).unwrap();
    let err = parse_osv_response(&expanded, fetched_at()).unwrap_err();
    assert!(matches!(err, IntelError::TooManyRecords { limit, .. } if limit == MAX_RECORDS));
}

#[test]
fn string_lengths_and_id_bounds_are_enforced() {
    let long_id = "A".repeat(MAX_ID_BYTES + 1);
    let bytes = serde_json::to_vec(&json!({
        "vulns": [{"id": long_id, "affected": []}]
    }))
    .unwrap();
    assert_eq!(
        parse_osv_response(&bytes, fetched_at()).unwrap_err(),
        IntelError::InvalidField {
            field: "id",
            reason: "must be a bounded identifier using [A-Za-z0-9._-]"
        }
    );

    let long_name = "a".repeat(MAX_NAME_BYTES + 1);
    let bytes = serde_json::to_vec(&json!({
        "vulns": [{
            "id": "OSV-TEST-0001",
            "affected": [{"package": {"ecosystem": "npm", "name": long_name}}]
        }]
    }))
    .unwrap();
    assert!(matches!(
        parse_osv_response(&bytes, fetched_at()).unwrap_err(),
        IntelError::InvalidField {
            field: "package_name",
            ..
        }
    ));

    let long_version = "1".repeat(MAX_VERSION_BYTES + 1);
    let bytes = serde_json::to_vec(&json!({
        "vulns": [{
            "id": "OSV-TEST-0001",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "demo-pkg"},
                "versions": [long_version]
            }]
        }]
    }))
    .unwrap();
    assert!(matches!(
        parse_osv_response(&bytes, fetched_at()).unwrap_err(),
        IntelError::InvalidField {
            field: "versions",
            ..
        }
    ));

    let bytes = serde_json::to_vec(&json!({
        "vulns": [{
            "id": "OSV-TEST-0001",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "demo-pkg"},
                "ranges": [{
                    "type": "SEMVER",
                    "events": [{"fixed": long_version}]
                }]
            }]
        }]
    }))
    .unwrap();
    assert!(matches!(
        parse_osv_response(&bytes, fetched_at()).unwrap_err(),
        IntelError::InvalidField {
            field: "range_event_value",
            ..
        }
    ));
}

fn osv_with_affected(affected: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "vulns": [{"id": "OSV-TEST-0001", "affected": [affected]}]
    }))
    .unwrap()
}

#[test]
fn osv_range_and_event_shapes_are_validated() {
    let base = json!({
        "package": {"ecosystem": "npm", "name": "demo-pkg"}
    });

    let mut unknown_range = base.clone();
    unknown_range["ranges"] = json!([{
        "type": "FUTURE_RANGE",
        "events": [{"introduced": "0"}]
    }]);
    let ok = parse_osv_response(&osv_with_affected(unknown_range), fetched_at()).unwrap();
    assert_eq!(ok.len(), 1);
    assert!(ok[0].ranges.is_empty());

    let mut lower_range = base.clone();
    lower_range["ranges"] = json!([{
        "type": "semver",
        "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]
    }]);
    let ok = parse_osv_response(&osv_with_affected(lower_range), fetched_at()).unwrap();
    assert_eq!(ok[0].ranges[0].range_type, "SEMVER");
    assert_eq!(
        ok[0].ranges[0].events,
        vec![event("introduced", "0"), event("fixed", "1.0.0")]
    );

    for (events, expected) in [
        (
            json!([{"introduced": "0", "fixed": "1.0.0"}]),
            IntelError::InvalidShape {
                field: "range_event",
                reason: "event must contain exactly one recognized kind",
            },
        ),
        (
            json!([{"mystery_kind": "1.0.0"}]),
            IntelError::InvalidShape {
                field: "range_event",
                reason: "event has no recognized kind",
            },
        ),
        (
            json!([{"fixed": "bad value"}]),
            IntelError::InvalidField {
                field: "range_event_value",
                reason: "contains characters outside the version allowlist",
            },
        ),
        (
            json!([{"fixed": "1.0.0;rm"}]),
            IntelError::InvalidField {
                field: "range_event_value",
                reason: "contains characters outside the version allowlist",
            },
        ),
    ] {
        let mut affected = base.clone();
        affected["ranges"] = json!([{"type": "SEMVER", "events": events}]);
        assert_eq!(
            parse_osv_response(&osv_with_affected(affected), fetched_at()).unwrap_err(),
            expected
        );
    }
}

#[test]
fn unsupported_ecosystems_and_invalid_github_fields_fail_closed() {
    let osv_maven = osv_with_affected(json!({
        "package": {"ecosystem": "Maven", "name": "org.example:demo"},
        "versions": ["1.0.0"]
    }));
    assert_eq!(
        parse_osv_response(&osv_maven, fetched_at()).unwrap_err(),
        IntelError::InvalidField {
            field: "ecosystem",
            reason: "unsupported ecosystem",
        }
    );

    let github_bad_ecosystem = serde_json::to_vec(&json!([{
        "ghsa_id": "GHSA-0000-0000-0000",
        "vulnerabilities": [{
            "package": {"ecosystem": "other", "name": "demo"},
            "vulnerable_version_range": ">= 1.0.0"
        }]
    }]))
    .unwrap();
    assert_eq!(
        parse_github_advisory_response(&github_bad_ecosystem, fetched_at()).unwrap_err(),
        IntelError::InvalidField {
            field: "ecosystem",
            reason: "unsupported ecosystem",
        }
    );

    let github_bad_range = serde_json::to_vec(&json!([{
        "ghsa_id": "GHSA-0000-0000-0000",
        "vulnerabilities": [{
            "package": {"ecosystem": "npm", "name": "demo"},
            "vulnerable_version_range": "<script>alert(1)</script>"
        }]
    }]))
    .unwrap();
    assert!(matches!(
        parse_github_advisory_response(&github_bad_range, fetched_at()).unwrap_err(),
        IntelError::InvalidField {
            field: "version_range",
            ..
        }
    ));

    let github_bad_cve = serde_json::to_vec(&json!([{
        "ghsa_id": "GHSA-0000-0000-0000",
        "cve_id": "CVE-2099-1",
        "vulnerabilities": []
    }]))
    .unwrap();
    assert!(matches!(
        parse_github_advisory_response(&github_bad_cve, fetched_at()).unwrap_err(),
        IntelError::InvalidField {
            field: "cve_id",
            ..
        }
    ));

    let github_bad_id = serde_json::to_vec(&json!([{
        "ghsa_id": "<script>alert(1)</script>",
        "vulnerabilities": []
    }]))
    .unwrap();
    assert!(matches!(
        parse_github_advisory_response(&github_bad_id, fetched_at()).unwrap_err(),
        IntelError::InvalidField {
            field: "ghsa_id",
            ..
        }
    ));
}

fn github_with_urls(refs: &[&str], html_url: Option<&str>) -> Vec<u8> {
    let references: Vec<_> = refs.iter().map(|url| json!({"url": url})).collect();
    serde_json::to_vec(&json!([{
        "ghsa_id": "GHSA-0000-0000-0000",
        "severity": "LOW",
        "published_at": "2099-01-01T00:00:00Z",
        "vulnerabilities": [{
            "package": {"ecosystem": "npm", "name": "demo-pkg"},
            "vulnerable_version_range": ">= 1.0.0"
        }],
        "references": references,
        "html_url": html_url,
    }]))
    .unwrap()
}

#[test]
fn malicious_reference_urls_are_rejected_and_allowlisted_https_accepted() {
    let accepted = [
        "https://github.com/advisories/GHSA-0000-0000-0000",
        "https://osv.dev/vulnerability/OSV-TEST-0001",
        "https://nvd.nist.gov/vuln/detail/CVE-2099-00001",
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    ];
    for url in accepted {
        let advisories =
            parse_github_advisory_response(&github_with_urls(&[url], None), fetched_at()).unwrap();
        assert_eq!(advisories[0].ref_url.as_deref(), Some(url));
    }

    let overlong = format!("https://osv.dev/{}", "a".repeat(MAX_URL_BYTES + 1));
    let mut malicious = vec![
        "http://github.com/advisories/GHSA-0000-0000-0000".to_string(),
        "http://osv.dev/vulnerability/OSV-TEST-0001".to_string(),
        "javascript:alert(1)".to_string(),
        "file:///etc/passwd".to_string(),
        "data:text/html,<script>alert(1)</script>".to_string(),
        "https://user@github.com/advisories/GHSA-0000-0000-0000".to_string(),
        "https://github.com@evil.example/advisories/GHSA-0000-0000-0000".to_string(),
        "https://github.com:443/advisories/GHSA-0000-0000-0000".to_string(),
        "https://evil.example/advisories/GHSA-0000-0000-0000".to_string(),
        "https://github.com.evil.example/advisories/GHSA-0000-0000-0000".to_string(),
        "https://github.com/other/path".to_string(),
        "https://github.com/advisories/../other".to_string(),
        "https://github.com/advisories/GHSA-0000-0000-0000\nSet-Cookie: x".to_string(),
        "https://osv.dev/%zz".to_string(),
        " https://osv.dev/vulnerability/OSV-TEST-0001".to_string(),
        overlong,
    ];
    // Ensure the allowlist never picks a malicious URL even when mixed with a
    // valid one: valid must win deterministically by list order.
    let valid = "https://osv.dev/vulnerability/OSV-TEST-0001";
    let with_valid = github_with_urls(
        &[
            "javascript:alert(1)",
            "https://evil.example/advisories/GHSA-0000-0000-0000",
            valid,
        ],
        None,
    );
    let advisories = parse_github_advisory_response(&with_valid, fetched_at()).unwrap();
    assert_eq!(advisories[0].ref_url.as_deref(), Some(valid));

    for bad in malicious.drain(..) {
        let bytes = github_with_urls(&[&bad], None);
        let advisories = parse_github_advisory_response(&bytes, fetched_at()).unwrap();
        assert_eq!(advisories[0].ref_url, None, "accepted malicious url {bad}");

        let fallback = github_with_urls(&["javascript:alert(1)"], Some(&bad));
        let advisories = parse_github_advisory_response(&fallback, fetched_at()).unwrap();
        assert_eq!(
            advisories[0].ref_url, None,
            "accepted malicious html_url {bad}"
        );
    }
}

#[test]
fn kev_requires_string_shape_but_ignores_vendor_and_product_content() {
    let long_vendor = format!("CANARY_VENDOR_{}", "v".repeat(MAX_NAME_BYTES + 64));
    let bytes = serde_json::to_vec(&json!({
        "vulnerabilities": [{
            "cveID": "CVE-2099-00001",
            "vendorProject": long_vendor,
            "product": "",
            "dateAdded": "2099-01-02"
        }]
    }))
    .unwrap();
    let advisories = parse_cisa_kev(&bytes, fetched_at()).unwrap();
    assert_eq!(advisories.len(), 1);
    let serialized = serde_json::to_string(&advisories).unwrap();
    assert!(!serialized.contains("CANARY"));
    assert_eq!(advisories[0].source_id, "CVE-2099-00001");

    // Non-string values are rejected as a shape error.
    let wrong_type = json!({
        "vulnerabilities": [{
            "cveID": "CVE-2099-00001",
            "vendorProject": 7,
            "product": "P",
            "dateAdded": "2099-01-02"
        }]
    });
    let bytes = serde_json::to_vec(&wrong_type).unwrap();
    assert!(matches!(
        parse_cisa_kev(&bytes, fetched_at()).unwrap_err(),
        IntelError::InvalidShape { .. }
    ));
}

#[test]
fn kev_rejects_malformed_records_and_fails_the_whole_feed() {
    let bad_records = [
        (
            json!({"cveID": "CVE-2099-001", "vendorProject": "V", "product": "P", "dateAdded": "2099-01-02"}),
            "cveID",
        ),
        (
            json!({"cveID": "cve-2099-00001", "vendorProject": "V", "product": "P", "dateAdded": "2099-01-02"}),
            "cveID",
        ),
        (
            json!({"cveID": "GHSA-0000-0000-0000", "vendorProject": "V", "product": "P", "dateAdded": "2099-01-02"}),
            "cveID",
        ),
        (
            json!({"cveID": "CVE-2099-00001", "vendorProject": "V", "product": "P", "dateAdded": "2099-2-3"}),
            "dateAdded",
        ),
        (
            json!({"cveID": "CVE-2099-00001", "vendorProject": "V", "product": "P", "dateAdded": "2099-02-30"}),
            "dateAdded",
        ),
    ];
    let valid = json!({
        "cveID": "CVE-2099-00002",
        "vendorProject": "V",
        "product": "P",
        "dateAdded": "2099-01-02"
    });
    for (record, field) in bad_records {
        let bytes =
            serde_json::to_vec(&json!({"vulnerabilities": [valid.clone(), record]})).unwrap();
        assert!(
            matches!(
                parse_cisa_kev(&bytes, fetched_at()).unwrap_err(),
                IntelError::InvalidField { field: actual, .. } if actual == field
            ),
            "expected InvalidField({field})"
        );
    }

    let missing_vendor = br#"{"vulnerabilities":[{"cveID":"CVE-2099-00001","product":"P","dateAdded":"2099-01-02"}]}"#;
    assert!(matches!(
        parse_cisa_kev(missing_vendor, fetched_at()).unwrap_err(),
        IntelError::InvalidShape { .. }
    ));
}

#[test]
fn osv_querybatch_body_is_bounded_and_canonical() {
    let packages = vec![
        PackageQuery {
            ecosystem: "PyPI".to_string(),
            name: "Demo.Package__Name".to_string(),
            version: "1.0.0".to_string(),
        },
        PackageQuery {
            ecosystem: "npm".to_string(),
            name: "  @Demo/NPM-Pkg  ".to_string(),
            version: "2.0.0".to_string(),
        },
        PackageQuery {
            ecosystem: "crates.io".to_string(),
            name: " DemoCrate ".to_string(),
            version: "0.5.0".to_string(),
        },
        PackageQuery {
            ecosystem: "homebrew".to_string(),
            name: " demo-formula ".to_string(),
            version: "1.2.3".to_string(),
        },
    ];
    let body = build_osv_querybatch_body(&packages).unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        parsed,
        json!({
            "queries": [
                {"package": {"ecosystem": "PyPI", "name": "demo-package-name"}, "version": "1.0.0"},
                {"package": {"ecosystem": "npm", "name": "@demo/npm-pkg"}, "version": "2.0.0"},
                {"package": {"ecosystem": "crates.io", "name": "DemoCrate"}, "version": "0.5.0"},
                {"package": {"ecosystem": "Homebrew", "name": "demo-formula"}, "version": "1.2.3"}
            ]
        })
    );

    assert!(matches!(
        build_osv_querybatch_body(&[]).unwrap_err(),
        IntelError::InvalidField {
            field: "packages",
            ..
        }
    ));
    let unsupported = [PackageQuery {
        ecosystem: "Maven".to_string(),
        name: "org.example:demo".to_string(),
        version: "1.0.0".to_string(),
    }];
    assert!(matches!(
        build_osv_querybatch_body(&unsupported).unwrap_err(),
        IntelError::InvalidField {
            field: "ecosystem",
            ..
        }
    ));
    let injection = [PackageQuery {
        ecosystem: "npm".to_string(),
        name: "demo\" , \"version\": \"9.9.9".to_string(),
        version: "1.0.0".to_string(),
    }];
    assert!(matches!(
        build_osv_querybatch_body(&injection).unwrap_err(),
        IntelError::InvalidField {
            field: "package_name",
            ..
        }
    ));
    let bad_version = [PackageQuery {
        ecosystem: "npm".to_string(),
        name: "demo-pkg".to_string(),
        version: "1.0.0\"}],\"x\":\"y".to_string(),
    }];
    assert!(matches!(
        build_osv_querybatch_body(&bad_version).unwrap_err(),
        IntelError::InvalidField {
            field: "version",
            ..
        }
    ));
    let many: Vec<_> = (0..=MAX_PACKAGE_QUERIES)
        .map(|_| PackageQuery {
            ecosystem: "npm".to_string(),
            name: "demo-pkg".to_string(),
            version: "1.0.0".to_string(),
        })
        .collect();
    assert_eq!(
        build_osv_querybatch_body(&many).unwrap_err(),
        IntelError::LimitExceeded {
            field: "packages",
            limit: MAX_PACKAGE_QUERIES
        }
    );
}

#[test]
fn osv_querybatch_response_surfaces_pagination_and_rejects_bad_shape() {
    let raw = br#"{
        "results": [
            {
                "vulns": [{"id": "OSV-TEST-0001", "modified": "2099-01-02T03:04:05Z", "summary": "CANARY_QB"}],
                "next_page_token": "page_2-token=="
            },
            {"vulns": []}
        ],
        "unknown": "CANARY_QB_UNKNOWN"
    }"#;
    let parsed = parse_osv_querybatch_response(raw).unwrap();
    assert_eq!(parsed.results.len(), 2);
    assert_eq!(parsed.results[0].vulns.len(), 1);
    assert_eq!(parsed.results[0].vulns[0].id, "OSV-TEST-0001");
    assert_eq!(
        parsed.results[0].vulns[0].modified,
        Some(Utc.with_ymd_and_hms(2099, 1, 2, 3, 4, 5).unwrap())
    );
    assert_eq!(
        parsed.results[0].next_page_token.as_deref(),
        Some("page_2-token==")
    );
    assert!(parsed.results[1].next_page_token.is_none());
    assert!(!serde_json::to_string(&parsed).unwrap().contains("CANARY"));

    assert!(matches!(
        parse_osv_querybatch_response(br#"{"results":[{"vulns":[{"id":"bad id"}]}]}"#).unwrap_err(),
        IntelError::InvalidField { field: "id", .. }
    ));
    assert!(matches!(
        parse_osv_querybatch_response(
            br#"{"results":[{"vulns":[],"next_page_token":"bad token!"}]}"#
        )
        .unwrap_err(),
        IntelError::InvalidField {
            field: "next_page_token",
            ..
        }
    ));
    assert!(matches!(
        parse_osv_querybatch_response(br#"{"results":{}}"#).unwrap_err(),
        IntelError::InvalidShape { .. }
    ));
}

struct PanicIfCalledRunner;

impl CommandRunner for PanicIfCalledRunner {
    fn run(
        &self,
        _program: &str,
        _args: &[String],
        _timeout: StdDuration,
        _max_stdout_bytes: usize,
    ) -> Result<CommandOutput, IntelError> {
        panic!("runner must not be called without explicit consent");
    }
}

#[test]
fn live_fetch_without_consent_refuses_before_spawning_anything() {
    let fetcher = LiveFetcher::with_runner(PanicIfCalledRunner);
    for source in [
        AdvisorySource::GitHubAdvisory,
        AdvisorySource::CisaKev,
        AdvisorySource::Osv,
        AdvisorySource::Nvd,
        AdvisorySource::Curated,
    ] {
        assert_eq!(
            fetcher
                .fetch(source, &IntelConsent::none(), fetched_at())
                .unwrap_err(),
            IntelError::ConsentRequired
        );
    }
    // OSV still requires separate package lookup consent even with general
    // network update consent; the runner is never reached.
    assert_eq!(
        fetcher
            .fetch(
                AdvisorySource::Osv,
                &IntelConsent::network_update_only(),
                fetched_at()
            )
            .unwrap_err(),
        IntelError::ConsentRequired
    );
}

#[test]
fn curl_args_and_source_url_are_fixed_and_https_only() {
    for (source, url) in [
        (AdvisorySource::GitHubAdvisory, GITHUB_ADVISORY_URL),
        (AdvisorySource::CisaKev, CISA_KEV_URL),
    ] {
        assert_eq!(source_url(source), Some(url));
        let args = curl_args(source).unwrap();
        assert_eq!(args.first().map(String::as_str), Some("-q"));
        assert!(args.windows(2).any(|pair| pair == ["--proto", "=https"]));
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--proto-redir", "=https"])
        );
        assert!(args.windows(2).any(|pair| pair == ["--max-redirs", "0"]));
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--tlsv1.2", "--max-redirs"])
        );
        assert!(args.windows(2).any(|pair| pair == ["--max-time", "20"]));
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--max-filesize", "5242880"])
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--header", "Accept: application/json"])
        );
        assert!(args.contains(&"--fail".to_string()));
        assert!(args.contains(&"--silent".to_string()));
        assert!(!args.iter().any(|arg| arg == "--location" || arg == "-L"));
        assert_eq!(args.last().map(String::as_str), Some(url));
        assert!(args.last().unwrap().starts_with("https://"));
    }
    assert_eq!(source_url(AdvisorySource::Osv), Some(OSV_QUERYBATCH_URL));
    assert_eq!(source_url(AdvisorySource::Nvd), None);
    assert_eq!(source_url(AdvisorySource::Curated), None);
    assert!(matches!(
        curl_args(AdvisorySource::Osv),
        Err(IntelError::UnsupportedLiveFetch(_))
    ));
    assert!(matches!(
        curl_args(AdvisorySource::Curated),
        Err(IntelError::UnsupportedSource(AdvisorySource::Curated))
    ));
}

#[test]
fn freshness_public_boundaries() {
    let fetched = fetched_at();
    assert_eq!(freshness(fetched, fetched), Freshness::Fresh);
    assert_eq!(
        freshness(fetched, fetched + chrono::Duration::hours(24)),
        Freshness::RefreshDue
    );
    assert_eq!(
        freshness(fetched, fetched + chrono::Duration::hours(72)),
        Freshness::Stale
    );
    assert!(is_due_for_refresh(
        fetched,
        fetched + chrono::Duration::hours(24)
    ));
    assert!(!is_stale(fetched, fetched + chrono::Duration::hours(24)));
    assert!(is_stale(fetched, fetched + chrono::Duration::hours(72)));
    assert_eq!(TTL, chrono::Duration::hours(24));
    assert_eq!(STALE_AFTER, chrono::Duration::hours(72));
}
