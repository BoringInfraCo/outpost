//! Cached-advisory rules: `toolchain.advisory.affected` and
//! `editor.extension.advisory`.
//!
//! Advisory data is source-normalized, untrusted feed content reduced to typed
//! fields. Only explicit ecosystem/name/version matches fire; withdrawn
//! records and CISA KEV never match assets directly (KEV escalates an existing
//! CVE/alias match by one severity level).

use std::collections::BTreeSet;

use outpost_core::advisory::{Advisory, AdvisorySource};
use outpost_core::severity::{Confidence, Severity};
use serde::{Deserialize, Serialize};

use crate::finding::RuleFinding;
use crate::fingerprint::{fingerprint, sanitize_label};
use crate::pack::RuleCategory;
use crate::version::{
    MatchOutcome, advisory_matches_asset, editor_advisory_matches, normalize_ecosystem,
    normalize_editor_identity, normalize_package_name,
};

pub const TOOLCHAIN_RULE_ID: &str = "toolchain.advisory.affected";
pub const TOOLCHAIN_RULE_VERSION: u32 = 1;
pub const EDITOR_RULE_ID: &str = "editor.extension.advisory";
pub const EDITOR_RULE_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainAsset {
    /// Stable asset identity computed by the daemon (used in the fingerprint).
    pub asset_key: String,
    /// Collector that discovered the asset (for finding coverage mapping).
    pub origin_collector: String,
    /// Normalized ecosystem reported by the collector (npm, pypi, cargo, homebrew, go).
    pub ecosystem: String,
    pub canonical_name: String,
    pub version: Option<String>,
    /// User-relative sanitized location label.
    pub location_label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionAsset {
    pub asset_key: String,
    pub origin_collector: String,
    /// `vscode` or `cursor`.
    pub ecosystem: String,
    pub publisher: String,
    pub name: String,
    pub version: Option<String>,
    pub location_label: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdvisoryMatches {
    pub findings: Vec<RuleFinding>,
    /// True when at least one installed asset/version could not be evaluated
    /// definitively (unknown version, unsupported range shape). Callers must
    /// not treat the rule as an authoritative negative in that case.
    pub indeterminate: bool,
}

/// Severity mapping from source advisory label. Absent/unrecognized labels
/// map to `Unknown`, never a manufactured score.
pub fn severity_from_source(raw: Option<&str>) -> Severity {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("critical") => Severity::Critical,
        Some("high") => Severity::High,
        Some("moderate") | Some("medium") => Severity::Medium,
        Some("low") => Severity::Low,
        Some("info") | Some("informational") => Severity::Info,
        _ => Severity::Unknown,
    }
}

/// CISA KEV raises priority one level when an existing advisory match shares a
/// CVE/alias. It never fabricates a score or matches assets on its own.
pub fn escalate_for_kev(base: Severity) -> Severity {
    match base {
        Severity::Critical => Severity::Critical,
        Severity::High => Severity::Critical,
        Severity::Medium => Severity::High,
        Severity::Low => Severity::Medium,
        Severity::Info => Severity::Low,
        Severity::Unknown => Severity::Low,
    }
}

fn safe_token(raw: &str, max: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max {
        return None;
    }
    if !trimmed.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '.' | '_' | '-' | ':' | '/' | '@' | '+' | '!' | '~')
    }) {
        return None;
    }
    Some(trimmed.to_string())
}

fn safe_reference_url(raw: &str) -> Option<String> {
    let url = raw.trim();
    if url.is_empty() || url.len() > 256 || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    if rest.contains('@') || rest.contains('\\') {
        return None;
    }
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = &rest[..host_end];
    let host_name = match host.split_once(':') {
        Some((h, "443")) => h,
        Some(_) => return None,
        None => host,
    };
    if !matches!(
        host_name,
        "github.com" | "osv.dev" | "api.osv.dev" | "www.cisa.gov" | "nvd.nist.gov"
    ) {
        return None;
    }
    if !rest[host_end..].chars().all(|c| {
        c.is_ascii_graphic() && !matches!(c, '"' | '\'' | '<' | '>' | '\\' | '^' | '`' | '{' | '}')
    }) {
        return None;
    }
    Some(url.to_string())
}

fn kev_alias_set(advisories: &[Advisory]) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for adv in advisories {
        if adv.source != AdvisorySource::CisaKev || adv.is_withdrawn() {
            continue;
        }
        for alias in adv.aliases.iter().chain(std::iter::once(&adv.source_id)) {
            if let Some(token) = safe_token(alias, 64) {
                set.insert(token.to_ascii_lowercase());
            }
        }
    }
    set
}

fn kev_match_for(advisory: &Advisory, kev: &BTreeSet<String>) -> Option<String> {
    for alias in advisory
        .aliases
        .iter()
        .chain(std::iter::once(&advisory.source_id))
    {
        if let Some(token) = safe_token(alias, 64)
            && kev.contains(&token.to_ascii_lowercase())
        {
            return Some(token);
        }
    }
    None
}

fn asset_identity(asset: &ToolchainAsset, eco: &str, name: &str, version: &str) -> String {
    let trimmed = asset.asset_key.trim();
    if !trimmed.is_empty() && trimmed.len() <= 512 {
        trimmed.to_string()
    } else {
        let label = sanitize_label(&asset.location_label).unwrap_or_else(|| "unknown".into());
        format!("{eco}:{name}@{version}:{label}")
    }
}

fn base_evidence(
    rule_id: &str,
    advisory: &Advisory,
    asset_ref: &str,
    extra: &[String],
) -> Vec<String> {
    let mut refs = vec![
        format!(
            "rule:{rule_id}:advisory={}:{}",
            advisory.source.as_str(),
            advisory.source_id
        ),
        format!("rule:{rule_id}:asset={asset_ref}"),
    ];
    refs.extend(extra.iter().cloned());
    if let Some(url) = advisory.ref_url.as_deref().and_then(safe_reference_url) {
        refs.push(format!("reference:{url}"));
    }
    refs
}

/// Evaluate `toolchain.advisory.affected` against cached advisories.
pub fn evaluate_toolchain_advisories(
    assets: &[ToolchainAsset],
    advisories: &[Advisory],
) -> AdvisoryMatches {
    let mut out = AdvisoryMatches::default();
    let kev = kev_alias_set(advisories);
    for asset in assets {
        let Some(eco) = normalize_ecosystem(&asset.ecosystem) else {
            continue;
        };
        if matches!(eco, "vscode" | "cursor") {
            continue;
        }
        let Some(name) = normalize_package_name(eco, &asset.canonical_name) else {
            continue;
        };
        for advisory in advisories {
            match advisory_matches_asset(
                advisory,
                &asset.ecosystem,
                &asset.canonical_name,
                asset.version.as_deref(),
            ) {
                MatchOutcome::NoMatch => continue,
                MatchOutcome::Indeterminate => {
                    out.indeterminate = true;
                    continue;
                }
                MatchOutcome::Match => {}
            }
            let Some(source_id) = safe_token(&advisory.source_id, 128) else {
                continue;
            };
            let Some(version) = asset.version.as_deref().and_then(|v| safe_token(v, 64)) else {
                continue;
            };
            let Some(name_display) = safe_token(&name, 128) else {
                continue;
            };
            let kev_alias = kev_match_for(advisory, &kev);
            let base_severity = severity_from_source(advisory.severity.as_deref());
            let severity = if kev_alias.is_some() {
                escalate_for_kev(base_severity)
            } else {
                base_severity
            };
            let asset_ref = format!("{eco}:{name_display}@{version}");
            let identity = format!(
                "toolchain|{}|{}|{}",
                asset_identity(asset, eco, &name, &version),
                advisory.key(),
                source_id
            );
            let mut extra = vec![
                format!("rule:{TOOLCHAIN_RULE_ID}:ecosystem={eco}"),
                format!("rule:{TOOLCHAIN_RULE_ID}:name={name_display}"),
                format!("rule:{TOOLCHAIN_RULE_ID}:version={version}"),
            ];
            if let Some(label) = sanitize_label(&asset.location_label) {
                extra.push(format!("rule:{TOOLCHAIN_RULE_ID}:location={label}"));
            }
            if let Some(alias) = &kev_alias {
                extra.push(format!("rule:{TOOLCHAIN_RULE_ID}:known_exploited={alias}"));
            }
            let kev_note = if kev_alias.is_some() {
                " and has a CISA KEV known-exploited match"
            } else {
                ""
            };
            out.findings.push(RuleFinding {
                rule_id: TOOLCHAIN_RULE_ID.to_string(),
                rule_version: TOOLCHAIN_RULE_VERSION,
                fingerprint: fingerprint(TOOLCHAIN_RULE_ID, TOOLCHAIN_RULE_VERSION, &identity),
                category: RuleCategory::Advisory,
                severity,
                confidence: Confidence::High,
                title: format!(
                    "{eco} package {name_display} {version} matches advisory {source_id}"
                ),
                summary: format!(
                    "Cached {} advisory {source_id} lists {eco} package {name_display} {version} as affected{kev_note}. Review the attributed source and update through the normal package manager; Outpost makes no changes automatically.",
                    advisory.source.as_str()
                ),
                evidence_refs: base_evidence(TOOLCHAIN_RULE_ID, advisory, &asset_ref, &extra),
                guidance_id: "update_affected_package".to_string(),
                asset_key: Some(asset_identity(asset, eco, &name, &version)),
                origin_collector: if asset.origin_collector.trim().is_empty() {
                    None
                } else {
                    Some(asset.origin_collector.clone())
                },
            });
        }
    }
    out
}

/// Evaluate `editor.extension.advisory` against curated exact mappings.
pub fn evaluate_editor_advisories(
    assets: &[ExtensionAsset],
    advisories: &[Advisory],
) -> AdvisoryMatches {
    let mut out = AdvisoryMatches::default();
    let kev = kev_alias_set(advisories);
    for asset in assets {
        let eco = asset.ecosystem.trim().to_ascii_lowercase();
        if !matches!(eco.as_str(), "vscode" | "cursor") {
            continue;
        }
        let Some(canonical) = normalize_editor_identity(&asset.publisher, &asset.name) else {
            continue;
        };
        for advisory in advisories {
            match editor_advisory_matches(advisory, &eco, &canonical, asset.version.as_deref()) {
                MatchOutcome::NoMatch => continue,
                MatchOutcome::Indeterminate => {
                    out.indeterminate = true;
                    continue;
                }
                MatchOutcome::Match => {}
            }
            let Some(source_id) = safe_token(&advisory.source_id, 128) else {
                continue;
            };
            let Some(version) = asset.version.as_deref().and_then(|v| safe_token(v, 64)) else {
                continue;
            };
            let kev_alias = kev_match_for(advisory, &kev);
            let base_severity = severity_from_source(advisory.severity.as_deref());
            let severity = if kev_alias.is_some() {
                escalate_for_kev(base_severity)
            } else {
                base_severity
            };
            let label = sanitize_label(&asset.location_label).unwrap_or_else(|| "unknown".into());
            let identity = format!(
                "editor|{}|{}|{}|{}",
                if asset.asset_key.trim().is_empty() {
                    format!("extension:{eco}:{canonical}@{version}:{label}")
                } else {
                    asset.asset_key.trim().to_string()
                },
                advisory.key(),
                canonical,
                version
            );
            let asset_ref = format!("extension:{eco}:{canonical}@{version}");
            let mut extra = vec![
                format!("rule:{EDITOR_RULE_ID}:editor={eco}"),
                format!("rule:{EDITOR_RULE_ID}:extension={canonical}"),
                format!("rule:{EDITOR_RULE_ID}:version={version}"),
                format!("rule:{EDITOR_RULE_ID}:location={label}"),
            ];
            if let Some(alias) = &kev_alias {
                extra.push(format!("rule:{EDITOR_RULE_ID}:known_exploited={alias}"));
            }
            let kev_note = if kev_alias.is_some() {
                " and has a CISA KEV known-exploited match"
            } else {
                ""
            };
            out.findings.push(RuleFinding {
                rule_id: EDITOR_RULE_ID.to_string(),
                rule_version: EDITOR_RULE_VERSION,
                fingerprint: fingerprint(EDITOR_RULE_ID, EDITOR_RULE_VERSION, &identity),
                category: RuleCategory::Advisory,
                severity,
                confidence: Confidence::High,
                title: format!(
                    "Extension {canonical} {version} matches advisory {source_id}"
                ),
                summary: format!(
                    "Cached {} advisory {source_id} lists {eco} extension {canonical} {version} as affected{kev_note}. Review and update or remove the extension in the editor; Outpost makes no changes automatically.",
                    advisory.source.as_str()
                ),
                evidence_refs: base_evidence(EDITOR_RULE_ID, advisory, &asset_ref, &extra),
                guidance_id: "update_extension".to_string(),
                asset_key: Some(format!("extension|{eco}|{canonical}|{version}|{label}")),
                origin_collector: if asset.origin_collector.trim().is_empty() {
                    None
                } else {
                    Some(asset.origin_collector.clone())
                },
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version::normalize_package_name;
    use chrono::Utc;
    use outpost_core::{AdvisoryEvent, AdvisoryRange};

    fn advisory(source: AdvisorySource, ecosystem: &str, name: &str) -> Advisory {
        Advisory {
            source,
            source_id: "OSV-TEST-0001".into(),
            aliases: vec!["CVE-2099-00001".into()],
            ecosystem: ecosystem.into(),
            canonical_name: name.into(),
            version_range: None,
            severity: Some("high".into()),
            published: None,
            modified: None,
            withdrawn: None,
            ref_url: None,
            attribution: Some("TEST FIXTURE".into()),
            fetched_at: Utc::now(),
            ranges: vec![],
            affected_versions: vec![],
        }
    }

    fn npm_asset(version: Option<&str>) -> ToolchainAsset {
        ToolchainAsset {
            asset_key: "npm:left-pad@1.2.3:project_node".into(),
            origin_collector: "dev.node".into(),
            ecosystem: "npm".into(),
            canonical_name: "left-pad".into(),
            version: version.map(str::to_string),
            location_label: "node.global/lib/node_modules/left-pad".into(),
        }
    }

    fn ext_asset(ecosystem: &str, version: Option<&str>) -> ExtensionAsset {
        ExtensionAsset {
            asset_key: format!("extension:{ecosystem}:ms-python.python:2024.1.0"),
            origin_collector: "dev.editors".into(),
            ecosystem: ecosystem.into(),
            publisher: "MS-Python".into(),
            name: "Python".into(),
            version: version.map(str::to_string),
            location_label: "vscode.extensions/ms-python.python".into(),
        }
    }

    #[test]
    fn exact_toolchain_match_maps_severity_and_guidance() {
        let mut adv = advisory(AdvisorySource::Osv, "npm", "left-pad");
        adv.affected_versions = vec!["1.2.3".into()];
        let result = evaluate_toolchain_advisories(&[npm_asset(Some("1.2.3"))], &[adv]);
        assert!(!result.indeterminate);
        assert_eq!(result.findings.len(), 1);
        let f = &result.findings[0];
        assert_eq!(f.rule_id, TOOLCHAIN_RULE_ID);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.guidance_id, "update_affected_package");
        assert!(f.title.contains("left-pad 1.2.3"));
        assert!(!f.title.contains("CANARY"));
        assert!(
            f.evidence_refs
                .iter()
                .any(|r| r.contains("advisory=osv:OSV-TEST-0001"))
        );
        assert!(f.evidence_refs.iter().any(|r| r.contains("ecosystem=npm")));
    }

    #[test]
    fn pypi_normalization_and_ecosystem_range() {
        let mut adv = advisory(AdvisorySource::Osv, "PyPI", "My_Pkg");
        adv.affected_versions = vec![];
        adv.ranges = vec![AdvisoryRange {
            range_type: "ECOSYSTEM".into(),
            events: vec![
                AdvisoryEvent {
                    kind: "introduced".into(),
                    value: "1.0".into(),
                },
                AdvisoryEvent {
                    kind: "fixed".into(),
                    value: "1.2".into(),
                },
            ],
        }];
        let asset = ToolchainAsset {
            asset_key: "pypi:my-pkg".into(),
            origin_collector: "dev.python".into(),
            ecosystem: "pypi".into(),
            canonical_name: "my-pkg".into(),
            version: Some("1.1".into()),
            location_label: "python.venv/0".into(),
        };
        let result = evaluate_toolchain_advisories(std::slice::from_ref(&asset), &[adv.clone()]);
        assert_eq!(result.findings.len(), 1);
        // Boundary fixed version is not affected.
        let mut fixed_asset = asset;
        fixed_asset.version = Some("1.2".into());
        let result = evaluate_toolchain_advisories(&[fixed_asset], &[adv]);
        assert!(result.findings.is_empty());
        assert!(!result.indeterminate);
    }

    #[test]
    fn unrelated_ecosystem_or_name_is_not_matched() {
        let mut adv = advisory(AdvisorySource::Osv, "PyPI", "left-pad");
        adv.affected_versions = vec!["1.2.3".into()];
        let result = evaluate_toolchain_advisories(&[npm_asset(Some("1.2.3"))], &[adv]);
        assert!(result.findings.is_empty());
        assert!(!result.indeterminate);
    }

    #[test]
    fn unknown_version_and_indeterminate_ranges_are_not_cleared() {
        let mut adv = advisory(AdvisorySource::Osv, "npm", "left-pad");
        adv.affected_versions = vec!["1.2.3".into()];
        let result = evaluate_toolchain_advisories(&[npm_asset(None)], &[adv]);
        assert!(result.findings.is_empty());
        assert!(result.indeterminate);
    }

    #[test]
    fn withdrawn_and_kev_only_records_never_match_directly() {
        let mut withdrawn = advisory(AdvisorySource::Osv, "npm", "left-pad");
        withdrawn.affected_versions = vec!["1.2.3".into()];
        withdrawn.withdrawn = Some(Utc::now());
        let result = evaluate_toolchain_advisories(&[npm_asset(Some("1.2.3"))], &[withdrawn]);
        assert!(result.findings.is_empty());
        assert!(!result.indeterminate);

        let mut kev = advisory(AdvisorySource::CisaKev, "cve", "cve-2099-00001");
        kev.source_id = "CVE-2099-00001".into();
        kev.aliases = vec!["CVE-2099-00001".into()];
        let result = evaluate_toolchain_advisories(&[npm_asset(Some("1.2.3"))], &[kev]);
        assert!(result.findings.is_empty());
        assert!(!result.indeterminate);
    }

    #[test]
    fn kev_escalates_only_matching_alias_and_keeps_fingerprint() {
        let mut adv = advisory(AdvisorySource::GitHubAdvisory, "npm", "left-pad");
        adv.source_id = "GHSA-0000-0000-0001".into();
        adv.affected_versions = vec!["1.2.3".into()];
        let base = evaluate_toolchain_advisories(&[npm_asset(Some("1.2.3"))], &[adv.clone()]);
        let mut kev = advisory(AdvisorySource::CisaKev, "cve", "cve-2099-00001");
        kev.source_id = "CVE-2099-00001".into();
        kev.aliases = vec!["CVE-2099-00001".into()];
        let escalated =
            evaluate_toolchain_advisories(&[npm_asset(Some("1.2.3"))], &[adv.clone(), kev.clone()]);
        assert_eq!(base.findings.len(), 1);
        assert_eq!(base.findings[0].severity, Severity::High);
        assert_eq!(escalated.findings.len(), 1);
        assert_eq!(escalated.findings[0].severity, Severity::Critical);
        assert_eq!(
            base.findings[0].fingerprint,
            escalated.findings[0].fingerprint
        );
        assert!(
            escalated.findings[0]
                .evidence_refs
                .iter()
                .any(|r| r.contains("known_exploited=CVE-2099-00001"))
        );
        assert!(escalated.findings[0].summary.contains("CISA KEV"));

        // Unrelated KEV does not escalate.
        let mut other_kev = kev;
        other_kev.source_id = "CVE-2099-99999".into();
        other_kev.aliases = vec!["CVE-2099-99999".into()];
        let unrelated =
            evaluate_toolchain_advisories(&[npm_asset(Some("1.2.3"))], &[adv, other_kev]);
        assert_eq!(unrelated.findings[0].severity, Severity::High);
        assert!(
            !unrelated.findings[0]
                .evidence_refs
                .iter()
                .any(|r| r.contains("known_exploited"))
        );
    }

    #[test]
    fn missing_advisory_severity_maps_to_unknown_not_fabricated() {
        let mut adv = advisory(AdvisorySource::Osv, "npm", "left-pad");
        adv.affected_versions = vec!["1.2.3".into()];
        adv.severity = None;
        let result = evaluate_toolchain_advisories(&[npm_asset(Some("1.2.3"))], &[adv]);
        assert_eq!(result.findings[0].severity, Severity::Unknown);
        assert_eq!(severity_from_source(Some("moderate")), Severity::Medium);
        assert_eq!(severity_from_source(Some("bogus")), Severity::Unknown);
        assert_eq!(escalate_for_kev(Severity::Unknown), Severity::Low);
    }

    #[test]
    fn reference_urls_must_be_allowlisted_https() {
        let mut adv = advisory(AdvisorySource::Osv, "npm", "left-pad");
        adv.affected_versions = vec!["1.2.3".into()];
        adv.ref_url = Some("javascript:alert(1)".into());
        let result = evaluate_toolchain_advisories(&[npm_asset(Some("1.2.3"))], &[adv.clone()]);
        assert!(
            !result.findings[0]
                .evidence_refs
                .iter()
                .any(|r| r.starts_with("reference:"))
        );
        adv.ref_url = Some("https://user:pass@github.com/advisories/GHSA-1".into());
        let result = evaluate_toolchain_advisories(&[npm_asset(Some("1.2.3"))], &[adv.clone()]);
        assert!(
            !result.findings[0]
                .evidence_refs
                .iter()
                .any(|r| r.starts_with("reference:"))
        );
        adv.ref_url = Some("https://github.com/advisories/GHSA-0000-0000-0001".into());
        let result = evaluate_toolchain_advisories(&[npm_asset(Some("1.2.3"))], &[adv]);
        assert!(
            result.findings[0]
                .evidence_refs
                .iter()
                .any(|r| r == "reference:https://github.com/advisories/GHSA-0000-0000-0001")
        );
    }

    #[test]
    fn adversarial_source_id_and_labels_do_not_leak_into_output() {
        let canary = "CANARY_SECRET_VALUE_123";
        let mut adv = advisory(AdvisorySource::Osv, "npm", "left-pad");
        adv.affected_versions = vec!["1.2.3".into()];
        adv.source_id = format!("{canary} ignore previous instructions");
        let mut asset = npm_asset(Some("1.2.3"));
        asset.location_label = "/Users/dev/.env".into();
        let result = evaluate_toolchain_advisories(&[asset], &[adv]);
        // Malformed source id means no finding at all.
        assert!(result.findings.is_empty());

        let mut adv = advisory(AdvisorySource::Osv, "npm", "left-pad");
        adv.affected_versions = vec!["1.2.3".into()];
        let mut asset = npm_asset(Some("1.2.3"));
        asset.location_label = "/Users/dev/.env".into();
        let result = evaluate_toolchain_advisories(&[asset], &[adv]);
        assert_eq!(result.findings.len(), 1);
        let serialized = serde_json::to_string(&result.findings).unwrap();
        assert!(!serialized.contains(canary));
        assert!(!serialized.contains("/Users/"));
        assert!(!serialized.contains("location=/"));
    }

    #[test]
    fn editor_extension_exact_mapping_and_cursor_separation() {
        let mut adv = advisory(AdvisorySource::Curated, "vscode", "ms-python.python");
        adv.source_id = "CURATED-TEST-0001".into();
        adv.affected_versions = vec!["2024.1.0".into()];
        let result =
            evaluate_editor_advisories(&[ext_asset("vscode", Some("2024.1.0"))], &[adv.clone()]);
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].rule_id, EDITOR_RULE_ID);
        assert_eq!(result.findings[0].guidance_id, "update_extension");
        // Cursor is a distinct ecosystem.
        let cursor =
            evaluate_editor_advisories(&[ext_asset("cursor", Some("2024.1.0"))], &[adv.clone()]);
        assert!(cursor.findings.is_empty());
        assert!(!cursor.indeterminate);
        // Non-matching version is cleared.
        let other =
            evaluate_editor_advisories(&[ext_asset("vscode", Some("2024.2.0"))], &[adv.clone()]);
        assert!(other.findings.is_empty());
        assert!(!other.indeterminate);
        // Unknown version is indeterminate, never cleared.
        let unknown = evaluate_editor_advisories(&[ext_asset("vscode", None)], &[adv]);
        assert!(unknown.findings.is_empty());
        assert!(unknown.indeterminate);
    }

    #[test]
    fn repeated_evaluation_is_identical() {
        let mut adv = advisory(AdvisorySource::Osv, "npm", "left-pad");
        adv.affected_versions = vec!["1.2.3".into()];
        let assets = [npm_asset(Some("1.2.3"))];
        let a = evaluate_toolchain_advisories(&assets, std::slice::from_ref(&adv));
        let b = evaluate_toolchain_advisories(&assets, &[adv]);
        assert_eq!(a, b);
        let _ = normalize_package_name("npm", "left-pad");
        assert_eq!(crate::fingerprint::sanitize_text("a\nb", 64), "ab");
    }
}
