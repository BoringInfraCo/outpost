//! `dev.rust` collector: Cargo install metadata from `~/.cargo/.crates2.json`.
//! Normalizes only crate name, version and source class. Never stores paths or
//! binaries and never executes Cargo or installed tools.

use crate::fs_safe::{FsError, read_file_bounded};
use crate::model::{
    CollectorContext, CoverageNotes, DiscoveredAsset, MAX_CONFIG_BYTES, validate_name,
    validate_version,
};
use chrono::Utc;
use outpost_core::{Confidence, asset::AssetKind, coverage::CollectorCoverage};
use serde::{Deserialize, Serialize};

/// Output of the Rust collector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustOutput {
    pub assets: Vec<DiscoveredAsset>,
}

/// The `dev.rust` collector.
#[derive(Clone, Debug, Default)]
pub struct RustCollector;

impl RustCollector {
    /// Collector ID per DETECTION_ENGINE_SPEC.md.
    pub const ID: &str = "dev.rust";

    /// Collect installed crate metadata.
    pub fn collect(&self, ctx: &CollectorContext) -> (RustOutput, CollectorCoverage) {
        let started = Utc::now();
        let mut notes = CoverageNotes::default();
        let mut assets = Vec::new();
        let path = ctx.home.join(".cargo/.crates2.json");

        let bytes = match read_file_bounded(&path, MAX_CONFIG_BYTES) {
            Ok((bytes, _)) => bytes,
            Err(FsError::NotFound) => {
                let coverage = notes.finish(Self::ID, "cargo.installs", started, None);
                return (RustOutput { assets }, coverage);
            }
            Err(FsError::Symlink) => {
                notes.add("symlink_rejected");
                let coverage = notes.finish(Self::ID, "cargo.installs", started, None);
                return (RustOutput { assets }, coverage);
            }
            Err(FsError::Oversized) => {
                notes.add("oversized");
                let coverage = notes.finish(Self::ID, "cargo.installs", started, None);
                return (RustOutput { assets }, coverage);
            }
            Err(FsError::NotRegular) => {
                notes.add("malformed_entry");
                let coverage = notes.finish(Self::ID, "cargo.installs", started, None);
                return (RustOutput { assets }, coverage);
            }
            Err(FsError::NotOwner) => {
                notes.add("not_owned_by_user");
                let coverage = notes.finish(Self::ID, "cargo.installs", started, None);
                return (RustOutput { assets }, coverage);
            }
            Err(FsError::InvalidUtf8) => {
                notes.add("malformed_metadata");
                let coverage = notes.finish(Self::ID, "cargo.installs", started, None);
                return (RustOutput { assets }, coverage);
            }
            Err(_) => {
                notes.add("unreadable_metadata");
                let coverage = notes.finish(Self::ID, "cargo.installs", started, None);
                return (RustOutput { assets }, coverage);
            }
        };

        let parsed: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(_) => {
                notes.add("malformed_metadata");
                let coverage = notes.finish(Self::ID, "cargo.installs", started, None);
                return (RustOutput { assets }, coverage);
            }
        };
        let Some(installs) = parsed.get("installs").and_then(|v| v.as_object()) else {
            notes.add("malformed_schema");
            let coverage = notes.finish(Self::ID, "cargo.installs", started, None);
            return (RustOutput { assets }, coverage);
        };

        let cap = ctx.entry_cap();
        let mut keys: Vec<&String> = installs.keys().collect();
        keys.sort();
        if keys.len() > cap {
            notes.add("entry_cap_reached");
            keys.truncate(cap);
        }

        for key in keys {
            let value = &installs[key];
            if !value.is_array() {
                notes.add("malformed_entry");
                continue;
            }
            let Some((raw_name, raw_version, raw_source)) = parse_install_key(key) else {
                // Fall back to the allowlisted fields of the first install
                // record when present; still ignore paths/binaries.
                if let Some((n, v, s)) = install_record_projection(value) {
                    push_asset(&mut assets, &mut notes, n, v, s);
                } else {
                    notes.add("malformed_entry");
                }
                continue;
            };
            push_asset(&mut assets, &mut notes, raw_name, raw_version, raw_source);
        }

        assets.sort_by(|a, b| {
            (&a.canonical_name, &a.version, &a.source, &a.location_label).cmp(&(
                &b.canonical_name,
                &b.version,
                &b.source,
                &b.location_label,
            ))
        });
        let coverage = notes.finish(Self::ID, "cargo.installs", started, None);
        (RustOutput { assets }, coverage)
    }
}

fn install_record_projection(
    value: &serde_json::Value,
) -> Option<(String, Option<String>, Option<String>)> {
    let first = value.as_array()?.first()?.as_object()?;
    let name = first.get("name")?.as_str()?.to_string();
    let version = first
        .get("version")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let source = first
        .get("source")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    Some((name, version, source))
}

/// Parse `"name version (source)"` install keys without retaining raw paths.
fn parse_install_key(key: &str) -> Option<(String, Option<String>, Option<String>)> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (before, source) = match trimmed.rfind('(') {
        Some(idx) if trimmed.ends_with(')') => (
            trimmed[..idx].trim(),
            Some(trimmed[idx + 1..trimmed.len() - 1].trim().to_string()),
        ),
        _ => (trimmed, None),
    };
    let mut parts = before.split_whitespace();
    let name = parts.next()?.to_string();
    let version = parts.next().map(str::to_string);
    Some((name, version, source))
}

fn source_class(source: Option<&str>) -> &'static str {
    match source {
        Some(s)
            if (s.starts_with("registry+") || s.starts_with("sparse+"))
                && s.contains("crates.io") =>
        {
            "crates.io"
        }
        Some(s) if s.starts_with("git+") => "git",
        Some(s) if s.starts_with("path+") => "path",
        _ => "unknown",
    }
}

fn push_asset(
    assets: &mut Vec<DiscoveredAsset>,
    notes: &mut CoverageNotes,
    raw_name: String,
    raw_version: Option<String>,
    raw_source: Option<String>,
) {
    let Some(name) = validate_name(&raw_name) else {
        notes.add("invalid_name");
        return;
    };
    let version = match raw_version.as_deref() {
        Some(v) => match validate_version(v) {
            Some(v) => Some(v),
            None => {
                notes.add("invalid_version");
                notes.add("unknown_version");
                None
            }
        },
        None => {
            notes.add("unknown_version");
            None
        }
    };
    let class = source_class(raw_source.as_deref());
    if class == "unknown" {
        notes.add("unknown_source_class");
    }
    let confidence = if version.is_some() {
        Confidence::High
    } else {
        Confidence::Medium
    };
    assets.push(DiscoveredAsset {
        kind: AssetKind::Package,
        ecosystem: Some("cargo".to_string()),
        canonical_name: name.to_ascii_lowercase(),
        version,
        source: class.to_string(),
        location_label: "rust.cargo_install".to_string(),
        confidence,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use outpost_core::coverage::CoverageStatus;
    use std::fs;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    fn ctx_for(home: &std::path::Path) -> CollectorContext {
        CollectorContext {
            home: home.to_path_buf(),
            approved_project_roots: vec![],
            max_entries: 10_000,
        }
    }

    fn write_crates(home: &std::path::Path, body: &str) {
        let dir = home.join(".cargo");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(".crates2.json"), body).unwrap();
    }

    #[test]
    fn absent_metadata_complete_empty() {
        let home = tempdir().unwrap();
        let (out, cov) = RustCollector.collect(&ctx_for(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Complete);
        assert_eq!(cov.collector_id, "dev.rust");
    }

    #[test]
    fn normalizes_crates_io_git_path_and_unknown() {
        let home = tempdir().unwrap();
        let body = r#"{
          "installs": {
            "ripgrep 14.1.0 (registry+https://github.com/rust-lang/crates.io-index)": [
              {"name":"ripgrep","version":"14.1.0","source":"registry+https://github.com/rust-lang/crates.io-index","binaries":["CANARY_BINARY"],"path":"/Users/synthetic/CANARY_PATH"}
            ],
            "cargo-audit 0.21.0 (path+file:///Users/synthetic/CANARY_SOURCE_PATH)": [],
            "mygit 1.0.0-alpha.1 (git+https://example.invalid/CANARY_GIT_REPO)": [],
            "odd 2.0.0 (registry+https://example.invalid/index)": [],
            "noversion (git+https://example.invalid/x)": [],
            "no-source 3.0.0": []
          }
        }"#;
        write_crates(home.path(), body);
        let (out, cov) = RustCollector.collect(&ctx_for(home.path()));
        assert_eq!(cov.status, CoverageStatus::Partial);
        let reasons = cov.reason_code.clone().unwrap();
        assert!(reasons.contains("unknown_version"));
        assert!(reasons.contains("unknown_source_class"));

        let find = |name: &str| {
            out.assets
                .iter()
                .find(|a| a.canonical_name == name)
                .unwrap()
        };
        let rg = find("ripgrep");
        assert_eq!(rg.ecosystem.as_deref(), Some("cargo"));
        assert_eq!(rg.version.as_deref(), Some("14.1.0"));
        assert_eq!(rg.source, "crates.io");
        assert_eq!(rg.kind, AssetKind::Package);
        assert_eq!(find("cargo-audit").source, "path");
        assert_eq!(find("mygit").source, "git");
        assert_eq!(find("mygit").version.as_deref(), Some("1.0.0-alpha.1"));
        assert_eq!(find("odd").source, "unknown");
        assert_eq!(find("odd").version.as_deref(), Some("2.0.0"));
        assert_eq!(find("noversion").version, None);
        assert_eq!(find("noversion").source, "git");
        assert_eq!(find("no-source").source, "unknown");

        let json = serde_json::to_string(&out).unwrap();
        for canary in [
            "CANARY_BINARY",
            "CANARY_PATH",
            "CANARY_SOURCE_PATH",
            "CANARY_GIT_REPO",
            home.path().to_str().unwrap(),
        ] {
            assert!(!json.contains(canary), "leaked {canary}");
        }
    }

    #[test]
    fn malformed_oversized_deep_and_symlink_are_partial() {
        let home = tempdir().unwrap();
        write_crates(home.path(), "{not json");
        let (out, cov) = RustCollector.collect(&ctx_for(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("malformed_metadata"));

        // Wrong schema.
        write_crates(home.path(), r#"{"other":{}}"#);
        let (out, cov) = RustCollector.collect(&ctx_for(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.reason_code.as_deref(), Some("malformed_schema"));

        // Deep payload exceeds serde recursion limit => rejected safely.
        let deep = format!(
            r#"{{"installs":{{"a 1.0.0 (git+x)":{}{}}}}}"#,
            "[".repeat(300),
            "]".repeat(300)
        );
        write_crates(home.path(), &deep);
        let (out, cov) = RustCollector.collect(&ctx_for(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("malformed_metadata"));

        // Oversized (> 5 MiB).
        let big = format!(
            r#"{{"installs":{{"a 1.0.0 (git+x)":["{}"]}}}}"#,
            "x".repeat(MAX_CONFIG_BYTES as usize + 32)
        );
        write_crates(home.path(), &big);
        let (out, cov) = RustCollector.collect(&ctx_for(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.reason_code.as_deref(), Some("oversized"));

        // Symlink swapped in place of metadata is rejected.
        let outside = tempdir().unwrap();
        write_crates(outside.path(), r#"{"installs":{"evil 1.0.0 (git+x)":[]}}"#);
        let meta = home.path().join(".cargo/.crates2.json");
        fs::remove_file(&meta).unwrap();
        symlink(outside.path().join(".cargo/.crates2.json"), &meta).unwrap();
        let (out, cov) = RustCollector.collect(&ctx_for(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.reason_code.as_deref(), Some("symlink_rejected"));
    }

    #[test]
    fn entry_cap_and_malformed_values_are_partial() {
        let home = tempdir().unwrap();
        let body = r#"{
          "installs": {
            "a 1.0.0 (git+x)": [],
            "b 2.0.0 (git+x)": "not-an-array",
            "c 3.0.0 (git+x)": []
          }
        }"#;
        write_crates(home.path(), body);
        let ctx = CollectorContext {
            home: home.path().to_path_buf(),
            approved_project_roots: vec![],
            max_entries: 2,
        };
        let (out, cov) = RustCollector.collect(&ctx);
        assert_eq!(out.assets.len(), 1);
        assert_eq!(out.assets[0].canonical_name, "a");
        assert_eq!(cov.status, CoverageStatus::Partial);
        let reasons = cov.reason_code.unwrap();
        assert!(reasons.contains("entry_cap_reached"));
        assert!(reasons.contains("malformed_entry"));
    }
}
