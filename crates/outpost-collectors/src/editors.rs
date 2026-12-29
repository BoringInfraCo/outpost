//! `dev.editors` collector: VS Code and Cursor extension roots. Reads only
//! each extension's top-level package.json publisher/name/version; skips
//! symlinks and malformed/oversized manifests with partial coverage.

use crate::fs_safe::{FsError, list_dir_capped, read_file_bounded};
use crate::model::{
    CollectorContext, CoverageNotes, DiscoveredAsset, MAX_CONFIG_BYTES, validate_name,
    validate_version,
};
use chrono::Utc;
use outpost_core::{Confidence, asset::AssetKind, coverage::CollectorCoverage};
use serde::{Deserialize, Serialize};

/// Output of the Editors collector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorsOutput {
    pub assets: Vec<DiscoveredAsset>,
}

/// Allowlisted extension manifest projection.
#[derive(Deserialize)]
struct ExtensionManifest {
    publisher: String,
    name: String,
    #[serde(default)]
    version: Option<String>,
}

/// The `dev.editors` collector.
#[derive(Clone, Debug, Default)]
pub struct EditorsCollector;

impl EditorsCollector {
    /// Collector ID per DETECTION_ENGINE_SPEC.md.
    pub const ID: &str = "dev.editors";

    /// Collect extension manifest metadata for VS Code and Cursor.
    pub fn collect(&self, ctx: &CollectorContext) -> (EditorsOutput, CollectorCoverage) {
        let started = Utc::now();
        let mut notes = CoverageNotes::default();
        let mut assets: Vec<DiscoveredAsset> = Vec::new();
        let budget = ctx.entry_cap();
        let mut used = 0usize;
        let mut stop = false;

        let roots: [(std::path::PathBuf, &'static str, &'static str, &'static str); 2] = [
            (
                ctx.home.join(".vscode/extensions"),
                "vscode",
                "vscode.extensions",
                "vscode.extensions",
            ),
            (
                ctx.home.join(".cursor/extensions"),
                "cursor",
                "cursor.extensions",
                "cursor.extensions",
            ),
        ];

        for (root, ecosystem, label, source) in roots {
            if stop {
                break;
            }
            let remaining = budget.saturating_sub(used);
            let listing = match list_dir_capped(&root, remaining) {
                Ok(l) => l,
                Err(FsError::NotFound) => continue,
                Err(FsError::Symlink) => {
                    notes.add("symlink_rejected");
                    continue;
                }
                Err(_) => {
                    notes.add("unreadable_directory");
                    continue;
                }
            };
            used += listing.entries.len();
            if listing.capped {
                notes.add("entry_cap_reached");
                stop = true;
            }
            for entry in listing.entries {
                if entry.name.starts_with('.') {
                    continue;
                }
                if entry.is_symlink() {
                    notes.add("symlink_rejected");
                    continue;
                }
                if !entry.is_dir() {
                    notes.add("malformed_entry");
                    continue;
                }
                if validate_name(&entry.name).is_none() {
                    notes.add("invalid_name");
                    continue;
                }
                let manifest_path = entry.path.join("package.json");
                let bytes = match read_file_bounded(&manifest_path, MAX_CONFIG_BYTES) {
                    Ok((bytes, _)) => bytes,
                    Err(FsError::NotFound) => {
                        notes.add("missing_package_json");
                        continue;
                    }
                    Err(FsError::Symlink) => {
                        notes.add("symlink_rejected");
                        continue;
                    }
                    Err(FsError::Oversized) => {
                        notes.add("oversized");
                        continue;
                    }
                    Err(FsError::NotRegular) => {
                        notes.add("malformed_entry");
                        continue;
                    }
                    Err(_) => {
                        notes.add("malformed_metadata");
                        continue;
                    }
                };
                let manifest: ExtensionManifest = match serde_json::from_slice(&bytes) {
                    Ok(m) => m,
                    Err(_) => {
                        notes.add("malformed_metadata");
                        continue;
                    }
                };
                let Some(publisher) = valid_part(&manifest.publisher) else {
                    notes.add("invalid_name");
                    continue;
                };
                let Some(name) = valid_part(&manifest.name) else {
                    notes.add("invalid_name");
                    continue;
                };
                let version = match manifest.version.as_deref() {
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
                let confidence = if version.is_some() {
                    Confidence::High
                } else {
                    Confidence::Medium
                };
                assets.push(DiscoveredAsset {
                    kind: AssetKind::Extension,
                    ecosystem: Some(ecosystem.to_string()),
                    canonical_name: format!(
                        "{}.{}",
                        publisher.to_ascii_lowercase(),
                        name.to_ascii_lowercase()
                    ),
                    version,
                    source: source.to_string(),
                    location_label: label.to_string(),
                    confidence,
                });
            }
        }

        assets.sort_by(|a, b| {
            (
                &a.ecosystem,
                &a.canonical_name,
                &a.version,
                &a.location_label,
            )
                .cmp(&(
                    &b.ecosystem,
                    &b.canonical_name,
                    &b.version,
                    &b.location_label,
                ))
        });
        let coverage = notes.finish(
            Self::ID,
            "vscode.extensions,cursor.extensions",
            started,
            None,
        );
        (EditorsOutput { assets }, coverage)
    }
}

fn valid_part(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let ok = trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+'));
    if ok { Some(trimmed.to_string()) } else { None }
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

    fn write_ext(root: &std::path::Path, dir: &str, manifest: &str) {
        let d = root.join(dir);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("package.json"), manifest).unwrap();
    }

    #[test]
    fn absent_roots_complete_empty() {
        let home = tempdir().unwrap();
        let (out, cov) = EditorsCollector.collect(&ctx_for(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Complete);
        assert_eq!(cov.collector_id, "dev.editors");
    }

    #[test]
    fn reads_vscode_and_cursor_extensions_allowlisted() {
        let home = tempdir().unwrap();
        let vs = home.path().join(".vscode/extensions");
        let cur = home.path().join(".cursor/extensions");
        write_ext(
            &vs,
            "ms-python.python-2024.6.0",
            r#"{"publisher":"ms-python","name":"python","version":"2024.6.0","activationEvents":["CANARY_ACTIVATION"],"contributes":{"secret":"CANARY_CONTRIB"}}"#,
        );
        write_ext(
            &cur,
            "some-ext",
            r#"{"publisher":"Acme","name":"Tools","version":"1.2.3-beta.1"}"#,
        );
        // .obsolete is a normal dotfile in VS Code roots; silently ignored.
        fs::write(vs.join(".obsolete"), "{}").unwrap();

        let (out, cov) = EditorsCollector.collect(&ctx_for(home.path()));
        assert_eq!(cov.status, CoverageStatus::Complete);
        assert_eq!(out.assets.len(), 2);
        let py = out
            .assets
            .iter()
            .find(|a| a.canonical_name == "ms-python.python")
            .unwrap();
        assert_eq!(py.kind, AssetKind::Extension);
        assert_eq!(py.ecosystem.as_deref(), Some("vscode"));
        assert_eq!(py.version.as_deref(), Some("2024.6.0"));
        assert_eq!(py.location_label, "vscode.extensions");
        let acme = out
            .assets
            .iter()
            .find(|a| a.canonical_name == "acme.tools")
            .unwrap();
        assert_eq!(acme.ecosystem.as_deref(), Some("cursor"));
        assert_eq!(acme.location_label, "cursor.extensions");
        assert_eq!(acme.version.as_deref(), Some("1.2.3-beta.1"));

        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains("CANARY_ACTIVATION"));
        assert!(!json.contains("CANARY_CONTRIB"));
        assert!(!json.contains(home.path().to_str().unwrap()));
    }

    #[test]
    fn symlinks_are_rejected_partial() {
        let home = tempdir().unwrap();
        let outside = tempdir().unwrap();
        write_ext(
            outside.path(),
            "ext",
            r#"{"publisher":"evil","name":"ext","version":"1.0.0"}"#,
        );
        let vs = home.path().join(".vscode/extensions");
        fs::create_dir_all(&vs).unwrap();
        symlink(outside.path().join("ext"), vs.join("evil.ext-1.0.0")).unwrap();

        // Real extension dir with symlinked package.json.
        let real = vs.join("real.ext-2.0.0");
        fs::create_dir_all(&real).unwrap();
        symlink(
            outside.path().join("ext/package.json"),
            real.join("package.json"),
        )
        .unwrap();

        let (out, cov) = EditorsCollector.collect(&ctx_for(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("symlink_rejected"));
    }

    #[test]
    fn malformed_oversized_and_unknown_version_are_partial() {
        let home = tempdir().unwrap();
        let vs = home.path().join(".vscode/extensions");
        write_ext(&vs, "bad", "{not json");
        write_ext(&vs, "noversion", r#"{"publisher":"p","name":"n"}"#);
        write_ext(
            &vs,
            "badname",
            r#"{"publisher":"p/q","name":"n","version":"1.0.0"}"#,
        );
        write_ext(&vs, "missingfile", "{}");
        fs::remove_file(vs.join("missingfile/package.json")).unwrap();
        let big = format!(
            r#"{{"publisher":"p","name":"big","version":"1.0.0","pad":"{}"}}"#,
            "x".repeat(MAX_CONFIG_BYTES as usize + 32)
        );
        write_ext(&vs, "big", &big);

        let (out, cov) = EditorsCollector.collect(&ctx_for(home.path()));
        assert_eq!(cov.status, CoverageStatus::Partial);
        let reasons = cov.reason_code.unwrap();
        assert!(reasons.contains("malformed_metadata"));
        assert!(reasons.contains("unknown_version"));
        assert!(reasons.contains("invalid_name"));
        assert!(reasons.contains("missing_package_json"));
        assert!(reasons.contains("oversized"));
        let nov = out
            .assets
            .iter()
            .find(|a| a.canonical_name == "p.n")
            .unwrap();
        assert_eq!(nov.version, None);
        assert!(!out.assets.iter().any(|a| a.canonical_name == "p.big"));
    }

    #[test]
    fn entry_cap_is_partial() {
        let home = tempdir().unwrap();
        let vs = home.path().join(".vscode/extensions");
        for i in 0..5 {
            write_ext(
                &vs,
                &format!("p{i}.e{i}-1.0.0"),
                &format!(r#"{{"publisher":"p{i}","name":"e{i}","version":"1.0.0"}}"#),
            );
        }
        let ctx = CollectorContext {
            home: home.path().to_path_buf(),
            approved_project_roots: vec![],
            max_entries: 2,
        };
        let (out, cov) = EditorsCollector.collect(&ctx);
        assert_eq!(out.assets.len(), 2);
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("entry_cap_reached"));
    }
}
