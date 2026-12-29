//! `dev.node` collector: Node runtime installs (nvm, fnm, Volta) and npm
//! global package roots. Reads only top-level package.json metadata; never
//! recurses into node_modules and never executes node/npm.

use crate::fs_safe::{FsError, list_dir_capped, read_file_bounded};
use crate::model::{
    CollectorContext, CoverageNotes, DiscoveredAsset, MAX_CONFIG_BYTES, validate_version,
};
use chrono::Utc;
use outpost_core::{Confidence, asset::AssetKind, coverage::CollectorCoverage};
use serde::{Deserialize, Serialize};

/// Output of the Node collector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeOutput {
    pub assets: Vec<DiscoveredAsset>,
}

/// Allowlisted package.json projection: only name and version are read.
#[derive(Deserialize)]
struct PackageJson {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

/// The `dev.node` collector.
#[derive(Clone, Debug, Default)]
pub struct NodeCollector;

impl NodeCollector {
    /// Collector ID per DETECTION_ENGINE_SPEC.md.
    pub const ID: &str = "dev.node";

    /// Collect Node runtimes and top-level npm global packages.
    pub fn collect(&self, ctx: &CollectorContext) -> (NodeOutput, CollectorCoverage) {
        let started = Utc::now();
        let mut notes = CoverageNotes::default();
        let mut assets: Vec<DiscoveredAsset> = Vec::new();
        let budget = ctx.entry_cap();
        let mut used = 0usize;
        let mut stop = false;

        // --- Runtime version-manager roots ---
        let runtime_roots: [(std::path::PathBuf, &'static str, &'static str); 4] = [
            (ctx.home.join(".nvm/versions/node"), "node.nvm", "nvm"),
            (
                ctx.home
                    .join("Library/Application Support/fnm/node-versions"),
                "node.fnm.application_support",
                "fnm",
            ),
            (
                ctx.home.join(".local/share/fnm/node-versions"),
                "node.fnm.local_share",
                "fnm",
            ),
            (
                ctx.home.join(".volta/tools/image/node"),
                "node.volta",
                "volta",
            ),
        ];

        for (root, label, source) in runtime_roots {
            if stop {
                break;
            }
            let remaining = budget.saturating_sub(used);
            match list_dir_capped(&root, remaining) {
                Err(FsError::NotFound) => continue,
                Err(FsError::Symlink) => {
                    notes.add("symlink_rejected");
                    continue;
                }
                Err(_) => {
                    notes.add("unreadable_directory");
                    continue;
                }
                Ok(listing) => {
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
                        let raw_version = entry.name.strip_prefix('v').unwrap_or(&entry.name);
                        let Some(version) = validate_version(raw_version) else {
                            notes.add("invalid_version");
                            continue;
                        };
                        assets.push(DiscoveredAsset {
                            kind: AssetKind::Runtime,
                            ecosystem: Some("node".to_string()),
                            canonical_name: "node".to_string(),
                            version: Some(version),
                            source: source.to_string(),
                            location_label: label.to_string(),
                            confidence: Confidence::High,
                        });
                    }
                }
            }
        }

        // --- npm global package roots ---
        let npm_roots: [(std::path::PathBuf, &'static str, &'static str); 2] = [
            (
                ctx.home.join(".npm-global/lib/node_modules"),
                "npm.global.user",
                "npm.global.user",
            ),
            (
                ctx.home.join(".local/lib/node_modules"),
                "npm.global.local",
                "npm.global.local",
            ),
        ];

        for (root, label, source) in npm_roots {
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
                if stop {
                    break;
                }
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
                if let Some(scope) = entry.name.strip_prefix('@') {
                    if scope.is_empty() || !is_valid_npm_part(scope) {
                        notes.add("invalid_name");
                        continue;
                    }
                    let remaining = budget.saturating_sub(used);
                    let scoped = match list_dir_capped(&entry.path, remaining) {
                        Ok(l) => l,
                        Err(FsError::Symlink) => {
                            notes.add("symlink_rejected");
                            continue;
                        }
                        Err(_) => {
                            notes.add("unreadable_directory");
                            continue;
                        }
                    };
                    used += scoped.entries.len();
                    if scoped.capped {
                        notes.add("entry_cap_reached");
                        stop = true;
                    }
                    for child in scoped.entries {
                        if child.name.starts_with('.') {
                            continue;
                        }
                        if child.is_symlink() {
                            notes.add("symlink_rejected");
                            continue;
                        }
                        if !child.is_dir() {
                            notes.add("malformed_entry");
                            continue;
                        }
                        if !is_valid_npm_part(&child.name) {
                            notes.add("invalid_name");
                            continue;
                        }
                        let expected = format!("@{scope}/{}", child.name);
                        read_package(
                            &child.path,
                            &expected,
                            label,
                            source,
                            &mut notes,
                            &mut assets,
                        );
                    }
                } else {
                    if !is_valid_npm_part(&entry.name) {
                        notes.add("invalid_name");
                        continue;
                    }
                    read_package(
                        &entry.path,
                        &entry.name,
                        label,
                        source,
                        &mut notes,
                        &mut assets,
                    );
                }
            }
        }

        assets.sort_by(|a, b| {
            (&a.canonical_name, &a.version, &a.source, &a.location_label).cmp(&(
                &b.canonical_name,
                &b.version,
                &b.source,
                &b.location_label,
            ))
        });
        let coverage = notes.finish(Self::ID, "node.runtime,npm.global", started, None);
        (NodeOutput { assets }, coverage)
    }
}

fn is_valid_npm_part(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 214
        && name.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.' | '~')
        })
}

fn read_package(
    dir: &std::path::Path,
    expected_name: &str,
    label: &str,
    source: &str,
    notes: &mut CoverageNotes,
    assets: &mut Vec<DiscoveredAsset>,
) {
    let manifest = dir.join("package.json");
    let bytes = match read_file_bounded(&manifest, MAX_CONFIG_BYTES) {
        Ok((bytes, _)) => bytes,
        Err(FsError::NotFound) => {
            notes.add("missing_package_json");
            return;
        }
        Err(FsError::Symlink) => {
            notes.add("symlink_rejected");
            return;
        }
        Err(FsError::NotRegular) => {
            notes.add("malformed_entry");
            return;
        }
        Err(FsError::Oversized) => {
            notes.add("oversized");
            return;
        }
        Err(FsError::NotOwner) => {
            notes.add("not_owned_by_user");
            return;
        }
        Err(_) => {
            notes.add("unreadable_metadata");
            return;
        }
    };
    let parsed: PackageJson = match serde_json::from_slice(&bytes) {
        Ok(p) => p,
        Err(_) => {
            notes.add("malformed_metadata");
            return;
        }
    };
    let Some(raw_name) = parsed.name else {
        notes.add("missing_name");
        return;
    };
    let name = sanitize_package_name(&raw_name);
    let Some(name) = name else {
        notes.add("invalid_name");
        return;
    };
    if !name.eq_ignore_ascii_case(expected_name) {
        // Directory and manifest disagree: keep the manifest identity (it is
        // the declared package), but record the ambiguity.
        notes.add("name_mismatch");
    }
    let version = match parsed.version.as_deref() {
        Some(v) => match validate_version(v) {
            Some(v) => Some(v),
            None => {
                notes.add("invalid_version");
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
        kind: AssetKind::Package,
        ecosystem: Some("npm".to_string()),
        canonical_name: name,
        version,
        source: source.to_string(),
        location_label: label.to_string(),
        confidence,
    });
}

fn sanitize_package_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 214 || trimmed.starts_with('.') {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return None;
    }
    let mut parts = trimmed.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(name), None, None) => {
            if name.starts_with('@') || name.contains('@') {
                return None;
            }
            if !is_valid_npm_part(&name.to_ascii_lowercase()) {
                return None;
            }
            Some(name.to_ascii_lowercase())
        }
        (Some(scope), Some(name), None) => {
            let scope = scope.strip_prefix('@')?;
            if !is_valid_npm_part(&scope.to_ascii_lowercase())
                || !is_valid_npm_part(&name.to_ascii_lowercase())
            {
                return None;
            }
            Some(format!(
                "@{}/{}",
                scope.to_ascii_lowercase(),
                name.to_ascii_lowercase()
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use outpost_core::coverage::CoverageStatus;
    use std::fs;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    fn ctx(home: &std::path::Path) -> CollectorContext {
        CollectorContext {
            home: home.to_path_buf(),
            approved_project_roots: vec![],
            max_entries: 10_000,
        }
    }

    fn write_pkg(dir: &std::path::Path, body: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("package.json"), body).unwrap();
    }

    #[test]
    fn absent_roots_complete_empty() {
        let home = tempdir().unwrap();
        let collector = NodeCollector;
        let (out, cov) = collector.collect(&ctx(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Complete);
        assert_eq!(cov.collector_id, "dev.node");
    }

    #[test]
    fn discovers_runtimes_and_global_packages() {
        let home = tempdir().unwrap();
        let h = home.path();
        fs::create_dir_all(h.join(".nvm/versions/node/v20.11.0")).unwrap();
        fs::create_dir_all(h.join("Library/Application Support/fnm/node-versions/v18.19.0"))
            .unwrap();
        fs::create_dir_all(h.join(".local/share/fnm/node-versions/v22.1.0")).unwrap();
        fs::create_dir_all(h.join(".volta/tools/image/node/16.20.2")).unwrap();
        write_pkg(
            &h.join(".npm-global/lib/node_modules/typescript"),
            r#"{"name":"typescript","version":"5.4.5","dependencies":{"CANARY_DEP":"1.0.0"}}"#,
        );
        write_pkg(
            &h.join(".local/lib/node_modules/@scope/pkg"),
            r#"{"name":"@scope/pkg","version":"1.2.3-beta.1"}"#,
        );

        let (out, cov) = NodeCollector.collect(&ctx(h));
        assert_eq!(cov.status, CoverageStatus::Complete);
        assert_eq!(cov.reason_code, None);

        let runtimes: Vec<_> = out
            .assets
            .iter()
            .filter(|a| a.kind == AssetKind::Runtime)
            .collect();
        assert_eq!(runtimes.len(), 4);
        assert!(runtimes.iter().any(|a| a.source == "nvm"
            && a.version.as_deref() == Some("20.11.0")
            && a.location_label == "node.nvm"));
        assert!(runtimes.iter().any(|a| a.source == "fnm"
            && a.version.as_deref() == Some("18.19.0")
            && a.location_label == "node.fnm.application_support"));
        assert!(runtimes.iter().any(|a| a.source == "fnm"
            && a.version.as_deref() == Some("22.1.0")
            && a.location_label == "node.fnm.local_share"));
        assert!(runtimes.iter().any(|a| a.source == "volta"
            && a.version.as_deref() == Some("16.20.2")
            && a.location_label == "node.volta"));

        let ts = out
            .assets
            .iter()
            .find(|a| a.canonical_name == "typescript")
            .unwrap();
        assert_eq!(ts.kind, AssetKind::Package);
        assert_eq!(ts.ecosystem.as_deref(), Some("npm"));
        assert_eq!(ts.version.as_deref(), Some("5.4.5"));
        assert_eq!(ts.location_label, "npm.global.user");
        assert_eq!(ts.source, "npm.global.user");

        let scoped = out
            .assets
            .iter()
            .find(|a| a.canonical_name == "@scope/pkg")
            .unwrap();
        assert_eq!(scoped.version.as_deref(), Some("1.2.3-beta.1"));
        assert_eq!(scoped.location_label, "npm.global.local");

        // No absolute home path or dependency-only canary leaks.
        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains(h.to_str().unwrap()));
        assert!(!json.contains("CANARY_DEP"));
    }

    #[test]
    fn does_not_recurse_into_nested_node_modules() {
        let home = tempdir().unwrap();
        let pkg = home.path().join(".npm-global/lib/node_modules/top");
        write_pkg(&pkg, r#"{"name":"top","version":"1.0.0"}"#);
        write_pkg(
            &pkg.join("node_modules/transitive"),
            r#"{"name":"transitive","version":"9.9.9"}"#,
        );
        let (out, cov) = NodeCollector.collect(&ctx(home.path()));
        assert_eq!(cov.status, CoverageStatus::Complete);
        assert_eq!(out.assets.len(), 1);
        assert_eq!(out.assets[0].canonical_name, "top");
        assert!(!out.assets.iter().any(|a| a.canonical_name == "transitive"));
    }

    #[test]
    fn symlink_package_and_manifest_rejected_partial() {
        let home = tempdir().unwrap();
        let outside = tempdir().unwrap();
        write_pkg(
            &outside.path().join("outside"),
            r#"{"name":"outside","version":"1.0.0"}"#,
        );
        let nm = home.path().join(".npm-global/lib/node_modules");
        fs::create_dir_all(&nm).unwrap();
        symlink(outside.path().join("outside"), nm.join("linked")).unwrap();
        assert!(nm.join("linked").is_symlink());

        // Manifest that is itself a symlink.
        let real = home.path().join(".npm-global/lib/node_modules/real");
        fs::create_dir_all(&real).unwrap();
        let target = outside.path().join("outside/package.json");
        symlink(&target, real.join("package.json")).unwrap();

        let (out, cov) = NodeCollector.collect(&ctx(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert!(cov.reason_code.unwrap().contains("symlink_rejected"));
    }

    #[test]
    fn malformed_oversized_and_unknown_version_are_partial() {
        let home = tempdir().unwrap();
        let nm = home.path().join(".npm-global/lib/node_modules");
        write_pkg(&nm.join("badjson"), "{not json");
        write_pkg(&nm.join("noversion"), r#"{"name":"noversion"}"#);
        write_pkg(&nm.join("wrongtype"), r#"{"name":123,"version":"1.0.0"}"#);
        let big = format!(
            r#"{{"name":"big","version":"1.0.0","pad":"{}"}}"#,
            "x".repeat(MAX_CONFIG_BYTES as usize + 16)
        );
        write_pkg(&nm.join("big"), &big);

        let (out, cov) = NodeCollector.collect(&ctx(home.path()));
        assert_eq!(cov.status, CoverageStatus::Partial);
        let reasons = cov.reason_code.unwrap();
        assert!(reasons.contains("malformed_metadata"));
        assert!(reasons.contains("unknown_version"));
        assert!(reasons.contains("oversized"));
        let nov = out
            .assets
            .iter()
            .find(|a| a.canonical_name == "noversion")
            .unwrap();
        assert_eq!(nov.version, None);
        assert!(!out.assets.iter().any(|a| a.canonical_name == "big"));
        assert!(!out.assets.iter().any(|a| a.canonical_name == "wrongtype"));
    }

    #[test]
    fn runtime_symlink_and_non_dir_skipped_partial() {
        let home = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::create_dir_all(outside.path().join("v99.0.0")).unwrap();
        let nvm = home.path().join(".nvm/versions/node");
        fs::create_dir_all(&nvm).unwrap();
        symlink(outside.path().join("v99.0.0"), nvm.join("v99.0.0")).unwrap();
        fs::write(nvm.join("v1.0.0"), b"not a dir").unwrap();
        fs::create_dir_all(nvm.join("not-a-version")).unwrap();

        let (out, cov) = NodeCollector.collect(&ctx(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Partial);
        let reasons = cov.reason_code.unwrap();
        assert!(reasons.contains("symlink_rejected"));
        assert!(reasons.contains("malformed_entry"));
        assert!(reasons.contains("invalid_version"));
    }

    #[test]
    fn traversal_like_manifest_names_are_rejected() {
        let home = tempdir().unwrap();
        let nm = home.path().join(".npm-global/lib/node_modules");
        write_pkg(
            &nm.join("traversal"),
            r#"{"name":"../../etc/passwd","version":"1.0.0"}"#,
        );
        write_pkg(
            &nm.join("scoped-evil"),
            r#"{"name":"@scope/../../outside","version":"1.0.0"}"#,
        );
        write_pkg(
            &nm.join("dotname"),
            r#"{"name":".hidden","version":"1.0.0"}"#,
        );

        let (out, cov) = NodeCollector.collect(&ctx(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Partial);
        let reasons = cov.reason_code.unwrap();
        assert!(reasons.contains("invalid_name"));
        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains("passwd"));
        assert!(!json.contains("outside"));
        assert!(!json.contains(home.path().to_str().unwrap()));
    }

    #[test]
    fn entry_cap_marks_partial() {
        let home = tempdir().unwrap();
        let nvm = home.path().join(".nvm/versions/node");
        for v in ["v18.0.0", "v19.0.0", "v20.0.0"] {
            fs::create_dir_all(nvm.join(v)).unwrap();
        }
        let ctx = CollectorContext {
            home: home.path().to_path_buf(),
            approved_project_roots: vec![],
            max_entries: 2,
        };
        let (out, cov) = NodeCollector.collect(&ctx);
        assert!(out.assets.len() <= 2);
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert!(cov.reason_code.unwrap().contains("entry_cap_reached"));
    }
}
