//! `dev.tools` collector: version-manager install-tree metadata only
//! (mise, asdf, SDKMAN). Directory names are the only input — no binaries
//! are executed and no files are read. Deliberately inventory-only:
//! assets carry no ecosystem, so advisory rules cannot match them
//! (fail-closed) until curated ecosystem mappings exist.

use crate::fs_safe::{FsError, list_dir_capped, lstat};
use crate::model::{
    CollectorContext, CoverageNotes, DiscoveredAsset, is_safe_location_label, validate_name,
    validate_version,
};
use chrono::Utc;
use outpost_core::{Confidence, asset::AssetKind, coverage::CollectorCoverage};
use serde::{Deserialize, Serialize};

/// Output of the tools collector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolsOutput {
    pub assets: Vec<DiscoveredAsset>,
}

/// Default home-relative install roots: (relative path, source/label).
fn default_roots() -> Vec<(std::path::PathBuf, &'static str)> {
    vec![
        (
            std::path::PathBuf::from(".local/share/mise/installs"),
            "tools.mise_installs",
        ),
        (
            std::path::PathBuf::from(".asdf/installs"),
            "tools.asdf_installs",
        ),
        (
            std::path::PathBuf::from(".sdkman/candidates"),
            "tools.sdkman_candidates",
        ),
    ]
}

/// The `dev.tools` collector.
#[derive(Clone, Debug, Default)]
pub struct ToolsCollector {
    /// Optional test override of home-relative roots. `None` uses the
    /// documented mise/asdf/SDKMAN install trees.
    roots: Option<Vec<(std::path::PathBuf, &'static str)>>,
}

impl ToolsCollector {
    /// Collector ID per DETECTION_ENGINE_SPEC.md.
    pub const ID: &str = "dev.tools";

    pub fn new() -> Self {
        Self { roots: None }
    }

    /// Test/fixture constructor with explicit home-relative roots.
    pub fn with_roots(roots: Vec<(std::path::PathBuf, &'static str)>) -> Self {
        Self { roots: Some(roots) }
    }

    /// Collect `<tool>/<version>` directory metadata from install trees.
    pub fn collect(&self, ctx: &CollectorContext) -> (ToolsOutput, CollectorCoverage) {
        let started = Utc::now();
        let mut notes = CoverageNotes::default();
        let mut assets: Vec<DiscoveredAsset> = Vec::new();
        let budget = ctx.entry_cap();
        let mut used = 0usize;
        let mut stop = false;

        let roots = match &self.roots {
            Some(roots) => roots.clone(),
            None => default_roots(),
        };

        for (relative, source) in roots {
            if stop {
                break;
            }
            debug_assert!(is_safe_location_label(source));
            let root = ctx.home.join(&relative);
            match lstat(&root) {
                Err(FsError::NotFound) => continue,
                Err(FsError::Symlink) => {
                    notes.add("tools_root_symlink");
                    continue;
                }
                Err(_) => {
                    notes.add("tools_root_unreadable");
                    continue;
                }
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        notes.add("tools_root_symlink");
                        continue;
                    }
                    if !meta.file_type().is_dir() {
                        notes.add("tools_root_not_directory");
                        continue;
                    }
                }
            }

            let remaining = budget.saturating_sub(used);
            let listing = match list_dir_capped(&root, remaining) {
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
            used += listing.entries.len();
            if listing.capped {
                notes.add("entry_cap_reached");
                stop = true;
            }

            for item in listing.entries {
                if stop {
                    break;
                }
                if item.name.starts_with('.') {
                    continue;
                }
                if item.is_symlink() {
                    // Covers SDKMAN `current` and similar alias links.
                    notes.add("symlink_rejected");
                    continue;
                }
                if !item.is_dir() {
                    notes.add("malformed_entry");
                    continue;
                }
                let Some(tool_name) = validate_name(&item.name) else {
                    notes.add("invalid_name");
                    continue;
                };
                let canonical = tool_name.to_ascii_lowercase();

                let remaining = budget.saturating_sub(used);
                if remaining == 0 {
                    notes.add("entry_cap_reached");
                    stop = true;
                    break;
                }
                let versions = match list_dir_capped(&item.path, remaining) {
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
                used += versions.entries.len();
                if versions.capped {
                    notes.add("entry_cap_reached");
                    stop = true;
                }

                let mut found_version = false;
                for ver in versions.entries {
                    if ver.name.starts_with('.') {
                        continue;
                    }
                    if ver.is_symlink() {
                        notes.add("symlink_rejected");
                        continue;
                    }
                    if !ver.is_dir() {
                        notes.add("malformed_entry");
                        continue;
                    }
                    let Some(version) = validate_version(&ver.name) else {
                        notes.add("invalid_version");
                        continue;
                    };
                    found_version = true;
                    assets.push(DiscoveredAsset {
                        kind: AssetKind::Tool,
                        ecosystem: None,
                        canonical_name: canonical.clone(),
                        version: Some(version),
                        source: source.to_string(),
                        location_label: source.to_string(),
                        confidence: Confidence::High,
                    });
                }
                if !found_version && !stop {
                    notes.add("unknown_version");
                    assets.push(DiscoveredAsset {
                        kind: AssetKind::Tool,
                        ecosystem: None,
                        canonical_name: canonical,
                        version: None,
                        source: source.to_string(),
                        location_label: source.to_string(),
                        confidence: Confidence::Medium,
                    });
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
        let coverage = notes.finish(
            Self::ID,
            "mise.installs,asdf.installs,sdkman.candidates",
            started,
            None,
        );
        (ToolsOutput { assets }, coverage)
    }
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

    fn test_collector() -> ToolsCollector {
        ToolsCollector::with_roots(vec![
            (
                std::path::PathBuf::from(".local/share/mise/installs"),
                "tools.mise_installs",
            ),
            (
                std::path::PathBuf::from(".asdf/installs"),
                "tools.asdf_installs",
            ),
            (
                std::path::PathBuf::from(".sdkman/candidates"),
                "tools.sdkman_candidates",
            ),
        ])
    }

    #[test]
    fn absent_roots_complete_empty() {
        let home = tempdir().unwrap();
        let (out, cov) = test_collector().collect(&ctx_for(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Complete);
        assert_eq!(cov.collector_id, "dev.tools");
        assert!(cov.reason_code.is_none());
    }

    #[test]
    fn reads_mise_asdf_sdkman_versions_symlink_current_skipped() {
        let home = tempdir().unwrap();
        fs::create_dir_all(home.path().join(".local/share/mise/installs/node/20.11.0")).unwrap();
        fs::create_dir_all(home.path().join(".asdf/installs/python/3.12.1")).unwrap();
        fs::create_dir_all(home.path().join(".sdkman/candidates/java/17.0.1-tem")).unwrap();
        // SDKMAN alias link must be skipped, not followed.
        symlink(
            home.path().join(".sdkman/candidates/java/17.0.1-tem"),
            home.path().join(".sdkman/candidates/java/current"),
        )
        .unwrap();

        let (out, cov) = test_collector().collect(&ctx_for(home.path()));
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("symlink_rejected"));
        assert_eq!(out.assets.len(), 3);
        assert!(out.assets.iter().all(|a| a.kind == AssetKind::Tool));
        assert!(out.assets.iter().all(|a| a.ecosystem.is_none()));
        let node = out
            .assets
            .iter()
            .find(|a| a.canonical_name == "node")
            .unwrap();
        assert_eq!(node.version.as_deref(), Some("20.11.0"));
        assert_eq!(node.source, "tools.mise_installs");
        let java = out
            .assets
            .iter()
            .find(|a| a.canonical_name == "java")
            .unwrap();
        assert_eq!(java.version.as_deref(), Some("17.0.1-tem"));

        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains(home.path().to_str().unwrap()));
    }

    #[test]
    fn tool_without_version_dir_is_unknown_version() {
        let home = tempdir().unwrap();
        fs::create_dir_all(home.path().join(".asdf/installs/erlang")).unwrap();
        fs::write(home.path().join(".asdf/installs/erlang/README"), b"x").unwrap();

        let (out, cov) = test_collector().collect(&ctx_for(home.path()));
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert!(cov.reason_code.unwrap().contains("unknown_version"));
        assert_eq!(out.assets.len(), 1);
        assert_eq!(out.assets[0].canonical_name, "erlang");
        assert_eq!(out.assets[0].version, None);
        assert_eq!(out.assets[0].confidence, Confidence::Medium);
    }

    #[test]
    fn symlinked_root_is_partial_and_not_followed() {
        let outside = tempdir().unwrap();
        fs::create_dir_all(outside.path().join("node/20.0.0")).unwrap();
        let home = tempdir().unwrap();
        fs::create_dir_all(home.path().join(".local/share/mise")).unwrap();
        symlink(
            outside.path(),
            home.path().join(".local/share/mise/installs"),
        )
        .unwrap();

        let (out, cov) = test_collector().collect(&ctx_for(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("tools_root_symlink"));
    }

    #[test]
    fn entry_cap_is_bounded_and_partial() {
        let home = tempdir().unwrap();
        for i in 0..10 {
            fs::create_dir_all(
                home.path()
                    .join(format!(".local/share/mise/installs/tool{i}/1.0")),
            )
            .unwrap();
        }
        let ctx = CollectorContext {
            home: home.path().to_path_buf(),
            approved_project_roots: vec![],
            max_entries: 5,
        };
        let (out, cov) = test_collector().collect(&ctx);
        assert!(out.assets.len() <= 5);
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("entry_cap_reached"));
    }
}
