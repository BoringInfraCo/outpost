//! `dev.homebrew` collector: known prefix Cellar/Caskroom directory metadata
//! only. No `brew` execution, no formula source files read.

use crate::fs_safe::{FsError, list_dir_capped, lstat};
use crate::model::{
    CollectorContext, CoverageNotes, DiscoveredAsset, is_safe_location_label, validate_name,
};
use chrono::Utc;
use outpost_core::{Confidence, asset::AssetKind, coverage::CollectorCoverage};
use serde::{Deserialize, Serialize};

/// Output of the Homebrew collector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomebrewOutput {
    pub assets: Vec<DiscoveredAsset>,
}

/// The `dev.homebrew` collector.
#[derive(Clone, Debug, Default)]
pub struct HomebrewCollector {
    /// Optional test override of (prefix path, location label). `None` uses
    /// the documented known prefixes.
    roots: Option<Vec<(std::path::PathBuf, &'static str)>>,
}

impl HomebrewCollector {
    /// Collector ID per DETECTION_ENGINE_SPEC.md.
    pub const ID: &str = "dev.homebrew";

    /// Collector using the documented known Homebrew prefixes:
    /// `~/.homebrew`, `/opt/homebrew`, `/usr/local`.
    pub fn new() -> Self {
        Self { roots: None }
    }

    /// Test/fixture constructor with explicit prefix roots and labels.
    pub fn with_roots(roots: Vec<(std::path::PathBuf, &'static str)>) -> Self {
        Self { roots: Some(roots) }
    }

    /// Collect formula and cask directory metadata.
    pub fn collect(&self, ctx: &CollectorContext) -> (HomebrewOutput, CollectorCoverage) {
        let started = Utc::now();
        let mut notes = CoverageNotes::default();
        let mut assets: Vec<DiscoveredAsset> = Vec::new();
        let budget = ctx.entry_cap();
        let mut used = 0usize;
        let mut stop = false;

        let roots: Vec<(std::path::PathBuf, &'static str)> = match &self.roots {
            Some(roots) => roots.clone(),
            None => vec![
                (ctx.home.join(".homebrew"), "homebrew.cellar.user"),
                ("/opt/homebrew".into(), "homebrew.cellar.opt"),
                ("/usr/local".into(), "homebrew.cellar.usr_local"),
            ],
        };

        for (root, label) in roots {
            if stop {
                break;
            }
            debug_assert!(is_safe_location_label(label));
            match lstat(&root) {
                Err(FsError::NotFound) => continue,
                Err(FsError::Symlink) => {
                    notes.add("homebrew_root_symlink");
                    continue;
                }
                Err(_) => {
                    notes.add("homebrew_root_unreadable");
                    continue;
                }
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        notes.add("homebrew_root_symlink");
                        continue;
                    }
                    if !meta.file_type().is_dir() {
                        notes.add("homebrew_root_not_directory");
                        continue;
                    }
                }
            }

            for (subdir, source) in [
                ("Cellar", "homebrew.cellar"),
                ("Caskroom", "homebrew.caskroom"),
            ] {
                if stop {
                    break;
                }
                let sub_path = root.join(subdir);
                match lstat(&sub_path) {
                    Err(FsError::NotFound) => continue,
                    Err(FsError::Symlink) => {
                        notes.add("symlink_rejected");
                        continue;
                    }
                    Err(_) => {
                        notes.add("unreadable_directory");
                        continue;
                    }
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            notes.add("symlink_rejected");
                            continue;
                        }
                        if !meta.file_type().is_dir() {
                            notes.add("malformed_entry");
                            continue;
                        }
                    }
                }

                let remaining = budget.saturating_sub(used);
                let listing = match list_dir_capped(&sub_path, remaining) {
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
                        notes.add("symlink_rejected");
                        continue;
                    }
                    if !item.is_dir() {
                        notes.add("malformed_entry");
                        continue;
                    }
                    let Some(pkg_name) = validate_name(&item.name) else {
                        notes.add("invalid_name");
                        continue;
                    };
                    let canonical = pkg_name.to_ascii_lowercase();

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
                        let Some(version) = validate_name(&ver.name) else {
                            notes.add("invalid_version");
                            continue;
                        };
                        found_version = true;
                        assets.push(DiscoveredAsset {
                            kind: AssetKind::Package,
                            ecosystem: Some("homebrew".to_string()),
                            canonical_name: canonical.clone(),
                            version: Some(version),
                            source: source.to_string(),
                            location_label: label.to_string(),
                            confidence: Confidence::High,
                        });
                    }
                    if !found_version && !stop {
                        notes.add("unknown_version");
                        assets.push(DiscoveredAsset {
                            kind: AssetKind::Package,
                            ecosystem: Some("homebrew".to_string()),
                            canonical_name: canonical,
                            version: None,
                            source: source.to_string(),
                            location_label: label.to_string(),
                            confidence: Confidence::Medium,
                        });
                    }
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
        let coverage = notes.finish(Self::ID, "homebrew.cellar,caskroom", started, None);
        (HomebrewOutput { assets }, coverage)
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

    #[test]
    fn absent_roots_complete_empty() {
        let home = tempdir().unwrap();
        // Explicit nonexistent root keeps this test hermetic (no real /opt or
        // /usr/local Homebrew prefixes on the test machine).
        let collector = HomebrewCollector::with_roots(vec![(
            home.path().join("no-homebrew-prefix"),
            "homebrew.cellar.user",
        )]);
        let (out, cov) = collector.collect(&ctx_for(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Complete);
        assert_eq!(cov.collector_id, "dev.homebrew");
        assert!(cov.reason_code.is_none());
    }

    #[test]
    fn reads_cellar_and_caskroom_versions_with_labels() {
        let root = tempdir().unwrap();
        fs::create_dir_all(root.path().join("Cellar/jq/1.7.1")).unwrap();
        fs::create_dir_all(root.path().join("Cellar/jq/1.6")).unwrap();
        fs::create_dir_all(root.path().join("Caskroom/firefox/128.0")).unwrap();

        let collector = HomebrewCollector::with_roots(vec![(
            root.path().to_path_buf(),
            "homebrew.cellar.user",
        )]);
        let home = tempdir().unwrap();
        let (out, cov) = collector.collect(&ctx_for(home.path()));
        assert_eq!(cov.status, CoverageStatus::Complete);
        assert_eq!(out.assets.len(), 3);
        assert!(out.assets.iter().all(|a| a.kind == AssetKind::Package));
        assert!(
            out.assets
                .iter()
                .all(|a| a.ecosystem.as_deref() == Some("homebrew"))
        );
        assert!(
            out.assets
                .iter()
                .all(|a| a.location_label == "homebrew.cellar.user")
        );
        let jq: Vec<_> = out
            .assets
            .iter()
            .filter(|a| a.canonical_name == "jq")
            .collect();
        assert_eq!(jq.len(), 2);
        assert!(jq.iter().any(|a| a.version.as_deref() == Some("1.7.1")));
        assert!(jq.iter().any(|a| a.version.as_deref() == Some("1.6")));
        let cask = out
            .assets
            .iter()
            .find(|a| a.canonical_name == "firefox")
            .unwrap();
        assert_eq!(cask.source, "homebrew.caskroom");
        assert_eq!(cask.version.as_deref(), Some("128.0"));

        // Serialized output never contains absolute paths.
        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains(root.path().to_str().unwrap()));
        assert!(!json.contains(home.path().to_str().unwrap()));
    }

    #[test]
    fn symlinked_root_and_entries_are_partial_and_not_followed() {
        let outside = tempdir().unwrap();
        fs::create_dir_all(outside.path().join("Cellar/evil/9.9.9")).unwrap();

        let root = tempdir().unwrap();
        let link_root = root.path().join("linked");
        symlink(outside.path(), &link_root).unwrap();
        let collector = HomebrewCollector::with_roots(vec![(link_root, "homebrew.cellar.user")]);
        let home = tempdir().unwrap();
        let (out, cov) = collector.collect(&ctx_for(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("homebrew_root_symlink"));

        // Symlinked formula entry inside a real root is skipped.
        let real_root = tempdir().unwrap();
        fs::create_dir_all(real_root.path().join("Cellar")).unwrap();
        symlink(
            outside.path().join("Cellar/evil"),
            real_root.path().join("Cellar/evil"),
        )
        .unwrap();
        let collector = HomebrewCollector::with_roots(vec![(
            real_root.path().to_path_buf(),
            "homebrew.cellar.user",
        )]);
        let (out, cov) = collector.collect(&ctx_for(home.path()));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("symlink_rejected"));
    }

    #[test]
    fn malformed_entries_and_unknown_version_are_partial() {
        let root = tempdir().unwrap();
        // Formula directory with only a file version => unknown version.
        fs::create_dir_all(root.path().join("Cellar/noversion")).unwrap();
        fs::write(root.path().join("Cellar/noversion/README"), b"x").unwrap();
        // File where a formula directory is expected => malformed.
        fs::write(root.path().join("Cellar/stray"), b"x").unwrap();
        fs::create_dir_all(root.path().join("Caskroom")).unwrap();
        // Version with control/overlong name is rejected.
        let long = "1".repeat(200);
        fs::create_dir_all(root.path().join("Caskroom/c").join(long)).unwrap();

        let collector = HomebrewCollector::with_roots(vec![(
            root.path().to_path_buf(),
            "homebrew.cellar.user",
        )]);
        let home = tempdir().unwrap();
        let (out, cov) = collector.collect(&ctx_for(home.path()));
        assert_eq!(cov.status, CoverageStatus::Partial);
        let reasons = cov.reason_code.unwrap();
        assert!(reasons.contains("malformed_entry"));
        assert!(reasons.contains("unknown_version"));
        assert!(reasons.contains("invalid_version"));
        let nov = out
            .assets
            .iter()
            .find(|a| a.canonical_name == "noversion")
            .unwrap();
        assert_eq!(nov.version, None);
    }

    #[test]
    fn entry_cap_is_bounded_and_partial() {
        let root = tempdir().unwrap();
        for i in 0..10 {
            fs::create_dir_all(root.path().join(format!("Cellar/f{i}/1.0"))).unwrap();
        }
        let collector = HomebrewCollector::with_roots(vec![(
            root.path().to_path_buf(),
            "homebrew.cellar.user",
        )]);
        let home = tempdir().unwrap();
        let ctx = CollectorContext {
            home: home.path().to_path_buf(),
            approved_project_roots: vec![],
            max_entries: 5,
        };
        let (out, cov) = collector.collect(&ctx);
        assert!(out.assets.len() <= 5);
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("entry_cap_reached"));
    }
}
