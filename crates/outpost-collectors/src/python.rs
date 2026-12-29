//! `dev.python` collector: uv tool installs, virtualenvs and `.venv`
//! directories inside user-approved project roots. Reads only
//! `*.dist-info/METADATA` headers (Name/Version). Never imports or executes
//! Python, never reads project source.

use crate::fs_safe::{
    FsError, PROJECT_EXCLUDES, find_dist_info_dirs, list_dir_capped, read_file_bounded,
};
use crate::model::{
    CollectorContext, CoverageNotes, DiscoveredAsset, MAX_CONFIG_BYTES, MAX_LABEL_BYTES,
    validate_version,
};
use chrono::Utc;
use outpost_core::{Confidence, asset::AssetKind, coverage::CollectorCoverage};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Output of the Python collector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonOutput {
    pub assets: Vec<DiscoveredAsset>,
}

/// The `dev.python` collector.
#[derive(Clone, Debug, Default)]
pub struct PythonCollector;

/// Directory names never traversed while looking for distribution metadata.
const VENV_EXCLUDES: &[&str] = &["node_modules", ".git", ".cache", "__pycache__", "target"];

impl PythonCollector {
    /// Collector ID per DETECTION_ENGINE_SPEC.md.
    pub const ID: &str = "dev.python";

    /// Collect Python distribution metadata.
    pub fn collect(&self, ctx: &CollectorContext) -> (PythonOutput, CollectorCoverage) {
        let started = Utc::now();
        let mut state = State {
            budget: ctx.entry_cap(),
            used: 0,
            stop: false,
            notes: CoverageNotes::default(),
            assets: Vec::new(),
        };

        // --- uv tools root: ~/.local/share/uv/tools/<tool> ---
        let uv_root = ctx.home.join(".local/share/uv/tools");
        match list_dir_capped(&uv_root, state.remaining()) {
            Err(FsError::NotFound) => {}
            Err(FsError::Symlink) => state.notes.add("symlink_rejected"),
            Err(_) => state.notes.add("uv_tools_unreadable"),
            Ok(listing) => {
                state.used += listing.entries.len();
                if listing.capped {
                    state.notes.add("entry_cap_reached");
                    state.stop = true;
                }
                for entry in listing.entries {
                    if entry.name.starts_with('.') {
                        continue;
                    }
                    if entry.is_symlink() {
                        state.notes.add("symlink_rejected");
                        continue;
                    }
                    if !entry.is_dir() {
                        state.notes.add("malformed_entry");
                        continue;
                    }
                    state.process_venv(&entry.path, "python.uv_tools", "uv");
                }
            }
        }

        // --- ~/.virtualenvs/* ---
        let venvs_root = ctx.home.join(".virtualenvs");
        match list_dir_capped(&venvs_root, state.remaining()) {
            Err(FsError::NotFound) => {}
            Err(FsError::Symlink) => state.notes.add("symlink_rejected"),
            Err(_) => state.notes.add("virtualenvs_unreadable"),
            Ok(listing) => {
                state.used += listing.entries.len();
                if listing.capped {
                    state.notes.add("entry_cap_reached");
                    state.stop = true;
                }
                for entry in listing.entries {
                    if entry.name.starts_with('.') {
                        continue;
                    }
                    if entry.is_symlink() {
                        state.notes.add("symlink_rejected");
                        continue;
                    }
                    if !entry.is_dir() {
                        state.notes.add("malformed_entry");
                        continue;
                    }
                    state.process_venv(&entry.path, "python.virtualenvs", "virtualenv");
                }
            }
        }

        // --- `.venv` directories inside user-approved project roots ---
        for (idx, root) in ctx.approved_project_roots.iter().enumerate() {
            if state.stop {
                break;
            }
            let found = state.project_venvs(root);
            for (j, venv) in found.iter().enumerate() {
                let label = if j == 0 {
                    format!("python.venv.project_root_{idx}")
                } else {
                    format!("python.venv.project_root_{idx}_{j}")
                };
                state.process_venv(venv, &label, "project_venv");
            }
        }

        let mut assets = state.assets;
        assets.sort_by(|a, b| {
            (&a.canonical_name, &a.version, &a.source, &a.location_label).cmp(&(
                &b.canonical_name,
                &b.version,
                &b.source,
                &b.location_label,
            ))
        });
        let coverage = state.notes.finish(
            Self::ID,
            "python.uv_tools,python.virtualenvs,python.project_venvs",
            started,
            None,
        );
        (PythonOutput { assets }, coverage)
    }
}

struct State {
    budget: usize,
    used: usize,
    stop: bool,
    notes: CoverageNotes,
    assets: Vec<DiscoveredAsset>,
}

impl State {
    fn remaining(&self) -> usize {
        self.budget.saturating_sub(self.used)
    }

    fn process_venv(&mut self, root: &Path, label: &str, source: &str) {
        if self.stop {
            return;
        }
        let remaining = self.remaining();
        if remaining == 0 {
            self.notes.add("entry_cap_reached");
            self.stop = true;
            return;
        }
        let search = match find_dist_info_dirs(root, 5, remaining, VENV_EXCLUDES) {
            Ok(s) => s,
            Err(FsError::NotFound) => {
                self.notes.add("unreadable_directory");
                return;
            }
            Err(FsError::Symlink) => {
                self.notes.add("symlink_rejected");
                return;
            }
            Err(_) => {
                self.notes.add("unreadable_directory");
                return;
            }
        };
        self.used += search.visited;
        if search.capped {
            self.notes.add("entry_cap_reached");
            self.stop = true;
        }
        if search.symlink_dist_info_skipped > 0 {
            self.notes.add("symlink_rejected");
        }
        if search.dirs.is_empty() {
            self.notes.add("missing_distribution_metadata");
            return;
        }
        for dist in search.dirs {
            let metadata_path = dist.path.join("METADATA");
            let bytes = match read_file_bounded(&metadata_path, MAX_CONFIG_BYTES) {
                Ok((bytes, _)) => bytes,
                Err(FsError::NotFound) => {
                    self.notes.add("missing_metadata");
                    continue;
                }
                Err(FsError::Symlink) => {
                    self.notes.add("symlink_rejected");
                    continue;
                }
                Err(FsError::Oversized) => {
                    self.notes.add("oversized");
                    continue;
                }
                Err(FsError::NotRegular) => {
                    self.notes.add("malformed_entry");
                    continue;
                }
                Err(FsError::InvalidUtf8) => {
                    self.notes.add("malformed_metadata");
                    continue;
                }
                Err(_) => {
                    self.notes.add("unreadable_metadata");
                    continue;
                }
            };
            let Some((raw_name, raw_version)) = parse_metadata_headers(&bytes) else {
                self.notes.add("malformed_metadata");
                continue;
            };
            let Some(name) = canonicalize_pypi(&raw_name) else {
                self.notes.add("invalid_name");
                continue;
            };
            let version = match raw_version {
                Some(v) => match validate_version(&v) {
                    Some(v) => Some(v),
                    None => {
                        self.notes.add("invalid_version");
                        None
                    }
                },
                None => {
                    self.notes.add("unknown_version");
                    None
                }
            };
            let confidence = if version.is_some() {
                Confidence::High
            } else {
                Confidence::Medium
            };
            self.assets.push(DiscoveredAsset {
                kind: AssetKind::Package,
                ecosystem: Some("pypi".to_string()),
                canonical_name: name,
                version,
                source: source.to_string(),
                location_label: label.to_string(),
                confidence,
            });
        }
    }

    /// Find `.venv` directories inside an approved project root: the root's
    /// direct `.venv`, plus nested ones at bounded depth. Excludes dependency
    /// and cache directories; never follows symlinks.
    fn project_venvs(&mut self, root: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
        let mut first = true;
        while let Some((dir, depth)) = stack.pop() {
            if self.stop {
                break;
            }
            let remaining = self.remaining();
            if remaining == 0 {
                self.notes.add("entry_cap_reached");
                self.stop = true;
                break;
            }
            let listing = match list_dir_capped(&dir, remaining) {
                Ok(l) => l,
                Err(FsError::NotFound) => {
                    if first {
                        self.notes.add("project_root_unavailable");
                    }
                    first = false;
                    continue;
                }
                Err(FsError::Symlink) => {
                    self.notes.add("symlink_rejected");
                    first = false;
                    continue;
                }
                Err(_) => {
                    if first {
                        self.notes.add("project_root_unavailable");
                    }
                    first = false;
                    continue;
                }
            };
            first = false;
            self.used += listing.entries.len();
            if listing.capped {
                self.notes.add("entry_cap_reached");
                self.stop = true;
            }
            for entry in listing.entries {
                if entry.is_symlink() {
                    if entry.name == ".venv" {
                        self.notes.add("symlink_rejected");
                    }
                    continue;
                }
                if !entry.is_dir() {
                    continue;
                }
                if entry.name == ".venv" {
                    found.push(entry.path);
                    continue;
                }
                if entry.name.starts_with('.') || PROJECT_EXCLUDES.contains(&entry.name.as_str()) {
                    continue;
                }
                if depth < 2 {
                    stack.push((entry.path, depth + 1));
                }
            }
        }
        found.sort();
        found
    }
}

/// Parse only the leading RFC-822-style headers of a METADATA file, returning
/// raw `Name` and optional `Version`. Invalid UTF-8 or malformed header lines
/// yield `None` (no guessing).
fn parse_metadata_headers(bytes: &[u8]) -> Option<(String, Option<String>)> {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut scanned = 0usize;
    const HEADER_SCAN_CAP: usize = 64 * 1024;
    for raw_line in bytes.split(|&b| b == b'\n') {
        if scanned > HEADER_SCAN_CAP {
            return None;
        }
        let line = if raw_line.last() == Some(&b'\r') {
            &raw_line[..raw_line.len() - 1]
        } else {
            raw_line
        };
        if line.is_empty() {
            break;
        }
        scanned = scanned.saturating_add(raw_line.len() + 1);
        let text = std::str::from_utf8(line).ok()?;
        if text.starts_with(' ') || text.starts_with('\t') {
            // Folded continuation of the previous header; ignore.
            continue;
        }
        let (key, value) = text.split_once(':')?;
        let key = key.trim();
        let value = value.trim();
        if key.eq_ignore_ascii_case("name") && name.is_none() {
            if value.is_empty() {
                return None;
            }
            name = Some(value.to_string());
        } else if key.eq_ignore_ascii_case("version") && version.is_none() && !value.is_empty() {
            version = Some(value.to_string());
        }
    }
    Some((name?, version))
}

/// PEP 503 normalization: lowercase, runs of `-`, `_`, `.` become `-`.
/// Rejects names that are not plain distribution identifiers.
pub(crate) fn canonicalize_pypi(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.len() > MAX_LABEL_BYTES {
        return None;
    }
    let mut out = String::with_capacity(lower.len());
    let mut in_sep = false;
    for ch in lower.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !in_sep {
                out.push('-');
                in_sep = true;
            }
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch);
            in_sep = false;
        } else {
            return None;
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use outpost_core::coverage::CoverageStatus;
    use std::fs;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    fn ctx_for(home: &Path, roots: Vec<PathBuf>) -> CollectorContext {
        CollectorContext {
            home: home.to_path_buf(),
            approved_project_roots: roots,
            max_entries: 10_000,
        }
    }

    fn write_dist(site: &Path, dir: &str, metadata: &str) {
        let d = site.join(dir);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("METADATA"), metadata).unwrap();
    }

    #[test]
    fn pep503_normalization() {
        assert_eq!(
            canonicalize_pypi("My_Package.Name--X").as_deref(),
            Some("my-package-name-x")
        );
        assert_eq!(
            canonicalize_pypi("zope.interface").as_deref(),
            Some("zope-interface")
        );
        assert_eq!(canonicalize_pypi(".."), Some("-".to_string()));
        assert_eq!(canonicalize_pypi("bad/name"), None);
        assert_eq!(canonicalize_pypi(""), None);
    }

    #[test]
    fn parses_only_headers() {
        let meta =
            b"Metadata-Version: 2.1\nName: Requests\nVersion: 2.31.0\n\nCANARY_SECRET_VALUE_123\n";
        let (n, v) = parse_metadata_headers(meta).unwrap();
        assert_eq!(n, "Requests");
        assert_eq!(v.as_deref(), Some("2.31.0"));
        assert!(parse_metadata_headers(b"Metadata-Version: 2.1\n\nName: x\n").is_none());
        assert!(parse_metadata_headers(b"not a header\n").is_none());
    }

    #[test]
    fn absent_roots_complete_empty() {
        let home = tempdir().unwrap();
        let (out, cov) = PythonCollector.collect(&ctx_for(home.path(), vec![]));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Complete);
        assert_eq!(cov.collector_id, "dev.python");
    }

    #[test]
    fn discovers_uv_virtualenv_and_project_venv_packages() {
        let home = tempdir().unwrap();
        let project = tempdir().unwrap();
        let h = home.path();

        write_dist(
            &h.join(".local/share/uv/tools/ruff/lib/python3.12/site-packages"),
            "ruff-0.4.0.dist-info",
            "Metadata-Version: 2.1\nName: ruff\nVersion: 0.4.0\n\nCANARY_SECRET_VALUE_123\n",
        );
        write_dist(
            &h.join(".virtualenvs/dev/lib/python3.12/site-packages"),
            "Django-5.0.1.dist-info",
            "Name: Django\nVersion: 5.0.1\nRequires-Python: >=3.10\n\n",
        );
        write_dist(
            &project.path().join(".venv/lib/python3.12/site-packages"),
            "typing_extensions-4.11.0.dist-info",
            "Name: typing_extensions\nVersion: 4.11.0\n",
        );

        let (out, cov) = PythonCollector.collect(&ctx_for(h, vec![project.path().to_path_buf()]));
        assert_eq!(
            cov.status,
            CoverageStatus::Complete,
            "{:?}",
            cov.reason_code
        );
        assert_eq!(out.assets.len(), 3);
        assert!(out.assets.iter().all(|a| a.kind == AssetKind::Package));
        assert!(
            out.assets
                .iter()
                .all(|a| a.ecosystem.as_deref() == Some("pypi"))
        );

        let ruff = out
            .assets
            .iter()
            .find(|a| a.canonical_name == "ruff")
            .unwrap();
        assert_eq!(ruff.version.as_deref(), Some("0.4.0"));
        assert_eq!(ruff.source, "uv");
        assert_eq!(ruff.location_label, "python.uv_tools");

        let django = out
            .assets
            .iter()
            .find(|a| a.canonical_name == "django")
            .unwrap();
        assert_eq!(django.source, "virtualenv");
        assert_eq!(django.location_label, "python.virtualenvs");

        let te = out
            .assets
            .iter()
            .find(|a| a.canonical_name == "typing-extensions")
            .unwrap();
        assert_eq!(te.source, "project_venv");
        assert_eq!(te.location_label, "python.venv.project_root_0");

        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains("CANARY_SECRET_VALUE_123"));
        assert!(!json.contains(h.to_str().unwrap()));
        assert!(!json.contains(project.path().to_str().unwrap()));
    }

    #[test]
    fn skips_node_modules_and_symlink_escapes() {
        let home = tempdir().unwrap();
        let project = tempdir().unwrap();
        let outside = tempdir().unwrap();
        write_dist(
            &outside.path().join("site-packages"),
            "escaped-9.9.9.dist-info",
            "Name: escaped\nVersion: 9.9.9\n",
        );
        // Symlinked .venv inside project points outside approved scope.
        symlink(outside.path(), project.path().join(".venv")).unwrap();
        // Dependency directory containing a .venv must not be searched.
        write_dist(
            &project
                .path()
                .join("node_modules/pkg/.venv/lib/python3.12/site-packages"),
            "hidden-1.0.0.dist-info",
            "Name: hidden\nVersion: 1.0.0\n",
        );
        // Symlinked .dist-info inside a real venv is rejected.
        let venv = project.path().join("sub/.venv");
        let site = venv.join("lib/python3.12/site-packages");
        fs::create_dir_all(&site).unwrap();
        symlink(
            outside.path().join("site-packages/escaped-9.9.9.dist-info"),
            site.join("escaped-9.9.9.dist-info"),
        )
        .unwrap();

        let (out, cov) =
            PythonCollector.collect(&ctx_for(home.path(), vec![project.path().to_path_buf()]));
        assert!(out.assets.is_empty(), "assets: {:?}", out.assets);
        assert_eq!(cov.status, CoverageStatus::Partial);
        let reasons = cov.reason_code.unwrap();
        assert!(reasons.contains("symlink_rejected"));
    }

    #[test]
    fn malformed_oversized_and_unknown_version_are_partial() {
        let home = tempdir().unwrap();
        let site = home
            .path()
            .join(".virtualenvs/v1/lib/python3.12/site-packages");
        write_dist(&site, "bad-1.0.dist-info", "Name: bad\nVersion: 1.0\n");
        fs::write(site.join("bad-1.0.dist-info/METADATA"), b"\xff\xfe").unwrap();
        write_dist(&site, "noversion-1.0.dist-info", "Name: noversion\n");
        write_dist(
            &site,
            "missingmeta-1.0.dist-info",
            "Name: missingmeta\nVersion: 1.0\n",
        );
        fs::remove_file(site.join("missingmeta-1.0.dist-info/METADATA")).unwrap();
        // Oversized METADATA (> 5 MiB) rejected before reading.
        let big_dir = site.join("big-1.0.dist-info");
        fs::create_dir_all(&big_dir).unwrap();
        let mut big = b"Name: big\nVersion: 1.0\n\n".to_vec();
        big.resize(MAX_CONFIG_BYTES as usize + 10, b'x');
        fs::write(big_dir.join("METADATA"), &big).unwrap();

        let (out, cov) = PythonCollector.collect(&ctx_for(home.path(), vec![]));
        assert_eq!(cov.status, CoverageStatus::Partial);
        let reasons = cov.reason_code.unwrap();
        assert!(reasons.contains("malformed_metadata"));
        assert!(reasons.contains("unknown_version"));
        assert!(reasons.contains("missing_metadata"));
        assert!(reasons.contains("oversized"));
        let nov = out
            .assets
            .iter()
            .find(|a| a.canonical_name == "noversion")
            .unwrap();
        assert_eq!(nov.version, None);
        assert!(!out.assets.iter().any(|a| a.canonical_name == "big"));
    }

    #[test]
    fn entry_cap_is_partial() {
        let home = tempdir().unwrap();
        let site = home
            .path()
            .join(".virtualenvs/v1/lib/python3.12/site-packages");
        write_dist(&site, "a-1.0.dist-info", "Name: a\nVersion: 1.0\n");

        let ctx = CollectorContext {
            home: home.path().to_path_buf(),
            approved_project_roots: vec![],
            max_entries: 3,
        };
        let (out, cov) = PythonCollector.collect(&ctx);
        assert!(out.assets.len() <= 3);
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert!(cov.reason_code.unwrap().contains("entry_cap_reached"));
    }

    #[test]
    fn missing_approved_project_root_is_partial() {
        let home = tempdir().unwrap();
        let project = tempdir().unwrap();
        let missing = project.path().join("does-not-exist");
        let ctx = CollectorContext {
            home: home.path().to_path_buf(),
            approved_project_roots: vec![missing],
            max_entries: 10_000,
        };
        let (out, cov) = PythonCollector.collect(&ctx);
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert!(
            cov.reason_code
                .unwrap()
                .contains("project_root_unavailable")
        );
    }

    #[test]
    fn empty_venv_is_partial_missing_metadata() {
        let home = tempdir().unwrap();
        fs::create_dir_all(home.path().join(".virtualenvs/v1/lib")).unwrap();
        let (out, cov) = PythonCollector.collect(&ctx_for(home.path(), vec![]));
        assert!(out.assets.is_empty());
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(
            cov.reason_code.as_deref(),
            Some("missing_distribution_metadata")
        );
    }
}
