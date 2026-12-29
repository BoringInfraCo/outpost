//! Bounded, no-follow filesystem helpers.
//!
//! Security invariants (SECURITY_AND_PRIVACY.md "Collector -> filesystem"):
//! allowlisted roots only, no-follow opens, fd metadata verified against
//! lstat, regular files only, same-owner only, bounded reads and walks,
//! symlinks and special files rejected.

use std::fs::{Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Maximum bytes read from any single config/metadata file (5 MiB).
pub const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;
/// Excluded directory names when walking arbitrary project directories.
pub const PROJECT_EXCLUDES: &[&str] = &[
    "node_modules",
    ".git",
    ".cache",
    "Cache",
    "Caches",
    "caches",
    "target",
    "__pycache__",
    ".npm",
    ".cargo",
    ".rustup",
    ".venv", // callers searching for .venv use their own list
];

#[derive(Debug)]
pub enum FsError {
    NotFound,
    Symlink,
    NotRegular,
    NotDirectory,
    NotOwner,
    Oversized,
    InvalidUtf8,
    EntryCap,
    Changed,
    Io(io::Error),
}

impl FsError {
    pub fn reason_code(&self) -> &'static str {
        match self {
            FsError::NotFound => "not_found",
            FsError::Symlink => "symlink_rejected",
            FsError::NotRegular => "not_regular_file",
            FsError::NotDirectory => "not_directory",
            FsError::NotOwner => "not_owned_by_user",
            FsError::Oversized => "oversized",
            FsError::InvalidUtf8 => "invalid_utf8",
            FsError::EntryCap => "entry_cap_reached",
            FsError::Changed => "file_changed_during_read",
            FsError::Io(_) => "io_error",
        }
    }

    pub fn from_io(err: io::Error) -> Self {
        match err.raw_os_error() {
            Some(code) if code == libc::ELOOP || code == libc::EMLINK => FsError::Symlink,
            Some(code) if code == libc::ENOENT => FsError::NotFound,
            Some(code) if code == libc::ENOTDIR => FsError::NotDirectory,
            _ => FsError::Io(err),
        }
    }
}

/// Current effective UID. The only `unsafe` in this crate: a documented,
/// argument-free libc query with no memory access.
pub(crate) fn current_uid() -> Option<u32> {
    #[allow(unsafe_code)]
    // SAFETY: `geteuid` takes no arguments and reads no user memory.
    unsafe {
        Some(libc::geteuid())
    }
}

fn check_owner_same_user(meta: &Metadata) -> Result<(), FsError> {
    match current_uid() {
        Some(uid) if meta.uid() != uid => Err(FsError::NotOwner),
        _ => Ok(()),
    }
}

/// lstat without following the final path component.
pub fn lstat(path: &Path) -> Result<Metadata, FsError> {
    std::fs::symlink_metadata(path).map_err(FsError::from_io)
}

/// Open a regular same-user file without following a final symlink, verify
/// the descriptor metadata against lstat, and read at most `max_bytes`.
pub fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<(Vec<u8>, Metadata), FsError> {
    let pre = lstat(path)?;
    if pre.file_type().is_symlink() {
        return Err(FsError::Symlink);
    }
    if !pre.file_type().is_file() {
        return Err(FsError::NotRegular);
    }
    check_owner_same_user(&pre)?;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(FsError::from_io)?;

    let meta = file.metadata().map_err(FsError::from_io)?;
    if !meta.file_type().is_file() {
        return Err(FsError::NotRegular);
    }
    check_owner_same_user(&meta)?;
    if meta.dev() != pre.dev() || meta.ino() != pre.ino() {
        return Err(FsError::Changed);
    }
    if meta.len() > max_bytes {
        return Err(FsError::Oversized);
    }

    let mut bytes = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut bytes).map_err(FsError::from_io)?;
    if bytes.len() as u64 > max_bytes {
        return Err(FsError::Oversized);
    }
    Ok((bytes, meta))
}

/// Read a bounded UTF-8 file.
pub fn read_text_bounded(path: &Path, max_bytes: u64) -> Result<String, FsError> {
    let (bytes, _) = read_file_bounded(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|_| FsError::InvalidUtf8)
}

/// One directory entry listed without following symlinks.
#[derive(Clone, Debug)]
pub struct DirEntryInfo {
    pub name: String,
    pub path: PathBuf,
    pub file_type: std::fs::FileType,
}

impl DirEntryInfo {
    pub fn is_symlink(&self) -> bool {
        self.file_type.is_symlink()
    }
    pub fn is_dir(&self) -> bool {
        self.file_type.is_dir()
    }
    pub fn is_file(&self) -> bool {
        self.file_type.is_file()
    }
}

/// Bounded, sorted directory listing. Rejects symlinked or non-directory or
/// other-user directories. Returns `capped = true` (without error) when the
/// entry cap is exceeded.
#[derive(Clone, Debug)]
pub struct DirListing {
    pub entries: Vec<DirEntryInfo>,
    pub capped: bool,
    pub invalid_names: usize,
}

pub fn list_dir_capped(dir: &Path, max_entries: usize) -> Result<DirListing, FsError> {
    let meta = lstat(dir)?;
    if meta.file_type().is_symlink() {
        return Err(FsError::Symlink);
    }
    if !meta.file_type().is_dir() {
        return Err(FsError::NotDirectory);
    }
    check_owner_same_user(&meta)?;

    let read_dir = std::fs::read_dir(dir).map_err(FsError::from_io)?;
    let cap = max_entries.max(1);
    let mut entries = Vec::new();
    let mut capped = false;
    let mut invalid_names = 0usize;
    for item in read_dir {
        if entries.len() >= cap {
            capped = true;
            break;
        }
        let entry = match item {
            Ok(e) => e,
            Err(_) => {
                invalid_names += 1;
                continue;
            }
        };
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => {
                invalid_names += 1;
                continue;
            }
        };
        let name = match entry.file_name().into_string() {
            Ok(n) => n,
            Err(_) => {
                invalid_names += 1;
                continue;
            }
        };
        entries.push(DirEntryInfo {
            name,
            path: entry.path(),
            file_type,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(DirListing {
        entries,
        capped,
        invalid_names,
    })
}

/// Entry discovered by `walk_bounded`.
#[derive(Clone, Debug)]
pub struct WalkEntry {
    pub path: PathBuf,
    pub relative: PathBuf,
    pub is_dir: bool,
}

#[derive(Clone, Debug)]
pub struct WalkOptions<'a> {
    /// Maximum depth below root (root children are depth 1).
    pub max_depth: usize,
    pub max_entries: usize,
    pub excluded_dirs: &'a [&'a str],
}

#[derive(Clone, Debug, Default)]
pub struct WalkResult {
    pub entries: Vec<WalkEntry>,
    pub capped: bool,
    pub symlinks_skipped: usize,
    pub unreadable_dirs: usize,
}

/// Bounded iterative walk. Never follows symlinks, never descends into
/// excluded names, caps total entries and depth.
pub fn walk_bounded(root: &Path, opts: &WalkOptions<'_>) -> Result<WalkResult, FsError> {
    let root_meta = lstat(root)?;
    if root_meta.file_type().is_symlink() {
        return Err(FsError::Symlink);
    }
    if !root_meta.file_type().is_dir() {
        return Err(FsError::NotDirectory);
    }
    check_owner_same_user(&root_meta)?;

    let mut result = WalkResult::default();
    // Stack of directories to inspect: (path, relative, depth).
    let mut stack: Vec<(PathBuf, PathBuf, usize)> = vec![(root.to_path_buf(), PathBuf::new(), 0)];
    let cap = opts.max_entries.max(1);

    while let Some((dir, rel, depth)) = stack.pop() {
        if depth >= opts.max_depth {
            continue;
        }
        let sub_cap = cap.saturating_sub(result.entries.len());
        let listing = match list_dir_capped(&dir, sub_cap.max(1)) {
            Ok(l) => l,
            Err(FsError::NotFound) => continue,
            Err(_) => {
                result.unreadable_dirs += 1;
                continue;
            }
        };
        for entry in listing.entries {
            if result.entries.len() >= cap {
                result.capped = true;
                break;
            }
            if entry.is_symlink() {
                result.symlinks_skipped += 1;
                continue;
            }
            if !entry.is_dir() && !entry.is_file() {
                // FIFOs, sockets, devices: skip.
                continue;
            }
            if entry.is_dir() && opts.excluded_dirs.contains(&entry.name.as_str()) {
                continue;
            }
            // Count every visited entry toward the cap.
            let entry_rel = rel.join(&entry.name);
            result.entries.push(WalkEntry {
                path: entry.path.clone(),
                relative: entry_rel.clone(),
                is_dir: entry.is_dir(),
            });
            if entry.is_dir() {
                stack.push((entry.path, entry_rel, depth + 1));
            }
        }
        if listing.capped {
            result.capped = true;
        }
        if result.capped {
            break;
        }
    }
    Ok(result)
}

/// A `.dist-info` directory candidate found while searching a venv/root.
#[derive(Clone, Debug)]
pub struct DistInfoDir {
    pub path: PathBuf,
}

/// Result of a bounded `.dist-info` search.
#[derive(Clone, Debug, Default)]
pub struct DistInfoSearch {
    pub dirs: Vec<DistInfoDir>,
    pub capped: bool,
    /// Count of symlinked `*.dist-info` entries skipped.
    pub symlink_dist_info_skipped: usize,
    /// Total directory entries visited (for the caller's entry budget).
    pub visited: usize,
}

/// Specialized bounded search for `*.dist-info` directories, without
/// descending into them and without following symlinks. Skips excluded dirs.
pub fn find_dist_info_dirs(
    root: &Path,
    max_depth: usize,
    max_entries: usize,
    excluded_dirs: &[&str],
) -> Result<DistInfoSearch, FsError> {
    let root_meta = lstat(root)?;
    if root_meta.file_type().is_symlink() {
        return Err(FsError::Symlink);
    }
    if !root_meta.file_type().is_dir() {
        return Err(FsError::NotDirectory);
    }
    check_owner_same_user(&root_meta)?;

    let cap = max_entries.max(1);
    let mut result = DistInfoSearch::default();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 1)];

    while let Some((dir, depth)) = stack.pop() {
        if depth > max_depth {
            continue;
        }
        let remaining = cap.saturating_sub(result.visited);
        if remaining == 0 {
            result.capped = true;
            break;
        }
        let listing = match list_dir_capped(&dir, remaining) {
            Ok(l) => l,
            Err(FsError::NotFound) => continue,
            Err(_) => continue,
        };
        for entry in listing.entries {
            if result.visited >= cap {
                result.capped = true;
                break;
            }
            result.visited += 1;
            if entry.name.ends_with(".dist-info") && entry.is_symlink() {
                result.symlink_dist_info_skipped += 1;
                continue;
            }
            if entry.is_symlink() {
                continue;
            }
            if !entry.is_dir() {
                continue;
            }
            if entry.name.ends_with(".dist-info") {
                result.dirs.push(DistInfoDir { path: entry.path });
                continue;
            }
            if excluded_dirs.contains(&entry.name.as_str()) {
                continue;
            }
            if depth < max_depth {
                stack.push((entry.path, depth + 1));
            }
        }
        if listing.capped {
            result.capped = true;
        }
        if result.capped {
            break;
        }
    }
    result.dirs.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn reads_regular_same_user_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ok.txt");
        fs::write(&path, b"hello").unwrap();
        let (bytes, meta) = read_file_bounded(&path, 1024).unwrap();
        assert_eq!(bytes, b"hello");
        assert!(meta.is_file());
    }

    #[test]
    fn rejects_symlink_escape() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, b"CANARY_SECRET_VALUE_123").unwrap();
        let link = dir.path().join("link.txt");
        symlink(&secret, &link).unwrap();
        match read_file_bounded(&link, 1024) {
            Err(FsError::Symlink) => {}
            other => panic!("expected symlink rejection, got {other:?}"),
        }
    }

    #[test]
    fn rejects_fifo_and_directories() {
        let dir = tempdir().unwrap();
        let fifo = dir.path().join("pipe");
        let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");
        match read_file_bounded(&fifo, 1024) {
            Err(FsError::NotRegular) => {}
            other => panic!("expected non-regular rejection, got {other:?}"),
        }
        match read_file_bounded(dir.path(), 1024) {
            Err(FsError::NotRegular) => {}
            other => panic!("expected directory rejection, got {other:?}"),
        }
    }

    #[test]
    fn rejects_oversized_file_before_reading() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("big.txt");
        fs::write(&path, vec![b'a'; 2048]).unwrap();
        match read_file_bounded(&path, 1024) {
            Err(FsError::Oversized) => {}
            other => panic!("expected oversized rejection, got {other:?}"),
        }
    }

    #[test]
    fn rejects_invalid_utf8() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.txt");
        fs::write(&path, [0xff, 0xfe, 0xfd]).unwrap();
        match read_text_bounded(&path, 1024) {
            Err(FsError::InvalidUtf8) => {}
            other => panic!("expected invalid utf8, got {other:?}"),
        }
    }

    #[test]
    fn rejects_unreadable_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("noread.txt");
        fs::write(&path, b"data").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        // Owner non-root cannot open mode 000. Skip when running as root.
        if current_uid() != Some(0) {
            assert!(matches!(
                read_file_bounded(&path, 1024),
                Err(FsError::Io(_))
            ));
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn walk_skips_symlinks_excludes_and_caps() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::write(outside.path().join("target.txt"), b"x").unwrap();
        fs::create_dir_all(dir.path().join("sub/deep")).unwrap();
        fs::write(dir.path().join("sub/deep/file.txt"), b"x").unwrap();
        fs::create_dir_all(dir.path().join("node_modules/pkg")).unwrap();
        fs::write(dir.path().join("node_modules/pkg/index.js"), b"x").unwrap();
        symlink(outside.path(), dir.path().join("escape")).unwrap();

        let opts = WalkOptions {
            max_depth: 5,
            max_entries: 100,
            excluded_dirs: PROJECT_EXCLUDES,
        };
        let res = walk_bounded(dir.path(), &opts).unwrap();
        assert!(!res.capped);
        assert_eq!(res.symlinks_skipped, 1);
        assert!(
            !res.entries
                .iter()
                .any(|e| e.relative.to_string_lossy().contains("node_modules"))
        );
        assert!(
            !res.entries
                .iter()
                .any(|e| e.relative.to_string_lossy().starts_with("escape"))
        );
        assert!(
            res.entries
                .iter()
                .any(|e| e.relative.ends_with("sub/deep/file.txt"))
        );

        // Depth cap stops traversal (max_depth=1 only lists root entries).
        let shallow = walk_bounded(
            dir.path(),
            &WalkOptions {
                max_depth: 1,
                max_entries: 100,
                excluded_dirs: PROJECT_EXCLUDES,
            },
        )
        .unwrap();
        assert!(
            !shallow
                .entries
                .iter()
                .any(|e| e.relative.ends_with("file.txt"))
        );

        // Entry cap marks capped rather than growing unbounded.
        let capped = walk_bounded(
            dir.path(),
            &WalkOptions {
                max_depth: 5,
                max_entries: 2,
                excluded_dirs: PROJECT_EXCLUDES,
            },
        )
        .unwrap();
        assert!(capped.capped);
        assert!(capped.entries.len() <= 2);
    }

    #[test]
    fn list_dir_rejects_symlinked_dir() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let link = dir.path().join("linkdir");
        symlink(outside.path(), &link).unwrap();
        assert!(matches!(list_dir_capped(&link, 10), Err(FsError::Symlink)));
    }
}
