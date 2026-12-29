//! `cred.metadata` collector: metadata-only checks. Never opens, reads or
//! hashes `.env` file contents or SSH private key contents. Uses lstat only.

use crate::fs_safe::{FsError, current_uid, lstat};
use crate::model::{CollectorContext, CoverageNotes};
use chrono::Utc;
use outpost_core::coverage::{CollectorCoverage, CoverageStatus};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;

/// Conventional SSH private key filenames only. Other names are ignored.
pub const SSH_KEY_FILENAMES: [&str; 6] = [
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "id_ecdsa_sk",
    "id_ed25519_sk",
];

/// File owner relative to the current user.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerClass {
    SameUser,
    Other,
    Unknown,
}

/// Metadata for a conventional SSH private key file. No contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyMetadata {
    pub location_label: String,
    pub mode: u32,
    pub owner_class: OwnerClass,
}

/// Metadata for a `.env` directly under an approved project root. No contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvFileMetadata {
    pub location_label: String,
    pub mode: u32,
    pub owner_class: OwnerClass,
}

/// Output of the credential metadata collector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialOutput {
    pub env_files: Vec<EnvFileMetadata>,
    pub ssh_keys: Vec<SshKeyMetadata>,
}

/// The `cred.metadata` collector.
#[derive(Clone, Debug, Default)]
pub struct CredentialCollector;

impl CredentialCollector {
    /// Collector ID per DETECTION_ENGINE_SPEC.md.
    pub const ID: &str = "cred.metadata";

    /// Collect `.env` and SSH private-key file metadata without reading any
    /// file contents.
    pub fn collect(&self, ctx: &CollectorContext) -> (CredentialOutput, CollectorCoverage) {
        let started = Utc::now();
        let mut notes = CoverageNotes::default();
        let mut ssh_keys = Vec::new();
        let mut env_files = Vec::new();
        let scope = "credential.env_metadata,credential.ssh_metadata";

        // --- SSH conventional key filenames: lstat only ---
        let ssh_dir = ctx.home.join(".ssh");
        match lstat(&ssh_dir) {
            Err(FsError::NotFound) => {}
            Err(FsError::Symlink) => notes.add("ssh_dir_symlink_rejected"),
            Err(_) => notes.add("ssh_dir_unreadable"),
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    notes.add("ssh_dir_symlink_rejected");
                } else if !meta.file_type().is_dir() {
                    notes.add("ssh_dir_not_directory");
                } else {
                    for name in SSH_KEY_FILENAMES {
                        let path = ssh_dir.join(name);
                        match lstat(&path) {
                            Err(FsError::NotFound) | Err(FsError::Symlink) => continue,
                            Err(_) => {
                                notes.add("ssh_unreadable");
                            }
                            Ok(meta) => {
                                if meta.file_type().is_symlink() {
                                    notes.add("ssh_symlink_skipped");
                                    continue;
                                }
                                if !meta.file_type().is_file() {
                                    notes.add("ssh_non_regular_skipped");
                                    continue;
                                }
                                ssh_keys.push(SshKeyMetadata {
                                    location_label: format!("ssh.{name}"),
                                    mode: meta.mode() & 0o7777,
                                    owner_class: owner_class(meta.uid()),
                                });
                            }
                        }
                    }
                }
            }
        }

        // --- Approved project root `.env`: lstat only ---
        let has_approved_roots = !ctx.approved_project_roots.is_empty();
        if has_approved_roots {
            for (idx, root) in ctx.approved_project_roots.iter().enumerate() {
                match lstat(root) {
                    Err(FsError::NotFound) => {
                        notes.add("project_root_unavailable");
                        continue;
                    }
                    Err(_) => {
                        notes.add("project_root_unreadable");
                        continue;
                    }
                    Ok(meta) if meta.file_type().is_symlink() => {
                        notes.add("project_root_symlink_rejected");
                        continue;
                    }
                    Ok(meta) if !meta.file_type().is_dir() => {
                        notes.add("project_root_not_directory");
                        continue;
                    }
                    Ok(_) => {}
                }
                let env_path = root.join(".env");
                match lstat(&env_path) {
                    Err(FsError::NotFound) => continue,
                    Err(_) => {
                        notes.add("env_unreadable");
                        continue;
                    }
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            notes.add("env_symlink_skipped");
                            continue;
                        }
                        if !meta.file_type().is_file() {
                            notes.add("env_non_regular_skipped");
                            continue;
                        }
                        env_files.push(EnvFileMetadata {
                            location_label: format!("project_root_{idx}/.env"),
                            mode: meta.mode() & 0o7777,
                            owner_class: owner_class(meta.uid()),
                        });
                    }
                }
            }
        }

        let force = if has_approved_roots {
            None
        } else {
            Some((CoverageStatus::Skipped, "no_approved_project_roots"))
        };
        let coverage = notes.finish(Self::ID, scope, started, force);
        (
            CredentialOutput {
                env_files,
                ssh_keys,
            },
            coverage,
        )
    }
}

fn owner_class(uid: u32) -> OwnerClass {
    match current_uid() {
        Some(current) if uid == current => OwnerClass::SameUser,
        Some(_) => OwnerClass::Other,
        None => OwnerClass::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::tempdir;

    fn ctx_for(home: &std::path::Path, roots: Vec<std::path::PathBuf>) -> CollectorContext {
        CollectorContext {
            home: home.to_path_buf(),
            approved_project_roots: roots,
            max_entries: 10_000,
        }
    }

    #[test]
    fn empty_roots_is_skipped_visible_gap_and_ssh_still_collected() {
        let home = tempdir().unwrap();
        let ssh = home.path().join(".ssh");
        fs::create_dir_all(&ssh).unwrap();
        fs::write(ssh.join("id_ed25519"), "CANARY_SECRET_VALUE_123\n").unwrap();
        fs::set_permissions(ssh.join("id_ed25519"), fs::Permissions::from_mode(0o600)).unwrap();

        let (out, cov) = CredentialCollector.collect(&ctx_for(home.path(), vec![]));
        assert_eq!(cov.status, CoverageStatus::Skipped);
        assert_eq!(
            cov.reason_code.as_deref(),
            Some("no_approved_project_roots")
        );
        assert!(out.env_files.is_empty());
        assert_eq!(out.ssh_keys.len(), 1);
        let key = &out.ssh_keys[0];
        assert_eq!(key.location_label, "ssh.id_ed25519");
        assert_eq!(key.mode, 0o600);
        assert_eq!(key.owner_class, OwnerClass::SameUser);

        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains("CANARY_SECRET_VALUE_123"));
        assert!(!json.contains(home.path().to_str().unwrap()));
        let cov_json = serde_json::to_string(&cov).unwrap();
        assert!(!cov_json.contains("CANARY_SECRET_VALUE_123"));
    }

    #[test]
    fn env_and_ssh_metadata_never_read_contents() {
        let home = tempdir().unwrap();
        let project = tempdir().unwrap();
        let ssh = home.path().join(".ssh");
        fs::create_dir_all(&ssh).unwrap();

        // Mode 000 files: lstat succeeds, open would fail. Collector must
        // still report metadata, proving contents are never opened/read.
        let key = ssh.join("id_rsa");
        fs::write(&key, "CANARY_SSH_KEY_BYTES_123\n").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let key2 = ssh.join("id_ed25519_sk");
        fs::write(&key2, "CANARY_SSH_KEY_BYTES_456\n").unwrap();
        fs::set_permissions(&key2, fs::Permissions::from_mode(0o644)).unwrap();
        // Non-conventional filename is ignored.
        fs::write(ssh.join("notes.txt"), "CANARY_UNCONVENTIONAL_789").unwrap();

        let env_path = project.path().join(".env");
        fs::write(&env_path, "API_TOKEN=CANARY_ENV_FILE_VALUE_123\n").unwrap();
        fs::set_permissions(&env_path, fs::Permissions::from_mode(0o644)).unwrap();

        // If running as root, mode 000 is still readable by open(); the
        // canary-absence assertions below still prove projection safety.
        if current_uid() != Some(0) {
            fs::set_permissions(&key, fs::Permissions::from_mode(0o000)).unwrap();
            fs::set_permissions(&env_path, fs::Permissions::from_mode(0o000)).unwrap();
        }

        let (out, cov) =
            CredentialCollector.collect(&ctx_for(home.path(), vec![project.path().to_path_buf()]));
        assert_eq!(
            cov.status,
            CoverageStatus::Complete,
            "{:?}",
            cov.reason_code
        );
        assert_eq!(out.ssh_keys.len(), 2);
        assert_eq!(out.env_files.len(), 1);

        let env = &out.env_files[0];
        assert_eq!(env.location_label, "project_root_0/.env");
        if current_uid() != Some(0) {
            assert_eq!(env.mode, 0o000);
            let rsa = out
                .ssh_keys
                .iter()
                .find(|k| k.location_label == "ssh.id_rsa")
                .unwrap();
            assert_eq!(rsa.mode, 0o000);
        }
        assert_eq!(env.owner_class, OwnerClass::SameUser);
        let ed = out
            .ssh_keys
            .iter()
            .find(|k| k.location_label == "ssh.id_ed25519_sk")
            .unwrap();
        assert_eq!(ed.mode, 0o644);
        assert_eq!(ed.owner_class, OwnerClass::SameUser);

        let json = serde_json::to_string(&out).unwrap();
        let cov_json = serde_json::to_string(&cov).unwrap();
        for blob in [&json, &cov_json] {
            for canary in [
                "CANARY_SSH_KEY_BYTES_123",
                "CANARY_SSH_KEY_BYTES_456",
                "CANARY_UNCONVENTIONAL_789",
                "CANARY_ENV_FILE_VALUE_123",
                "API_TOKEN",
            ] {
                assert!(!blob.contains(canary), "canary leaked: {canary}");
            }
            assert!(!blob.contains(home.path().to_str().unwrap()));
            assert!(!blob.contains(project.path().to_str().unwrap()));
        }

        // Restore permissions so tempdir cleanup always succeeds.
        let _ = fs::set_permissions(&key, fs::Permissions::from_mode(0o600));
        let _ = fs::set_permissions(&env_path, fs::Permissions::from_mode(0o600));
    }

    #[test]
    fn symlinks_special_files_and_unexpected_shapes_are_partial() {
        let home = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let ssh = home.path().join(".ssh");
        fs::create_dir_all(&ssh).unwrap();
        // Symlinked private key points outside and must not be followed.
        fs::write(outside.path().join("real_key"), "CANARY_EXTERNAL_KEY").unwrap();
        symlink(outside.path().join("real_key"), ssh.join("id_dsa")).unwrap();
        // FIFO with conventional key name must be rejected as non-regular.
        let fifo = ssh.join("id_ecdsa");
        let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");

        let project = tempdir().unwrap();
        // .env symlink to outside secret.
        let secret = outside.path().join("env_secret");
        fs::write(&secret, "CANARY_ENV_SYMLINK_TARGET").unwrap();
        symlink(&secret, project.path().join(".env")).unwrap();

        let (out, cov) =
            CredentialCollector.collect(&ctx_for(home.path(), vec![project.path().to_path_buf()]));
        assert!(out.ssh_keys.is_empty());
        assert!(out.env_files.is_empty());
        assert_eq!(cov.status, CoverageStatus::Partial);
        let reasons = cov.reason_code.clone().unwrap();
        assert!(reasons.contains("ssh_symlink_skipped"));
        assert!(reasons.contains("ssh_non_regular_skipped"));
        assert!(reasons.contains("env_symlink_skipped"));
        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains("CANARY"));
        assert!(!reasons.contains("CANARY"));
    }

    #[test]
    fn symlinked_ssh_dir_is_rejected() {
        let home = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::write(outside.path().join("id_rsa"), "CANARY_OUTSIDE").unwrap();
        symlink(outside.path(), home.path().join(".ssh")).unwrap();
        let project = tempdir().unwrap();
        let (out, cov) =
            CredentialCollector.collect(&ctx_for(home.path(), vec![project.path().to_path_buf()]));
        assert!(out.ssh_keys.is_empty());
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("ssh_dir_symlink_rejected"));
    }

    #[test]
    fn dir_named_env_is_non_regular_and_multiple_roots_indexed() {
        let home = tempdir().unwrap();
        let p0 = tempdir().unwrap();
        let p1 = tempdir().unwrap();
        let p2 = tempdir().unwrap();
        fs::create_dir(p0.path().join(".env")).unwrap();
        fs::write(p1.path().join(".env"), "A=CANARY_VALUE").unwrap();
        fs::set_permissions(p1.path().join(".env"), fs::Permissions::from_mode(0o640)).unwrap();
        // p2 has no .env at all; that is not an issue.
        let (out, cov) = CredentialCollector.collect(&ctx_for(
            home.path(),
            vec![
                p0.path().to_path_buf(),
                p1.path().to_path_buf(),
                p2.path().to_path_buf(),
            ],
        ));
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("env_non_regular_skipped"));
        assert_eq!(out.env_files.len(), 1);
        assert_eq!(out.env_files[0].location_label, "project_root_1/.env");
        assert_eq!(out.env_files[0].mode, 0o640);
        let json = serde_json::to_string(&out).unwrap();
        assert!(!json.contains("CANARY_VALUE"));
    }

    #[test]
    fn missing_approved_root_is_partial() {
        let home = tempdir().unwrap();
        let project = tempdir().unwrap();
        let missing = project.path().join("nope");
        let (out, cov) = CredentialCollector.collect(&ctx_for(home.path(), vec![missing]));
        assert!(out.env_files.is_empty());
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("project_root_unavailable"));
    }
}
