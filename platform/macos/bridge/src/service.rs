//! SMAppService background-agent registration (macOS 13+).
//!
//! The packaged app registers its bundled LaunchAgent
//! (`Contents/Library/LaunchAgents/co.boringinfra.outpost.daemon.plist`)
//! through `SMAppService.agentServiceWithPlistName:` — the same pattern
//! as Rune's vendored login-item backend
//! (`third_party/rune/crates/rune-shell/src/login_item/macos.rs`), using
//! the `rune-objc` runtime bindings this workspace already vendors.
//!
//! Invariants:
//! * Registration is only ever attempted from a packaged `.app` bundle
//!   (`bundled_app()`), with the plist present on disk. Development
//!   builds fail closed with [`Error::NotBundled`] / [`Error::PlistMissing`]
//!   and never touch ServiceManagement.
//! * `register_background` / `unregister_background` must be called on
//!   the main thread of the app process (the desktop calls them from
//!   its Rune UI-thread poll), inside the autoreleasepool the FFI
//!   helpers install.
//! * Unknown `SMAppServiceStatus` raw values map to
//!   [`BackgroundStatus::Unsupported`] (fail closed), never to Enabled.

use std::path::{Path, PathBuf};

use crate::Error;

/// Reverse-DNS bundle identifier of the packaged app (`Contents/Info.plist`).
pub const BUNDLE_ID: &str = "co.boringinfra.outpost";
/// LaunchAgent label registered with launchd.
pub const DAEMON_LABEL: &str = "co.boringinfra.outpost.daemon";
/// LaunchAgent plist file name inside `Contents/Library/LaunchAgents/`.
pub const DAEMON_PLIST_NAME: &str = "co.boringinfra.outpost.daemon.plist";

/// `SMAppServiceStatusNotRegistered`.
pub const SM_STATUS_NOT_REGISTERED: isize = 0;
/// `SMAppServiceStatusEnabled`.
pub const SM_STATUS_ENABLED: isize = 1;
/// `SMAppServiceStatusRequiresApproval` (user previously disabled it in
/// System Settings; registration returns EPERM until re-approved there).
pub const SM_STATUS_REQUIRES_APPROVAL: isize = 2;
/// `SMAppServiceStatusNotFound` (plist missing or bundle not found).
pub const SM_STATUS_NOT_FOUND: isize = 3;
/// Operation-not-permitted `NSError` code from ServiceManagement.
pub const SM_ERROR_OPERATION_NOT_PERMITTED: isize = 1;

/// Registration status of the bundled LaunchAgent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackgroundStatus {
    NotRegistered,
    Enabled,
    RequiresApproval,
    NotFound,
    /// Unknown raw status, pre-macOS 13 runtime, or non-macOS target.
    Unsupported,
}

impl BackgroundStatus {
    /// Map a raw `SMAppServiceStatus` (`NSInteger`) value. Unknown values
    /// fail closed to [`BackgroundStatus::Unsupported`].
    pub fn from_raw(raw: isize) -> Self {
        match raw {
            SM_STATUS_NOT_REGISTERED => Self::NotRegistered,
            SM_STATUS_ENABLED => Self::Enabled,
            SM_STATUS_REQUIRES_APPROVAL => Self::RequiresApproval,
            SM_STATUS_NOT_FOUND => Self::NotFound,
            _ => Self::Unsupported,
        }
    }

    /// Stable lowercase token for diagnostics/IPC payloads.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotRegistered => "not_registered",
            Self::Enabled => "enabled",
            Self::RequiresApproval => "requires_approval",
            Self::NotFound => "not_found",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Daemon service-mode token reported over IPC: `"background"` only when
/// the packaged app is bundled *and* the LaunchAgent is enabled;
/// `"session_only"` otherwise (foreground/session daemon).
pub fn service_mode(bundled: bool, status: BackgroundStatus) -> &'static str {
    if bundled && status == BackgroundStatus::Enabled {
        "background"
    } else {
        "session_only"
    }
}

/// Validate a LaunchAgent plist file name: a bare file name ending in
/// `.plist`, with no path separators or parent references.
pub fn validate_plist_name(name: &str) -> Result<(), Error> {
    let ok = !name.is_empty()
        && name.len() <= 128
        && name.ends_with(".plist")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.starts_with('.')
        && !name.chars().any(|c| c.is_control());
    if ok {
        Ok(())
    } else {
        Err(Error::Failed("invalid LaunchAgent plist name".into()))
    }
}

/// Expected LaunchAgent plist path for a bundle rooted at `bundle_root`
/// (`<root>.app`): `<root>/Contents/Library/LaunchAgents/<plist>`.
pub fn agent_plist_path(bundle_root: &Path, plist_name: &str) -> PathBuf {
    bundle_root
        .join("Contents")
        .join("Library")
        .join("LaunchAgents")
        .join(plist_name)
}

/// Derive the bundle root from an executable path inside a bundle
/// (`<root>.app/Contents/MacOS/<exe>`). Returns `None` outside a bundle.
pub fn bundle_root_from_exe(exe_path: &Path) -> Option<PathBuf> {
    let mut components: Vec<&std::ffi::OsStr> =
        exe_path.components().map(|c| c.as_os_str()).collect();
    // Pop <exe> and "MacOS"; the parent chain must end Contents/<root>.app.
    components.pop()?;
    if components.last().is_none_or(|c| *c != "MacOS") {
        return None;
    }
    components.pop()?;
    if components.last().is_none_or(|c| *c != "Contents") {
        return None;
    }
    components.pop()?;
    let root_name = components.last()?;
    if !root_name.to_string_lossy().ends_with(".app") {
        return None;
    }
    let mut root = PathBuf::new();
    for c in &components {
        root.push(c);
    }
    Some(root)
}

/// Sanitize an `NSError` localized description for logs/errors: strip
/// control characters and cap at 200 UTF-8 bytes on a char boundary.
pub fn sanitize_description(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= 200 {
        return trimmed.to_string();
    }
    let mut end = 200;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

/// Current registration status of the bundled LaunchAgent. Development
/// (non-bundled) builds report [`BackgroundStatus::NotFound`] without
/// touching ServiceManagement.
pub fn background_status() -> BackgroundStatus {
    if !crate::bundled_app() {
        return BackgroundStatus::NotFound;
    }
    live::status()
}

/// Register the bundled LaunchAgent with SMAppService. Must be called
/// on the main thread. Returns the post-call status; a user-disabled
/// login item surfaces as `Ok(RequiresApproval)`, matching Rune's
/// vendored `classify_register_error` semantics.
pub fn register_background() -> Result<BackgroundStatus, Error> {
    require_bundled_with_plist()?;
    live::register()
}

/// Unregister the bundled LaunchAgent. Idempotent: an already
/// unregistered service is success. Must be called on the main thread.
pub fn unregister_background() -> Result<BackgroundStatus, Error> {
    require_bundled_with_plist()?;
    live::unregister()
}

fn require_bundled_with_plist() -> Result<PathBuf, Error> {
    validate_plist_name(DAEMON_PLIST_NAME)?;
    if !crate::bundled_app() {
        return Err(Error::NotBundled);
    }
    let exe = std::env::current_exe().map_err(|_| Error::NotBundled)?;
    let root = bundle_root_from_exe(&exe).ok_or(Error::NotBundled)?;
    let plist = agent_plist_path(&root, DAEMON_PLIST_NAME);
    if !plist.is_file() {
        return Err(Error::PlistMissing);
    }
    Ok(plist)
}

// ---------------------------------------------------------------------------
// Live FFI (macOS). Non-macOS targets compile the same pure API with
// stubbed live calls that fail closed as Unsupported.
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod live {
    use rune_objc::foundation::NSError;
    use rune_objc::{
        AnyObject, BOOL, NSString, Retained, autoreleasepool, from_objc_bool, lookup_class,
        msg_send, sel,
    };

    use super::{
        BackgroundStatus, DAEMON_PLIST_NAME, SM_ERROR_OPERATION_NOT_PERMITTED, sanitize_description,
    };
    use crate::Error;

    #[link(name = "ServiceManagement", kind = "framework")]
    unsafe extern "C" {}

    fn open_service() -> Option<Retained<AnyObject>> {
        let cls = lookup_class(c"SMAppService")?;
        let selector = sel!(agentServiceWithPlistName:);
        // SAFETY: `cls` is the SMAppService class object; respondsToSelector:
        // is a standard NSObject class method. Called inside autoreleasepool.
        let responds: BOOL = unsafe { msg_send![cls, respondsToSelector: selector] };
        if !from_objc_bool(responds) {
            return None;
        }
        let ns_name = NSString::from_str(DAEMON_PLIST_NAME);
        // SAFETY: selector checked above; ns_name is a valid NSString for
        // the call; result is a +0 SMAppService instance we retain.
        unsafe {
            let raw: *mut AnyObject =
                msg_send![cls, agentServiceWithPlistName: ns_name.as_objc_ptr()];
            Retained::retain_raw(raw)
        }
    }

    fn raw_status(service: &Retained<AnyObject>) -> BackgroundStatus {
        // SAFETY: `service` is a valid retained SMAppService instance;
        // `status` returns SMAppServiceStatus (NSInteger).
        let raw: isize = unsafe { msg_send![service.as_ptr(), status] };
        BackgroundStatus::from_raw(raw)
    }

    struct SmFailure {
        code: isize,
        description: String,
    }

    fn call_register(service: &Retained<AnyObject>, register: bool) -> Result<(), SmFailure> {
        let mut err: *mut NSError = std::ptr::null_mut();
        // SAFETY: `service` is a valid retained SMAppService instance;
        // registerAndReturnError:/unregisterAndReturnError: return BOOL
        // and write an autoreleased NSError* on failure.
        let ok: BOOL = unsafe {
            if register {
                msg_send![service.as_ptr(), registerAndReturnError: &raw mut err]
            } else {
                msg_send![service.as_ptr(), unregisterAndReturnError: &raw mut err]
            }
        };
        if from_objc_bool(ok) {
            return Ok(());
        }
        // SAFETY: on NO, `err` is a live autoreleased NSError or null.
        Err(match unsafe { err.as_ref() } {
            Some(err) => SmFailure {
                code: err.code(),
                description: sanitize_description(&err.localized_description().to_string_utf8()),
            },
            None => SmFailure {
                code: -1,
                description: "unknown ServiceManagement error".into(),
            },
        })
    }

    pub(super) fn status() -> BackgroundStatus {
        autoreleasepool(|| match open_service() {
            Some(service) => raw_status(&service),
            None => BackgroundStatus::Unsupported,
        })
    }

    pub(super) fn register() -> Result<BackgroundStatus, Error> {
        autoreleasepool(|| {
            let Some(service) = open_service() else {
                return Err(Error::UnsupportedOs);
            };
            match call_register(&service, true) {
                Ok(()) => Ok(raw_status(&service)),
                Err(failure) => {
                    let after = raw_status(&service);
                    if after == BackgroundStatus::RequiresApproval {
                        Ok(after)
                    } else if failure.code == SM_ERROR_OPERATION_NOT_PERMITTED {
                        Err(Error::Denied(failure.description))
                    } else {
                        Err(Error::Failed(failure.description))
                    }
                }
            }
        })
    }

    pub(super) fn unregister() -> Result<BackgroundStatus, Error> {
        autoreleasepool(|| {
            let Some(service) = open_service() else {
                return Err(Error::UnsupportedOs);
            };
            match call_register(&service, false) {
                Ok(()) => Ok(raw_status(&service)),
                Err(failure) => {
                    let after = raw_status(&service);
                    if after == BackgroundStatus::NotRegistered {
                        Ok(after)
                    } else {
                        Err(Error::Failed(failure.description))
                    }
                }
            }
        })
    }
}

#[cfg(not(target_os = "macos"))]
mod live {
    use super::BackgroundStatus;
    use crate::Error;

    pub(super) fn status() -> BackgroundStatus {
        BackgroundStatus::Unsupported
    }

    pub(super) fn register() -> Result<BackgroundStatus, Error> {
        Err(Error::UnsupportedOs)
    }

    pub(super) fn unregister() -> Result<BackgroundStatus, Error> {
        Err(Error::UnsupportedOs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_status_mapping_is_fail_closed() {
        assert_eq!(
            BackgroundStatus::from_raw(0),
            BackgroundStatus::NotRegistered
        );
        assert_eq!(BackgroundStatus::from_raw(1), BackgroundStatus::Enabled);
        assert_eq!(
            BackgroundStatus::from_raw(2),
            BackgroundStatus::RequiresApproval
        );
        assert_eq!(BackgroundStatus::from_raw(3), BackgroundStatus::NotFound);
        for raw in [-1, 4, 99, isize::MIN] {
            assert_eq!(
                BackgroundStatus::from_raw(raw),
                BackgroundStatus::Unsupported,
                "raw {raw} must fail closed"
            );
        }
    }

    #[test]
    fn service_mode_requires_bundle_and_enabled() {
        assert_eq!(service_mode(true, BackgroundStatus::Enabled), "background");
        for status in [
            BackgroundStatus::NotRegistered,
            BackgroundStatus::RequiresApproval,
            BackgroundStatus::NotFound,
            BackgroundStatus::Unsupported,
        ] {
            assert_eq!(service_mode(true, status), "session_only", "{status:?}");
            assert_eq!(service_mode(false, status), "session_only", "{status:?}");
        }
        assert_eq!(
            service_mode(false, BackgroundStatus::Enabled),
            "session_only"
        );
    }

    #[test]
    fn plist_name_validation() {
        assert!(validate_plist_name(DAEMON_PLIST_NAME).is_ok());
        assert!(validate_plist_name("helper.plist").is_ok());
        for bad in [
            "",
            "helper",
            "helper.txt",
            "a/b.plist",
            "a\\b.plist",
            "../helper.plist",
            "a..plist",
            ".hidden.plist",
            "bad\nname.plist",
        ] {
            assert!(
                validate_plist_name(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn bundle_root_derivation() {
        assert_eq!(
            bundle_root_from_exe(Path::new(
                "/Applications/Outpost.app/Contents/MacOS/outpost-daemon"
            )),
            Some(PathBuf::from("/Applications/Outpost.app"))
        );
        assert_eq!(
            bundle_root_from_exe(Path::new("/tmp/build/outpost-daemon")),
            None
        );
        assert_eq!(
            bundle_root_from_exe(Path::new("/Applications/Outpost.app/Contents/outpost")),
            None
        );
        assert_eq!(bundle_root_from_exe(Path::new("")), None);
    }

    #[test]
    fn agent_plist_path_layout() {
        assert_eq!(
            agent_plist_path(Path::new("/Applications/Outpost.app"), DAEMON_PLIST_NAME),
            PathBuf::from(
                "/Applications/Outpost.app/Contents/Library/LaunchAgents/co.boringinfra.outpost.daemon.plist"
            )
        );
    }

    #[test]
    fn description_sanitization_caps_and_strips_controls() {
        assert_eq!(
            sanitize_description("  Operation not permitted \n"),
            "Operation not permitted"
        );
        let long = "x".repeat(300);
        let out = sanitize_description(&long);
        assert_eq!(out.len(), 200);
        assert_eq!(sanitize_description("a\u{1b}b\u{7f}c"), "abc");
    }

    #[test]
    fn dev_builds_fail_closed_without_ffi() {
        // Test binaries never run inside Outpost.app, so registration must
        // refuse before touching ServiceManagement, and status must not
        // claim Enabled.
        assert!(!crate::bundled_app());
        assert_eq!(register_background(), Err(Error::NotBundled));
        assert_eq!(unregister_background(), Err(Error::NotBundled));
        assert_eq!(background_status(), BackgroundStatus::NotFound);
    }
}
