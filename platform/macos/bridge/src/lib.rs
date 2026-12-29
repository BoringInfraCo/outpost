//! Thin macOS native bridge: SMAppService background registration and
//! bundle-packaging questions pure Rust can answer truthfully.
//!
//! R3 scope note: the menu bar status item and system notifications are
//! provided by Rune (`rune::tray` / `rune-notify`, the R0.5-approved
//! path in DESKTOP_APPLICATION_SPEC.md). R4 adds SMAppService
//! registration of the bundled LaunchAgent in this crate (see
//! `service`), gated on a packaged, signed `.app` bundle: development
//! builds report `session_only` and registration fails closed.

pub mod error;
pub mod service;

pub use error::Error;
pub use service::{
    BackgroundStatus, agent_plist_path, background_status, register_background, service_mode,
    unregister_background,
};

use std::path::Path;

/// True when `exe_path` lives inside an `.app` bundle
/// (`.../Outpost.app/Contents/MacOS/outpost-desktop`).
pub fn is_bundled_app_path(exe_path: &Path) -> bool {
    exe_path
        .components()
        .any(|c| c.as_os_str().to_string_lossy().ends_with(".app"))
}

/// True when the current executable runs from an `.app` bundle. Development
/// builds (`cargo run`, `target/debug/...`) return `false`.
pub fn bundled_app() -> bool {
    std::env::current_exe()
        .map(|p| is_bundled_app_path(&p))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_app_bundle_paths() {
        assert!(is_bundled_app_path(Path::new(
            "/Applications/Outpost.app/Contents/MacOS/outpost-desktop"
        )));
        assert!(is_bundled_app_path(Path::new(
            "Outpost.app/outpost-desktop"
        )));
        assert!(!is_bundled_app_path(Path::new(
            "/Users/dev/Outpost/target/debug/outpost-desktop"
        )));
        assert!(!is_bundled_app_path(Path::new("/usr/local/bin/outpost")));
        assert!(!is_bundled_app_path(Path::new("")));
        // name still ends with .app only when it is a bundle directory;
        // "my.app.something" is not a bundle.
        assert!(!is_bundled_app_path(Path::new("/tmp/my.app.something/bin")));
    }

    #[test]
    fn current_exe_detection_does_not_panic() {
        let _ = bundled_app();
    }
}
