//! Bridge error types.
//!
//! Error descriptions may carry an `NSError` localized description from
//! ServiceManagement. Those are generic system strings (for example
//! "Operation not permitted"); they are sanitized (control characters
//! stripped, length-capped) before construction — see
//! `service::sanitize_description`. Callers should still prefer showing
//! the typed status over raw error text in UI surfaces.

use thiserror::Error;

#[derive(Debug, PartialEq, Error)]
pub enum Error {
    #[error("background registration requires a packaged Outpost.app bundle")]
    NotBundled,
    #[error("background registration is unsupported on this OS version")]
    UnsupportedOs,
    #[error("bundled LaunchAgent plist is missing")]
    PlistMissing,
    #[error("background registration denied by the user or system: {0}")]
    Denied(String),
    #[error("background registration failed: {0}")]
    Failed(String),
}
