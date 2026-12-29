//! Finding lifecycle: open / acknowledged / suppressed / resolved.
//!
//! Staleness is a separate coverage status, not a lifecycle value.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingLifecycle {
    #[default]
    Open,
    Acknowledged,
    Suppressed,
    Resolved,
}

impl FindingLifecycle {
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingLifecycle::Open => "open",
            FindingLifecycle::Acknowledged => "acknowledged",
            FindingLifecycle::Suppressed => "suppressed",
            FindingLifecycle::Resolved => "resolved",
        }
    }

    pub fn is_open(self) -> bool {
        matches!(self, FindingLifecycle::Open)
    }
}
