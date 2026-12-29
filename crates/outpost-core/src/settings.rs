//! Allowlisted, typed user settings. No generic config writes.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingsKey {
    BackgroundMonitoring,
    /// Suspend scheduled background scans; manual scans remain available.
    Paused,
    Notifications,
    AdvisoryUpdates,
    PackageLookupConsent,
    DataRetentionDays,
    /// Set once the user has seen onboarding or completed a first scan.
    OnboardingCompleted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "key", content = "value")]
pub enum Settings {
    BackgroundMonitoring(bool),
    Paused(bool),
    Notifications(bool),
    AdvisoryUpdates(bool),
    PackageLookupConsent(bool),
    DataRetentionDays(u32),
    OnboardingCompleted(bool),
}
