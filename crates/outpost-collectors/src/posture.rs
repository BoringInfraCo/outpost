//! `sys.posture` collector: OS version, FileVault, Gatekeeper via vetted
//! native system utilities with fixed absolute paths and fixed arguments.
//! No binary execution of discovered tools.

use crate::model::CoverageNotes;
use crate::process::{DEFAULT_STDOUT_CAP, DEFAULT_TIMEOUT, ProcessError, run_bounded};
use chrono::Utc;
use outpost_core::{coverage::CollectorCoverage, ids::ScanId};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use thiserror::Error;

/// Fixed path to the `sw_vers` utility (macOS).
const SW_VERS: &str = "/usr/bin/sw_vers";
/// Fixed path to the `fdesetup` utility (macOS).
const FDESETUP: &str = "/usr/bin/fdesetup";
/// Fixed path to the `spctl` utility (macOS).
const SPCTL: &str = "/usr/sbin/spctl";

/// Output of the posture collector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureOutput {
    pub os_version: Option<String>,
    pub os_build: Option<String>,
    pub filevault: FileVaultState,
    pub gatekeeper: GatekeeperState,
}

/// FileVault state: only authoritative values are reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileVaultState {
    Enabled,
    Disabled,
    Unknown,
}

/// Gatekeeper state: only authoritative values are reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GatekeeperState {
    Enabled,
    Disabled,
    Unknown,
}

#[derive(Debug, Error)]
pub enum PostureError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("utf8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

/// The `sys.posture` collector.
pub struct PostureCollector;

impl PostureCollector {
    /// Collector ID per DETECTION_ENGINE_SPEC.md.
    pub const ID: &str = "sys.posture";

    /// Run the posture collector with a deadline.
    ///
    /// Returns observations and coverage. A failed, missing or timed-out
    /// utility yields `Unknown` state and `Partial` coverage with a reason
    /// code rather than an error — visibility gaps are reported, not
    /// concealed (TECHNICAL_ARCHITECTURE.md).
    pub fn collect(&self, _scan_id: ScanId) -> (PostureOutput, CollectorCoverage) {
        self.collect_with(|binary, args| {
            run_bounded(binary, args, DEFAULT_TIMEOUT, DEFAULT_STDOUT_CAP)
        })
    }

    pub(crate) fn collect_with<F>(&self, run: F) -> (PostureOutput, CollectorCoverage)
    where
        F: Fn(&str, &[&str]) -> Result<String, ProcessError>,
    {
        let started = Utc::now();
        let mut notes = CoverageNotes::default();

        let os_version = checked(run(SW_VERS, &["-productVersion"]), &mut notes);
        let os_build = checked(run(SW_VERS, &["-buildVersion"]), &mut notes);
        let fv_raw = checked(run(FDESETUP, &["status"]), &mut notes);
        let gk_raw = checked(run(SPCTL, &["--status"]), &mut notes);

        let mut filevault = parse_filevault(fv_raw.as_deref());
        if fv_raw.is_some() && filevault == FileVaultState::Unknown {
            notes.add("fdesetup_output_unrecognized");
        }
        let mut gatekeeper = parse_gatekeeper(gk_raw.as_deref());
        if gk_raw.is_some() && gatekeeper == GatekeeperState::Unknown {
            notes.add("spctl_output_unrecognized");
        }
        // Keep values used in branches above authoritative; Unknown otherwise.
        if fv_raw.is_none() {
            filevault = FileVaultState::Unknown;
        }
        if gk_raw.is_none() {
            gatekeeper = GatekeeperState::Unknown;
        }

        let output = PostureOutput {
            os_version,
            os_build,
            filevault,
            gatekeeper,
        };
        let coverage = notes.finish(Self::ID, "os.version,filevault,gatekeeper", started, None);
        (output, coverage)
    }
}

fn checked(result: Result<String, ProcessError>, notes: &mut CoverageNotes) -> Option<String> {
    match result {
        Ok(value) if !value.is_empty() => Some(value),
        Ok(_) => {
            notes.add("utility_empty_output");
            None
        }
        Err(err) => {
            notes.add(err.reason_code());
            None
        }
    }
}

fn parse_filevault(output: Option<&str>) -> FileVaultState {
    let Some(output) = output else {
        return FileVaultState::Unknown;
    };
    let lower = output.to_lowercase();
    if lower.contains("filevault is on") {
        FileVaultState::Enabled
    } else if lower.contains("filevault is off") {
        FileVaultState::Disabled
    } else {
        FileVaultState::Unknown
    }
}

fn parse_gatekeeper(output: Option<&str>) -> GatekeeperState {
    let Some(output) = output else {
        return GatekeeperState::Unknown;
    };
    let lower = output.to_lowercase();
    if lower.contains("assessments enabled") {
        GatekeeperState::Enabled
    } else if lower.contains("assessments disabled") {
        GatekeeperState::Disabled
    } else {
        GatekeeperState::Unknown
    }
}

/// Fixed `/bin/sleep` timeout probe used by tests to prove the bounded
/// subprocess helper kills and reaps children instead of hanging.
#[doc(hidden)]
pub fn probe_timeout_with_sleep(timeout: Duration) -> Result<String, ProcessError> {
    run_bounded("/bin/sleep", &["5"], timeout, DEFAULT_STDOUT_CAP)
}

#[cfg(test)]
mod tests {
    use super::*;
    use outpost_core::coverage::CoverageStatus;

    #[test]
    fn parse_filevault_recognizes_states() {
        assert_eq!(
            parse_filevault(Some("FileVault is On.")),
            FileVaultState::Enabled
        );
        assert_eq!(
            parse_filevault(Some("FileVault is Off.")),
            FileVaultState::Disabled
        );
        assert_eq!(
            parse_filevault(Some("unknown output")),
            FileVaultState::Unknown
        );
        assert_eq!(parse_filevault(None), FileVaultState::Unknown);
    }

    #[test]
    fn parse_gatekeeper_recognizes_states() {
        assert_eq!(
            parse_gatekeeper(Some("assessments enabled")),
            GatekeeperState::Enabled
        );
        assert_eq!(
            parse_gatekeeper(Some("assessments disabled")),
            GatekeeperState::Disabled
        );
        assert_eq!(
            parse_gatekeeper(Some("unknown output")),
            GatekeeperState::Unknown
        );
        assert_eq!(parse_gatekeeper(None), GatekeeperState::Unknown);
    }

    #[test]
    fn missing_utility_is_partial_with_unknown_states() {
        let collector = PostureCollector;
        let (out, cov) = collector.collect_with(|_, _| Err(ProcessError::Unavailable));
        assert_eq!(out.filevault, FileVaultState::Unknown);
        assert_eq!(out.gatekeeper, GatekeeperState::Unknown);
        assert_eq!(out.os_version, None);
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("utility_unavailable"));
        assert!(cov.error.is_none());
    }

    #[test]
    fn timeout_is_partial_with_reason_and_keeps_other_results() {
        let collector = PostureCollector;
        let (out, cov) = collector.collect_with(|binary, args| {
            if binary == SW_VERS && args == ["-productVersion"] {
                Ok("26.7.4".to_string())
            } else if binary == FDESETUP && args == ["status"] {
                Ok("FileVault is On.".to_string())
            } else {
                Err(ProcessError::Timeout)
            }
        });
        assert_eq!(out.os_version.as_deref(), Some("26.7.4"));
        assert_eq!(out.filevault, FileVaultState::Enabled);
        assert_eq!(out.gatekeeper, GatekeeperState::Unknown);
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(cov.reason_code.as_deref(), Some("utility_timeout"));
    }

    #[test]
    fn unrecognized_output_is_partial_not_clean() {
        let collector = PostureCollector;
        let (out, cov) = collector.collect_with(|binary, _| {
            if binary == SW_VERS {
                Ok("26.7.4".to_string())
            } else {
                Ok("something unexpected".to_string())
            }
        });
        assert_eq!(out.filevault, FileVaultState::Unknown);
        assert_eq!(out.gatekeeper, GatekeeperState::Unknown);
        assert_eq!(cov.status, CoverageStatus::Partial);
        assert_eq!(
            cov.reason_code.as_deref(),
            Some("fdesetup_output_unrecognized,spctl_output_unrecognized")
        );
    }

    #[test]
    fn all_utilities_succeed_is_complete() {
        let collector = PostureCollector;
        let (out, cov) = collector.collect_with(|binary, args| match (binary, args) {
            (SW_VERS, ["-productVersion"]) => Ok("26.7.4".to_string()),
            (SW_VERS, ["-buildVersion"]) => Ok("25G429".to_string()),
            (FDESETUP, ["status"]) => Ok("FileVault is Off.".to_string()),
            (SPCTL, ["--status"]) => Ok("assessments enabled".to_string()),
            _ => Err(ProcessError::Unavailable),
        });
        assert_eq!(out.filevault, FileVaultState::Disabled);
        assert_eq!(out.gatekeeper, GatekeeperState::Enabled);
        assert_eq!(cov.status, CoverageStatus::Complete);
        assert!(cov.reason_code.is_none());
    }

    #[test]
    fn fixed_sleep_args_time_out_and_do_not_hang() {
        let started = std::time::Instant::now();
        let res = probe_timeout_with_sleep(Duration::from_millis(120));
        assert_eq!(res, Err(ProcessError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}
