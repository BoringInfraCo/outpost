//! Fetcher abstraction, fixture helper and opt-in bounded live fetch.
//!
//! Live fetching is disabled unless [`IntelConsent::explicit_network_update`]
//! is true. It runs the fixed system `/usr/bin/curl` with fixed arguments and
//! a cleared environment, never through a shell, with TLS-only, no redirects,
//! hard timeout, stdout cap and stderr discarded. Feed bytes are parsed
//! entirely in memory; atomic cache commit is the storage layer's job.

use std::collections::HashMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use outpost_core::{Advisory, AdvisorySource};

use crate::error::IntelError;
use crate::github::parse_github_advisory_response;
use crate::kev::parse_cisa_kev;
use crate::limits::MAX_INPUT_BYTES;
use crate::normalize::{CISA_KEV_URL, GITHUB_ADVISORY_URL};
use crate::osv::parse_osv_response;

/// Fixed, absolute curl binary path. No PATH lookup or alternate executable.
pub const CURL_BIN: &str = "/usr/bin/curl";
/// Hard subprocess timeout (also passed as `--max-time`).
pub const FETCH_TIMEOUT_SECS: u64 = 20;
/// Fixed Accept header; feed content never influences request headers.
pub const ACCEPT_HEADER: &str = "Accept: application/json";
/// Fixed User-Agent (GitHub API requires a User-Agent).
pub const USER_AGENT: &str = "outpost-intel/0.1";

/// Explicit, separate consents required for any live network request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IntelConsent {
    /// Opt-in for explicit advisory feed updates.
    pub explicit_network_update: bool,
    /// Separate opt-in for sending package identities/versions to OSV.
    /// Never implied by `explicit_network_update`.
    pub package_lookup_consent: bool,
}

impl IntelConsent {
    /// Offline default: no network and no package lookups.
    pub fn none() -> Self {
        Self::default()
    }

    /// Advisory feed update consent only, without package lookup consent.
    pub fn network_update_only() -> Self {
        Self {
            explicit_network_update: true,
            package_lookup_consent: false,
        }
    }

    /// Both explicit consents (still never implied; caller must opt in).
    pub fn network_update_and_package_lookup() -> Self {
        Self {
            explicit_network_update: true,
            package_lookup_consent: true,
        }
    }
}

/// Validated, normalized feed output ready for atomic cache commit by storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchedFeed {
    pub source: AdvisorySource,
    pub advisories: Vec<Advisory>,
    pub fetched_at: DateTime<Utc>,
}

/// Injectable fetcher so tests and importers can use fixtures without network.
pub trait AdvisoryFetcher {
    fn fetch(
        &self,
        source: AdvisorySource,
        consent: &IntelConsent,
        now: DateTime<Utc>,
    ) -> Result<FetchedFeed, IntelError>;
}

/// Dispatches raw feed bytes to the source-specific strict parser.
pub fn parse_feed(
    source: AdvisorySource,
    bytes: &[u8],
    fetched_at: DateTime<Utc>,
) -> Result<Vec<Advisory>, IntelError> {
    match source {
        AdvisorySource::Osv => parse_osv_response(bytes, fetched_at),
        AdvisorySource::GitHubAdvisory => parse_github_advisory_response(bytes, fetched_at),
        AdvisorySource::CisaKev => parse_cisa_kev(bytes, fetched_at),
        AdvisorySource::Nvd | AdvisorySource::Curated => Err(IntelError::UnsupportedSource(source)),
    }
}

/// Local fixture/import fetcher. Never touches the network and does not
/// require network consent, but applies the same bounds and parsers as live
/// fetching. Tests can inject provider errors or malicious payloads.
#[derive(Clone, Debug, Default)]
pub struct FixtureFetcher {
    feeds: HashMap<AdvisorySource, Result<Vec<u8>, IntelError>>,
}

impl FixtureFetcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_feed(mut self, source: AdvisorySource, raw: impl Into<Vec<u8>>) -> Self {
        self.feeds.insert(source, Ok(raw.into()));
        self
    }

    pub fn with_error(mut self, source: AdvisorySource, error: IntelError) -> Self {
        self.feeds.insert(source, Err(error));
        self
    }

    pub fn set_feed(&mut self, source: AdvisorySource, raw: impl Into<Vec<u8>>) {
        self.feeds.insert(source, Ok(raw.into()));
    }

    pub fn set_error(&mut self, source: AdvisorySource, error: IntelError) {
        self.feeds.insert(source, Err(error));
    }
}

impl AdvisoryFetcher for FixtureFetcher {
    fn fetch(
        &self,
        source: AdvisorySource,
        _consent: &IntelConsent,
        now: DateTime<Utc>,
    ) -> Result<FetchedFeed, IntelError> {
        if matches!(source, AdvisorySource::Nvd | AdvisorySource::Curated) {
            return Err(IntelError::UnsupportedSource(source));
        }
        match self.feeds.get(&source) {
            Some(Ok(raw)) => {
                let advisories = parse_feed(source, raw, now)?;
                Ok(FetchedFeed {
                    source,
                    advisories,
                    fetched_at: now,
                })
            }
            Some(Err(error)) => Err(error.clone()),
            None => Err(IntelError::NoFixtureData(source)),
        }
    }
}

/// Output of an injected command runner. Stderr is never captured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
}

/// Injectable process runner; production uses [`SystemCommandRunner`] and
/// tests use a spy/fixture runner that never spawns a process.
pub trait CommandRunner {
    fn run(
        &self,
        program: &str,
        args: &[String],
        timeout: Duration,
        max_stdout_bytes: usize,
    ) -> Result<CommandOutput, IntelError>;
}

/// Spawns the fixed `/usr/bin/curl` with cleared environment, no shell,
/// discarded stderr, bounded stdout and poll/kill/reap timeout handling.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(
        &self,
        program: &str,
        args: &[String],
        timeout: Duration,
        max_stdout_bytes: usize,
    ) -> Result<CommandOutput, IntelError> {
        // Defense in depth: this runner only ever executes the fixed binary.
        if program != CURL_BIN {
            return Err(IntelError::ProcessSpawn("unexpected executable"));
        }
        let mut command = Command::new(CURL_BIN);
        command
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = command
            .spawn()
            .map_err(|_| IntelError::ProcessSpawn("failed to start curl"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or(IntelError::ProcessSpawn("missing stdout pipe"))?;

        let exceeded = Arc::new(AtomicBool::new(false));
        let exceeded_reader = Arc::clone(&exceeded);
        let reader = thread::spawn(move || -> std::io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            let limit = u64::try_from(max_stdout_bytes.saturating_add(1)).unwrap_or(u64::MAX);
            let mut handle = stdout.take(limit);
            handle.read_to_end(&mut buf)?;
            if buf.len() > max_stdout_bytes {
                exceeded_reader.store(true, Ordering::SeqCst);
            }
            Ok(buf)
        });

        let started = Instant::now();
        let mut timed_out = false;
        let mut wait_failed = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if exceeded.load(Ordering::SeqCst) {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = reader.join();
                        return Err(IntelError::ResponseTooLarge {
                            limit: max_stdout_bytes,
                        });
                    }
                    if started.elapsed() >= timeout {
                        timed_out = true;
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    wait_failed = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };

        let bytes = reader
            .join()
            .map_err(|_| IntelError::ProviderFailed { code: None })?
            .map_err(|_| IntelError::ProviderFailed { code: None })?;
        if timed_out {
            return Err(IntelError::Timeout {
                seconds: timeout.as_secs(),
            });
        }
        if wait_failed {
            return Err(IntelError::ProcessSpawn("failed to poll curl process"));
        }
        if bytes.len() > max_stdout_bytes {
            return Err(IntelError::ResponseTooLarge {
                limit: max_stdout_bytes,
            });
        }
        let status = status.ok_or(IntelError::ProviderFailed { code: None })?;
        if !status.success() {
            return Err(IntelError::ProviderFailed {
                code: status.code(),
            });
        }
        Ok(CommandOutput {
            exit_code: status.code(),
            stdout: bytes,
        })
    }
}

/// Pure curl argument builder for fixed allowlisted sources. Rejects OSV (it
/// needs a separately consented package query POST), NVD and curated.
pub fn curl_args(source: AdvisorySource) -> Result<Vec<String>, IntelError> {
    let url = match source {
        AdvisorySource::GitHubAdvisory => GITHUB_ADVISORY_URL,
        AdvisorySource::CisaKev => CISA_KEV_URL,
        AdvisorySource::Osv => {
            return Err(IntelError::UnsupportedLiveFetch(
                "OSV live fetch requires package queries and package_lookup_consent",
            ));
        }
        AdvisorySource::Nvd | AdvisorySource::Curated => {
            return Err(IntelError::UnsupportedSource(source));
        }
    };
    Ok(vec![
        // Must be first: ignore any user/system curlrc for reproducible args.
        "-q".to_string(),
        "--fail".to_string(),
        "--silent".to_string(),
        "--proto".to_string(),
        "=https".to_string(),
        "--proto-redir".to_string(),
        "=https".to_string(),
        "--tlsv1.2".to_string(),
        "--max-redirs".to_string(),
        "0".to_string(),
        "--max-time".to_string(),
        FETCH_TIMEOUT_SECS.to_string(),
        "--max-filesize".to_string(),
        MAX_INPUT_BYTES.to_string(),
        "--header".to_string(),
        ACCEPT_HEADER.to_string(),
        "--user-agent".to_string(),
        USER_AGENT.to_string(),
        "--".to_string(),
        url.to_string(),
    ])
}

/// Bounded live fetcher. Refuses before spawning any process unless explicit
/// network update consent is present; OSV additionally requires package lookup
/// consent and is not sent by this source-only path.
#[derive(Clone, Debug, Default)]
pub struct LiveFetcher<R = SystemCommandRunner> {
    runner: R,
}

impl LiveFetcher<SystemCommandRunner> {
    pub fn new() -> Self {
        Self {
            runner: SystemCommandRunner,
        }
    }
}

impl<R> LiveFetcher<R> {
    pub fn with_runner(runner: R) -> Self {
        Self { runner }
    }
}

impl<R: CommandRunner> AdvisoryFetcher for LiveFetcher<R> {
    fn fetch(
        &self,
        source: AdvisorySource,
        consent: &IntelConsent,
        now: DateTime<Utc>,
    ) -> Result<FetchedFeed, IntelError> {
        // Consent is checked before source validation or any process spawn.
        if !consent.explicit_network_update {
            return Err(IntelError::ConsentRequired);
        }
        match source {
            AdvisorySource::Osv => {
                if !consent.package_lookup_consent {
                    Err(IntelError::ConsentRequired)
                } else {
                    Err(IntelError::UnsupportedLiveFetch(
                        "OSV live refresh requires bounded package querybatch requests; use build_osv_querybatch_body",
                    ))
                }
            }
            AdvisorySource::GitHubAdvisory | AdvisorySource::CisaKev => {
                let args = curl_args(source)?;
                let output = self.runner.run(
                    CURL_BIN,
                    &args,
                    Duration::from_secs(FETCH_TIMEOUT_SECS),
                    MAX_INPUT_BYTES,
                )?;
                if output.stdout.len() > MAX_INPUT_BYTES {
                    return Err(IntelError::ResponseTooLarge {
                        limit: MAX_INPUT_BYTES,
                    });
                }
                let advisories = parse_feed(source, &output.stdout, now)?;
                Ok(FetchedFeed {
                    source,
                    advisories,
                    fetched_at: now,
                })
            }
            AdvisorySource::Nvd | AdvisorySource::Curated => {
                Err(IntelError::UnsupportedSource(source))
            }
        }
    }
}

/// Live fetch using the fixed system curl runner and current UTC time.
/// Returns [`IntelError::ConsentRequired`] before spawning anything unless the
/// caller supplied explicit consent.
pub fn fetch_live(
    source: AdvisorySource,
    consent: &IntelConsent,
) -> Result<FetchedFeed, IntelError> {
    fetch_live_at(source, consent, Utc::now())
}

/// Deterministic-clock variant of [`fetch_live`].
pub fn fetch_live_at(
    source: AdvisorySource,
    consent: &IntelConsent,
    now: DateTime<Utc>,
) -> Result<FetchedFeed, IntelError> {
    let fetcher = LiveFetcher::new();
    fetcher.fetch(source, consent, now)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::limits::MAX_INPUT_BYTES;

    #[derive(Debug)]
    struct RecordedCall {
        program: String,
        args: Vec<String>,
        timeout: Duration,
        max_stdout: usize,
    }

    struct SpyRunner {
        response: Result<CommandOutput, IntelError>,
        calls: RefCell<Vec<RecordedCall>>,
    }

    impl SpyRunner {
        fn ok(stdout: &[u8]) -> Self {
            Self {
                response: Ok(CommandOutput {
                    exit_code: Some(0),
                    stdout: stdout.to_vec(),
                }),
                calls: RefCell::new(Vec::new()),
            }
        }

        fn failing(error: IntelError) -> Self {
            Self {
                response: Err(error),
                calls: RefCell::new(Vec::new()),
            }
        }

        fn call_count(&self) -> usize {
            self.calls.borrow().len()
        }
    }

    impl CommandRunner for SpyRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            timeout: Duration,
            max_stdout_bytes: usize,
        ) -> Result<CommandOutput, IntelError> {
            self.calls.borrow_mut().push(RecordedCall {
                program: program.to_string(),
                args: args.to_vec(),
                timeout,
                max_stdout: max_stdout_bytes,
            });
            self.response.clone()
        }
    }

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2099-01-02T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn live_fetch_refuses_without_consent_and_spawns_nothing() {
        let runner = SpyRunner::ok(b"[]");
        let fetcher = LiveFetcher::with_runner(runner);
        let err = fetcher
            .fetch(AdvisorySource::GitHubAdvisory, &IntelConsent::none(), now())
            .unwrap_err();
        assert_eq!(err, IntelError::ConsentRequired);
        assert_eq!(fetcher.runner.call_count(), 0);
    }

    #[test]
    fn osv_live_fetch_requires_separate_package_consent_and_sends_nothing() {
        let runner = SpyRunner::ok(b"{}");
        let fetcher = LiveFetcher::with_runner(runner);
        let err = fetcher
            .fetch(
                AdvisorySource::Osv,
                &IntelConsent::network_update_only(),
                now(),
            )
            .unwrap_err();
        assert_eq!(err, IntelError::ConsentRequired);
        assert_eq!(fetcher.runner.call_count(), 0);

        let err = fetcher
            .fetch(
                AdvisorySource::Osv,
                &IntelConsent::network_update_and_package_lookup(),
                now(),
            )
            .unwrap_err();
        assert!(matches!(err, IntelError::UnsupportedLiveFetch(_)));
        assert_eq!(fetcher.runner.call_count(), 0);
    }

    #[test]
    fn curl_args_are_fixed_https_only_with_no_redirects_or_shell() {
        let args = curl_args(AdvisorySource::GitHubAdvisory).unwrap();
        assert_eq!(args.first().map(String::as_str), Some("-q"));
        assert!(args.windows(2).any(|w| w == ["--proto", "=https"]));
        assert!(args.windows(2).any(|w| w == ["--max-redirs", "0"]));
        assert!(args.windows(2).any(|w| w == ["--tlsv1.2", "--max-redirs"]));
        assert!(args.windows(2).any(|w| w == ["--max-filesize", "5242880"]));
        assert!(args.windows(2).any(|w| w == ["--max-time", "20"]));
        assert!(
            args.windows(2)
                .any(|w| w == ["--header", "Accept: application/json"])
        );
        assert!(args.contains(&"--fail".to_string()));
        assert!(args.contains(&"--silent".to_string()));
        assert!(!args.iter().any(|a| a == "--location" || a == "-L"));
        assert!(args.iter().all(|a| !a.contains("http://")));
        assert_eq!(args.last().map(String::as_str), Some(GITHUB_ADVISORY_URL));
        assert!(!args.iter().any(|a| a.contains("sh -c") || a.contains(';')));

        let cisa = curl_args(AdvisorySource::CisaKev).unwrap();
        assert_eq!(cisa.last().map(String::as_str), Some(CISA_KEV_URL));

        assert!(matches!(
            curl_args(AdvisorySource::Osv),
            Err(IntelError::UnsupportedLiveFetch(_))
        ));
        assert!(matches!(
            curl_args(AdvisorySource::Nvd),
            Err(IntelError::UnsupportedSource(AdvisorySource::Nvd))
        ));
        assert!(matches!(
            curl_args(AdvisorySource::Curated),
            Err(IntelError::UnsupportedSource(AdvisorySource::Curated))
        ));
    }

    #[test]
    fn live_fetcher_runs_fixed_command_and_parses_github_fixture() {
        let runner = SpyRunner::ok(
            br#"[{
                "ghsa_id": "GHSA-0000-0000-0000",
                "cve_id": "CVE-2099-00001",
                "severity": "HIGH",
                "published_at": "2099-01-01T00:00:00Z",
                "vulnerabilities": [{
                    "package": {"ecosystem": "npm", "name": "Synthetic-Pkg"},
                    "vulnerable_version_range": ">= 1.0.0, < 1.2.0"
                }],
                "references": [{"url": "https://github.com/advisories/GHSA-0000-0000-0000"}]
            }]"#,
        );
        let fetcher = LiveFetcher::with_runner(runner);
        let feed = fetcher
            .fetch(
                AdvisorySource::GitHubAdvisory,
                &IntelConsent::network_update_only(),
                now(),
            )
            .unwrap();
        assert_eq!(feed.source, AdvisorySource::GitHubAdvisory);
        assert_eq!(feed.advisories.len(), 1);
        assert_eq!(feed.advisories[0].canonical_name, "synthetic-pkg");
        let calls = fetcher.runner.calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].program, CURL_BIN);
        assert_eq!(
            calls[0].args,
            curl_args(AdvisorySource::GitHubAdvisory).unwrap()
        );
        assert_eq!(calls[0].timeout, Duration::from_secs(FETCH_TIMEOUT_SECS));
        assert_eq!(calls[0].max_stdout, MAX_INPUT_BYTES);
    }

    #[test]
    fn live_fetcher_propagates_provider_error_without_partial_results() {
        let runner = SpyRunner::failing(IntelError::Timeout { seconds: 20 });
        let fetcher = LiveFetcher::with_runner(runner);
        let err = fetcher
            .fetch(
                AdvisorySource::CisaKev,
                &IntelConsent::network_update_only(),
                now(),
            )
            .unwrap_err();
        assert_eq!(err, IntelError::Timeout { seconds: 20 });
        assert_eq!(fetcher.runner.call_count(), 1);
    }

    #[test]
    fn live_fetcher_rejects_oversized_runner_output() {
        let runner = SpyRunner::ok(&vec![b' '; MAX_INPUT_BYTES + 1]);
        let fetcher = LiveFetcher::with_runner(runner);
        let err = fetcher
            .fetch(
                AdvisorySource::CisaKev,
                &IntelConsent::network_update_only(),
                now(),
            )
            .unwrap_err();
        assert_eq!(
            err,
            IntelError::ResponseTooLarge {
                limit: MAX_INPUT_BYTES
            }
        );
    }

    #[test]
    fn nvd_and_curated_are_unsupported_even_with_consent() {
        let runner = SpyRunner::ok(b"{}");
        let fetcher = LiveFetcher::with_runner(runner);
        let consent = IntelConsent::network_update_and_package_lookup();
        for source in [AdvisorySource::Nvd, AdvisorySource::Curated] {
            let err = fetcher.fetch(source, &consent, now()).unwrap_err();
            assert_eq!(err, IntelError::UnsupportedSource(source));
        }
        assert_eq!(fetcher.runner.call_count(), 0);
    }

    #[test]
    fn fixture_fetcher_parses_and_simulates_provider_errors() {
        let feed = br#"{"vulnerabilities":[]}"#;
        let fetcher = FixtureFetcher::new()
            .with_feed(AdvisorySource::CisaKev, feed.as_slice())
            .with_error(
                AdvisorySource::GitHubAdvisory,
                IntelError::Timeout { seconds: 20 },
            );
        let ok = fetcher
            .fetch(AdvisorySource::CisaKev, &IntelConsent::none(), now())
            .unwrap();
        assert_eq!(ok.advisories.len(), 0);
        assert_eq!(
            fetcher
                .fetch(AdvisorySource::GitHubAdvisory, &IntelConsent::none(), now())
                .unwrap_err(),
            IntelError::Timeout { seconds: 20 }
        );
        assert_eq!(
            fetcher
                .fetch(AdvisorySource::Osv, &IntelConsent::none(), now())
                .unwrap_err(),
            IntelError::NoFixtureData(AdvisorySource::Osv)
        );
        assert_eq!(
            fetcher
                .fetch(AdvisorySource::Nvd, &IntelConsent::none(), now())
                .unwrap_err(),
            IntelError::UnsupportedSource(AdvisorySource::Nvd)
        );
    }
}
