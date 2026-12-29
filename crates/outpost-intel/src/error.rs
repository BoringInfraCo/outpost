//! Typed, payload-free errors for intel parsing and fetching.
//!
//! Error messages never include untrusted feed content, stderr or response
//! bodies: only static field names/reasons, bounds, timestamps and exit codes.
//! That keeps canaries and prompt-injection payloads out of logs and IPC.

use outpost_core::AdvisorySource;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IntelError {
    #[error("input is {actual} bytes; limit is {limit} bytes")]
    InputTooLarge { actual: usize, limit: usize },
    #[error("JSON nesting exceeds maximum depth of {limit}")]
    DepthExceeded { limit: usize },
    #[error("feed has {actual} records; limit is {limit}")]
    TooManyRecords { actual: usize, limit: usize },
    #[error("field '{field}' exceeds limit of {limit} entries")]
    LimitExceeded { field: &'static str, limit: usize },
    #[error("malformed JSON at line {line} column {column}")]
    MalformedJson { line: usize, column: usize },
    #[error("invalid feed shape at field '{field}': {reason}")]
    InvalidShape {
        field: &'static str,
        reason: &'static str,
    },
    #[error("invalid field '{field}': {reason}")]
    InvalidField {
        field: &'static str,
        reason: &'static str,
    },
    #[error("unsupported advisory source: {0:?}")]
    UnsupportedSource(AdvisorySource),
    #[error("explicit network update consent is required")]
    ConsentRequired,
    #[error("live fetch unsupported: {0}")]
    UnsupportedLiveFetch(&'static str),
    #[error("no fixture feed is configured for source {0:?}")]
    NoFixtureData(AdvisorySource),
    #[error("provider request timed out after {seconds}s")]
    Timeout { seconds: u64 },
    #[error("provider response exceeds {limit} bytes")]
    ResponseTooLarge { limit: usize },
    #[error("provider process failed with code {code:?}")]
    ProviderFailed { code: Option<i32> },
    #[error("process could not be started: {0}")]
    ProcessSpawn(&'static str),
}
