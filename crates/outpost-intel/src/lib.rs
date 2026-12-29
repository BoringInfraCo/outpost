//! Outpost threat-intelligence adapters: versioned, bounded normalization of
//! advisory feeds into [`outpost_core::Advisory`] records, freshness helpers
//! and an opt-in, fixed-argument live fetcher.
//!
//! Security invariants (DETECTION_ENGINE_SPEC.md, SECURITY_AND_PRIVACY.md,
//! ADR 0002):
//! - No network by default. Live fetch requires explicit network consent;
//!   OSV package queries require separate package lookup consent.
//! - Input is bounded (bytes, records, string lengths, JSON depth) before and
//!   during parsing; errors are typed and never echo feed content.
//! - Feed free text (`summary`, `description`, `details`, `notes`, ...) is
//!   ignored and never stored. Only allowlisted normalized fields survive.
//! - Reference URLs must be HTTPS on a fixed host allowlist with no userinfo,
//!   port, redirect or path traversal; anything else becomes `None`.
//! - Provider failure or stale cache never clears cached advisories and never
//!   marks assets unaffected; storage commits validated feeds atomically.
//! - Normalized records are local cache data only: provider data licensing
//!   (especially OSV upstream data, OSS03/U05) is not resolved here.

mod error;
mod fetch;
mod freshness;
mod github;
mod kev;
mod limits;
mod normalize;
mod osv;

pub use error::IntelError;
pub use fetch::{
    ACCEPT_HEADER, AdvisoryFetcher, CURL_BIN, CommandOutput, CommandRunner, FETCH_TIMEOUT_SECS,
    FetchedFeed, FixtureFetcher, IntelConsent, LiveFetcher, SystemCommandRunner, USER_AGENT,
    curl_args, fetch_live, fetch_live_at, parse_feed,
};
pub use freshness::{
    CachedFeed, Freshness, RefreshOutcome, STALE_AFTER, TTL, apply_refresh_result, freshness,
    is_due_for_refresh, is_stale,
};
pub use github::{GITHUB_ATTRIBUTION, parse_github_advisory_response};
pub use kev::{KEV_ATTRIBUTION, parse_cisa_kev};
pub use limits::{
    MAX_AFFECTED_PER_VULN, MAX_ALIASES, MAX_ID_BYTES, MAX_IDENTIFIERS, MAX_INPUT_BYTES,
    MAX_JSON_DEPTH, MAX_NAME_BYTES, MAX_PACKAGE_QUERIES, MAX_QUERYBATCH_VULNS_PER_QUERY,
    MAX_RANGE_EVENTS, MAX_RANGES, MAX_RECORDS, MAX_REFERENCES, MAX_URL_BYTES, MAX_VERSION_BYTES,
    MAX_VERSION_RANGE_BYTES, MAX_VERSIONS, MAX_VULNERABILITIES_PER_ADVISORY,
};
pub use normalize::{
    CISA_KEV_CATALOG_URL, CISA_KEV_URL, GITHUB_ADVISORY_URL, OSV_QUERYBATCH_URL, source_url,
};
pub use osv::{
    OSV_ATTRIBUTION, OsvBatchVuln, OsvQueryBatchItem, OsvQueryBatchResponse, PackageQuery,
    build_osv_querybatch_body, parse_osv_querybatch_response, parse_osv_response,
};
