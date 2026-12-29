//! Freshness and refresh helpers for cached advisory feeds.
//!
//! TTL is 24 hours (refresh target); cached data becomes stale after 72 hours.
//! Staleness never deletes cached advisories and a provider failure never
//! turns into an "unaffected" result: failure retains the prior cache and
//! returns the typed error (DETECTION_ENGINE_SPEC.md, ADR 0002).

use chrono::{DateTime, Duration, Utc};
use outpost_core::{Advisory, AdvisorySource};
use serde::{Deserialize, Serialize};

use crate::error::IntelError;
use crate::fetch::FetchedFeed;

/// Target refresh interval.
pub const TTL: Duration = Duration::hours(24);
/// Age after which cached data is labelled stale. Cached data is retained.
pub const STALE_AFTER: Duration = Duration::hours(72);

/// Freshness classification for a successfully fetched feed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Freshness {
    /// Age is below [`TTL`] (under 24h): fresh, no refresh needed.
    Fresh,
    /// Age is at least [`TTL`] but below [`STALE_AFTER`] (24h–72h): usable
    /// cache, refresh is due.
    RefreshDue,
    /// Age is at least [`STALE_AFTER`] (72h+): labelled stale, still retained.
    Stale,
}

impl Freshness {
    pub fn as_str(self) -> &'static str {
        match self {
            Freshness::Fresh => "fresh",
            Freshness::RefreshDue => "refresh_due",
            Freshness::Stale => "stale",
        }
    }

    pub fn is_fresh(self) -> bool {
        matches!(self, Freshness::Fresh)
    }

    pub fn is_due_for_refresh(self) -> bool {
        !self.is_fresh()
    }

    pub fn is_stale(self) -> bool {
        matches!(self, Freshness::Stale)
    }
}

/// Classifies `fetched_at` relative to `now`. Future timestamps (clock skew)
/// are treated as fresh rather than panicking.
pub fn freshness(fetched_at: DateTime<Utc>, now: DateTime<Utc>) -> Freshness {
    let age = now.signed_duration_since(fetched_at);
    if age >= STALE_AFTER {
        Freshness::Stale
    } else if age >= TTL {
        Freshness::RefreshDue
    } else {
        Freshness::Fresh
    }
}

/// True when age is at least the 24h TTL.
pub fn is_due_for_refresh(fetched_at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    freshness(fetched_at, now).is_due_for_refresh()
}

/// True when age is at least the 72h stale threshold.
pub fn is_stale(fetched_at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    freshness(fetched_at, now).is_stale()
}

/// Last successfully validated feed for one source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedFeed {
    pub source: AdvisorySource,
    pub advisories: Vec<Advisory>,
    pub fetched_at: DateTime<Utc>,
}

impl CachedFeed {
    pub fn from_fetched(feed: FetchedFeed) -> Self {
        Self {
            source: feed.source,
            advisories: feed.advisories,
            fetched_at: feed.fetched_at,
        }
    }

    pub fn freshness(&self, now: DateTime<Utc>) -> Freshness {
        freshness(self.fetched_at, now)
    }

    pub fn is_due_for_refresh(&self, now: DateTime<Utc>) -> bool {
        is_due_for_refresh(self.fetched_at, now)
    }

    pub fn is_stale(&self, now: DateTime<Utc>) -> bool {
        is_stale(self.fetched_at, now)
    }
}

/// Pure outcome of applying a fetch result to the previous cache snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// A validated feed arrived and replaces the previous snapshot. Storage is
    /// responsible for committing it atomically in one transaction.
    Updated {
        feed: CachedFeed,
        freshness: Freshness,
    },
    /// The provider/parse failed. `cached` is the previous snapshot, unchanged
    /// (or `None` when there was no prior valid cache). This is an error state,
    /// never "unaffected".
    Failed {
        error: IntelError,
        cached: Option<CachedFeed>,
        freshness: Option<Freshness>,
    },
}

impl RefreshOutcome {
    pub fn is_updated(&self) -> bool {
        matches!(self, RefreshOutcome::Updated { .. })
    }

    pub fn cached(&self) -> Option<&CachedFeed> {
        match self {
            RefreshOutcome::Updated { feed, .. } => Some(feed),
            RefreshOutcome::Failed { cached, .. } => cached.as_ref(),
        }
    }

    pub fn freshness(&self) -> Option<Freshness> {
        match self {
            RefreshOutcome::Updated { freshness, .. } => Some(*freshness),
            RefreshOutcome::Failed { freshness, .. } => *freshness,
        }
    }

    pub fn error(&self) -> Option<&IntelError> {
        match self {
            RefreshOutcome::Updated { .. } => None,
            RefreshOutcome::Failed { error, .. } => Some(error),
        }
    }
}

/// Applies a fetch result to the previous cache without performing IO.
///
/// On failure the previous `CachedFeed` is returned untouched inside
/// [`RefreshOutcome::Failed`]; callers must not clear advisories or report
/// assets unaffected because a provider failed.
pub fn apply_refresh_result(
    previous: Option<CachedFeed>,
    result: Result<FetchedFeed, IntelError>,
    now: DateTime<Utc>,
) -> RefreshOutcome {
    match result {
        Ok(fetched) => {
            let feed = CachedFeed::from_fetched(fetched);
            let freshness = feed.freshness(now);
            RefreshOutcome::Updated { feed, freshness }
        }
        Err(error) => {
            let freshness = previous.as_ref().map(|cached| cached.freshness(now));
            RefreshOutcome::Failed {
                error,
                cached: previous,
                freshness,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(seconds: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(seconds, 0).single().unwrap()
    }

    #[test]
    fn freshness_boundaries_are_exact() {
        let fetched = at(1_000_000);
        assert_eq!(freshness(fetched, fetched), Freshness::Fresh);
        assert_eq!(
            freshness(
                fetched,
                fetched + Duration::hours(24) - Duration::seconds(1)
            ),
            Freshness::Fresh
        );
        assert_eq!(
            freshness(fetched, fetched + Duration::hours(24)),
            Freshness::RefreshDue
        );
        assert_eq!(
            freshness(
                fetched,
                fetched + Duration::hours(72) - Duration::seconds(1)
            ),
            Freshness::RefreshDue
        );
        assert_eq!(
            freshness(fetched, fetched + Duration::hours(72)),
            Freshness::Stale
        );
        assert!(!is_due_for_refresh(
            fetched,
            fetched + Duration::hours(24) - Duration::seconds(1)
        ));
        assert!(is_due_for_refresh(fetched, fetched + Duration::hours(24)));
        assert!(!is_stale(
            fetched,
            fetched + Duration::hours(72) - Duration::seconds(1)
        ));
        assert!(is_stale(fetched, fetched + Duration::hours(72)));
        assert!(!is_due_for_refresh(fetched, fetched + Duration::hours(1)));
    }

    #[test]
    fn clock_skew_is_fresh_not_panic() {
        let fetched = at(1_000_000);
        assert_eq!(
            freshness(fetched, fetched - Duration::hours(5)),
            Freshness::Fresh
        );
    }

    #[test]
    fn provider_failure_retains_previous_cache() {
        let fetched_at = at(1_000_000);
        let previous = CachedFeed {
            source: AdvisorySource::CisaKev,
            advisories: Vec::new(),
            fetched_at,
        };
        let now = fetched_at + Duration::hours(80);
        let outcome = apply_refresh_result(
            Some(previous.clone()),
            Err(IntelError::ConsentRequired),
            now,
        );
        match &outcome {
            RefreshOutcome::Failed {
                error,
                cached,
                freshness,
            } => {
                assert_eq!(*error, IntelError::ConsentRequired);
                assert_eq!(cached.as_ref(), Some(&previous));
                assert_eq!(*freshness, Some(Freshness::Stale));
            }
            RefreshOutcome::Updated { .. } => panic!("failure must not report an update"),
        }
        assert!(!outcome.is_updated());
        assert_eq!(outcome.error(), Some(&IntelError::ConsentRequired));
    }

    #[test]
    fn failure_without_cache_has_no_unaffected_result() {
        let outcome = apply_refresh_result(None, Err(IntelError::ConsentRequired), at(10));
        match outcome {
            RefreshOutcome::Failed {
                cached, freshness, ..
            } => {
                assert!(cached.is_none());
                assert!(freshness.is_none());
            }
            RefreshOutcome::Updated { .. } => panic!("failure must not report an update"),
        }
    }

    #[test]
    fn successful_refresh_reports_freshness() {
        let now = at(2_000_000);
        let fetched_at = now - Duration::hours(25);
        let outcome = apply_refresh_result(
            None,
            Ok(FetchedFeed {
                source: AdvisorySource::GitHubAdvisory,
                advisories: Vec::new(),
                fetched_at,
            }),
            now,
        );
        assert!(outcome.is_updated());
        assert_eq!(outcome.freshness(), Some(Freshness::RefreshDue));
        assert!(outcome.error().is_none());
        assert!(outcome.cached().is_some());
    }
}
