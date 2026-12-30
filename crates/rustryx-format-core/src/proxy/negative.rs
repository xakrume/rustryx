//! Negative cache: remembers "the upstream said 404" for a configured time so a
//! missing artifact does not turn every request into an upstream call.
//!
//! Bounded (max capacity, entries evicted by `TinyLFU`) and per-entry TTL taken from
//! the repository's `negative_cache_ttl_secs`. A TTL of zero disables remembering.
//!
//! The memory is per node and has no "forget this repository": an entry carries the time it was
//! made, and a lookup ignores one made at or before the last cache reset of the repository. The
//! reset is stored with the repository, so every node forgets at once without being told.

use std::time::Duration;

use moka::Expiry;
use moka::future::Cache;
use rustryx_core::ids::RepositoryId;
use time::OffsetDateTime;

use super::freshness::reset_since;

type Key = (RepositoryId, String);

/// One remembered 404: how long it lives and when it was made, on the wall clock, because that
/// is what a cache reset is measured in.
#[derive(Clone, Copy)]
struct Remembered {
    ttl: Duration,
    made: OffsetDateTime,
}

struct PerEntryTtl;

impl Expiry<Key, Remembered> for PerEntryTtl {
    fn expire_after_create(
        &self,
        _key: &Key,
        entry: &Remembered,
        _created_at: std::time::Instant,
    ) -> Option<Duration> {
        Some(entry.ttl)
    }
}

/// Bounded cache of upstream 404 answers.
#[derive(Clone)]
pub struct NegativeCache {
    cache: Cache<Key, Remembered>,
}

impl NegativeCache {
    /// Creates a cache holding at most `capacity` entries.
    #[must_use]
    pub fn new(capacity: u64) -> Self {
        Self {
            cache: Cache::builder()
                .max_capacity(capacity)
                .expire_after(PerEntryTtl)
                .build(),
        }
    }

    /// True when a fresh "not found" for this path is remembered. `reset` is the last cache
    /// reset of the repository: what was remembered at or before it does not count. `None` for
    /// a repository that was never reset, and for a key that is no path.
    pub async fn contains(
        &self,
        repository: RepositoryId,
        path: &str,
        reset: Option<OffsetDateTime>,
    ) -> bool {
        self.cache
            .get(&(repository, path.to_owned()))
            .await
            .is_some_and(|entry| !reset_since(entry.made, reset))
    }

    /// Remembers a 404 for `ttl`, made at `made`. A zero TTL remembers nothing.
    pub async fn insert(
        &self,
        repository: RepositoryId,
        path: &str,
        ttl: Duration,
        made: OffsetDateTime,
    ) {
        if ttl.is_zero() {
            return;
        }
        let entry = Remembered { ttl, made };
        self.cache
            .insert((repository, path.to_owned()), entry)
            .await;
    }

    /// Forgets a path, for example after it was cached successfully.
    pub async fn remove(&self, repository: RepositoryId, path: &str) {
        self.cache.invalidate(&(repository, path.to_owned())).await;
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    const MADE: OffsetDateTime = datetime!(2026-10-24 09:15:30.000_500 UTC);

    #[tokio::test]
    async fn remembers_and_forgets() {
        let cache = NegativeCache::new(100);
        let repo = RepositoryId::generate();
        assert!(!cache.contains(repo, "a", None).await);
        cache.insert(repo, "a", Duration::from_secs(60), MADE).await;
        assert!(cache.contains(repo, "a", None).await);
        assert!(!cache.contains(repo, "b", None).await);
        assert!(
            !cache.contains(RepositoryId::generate(), "a", None).await,
            "keys are per repository"
        );
        cache.remove(repo, "a").await;
        assert!(!cache.contains(repo, "a", None).await);
    }

    #[tokio::test]
    async fn must_not_count_what_was_remembered_at_or_before_the_reset() {
        let cache = NegativeCache::new(100);
        let repo = RepositoryId::generate();
        cache.insert(repo, "a", Duration::from_secs(60), MADE).await;
        let micro = time::Duration::microseconds(1);
        assert!(cache.contains(repo, "a", Some(MADE - micro)).await);
        assert!(
            !cache.contains(repo, "a", Some(MADE)).await,
            "made in the instant of the reset: it may be what the reset is about"
        );
        assert!(!cache.contains(repo, "a", Some(MADE + micro)).await);
        assert!(
            cache.contains(repo, "a", None).await,
            "the entry is still there for a caller that knows no reset"
        );
    }

    #[tokio::test]
    async fn zero_ttl_disables_remembering() {
        let cache = NegativeCache::new(100);
        let repo = RepositoryId::generate();
        cache.insert(repo, "a", Duration::ZERO, MADE).await;
        assert!(!cache.contains(repo, "a", None).await);
    }

    #[tokio::test]
    async fn entries_expire_after_their_ttl() {
        let cache = NegativeCache::new(100);
        let repo = RepositoryId::generate();
        cache
            .insert(repo, "short", Duration::from_millis(150), MADE)
            .await;
        cache
            .insert(repo, "long", Duration::from_secs(60), MADE)
            .await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!cache.contains(repo, "short", None).await);
        assert!(cache.contains(repo, "long", None).await);
    }

    #[tokio::test]
    async fn must_stay_bounded() {
        let cache = NegativeCache::new(10);
        let repo = RepositoryId::generate();
        for i in 0..500 {
            cache
                .insert(repo, &format!("p{i}"), Duration::from_secs(60), MADE)
                .await;
        }
        cache.cache.run_pending_tasks().await;
        assert!(
            cache.cache.entry_count() <= 10,
            "count {}",
            cache.cache.entry_count()
        );
    }
}
