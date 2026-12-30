//! When a cached copy counts as fresh, and what a cache reset does to that.
//!
//! A copy is fresh while it is younger than the TTL of its kind **and** was written after the
//! last cache reset of the repository ([`ProxyConfig::cache_invalidated_at`]). "Written" is
//! `updated_at` of the asset: a fill sets it, and so does a revalidation that found the copy
//! current. A reset therefore deletes nothing: every copy stays, serves as the stale fallback
//! when the upstream is down, and is checked against the upstream on its next read.
//!
//! The reset is one instant stored with the repository and compared, on every node, with
//! timestamps that node or the database made. Three rules keep that comparison honest:
//!
//! * the mark has whole microseconds, the precision the database keeps; a timestamp is cut to
//!   the same precision before it is compared, so a store that keeps more digits (the one of
//!   the tests) decides exactly as the database does;
//! * equal means not fresh: a copy written in the microsecond of the reset may be the very
//!   content the reset is about;
//! * a refresh stamps the copy with [`past_reset`], which is later than the mark even when the
//!   clock that stamps is behind the clock that made the mark. Without it a refreshed copy
//!   would stay "older than the reset" for as long as the clocks disagree, and every read
//!   would ask the upstream again.
//!
//! Known limit: the fetch that is in flight while the reset is made counts as made after it,
//! because the copy it stores is stamped when it lands. A second reset settles such a case.
//!
//! [`ProxyConfig::cache_invalidated_at`]: rustryx_core::model::ProxyConfig::cache_invalidated_at

use std::time::Duration;

use rustryx_core::error::StoreError;
use rustryx_core::model::Asset;
use time::OffsetDateTime;

use crate::context::FormatContext;

const MICROSECOND: time::Duration = time::Duration::microseconds(1);

/// `at` without what is finer than a microsecond.
#[must_use]
pub fn whole_microseconds(at: OffsetDateTime) -> OffsetDateTime {
    let nanos = at.nanosecond();
    at.replace_nanosecond(nanos - nanos % 1_000).unwrap_or(at)
}

/// True when something written at `written` does not survive the reset: there was one, and it
/// was at or after `written`.
#[must_use]
pub fn reset_since(written: OffsetDateTime, reset: Option<OffsetDateTime>) -> bool {
    reset.is_some_and(|mark| whole_microseconds(written) <= mark)
}

/// The time to stamp a refreshed copy or a new memory of a 404 with: now, or just past the
/// reset when this clock has not reached it yet.
#[must_use]
pub fn past_reset(now: OffsetDateTime, reset: Option<OffsetDateTime>) -> OffsetDateTime {
    reset.map_or(now, |mark| now.max(mark + MICROSECOND))
}

/// Time since the copy was written.
pub(super) fn age(now: OffsetDateTime, asset: &Asset) -> Duration {
    // A copy "from the future" (clock skew between nodes) counts as brand new, not as expired.
    Duration::try_from(now - asset.updated_at).unwrap_or(Duration::ZERO)
}

/// Younger than `ttl` and written after the last reset.
pub(super) fn is_fresh(
    now: OffsetDateTime,
    asset: &Asset,
    ttl: Duration,
    reset: Option<OffsetDateTime>,
) -> bool {
    age(now, asset) < ttl && !reset_since(asset.updated_at, reset)
}

/// Marks a copy the upstream confirmed as written now, past the reset.
pub(super) async fn confirm(
    cx: &FormatContext,
    asset: rustryx_core::ids::AssetId,
    reset: Option<OffsetDateTime>,
) -> Result<(), StoreError> {
    let at = past_reset(cx.now(), reset);
    cx.ports().assets.touch_fresh(asset, at).await
}

/// After a publish: the store stamps the copy with its own clock, which may be behind the one
/// that made the reset. Such a copy is moved past the reset, so that it is read once and not on
/// every request. A failure is logged and not returned: the copy is stored, and the worst that
/// follows is one more request to the upstream.
pub(super) async fn settle_published(
    cx: &FormatContext,
    asset: &Asset,
    reset: Option<OffsetDateTime>,
) {
    if !reset_since(asset.updated_at, reset) {
        return;
    }
    if let Err(error) = confirm(cx, asset.id, reset).await {
        tracing::warn!(
            repository = %cx.repository().name,
            path = %asset.path,
            %error,
            "a refreshed copy could not be marked as newer than the cache reset"
        );
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    const MARK: OffsetDateTime = datetime!(2026-10-24 09:15:30.123_456 UTC);

    #[test]
    fn a_time_is_cut_to_whole_microseconds() {
        let fine = datetime!(2026-10-24 09:15:30.123_456_789 UTC);
        assert_eq!(whole_microseconds(fine), MARK);
        assert_eq!(whole_microseconds(MARK), MARK);
    }

    #[test]
    fn what_was_written_at_or_before_the_reset_does_not_survive_it() {
        assert!(reset_since(MARK - MICROSECOND, Some(MARK)));
        assert!(reset_since(MARK, Some(MARK)), "equal is not fresh");
        assert!(!reset_since(MARK + MICROSECOND, Some(MARK)));
        assert!(!reset_since(MARK, None), "never reset");
    }

    #[test]
    fn digits_the_database_does_not_keep_must_not_decide() {
        // A store with nanoseconds holds this copy as "after" the mark; the database would
        // hold it as equal. Both must read it as not fresh.
        let fine = MARK + time::Duration::nanoseconds(999);
        assert!(reset_since(fine, Some(MARK)));
    }

    #[test]
    fn a_refresh_is_stamped_past_the_reset_even_by_a_clock_that_is_behind() {
        let behind = MARK - time::Duration::seconds(5);
        let stamp = past_reset(behind, Some(MARK));
        assert!(!reset_since(stamp, Some(MARK)));
        assert_eq!(stamp, MARK + MICROSECOND);
        let ahead = MARK + time::Duration::seconds(5);
        assert_eq!(past_reset(ahead, Some(MARK)), ahead);
        assert_eq!(past_reset(behind, None), behind);
    }
}
