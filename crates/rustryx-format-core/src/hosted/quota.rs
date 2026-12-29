//! Write budget: how many bytes one upload (or cache fill) may still add.
//!
//! The budget is the smallest of the blob size cap, the room left in the repository
//! quota and the room left in the blob store quota. It is used twice, which is how
//! the spec's "by declared size before, by actual size after" is met: the declared
//! length is compared with it before the body is read, and the same number is the
//! byte limit of the sink, so the actual size is enforced while the bytes stream in
//! and nothing over the limit is ever written.
//!
//! Concurrent writers each see the same usage and may together overshoot by their
//! combined size. Quotas are a soft capacity guard (SRE-31 raises an alert at 80%),
//! not an accounting lock.

use crate::context::FormatContext;
use crate::error::FormatError;

/// What limited the budget; selects the error when the limit is crossed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LimitedBy {
    /// The global blob size cap (`Limits::max_blob_bytes`): 413.
    MaxBlob,
    /// A repository or blob store quota: 507.
    Quota,
}

/// Bytes that may still be written.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Budget {
    pub(crate) bytes: u64,
    pub(crate) limited_by: LimitedBy,
    pub(crate) max_blob_bytes: u64,
}

impl Budget {
    /// The error for crossing the budget.
    pub(crate) fn exceeded(&self) -> FormatError {
        match self.limited_by {
            LimitedBy::MaxBlob => FormatError::PayloadTooLarge {
                limit: self.max_blob_bytes,
            },
            LimitedBy::Quota => FormatError::QuotaExceeded,
        }
    }

    /// Rejects a declared size that cannot fit.
    pub(crate) fn check_declared(&self, declared: Option<u64>) -> Result<(), FormatError> {
        match declared {
            Some(size) if size > self.bytes => Err(self.exceeded()),
            _ => Ok(()),
        }
    }
}

/// `quota - used + credit`, never below zero.
fn room(quota: u64, used: u64, credit: u64) -> u64 {
    quota.saturating_add(credit).saturating_sub(used)
}

/// Sizes of the files that go when a write is through, 0 for none.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Replaced {
    /// The asset at the path of the write. The write itself replaces it.
    pub(crate) here: u64,
    /// The asset of `UploadSpec::replaces`, at another path of the repository. The format
    /// deletes it after the write.
    pub(crate) elsewhere: u64,
    /// `UploadSpec::after_removal`.
    pub(crate) after_removal: bool,
}

/// Room in a repository quota. Both files come back to the repository. A write no larger than
/// the one elsewhere fits a repository that is over its limit too, because the transaction does
/// not refuse a write that does not grow.
fn repository_room(quota: u64, used: u64, replaced: Replaced) -> u64 {
    let credit = replaced.here.saturating_add(replaced.elsewhere);
    room(quota, used, credit).max(replaced.elsewhere)
}

/// Room in a blob store quota. Replaced blobs still occupy the store until GC removes them, so
/// there is no credit. A write that finishes a removal passes a full store all the same when it is
/// smaller than the file it replaces elsewhere. What it takes until GC is paid by the content that
/// was removed, which needed room to get in. Any other write gets nothing for being smaller: one
/// that shrinks a large document by a byte can be repeated until the disk is full.
fn store_room(quota: u64, used: u64, replaced: Replaced) -> u64 {
    let available = room(quota, used, 0);
    if replaced.after_removal {
        available.max(replaced.elsewhere.saturating_sub(1))
    } else {
        available
    }
}

/// Computes the budget for a write to the context's repository.
///
/// `replaced_size` is the size of the asset a re-publish will replace: that space
/// is returned to the repository when the old blob loses its reference.
pub(crate) async fn budget(cx: &FormatContext, replaced_size: u64) -> Result<Budget, FormatError> {
    let replaced = Replaced {
        here: replaced_size,
        ..Replaced::default()
    };
    budget_replacing(cx, replaced).await
}

/// [`budget`] for a write that takes the place of a file at another path as well.
pub(crate) async fn budget_replacing(
    cx: &FormatContext,
    replaced: Replaced,
) -> Result<Budget, FormatError> {
    let repository = cx.repository();
    let max_blob_bytes = cx.limits().max_blob_bytes;
    let mut result = Budget {
        bytes: max_blob_bytes,
        limited_by: LimitedBy::MaxBlob,
        max_blob_bytes,
    };
    if let Some(quota) = repository.quota_bytes {
        let used = cx
            .ports()
            .blobs
            .used_bytes_by_repository(repository.id)
            .await?;
        let available = repository_room(quota, used, replaced);
        if available < result.bytes {
            result.bytes = available;
            result.limited_by = LimitedBy::Quota;
        }
    }
    if let Some(definition) = cx
        .ports()
        .blob_store_defs
        .get(repository.blob_store_id)
        .await?
        && let Some(quota) = definition.quota_bytes
    {
        let used = cx.ports().blobs.used_bytes_by_store(definition.id).await?;
        let available = store_room(quota, used, replaced);
        if available < result.bytes {
            result.bytes = available;
            result.limited_by = LimitedBy::Quota;
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_never_underflows() {
        assert_eq!(room(100, 40, 0), 60);
        assert_eq!(room(100, 140, 0), 0);
        assert_eq!(room(100, 140, 50), 10);
        assert_eq!(room(u64::MAX, 1, u64::MAX), u64::MAX - 1);
    }

    fn replaced(here: u64, elsewhere: u64) -> Replaced {
        Replaced {
            here,
            elsewhere,
            after_removal: false,
        }
    }

    fn removal(here: u64, elsewhere: u64) -> Replaced {
        Replaced {
            after_removal: true,
            ..replaced(here, elsewhere)
        }
    }

    #[test]
    fn a_repository_gets_the_room_of_both_files_back() {
        assert_eq!(repository_room(100, 100, replaced(0, 0)), 0);
        assert_eq!(repository_room(100, 100, replaced(40, 0)), 40);
        assert_eq!(repository_room(100, 100, replaced(0, 40)), 40);
        assert_eq!(repository_room(100, 90, replaced(20, 40)), 70);
        assert_eq!(
            repository_room(100, 100, replaced(u64::MAX, 1)),
            u64::MAX - 100
        );
    }

    #[test]
    fn a_repository_over_its_limit_takes_what_does_not_grow_it() {
        assert_eq!(repository_room(10, 100, replaced(0, 40)), 40);
        assert_eq!(repository_room(0, 100, replaced(30, 40)), 40);
        assert_eq!(repository_room(10, 100, replaced(40, 0)), 0, "as before");
    }

    #[test]
    fn a_full_blob_store_takes_a_smaller_file_after_a_removal_only() {
        assert_eq!(store_room(100, 100, removal(40, 0)), 0);
        assert_eq!(store_room(100, 100, removal(0, 40)), 39);
        assert_eq!(store_room(10, 100, removal(40, 40)), 39);
        assert_eq!(store_room(100, 100, removal(0, 1)), 0);
        assert_eq!(store_room(100, 100, removal(0, 0)), 0);
        // Growth needs room, and what there is is not added to the replaced file.
        assert_eq!(store_room(100, 50, removal(0, 40)), 50);
        assert_eq!(store_room(100, 70, removal(0, 40)), 39);
        // Being smaller is not enough.
        assert_eq!(store_room(100, 100, replaced(40, 40)), 0);
        assert_eq!(store_room(100, 70, replaced(0, 40)), 30);
    }

    #[test]
    fn exceeded_error_depends_on_the_limiting_factor() {
        let by_cap = Budget {
            bytes: 10,
            limited_by: LimitedBy::MaxBlob,
            max_blob_bytes: 10,
        };
        assert!(matches!(
            by_cap.exceeded(),
            FormatError::PayloadTooLarge { limit: 10 }
        ));
        let by_quota = Budget {
            limited_by: LimitedBy::Quota,
            ..by_cap
        };
        assert!(matches!(by_quota.exceeded(), FormatError::QuotaExceeded));
        assert!(by_cap.check_declared(Some(10)).is_ok());
        assert!(by_cap.check_declared(None).is_ok());
        assert!(by_cap.check_declared(Some(11)).is_err());
    }
}
