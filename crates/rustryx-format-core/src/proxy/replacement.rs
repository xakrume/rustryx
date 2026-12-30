//! The audit record of a copy whose bytes changed where they were not meant to.
//!
//! Some paths hold content that does not change at the upstream by the rules of the format (a
//! Maven release). A proxy still reads such a path again after a cache reset, because a reset is
//! how an administrator says "the copy may be wrong". When that read brings other bytes, the
//! copy is replaced, and the replacement is recorded with both digests: whoever built from the
//! old bytes can be found, and a release that changed at the upstream is never taken silently.

use rustryx_core::model::Asset;
use rustryx_core::ports::BlobCommit;

use super::fill::{ExistingCopy, FillPlan};
use super::freshness;
use crate::context::FormatContext;

/// Action of the record.
pub(super) const ACTION: &str = "proxy.content_replaced";

/// What follows a publish of new bytes over a copy: the copy is stamped past the cache reset
/// that made the fill read it again, and the replacement is recorded where the plan asks.
pub(super) async fn after_publish(
    cx: &FormatContext,
    plan: &FillPlan,
    asset: &Asset,
    commit: &BlobCommit,
) {
    freshness::settle_published(cx, asset, plan.reset).await;
    if plan.audit_replacement
        && let Some(copy) = &plan.existing
    {
        audit(cx, &plan.cache_path, copy, &commit.checksums.sha256).await;
    }
}

/// Records that the copy at `cache_path` was replaced by content with another digest.
async fn audit(cx: &FormatContext, cache_path: &str, old: &ExistingCopy, new: &str) {
    let repository = cx.repository();
    tracing::warn!(
        repository = %repository.name,
        path = %cache_path,
        "the upstream sent other bytes for a path that is not meant to change"
    );
    cx.audit_content(
        ACTION,
        format!("{}:{cache_path}", repository.name),
        "success",
        serde_json::json!({
            "path": cache_path,
            "old_sha256": old.sha256,
            "new_sha256": new,
        }),
    )
    .await;
}
