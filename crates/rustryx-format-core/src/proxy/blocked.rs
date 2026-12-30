//! What a proxy repository answers while an administrator has blocked its upstream.
//!
//! The block is a promise that nothing leaves the node for this repository. The executor keeps
//! it for every call ([`UpstreamCall::new`] carries the flag, and a blocked call is refused
//! before anything else). This module is the other half: what the cache answers meanwhile.
//!
//! * A cached copy is served **whatever its age**. The limit on stale copies
//!   (`stale_max_age`) is for an upstream that failed on its own; here an administrator chose
//!   to run from the cache, for as long as it takes.
//! * A cache reset does not change that: the copy is not fresh, and it is still the only one.
//! * A 404 that was remembered before the block stays a 404 for its time. It is not asked
//!   again, and it is what the upstream said.
//! * Everything else is a 503 and never a 404: "this node does not know" must not be cached by
//!   a client as "it does not exist". A group skips such a member and asks the next one, as it
//!   does for a member whose upstream is down.
//!
//! [`UpstreamCall::new`]: super::executor::UpstreamCall::new

use std::time::Duration;

use axum_core::body::Body;
use http::Response;
use rustryx_core::model::Asset;

use super::upstream::MANUAL_BLOCK_REASON;
use super::{Prepared, ProxyPipeline, freshness};
use crate::error::FormatError;
use crate::hosted::{CacheStatus, ServeOptions, serve_asset};
use crate::metrics;
use crate::request::ArtifactRequest;

impl ProxyPipeline<'_> {
    /// True when an administrator blocked the upstream of this repository. A format that asks
    /// the upstream before it looks into the cache checks this first and serves what it has.
    #[must_use]
    pub fn is_blocked(&self) -> bool {
        (self.cx.repository().proxy.as_ref()).is_some_and(|config| config.blocked)
    }

    /// True when `asset` was written at or before the last cache reset of this repository, so
    /// its content has to be read from the upstream again. For formats that serve some paths
    /// without the TTL (content that does not change): after a reset such a copy is read once
    /// more through the pipeline, which stamps it past the reset.
    #[must_use]
    pub fn reset_since(&self, asset: &Asset) -> bool {
        let reset =
            (self.cx.repository().proxy.as_ref()).and_then(|config| config.cache_invalidated_at);
        freshness::reset_since(asset.updated_at, reset)
    }

    /// The cached file at the path of `req`, when the repository is blocked and has one. `None`
    /// otherwise, and the caller goes on as usual.
    ///
    /// For a format that reads an index of the upstream before it serves a file (to learn the
    /// digest, or whether the version is listed): while blocked that index may be gone from the
    /// cache although the file is there, and the file is what was asked for. It was verified
    /// when it was cached.
    ///
    /// # Errors
    /// Store and blob errors, and what a conditional or range request can fail with.
    pub async fn cached_while_blocked(
        &self,
        req: &ArtifactRequest,
    ) -> Result<Option<Response<Body>>, FormatError> {
        let cx = self.cx;
        let repository = cx.repository();
        let Some(config) = repository.proxy.as_ref().filter(|config| config.blocked) else {
            return Ok(None);
        };
        let path = req.path.as_str();
        let Some(asset) = cx.ports().assets.get_by_path(repository.id, path).await? else {
            return Ok(None);
        };
        let ttl = Duration::from_secs(config.content_max_age_secs);
        let fresh = freshness::is_fresh(cx.now(), &asset, ttl, config.cache_invalidated_at);
        let (status, label) = cache_state(fresh);
        metrics::cache_result(repository.format, label);
        let options = ServeOptions {
            cache: Some(status),
            count_download: true,
        };
        serve_asset(cx, &req.head, &asset, options).await.map(Some)
    }

    /// What the cache answers before a fill is started or joined: the answer of a blocked
    /// repository, a fresh copy, or a 404 that is still remembered. `None` when the upstream
    /// has to be asked.
    pub(super) async fn before_flight(
        &self,
        existing: Option<&Asset>,
        fresh: bool,
        prepared: &Prepared,
    ) -> Result<Option<(Asset, CacheStatus)>, FormatError> {
        let repository = self.cx.repository();
        if prepared.config.blocked {
            // A blocked repository starts no fill and waits for none.
            let answer = self.while_blocked(existing.cloned(), fresh, prepared);
            return answer.await.map(Some);
        }
        if let Some(asset) = existing
            && fresh
        {
            metrics::cache_result(repository.format, "hit");
            return Ok(Some((asset.clone(), CacheStatus::Hit)));
        }
        let remembered = (self.cx.shared.negative)
            .contains(repository.id, &prepared.cache_path, prepared.reset())
            .await;
        if remembered {
            metrics::cache_result(repository.format, "negative");
            return Err(FormatError::NotFound);
        }
        Ok(None)
    }

    /// The answer of a blocked repository for one path: the copy, a remembered 404, or 503.
    async fn while_blocked(
        &self,
        existing: Option<Asset>,
        fresh: bool,
        prepared: &Prepared,
    ) -> Result<(Asset, CacheStatus), FormatError> {
        let repository = self.cx.repository();
        if let Some(asset) = existing {
            let (status, label) = cache_state(fresh);
            metrics::cache_result(repository.format, label);
            return Ok((asset, status));
        }
        let remembered = (self.cx.shared.negative)
            .contains(repository.id, &prepared.cache_path, prepared.reset())
            .await;
        if remembered {
            metrics::cache_result(repository.format, "negative");
            return Err(FormatError::NotFound);
        }
        Err(blocked_error())
    }
}

fn cache_state(fresh: bool) -> (CacheStatus, &'static str) {
    if fresh {
        (CacheStatus::Hit, "hit")
    } else {
        (CacheStatus::Stale, "stale")
    }
}

/// The 503 of a blocked repository that has nothing cached to answer with.
fn blocked_error() -> FormatError {
    FormatError::Unavailable {
        reason: MANUAL_BLOCK_REASON,
        retry_after: None,
    }
}
