//! Proxy repositories: content is fetched from a remote repository and cached.
//!
//! Flow of a read that is not a fresh cache hit:
//!
//! ```text
//! request -> negative cache? -> singleflight join
//!   leader:   spawn fill task (upstream -> blob store [-> client tee]), wait for the head
//!   follower: wait for the leader's result
//! result -> serve from the blob store (or the tee), else stale copy, else error
//! ```
//!
//! Everything that makes this safe lives in the submodules: [`ssrf`] (what may be
//! requested), [`executor`] (timeouts, retries, breaker, concurrency cap),
//! [`flight`] (exactly one upstream request per key), [`negative`] (404 memory).
//!
//! Two settings of the repository change the flow, both set by an administrator and both read
//! from the repository of the request, so they act on every node at once:
//!
//! * the **manual block** ([`blocked`]): nothing is sent to the upstream. A cached copy is
//!   served whatever its age, a remembered 404 stays a 404, and anything else is a 503;
//! * the **cache reset** ([`freshness`]): a copy written at or before the reset is not fresh
//!   and a 404 remembered at or before it is forgotten, so the next read asks the upstream.
//!   Nothing is deleted. While the block is on, the block wins.
//!
//! The upstream's 401 and 403 are never forwarded: they become 502 (the client
//! cannot fix our credentials), or 404 for upstreams that answer 403 for a missing
//! object when the format says so ([`ProxyFetch::forbidden_is_miss`]).

mod blocked;
pub mod breaker;
pub mod executor;
mod fetch;
mod fill;
pub mod flight;
pub mod freshness;
pub mod negative;
pub mod probe;
mod redirect;
mod replacement;
pub mod ssrf;
mod target;
pub mod upstream;
pub(crate) mod validators;

use std::time::Duration;

use axum_core::body::Body;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use rustryx_core::error::UpstreamError as CoreUpstreamError;
use rustryx_core::model::{Asset, BlobRecord, Component, ProxyConfig, RepoType};
use rustryx_core::ports::BlobKey;
use time::OffsetDateTime;
use tokio::sync::oneshot;
use url::Url;

pub use fetch::ProxyFetch;
pub use fill::{FillFailure, FillOutcome};
pub use target::UpstreamPath;

use self::executor::{CallClass, UpstreamCall};
use self::fill::{ExistingCopy, FillJob, FillPlan, TeeHead, tee_body, tee_headers};
use self::flight::{FlightKey, Join, WaitError};
use self::target::build_upstream_url;
use crate::conditional::{etag_from_checksums, format_http_date};
use crate::context::FormatContext;
use crate::error::{FormatError, UpstreamFailureKind};
use crate::hosted::{
    CacheStatus, ServeOptions, X_RUSTRYX_CACHE, remove_asset, remove_component, serve_asset,
};
use crate::metrics;
use crate::path::NormalizedPath;
use crate::stream::collect_bounded;

/// Attempts at becoming (or following) a leader before giving up. A second one is
/// only needed when the first leader vanished without a result (shutdown).
const JOIN_ATTEMPTS: usize = 2;

/// A cached index document, read into memory within the document size limit.
#[derive(Debug, Clone)]
pub struct CachedDocument {
    /// The document bytes as the upstream sent them.
    pub body: Bytes,
    /// Content type recorded at fill time.
    pub content_type: String,
    /// Whether this was a hit, a fresh fetch or a stale fallback.
    pub cache: CacheStatus,
    /// When the cached copy was written.
    pub last_modified: OffsetDateTime,
    /// Strong validator derived from the content hash.
    pub etag: String,
}

impl CachedDocument {
    /// Headers every index response should carry: `ETag`, `Last-Modified`, the cache
    /// marker and, for a stale copy, `Warning: 110`. Content type and length are the
    /// format's to set, because it may rewrite the body.
    #[must_use]
    pub fn response_headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Ok(value) = HeaderValue::from_str(&self.etag) {
            headers.insert(header::ETAG, value);
        }
        if let Ok(value) = HeaderValue::from_str(&format_http_date(self.last_modified)) {
            headers.insert(header::LAST_MODIFIED, value);
        }
        headers.insert(
            X_RUSTRYX_CACHE,
            HeaderValue::from_static(self.cache.as_str()),
        );
        if self.cache == CacheStatus::Stale {
            headers.insert(
                header::WARNING,
                HeaderValue::from_static("110 - \"Response is stale\""),
            );
        }
        headers
    }
}

/// Fetches from the upstream of the context's proxy repository.
pub struct ProxyPipeline<'a> {
    cx: &'a FormatContext,
}

/// Outcome of the shared resolution step.
enum Resolved {
    /// A cached asset to serve.
    Asset(Box<Asset>, CacheStatus),
    /// A live tee of the leader's fill.
    Tee(TeeHead),
}

/// Request-independent facts computed once per fetch.
struct Prepared {
    config: ProxyConfig,
    cache_path: String,
    url: Url,
    headers: HeaderMap,
    ttl: Duration,
}

impl Prepared {
    /// The last cache reset of the repository.
    fn reset(&self) -> Option<OffsetDateTime> {
        self.config.cache_invalidated_at
    }
}

impl<'a> ProxyPipeline<'a> {
    pub(crate) fn new(cx: &'a FormatContext) -> Self {
        Self { cx }
    }

    /// Deletes the cached copy at `path`: the next request for it asks the upstream again. Returns
    /// the blob that lost its last reference.
    ///
    /// The same policy hook, transaction, event and audit record as
    /// [`HostedPipeline::delete`](crate::hosted::HostedPipeline::delete). Only `write_policy` is not
    /// asked: a proxy is always `deny`, which keeps clients from publishing into the cache and
    /// says nothing about dropping a copy from it.
    ///
    /// Cancel safe: the delete is one statement.
    ///
    /// # Errors
    /// `MethodNotAllowed` when the repository is not a proxy, `NotFound` when there is no such
    /// copy, `Policy` when immutability, a hold or read only mode refuses.
    pub async fn evict(&self, path: &NormalizedPath) -> Result<Option<BlobRecord>, FormatError> {
        self.require_proxy()?;
        remove_asset(self.cx, path).await
    }

    /// Deletes the cached copies of a whole component: [`Self::evict`] with the rules of
    /// [`HostedPipeline::delete_component`](crate::hosted::HostedPipeline::delete_component).
    ///
    /// # Errors
    /// As [`Self::evict`]. `NotFound` for a component of another repository.
    pub async fn evict_component(
        &self,
        component: &Component,
        files: &[Asset],
    ) -> Result<bool, FormatError> {
        self.require_proxy()?;
        remove_component(self.cx, component, files).await
    }

    fn require_proxy(&self) -> Result<(), FormatError> {
        if self.cx.repository().repo_type == RepoType::Proxy {
            Ok(())
        } else {
            Err(FormatError::MethodNotAllowed { allow: "GET, HEAD" })
        }
    }

    /// Serves an artifact: from the cache when fresh, otherwise by filling the cache
    /// from the upstream. The first request of a burst receives the body streamed
    /// while it is written to the blob store (a tee); concurrent requests for the
    /// same key wait for that fill and then read the cached copy, so N concurrent
    /// misses cause one upstream request.
    ///
    /// When the fill needs the bytes verified first (an expected checksum is known),
    /// nothing is streamed until the copy is complete and verified. If the upstream
    /// is unavailable and an expired copy exists, that copy is served with
    /// `X-Rustryx-Cache: STALE` and `Warning: 110`.
    ///
    /// A `HEAD` that misses the cache is answered from an upstream `HEAD` without
    /// filling the cache. A `Range` header on a miss is ignored (the full body is
    /// sent with 200), which RFC 9110 permits.
    ///
    /// Cancel safe: the fill runs in its own tracked task. Dropping this future (the
    /// client left) does not stop the fill, and the singleflight key is released
    /// when the fill ends.
    ///
    /// # Errors
    /// `NotFound`, an upstream failure mapped to 502/504, `Unavailable` (503) when the
    /// concurrency cap is exhausted, store errors. Never 401 or 403 from the upstream.
    pub async fn fetch_artifact(
        &self,
        fetch: ProxyFetch<'_>,
    ) -> Result<Response<Body>, FormatError> {
        let prepared = self.prepare(&fetch, CallClass::Data)?;
        let head = &fetch.request.head;
        if head.method == Method::HEAD {
            return self.head_response(&fetch, &prepared).await;
        }
        match self
            .resolve(&fetch, &prepared, CallClass::Data, true)
            .await?
        {
            Resolved::Asset(asset, status) => {
                serve_asset(
                    self.cx,
                    head,
                    &asset,
                    ServeOptions {
                        cache: Some(status),
                        // The first client of a miss is served from the tee and not counted
                        // (its copy did not exist yet); every later read of the copy is.
                        count_download: true,
                    },
                )
                .await
            }
            Resolved::Tee(tee) => Ok(tee_response(tee)),
        }
    }

    /// Fetches an index document into memory (bounded by `Limits::max_document_bytes`),
    /// through the same cache, singleflight and stale logic as artifacts but with the
    /// metadata TTL and the 30 s total budget. The format typically rewrites URLs in
    /// the result before serving it.
    ///
    /// Cancel safe, see [`ProxyPipeline::fetch_artifact`].
    ///
    /// # Errors
    /// As [`ProxyPipeline::fetch_artifact`], plus `Upstream` when the stored document
    /// exceeds the size limit.
    pub async fn fetch_document(
        &self,
        fetch: ProxyFetch<'_>,
    ) -> Result<CachedDocument, FormatError> {
        let prepared = self.prepare(&fetch, CallClass::Metadata)?;
        match self
            .resolve(&fetch, &prepared, CallClass::Metadata, false)
            .await?
        {
            Resolved::Asset(asset, cache) => self.read_document(&asset, cache).await,
            Resolved::Tee(_) => Err(FormatError::internal(
                "a tee was produced for a document fetch",
            )),
        }
    }

    fn prepare(&self, fetch: &ProxyFetch<'_>, class: CallClass) -> Result<Prepared, FormatError> {
        let repository = self.cx.repository();
        if repository.repo_type != RepoType::Proxy {
            return Err(FormatError::MethodNotAllowed { allow: "GET, HEAD" });
        }
        let config = repository
            .proxy
            .clone()
            .ok_or_else(|| FormatError::internal("proxy repository without proxy settings"))?;
        let base = Url::parse(&config.remote_url).map_err(|_| {
            FormatError::upstream(
                UpstreamFailureKind::Blocked,
                "remote_url is not a valid url",
            )
        })?;
        let path = fetch
            .upstream_path
            .clone()
            .unwrap_or_else(|| UpstreamPath::Decoded(fetch.request.path.clone()));
        let url = build_upstream_url(&base, &path, fetch.upstream_query.as_deref())?;
        let mut headers = fetch.extra_headers.clone();
        if let Some(accept) = &fetch.accept {
            headers.insert(header::ACCEPT, accept.clone());
        }
        let ttl_secs = match class {
            CallClass::Data => config.content_max_age_secs,
            CallClass::Metadata => config.metadata_max_age_secs,
        };
        Ok(Prepared {
            cache_path: fetch
                .cache_path
                .clone()
                .unwrap_or_else(|| fetch.request.path.as_str().to_owned()),
            config,
            url,
            headers,
            ttl: Duration::from_secs(ttl_secs),
        })
    }

    /// A fill that finished in the gap before `Flights::join`.
    ///
    /// Called only while this caller holds the new leader guard, so no third
    /// caller can start a fetch of the same path during the check.
    async fn already_settled(
        &self,
        prepared: &Prepared,
    ) -> Result<Option<FillOutcome>, FormatError> {
        let repository_id = self.cx.repository().id;
        if let Some(asset) = self
            .cx
            .ports()
            .assets
            .get_by_path(repository_id, &prepared.cache_path)
            .await?
            && self.is_fresh(&asset, prepared)
        {
            return Ok(Some(FillOutcome::Cached));
        }
        if self
            .cx
            .shared
            .negative
            .contains(repository_id, &prepared.cache_path, prepared.reset())
            .await
        {
            return Ok(Some(FillOutcome::NotFound));
        }
        Ok(None)
    }

    fn is_fresh(&self, asset: &Asset, prepared: &Prepared) -> bool {
        freshness::is_fresh(self.cx.now(), asset, prepared.ttl, prepared.reset())
    }

    fn is_servable_stale(&self, asset: &Asset) -> bool {
        freshness::age(self.cx.now(), asset) <= self.cx.limits().stale_max_age
    }

    async fn resolve(
        &self,
        fetch: &ProxyFetch<'_>,
        prepared: &Prepared,
        class: CallClass,
        allow_tee: bool,
    ) -> Result<Resolved, FormatError> {
        let cx = self.cx;
        let repository = cx.repository();
        let format = repository.format;
        let existing = cx
            .ports()
            .assets
            .get_by_path(repository.id, &prepared.cache_path)
            .await?;
        let fresh = existing
            .as_ref()
            .is_some_and(|asset| self.is_fresh(asset, prepared));
        let cached = self.before_flight(existing.as_ref(), fresh, prepared);
        if let Some((asset, status)) = cached.await? {
            return Ok(Resolved::Asset(Box::new(asset), status));
        }

        let key = FlightKey {
            repository: repository.id,
            path: prepared.cache_path.clone(),
        };
        for attempt in 1..=JOIN_ATTEMPTS {
            let (follower, tee_rx) = match cx.shared.flights.join(key.clone()) {
                Join::Follower(follower) => (follower, None),
                Join::Leader(guard) => {
                    // The cache read above and this join are not one step. A fill
                    // that started earlier can store the asset and drop its key in
                    // that gap, and this caller becomes leader of a path that is
                    // already cached. Holding the key, check again and do not
                    // fetch: that is what keeps a burst of clients to one upstream
                    // request.
                    if let Some(outcome) = self.already_settled(prepared).await? {
                        let follower = guard.follower();
                        guard.complete(outcome);
                        (follower, None)
                    } else {
                        let follower = guard.follower();
                        let (tee_tx, tee_rx) = if allow_tee && fetch.expected.is_none() {
                            let (tx, rx) = oneshot::channel();
                            (Some(tx), Some(rx))
                        } else {
                            (None, None)
                        };
                        let plan = self.plan(fetch, prepared, class, existing.as_ref());
                        let job = FillJob {
                            cx: cx.clone(),
                            guard,
                            plan,
                            tee: tee_tx,
                        };
                        // Tracked, detached from this request: see the module docs of `fill`.
                        drop(cx.tasks().spawn(job.run()));
                        (follower, tee_rx)
                    }
                }
            };
            if let Some(rx) = tee_rx {
                // The head is sent once the upstream has answered with a usable status.
                // If the fill ends without one, the sender is dropped and we fall
                // through to waiting for the outcome.
                if let Ok(head) = rx.await {
                    metrics::cache_result(format, "miss");
                    return Ok(Resolved::Tee(head));
                }
            }
            match follower.wait(cx.limits().singleflight_max_wait).await {
                Ok(FillOutcome::Cached) => {
                    return self
                        .after_cached_fill(&prepared.cache_path, CacheStatus::Miss)
                        .await;
                }
                Ok(FillOutcome::Revalidated) => {
                    // The expired copy was confirmed: it is served as a hit, and counted as
                    // a revalidation so the cost saved is visible.
                    metrics::cache_result(format, "revalidated");
                    return self
                        .after_cached_fill(&prepared.cache_path, CacheStatus::Hit)
                        .await;
                }
                Ok(FillOutcome::NotFound) => {
                    metrics::cache_result(format, "negative");
                    return Err(FormatError::NotFound);
                }
                Ok(FillOutcome::Failed(failure)) => {
                    return self.fallback_to_stale(existing, failure);
                }
                Err(WaitError::Aborted) if attempt < JOIN_ATTEMPTS => {}
                Err(WaitError::Aborted) => {
                    return self.fallback_to_stale(existing, FillFailure::Shutdown);
                }
                Err(WaitError::Timeout) => {
                    return Err(FormatError::Unavailable {
                        reason: "the upstream fetch is taking too long, retry",
                        retry_after: Some(Duration::from_secs(5)),
                    });
                }
            }
        }
        Err(FormatError::Unavailable {
            reason: "the upstream fetch did not complete, retry",
            retry_after: Some(Duration::from_secs(2)),
        })
    }

    async fn after_cached_fill(
        &self,
        cache_path: &str,
        status: CacheStatus,
    ) -> Result<Resolved, FormatError> {
        let repository = self.cx.repository();
        if status == CacheStatus::Miss {
            metrics::cache_result(repository.format, "miss");
        }
        match self
            .cx
            .ports()
            .assets
            .get_by_path(repository.id, cache_path)
            .await?
        {
            Some(asset) => Ok(Resolved::Asset(Box::new(asset), status)),
            // Removed between the fill and now (cleanup, delete). The client may simply retry.
            None => Err(FormatError::Unavailable {
                reason: "the cached copy disappeared, retry",
                retry_after: Some(Duration::from_secs(1)),
            }),
        }
    }

    fn fallback_to_stale(
        &self,
        existing: Option<Asset>,
        failure: FillFailure,
    ) -> Result<Resolved, FormatError> {
        let format = self.cx.repository().format;
        match existing {
            Some(asset) if self.is_servable_stale(&asset) => {
                metrics::cache_result(format, "stale");
                Ok(Resolved::Asset(Box::new(asset), CacheStatus::Stale))
            }
            _ => Err(failure.into_error()),
        }
    }

    fn call(&self, prepared: &Prepared, method: Method, class: CallClass) -> UpstreamCall {
        let url = prepared.url.clone();
        UpstreamCall::new(self.cx.repository(), &prepared.config, method, url, class)
            .with_headers(prepared.headers.clone())
    }

    fn plan(
        &self,
        fetch: &ProxyFetch<'_>,
        prepared: &Prepared,
        class: CallClass,
        existing: Option<&Asset>,
    ) -> FillPlan {
        FillPlan {
            cache_path: prepared.cache_path.clone(),
            call: self.call(prepared, Method::GET, class),
            content_type_fallback: fetch.content_type.clone(),
            expected: fetch.expected.clone(),
            checksum_source: fetch.checksum_source.clone(),
            component: fetch.component.clone(),
            forbidden_is_miss: fetch.forbidden_is_miss,
            existing: existing.map(ExistingCopy::of),
            negative_ttl: Duration::from_secs(prepared.config.negative_cache_ttl_secs),
            reset: prepared.reset(),
            audit_replacement: fetch.audit_replacement,
        }
    }

    async fn read_document(
        &self,
        asset: &Asset,
        cache: CacheStatus,
    ) -> Result<CachedDocument, FormatError> {
        let limit = self.cx.limits().max_document_bytes;
        if asset.size_bytes > limit {
            return Err(FormatError::upstream(
                UpstreamFailureKind::BadStatus,
                format!(
                    "cached document of {} bytes exceeds the {limit} byte limit",
                    asset.size_bytes
                ),
            ));
        }
        let record = self
            .cx
            .ports()
            .blobs
            .get(asset.blob_id)
            .await?
            .ok_or_else(|| {
                FormatError::internal("asset references a blob record that does not exist")
            })?;
        let store = self.cx.store_for_blob(&record).await?;
        let read = store.get(&BlobKey::new(record.key), None).await?;
        let body = collect_bounded(read.stream, limit)
            .await
            .map_err(|e| FormatError::internal(format!("reading cached document: {e}")))?;
        Ok(CachedDocument {
            body,
            content_type: asset.content_type.clone(),
            cache,
            last_modified: asset.updated_at,
            etag: etag_from_checksums(&asset.checksums),
        })
    }

    /// Answers `HEAD` on a miss from an upstream `HEAD`, without touching the cache. A cached
    /// copy answers whatever its age, so a blocked repository is covered by the executor: it
    /// refuses the call of a miss, which reads as 503.
    async fn head_response(
        &self,
        fetch: &ProxyFetch<'_>,
        prepared: &Prepared,
    ) -> Result<Response<Body>, FormatError> {
        let cx = self.cx;
        let repository = cx.repository();
        if let Some(asset) = cx
            .ports()
            .assets
            .get_by_path(repository.id, &prepared.cache_path)
            .await?
        {
            let status = if self.is_fresh(&asset, prepared) {
                CacheStatus::Hit
            } else {
                CacheStatus::Stale
            };
            // A `HEAD` is never a download: `serve_asset` counts only a `GET`.
            return serve_asset(
                cx,
                &fetch.request.head,
                &asset,
                ServeOptions {
                    cache: Some(status),
                    count_download: false,
                },
            )
            .await;
        }
        if cx
            .shared
            .negative
            .contains(repository.id, &prepared.cache_path, prepared.reset())
            .await
        {
            return Err(FormatError::NotFound);
        }
        let call = self.call(prepared, Method::HEAD, CallClass::Metadata);
        let result = cx.shared.upstream.execute(call).await?;
        match result.status.as_u16() {
            200 => {
                let mut response = Response::new(Body::empty());
                let headers = response.headers_mut();
                for name in [
                    header::CONTENT_TYPE,
                    header::CONTENT_LENGTH,
                    header::ETAG,
                    header::LAST_MODIFIED,
                ] {
                    if let Some(value) = result.headers.get(&name) {
                        headers.insert(name, value.clone());
                    }
                }
                headers.insert(
                    X_RUSTRYX_CACHE,
                    HeaderValue::from_static(CacheStatus::Miss.as_str()),
                );
                Ok(response)
            }
            404 | 410 => Err(FormatError::NotFound),
            403 if fetch.forbidden_is_miss => Err(FormatError::NotFound),
            // The same mapping as a fill: 401 and 403 are a 502 and never forwarded.
            code => Err(FormatError::upstream(
                UpstreamFailureKind::of(&CoreUpstreamError::Status(code)),
                format!("upstream answered {}", result.status),
            )),
        }
    }
}

fn tee_response(tee: TeeHead) -> Response<Body> {
    let headers = tee_headers(&tee);
    let mut response = Response::new(tee_body(tee.rx));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().extend(headers);
    let headers = response.headers_mut();
    headers.insert(
        X_RUSTRYX_CACHE,
        HeaderValue::from_static(CacheStatus::Miss.as_str()),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    response
}
