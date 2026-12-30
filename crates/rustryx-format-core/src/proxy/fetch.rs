//! [`ProxyFetch`]: what a format asks of the proxy pipeline for one request.

use std::sync::Arc;

use http::{HeaderMap, HeaderName, HeaderValue, header};

use super::target::UpstreamPath;
use crate::checksum::{ChecksumSource, ExpectedChecksum};
use crate::hosted::ComponentSpec;
use crate::request::ArtifactRequest;

/// What a format asks of the proxy pipeline for one request.
#[derive(Clone)]
pub struct ProxyFetch<'a> {
    pub(super) request: &'a ArtifactRequest,
    pub(super) upstream_path: Option<UpstreamPath>,
    pub(super) upstream_query: Option<String>,
    pub(super) accept: Option<HeaderValue>,
    pub(super) extra_headers: HeaderMap,
    pub(super) cache_path: Option<String>,
    pub(super) content_type: Option<String>,
    pub(super) expected: Option<ExpectedChecksum>,
    pub(super) checksum_source: Option<Arc<dyn ChecksumSource>>,
    pub(super) component: Option<ComponentSpec>,
    pub(super) forbidden_is_miss: bool,
    pub(super) audit_replacement: bool,
}

impl<'a> ProxyFetch<'a> {
    /// Fetch of the request's own path from the upstream, cached under the same path.
    #[must_use]
    pub fn new(request: &'a ArtifactRequest) -> Self {
        Self {
            request,
            upstream_path: None,
            upstream_query: None,
            accept: None,
            extra_headers: HeaderMap::new(),
            cache_path: None,
            content_type: None,
            expected: None,
            checksum_source: None,
            component: None,
            forbidden_is_miss: false,
            audit_replacement: false,
        }
    }

    /// Requests a different upstream path than the request path (default: the same).
    #[must_use]
    pub fn upstream_path(mut self, path: UpstreamPath) -> Self {
        self.upstream_path = Some(path);
        self
    }

    /// Query string for the upstream, already percent-encoded. Nothing from the
    /// client's query is forwarded unless the format passes it here.
    #[must_use]
    pub fn upstream_query(mut self, query: impl Into<String>) -> Self {
        self.upstream_query = Some(query.into());
        self
    }

    /// `Accept` header for the upstream (pub `application/vnd.pub.v2+json`, PEP 691).
    #[must_use]
    pub fn accept(mut self, accept: HeaderValue) -> Self {
        self.accept = Some(accept);
        self
    }

    /// Adds a header for the upstream. Only what the format passes is sent: client
    /// headers are never forwarded wholesale.
    #[must_use]
    pub fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        let mut value = value;
        // Anything that carries credentials must not show up in a `Debug` dump of the request.
        if name == header::AUTHORIZATION
            || name == header::COOKIE
            || name == header::PROXY_AUTHORIZATION
        {
            value.set_sensitive(true);
        }
        self.extra_headers.insert(name, value);
        self
    }

    /// Storage path of the cached copy (default: the request path). It must be
    /// derived deterministically from the request, never from upstream data, and
    /// must differ for variants of one URL that have different content (for
    /// example the same path with two `Accept` types).
    #[must_use]
    pub fn cache_path(mut self, path: impl Into<String>) -> Self {
        self.cache_path = Some(path.into());
        self
    }

    /// Content type to store when the upstream sends none.
    #[must_use]
    pub fn content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    /// A checksum known before the fetch (pub `archive_sha256`, npm integrity). The
    /// body is then verified before any byte reaches the client.
    #[must_use]
    pub fn expect(mut self, checksum: ExpectedChecksum) -> Self {
        self.expected = Some(checksum);
        self
    }

    /// Reads a checksum from the upstream's response headers; same verification rule.
    #[must_use]
    pub fn checksum_source(mut self, source: Arc<dyn ChecksumSource>) -> Self {
        self.checksum_source = Some(source);
        self
    }

    /// Component to create or reuse together with the cached asset.
    #[must_use]
    pub fn component(mut self, component: ComponentSpec) -> Self {
        self.component = Some(component);
        self
    }

    /// Treat an upstream 403 as "not found" (object stores answer 403 for missing keys).
    /// A 401 is never a miss.
    #[must_use]
    pub fn forbidden_is_miss(mut self) -> Self {
        self.forbidden_is_miss = true;
        self
    }

    /// The path holds something that is not meant to change at the upstream (a release). When a
    /// refresh of the cached copy brings other bytes all the same, the replacement is written to
    /// the audit log with both digests (`proxy.content_replaced`), so that it is never silent.
    #[must_use]
    pub fn audit_replacement(mut self) -> Self {
        self.audit_replacement = true;
        self
    }
}
