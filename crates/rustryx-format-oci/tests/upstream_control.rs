//! The manual block and the cache reset of a registry proxy.
//!
//! The trap these tests are for: a registry client is authorized before anything is read, by a
//! probe of `/v2/` and a token request. A blocked proxy must serve a cached tag without either,
//! also right after the edit that blocked it, when nothing about the upstream is remembered for
//! the new version of the repository.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures,
    reason = "tests: a panic is the failure signal and a scenario reads best as straight-line code"
)]

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum_core::body::Body;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use rustryx_core::error::{AuthError, BlobError};
use rustryx_core::identity::{Action, AuthMethod, Principal};
use rustryx_core::ids::BlobStoreId;
use rustryx_core::model::{ProxyConfig, RepoFormat, RepoType, Repository};
use rustryx_core::ports::{BlobStore, Clock, Decision, RbacChecker, RepositoryRepo, ResourceRef};
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use rustryx_format_core::testing::{FakeUpstream, Reply};
use rustryx_format_core::{
    BlobStoreRegistry, FormatEngine, FormatRegistry, Limits, Ports, RequestHead,
};
use rustryx_format_oci::OciHandler;
use rustryx_testkit::fixtures;
use rustryx_testkit::{FixedClock, MemAuditSink, MemBlobStore, MemStore};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use url::Url;

const MANIFEST_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
const MANIFEST: &str = concat!(
    r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","#,
    r#""config":{"mediaType":"application/vnd.oci.image.config.v1+json","#,
    r#""digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":2},"#,
    r#""layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","#,
    r#""digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":2}]}"#
);
const LAYER: &[u8] = b"layer bytes";
const TAG: &str = "v2/team/app/manifests/latest";
const PROBE: &str = "/v2/";
/// `stale_max_age` of these worlds.
const STALE_LIMIT: Duration = Duration::from_hours(5);

struct AllowAll;

#[async_trait]
impl RbacChecker for AllowAll {
    async fn check(
        &self,
        _principal: &Principal,
        _action: Action,
        _resource: &ResourceRef,
    ) -> Result<Decision, AuthError> {
        Ok(Decision::Allow)
    }

    async fn can_see_repository(
        &self,
        _principal: &Principal,
        _repository: &str,
        _format: RepoFormat,
    ) -> Result<bool, AuthError> {
        Ok(true)
    }
}

struct OneStore(Arc<dyn BlobStore>);

#[async_trait]
impl BlobStoreRegistry for OneStore {
    async fn store_by_id(&self, _id: BlobStoreId) -> Result<Arc<dyn BlobStore>, BlobError> {
        Ok(Arc::clone(&self.0))
    }
}

struct World {
    store: MemStore,
    engine: FormatEngine,
    upstream: Arc<FakeUpstream>,
    clock: Arc<FixedClock>,
}

impl World {
    fn open() -> Self {
        let mut registry = FormatRegistry::new();
        registry
            .register(Arc::new(OciHandler::default()))
            .expect("oci handler registers");
        let blobs = MemBlobStore::new();
        let clock = Arc::new(FixedClock::new(
            OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("timestamp"),
        ));
        let store = MemStore::with_builtin_roles()
            .with_clock(clock.clone())
            .with_default_blob_store();
        let ports = Ports::from_store(
            Arc::new(store.clone()),
            Arc::new(AllowAll),
            Arc::new(MemAuditSink::new()),
            clock.clone(),
            Arc::new(OneStore(Arc::new(blobs))),
        );
        let upstream = FakeUpstream::new();
        let limits = Limits {
            stale_max_age: STALE_LIMIT,
            ..Limits::default()
        };
        let engine = FormatEngine::builder(ports, registry)
            .limits(limits)
            .upstream_client(upstream.clone())
            .url_policy(UpstreamUrlPolicy::any_public())
            .build()
            .expect("engine builds");
        Self {
            store,
            engine,
            upstream,
            clock,
        }
    }

    async fn proxy(&self) -> Repository {
        let repository = fixtures::repository("docker", RepoFormat::Docker, RepoType::Proxy);
        RepositoryRepo::create(&self.store, &repository)
            .await
            .expect("repository creates");
        repository
    }

    /// Stores an edit of the proxy settings, as an action of the API does: the version moves.
    async fn edit(
        &self,
        current: &Repository,
        change: impl FnOnce(&mut ProxyConfig),
    ) -> Repository {
        let mut next = current.clone();
        change(next.proxy.as_mut().expect("proxy settings"));
        RepositoryRepo::update_checked(&self.store, &next, current.version)
            .await
            .expect("the edit is stored")
    }

    async fn block(&self, current: &Repository) -> Repository {
        self.edit(current, |config| config.blocked = true).await
    }

    /// A cache reset made now. A second passes afterwards.
    async fn reset(&self, current: &Repository) -> Repository {
        let at = self.clock.now();
        self.clock.advance(Duration::from_secs(1));
        self.edit(current, |config| config.cache_invalidated_at = Some(at))
            .await
    }

    async fn send(
        &self,
        repository: &Repository,
        method: Method,
        path: &str,
        accept: Option<&str>,
    ) -> Response<Body> {
        let mut headers = HeaderMap::new();
        if let Some(accept) = accept {
            headers.insert(
                header::ACCEPT,
                HeaderValue::from_str(accept).expect("accept"),
            );
        }
        let mut principal = fixtures::principal_with_roles(&[]);
        "reader".clone_into(&mut principal.username);
        principal.auth_method = AuthMethod::BasicLocal;
        let base = Url::parse("https://registry.example.test").expect("base url");
        let head = RequestHead::new(method, path, principal, base).with_headers(headers);
        let repository = Arc::new(repository.clone());
        self.engine.serve(repository, head, Body::empty()).await
    }

    async fn get(&self, repository: &Repository, path: &str) -> Response<Body> {
        self.send(repository, Method::GET, path, None).await
    }

    /// The body of a response that must be a 200.
    async fn fetch(&self, repository: &Repository, path: &str, accept: Option<&str>) -> Vec<u8> {
        let response = self.send(repository, Method::GET, path, accept).await;
        let status = response.status();
        let bytes = rustryx_format_core::stream::read_bounded(response.into_body(), 1 << 20)
            .await
            .expect("body");
        assert_eq!(
            status,
            StatusCode::OK,
            "{path}: {}",
            String::from_utf8_lossy(&bytes)
        );
        bytes.to_vec()
    }
}

fn digest_of(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

fn manifest_reply(body: &str) -> Reply {
    Reply::ok(body.to_owned()).header("content-type", MANIFEST_TYPE)
}

fn blob_path() -> String {
    format!("v2/team/app/blobs/{}", digest_of(LAYER))
}

fn digest_path() -> String {
    format!("v2/team/app/manifests/{}", digest_of(MANIFEST.as_bytes()))
}

/// The upstream has the tag, the same manifest by digest, and one layer.
fn script(upstream: &FakeUpstream) {
    upstream.route(&format!("/{TAG}"), vec![manifest_reply(MANIFEST)]);
    upstream.route(
        &format!("/{}", digest_path()),
        vec![manifest_reply(MANIFEST)],
    );
    upstream.route(&format!("/{}", blob_path()), vec![Reply::ok(LAYER)]);
}

#[tokio::test]
async fn a_blocked_proxy_serves_cached_tags_digests_and_blobs_with_no_request_at_all() {
    let world = World::open();
    script(&world.upstream);
    let repository = world.proxy().await;
    // The full accept list and a narrowed one: two cache entries of the tag.
    world.fetch(&repository, TAG, None).await;
    world.fetch(&repository, TAG, Some(MANIFEST_TYPE)).await;
    world.fetch(&repository, &digest_path(), None).await;
    world.fetch(&repository, &blob_path(), None).await;
    assert_eq!(world.upstream.calls_for(&format!("/{TAG}")), 2);

    // Long past the tag lifetime and past what a failing upstream may be covered with.
    world.clock.advance(STALE_LIMIT + Duration::from_secs(3600));
    let blocked = world.block(&repository).await;
    let calls = world.upstream.calls();

    assert_eq!(world.fetch(&blocked, TAG, None).await, MANIFEST.as_bytes());
    assert_eq!(
        world.fetch(&blocked, TAG, Some(MANIFEST_TYPE)).await,
        MANIFEST.as_bytes(),
        "the entry of the narrowed accept list is served too"
    );
    let head = world.send(&blocked, Method::HEAD, TAG, None).await;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(
        world.fetch(&blocked, &digest_path(), None).await,
        MANIFEST.as_bytes()
    );
    assert_eq!(world.fetch(&blocked, &blob_path(), None).await, LAYER);
    assert_eq!(
        world.upstream.calls(),
        calls,
        "no probe of /v2/, no token request, no manifest request"
    );
}

#[tokio::test]
async fn a_blocked_proxy_answers_503_for_what_it_has_not_cached() {
    let world = World::open();
    script(&world.upstream);
    let repository = world.proxy().await;
    let blocked = world.block(&repository).await;

    for path in [
        TAG.to_owned(),
        digest_path(),
        blob_path(),
        "v2/team/app/tags/list".to_owned(),
        format!("v2/team/app/referrers/{}", digest_of(MANIFEST.as_bytes())),
    ] {
        let response = world.get(&blocked, &path).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
    }
    assert_eq!(world.upstream.calls(), 0, "nothing left the node");

    // Unblocked: the same requests go out again.
    let open = world.edit(&blocked, |config| config.blocked = false).await;
    assert_eq!(world.fetch(&open, TAG, None).await, MANIFEST.as_bytes());
    assert_eq!(world.upstream.calls_for(PROBE), 1);
    assert_eq!(world.upstream.calls_for(&format!("/{TAG}")), 1);
}

#[tokio::test]
async fn after_a_reset_a_tag_is_read_again_once_and_content_addressed_copies_are_not() {
    let world = World::open();
    script(&world.upstream);
    let repository = world.proxy().await;
    world.fetch(&repository, TAG, None).await;
    world.fetch(&repository, &digest_path(), None).await;
    world.fetch(&repository, &blob_path(), None).await;
    // Inside the tag lifetime: nothing is asked.
    world.fetch(&repository, TAG, None).await;
    assert_eq!(world.upstream.calls_for(&format!("/{TAG}")), 1);

    let reset = world.reset(&repository).await;
    assert_eq!(world.fetch(&reset, TAG, None).await, MANIFEST.as_bytes());
    assert_eq!(
        world.upstream.calls_for(&format!("/{TAG}")),
        2,
        "the tag may point elsewhere by now"
    );
    world.fetch(&reset, TAG, None).await;
    assert_eq!(world.upstream.calls_for(&format!("/{TAG}")), 2, "read once");

    world.fetch(&reset, &digest_path(), None).await;
    world.fetch(&reset, &blob_path(), None).await;
    assert_eq!(
        world.upstream.calls_for(&format!("/{}", digest_path())),
        1,
        "a manifest by digest is its digest: a reset has nothing to ask about it"
    );
    assert_eq!(world.upstream.calls_for(&format!("/{}", blob_path())), 1);
}
