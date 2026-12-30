//! The manual block and the cache reset of an npm proxy.
//!
//! A tarball is served only after the package document of the upstream was read (it lists the
//! version and its digest), so a blocked proxy has two things to get right: the document comes
//! from the cache whatever its age, and a tarball that is cached is served even when the
//! document is gone.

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
use rustryx_core::model::{ProxyConfig, RepoFormat, RepoType, Repository, WriteOptions};
use rustryx_core::ports::{
    AssetRepo, BlobStore, Clock, Decision, RbacChecker, RepositoryRepo, ResourceRef,
};
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use rustryx_format_core::testing::{FakeUpstream, Reply};
use rustryx_format_core::{
    BlobStoreRegistry, FormatEngine, FormatRegistry, Limits, Ports, RequestHead,
};
use rustryx_format_npm::NpmHandler;
use rustryx_testkit::fixtures;
use rustryx_testkit::{FixedClock, MemAuditSink, MemBlobStore, MemStore};
use sha1::{Digest as _, Sha1};
use time::OffsetDateTime;
use url::Url;

const ABBREVIATED: &str = "application/vnd.npm.install-v1+json";
const DOCUMENT: &str = "left-pad";
const ABBREVIATED_COPY: &str = "left-pad/-/abbreviated.json";
const TARBALL: &str = "left-pad/-/left-pad-1.0.0.tgz";
const BYTES: &[u8] = b"not really a tarball, and the proxy does not open it";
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
            .register(Arc::new(NpmHandler::new()))
            .expect("npm handler registers");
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

    /// A proxy whose upstream has `left-pad` 1.0.0.
    async fn proxy(&self) -> Arc<Repository> {
        let repository = fixtures::repository("npm-proxy", RepoFormat::Npm, RepoType::Proxy);
        RepositoryRepo::create(&self.store, &repository)
            .await
            .expect("repository creates");
        let shasum = hex::encode(Sha1::digest(BYTES));
        let document = format!(
            r#"{{"name":"left-pad","dist-tags":{{"latest":"1.0.0"}},"versions":{{"1.0.0":{{"name":"left-pad","version":"1.0.0","dist":{{"tarball":"https://upstream.example.test/{TARBALL}","shasum":"{shasum}"}}}}}}}}"#
        );
        self.upstream.route(
            &format!("/{DOCUMENT}"),
            vec![Reply::ok(document).header("content-type", "application/json")],
        );
        self.upstream
            .route(&format!("/{TARBALL}"), vec![Reply::ok(BYTES)]);
        Arc::new(repository)
    }

    async fn send(
        &self,
        repository: &Arc<Repository>,
        path: &str,
        abbreviated: bool,
    ) -> Response<Body> {
        let mut headers = HeaderMap::new();
        if abbreviated {
            headers.insert(header::ACCEPT, HeaderValue::from_static(ABBREVIATED));
        }
        let mut principal = fixtures::principal_with_roles(&[]);
        "reader".clone_into(&mut principal.username);
        principal.auth_method = AuthMethod::BasicLocal;
        let base = Url::parse("https://registry.example.test").expect("base url");
        let head = RequestHead::new(Method::GET, path, principal, base).with_headers(headers);
        self.engine
            .serve(Arc::clone(repository), head, Body::empty())
            .await
    }

    async fn status(
        &self,
        repository: &Arc<Repository>,
        path: &str,
        abbreviated: bool,
    ) -> StatusCode {
        let response = self.send(repository, path, abbreviated).await;
        let status = response.status();
        drop(rustryx_format_core::stream::read_bounded(response.into_body(), 1 << 20).await);
        self.settle().await;
        status
    }

    /// The body of a response that must be a 200.
    async fn fetch(&self, repository: &Arc<Repository>, path: &str) -> Vec<u8> {
        let response = self.send(repository, path, true).await;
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
        self.settle().await;
        bytes.to_vec()
    }

    async fn settle(&self) {
        for _ in 0..400 {
            if self.engine.fills_in_flight() == 0 && self.engine.running_tasks() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the engine did not settle");
    }
}

fn changed(repo: &Arc<Repository>, change: impl FnOnce(&mut ProxyConfig)) -> Arc<Repository> {
    let mut repo = Repository::clone(repo);
    change(repo.proxy.as_mut().expect("proxy settings"));
    Arc::new(repo)
}

fn blocked(repo: &Arc<Repository>) -> Arc<Repository> {
    changed(repo, |config| config.blocked = true)
}

#[tokio::test]
async fn a_blocked_proxy_serves_a_cached_tarball_and_its_document_and_asks_nothing() {
    let world = World::open();
    let proxy = world.proxy().await;
    assert_eq!(world.fetch(&proxy, TARBALL).await, BYTES);
    assert_eq!(world.upstream.calls(), 2, "the document, then the tarball");

    // Past the document lifetime and past what a failing upstream may be covered with.
    world.clock.advance(STALE_LIMIT + Duration::from_secs(3600));
    let blocked = blocked(&proxy);
    assert_eq!(world.fetch(&blocked, TARBALL).await, BYTES);
    let document = world.fetch(&blocked, DOCUMENT).await;
    assert!(
        String::from_utf8_lossy(&document).contains("1.0.0"),
        "the cached document is served"
    );
    assert_eq!(world.upstream.calls(), 2, "nothing left the node");
}

#[tokio::test]
async fn a_blocked_proxy_serves_a_cached_tarball_whose_document_is_gone() {
    let world = World::open();
    let proxy = world.proxy().await;
    world.fetch(&proxy, TARBALL).await;
    let cached = AssetRepo::get_by_path(&world.store, proxy.id, ABBREVIATED_COPY).await;
    assert!(cached.expect("lookup").is_some(), "the document was cached");
    let removed = AssetRepo::delete_by_path_checked(
        &world.store,
        proxy.id,
        ABBREVIATED_COPY,
        &WriteOptions::new(),
    )
    .await;
    assert!(
        removed.is_ok(),
        "the cached document is removed, as a cleanup would"
    );

    let blocked = blocked(&proxy);
    assert_eq!(world.fetch(&blocked, TARBALL).await, BYTES);
    assert_eq!(
        world.status(&blocked, DOCUMENT, true).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "the document itself is not there to serve"
    );
    assert_eq!(world.upstream.calls(), 2, "nothing left the node");
}

#[tokio::test]
async fn a_blocked_proxy_answers_503_for_what_it_has_not_cached() {
    let world = World::open();
    let proxy = world.proxy().await;
    let blocked = blocked(&proxy);
    for (path, abbreviated) in [(TARBALL, false), (DOCUMENT, true), (DOCUMENT, false)] {
        assert_eq!(
            world.status(&blocked, path, abbreviated).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "{path}"
        );
    }
    assert_eq!(world.upstream.calls(), 0, "nothing left the node");

    // Unblocked: the requests go out again and no absence was remembered.
    assert_eq!(world.fetch(&proxy, TARBALL).await, BYTES);
    assert_eq!(world.upstream.calls(), 2);
}

#[tokio::test]
async fn after_a_reset_the_document_is_read_again_once() {
    let world = World::open();
    let proxy = world.proxy().await;
    world.fetch(&proxy, DOCUMENT).await;
    world.fetch(&proxy, DOCUMENT).await;
    assert_eq!(world.upstream.calls(), 1, "inside its lifetime");

    let at = world.clock.now();
    world.clock.advance(Duration::from_secs(1));
    let reset = changed(&proxy, |config| config.cache_invalidated_at = Some(at));
    world.fetch(&reset, DOCUMENT).await;
    assert_eq!(world.upstream.calls(), 2, "read again after the reset");
    world.fetch(&reset, DOCUMENT).await;
    assert_eq!(world.upstream.calls(), 2, "once");
}
