//! A synchronization of an APT proxy through the routes of the node and the real engine.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use rustryx_core::ids::RepositoryId;
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::{AssetRepo, RepositoryRepo};
use rustryx_format_core::testing::{FakeUpstream, Reply};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::repository;

use super::block::tests::{node, run_at};

const SYNC: &str = "/api/v1/repositories/debian/actions/sync";
const IN_RELEASE: &str = "dists/stable/InRelease";
const RELEASE: &str = "dists/stable/Release";
const PACKAGES: &str = "dists/stable/main/binary-amd64/Packages";
const DEB: &str = "pool/main/h/hello/hello_2.10-3+b1_amd64.deb";

const INDEX: &str = "Suite: stable\nSHA256:\n aaaa 10 main/binary-amd64/Packages\n";

struct Mirror {
    store: MemStore,
    id: RepositoryId,
    app: Router,
    upstream: Arc<FakeUpstream>,
}

impl Mirror {
    async fn new() -> Self {
        Self::of(&["stable"]).await
    }

    async fn of(distributions: &[&str]) -> Self {
        let store = MemStore::with_builtin_roles().with_default_blob_store();
        let mut proxy = repository("debian", RepoFormat::Apt, RepoType::Proxy);
        proxy.format_config = serde_json::json!({ "distributions": distributions });
        RepositoryRepo::create(&store, &proxy)
            .await
            .expect("create");
        let (app, upstream) = node(&store);
        Self {
            store,
            id: proxy.id,
            app,
            upstream,
        }
    }

    fn serve(&self, path: &str, body: impl Into<Vec<u8>>) {
        let body: Vec<u8> = body.into();
        self.upstream
            .route(&format!("/{path}"), vec![Reply::ok(body)]);
    }

    fn serve_packages(&self) {
        let paragraph = format!("Package: hello\nVersion: 2.10-3+b1\nFilename: {DEB}\n");
        self.serve(PACKAGES, paragraph);
        self.serve(DEB, "deb bytes");
    }

    async fn sync(&self) -> serde_json::Value {
        run_at(&self.app, SYNC).await
    }

    async fn is_cached(&self, path: &str) -> bool {
        AssetRepo::get_by_path(&self.store, self.id, path)
            .await
            .expect("read")
            .is_some()
    }

    /// The copy is written by a task of its own, which may end just after the body was read.
    async fn wait_cached(&self, path: &str) {
        for _ in 0..1000 {
            if self.is_cached(path).await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("{path} was not cached");
    }
}

#[tokio::test]
async fn a_run_caches_the_signed_index_and_the_package_once() {
    let mirror = Mirror::new().await;
    let signed = format!(
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{INDEX}-----BEGIN PGP SIGNATURE-----\n\nabcd\n-----END PGP SIGNATURE-----\n"
    );
    mirror.serve(IN_RELEASE, signed);
    mirror.serve_packages();

    let first = mirror.sync().await;
    assert_eq!(first["status"], "succeeded", "{first}");
    assert_eq!(first["packages_total"], 1);
    assert_eq!(first["packages_fetched"], 1);
    for path in [IN_RELEASE, PACKAGES, DEB] {
        mirror.wait_cached(path).await;
    }
    let calls = mirror.upstream.calls();

    let second = mirror.sync().await;
    assert_eq!(second["status"], "succeeded", "{second}");
    assert_eq!(second["packages_skipped"], 1);
    assert_eq!(second["packages_fetched"], 0);
    assert_eq!(mirror.upstream.calls(), calls, "the cache answered");
}

#[tokio::test]
async fn an_upstream_without_inrelease_is_read_through_release_and_its_signature() {
    let mirror = Mirror::new().await;
    mirror.serve(RELEASE, INDEX);
    mirror.serve("dists/stable/Release.gpg", "signature");
    mirror.serve_packages();

    let view = mirror.sync().await;
    assert_eq!(view["status"], "succeeded", "{view}");
    for path in [RELEASE, "dists/stable/Release.gpg", DEB] {
        mirror.wait_cached(path).await;
    }
}

#[tokio::test]
async fn an_unsigned_upstream_is_synchronized_too() {
    let mirror = Mirror::new().await;
    mirror.serve(RELEASE, INDEX);
    mirror.serve_packages();
    let view = mirror.sync().await;
    assert_eq!(view["status"], "succeeded", "{view}");
    assert_eq!(view["packages_fetched"], 1);
}

/// Object storage answers 403 for a file it does not have.
#[tokio::test]
async fn an_upstream_that_forbids_missing_files_is_read_through_release() {
    let mirror = Mirror::new().await;
    for missing in [IN_RELEASE, "dists/stable/Release.gpg"] {
        mirror
            .upstream
            .route(&format!("/{missing}"), vec![Reply::status(403)]);
    }
    mirror.serve(RELEASE, INDEX);
    mirror.serve_packages();
    let view = mirror.sync().await;
    assert_eq!(view["status"], "succeeded", "{view}");
    assert_eq!(view["packages_fetched"], 1);
}

#[tokio::test]
async fn must_not_report_success_when_the_release_has_no_index_it_can_read() {
    let mirror = Mirror::new().await;
    let only_xz = "SHA256:\n aaaa 10 main/binary-amd64/Packages.xz\n";
    mirror.serve(IN_RELEASE, only_xz);
    let view = mirror.sync().await;
    assert_eq!(view["status"], "failed", "{view}");
    let error = view["error"].as_str().expect("error");
    assert!(error.contains("no Packages"), "{error}");
}

#[tokio::test]
async fn a_distribution_without_a_readable_index_fails_the_run_after_the_others_are_fetched() {
    for distributions in [["stable", "old"], ["old", "stable"]] {
        let mirror = Mirror::of(&distributions).await;
        mirror.serve(IN_RELEASE, INDEX);
        mirror.serve(
            "dists/old/InRelease",
            "SHA256:\n aaaa 10 main/binary-amd64/Packages.xz\n",
        );
        mirror.serve_packages();

        let view = mirror.sync().await;
        assert_eq!(view["status"], "failed", "{distributions:?}: {view}");
        let error = view["error"].as_str().expect("error");
        assert!(error.contains("dists/old "), "{error}");
        assert!(!error.contains("dists/stable "), "{error}");
        assert_eq!(view["packages_total"], 1, "{distributions:?}: {view}");
        assert_eq!(view["packages_fetched"], 1, "{distributions:?}: {view}");
        mirror.wait_cached(DEB).await;
    }
}

#[tokio::test]
async fn an_inrelease_that_is_not_a_release_document_is_read_through_release() {
    let bodies: [&[u8]; 3] = [
        b"<!DOCTYPE html>\n<html><body>Not found</body></html>\n",
        b"Suite: stable\nCodename: trixie\n",
        b"\xff\xfe",
    ];
    for body in bodies {
        let mirror = Mirror::new().await;
        mirror.serve(IN_RELEASE, body);
        mirror.serve(RELEASE, INDEX);
        mirror.serve_packages();

        let view = mirror.sync().await;
        assert_eq!(view["status"], "succeeded", "{view}");
        assert_eq!(view["packages_fetched"], 1, "{view}");
        mirror.wait_cached(RELEASE).await;
    }
}
