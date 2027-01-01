//! An APT proxy through the real engine: the index files and the package `apt` asks for, the
//! cache behind them and the component of a package.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test scenarios read best as straight-line code"
)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use http::StatusCode;
use rustryx_core::identity::Principal;
use rustryx_core::model::{Asset, RepoFormat, RepoType, Repository};
use rustryx_core::ports::AssetRepo;
use rustryx_format_core::testing::Reply;
use rustryx_testkit::fixtures;
use support::{World, body_bytes, header_of, principal};

const IN_RELEASE: &str = "dists/stable/InRelease";

async fn apt_proxy(world: &World) -> (Arc<Repository>, Principal) {
    let proxy = fixtures::repository("debian", RepoFormat::Apt, RepoType::Proxy);
    let repo = world.add(proxy).await;
    world.grant_read("reader", &[&repo]);
    (repo, principal("reader"))
}

async fn cached(world: &World, repo: &Repository, path: &str) -> Option<Asset> {
    AssetRepo::get_by_path(&world.store, repo.id, path)
        .await
        .unwrap()
}

#[tokio::test]
async fn indexes_and_packages_are_fetched_once_and_then_served_from_the_cache() {
    let world = World::new();
    let (repo, reader) = apt_proxy(&world).await;
    let by_hash = format!(
        "dists/stable/main/binary-amd64/by-hash/SHA256/{}",
        "ab".repeat(32)
    );
    let files = [
        (IN_RELEASE, "signed release"),
        ("dists/stable/main/binary-amd64/Packages.gz", "gzip index"),
        (by_hash.as_str(), "index by hash"),
        ("pool/main/h/hello/hello_2.10-3_amd64.deb", "deb bytes"),
    ];
    for (path, body) in files {
        world
            .upstream
            .route(&format!("/{path}"), vec![Reply::ok(body)]);
        for expected in ["MISS", "HIT"] {
            let response = world.get(&repo, path, &reader).await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert_eq!(
                header_of(&response, "x-rustryx-cache"),
                Some(expected),
                "{path}"
            );
            assert_eq!(&body_bytes(response).await[..], body.as_bytes(), "{path}");
            world.settle().await;
        }
        assert_eq!(world.upstream.calls_for(&format!("/{path}")), 1, "{path}");
    }
}

#[tokio::test]
async fn a_package_becomes_a_component_and_an_index_does_not() {
    let world = World::new();
    let (repo, reader) = apt_proxy(&world).await;
    let deb = "pool/main/h/hello/hello_2.10-3_amd64.deb";
    for path in [IN_RELEASE, deb] {
        world
            .upstream
            .route(&format!("/{path}"), vec![Reply::ok("bytes")]);
        drop(body_bytes(world.get(&repo, path, &reader).await).await);
        world.settle().await;
    }
    let package = cached(&world, &repo, deb).await.unwrap();
    assert!(package.component_id.is_some());
    let index = cached(&world, &repo, IN_RELEASE).await.unwrap();
    assert!(index.component_id.is_none());
}

#[tokio::test]
async fn an_escaped_plus_addresses_the_same_file_as_a_plain_one() {
    let world = World::new();
    let (repo, reader) = apt_proxy(&world).await;
    let plain = "pool/main/g/gcc/libstdc++6_12.2.0-14+deb12u1_amd64.deb";
    world
        .upstream
        .route(&format!("/{plain}"), vec![Reply::ok("library")]);

    let escaped = plain.replace('+', "%2b");
    let first = world.get(&repo, &escaped, &reader).await;
    assert_eq!(first.status(), StatusCode::OK);
    drop(body_bytes(first).await);
    world.settle().await;
    let second = world.get(&repo, plain, &reader).await;
    assert_eq!(header_of(&second, "x-rustryx-cache"), Some("HIT"));
    assert_eq!(world.upstream.calls(), 1);
}

#[tokio::test]
async fn an_unchanged_index_is_a_304_from_the_cache() {
    let world = World::new();
    let (repo, reader) = apt_proxy(&world).await;
    world
        .upstream
        .route(&format!("/{IN_RELEASE}"), vec![Reply::ok("signed")]);
    drop(body_bytes(world.get(&repo, IN_RELEASE, &reader).await).await);
    world.settle().await;

    let hit = world.get(&repo, IN_RELEASE, &reader).await;
    let modified = header_of(&hit, "last-modified").unwrap().to_owned();
    let again = world
        .get_with(
            &repo,
            IN_RELEASE,
            &reader,
            &[("if-modified-since", modified.as_str())],
        )
        .await;
    assert_eq!(again.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(world.upstream.calls(), 1);
}

#[tokio::test]
async fn an_expired_index_is_replaced_when_the_upstream_has_a_new_one() {
    let world = World::new();
    let (repo, reader) = apt_proxy(&world).await;
    world.upstream.route(
        &format!("/{IN_RELEASE}"),
        vec![Reply::ok("release one"), Reply::ok("release two")],
    );
    drop(body_bytes(world.get(&repo, IN_RELEASE, &reader).await).await);
    world.settle().await;
    world.clock.advance(Duration::from_hours(2));
    let fresh = world.get(&repo, IN_RELEASE, &reader).await;
    assert_eq!(&body_bytes(fresh).await[..], b"release two");
}

#[tokio::test]
async fn a_missing_inrelease_is_a_404_so_that_apt_falls_back_to_release() {
    let world = World::new();
    let (repo, reader) = apt_proxy(&world).await;
    world
        .upstream
        .route("/dists/stable/Release", vec![Reply::ok("release")]);
    let signed = world.get(&repo, IN_RELEASE, &reader).await;
    assert_eq!(signed.status(), StatusCode::NOT_FOUND);
    let plain = world.get(&repo, "dists/stable/Release", &reader).await;
    assert_eq!(plain.status(), StatusCode::OK);
}
