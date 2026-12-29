//! Dropping a cached copy from a proxy repository (`ProxyPipeline::evict`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests: a panic is the failure signal"
)]

mod support;

use std::sync::Arc;

use http::{Method, StatusCode};
use rustryx_core::error::PolicyViolation;
use rustryx_core::model::{Repository, WritePolicy};
use rustryx_core::ports::AssetRepo;
use rustryx_format_core::testing::Reply;
use rustryx_format_core::{FormatContext, FormatError, NormalizedPath};
use support::doubles::AssetSpy;
use support::{World, body_bytes, header_of, principal};

const CONTENT: &[u8] = b"proxied artifact bytes";
const PATH: &str = "a/b.bin";

/// The proxy `mirror` holding a copy of [`PATH`].
async fn cached(world: &World) -> Arc<Repository> {
    let repo = world.proxy("mirror").await;
    world.allow_all("alice", &[&repo]);
    world.upstream.route("/a/b.bin", vec![Reply::ok(CONTENT)]);
    let response = world.get(&repo, PATH, &principal("alice")).await;
    assert_eq!(&body_bytes(response).await[..], CONTENT);
    world.settle().await;
    repo
}

fn context(world: &World, repo: &Arc<Repository>) -> FormatContext {
    let head = world.head(Method::DELETE, PATH, &principal("alice"));
    world.engine.context(Arc::clone(repo), &head)
}

fn path() -> NormalizedPath {
    NormalizedPath::parse(PATH).unwrap()
}

#[tokio::test]
async fn an_evicted_copy_is_fetched_again() {
    let world = World::new();
    let repo = cached(&world).await;
    assert_eq!(
        repo.write_policy,
        WritePolicy::Deny,
        "as every proxy: the policy is about clients that publish"
    );
    let freed = context(&world, &repo).proxy().evict(&path()).await.unwrap();
    assert!(freed.is_some(), "the blob lost its only reference");
    assert_eq!(world.events.orphaned(), 1);
    let event = world.audit.events().pop().unwrap();
    assert_eq!(event.action, "asset.delete");
    assert_eq!(event.target.as_deref(), Some("mirror:a/b.bin"));

    let calls = world.upstream.calls();
    let response = world.get(&repo, PATH, &principal("alice")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header_of(response.headers(), "x-rustryx-cache"),
        Some("MISS")
    );
    assert_eq!(&body_bytes(response).await[..], CONTENT);
    assert_eq!(world.upstream.calls(), calls + 1);
}

#[tokio::test]
async fn must_not_evict_what_the_transaction_refuses() {
    let spy = AssetSpy::new();
    let world = World::with_ports(|ports| spy.install(ports));
    let repo = cached(&world).await;
    *spy.refuse_delete.lock().unwrap() = Some(PolicyViolation::ReadOnly);
    let refused = context(&world, &repo).proxy().evict(&path()).await;
    assert!(
        matches!(refused, Err(FormatError::Policy(PolicyViolation::ReadOnly))),
        "{refused:?}"
    );
    assert!(
        world
            .store
            .get_by_path(repo.id, PATH)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(world.events.orphaned(), 0);
}

#[tokio::test]
async fn must_not_get_around_the_write_policy_of_a_hosted_repository() {
    let world = World::new();
    let repo = world.hosted("files").await;
    world.allow_all("alice", &[&repo]);
    world.put(&repo, PATH, &principal("alice"), CONTENT).await;
    let refused = context(&world, &repo).proxy().evict(&path()).await;
    assert!(
        matches!(refused, Err(FormatError::MethodNotAllowed { .. })),
        "{refused:?}"
    );
}
