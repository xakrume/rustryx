//! What an administrator can do to the upstream of a proxy repository: the manual block and the
//! cache reset. Both are settings of the repository, so a test changes the repository it sends
//! the request for.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests: a panic is the failure signal"
)]
#![allow(
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::duration_suboptimal_units,
    clippy::needless_pass_by_value,
    clippy::similar_names,
    clippy::large_futures,
    reason = "test scenarios read best as straight-line code with local helpers"
)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use http::{Method, StatusCode};
use rustryx_core::model::{ProxyConfig, RepoFormat, RepoType, Repository};
use rustryx_core::ports::{AssetRepo, Clock};
use rustryx_format_core::Limits;
use rustryx_format_core::testing::Reply;
use rustryx_testkit::fixtures;
use support::{World, body_bytes, body_text, header_of, principal};
use time::OffsetDateTime;

const CONTENT: &[u8] = b"proxied artifact bytes";
const CHANGED: &[u8] = b"other bytes at the same path";
const DATE: &str = "Wed, 21 Oct 2026 07:28:00 GMT";
/// `stale_max_age` of these worlds: a copy older than this is not served when the upstream
/// fails on its own.
const STALE_LIMIT: Duration = Duration::from_hours(5);

async fn proxy_world() -> (World, Arc<Repository>) {
    let world = World::with(Limits {
        stale_max_age: STALE_LIMIT,
        ..Limits::default()
    });
    let repo = world.proxy("mirror").await;
    world.allow_all("alice", &[&repo]);
    (world, repo)
}

/// The same repository with other proxy settings, as the next request would load it.
fn changed(repo: &Arc<Repository>, change: impl FnOnce(&mut ProxyConfig)) -> Arc<Repository> {
    let mut repo = Repository::clone(repo);
    change(repo.proxy.as_mut().unwrap());
    Arc::new(repo)
}

fn blocked(repo: &Arc<Repository>) -> Arc<Repository> {
    changed(repo, |config| config.blocked = true)
}

fn reset_at(repo: &Arc<Repository>, at: OffsetDateTime) -> Arc<Repository> {
    changed(repo, |config| config.cache_invalidated_at = Some(at))
}

async fn fill(world: &World, repo: &Arc<Repository>, path: &str) {
    let response = world.get(repo, path, &principal("alice")).await;
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    body_bytes(response).await;
    world.settle().await;
}

fn ssrf_records(world: &World) -> usize {
    let events = world.audit.events();
    events
        .iter()
        .filter(|event| event.action == "proxy.ssrf_blocked")
        .count()
}

// ---------------------------------------------------------------- the manual block

#[tokio::test]
async fn a_blocked_proxy_serves_a_copy_of_any_age_and_asks_nothing() {
    let (world, repo) = proxy_world().await;
    let alice = principal("alice");
    world.upstream.route("/b/a.bin", vec![Reply::ok(CONTENT)]);
    world
        .upstream
        .route("/b/list.index", vec![Reply::ok(&b"one\ntwo\n"[..])]);
    fill(&world, &repo, "b/a.bin").await;
    fill(&world, &repo, "b/list.index").await;
    // Older than what a failing upstream may be covered with.
    world.clock.advance(STALE_LIMIT + Duration::from_secs(3600));
    let calls = world.upstream.calls();
    let blocked = blocked(&repo);

    let response = world.get(&blocked, "b/a.bin", &alice).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header_of(response.headers(), "x-rustryx-cache"),
        Some("STALE")
    );
    assert_eq!(&body_bytes(response).await[..], CONTENT);

    let head = world
        .send(
            &blocked,
            Method::HEAD,
            "b/a.bin",
            &alice,
            axum_core::body::Body::empty(),
        )
        .await;
    assert_eq!(head.status(), StatusCode::OK);

    let index = world.get(&blocked, "b/list.index", &alice).await;
    assert_eq!(index.status(), StatusCode::OK);
    assert_eq!(body_text(index).await, "one\ntwo\n");

    world.settle().await;
    assert_eq!(world.upstream.calls(), calls, "nothing left the node");
}

#[tokio::test]
async fn without_the_block_the_same_old_copy_is_not_served_when_the_upstream_fails() {
    // The control of the test above: the age limit is real, the block is what lifts it.
    let (world, repo) = proxy_world().await;
    world.upstream.route("/b/a.bin", vec![Reply::ok(CONTENT)]);
    fill(&world, &repo, "b/a.bin").await;
    world.clock.advance(STALE_LIMIT + Duration::from_secs(3600));
    world.upstream.route("/b/a.bin", vec![Reply::status(500)]);
    let response = world.get(&repo, "b/a.bin", &principal("alice")).await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn a_fresh_copy_of_a_blocked_proxy_is_a_hit() {
    let (world, repo) = proxy_world().await;
    world.upstream.route("/b/a.bin", vec![Reply::ok(CONTENT)]);
    fill(&world, &repo, "b/a.bin").await;
    let response = world
        .get(&blocked(&repo), "b/a.bin", &principal("alice"))
        .await;
    assert_eq!(
        header_of(response.headers(), "x-rustryx-cache"),
        Some("HIT")
    );
    assert_eq!(world.upstream.calls(), 1);
}

#[tokio::test]
async fn a_blocked_proxy_answers_503_for_what_it_has_not_cached() {
    let (world, repo) = proxy_world().await;
    let alice = principal("alice");
    world.upstream.route("/b/new.bin", vec![Reply::ok(CONTENT)]);
    world
        .upstream
        .route("/b/new.index", vec![Reply::ok(&b"x\n"[..])]);
    let blocked = blocked(&repo);

    for path in ["b/new.bin", "b/new.index"] {
        for method in [Method::GET, Method::HEAD] {
            let response = world
                .send(
                    &blocked,
                    method.clone(),
                    path,
                    &alice,
                    axum_core::body::Body::empty(),
                )
                .await;
            assert_eq!(
                response.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "{method} {path}: not 404, a client must not remember an absence"
            );
            if method == Method::GET {
                assert_eq!(body_text(response).await, "RAW-ERROR unavailable");
            }
        }
    }
    world.settle().await;
    assert_eq!(world.upstream.calls(), 0, "nothing left the node");
    let attacks = ssrf_records(&world);
    assert_eq!(attacks, 0, "a manual block is not audited as an attack");
    let breaker = world.engine.upstream_health(fixtures::PROXY_REMOTE_URL);
    assert!(
        breaker.is_none(),
        "the breaker of the host was told nothing"
    );

    // Unblocked: the very next request goes out, so no 404 was remembered meanwhile.
    let response = world.get(&repo, "b/new.bin", &alice).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(&body_bytes(response).await[..], CONTENT);
    world.settle().await;
    assert_eq!(world.upstream.calls(), 1);
}

#[tokio::test]
async fn a_404_remembered_before_the_block_stays_a_404() {
    let (world, repo) = proxy_world().await;
    let alice = principal("alice");
    world
        .upstream
        .route("/b/none.bin", vec![Reply::status(404)]);
    assert_eq!(
        world.get(&repo, "b/none.bin", &alice).await.status(),
        StatusCode::NOT_FOUND
    );
    world.settle().await;
    let response = world.get(&blocked(&repo), "b/none.bin", &alice).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(world.upstream.calls(), 1);
}

#[tokio::test]
async fn a_group_skips_a_blocked_member_as_it_skips_one_whose_upstream_is_down() {
    let world = World::new();
    let mut mirror = fixtures::repository("mirror", RepoFormat::Raw, RepoType::Proxy);
    mirror.proxy.as_mut().unwrap().blocked = true;
    let mirror = world.add(mirror).await;
    let local = world.hosted("local").await;
    let group = world.group("all", &[&mirror, &local]).await;
    world.allow_all("alice", &[&mirror, &local, &group]);
    let alice = principal("alice");
    world.put(&local, "g/a.bin", &alice, CONTENT).await;

    let response = world.get(&group, "g/a.bin", &alice).await;
    assert_eq!(response.status(), StatusCode::OK, "the next member answers");
    assert_eq!(
        header_of(response.headers(), "x-rustryx-group-skipped"),
        Some("1")
    );
    assert_eq!(&body_bytes(response).await[..], CONTENT);

    // Nobody has it: the blocked member may have had it, so the group does not say 404.
    let response = world.get(&group, "g/none.bin", &alice).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(world.upstream.calls(), 0);
}

// ---------------------------------------------------------------- the cache reset

fn versioned(body: &'static [u8], etag: &str) -> Reply {
    Reply::ok(body)
        .header("etag", etag)
        .header("last-modified", DATE)
}

/// Fills `path`, lets a minute pass (the copy stays fresh by its TTL) and returns the
/// repository as it is after a cache reset made now.
async fn filled_then_reset(world: &World, repo: &Arc<Repository>, path: &str) -> Arc<Repository> {
    fill(world, repo, path).await;
    world.clock.advance(Duration::from_secs(60));
    let reset = reset_at(repo, world.clock.now());
    world.clock.advance(Duration::from_secs(1));
    reset
}

#[tokio::test]
async fn after_a_reset_a_fresh_copy_is_checked_once_with_its_validators() {
    let (world, repo) = proxy_world().await;
    let alice = principal("alice");
    world.upstream.route(
        "/r/a.bin",
        vec![versioned(CONTENT, "\"v1\""), Reply::status(304)],
    );
    let reset = filled_then_reset(&world, &repo, "r/a.bin").await;

    // The control: without the reset the copy is fresh and nothing is asked.
    body_bytes(world.get(&repo, "r/a.bin", &alice).await).await;
    assert_eq!(world.upstream.calls(), 1);

    let response = world.get(&reset, "r/a.bin", &alice).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(&body_bytes(response).await[..], CONTENT);
    world.settle().await;
    let requests = world.upstream.requests();
    assert_eq!(requests.len(), 2, "the reset made the copy not fresh");
    assert_eq!(requests[1].headers.get("if-none-match").unwrap(), "\"v1\"");

    let response = world.get(&reset, "r/a.bin", &alice).await;
    assert_eq!(
        header_of(response.headers(), "x-rustryx-cache"),
        Some("HIT")
    );
    world.settle().await;
    assert_eq!(world.upstream.calls(), 2, "checked once, then fresh again");
}

#[tokio::test]
async fn after_a_reset_a_copy_without_validators_is_fetched_once_and_kept_when_identical() {
    let (world, repo) = proxy_world().await;
    let alice = principal("alice");
    world.upstream.route("/r/a.bin", vec![Reply::ok(CONTENT)]);
    let reset = filled_then_reset(&world, &repo, "r/a.bin").await;

    let response = world.get(&reset, "r/a.bin", &alice).await;
    assert_eq!(&body_bytes(response).await[..], CONTENT);
    world.settle().await;
    assert_eq!(world.upstream.calls(), 2);
    assert_eq!(world.blobs.len(), 1, "the same bytes are not stored twice");

    body_bytes(world.get(&reset, "r/a.bin", &alice).await).await;
    world.settle().await;
    assert_eq!(
        world.upstream.calls(),
        2,
        "identical bytes settle the copy too"
    );
}

#[tokio::test]
async fn after_a_reset_changed_content_replaces_the_copy_once() {
    let (world, repo) = proxy_world().await;
    let alice = principal("alice");
    world
        .upstream
        .route("/r/a.bin", vec![Reply::ok(CONTENT), Reply::ok(CHANGED)]);
    let reset = filled_then_reset(&world, &repo, "r/a.bin").await;

    let response = world.get(&reset, "r/a.bin", &alice).await;
    assert_eq!(&body_bytes(response).await[..], CHANGED);
    world.settle().await;
    let response = world.get(&reset, "r/a.bin", &alice).await;
    assert_eq!(
        header_of(response.headers(), "x-rustryx-cache"),
        Some("HIT")
    );
    assert_eq!(&body_bytes(response).await[..], CHANGED);
    assert_eq!(world.upstream.calls(), 2);
}

#[tokio::test]
async fn a_copy_written_in_the_instant_of_the_reset_is_read_again_exactly_once() {
    // The clock does not move in this test: the copy, the reset and both refreshes carry the
    // same instant. Equal means not fresh, and a refresh must still come out as "after".
    for replies in [
        vec![versioned(CONTENT, "\"v1\""), Reply::status(304)],
        vec![Reply::ok(CONTENT), Reply::ok(CONTENT)],
        vec![Reply::ok(CONTENT), Reply::ok(CHANGED)],
    ] {
        let (world, repo) = proxy_world().await;
        let alice = principal("alice");
        world.upstream.route("/r/a.bin", replies);
        fill(&world, &repo, "r/a.bin").await;
        let reset = reset_at(&repo, world.clock.now());

        body_bytes(world.get(&reset, "r/a.bin", &alice).await).await;
        world.settle().await;
        assert_eq!(world.upstream.calls(), 2, "equal to the mark is not fresh");

        body_bytes(world.get(&reset, "r/a.bin", &alice).await).await;
        world.settle().await;
        assert_eq!(world.upstream.calls(), 2, "the refresh is past the mark");
        let asset = world
            .store
            .get_by_path(repo.id, "r/a.bin")
            .await
            .unwrap()
            .unwrap();
        assert!(asset.updated_at > world.clock.now());
    }
}

#[tokio::test]
async fn a_reset_forgets_a_remembered_404_and_the_new_one_is_remembered_again() {
    let (world, repo) = proxy_world().await;
    let alice = principal("alice");
    world
        .upstream
        .route("/r/none.bin", vec![Reply::status(404)]);
    for _ in 0..2 {
        assert_eq!(
            world.get(&repo, "r/none.bin", &alice).await.status(),
            StatusCode::NOT_FOUND
        );
    }
    world.settle().await;
    assert_eq!(world.upstream.calls(), 1, "remembered");

    // The clock does not move: the memory was made in the instant of the reset.
    let reset = reset_at(&repo, world.clock.now());
    for _ in 0..2 {
        assert_eq!(
            world.get(&reset, "r/none.bin", &alice).await.status(),
            StatusCode::NOT_FOUND
        );
        world.settle().await;
    }
    assert_eq!(
        world.upstream.calls(),
        2,
        "asked once more, then remembered"
    );

    let head = world
        .send(
            &reset,
            Method::HEAD,
            "r/none.bin",
            &alice,
            axum_core::body::Body::empty(),
        )
        .await;
    assert_eq!(head.status(), StatusCode::NOT_FOUND);
    assert_eq!(world.upstream.calls(), 2);
}

#[tokio::test]
async fn after_a_reset_the_old_copy_still_covers_an_upstream_that_is_down() {
    let (world, repo) = proxy_world().await;
    let alice = principal("alice");
    world
        .upstream
        .route("/r/a.bin", vec![Reply::ok(CONTENT), Reply::status(503)]);
    let reset = filled_then_reset(&world, &repo, "r/a.bin").await;

    let response = world.get(&reset, "r/a.bin", &alice).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header_of(response.headers(), "x-rustryx-cache"),
        Some("STALE"),
        "a reset deletes nothing"
    );
    assert_eq!(&body_bytes(response).await[..], CONTENT);
}

#[tokio::test]
async fn while_blocked_a_reset_copy_is_served_and_nothing_is_asked() {
    let (world, repo) = proxy_world().await;
    let alice = principal("alice");
    world.upstream.route("/r/a.bin", vec![Reply::ok(CONTENT)]);
    let reset = filled_then_reset(&world, &repo, "r/a.bin").await;

    let response = world.get(&blocked(&reset), "r/a.bin", &alice).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header_of(response.headers(), "x-rustryx-cache"),
        Some("STALE"),
        "not fresh after the reset, and still the copy to serve"
    );
    assert_eq!(&body_bytes(response).await[..], CONTENT);
    world.settle().await;
    assert_eq!(world.upstream.calls(), 1, "the block wins");
}

#[tokio::test]
async fn a_head_of_a_reset_copy_is_answered_from_the_cache_as_stale() {
    let (world, repo) = proxy_world().await;
    let alice = principal("alice");
    world.upstream.route("/r/a.bin", vec![Reply::ok(CONTENT)]);
    let reset = filled_then_reset(&world, &repo, "r/a.bin").await;
    let head = world
        .send(
            &reset,
            Method::HEAD,
            "r/a.bin",
            &alice,
            axum_core::body::Body::empty(),
        )
        .await;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(header_of(head.headers(), "x-rustryx-cache"), Some("STALE"));
    assert_eq!(world.upstream.calls(), 1, "a HEAD never fills the cache");
}

#[tokio::test]
async fn a_reset_does_not_lift_the_throttle_of_the_refused_address_audit() {
    // The throttle lives in the same memory as the remembered 404s, under a key that is no
    // path. A reset later than everything in that memory must not make it audit every request.
    let world = World::new();
    let mut inside = fixtures::repository("inside", RepoFormat::Raw, RepoType::Proxy);
    let config = inside.proxy.as_mut().unwrap();
    config.remote_url = "https://127.0.0.1/".to_owned();
    config.cache_invalidated_at = Some(world.clock.now() + Duration::from_secs(3600));
    let inside = world.add(inside).await;
    world.allow_all("alice", &[&inside]);
    for index in 0..3 {
        let response = world
            .get(&inside, &format!("x{index}.bin"), &principal("alice"))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    }
    world.settle().await;
    assert_eq!(ssrf_records(&world), 1);
    assert_eq!(world.upstream.calls(), 0);
}
