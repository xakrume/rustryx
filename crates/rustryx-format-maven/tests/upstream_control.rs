//! The manual block and the cache reset of a Maven proxy: releases, their sidecars, snapshots.
#![allow(
    clippy::unwrap_used,
    clippy::unused_self,
    clippy::duration_suboptimal_units,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::similar_names,
    clippy::large_futures,
    reason = "tests: a panic is the failure signal and scenarios read best as straight-line code"
)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use rustryx_core::audit::AuditEvent;
use rustryx_core::identity::Principal;
use rustryx_core::model::{ProxyConfig, Repository};
use rustryx_core::ports::Clock;
use rustryx_format_core::testing::Reply;
use support::*;

const JAR: &str = "org/acme/lib/1.0/lib-1.0.jar";
const SNAPSHOT_DIR: &str = "org/acme/lib/1.0-SNAPSHOT";
const YEAR: Duration = Duration::from_secs(365 * 24 * 3600);

fn up(path: &str) -> String {
    format!("/maven2/{path}")
}

fn sidecar(path: &str) -> String {
    format!("{path}.sha1")
}

/// The file and its `.sha1`, as the upstream has them from now on.
fn script_artifact(w: &World, path: &str, body: &str) {
    w.upstream
        .route(&up(path), vec![Reply::ok(body.to_owned())]);
    w.upstream.route(
        &up(&sidecar(path)),
        vec![Reply::ok(sha1_hex(body.as_bytes()))],
    );
}

fn changed(repo: &Arc<Repository>, change: impl FnOnce(&mut ProxyConfig)) -> Arc<Repository> {
    let mut repo = Repository::clone(repo);
    change(repo.proxy.as_mut().unwrap());
    Arc::new(repo)
}

fn blocked(repo: &Arc<Repository>) -> Arc<Repository> {
    changed(repo, |config| config.blocked = true)
}

/// The repository as it is after a cache reset made now. A second passes afterwards.
fn reset_now(w: &World, repo: &Arc<Repository>) -> Arc<Repository> {
    let at = w.clock.now();
    w.clock.advance(Duration::from_secs(1));
    changed(repo, |config| config.cache_invalidated_at = Some(at))
}

async fn fetch(w: &World, repo: &Arc<Repository>, path: &str, user: &Principal) -> String {
    let response = w.get(repo, path, user).await;
    assert_eq!(status(&response), 200, "{path}");
    let text = body_text(response).await;
    w.settle().await;
    text
}

fn replacements(w: &World) -> Vec<AuditEvent> {
    let events = w.audit.events();
    events
        .into_iter()
        .filter(|event| event.action == "proxy.content_replaced")
        .collect()
}

// ---------------------------------------------------------------- the manual block

#[tokio::test]
async fn a_blocked_proxy_serves_a_cached_release_and_its_sidecar_and_asks_nothing() {
    let w = World::new();
    let proxy = w.proxy("central").await;
    let user = w.reader(&[&proxy]);
    script_artifact(&w, JAR, "jar bytes");
    fetch(&w, &proxy, JAR, &user).await;
    w.clock.advance(YEAR);
    let calls = w.upstream.calls();
    let blocked = blocked(&proxy);

    assert_eq!(fetch(&w, &blocked, JAR, &user).await, "jar bytes");
    assert_eq!(
        fetch(&w, &blocked, &sidecar(JAR), &user).await,
        sha1_hex(b"jar bytes"),
        "the sidecar was cached when the file was verified"
    );
    let head = w.head_request(&blocked, JAR, &user).await;
    assert_eq!(status(&head), 200);
    assert_eq!(w.upstream.calls(), calls, "nothing left the node");
}

#[tokio::test]
async fn a_blocked_proxy_answers_503_for_a_release_it_has_not_cached() {
    let w = World::new();
    let proxy = w.proxy("central").await;
    let user = w.reader(&[&proxy]);
    script_artifact(&w, JAR, "jar bytes");
    let blocked = blocked(&proxy);

    for path in [JAR.to_owned(), sidecar(JAR)] {
        let response = w.get(&blocked, &path, &user).await;
        assert_eq!(status(&response), 503, "{path}");
        let head = w.head_request(&blocked, &path, &user).await;
        assert_eq!(status(&head), 503, "HEAD {path}");
    }
    let metadata = w
        .get(&blocked, "org/acme/lib/maven-metadata.xml", &user)
        .await;
    assert_eq!(status(&metadata), 503);
    w.settle().await;
    assert_eq!(w.upstream.calls(), 0, "nothing left the node");

    // Unblocked, the requests go out again and nothing was remembered as absent.
    assert_eq!(fetch(&w, &proxy, JAR, &user).await, "jar bytes");
    assert_eq!(w.upstream.calls_for(&up(JAR)), 1);
}

#[tokio::test]
async fn a_blocked_proxy_resolves_a_snapshot_pointer_from_what_it_has() {
    let w = World::new();
    let proxy = w.proxy("snapshots").await;
    let user = w.reader(&[&proxy]);
    let metadata = "<metadata modelVersion=\"1.1.0\"><groupId>org.acme</groupId>\
         <artifactId>lib</artifactId><version>1.0-SNAPSHOT</version><versioning><snapshot>\
         <timestamp>20240102.030405</timestamp><buildNumber>7</buildNumber></snapshot>\
         <lastUpdated>20240102030405</lastUpdated>\
         <snapshotVersions><snapshotVersion><extension>jar</extension>\
         <value>1.0-20240102.030405-7</value><updated>20240102030405</updated>\
         </snapshotVersion></snapshotVersions></versioning></metadata>";
    w.upstream.route(
        &up(&format!("{SNAPSHOT_DIR}/maven-metadata.xml")),
        vec![Reply::ok(metadata.to_owned())],
    );
    script_artifact(
        &w,
        &format!("{SNAPSHOT_DIR}/lib-1.0-20240102.030405-7.jar"),
        "build 7",
    );
    let pointer = format!("{SNAPSHOT_DIR}/lib-1.0-SNAPSHOT.jar");
    assert_eq!(fetch(&w, &proxy, &pointer, &user).await, "build 7");
    // Long past the metadata lifetime: without the block the metadata would be asked again.
    w.clock.advance(YEAR);
    let calls = w.upstream.calls();

    assert_eq!(
        fetch(&w, &blocked(&proxy), &pointer, &user).await,
        "build 7"
    );
    assert_eq!(w.upstream.calls(), calls, "nothing left the node");
}

// ---------------------------------------------------------------- the cache reset

#[tokio::test]
async fn a_release_is_read_again_once_after_a_reset_and_is_then_permanent_again() {
    let w = World::new();
    let proxy = w.proxy("central").await;
    let user = w.reader(&[&proxy]);
    script_artifact(&w, JAR, "jar bytes");
    fetch(&w, &proxy, JAR, &user).await;
    assert_eq!(w.upstream.calls_for(&up(JAR)), 1);
    let reset = reset_now(&w, &proxy);

    assert_eq!(fetch(&w, &reset, JAR, &user).await, "jar bytes");
    assert_eq!(
        w.upstream.calls_for(&up(JAR)),
        2,
        "read again after the reset"
    );
    assert_eq!(
        w.blobs.len(),
        2,
        "the same bytes: the file and its sidecar, no copies"
    );

    let calls = w.upstream.calls();
    w.clock.advance(YEAR);
    let again = w.get(&reset, JAR, &user).await;
    assert_eq!(header_of(again.headers(), "x-rustryx-cache"), Some("HIT"));
    assert_eq!(body_text(again).await, "jar bytes");
    assert_eq!(
        fetch(&w, &reset, &sidecar(JAR), &user).await,
        sha1_hex(b"jar bytes")
    );
    assert_eq!(
        w.upstream.calls(),
        calls,
        "permanent again: no request at all"
    );
    assert!(
        replacements(&w).is_empty(),
        "nothing changed, nothing to record"
    );
}

#[tokio::test]
async fn a_release_that_changed_at_the_upstream_is_replaced_and_the_replacement_is_audited() {
    let w = World::new();
    let proxy = w.proxy("central").await;
    let user = w.reader(&[&proxy]);
    script_artifact(&w, JAR, "jar bytes");
    fetch(&w, &proxy, JAR, &user).await;
    let reset = reset_now(&w, &proxy);
    script_artifact(&w, JAR, "other jar bytes");

    assert_eq!(fetch(&w, &reset, JAR, &user).await, "other jar bytes");
    assert_eq!(
        fetch(&w, &reset, &sidecar(JAR), &user).await,
        sha1_hex(b"other jar bytes"),
        "the sidecar describes the file that is served"
    );

    let records = replacements(&w);
    let of_the_jar: Vec<_> = records
        .iter()
        .filter(|event| event.detail["path"] == JAR)
        .collect();
    assert_eq!(of_the_jar.len(), 1, "{records:?}");
    let record = of_the_jar[0];
    assert_eq!(record.target.as_deref(), Some(&*format!("central:{JAR}")));
    assert_eq!(record.detail["old_sha256"], sha256_hex(b"jar bytes"));
    assert_eq!(record.detail["new_sha256"], sha256_hex(b"other jar bytes"));

    // Read once: the new copy is permanent like the old one was.
    let calls = w.upstream.calls();
    w.clock.advance(YEAR);
    assert_eq!(fetch(&w, &reset, JAR, &user).await, "other jar bytes");
    assert_eq!(w.upstream.calls(), calls);
    assert_eq!(replacements(&w).len(), records.len());
}

#[tokio::test]
async fn a_release_survives_a_reset_when_the_upstream_cannot_confirm_it() {
    for failure in [Reply::status(503), Reply::status(404)] {
        let w = World::new();
        let proxy = w.proxy("central").await;
        let user = w.reader(&[&proxy]);
        script_artifact(&w, JAR, "jar bytes");
        fetch(&w, &proxy, JAR, &user).await;
        // Older than any stale limit: a release is not lost to its age.
        w.clock.advance(YEAR);
        let reset = reset_now(&w, &proxy);
        w.upstream.route(&up(JAR), vec![failure]);

        let response = w.get(&reset, JAR, &user).await;
        assert_eq!(status(&response), 200);
        assert_eq!(
            header_of(response.headers(), "x-rustryx-cache"),
            Some("STALE"),
            "served, and marked as not confirmed"
        );
        assert_eq!(body_text(response).await, "jar bytes");
        w.settle().await;
        assert!(replacements(&w).is_empty());
    }
}

#[tokio::test]
async fn a_head_of_a_cached_release_asks_nothing_after_a_reset() {
    let w = World::new();
    let proxy = w.proxy("central").await;
    let user = w.reader(&[&proxy]);
    script_artifact(&w, JAR, "jar bytes");
    fetch(&w, &proxy, JAR, &user).await;
    let reset = reset_now(&w, &proxy);
    let calls = w.upstream.calls();
    let head = w.head_request(&reset, JAR, &user).await;
    assert_eq!(status(&head), 200);
    assert_eq!(w.upstream.calls(), calls, "a HEAD never fills the cache");
}

#[tokio::test]
async fn while_blocked_a_reset_release_is_served_and_nothing_is_asked() {
    let w = World::new();
    let proxy = w.proxy("central").await;
    let user = w.reader(&[&proxy]);
    script_artifact(&w, JAR, "jar bytes");
    fetch(&w, &proxy, JAR, &user).await;
    let reset = reset_now(&w, &proxy);
    let calls = w.upstream.calls();
    assert_eq!(fetch(&w, &blocked(&reset), JAR, &user).await, "jar bytes");
    assert_eq!(w.upstream.calls(), calls, "the block wins");
}
