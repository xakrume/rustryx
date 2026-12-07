//! REG-03: the engine writes an audit row for every read and every refusal, anonymous ones
//! included, and a sink that hangs or fails never holds or breaks the download.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests: a panic is the failure signal"
)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use http::StatusCode;
use rustryx_core::audit::{ActorKind, AuditEvent, AuditKind};
use rustryx_core::error::StoreError;
use rustryx_core::model::{RepoFormat, RepoType, Repository};
use rustryx_core::ports::AuditSink;
use rustryx_format_core::read_audit::{
    CANCELLED_REASON, DENIED_ACTION, DENIED_REASON, READ_ACTION,
};
use rustryx_testkit::fixtures;
use support::{FailingAudit, World, anonymous, body_text, principal};

const CONTENT: &[u8] = b"jar bytes";

async fn open_repository(world: &World) -> Arc<Repository> {
    let mut open = fixtures::repository("open", RepoFormat::Raw, RepoType::Hosted);
    open.allow_anonymous = true;
    let open = world.add(open).await;
    world.rbac.grant_read("anonymous", "open");
    open
}

fn reads(world: &World) -> Vec<AuditEvent> {
    world
        .audit
        .events()
        .into_iter()
        .filter(|event| event.action == READ_ACTION || event.action == DENIED_ACTION)
        .collect()
}

#[tokio::test]
async fn records_an_anonymous_read_with_subject_resource_operation_and_success() {
    let world = World::new();
    let open = open_repository(&world).await;
    world.put_as_admin(&open, "pkg/x.bin", CONTENT).await;

    let response = world.get(&open, "pkg/x.bin", &anonymous()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_text(response).await.as_bytes(), CONTENT);
    world.settle().await;

    let rows = reads(&world);
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(row.kind, AuditKind::ContentRead);
    assert_eq!(row.actor_kind, ActorKind::Anonymous);
    assert_eq!(row.actor_name, "anonymous");
    assert_eq!(row.target.as_deref(), Some("open:pkg/x.bin"));
    assert_eq!(row.action, READ_ACTION);
    assert_eq!(row.outcome, "success");
}

#[tokio::test]
async fn records_a_refused_anonymous_read_once_as_failure() {
    let world = World::new();
    let closed = world.hosted("closed").await;
    world.put_as_admin(&closed, "pkg/x.bin", CONTENT).await;

    let response = world.get(&closed, "pkg/x.bin", &anonymous()).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    world.settle().await;

    let rows = reads(&world);
    assert_eq!(rows.len(), 1, "one row per refusal: {rows:?}");
    assert_eq!(rows[0].actor_kind, ActorKind::Anonymous);
    assert_eq!(rows[0].outcome, "failure");
    assert_eq!(rows[0].detail["reason"], DENIED_REASON);
    assert_eq!(rows[0].detail["status"], 401);
}

#[tokio::test]
async fn records_a_read_of_a_missing_file_and_a_refused_write() {
    let world = World::new();
    let repo = world.hosted("libs").await;
    world.rbac.grant_read("bob", "libs");

    let missing = world.get(&repo, "pkg/none.bin", &principal("bob")).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let write = world
        .put(&repo, "pkg/x.bin", &principal("bob"), CONTENT)
        .await;
    assert_eq!(write.status(), StatusCode::FORBIDDEN);
    world.settle().await;

    let rows = reads(&world);
    assert_eq!(rows.len(), 2, "{rows:?}");
    let read = rows
        .iter()
        .find(|r| r.action == READ_ACTION)
        .expect("read row");
    assert_eq!(
        (read.actor_name.as_str(), read.outcome.as_str()),
        ("bob", "failure")
    );
    assert_eq!(read.detail["reason"], "not_found");
    let denied = rows
        .iter()
        .find(|r| r.action == DENIED_ACTION)
        .expect("denied row");
    assert_eq!(denied.kind, AuditKind::SecurityDecision);
    assert_eq!(denied.detail["requested"], "write");
}

#[tokio::test]
async fn a_failing_audit_sink_does_not_break_the_download() {
    let world = World::with_ports(|ports| ports.audit = Arc::new(FailingAudit));
    let open = open_repository(&world).await;
    world.put_as_admin(&open, "pkg/x.bin", CONTENT).await;

    let response = world.get(&open, "pkg/x.bin", &anonymous()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_text(response).await.as_bytes(), CONTENT);
    world.settle().await;
}

/// A sink that never answers.
struct HangingAudit;

#[async_trait]
impl AuditSink for HangingAudit {
    async fn record(&self, _event: AuditEvent) -> Result<(), StoreError> {
        std::future::pending().await
    }
}

#[tokio::test]
async fn a_hanging_audit_sink_does_not_hold_the_download() {
    let world = World::with_ports(|ports| ports.audit = Arc::new(HangingAudit));
    let open = open_repository(&world).await;
    // An upload awaits its own row inline (the change is committed first), so this world
    // cannot seed content; a read of a missing path still produces a read row only.
    let missing = tokio::time::timeout(
        Duration::from_secs(2),
        world.get(&open, "pkg/none.bin", &anonymous()),
    )
    .await
    .expect("a hanging sink must not hold the response");
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn records_a_read_whose_client_went_away_before_the_response() {
    let world = World::new();
    let mirror = world.proxy("mirror").await;
    world.allow_all("alice", &[&mirror]);
    world.upstream.route(
        "/slow.bin",
        vec![rustryx_format_core::testing::Reply::hang()],
    );

    let abandoned = tokio::time::timeout(
        Duration::from_millis(100),
        world.get(&mirror, "slow.bin", &principal("alice")),
    )
    .await;
    assert!(
        abandoned.is_err(),
        "the upstream hangs, so the client gives up first"
    );
    support::eventually("the cancelled read is audited", || {
        !reads(&world).is_empty()
    })
    .await;

    let rows = reads(&world);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].outcome, "failure");
    assert_eq!(rows[0].detail["reason"], CANCELLED_REASON);
    assert_eq!(rows[0].target.as_deref(), Some("mirror:slow.bin"));
}

#[tokio::test]
async fn records_reads_and_writes_stopped_before_authorization() {
    let world = World::new();
    let mut offline = fixtures::repository("offline", RepoFormat::Raw, RepoType::Hosted);
    offline.online = false;
    let offline = world.add(offline).await;
    let mirror = world.proxy("mirror").await;

    let read = world.get(&offline, "pkg/x.bin", &anonymous()).await;
    assert_eq!(read.status(), StatusCode::SERVICE_UNAVAILABLE);
    let write = world
        .put(&mirror, "pkg/x.bin", &principal("bob"), CONTENT)
        .await;
    assert_eq!(write.status(), StatusCode::METHOD_NOT_ALLOWED);
    world.settle().await;

    let rows = reads(&world);
    assert_eq!(rows.len(), 2, "{rows:?}");
    let read = rows
        .iter()
        .find(|r| r.action == READ_ACTION)
        .expect("read row");
    assert_eq!(read.target.as_deref(), Some("offline:pkg/x.bin"));
    assert_eq!(read.actor_kind, ActorKind::Anonymous);
    assert_eq!(read.outcome, "failure");
    let write = rows
        .iter()
        .find(|r| r.action == DENIED_ACTION)
        .expect("write row");
    assert_eq!(write.actor_name, "bob");
    assert_eq!(write.detail["requested"], "write");
}
