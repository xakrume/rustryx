//! `DELETE /api/v1/repositories/{name}` as an administrator. The refusals of a hold, a promotion
//! and an immutable version come from the store and are tested there; here is how they read.

use std::sync::Arc;

use axum::Router;
use http::StatusCode;
use rustryx_core::error::PolicyViolation;
use rustryx_core::ids::{ImmutabilityRuleId, LifecycleHoldId};
use rustryx_core::model::{GroupConfig, NewComponent, RepoFormat, RepoType, Repository};
use rustryx_core::ports::{AssetRepo, ComponentRepo, RepositoryRepo};
use rustryx_core::repository_edit::RepositoryDeleteError;
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{new_asset, repository};
use serde_json::json;

use super::refusal;
use super::tests::{router_auditing, router_over};
use crate::wiring::if_match::test_client::send;
use crate::wiring::mutation_audit::tests::{BrokenSink, unavailable};

const FILES: &str = "/api/v1/repositories/files";
const WITH_CONTENT: &str = "/api/v1/repositories/files?include_content=true";

async fn node() -> (MemStore, Router, Repository) {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let files = repository("files", RepoFormat::Raw, RepoType::Hosted);
    RepositoryRepo::create(&store, &files)
        .await
        .expect("create");
    let app = router_over(&store);
    (store, app, files)
}

#[tokio::test]
async fn an_empty_repository_goes_and_the_second_call_finds_nothing() {
    let (_, app, _) = node().await;
    let gone = send(&app, "DELETE", FILES, None, None).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
    let again = send(&app, "DELETE", FILES, None, None).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    let read = send(&app, "GET", FILES, None, None).await;
    assert_eq!(read.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn content_needs_the_flag_and_is_counted() {
    let (store, app, files) = node().await;
    let new = NewComponent::new(files.id, RepoFormat::Raw, "pkg");
    ComponentRepo::find_or_create(&store, &new)
        .await
        .expect("component");
    let refused = send(&app, "DELETE", FILES, None, None).await;
    let expected = (StatusCode::CONFLICT, "repository_not_empty");
    assert_eq!(refused.refusal(), expected);
    assert_eq!(refused.body["error"]["details"]["component_count"], 1);
    let odd = send(
        &app,
        "DELETE",
        "/api/v1/repositories/files?include_content=x",
        None,
        None,
    )
    .await;
    assert_eq!(odd.status, StatusCode::BAD_REQUEST);

    let gone = send(&app, "DELETE", WITH_CONTENT, None, None).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.body);
    let events = store.audit_sink().events();
    assert_eq!(events.len(), 1, "a refusal is no record");
    assert_eq!(events[0].action, "repository.delete");
    assert_eq!(events[0].target.as_deref(), Some("files"));
    assert_eq!(
        events[0].detail,
        json!({"id": files.id, "format": "raw", "repo_type": "hosted", "component_count": 1})
    );
}

/// An upload that belongs to no component is content too.
#[tokio::test]
async fn must_not_delete_loose_uploads_without_the_flag() {
    let (store, app, files) = node().await;
    let loose = new_asset(files.id, "notes.txt", b"text");
    AssetRepo::publish(&store, &loose).await.expect("publish");
    let refused = send(&app, "DELETE", FILES, None, None).await;
    let expected = (StatusCode::CONFLICT, "repository_not_empty");
    assert_eq!(refused.refusal(), expected);
    assert_eq!(refused.body["error"]["details"]["component_count"], 0);
}

#[tokio::test]
async fn must_not_delete_a_member_of_a_group_even_with_its_content() {
    let (store, app, files) = node().await;
    let mut all = repository("all", RepoFormat::Raw, RepoType::Group);
    all.group = Some(GroupConfig {
        members: vec![files.name.clone()],
    });
    RepositoryRepo::create(&store, &all).await.expect("create");
    for uri in [FILES, WITH_CONTENT] {
        let held = send(&app, "DELETE", uri, None, None).await;
        assert_eq!(held.refusal(), (StatusCode::CONFLICT, "resource_in_use"));
        assert_eq!(
            held.body["error"]["details"]["dependents"],
            json!([{"kind": "repository", "id": all.id, "name": "all"}])
        );
    }
}

#[tokio::test]
async fn a_version_that_is_sent_binds() {
    let (_, app, _) = node().await;
    let stale = send(&app, "DELETE", FILES, Some("\"7\""), None).await;
    let expected = (StatusCode::PRECONDITION_FAILED, "precondition_failed");
    assert_eq!(stale.refusal(), expected);
    let gone = send(&app, "DELETE", FILES, Some("\"1\""), None).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn must_not_answer_204_when_the_record_cannot_be_written() {
    let (store, _, _) = node().await;
    let app = router_auditing(&store, Arc::new(BrokenSink(unavailable)));
    let lost = send(&app, "DELETE", FILES, None, None).await;
    let expected = (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable");
    assert_eq!(lost.refusal(), expected);
}

#[test]
fn each_refusal_of_the_store_has_a_code_of_the_catalogue() {
    let held = PolicyViolation::Held {
        hold: LifecycleHoldId::generate(),
    };
    let immutable = PolicyViolation::Immutable {
        rule: ImmutabilityRuleId::generate(),
    };
    let cases = [
        (RepositoryDeleteError::Missing, 404, "route_not_found"),
        (RepositoryDeleteError::Stale, 412, "precondition_failed"),
        (RepositoryDeleteError::Referenced, 409, "conflict"),
        (RepositoryDeleteError::Violation(held), 409, "conflict"),
        (
            RepositoryDeleteError::Violation(immutable),
            409,
            "immutable_tag",
        ),
        (
            RepositoryDeleteError::Violation(PolicyViolation::ReadOnly),
            503,
            "read_only_mode",
        ),
    ];
    for (error, status, code) in cases {
        let shown = refusal::of_deletion(error);
        assert_eq!((shown.status().as_u16(), shown.code()), (status, code));
    }
}
