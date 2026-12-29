//! `ComponentRepo::delete_if_only` of `MemStore`: a component goes only while it has no asset
//! but the ones the caller names.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests: a panic is the failure signal"
)]

mod common;

use common::{Env, Ports, asset, env, hosted};
use rustryx_core::audit::ActorRef;
use rustryx_core::error::{MutationError, PolicyViolation};
use rustryx_core::events::{EventDraft, EventKind};
use rustryx_core::ids::{ComponentId, LifecycleHoldId, RepositoryId};
use rustryx_core::lifecycle::{HoldKind, HoldTarget, LifecycleHold};
use rustryx_core::model::{NewComponent, RepoFormat, WriteOptions};
use rustryx_testkit::fixtures::principal_with_roles;

/// A repository and an empty component in it.
async fn component(env: &Env) -> (RepositoryId, ComponentId) {
    let repo = hosted(&env.store, "files").await;
    let mut new = NewComponent::new(repo.id, RepoFormat::Raw, "pkg");
    new.version = Some("1".to_owned());
    let created = env.store.components().find_or_create(&new).await.unwrap();
    (repo.id, created.id)
}

fn announced() -> WriteOptions {
    WriteOptions::new().with_event(EventDraft::new(
        EventKind::Delete,
        ActorRef::of(&principal_with_roles(&[])),
        serde_json::json!({}),
    ))
}

async fn delete(env: &Env, id: ComponentId) -> Result<bool, MutationError> {
    let components = env.store.components();
    components.delete_if_only(id, &[], &announced()).await
}

async fn exists(env: &Env, id: ComponentId) -> bool {
    env.store.components().get(id).await.unwrap().is_some()
}

#[tokio::test]
async fn an_empty_component_goes_and_a_second_call_finds_nothing() {
    let env = env();
    let (_, id) = component(&env).await;
    assert!(delete(&env, id).await.unwrap());
    assert!(!exists(&env, id).await);
    assert!(!delete(&env, id).await.unwrap());
}

#[tokio::test]
async fn must_not_delete_a_component_that_has_a_file() {
    let env = env();
    let (repo, id) = component(&env).await;
    let mut file = asset(repo, "pkg/file", b"v1");
    file.component_id = Some(id);
    env.store.assets().publish(&file).await.unwrap();
    assert!(!delete(&env, id).await.unwrap());
    assert!(exists(&env, id).await);
    let kept = env.store.assets().get_by_path(repo, "pkg/file").await;
    assert!(kept.unwrap().is_some(), "nothing cascades");
}

#[tokio::test]
async fn a_component_goes_with_the_named_files_and_not_with_another_one() {
    let env = env();
    let (repo, id) = component(&env).await;
    let mut ids = Vec::new();
    for path in ["pkg/a", "pkg/b"] {
        let mut file = asset(repo, path, path.as_bytes());
        file.component_id = Some(id);
        ids.push(env.store.assets().publish(&file).await.unwrap().asset.id);
    }
    let components = env.store.components();
    let options = announced();
    let one = components.delete_if_only(id, &ids[..1], &options).await;
    assert!(!one.unwrap(), "the caller did not name the second file");
    let files = env.store.assets().list_by_component(id).await;
    assert_eq!(files.unwrap().len(), 2, "nothing cascades");
    assert!(components.delete_if_only(id, &ids, &options).await.unwrap());
    assert!(!exists(&env, id).await);
    let gone = env.store.assets().get_by_path(repo, "pkg/a").await;
    assert!(gone.unwrap().is_none());
}

#[tokio::test]
async fn must_not_delete_an_empty_component_a_guard_covers() {
    let env = env();
    let (_, id) = component(&env).await;
    let hold = LifecycleHold::new(
        LifecycleHoldId::generate(),
        HoldKind::Legal,
        HoldTarget::Component(id),
        "litigation",
        common::T0,
    );
    env.store.holds().create(&hold).await.unwrap();
    assert!(matches!(
        delete(&env, id).await,
        Err(MutationError::Violation(PolicyViolation::Held { hold: by })) if by == hold.id
    ));
    env.store.set_read_only(true, "backup").unwrap();
    assert!(matches!(
        delete(&env, id).await,
        Err(MutationError::Violation(PolicyViolation::ReadOnly))
    ));
    assert!(exists(&env, id).await);
}
