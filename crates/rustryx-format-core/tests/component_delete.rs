//! Deleting a component with the files its caller decided about
//! (`HostedPipeline::delete_component`, `ProxyPipeline::evict_component`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests: a panic is the failure signal"
)]

mod support;

use std::sync::Arc;

use async_trait::async_trait;
use http::Method;
use rustryx_core::error::{MutationError, PolicyViolation};
use rustryx_core::ids::{ImmutabilityRuleId, RepositoryId};
use rustryx_core::model::{Asset, Component, NewAsset, NewComponent, Repository, WritePolicy};
use rustryx_core::ports::{AssetRepo, ComponentRepo};
use rustryx_format_core::policy::{ContentPolicy, DeleteIntent};
use rustryx_format_core::{FormatContext, FormatError};
use rustryx_testkit::fixtures::blob_record;
use support::{World, principal};

/// A component with the files `pkg/a` and `pkg/b`.
async fn component(world: &World, repo: RepositoryId) -> (Component, Vec<Asset>) {
    let mut new = NewComponent::new(repo, rustryx_core::model::RepoFormat::Raw, "pkg");
    new.version = Some("1".to_owned());
    let component = world.store.find_or_create(&new).await.unwrap();
    for path in ["pkg/a", "pkg/b"] {
        let blob = blob_record(path, path.as_bytes());
        let mut asset = NewAsset::new(repo, path, "application/octet-stream", blob);
        asset.component_id = Some(component.id);
        AssetRepo::publish(&world.store, &asset).await.unwrap();
    }
    let files = world.store.list_by_component(component.id).await.unwrap();
    (component, files)
}

async fn left(world: &World, component: &Component) -> usize {
    let files = world.store.list_by_component(component.id).await;
    files.unwrap().len()
}

fn context(world: &World, repo: &Arc<Repository>) -> FormatContext {
    let head = world.head(Method::DELETE, "", &principal("alice"));
    world.engine.context(Arc::clone(repo), &head)
}

#[tokio::test]
async fn a_component_goes_with_its_files_and_one_audit_record() {
    let world = World::new();
    let repo = world.hosted("files").await;
    let (component, files) = component(&world, repo.id).await;
    let cx = context(&world, &repo);
    let hosted = cx.hosted();
    assert!(hosted.delete_component(&component, &files).await.unwrap());
    let found = ComponentRepo::get(&world.store, component.id).await;
    assert!(found.unwrap().is_none());
    assert_eq!(left(&world, &component).await, 0);
    let events = world.audit.events();
    let [event] = events.as_slice() else {
        panic!("one record: {events:?}");
    };
    assert_eq!(event.action, "component.delete");
    assert_eq!(event.target.as_deref(), Some("files:pkg@1"));
    assert_eq!(event.detail["files"], 2);
    assert_eq!(event.detail["size_bytes"], 10);
}

#[tokio::test]
async fn must_not_delete_a_file_the_caller_did_not_name() {
    let world = World::new();
    let repo = world.hosted("files").await;
    let (component, files) = component(&world, repo.id).await;
    let cx = context(&world, &repo);
    let hosted = cx.hosted();
    let deleted = hosted.delete_component(&component, &files[..1]).await;
    assert!(!deleted.unwrap());
    assert_eq!(left(&world, &component).await, 2);
    assert!(world.audit.events().is_empty(), "nothing happened");
}

#[tokio::test]
async fn a_proxy_drops_the_copies_although_it_denies_writes() {
    let world = World::new();
    let repo = world.proxy("mirror").await;
    assert_eq!(repo.write_policy, WritePolicy::Deny);
    let (component, files) = component(&world, repo.id).await;
    let cx = context(&world, &repo);
    let refused = cx.hosted().delete_component(&component, &files).await;
    assert!(
        matches!(refused, Err(FormatError::MethodNotAllowed { .. })),
        "{refused:?}"
    );
    let proxy = cx.proxy();
    assert!(proxy.evict_component(&component, &files).await.unwrap());
    assert_eq!(left(&world, &component).await, 0);
}

#[tokio::test]
async fn must_not_get_around_the_write_policy_of_a_hosted_repository() {
    let world = World::new();
    let mut denying = (*world.hosted("files").await).clone();
    denying.write_policy = WritePolicy::Deny;
    let repo = Arc::new(denying);
    let (component, files) = component(&world, repo.id).await;
    let cx = context(&world, &repo);
    let hosted = cx.hosted().delete_component(&component, &files).await;
    assert!(matches!(hosted, Err(FormatError::Forbidden)), "{hosted:?}");
    let evicted = cx.proxy().evict_component(&component, &files).await;
    assert!(
        matches!(evicted, Err(FormatError::MethodNotAllowed { .. })),
        "{evicted:?}"
    );
    assert_eq!(left(&world, &component).await, 2);
}

/// Refuses `pkg/b` alone.
struct KeepsB;

#[async_trait]
impl ContentPolicy for KeepsB {
    async fn check_delete(&self, intent: &DeleteIntent<'_>) -> Result<(), MutationError> {
        if intent.path.as_str() == "pkg/b" {
            let rule = ImmutabilityRuleId::generate();
            return Err(PolicyViolation::Immutable { rule }.into());
        }
        Ok(())
    }
}

#[tokio::test]
async fn the_policy_hook_is_asked_about_every_file() {
    let world = World::with_ports(|ports| ports.policy = Arc::new(KeepsB));
    let repo = world.hosted("files").await;
    let (component, files) = component(&world, repo.id).await;
    let cx = context(&world, &repo);
    let refused = cx.hosted().delete_component(&component, &files).await;
    assert!(
        matches!(
            refused,
            Err(FormatError::Policy(PolicyViolation::Immutable { .. }))
        ),
        "{refused:?}"
    );
    assert_eq!(left(&world, &component).await, 2);
    let event = world.audit.events().pop().unwrap();
    assert_eq!(event.action, "asset.rejected");
    assert_eq!(event.target.as_deref(), Some("files:pkg@1"));
}

/// The component names the repository, not the caller of the pipeline.
#[tokio::test]
async fn must_not_delete_a_component_of_another_repository() {
    let world = World::new();
    let (one, other) = (world.hosted("one").await, world.hosted("other").await);
    let (component, files) = component(&world, one.id).await;
    let cx = context(&world, &other);
    let refused = cx.hosted().delete_component(&component, &files).await;
    assert!(matches!(refused, Err(FormatError::NotFound)), "{refused:?}");
    assert_eq!(left(&world, &component).await, 2);
}
