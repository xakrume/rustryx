//! What deleting one file does and what refuses it, over the real engine.

use http::StatusCode;
use rustryx_core::audit::AuditKind;
use rustryx_core::ids::{AssetId, ComponentId, ImmutabilityRuleId, LifecycleHoldId};
use rustryx_core::lifecycle::{
    HoldKind, HoldTarget, ImmutabilityRule, ItemKind, LifecycleHold, NameSelector, PolicyScope,
};
use rustryx_core::model::{Asset, NewAsset, RepoFormat, RepoType, WritePolicy};
use rustryx_core::ports::{
    AssetRepo, ComponentRepo, ImmutabilityRepo, LifecycleHoldRepo, RepositoryRepo,
};
use rustryx_testkit::fixtures::{blob_record, repository};
use time::OffsetDateTime;

use super::node::{Node, Reply, node};

async fn stored(node: &Node, id: AssetId) -> bool {
    AssetRepo::get(&node.store, id)
        .await
        .expect("read")
        .is_some()
}

async fn component_stored(node: &Node, id: ComponentId) -> bool {
    ComponentRepo::get(&node.store, id)
        .await
        .expect("read")
        .is_some()
}

/// One file with its component in a new repository `name`.
async fn file_in(node: &Node, name: &str, format: RepoFormat, repo_type: RepoType) -> Asset {
    let repo = repository(name, format, repo_type);
    RepositoryRepo::create(&node.store, &repo)
        .await
        .expect("repository");
    let component = node.component(name, "guava").await;
    node.publish(name, "pool/guava-1.0.bin", Some(component))
        .await
}

async fn refused(node: &Node, asset: &Asset, status: StatusCode, code: &str) -> Reply {
    let reply = node.delete(asset.id, Some("admin"), None).await;
    assert_eq!(reply.status, status, "{}", reply.body);
    assert_eq!(reply.code(), code, "{}", reply.body);
    assert!(stored(node, asset.id).await, "a refusal changes nothing");
    if let Some(component) = asset.component_id {
        assert!(component_stored(node, component).await);
    }
    reply
}

#[tokio::test]
async fn a_deleted_file_is_gone_and_a_second_delete_finds_nothing() {
    let node = node(false).await;
    let asset = node.publish("hidden-raw", "lib/a.jar", None).await;
    let other = node.publish("hidden-raw", "lib/b.jar", None).await;
    let reply = node.delete(asset.id, Some("admin"), None).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    assert!(!stored(&node, asset.id).await);
    assert!(stored(&node, other.id).await);
    let again = node.delete(asset.id, Some("admin"), None).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(again.code(), "asset_not_found");
}

/// The stored path is decoded already: reading it as a request path would look for another file.
#[tokio::test]
async fn a_name_with_a_percent_sign_is_deleted_under_that_very_name() {
    let node = node(false).await;
    for path in ["docs/50% off.txt", "docs/a%62c.txt"] {
        let asset = node.publish("hidden-raw", path, None).await;
        let reply = node.delete(asset.id, Some("admin"), None).await;
        assert_eq!(
            reply.status,
            StatusCode::NO_CONTENT,
            "{path}: {}",
            reply.body
        );
        assert!(!stored(&node, asset.id).await, "{path}");
    }
}

#[tokio::test]
async fn the_last_file_takes_its_component_with_it() {
    let node = node(false).await;
    let component = node.component("team-raw", "guava").await;
    let first = node.publish("team-raw", "lib/a.jar", Some(component)).await;
    let last = node.publish("team-raw", "lib/b.jar", Some(component)).await;
    let who = Some("maintainer");
    assert_eq!(
        node.delete(first.id, who, None).await.status,
        StatusCode::NO_CONTENT
    );
    assert!(component_stored(&node, component).await, "a file is left");
    assert!(stored(&node, last.id).await);
    assert_eq!(
        node.delete(last.id, who, None).await.status,
        StatusCode::NO_CONTENT
    );
    assert!(!component_stored(&node, component).await);
}

#[tokio::test]
async fn the_audit_names_who_deleted_what_from_where() {
    let node = node(false).await;
    let asset = node.publish("team-raw", "lib/a.jar", None).await;
    let project = node.repository("team-raw").await.project.expect("project");
    let reply = node.delete(asset.id, Some("maintainer"), None).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    let events = node.audit.events();
    let [event] = events.as_slice() else {
        panic!("one record: {events:?}");
    };
    assert_eq!(event.kind, AuditKind::ContentChange);
    assert_eq!(event.action, "asset.delete");
    assert_eq!(event.outcome, "success");
    assert_eq!(event.actor_name, "maintainer");
    assert!(event.actor_id.is_some());
    assert_eq!(event.target.as_deref(), Some("team-raw:lib/a.jar"));
    assert_eq!(event.project_id, Some(project.id));
    assert_eq!(event.detail["size_bytes"], asset.size_bytes);
    assert!(event.request_id.is_some(), "the request can be found again");
}

#[tokio::test]
async fn if_match_is_the_tag_of_the_file_and_binds_only_when_sent() {
    let node = node(false).await;
    let asset = node.publish("hidden-raw", "lib/a.jar", None).await;
    let uri = format!("/api/v1/assets/{}", asset.id);
    let read = node.get(&uri, Some("admin")).await.etag.expect("etag");
    // Another version of the same file: a publish keeps the id and moves the tag.
    let repo = node.repository("hidden-raw").await;
    let newer = NewAsset::new(
        repo.id,
        "lib/a.jar",
        "application/octet-stream",
        blob_record("newer", b"newer"),
    );
    let published = AssetRepo::publish(&node.store, &newer)
        .await
        .expect("publish");
    assert_eq!(published.asset.id, asset.id);
    let stale = node.delete(asset.id, Some("admin"), Some(&read)).await;
    assert_eq!(
        stale.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        stale.body
    );
    assert_eq!(stale.code(), "precondition_failed");
    assert!(stored(&node, asset.id).await);
    let current = node.get(&uri, Some("admin")).await.etag.expect("etag");
    let reply = node.delete(asset.id, Some("admin"), Some(&current)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
}

#[tokio::test]
async fn must_not_delete_from_a_repository_that_denies_writes() {
    let node = node(false).await;
    let asset = node.publish("hidden-raw", "lib/a.jar", None).await;
    let mut repo = node.repository("hidden-raw").await;
    repo.write_policy = WritePolicy::Deny;
    RepositoryRepo::update(&node.store, &repo)
        .await
        .expect("update");
    let reply = refused(
        &node,
        &asset,
        StatusCode::CONFLICT,
        "write_policy_violation",
    )
    .await;
    assert_eq!(reply.body["error"]["details"]["policy"], "deny");
}

#[tokio::test]
async fn must_not_delete_an_immutable_file() {
    let node = node(false).await;
    let asset = node.publish("hidden-raw", "lib/a.jar", None).await;
    let rule = ImmutabilityRule::new(
        ImmutabilityRuleId::generate(),
        PolicyScope::Repository(asset.repository_id),
        "frozen",
        ItemKind::Path,
        NameSelector::matching(vec!["lib/**".to_owned()]).expect("glob"),
        OffsetDateTime::now_utc(),
    );
    ImmutabilityRepo::create(&node.store, &rule)
        .await
        .expect("rule");
    refused(&node, &asset, StatusCode::CONFLICT, "immutable_tag").await;
    let events = node.audit.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].action, "asset.rejected");
}

#[tokio::test]
async fn must_not_delete_a_held_file() {
    let node = node(false).await;
    let asset = node.publish("hidden-raw", "lib/a.jar", None).await;
    let hold = LifecycleHold::new(
        LifecycleHoldId::generate(),
        HoldKind::Legal,
        HoldTarget::Repository(asset.repository_id),
        "litigation",
        OffsetDateTime::now_utc(),
    );
    LifecycleHoldRepo::create(&node.store, &hold)
        .await
        .expect("hold");
    let reply = refused(&node, &asset, StatusCode::CONFLICT, "conflict").await;
    let message = reply.body["error"]["message"].as_str().expect("message");
    assert!(message.contains("hold"), "{message}");
}

#[tokio::test]
async fn must_not_delete_in_read_only_mode() {
    let node = node(false).await;
    let asset = node.publish("hidden-raw", "lib/a.jar", None).await;
    node.store.set_read_only(true, "backup").expect("switch");
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    refused(&node, &asset, unavailable, "read_only_mode").await;
}

/// The switch stops serving clients. It protects nothing, so cleaning up goes on.
#[tokio::test]
async fn a_file_of_an_offline_repository_is_deleted() {
    let node = node(false).await;
    let asset = node.publish("hidden-raw", "lib/a.jar", None).await;
    let mut repo = node.repository("hidden-raw").await;
    repo.online = false;
    RepositoryRepo::update(&node.store, &repo)
        .await
        .expect("update");
    let reply = node.delete(asset.id, Some("admin"), None).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    assert!(!stored(&node, asset.id).await);
}

/// A group has no files of its own, so a node holds no such row. The route does not rely on that.
#[tokio::test]
async fn must_not_delete_from_a_group() {
    let node = node(false).await;
    let asset = node.publish("all-raw", "lib/a.jar", None).await;
    refused(&node, &asset, StatusCode::CONFLICT, "repository_not_hosted").await;
}

/// These formats keep a document, a side file or a tag next to the file, which their own delete
/// takes along.
#[tokio::test]
async fn must_not_break_a_hosted_package_by_deleting_one_of_its_files() {
    let node = node(false).await;
    for (name, format) in [
        ("npm-hosted", RepoFormat::Npm),
        ("pypi-hosted", RepoFormat::Pypi),
        ("pub-hosted", RepoFormat::Pub),
        ("docker-hosted", RepoFormat::Docker),
        ("oci-hosted", RepoFormat::Oci),
    ] {
        let asset = file_in(&node, name, format, RepoType::Hosted).await;
        refused(
            &node,
            &asset,
            StatusCode::CONFLICT,
            "unsupported_for_format",
        )
        .await;
    }
}

#[tokio::test]
async fn a_file_that_stands_alone_is_deleted_in_every_other_hosted_format() {
    let node = node(false).await;
    for (name, format) in [
        ("maven-hosted", RepoFormat::Maven2),
        ("helm-hosted", RepoFormat::Helm),
        ("rpm-hosted", RepoFormat::Rpm),
        ("apt-hosted", RepoFormat::Apt),
        ("apk-hosted", RepoFormat::Apk),
    ] {
        let asset = file_in(&node, name, format, RepoType::Hosted).await;
        let reply = node.delete(asset.id, Some("admin"), None).await;
        assert_eq!(
            reply.status,
            StatusCode::NO_CONTENT,
            "{name}: {}",
            reply.body
        );
        assert!(!stored(&node, asset.id).await, "{name}");
        let component = asset.component_id.expect("component");
        assert!(!component_stored(&node, component).await, "{name}");
    }
}

/// A proxy denies client writes, always. Dropping a cached copy is not one, and the copy comes
/// back from the upstream, so no format is left out.
#[tokio::test]
async fn a_cached_copy_is_evicted_from_a_proxy_of_any_format() {
    let node = node(false).await;
    for (name, format) in [
        ("raw-proxy", RepoFormat::Raw),
        ("npm-proxy", RepoFormat::Npm),
        ("oci-proxy", RepoFormat::Oci),
    ] {
        let asset = file_in(&node, name, format, RepoType::Proxy).await;
        assert_eq!(node.repository(name).await.write_policy, WritePolicy::Deny);
        let reply = node.delete(asset.id, Some("admin"), None).await;
        assert_eq!(
            reply.status,
            StatusCode::NO_CONTENT,
            "{name}: {}",
            reply.body
        );
        assert!(!stored(&node, asset.id).await, "{name}");
        let component = asset.component_id.expect("component");
        assert!(!component_stored(&node, component).await, "{name}");
    }
}

#[tokio::test]
async fn a_synchronized_file_stays_deleted_and_a_refused_delete_excludes_nothing() {
    let node = node(false).await;
    let asset = file_in(&node, "rpm-proxy", RepoFormat::Rpm, RepoType::Proxy).await;
    let before = node.repository("rpm-proxy").await.format_config;
    node.store.set_read_only(true, "backup").expect("switch");
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    refused(&node, &asset, unavailable, "read_only_mode").await;
    assert_eq!(node.repository("rpm-proxy").await.format_config, before);
    node.store.set_read_only(false, "").expect("switch");
    let reply = node.delete(asset.id, Some("admin"), None).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    let after = node.repository("rpm-proxy").await.format_config.to_string();
    assert!(after.contains("guava-1.0.bin"), "{after}");
}
