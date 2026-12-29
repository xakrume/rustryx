//! `DELETE /api/v1/components/{component_id}` over the node of the asset tests, which has the
//! accounts and the engine: who may, what it takes along, what refuses it.

use http::StatusCode;
use rustryx_core::audit::AuditKind;
use rustryx_core::ids::{ComponentId, ImmutabilityRuleId, LifecycleHoldId};
use rustryx_core::lifecycle::{
    HoldKind, HoldTarget, ImmutabilityRule, ItemKind, LifecycleHold, NameSelector, PolicyScope,
};
use rustryx_core::model::{RepoFormat, RepoType, WritePolicy};
use rustryx_core::ports::{
    AssetRepo, ComponentRepo, ImmutabilityRepo, LifecycleHoldRepo, RepositoryRepo,
};
use rustryx_testkit::fixtures::repository;
use serde_json::Value;
use time::OffsetDateTime;

use super::node::{Node, Reply, node};

const GONE: StatusCode = StatusCode::NO_CONTENT;

/// The files of a component, `None` when the component does not exist.
async fn files_of(node: &Node, id: ComponentId) -> Option<usize> {
    ComponentRepo::get(&node.store, id).await.expect("read")?;
    let files = AssetRepo::list_by_component(&node.store, id).await;
    Some(files.expect("read").len())
}

/// A component of `repository` with a file at each of `paths`.
async fn component_with(node: &Node, repository: &str, paths: &[&str]) -> ComponentId {
    let id = node.component(repository, "guava").await;
    for path in paths {
        node.publish(repository, path, Some(id)).await;
    }
    id
}

/// The error without the id of the request, which differs in every answer.
fn anonymised(reply: &Reply) -> Value {
    let mut body = reply.body.clone();
    if let Some(error) = body["error"].as_object_mut() {
        error.remove("request_id");
    }
    body
}

async fn refused(node: &Node, id: ComponentId, status: StatusCode, code: &str) -> Reply {
    let before = files_of(node, id).await;
    let reply = node.delete_component(id, Some("admin"), None).await;
    assert_eq!(reply.status, status, "{}", reply.body);
    assert_eq!(reply.code(), code, "{}", reply.body);
    assert_eq!(files_of(node, id).await, before, "a refusal keeps all");
    reply
}

#[tokio::test]
async fn a_maintainer_deletes_a_component_with_all_its_files() {
    let node = node(false).await;
    let id = component_with(&node, "team-raw", &["lib/a.jar", "lib/b.jar"]).await;
    let other = node.publish("team-raw", "lib/c.jar", None).await;
    let who = Some("maintainer");
    let reply = node.delete_component(id, who, None).await;
    assert_eq!(reply.status, GONE, "{}", reply.body);
    assert_eq!(files_of(&node, id).await, None);
    let kept = AssetRepo::get(&node.store, other.id).await.expect("read");
    assert!(kept.is_some());
    let again = node.delete_component(id, who, None).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn must_not_delete_for_a_caller_who_sees_the_component_and_holds_no_right() {
    let node = node(true).await;
    let team = component_with(&node, "team-raw", &["lib/a.jar"]).await;
    let guest = node.delete_component(team, Some("guest"), None).await;
    assert_eq!(guest.status, StatusCode::FORBIDDEN, "{}", guest.body);
    let open = component_with(&node, "open-raw", &["lib/a.jar"]).await;
    let anonymous = node.delete_component(open, None, None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(files_of(&node, team).await, Some(1));
    assert_eq!(files_of(&node, open).await, Some(1));
}

#[tokio::test]
async fn must_not_tell_a_hidden_component_from_a_missing_one() {
    let node = node(true).await;
    let hidden = component_with(&node, "hidden-raw", &["lib/a.jar"]).await;
    for who in [None, Some("nobody"), Some("docs-keeper")] {
        let is = node.delete_component(hidden, who, None).await;
        let is_not = node
            .delete_component(ComponentId::generate(), who, None)
            .await;
        assert_eq!(is.status, StatusCode::NOT_FOUND, "{who:?}: {}", is.body);
        assert_eq!(is.status, is_not.status);
        assert_eq!(anonymised(&is), anonymised(&is_not), "{who:?}");
    }
    assert_eq!(files_of(&node, hidden).await, Some(1));
}

/// `docs-cleaner` sees every file and may delete those below `/docs/`, `docs-keeper` sees and
/// may delete those alone.
#[tokio::test]
async fn must_not_delete_with_a_right_on_only_some_of_the_files() {
    let node = node(false).await;
    let id = component_with(&node, "hidden-raw", &["docs/a.txt", "lib/secret.jar"]).await;
    let cleaner = node.delete_component(id, Some("docs-cleaner"), None).await;
    let keeper = node.delete_component(id, Some("docs-keeper"), None).await;
    for reply in [&cleaner, &keeper] {
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.body);
        assert_eq!(reply.code(), "forbidden");
    }
    // The one who may not browse the other file reads the plain answer: no name, no number.
    assert_eq!(anonymised(&keeper), anonymised(&cleaner));
    assert!(!keeper.body.to_string().contains("secret"));
    assert_eq!(files_of(&node, id).await, Some(2), "nothing is deleted");
}

#[tokio::test]
async fn a_selector_that_covers_every_file_is_enough() {
    let node = node(false).await;
    for (who, paths) in [
        ("docs-cleaner", ["docs/a.txt", "docs/b.txt"]),
        ("docs-keeper", ["docs/c.txt", "docs/d.txt"]),
    ] {
        let id = component_with(&node, "hidden-raw", &paths).await;
        let reply = node.delete_component(id, Some(who), None).await;
        assert_eq!(reply.status, GONE, "{who}: {}", reply.body);
        assert_eq!(files_of(&node, id).await, None);
    }
}

/// There is no file to ask about, so the right on the repository itself decides. A holder of a
/// selector does not see such a component at all.
#[tokio::test]
async fn a_component_without_files_needs_the_right_on_the_repository() {
    let node = node(false).await;
    let hidden = component_with(&node, "hidden-raw", &[]).await;
    let selective = node
        .delete_component(hidden, Some("docs-cleaner"), None)
        .await;
    assert_eq!(selective.status, StatusCode::NOT_FOUND);
    assert_eq!(files_of(&node, hidden).await, Some(0));
    let team = component_with(&node, "team-raw", &[]).await;
    let guest = node.delete_component(team, Some("guest"), None).await;
    assert_eq!(guest.status, StatusCode::FORBIDDEN, "{}", guest.body);
    assert_eq!(files_of(&node, team).await, Some(0));
    let reply = node.delete_component(team, Some("maintainer"), None).await;
    assert_eq!(reply.status, GONE, "{}", reply.body);
    assert_eq!(files_of(&node, team).await, None);
}

#[tokio::test]
async fn the_audit_names_the_component_and_counts_its_files() {
    let node = node(false).await;
    let id = component_with(&node, "team-raw", &["lib/a.jar", "lib/bb.jar"]).await;
    let project = node.repository("team-raw").await.project.expect("project");
    let reply = node.delete_component(id, Some("maintainer"), None).await;
    assert_eq!(reply.status, GONE, "{}", reply.body);
    let events = node.audit.events();
    let [event] = events.as_slice() else {
        panic!("one record: {events:?}");
    };
    assert_eq!(event.kind, AuditKind::ContentChange);
    assert_eq!(event.action, "component.delete");
    assert_eq!(event.outcome, "success");
    assert_eq!(event.actor_name, "maintainer");
    let target = event.target.as_deref();
    assert_eq!(target, Some("team-raw:org.example/guava@1.0"));
    assert_eq!(event.project_id, Some(project.id));
    assert_eq!(event.detail["files"], 2);
    let size = "lib/a.jar".len() + "lib/bb.jar".len();
    assert_eq!(event.detail["size_bytes"], size);
    assert!(event.request_id.is_some(), "the request can be found again");
}

#[tokio::test]
async fn if_match_is_the_tag_of_the_component_and_binds_only_when_sent() {
    let node = node(false).await;
    let id = component_with(&node, "hidden-raw", &["lib/a.jar"]).await;
    let uri = format!("/api/v1/components/{id}");
    let tag = node.get(&uri, Some("admin")).await.etag.expect("etag");
    let stale = node
        .delete_component(id, Some("admin"), Some("\"1\""))
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(stale.code(), "precondition_failed");
    assert_eq!(files_of(&node, id).await, Some(1));
    let added = node.publish("hidden-raw", "lib/b.jar", Some(id)).await;
    let changed = node.delete_component(id, Some("admin"), Some(&tag)).await;
    assert_eq!(changed.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(files_of(&node, id).await, Some(2), "a file was added");
    // Losing a file does not move the time of the component in any store.
    let tag = node.get(&uri, Some("admin")).await.etag.expect("etag");
    let gone = node.delete(added.id, Some("admin"), None).await;
    assert_eq!(gone.status, GONE, "{}", gone.body);
    let changed = node.delete_component(id, Some("admin"), Some(&tag)).await;
    assert_eq!(changed.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(files_of(&node, id).await, Some(1), "a file was taken away");
    let tag = node.get(&uri, Some("admin")).await.etag.expect("etag");
    let reply = node.delete_component(id, Some("admin"), Some(&tag)).await;
    assert_eq!(reply.status, GONE, "{}", reply.body);
}

#[tokio::test]
async fn must_not_delete_a_component_of_a_repository_that_denies_writes() {
    let node = node(false).await;
    let id = component_with(&node, "hidden-raw", &["lib/a.jar"]).await;
    let mut repo = node.repository("hidden-raw").await;
    repo.write_policy = WritePolicy::Deny;
    RepositoryRepo::update(&node.store, &repo)
        .await
        .expect("update");
    let conflict = StatusCode::CONFLICT;
    let reply = refused(&node, id, conflict, "write_policy_violation").await;
    assert_eq!(reply.body["error"]["details"]["policy"], "deny");
}

/// One protected file keeps the component whole.
#[tokio::test]
async fn must_not_delete_a_component_with_an_immutable_file() {
    let node = node(false).await;
    let id = component_with(&node, "hidden-raw", &["docs/a.txt", "lib/a.jar"]).await;
    let rule = ImmutabilityRule::new(
        ImmutabilityRuleId::generate(),
        PolicyScope::Repository(node.repository("hidden-raw").await.id),
        "frozen",
        ItemKind::Path,
        NameSelector::matching(vec!["lib/**".to_owned()]).expect("glob"),
        OffsetDateTime::now_utc(),
    );
    ImmutabilityRepo::create(&node.store, &rule)
        .await
        .expect("rule");
    refused(&node, id, StatusCode::CONFLICT, "immutable_tag").await;
    let events = node.audit.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].action, "asset.rejected");
}

#[tokio::test]
async fn must_not_delete_a_held_component_or_in_read_only_mode() {
    let node = node(false).await;
    let id = component_with(&node, "hidden-raw", &["lib/a.jar"]).await;
    node.store.set_read_only(true, "backup").expect("switch");
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    refused(&node, id, unavailable, "read_only_mode").await;
    node.store.set_read_only(false, "").expect("switch");
    let hold = LifecycleHold::new(
        LifecycleHoldId::generate(),
        HoldKind::Legal,
        HoldTarget::Component(id),
        "litigation",
        OffsetDateTime::now_utc(),
    );
    LifecycleHoldRepo::create(&node.store, &hold)
        .await
        .expect("hold");
    let reply = refused(&node, id, StatusCode::CONFLICT, "conflict").await;
    let message = reply.body["error"]["message"].as_str().expect("message");
    assert!(message.contains("component is under a hold"), "{message}");
}

/// A group has no components of its own, so a node holds no such row. The route does not rely on
/// that.
#[tokio::test]
async fn must_not_delete_a_component_of_a_group() {
    let node = node(false).await;
    let id = component_with(&node, "all-raw", &["lib/a.jar"]).await;
    refused(&node, id, StatusCode::CONFLICT, "repository_not_hosted").await;
}

/// The whole component goes in every format, also where a single file is refused, and from a
/// proxy, which denies client writes and still drops what it cached.
#[tokio::test]
async fn a_component_is_deleted_in_every_format_and_evicted_from_a_proxy() {
    let node = node(false).await;
    for (name, format, repo_type) in [
        ("npm-hosted", RepoFormat::Npm, RepoType::Hosted),
        ("pypi-hosted", RepoFormat::Pypi, RepoType::Hosted),
        ("oci-hosted", RepoFormat::Oci, RepoType::Hosted),
        ("maven-proxy", RepoFormat::Maven2, RepoType::Proxy),
    ] {
        RepositoryRepo::create(&node.store, &repository(name, format, repo_type))
            .await
            .expect("repository");
        let id = component_with(&node, name, &["guava/a.bin", "guava/b.bin"]).await;
        let reply = node.delete_component(id, Some("admin"), None).await;
        assert_eq!(reply.status, GONE, "{name}: {}", reply.body);
        assert_eq!(files_of(&node, id).await, None, "{name}");
    }
}

#[tokio::test]
async fn every_file_stays_out_of_the_next_synchronization_once_it_is_deleted() {
    let node = node(false).await;
    let proxy = repository("rpm-proxy", RepoFormat::Rpm, RepoType::Proxy);
    RepositoryRepo::create(&node.store, &proxy)
        .await
        .expect("repository");
    let id = component_with(
        &node,
        "rpm-proxy",
        &["pool/a.rpm", "repodata/repomd.xml", "pool/b.rpm"],
    )
    .await;
    node.store.set_read_only(true, "backup").expect("switch");
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    refused(&node, id, unavailable, "read_only_mode").await;
    let kept = node.repository("rpm-proxy").await.format_config;
    assert_eq!(kept, proxy.format_config, "a refusal excludes nothing");
    node.store.set_read_only(false, "").expect("switch");
    let reply = node.delete_component(id, Some("admin"), None).await;
    assert_eq!(reply.status, GONE, "{}", reply.body);
    let after = node.repository("rpm-proxy").await.format_config;
    let mut excluded: Vec<_> = after["sync_exclude"]
        .as_array()
        .expect("list")
        .iter()
        .collect();
    excluded.sort_unstable_by_key(ToString::to_string);
    assert_eq!(excluded, ["pool/a.rpm", "pool/b.rpm"], "and not the index");
}

/// The registry keeps an image in one component: the manifest, its tags and the referrer links it
/// made. The layers belong to no component, because other images may use them.
#[tokio::test]
async fn an_image_goes_with_its_tags_and_leaves_the_layers_alone() {
    let node = node(false).await;
    let hosted = repository("images", RepoFormat::Oci, RepoType::Hosted);
    RepositoryRepo::create(&node.store, &hosted)
        .await
        .expect("repository");
    let digest = |digit: &str| format!("sha256:{}", digit.repeat(64));
    let manifest = format!("team/app/manifests/{}", digest("a"));
    let link = format!("team/app/referrers/{}/{}", digest("b"), digest("a"));
    let paths = [&manifest, "team/app/manifests/v1.0", &link];
    let id = component_with(&node, "images", &paths).await;
    let layer = format!("team/app/blobs/{}", digest("c"));
    let layer = node.publish("images", &layer, None).await;
    let reply = node.delete_component(id, Some("admin"), None).await;
    assert_eq!(reply.status, GONE, "{}", reply.body);
    assert_eq!(files_of(&node, id).await, None);
    for path in paths {
        let found = AssetRepo::get_by_path(&node.store, hosted.id, path).await;
        assert!(found.expect("read").is_none(), "{path}");
    }
    let kept = AssetRepo::get(&node.store, layer.id).await.expect("read");
    assert!(kept.is_some(), "the layer stays");
}
