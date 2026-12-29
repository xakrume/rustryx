//! `DELETE /api/v1/components/{component_id}` on a hosted npm repository, seen by a client of the
//! registry: the package document says what is left.

use http::{Method, StatusCode};
use rustryx_core::ids::ComponentId;
use rustryx_core::model::{NewComponent, RepoFormat, RepoType, WritePolicy};
use rustryx_core::ports::{AssetRepo, ComponentRepo, RepositoryRepo};
use rustryx_testkit::fixtures::repository;
use serde_json::{Value, json};

use super::node::{Node, node};

const GONE: StatusCode = StatusCode::NO_CONTENT;

/// What `npm publish` sends. The attachment has to be the last key, which a JSON map that sorts
/// its keys would not keep.
fn publication(package: &str, version: &str) -> String {
    let manifest = json!({"name": package, "version": version, "dist": {}});
    format!(
        r#"{{"_id":"{package}","name":"{package}","dist-tags":{{"latest":"{version}"}},
        "versions":{{"{version}":{manifest}}},
        "_attachments":{{"{package}-{version}.tgz":{{"data":"aGVsbG8=","length":5}}}}}}"#
    )
}

/// The node with the hosted npm repository `npm` and the versions `versions` of `package`.
async fn npm_node(package: &str, versions: &[&str]) -> Node {
    let node = node(false).await;
    let npm = repository("npm", RepoFormat::Npm, RepoType::Hosted);
    RepositoryRepo::create(&node.store, &npm)
        .await
        .expect("repository");
    for version in versions {
        let put = node.client(Method::PUT, "npm", package, publication(package, version));
        let put = put.await;
        assert_eq!(put.status, StatusCode::CREATED, "{}", put.body);
    }
    node
}

async fn read(node: &Node, path: &str) -> (StatusCode, Value) {
    let reply = node.client(Method::GET, "npm", path, String::new()).await;
    (reply.status, reply.body)
}

async fn component(node: &Node, scope: Option<&str>, name: &str, version: &str) -> ComponentId {
    let npm = node.repository("npm").await;
    let mut key = NewComponent::new(npm.id, npm.format, name);
    key.group_id = scope.map(str::to_owned);
    key.version = Some(version.to_owned());
    let found = ComponentRepo::find(&node.store, &key).await.expect("read");
    found.expect("component").id
}

#[tokio::test]
async fn a_deleted_version_leaves_the_package_document() {
    let node = npm_node("@acme/demo", &["1.0.0", "1.1.0"]).await;
    let id = component(&node, Some("acme"), "demo", "1.1.0").await;
    let reply = node.delete_component(id, Some("admin"), None).await;
    assert_eq!(reply.status, GONE, "{}", reply.body);

    let (status, document) = read(&node, "@acme%2fdemo").await;
    assert_eq!(status, StatusCode::OK, "{document}");
    assert_eq!(document["dist-tags"], json!({"latest": "1.0.0"}));
    let versions = document["versions"].as_object().expect("versions");
    assert_eq!(versions.keys().collect::<Vec<_>>(), ["1.0.0"]);
    let (status, _) = read(&node, "@acme/demo/-/demo-1.1.0.tgz").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = read(&node, "@acme/demo/-/demo-1.0.0.tgz").await;
    assert_eq!(status, StatusCode::OK);

    let events = node.audit.events();
    let deletes = events.iter().filter(|e| e.action == "component.delete");
    assert_eq!(deletes.count(), 1, "{events:?}");
}

#[tokio::test]
async fn the_package_is_gone_with_its_last_version() {
    let node = npm_node("demo", &["1.0.0"]).await;
    let id = component(&node, None, "demo", "1.0.0").await;
    let reply = node.delete_component(id, Some("admin"), None).await;
    assert_eq!(reply.status, GONE, "{}", reply.body);
    let (status, _) = read(&node, "demo").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn must_not_change_the_document_when_the_repository_denies_writes() {
    let node = npm_node("demo", &["1.0.0", "1.1.0"]).await;
    let before = read(&node, "demo").await;
    let mut npm = node.repository("npm").await;
    npm.write_policy = WritePolicy::Deny;
    RepositoryRepo::update(&node.store, &npm)
        .await
        .expect("update");
    let id = component(&node, None, "demo", "1.1.0").await;
    let reply = node.delete_component(id, Some("admin"), None).await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.body);
    assert_eq!(reply.code(), "write_policy_violation");
    assert_eq!(read(&node, "demo").await, before);
}

/// What a proxy lists is the business of its upstream: the delete drops the cached files of the
/// version, and the cached document stays as it was.
#[tokio::test]
async fn a_proxy_keeps_its_cached_document() {
    let node = node(false).await;
    let proxy = repository("npm-proxy", RepoFormat::Npm, RepoType::Proxy);
    RepositoryRepo::create(&node.store, &proxy)
        .await
        .expect("repository");
    let id = node.component("npm-proxy", "demo").await;
    let path = "demo/-/demo-1.0.0.tgz";
    let tarball = node.publish("npm-proxy", path, Some(id)).await;
    let document = node.publish("npm-proxy", "demo", None).await;
    let reply = node.delete_component(id, Some("admin"), None).await;
    assert_eq!(reply.status, GONE, "{}", reply.body);
    let left = AssetRepo::get(&node.store, tarball.id).await;
    assert!(left.expect("read").is_none());
    let left = AssetRepo::get(&node.store, document.id).await;
    let left = left.expect("read").expect("the document");
    assert_eq!(left.blob_id, document.blob_id);
    assert_eq!(left.updated_at, document.updated_at);
}
