//! A hosted package as the tests of its deletes look at it: the component and its files, the
//! stored generations of the document, and what a client can install.

use std::sync::Arc;

use http::Method;
use rustryx_core::identity::{AuthMethod, Principal, UserSource};
use rustryx_core::model::{Asset, Component, NewComponent, RepoFormat, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{AssetRepo, ComponentRepo, PageRequest, RepositoryRepo};
use rustryx_format_core::{FormatError, RequestHead};

use super::{Fixture, HOSTED, Publish, component_names, sri512};

pub async fn repository(f: &Fixture) -> Repository {
    let name = RepoName::parse(HOSTED).unwrap();
    let found = RepositoryRepo::get_by_name(f.server.store(), &name).await;
    found.unwrap().unwrap()
}

pub async fn update(f: &Fixture, change: impl FnOnce(&mut Repository)) {
    let mut repo = repository(f).await;
    change(&mut repo);
    RepositoryRepo::update(f.server.store(), &repo)
        .await
        .unwrap();
}

/// The coordinate of `name@version`; `name` may have a scope.
pub async fn coordinate(f: &Fixture, name: &str, version: &str) -> NewComponent {
    let (scope, name) = match name.strip_prefix('@').and_then(|n| n.split_once('/')) {
        Some((scope, name)) => (Some(scope.to_owned()), name),
        None => (None, name),
    };
    let mut new = NewComponent::new(repository(f).await.id, RepoFormat::Npm, name);
    new.group_id = scope;
    new.version = Some(version.to_owned());
    new
}

pub async fn component(f: &Fixture, name: &str, version: &str) -> Option<Component> {
    let key = coordinate(f, name, version).await;
    ComponentRepo::find(f.server.store(), &key).await.unwrap()
}

pub async fn files_of(f: &Fixture, component: &Component) -> Vec<Asset> {
    let files = AssetRepo::list_by_component(f.server.store(), component.id).await;
    files.unwrap()
}

/// What the route of the management API calls.
pub async fn delete_with(
    f: &Fixture,
    component: &Component,
    files: &[Asset],
) -> Result<bool, FormatError> {
    let principal = Principal::new("admin", UserSource::Local, AuthMethod::BasicLocal);
    let base = f.server.base_url().parse().unwrap();
    let head = RequestHead::new(Method::DELETE, "", principal, base);
    let engine = f.server.engine();
    let cx = engine.context(Arc::new(repository(f).await), &head);
    let handler = engine.registry().get(RepoFormat::Npm).unwrap();
    handler.delete_component(&cx, component, files).await
}

pub async fn delete(f: &Fixture, name: &str, version: &str) -> Result<bool, FormatError> {
    let found = component(f, name, version).await.expect("the component");
    let files = files_of(f, &found).await;
    delete_with(f, &found, &files).await
}

/// The stored generations of the document of `name`: path and digest.
pub async fn generations(f: &Fixture, name: &str) -> Vec<(String, String)> {
    let page = PageRequest {
        limit: 100,
        after: None,
    };
    let prefix = format!("{name}/-/doc/");
    let id = repository(f).await.id;
    let found = AssetRepo::list(f.server.store(), id, &prefix, &page).await;
    let items = found.unwrap().items;
    items
        .into_iter()
        .map(|asset| (asset.path, asset.checksums.sha256))
        .collect()
}

/// The versions of `name`, after checking that a client can install every one the document lists,
/// that the document lists every one there is, and that no tag points anywhere else.
pub async fn installable(f: &Fixture, name: &str) -> Vec<String> {
    let path = name.replacen('/', "%2f", 1);
    let prefix = format!("{name}@");
    let mut stored: Vec<String> = component_names(f)
        .await
        .iter()
        .filter_map(|full| full.strip_prefix(&prefix).map(str::to_owned))
        .collect();
    stored.sort();
    let (status, document) = f.get_json(&f.hosted(&path), Some(&f.admin)).await;
    if status == 404 {
        assert_eq!(stored, Vec::<String>::new(), "content without a document");
        let generations = generations(f, name).await;
        assert!(generations.is_empty(), "left behind: {generations:?}");
        return stored;
    }
    let versions = document["versions"].as_object().expect("versions");
    let mut listed: Vec<String> = versions.keys().cloned().collect();
    listed.sort();
    assert_eq!(listed, stored, "listed and stored: {document}");
    assert!(!listed.is_empty(), "a document without a version stayed");
    let file = name.rsplit('/').next().unwrap();
    for (version, manifest) in versions {
        let url = f.hosted(&format!("{name}/-/{file}-{version}.tgz"));
        let tarball = f.get(&url, Some(&f.admin)).await;
        assert_eq!(tarball.status(), 200, "{version}");
        let bytes = tarball.bytes().await.unwrap();
        assert_eq!(manifest["dist"]["integrity"], sri512(&bytes), "{version}");
    }
    let tags = document["dist-tags"].as_object().expect("tags");
    assert!(tags.contains_key("latest"), "{document}");
    for (tag, version) in tags {
        assert!(versions.contains_key(version.as_str().unwrap()), "{tag}");
    }
    listed
}

pub async fn publish(f: &Fixture, name: &str, version: &str) {
    let status = f.publish(&f.admin, &Publish::new(name, version)).await;
    assert_eq!(status, 201, "{name}@{version}");
}
