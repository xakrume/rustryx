//! Deleting a version of a hosted package as a component, the way the management API does it
//! (`FormatHandler::delete_component`), and every way of removing a version while another request
//! changes the same package.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::large_futures,
    reason = "tests: a panic is the failure signal and scenarios read best as straight-line code"
)]

mod support;

use std::sync::Arc;

use http::Method;
use rustryx_core::identity::{AuthMethod, Principal, UserSource};
use rustryx_core::ids::{ImmutabilityRuleId, LifecycleHoldId};
use rustryx_core::lifecycle::{
    HoldKind, HoldTarget, ImmutabilityRule, ItemKind, LifecycleHold, NameSelector, PolicyScope,
};
use rustryx_core::model::{
    Asset, Component, NewAsset, NewComponent, RepoFormat, Repository, WritePolicy,
};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{
    AssetRepo, BlobRepo, BlobStoreRepo, ComponentRepo, ImmutabilityRepo, LifecycleHoldRepo,
    PageRequest, RepositoryRepo,
};
use rustryx_format_core::{FormatError, RequestHead};
use rustryx_testkit::fixtures::blob_record;
use rustryx_testserver::TestServer;
use serde_json::{Value, json};
use support::interrupt::Interrupt;
use support::{Fixture, HOSTED, Publish, fixture, fixture_with, handler, sri512};
use time::OffsetDateTime;

async fn repository(f: &Fixture) -> Repository {
    let name = RepoName::parse(HOSTED).unwrap();
    let found = RepositoryRepo::get_by_name(f.server.store(), &name).await;
    found.unwrap().unwrap()
}

async fn update(f: &Fixture, change: impl FnOnce(&mut Repository)) {
    let mut repo = repository(f).await;
    change(&mut repo);
    RepositoryRepo::update(f.server.store(), &repo)
        .await
        .unwrap();
}

/// The coordinate of `name@version`; `name` may have a scope.
async fn coordinate(f: &Fixture, name: &str, version: &str) -> NewComponent {
    let (scope, name) = match name.strip_prefix('@').and_then(|n| n.split_once('/')) {
        Some((scope, name)) => (Some(scope.to_owned()), name),
        None => (None, name),
    };
    let mut new = NewComponent::new(repository(f).await.id, RepoFormat::Npm, name);
    new.group_id = scope;
    new.version = Some(version.to_owned());
    new
}

async fn component(f: &Fixture, name: &str, version: &str) -> Option<Component> {
    let key = coordinate(f, name, version).await;
    ComponentRepo::find(f.server.store(), &key).await.unwrap()
}

async fn files_of(f: &Fixture, component: &Component) -> Vec<Asset> {
    let files = AssetRepo::list_by_component(f.server.store(), component.id).await;
    files.unwrap()
}

/// What the route of the management API calls.
async fn delete_with(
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

async fn delete(f: &Fixture, name: &str, version: &str) -> Result<bool, FormatError> {
    let found = component(f, name, version).await.expect("the component");
    let files = files_of(f, &found).await;
    delete_with(f, &found, &files).await
}

/// The stored generations of the document of `name`: path and digest.
async fn generations(f: &Fixture, name: &str) -> Vec<(String, String)> {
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
async fn installable(f: &Fixture, name: &str) -> Vec<String> {
    let path = name.replacen('/', "%2f", 1);
    let prefix = format!("{name}@");
    let mut stored: Vec<String> = support::component_names(f)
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

async fn publish(f: &Fixture, name: &str, version: &str) {
    let status = f.publish(&f.admin, &Publish::new(name, version)).await;
    assert_eq!(status, 201, "{name}@{version}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_version_leaves_the_document_and_latest_falls_back() {
    let f = fixture().await;
    for name in ["demo", "@acme/demo"] {
        publish(&f, name, "1.0.0").await;
        publish(&f, name, "1.1.0").await;
        let next = Publish::new(name, "2.0.0").tags(&["latest", "next"]);
        assert_eq!(f.publish(&f.admin, &next).await, 201);
    }
    assert!(delete(&f, "@acme/demo", "2.0.0").await.unwrap());
    assert_eq!(installable(&f, "@acme/demo").await, ["1.0.0", "1.1.0"]);
    let document = f.packument("@acme%2fdemo").await;
    assert_eq!(document["dist-tags"], json!({"latest": "1.1.0"}));
    assert!(document["time"].get("2.0.0").is_none());
    // The package of the same name without the scope is another one.
    assert_eq!(installable(&f, "demo").await, ["1.0.0", "1.1.0", "2.0.0"]);
    assert!(delete(&f, "demo", "1.0.0").await.unwrap());
    let document = f.packument("demo").await;
    assert_eq!(document["dist-tags"]["latest"], "2.0.0", "not the one gone");
    assert_eq!(installable(&f, "demo").await, ["1.1.0", "2.0.0"]);
    f.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_document_goes_with_the_last_version() {
    let f = fixture().await;
    publish(&f, "@acme/demo", "1.0.0").await;
    assert!(delete(&f, "@acme/demo", "1.0.0").await.unwrap());
    let gone = f.get(&f.hosted("@acme%2fdemo"), Some(&f.admin)).await;
    assert_eq!(gone.status(), 404);
    assert_eq!(generations(&f, "@acme/demo").await.len(), 0);
    // The name and the version can be used again.
    publish(&f, "@acme/demo", "1.0.0").await;
    assert_eq!(installable(&f, "@acme/demo").await, ["1.0.0"]);
    f.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delete_is_one_audit_record_of_the_component() {
    let f = fixture().await;
    publish(&f, "demo", "1.0.0").await;
    publish(&f, "demo", "1.1.0").await;
    assert!(delete(&f, "demo", "1.0.0").await.unwrap());
    let events = f.server.audit().events();
    let deletes: Vec<_> = events
        .iter()
        .filter(|event| event.action == "component.delete")
        .map(|event| event.target.as_deref().unwrap())
        .collect();
    assert_eq!(deletes, ["npm-hosted:demo@1.0.0"]);
    f.server.shutdown().await;
}

/// The refusal changes nothing: the same generation with the same bytes is there afterwards.
async fn must_refuse(f: &Fixture) -> FormatError {
    let before = generations(f, "demo").await;
    let error = delete(f, "demo", "1.0.0").await.unwrap_err();
    assert_eq!(generations(f, "demo").await, before);
    assert_eq!(installable(f, "demo").await, ["1.0.0", "1.1.0"]);
    error
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_touch_the_document_when_the_delete_is_refused() {
    let f = fixture().await;
    publish(&f, "demo", "1.0.0").await;
    publish(&f, "demo", "1.1.0").await;
    let (store, now) = (f.server.store(), OffsetDateTime::now_utc());

    update(&f, |repo| repo.write_policy = WritePolicy::Deny).await;
    let denied = must_refuse(&f).await;
    assert!(matches!(denied, FormatError::Forbidden), "{denied:?}");
    update(&f, |repo| repo.write_policy = WritePolicy::Allow).await;

    store.set_read_only(true, "backup").unwrap();
    let read_only = must_refuse(&f).await;
    assert_eq!(read_only.status(), 503, "{read_only:?}");
    store.set_read_only(false, "").unwrap();

    let id = component(&f, "demo", "1.0.0").await.unwrap().id;
    let hold = LifecycleHold::new(
        LifecycleHoldId::generate(),
        HoldKind::Legal,
        HoldTarget::Component(id),
        "litigation",
        now,
    );
    LifecycleHoldRepo::create(store, &hold).await.unwrap();
    let held = must_refuse(&f).await;
    assert_eq!(held.status(), 409, "{held:?}");

    let rule = ImmutabilityRule::new(
        ImmutabilityRuleId::generate(),
        PolicyScope::Repository(repository(&f).await.id),
        "frozen",
        ItemKind::Path,
        NameSelector::matching(vec!["demo/-/demo-1.0.0.tgz".to_owned()]).unwrap(),
        now,
    );
    ImmutabilityRepo::create(store, &rule).await.unwrap();
    let frozen = must_refuse(&f).await;
    assert_eq!(frozen.status(), 409, "{frozen:?}");
    f.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_touch_the_document_while_the_component_has_an_unknown_file() {
    let f = fixture().await;
    publish(&f, "demo", "1.0.0").await;
    let before = generations(&f, "demo").await;
    let found = component(&f, "demo", "1.0.0").await.unwrap();
    assert!(!delete_with(&f, &found, &[]).await.unwrap());
    assert_eq!(generations(&f, "demo").await, before);
    assert_eq!(installable(&f, "demo").await, ["1.0.0"]);
    f.server.shutdown().await;
}

/// Neither is written by a publish, and neither may stop the delete.
#[tokio::test(flavor = "multi_thread")]
async fn a_component_without_a_tarball_is_deleted_all_the_same() {
    let f = fixture().await;
    publish(&f, "demo", "1.0.0").await;
    let store = f.server.store();
    let odd = [
        ("empty", "1.0.0", None),
        ("demo", "not-a-version", Some("elsewhere/file.bin")),
        ("..", "1.0.0", Some("%/-/x.tgz")),
    ];
    for (name, version, path) in odd {
        let key = coordinate(&f, name, version).await;
        let id = ComponentRepo::find_or_create(store, &key).await.unwrap().id;
        if let Some(path) = path {
            let blob = blob_record(path, path.as_bytes());
            let mut asset = NewAsset::new(key.repository_id, path, "text/plain", blob);
            asset.component_id = Some(id);
            AssetRepo::publish(store, &asset).await.unwrap();
        }
        assert!(delete(&f, name, version).await.unwrap(), "{name}@{version}");
    }
    assert_eq!(installable(&f, "demo").await, ["1.0.0"]);
    f.server.shutdown().await;
}

/// Components are stored in lower case and documents under the name as published. The two cannot
/// differ, because a name with a capital is never published.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_with_a_capital_cannot_be_hosted() {
    let f = fixture().await;
    for name in ["Demo", "@Acme/demo"] {
        let status = f.publish(&f.admin, &Publish::new(name, "1.0.0")).await;
        assert_eq!(status, 400, "{name}");
    }
    f.server.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// Another request in between
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum Step {
    /// The management API deletes the component.
    Delete(&'static str),
    /// `DELETE /demo/-/demo-<version>.tgz/-rev/<rev>`.
    UnpublishVersion(&'static str),
    /// `DELETE /demo/-rev/<rev>`.
    UnpublishPackage,
    /// `UnpublishPackage`, then the first publish of the package anew.
    Replace(&'static str),
    /// A publish; the content depends on the second value.
    Publish(&'static str, u8),
    /// `PUT /-/package/demo/dist-tags/beta`.
    Tag(&'static str),
}

/// Runs one step to its end and returns whether it did what it was asked.
async fn run(f: &Fixture, step: Step) -> bool {
    match step {
        Step::Delete(version) => match component(f, "demo", version).await {
            Some(found) => {
                let files = files_of(f, &found).await;
                delete_with(f, &found, &files).await.unwrap()
            }
            None => false,
        },
        Step::UnpublishVersion(version) => {
            let url = f.hosted(&format!("demo/-/demo-{version}.tgz/-rev/1-a"));
            f.delete(&url, Some(&f.admin)).await.status() == 200
        }
        Step::UnpublishPackage => {
            let url = f.hosted("demo/-rev/1-a");
            f.delete(&url, Some(&f.admin)).await.status() == 200
        }
        Step::Replace(version) => {
            let url = f.hosted("demo/-rev/1-a");
            let gone = f.delete(&url, Some(&f.admin)).await.status() == 200;
            publish(f, "demo", version).await;
            gone
        }
        Step::Publish(version, seed) => {
            let publish = Publish::new("demo", version).tarball(support::bytes_of(seed, 512));
            f.publish(&f.admin, &publish).await == 201
        }
        Step::Tag(version) => {
            let url = f.hosted("-/package/demo/dist-tags/beta");
            let body = Value::from(version).to_string();
            f.put(&url, Some(&f.admin), body).await.status() == 200
        }
    }
}

/// Publishes `before`, then runs `outer` with all of `inner` in front of its store call number
/// `pass`. Whether each of the two succeeded, or `None` when `outer` makes fewer calls.
async fn interrupted(
    before: &[&'static str],
    outer: Step,
    inner: Step,
    pass: usize,
) -> Option<(Arc<Fixture>, bool, bool)> {
    let interrupt = Arc::new(Interrupt::default());
    let hook = Arc::clone(&interrupt);
    let builder = TestServer::builder()
        .register(handler())
        .customize_ports(move |ports| hook.install(ports));
    let f = Arc::new(fixture_with(builder).await);
    for version in before {
        publish(&f, "demo", version).await;
    }
    let (tell, told) = tokio::sync::oneshot::channel();
    let other = Arc::clone(&f);
    let action = async move {
        let _ = tell.send(run(&other, inner).await);
    };
    interrupt.arm(pass, Box::pin(action));
    let done = run(&f, outer).await;
    if !interrupt.fired() {
        assert!(pass > 2, "{outer:?} made {pass} calls only");
        return None;
    }
    let between = told.await.unwrap();
    println!("{inner:?} in front of call {pass} of {outer:?}: {done} {between}");
    Some((f, done, between))
}

/// [`interrupted`] once for every call `outer` makes. `check` gets whether each of the two
/// succeeded and the versions that are left, which can all be installed.
async fn in_every_order(
    before: &[&'static str],
    outer: Step,
    inner: Step,
    check: impl Fn(bool, bool, &[String]),
) {
    for pass in 0..200 {
        let Some((f, done, between)) = interrupted(before, outer, inner, pass).await else {
            return;
        };
        let left = installable(&f, "demo").await;
        check(done, between, &left);
    }
    panic!("{outer:?} never ends");
}

/// A new version is published while `outer` removes the only one there is.
async fn publish_during(outer: Step) {
    let publish = Step::Publish("1.1.0", 7);
    in_every_order(&["1.0.0"], outer, publish, |deleted, published, left| {
        assert!(deleted && published);
        // Asked for the whole package, the new version may have been there already.
        let all = matches!(outer, Step::UnpublishPackage) && left.is_empty();
        assert!(all || left == ["1.1.0"], "{left:?}");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_lose_a_version_published_while_the_last_one_is_deleted() {
    publish_during(Step::Delete("1.0.0")).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_lose_a_version_published_while_npm_unpublishes_the_last_one() {
    publish_during(Step::UnpublishVersion("1.0.0")).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_lose_a_version_published_while_npm_unpublishes_the_package() {
    publish_during(Step::UnpublishPackage).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_publish_that_read_the_document_before_the_delete_does_not_bring_the_version_back() {
    let publish = Step::Publish("1.1.0", 7);
    for inner in [Step::Delete("1.0.0"), Step::UnpublishVersion("1.0.0")] {
        in_every_order(&["1.0.0"], publish, inner, |published, deleted, left| {
            assert!(published && deleted);
            assert_eq!(left, ["1.1.0"]);
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tag_set_during_the_delete_does_not_bring_the_package_back() {
    let (tag, delete) = (Step::Tag("1.0.0"), Step::Delete("1.0.0"));
    in_every_order(&["1.0.0"], tag, delete, |_, deleted, left| {
        assert!(deleted);
        assert!(left.is_empty(), "{left:?}");
    })
    .await;
}

/// The version is published again while `outer` removes it. The new publication is a version like
/// any other: refused while the document still lists the old one, and never taken out by the
/// delete of the old one.
async fn republish_during(outer: Step) {
    let again = Step::Publish("1.0.0", 9);
    for before in [&["1.0.0"][..], &["0.9.0", "1.0.0"]] {
        in_every_order(before, outer, again, |deleted, published, left| {
            assert!(deleted);
            let there = left.iter().any(|version| version == "1.0.0");
            assert_eq!(there, published, "{left:?}");
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_remove_a_version_published_again_during_the_delete() {
    republish_during(Step::Delete("1.0.0")).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_remove_a_version_published_again_during_npm_unpublish() {
    republish_during(Step::UnpublishVersion("1.0.0")).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_deletes_at_once_leave_no_empty_document() {
    let (one, other) = (Step::Delete("1.0.0"), Step::Delete("1.1.0"));
    let before = ["1.0.0", "1.1.0"];
    in_every_order(&before, one, other, |first, second, left| {
        assert!(first && second);
        assert!(left.is_empty(), "{left:?}");
    })
    .await;
}

/// The delete of one version writes the next document on top of one that is gone by then.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_does_not_bring_back_a_package_removed_meanwhile() {
    let (delete, package) = (Step::Delete("1.0.0"), Step::UnpublishPackage);
    in_every_order(
        &["1.0.0", "1.1.0"],
        delete,
        package,
        |deleted, removed, left| {
            assert!(deleted && removed);
            assert!(left.is_empty(), "{left:?}");
        },
    )
    .await;
}

/// The new document has the path of the old one, because the numbers start again. The delete
/// must see that it is another document. One order is a known limit: the store deletes by path,
/// so nothing can be seen between the last look at the row and its delete.
#[tokio::test(flavor = "multi_thread")]
async fn must_not_delete_the_document_of_a_package_published_anew() {
    let (delete, replace) = (Step::Delete("1.0.0"), Step::Replace("1.1.0"));
    let mut lost = Vec::new();
    for pass in 0..200 {
        let Some((f, ..)) = interrupted(&["1.0.0"], delete, replace, pass).await else {
            assert!(lost.len() <= 1, "lost in front of the calls {lost:?}");
            return;
        };
        if generations(&f, "demo").await.is_empty() {
            lost.push(pass);
        } else {
            assert_eq!(installable(&f, "demo").await, ["1.1.0"]);
        }
    }
    panic!("the delete never ends");
}

// ---------------------------------------------------------------------------------------------
// The document cannot be written
// ---------------------------------------------------------------------------------------------

/// A package of two versions whose manifests are larger than their tarballs.
async fn wordy_package(f: &Fixture) {
    for version in ["1.0.0", "1.1.0"] {
        let publish = Publish::new("demo", version)
            .tarball(vec![1; 16])
            .manifest(json!({"keywords": ["k".repeat(8192)]}));
        assert_eq!(f.publish(&f.admin, &publish).await, 201);
    }
}

async fn used(f: &Fixture) -> u64 {
    let id = repository(f).await.id;
    let used = BlobRepo::used_bytes_by_repository(f.server.store(), id).await;
    used.unwrap()
}

async fn blob_store_quota(f: &Fixture, quota: impl FnOnce(u64) -> Option<u64>) {
    let store = f.server.store();
    let id = repository(f).await.blob_store_id;
    let used = BlobRepo::used_bytes_by_store(store, id).await.unwrap();
    let mut definition = BlobStoreRepo::get(store, id).await.unwrap().unwrap();
    definition.quota_bytes = quota(used);
    let version = definition.version;
    BlobStoreRepo::update(store, &definition, version)
        .await
        .unwrap();
}

/// The tarball that went makes the room for the next document.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_repository_takes_the_document_when_the_tarball_was_larger() {
    let f = fixture().await;
    for version in ["1.0.0", "1.1.0"] {
        let publish = Publish::new("demo", version).tarball(vec![1; 64 * 1024]);
        assert_eq!(f.publish(&f.admin, &publish).await, 201);
    }
    let full = used(&f).await;
    update(&f, |repo| repo.quota_bytes = Some(full)).await;
    assert!(delete(&f, "demo", "1.0.0").await.unwrap());
    assert_eq!(installable(&f, "demo").await, ["1.1.0"]);
    f.server.shutdown().await;
}

/// Removing the last version writes nothing, so no quota is in the way.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_version_of_a_full_repository_takes_its_document_along() {
    let f = fixture().await;
    publish(&f, "demo", "1.0.0").await;
    update(&f, |repo| repo.quota_bytes = Some(1)).await;
    blob_store_quota(&f, |_| Some(1)).await;
    assert!(delete(&f, "demo", "1.0.0").await.unwrap());
    assert_eq!(installable(&f, "demo").await, Vec::<String>::new());
    f.server.shutdown().await;
}

/// `npm unpublish demo@1.0.0` the way the client sends it.
async fn npm_unpublish(f: &Fixture, version: &str) -> u16 {
    let mut document = f.packument("demo").await;
    document["versions"]
        .as_object_mut()
        .unwrap()
        .remove(version);
    let url = f.hosted("demo/-rev/2-a");
    let put = f.put(&url, Some(&f.admin), document.to_string()).await;
    put.status().as_u16()
}

/// A known limit: a document is written before the one it replaces goes, so a full quota refuses
/// it when the tarball freed less than the document takes. The content is gone, the delete
/// counts, and `npm unpublish` takes the version out once there is room.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_counts_when_the_document_cannot_be_written_and_npm_unpublish_repairs_it() {
    for blob_store in [false, true] {
        let f = fixture().await;
        wordy_package(&f).await;
        let full = used(&f).await;
        if blob_store {
            blob_store_quota(&f, Some).await;
        } else {
            update(&f, |repo| repo.quota_bytes = Some(full)).await;
        }
        let before = generations(&f, "demo").await;
        assert!(delete(&f, "demo", "1.0.0").await.unwrap());
        assert!(component(&f, "demo", "1.0.0").await.is_none());
        assert_eq!(generations(&f, "demo").await, before, "still the old one");
        assert_eq!(npm_unpublish(&f, "1.0.0").await, 507, "nor for npm");

        update(&f, |repo| repo.quota_bytes = None).await;
        blob_store_quota(&f, |_| None).await;
        assert_eq!(npm_unpublish(&f, "1.0.0").await, 200);
        assert_eq!(installable(&f, "demo").await, ["1.1.0"]);
        f.server.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_upload_is_still_refused_by_a_full_quota() {
    let f = fixture().await;
    publish(&f, "demo", "1.0.0").await;
    let full = used(&f).await;
    update(&f, |repo| repo.quota_bytes = Some(full)).await;
    let refused = f.publish(&f.admin, &Publish::new("demo", "1.1.0")).await;
    assert_eq!(refused, 507);
    assert_eq!(installable(&f, "demo").await, ["1.0.0"]);
    f.server.shutdown().await;
}
