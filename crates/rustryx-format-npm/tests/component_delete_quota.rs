//! Package documents and full quotas. The next document is written before the one it replaces is
//! deleted, so the quota has to know that the room of the old one is about to be free.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::large_futures,
    reason = "tests: a panic is the failure signal and scenarios read best as straight-line code"
)]

mod support;

use std::sync::Arc;

use rustryx_core::audit::ActorRef;
use rustryx_core::ids::{ImmutabilityRuleId, LifecycleHoldId, ProjectId};
use rustryx_core::lifecycle::{
    HoldKind, HoldTarget, ImmutabilityRule, ItemKind, LifecycleHold, NameSelector, PolicyScope,
};
use rustryx_core::ports::{
    AssetRepo, BlobRepo, BlobStoreRepo, ImmutabilityRepo, LifecycleHoldRepo, ProjectRepo, QuotaRepo,
};
use rustryx_core::project::{Project, ProjectName};
use rustryx_core::quota::QuotaScope;
use rustryx_testserver::TestServer;
use serde_json::{Value, json};
use support::interrupt::Interrupt;
use support::package::{component, delete, generations, installable, publish, repository, update};
use support::{Fixture, Publish, fixture, fixture_with, handler};
use time::OffsetDateTime;

/// What is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quota {
    Repository,
    Project,
    BlobStore,
}

const QUOTAS: [Quota; 3] = [Quota::Repository, Quota::Project, Quota::BlobStore];

/// A server whose hosted repository belongs to a project.
async fn fixture_in_project() -> (Fixture, ProjectId) {
    let f = fixture().await;
    let project = put_in_project(&f).await;
    (f, project)
}

async fn put_in_project(f: &Fixture) -> ProjectId {
    let id = ProjectId::generate();
    let name = ProjectName::parse("web").unwrap();
    let project = Project::new(id, name, OffsetDateTime::now_utc());
    let store = f.server.store();
    ProjectRepo::create(store, &project, None).await.unwrap();
    ProjectRepo::attach_repository(store, id, repository(f).await.id)
        .await
        .unwrap();
    id
}

async fn used(f: &Fixture) -> u64 {
    let id = repository(f).await.id;
    let used = BlobRepo::used_bytes_by_repository(f.server.store(), id).await;
    used.unwrap()
}

async fn used_store(f: &Fixture) -> u64 {
    let id = repository(f).await.blob_store_id;
    let used = BlobRepo::used_bytes_by_store(f.server.store(), id).await;
    used.unwrap()
}

/// Bytes that count against `quota`. The repository is the only one of its project.
async fn usage(f: &Fixture, quota: Quota) -> u64 {
    match quota {
        Quota::Repository | Quota::Project => used(f).await,
        Quota::BlobStore => used_store(f).await,
    }
}

async fn set_limit(f: &Fixture, project: ProjectId, quota: Quota, limit: Option<u64>) {
    let store = f.server.store();
    match quota {
        Quota::Repository => update(f, |repo| repo.quota_bytes = limit).await,
        Quota::Project => {
            let (scope, actor) = (QuotaScope::Project(project), ActorRef::system("test"));
            QuotaRepo::set_limit(store, scope, limit, 80, None, &actor)
                .await
                .unwrap();
        }
        Quota::BlobStore => {
            let id = repository(f).await.blob_store_id;
            let mut definition = BlobStoreRepo::get(store, id).await.unwrap().unwrap();
            definition.quota_bytes = limit;
            let version = definition.version;
            BlobStoreRepo::update(store, &definition, version)
                .await
                .unwrap();
        }
    }
}

/// By how much two documents that say the same can differ: the fraction of a second in
/// `time.modified` is written without its trailing zeros.
const STAMP: u64 = 4;

/// Leaves no room in `quota` and returns the limit.
async fn fill(f: &Fixture, project: ProjectId, quota: Quota) -> u64 {
    let full = usage(f, quota).await;
    set_limit(f, project, quota, Some(full)).await;
    full
}

/// A package of two versions whose manifests are larger than their tarballs.
async fn wordy_package(f: &Fixture) {
    wordy_version(f, 1, "1.0.0").await;
    wordy_version(f, 2, "1.1.0").await;
}

async fn wordy_version(f: &Fixture, seed: u8, version: &str) {
    let publish = Publish::new("demo", version)
        .tarball(vec![seed; 16])
        .manifest(json!({"keywords": ["k".repeat(8192)]}));
    assert_eq!(f.publish(&f.admin, &publish).await, 201);
}

/// The size of the current document of `demo`.
async fn document_size(f: &Fixture) -> u64 {
    let id = repository(f).await.id;
    let (path, _) = generations(f, "demo").await.pop().expect("a document");
    let asset = AssetRepo::get_by_path(f.server.store(), id, &path).await;
    asset.unwrap().unwrap().size_bytes
}

async fn tag(f: &Fixture, tag: &str, version: &str) -> u16 {
    let url = f.hosted(&format!("-/package/demo/dist-tags/{tag}"));
    let body = Value::from(version).to_string();
    f.put(&url, Some(&f.admin), body).await.status().as_u16()
}

/// `npm deprecate demo@1.0.0 <message>` the way the client sends it.
async fn deprecate(f: &Fixture, message: &str) -> u16 {
    let mut document = f.packument("demo").await;
    document["versions"]["1.0.0"]["deprecated"] = Value::from(message);
    let url = f.hosted("demo");
    let put = f.put(&url, Some(&f.admin), document.to_string()).await;
    put.status().as_u16()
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

/// Nothing may delete a stored document of `demo` while the rule is there.
async fn freeze_documents(f: &Fixture) -> ImmutabilityRuleId {
    let rule = ImmutabilityRule::new(
        ImmutabilityRuleId::generate(),
        PolicyScope::Repository(repository(f).await.id),
        "documents",
        ItemKind::Path,
        NameSelector::matching(vec!["demo/-/doc/*".to_owned()]).unwrap(),
        OffsetDateTime::now_utc(),
    );
    let store = f.server.store();
    ImmutabilityRepo::create(store, &rule).await.unwrap();
    rule.id
}

async fn thaw(f: &Fixture, rule: ImmutabilityRuleId) {
    let gone = ImmutabilityRepo::delete(f.server.store(), rule).await;
    gone.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_quota_does_not_keep_a_deleted_version_in_the_document() {
    for quota in QUOTAS {
        // At the limit, and with a limit that was set below what is there already.
        for below in [false, true] {
            let (f, project) = fixture_in_project().await;
            wordy_package(&f).await;
            let full = fill(&f, project, quota).await;
            if below {
                set_limit(&f, project, quota, Some(full / 4)).await;
            }
            assert!(delete(&f, "demo", "1.1.0").await.unwrap());
            assert_eq!(installable(&f, "demo").await, ["1.0.0"], "{quota:?}");
            let document = f.packument("demo").await;
            assert_eq!(document["dist-tags"], json!({"latest": "1.0.0"}));
            assert_eq!(generations(&f, "demo").await.len(), 1, "{quota:?}");
            f.server.shutdown().await;
        }
    }
}

/// The same for the client, which removes the version in one request.
#[tokio::test(flavor = "multi_thread")]
async fn npm_unpublish_works_with_a_full_quota() {
    for quota in QUOTAS {
        let (f, project) = fixture_in_project().await;
        wordy_package(&f).await;
        fill(&f, project, quota).await;
        assert_eq!(npm_unpublish(&f, "1.0.0").await, 200, "{quota:?}");
        assert_eq!(installable(&f, "demo").await, ["1.1.0"], "{quota:?}");
        f.server.shutdown().await;
    }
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
    let (f, project) = fixture_in_project().await;
    publish(&f, "demo", "1.0.0").await;
    for quota in QUOTAS {
        set_limit(&f, project, quota, Some(1)).await;
    }
    assert!(delete(&f, "demo", "1.0.0").await.unwrap());
    assert_eq!(installable(&f, "demo").await, Vec::<String>::new());
    f.server.shutdown().await;
}

/// A known limit: while something keeps an old document from being deleted, the next one gets no
/// credit for the current one, and a full quota refuses it. The content is gone, the delete
/// counts, and `npm unpublish` takes the version out once there is room.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_counts_when_the_document_cannot_be_written_and_npm_unpublish_repairs_it() {
    for quota in QUOTAS {
        let (f, project) = fixture_in_project().await;
        wordy_package(&f).await;
        let rule = freeze_documents(&f).await;
        assert_eq!(tag(&f, "beta", "1.1.0").await, 200);
        assert_eq!(generations(&f, "demo").await.len(), 2, "the old one stays");
        fill(&f, project, quota).await;

        let before = generations(&f, "demo").await;
        assert!(delete(&f, "demo", "1.0.0").await.unwrap());
        assert!(component(&f, "demo", "1.0.0").await.is_none());
        assert_eq!(generations(&f, "demo").await, before, "still the old one");
        assert_eq!(npm_unpublish(&f, "1.0.0").await, 507, "nor for npm");

        // Room is enough, the old document may stay where it is.
        set_limit(&f, project, quota, None).await;
        assert_eq!(npm_unpublish(&f, "1.0.0").await, 200);
        assert_eq!(installable(&f, "demo").await, ["1.1.0"]);
        thaw(&f, rule).await;
        f.server.shutdown().await;
    }
}

/// The other way out of the known limit: the old document may go again.
#[tokio::test(flavor = "multi_thread")]
async fn npm_unpublish_repairs_a_full_repository_once_old_documents_can_go() {
    for quota in QUOTAS {
        let (f, project) = fixture_in_project().await;
        wordy_package(&f).await;
        let rule = freeze_documents(&f).await;
        assert_eq!(tag(&f, "beta", "1.1.0").await, 200);
        fill(&f, project, quota).await;
        assert!(delete(&f, "demo", "1.0.0").await.unwrap());
        assert_eq!(npm_unpublish(&f, "1.0.0").await, 507, "{quota:?}");
        thaw(&f, rule).await;
        assert_eq!(npm_unpublish(&f, "1.0.0").await, 200, "{quota:?}");
        assert_eq!(installable(&f, "demo").await, ["1.1.0"]);
        assert_eq!(generations(&f, "demo").await.len(), 1);
        f.server.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_grow_the_document_of_a_full_quota() {
    for quota in QUOTAS {
        let (f, project) = fixture_in_project().await;
        wordy_package(&f).await;
        let full = fill(&f, project, quota).await;
        let before = generations(&f, "demo").await;
        assert_eq!(tag(&f, "beta", "1.0.0").await, 507, "{quota:?}");
        assert_eq!(generations(&f, "demo").await, before);
        assert_eq!(usage(&f, quota).await, full);
        // It is the size that is refused: with the room of the tag alone it fits, except in the
        // blob store, where the old document counts until garbage collection.
        let more = if quota == Quota::BlobStore {
            document_size(&f).await + 64
        } else {
            64
        };
        set_limit(&f, project, quota, Some(full + more)).await;
        assert_eq!(tag(&f, "beta", "1.0.0").await, 200, "{quota:?}");
        assert!(usage(&f, quota).await <= full + more);
        f.server.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_publish_into_a_full_quota() {
    for quota in QUOTAS {
        let (f, project) = fixture_in_project().await;
        publish(&f, "demo", "1.0.0").await;
        let full = fill(&f, project, quota).await;
        let next = Publish::new("demo", "1.1.0").tarball(vec![9; 16]);
        assert_eq!(f.publish(&f.admin, &next).await, 507, "{quota:?}");
        // The tarball fits, the document that lists it does not: neither stays.
        set_limit(&f, project, quota, Some(full + 16)).await;
        assert_eq!(f.publish(&f.admin, &next).await, 507, "{quota:?}");
        assert_eq!(installable(&f, "demo").await, ["1.0.0"], "{quota:?}");
        f.server.shutdown().await;
    }
}

/// A document that gets smaller gives a blob store nothing back until garbage collection. A client
/// that shortens a deprecation message again and again must not fill the disk that way.
#[tokio::test(flavor = "multi_thread")]
async fn must_not_fill_a_blob_store_with_documents_that_shrink() {
    let (f, project) = fixture_in_project().await;
    wordy_package(&f).await;
    assert_eq!(deprecate(&f, &"m".repeat(4096)).await, 200);
    let full = fill(&f, project, Quota::BlobStore).await;
    for length in [4000, 2000, 1] {
        assert_eq!(deprecate(&f, &"m".repeat(length)).await, 507, "{length}");
    }
    assert_eq!(usage(&f, Quota::BlobStore).await, full);
    // The versions can go all the same.
    assert!(delete(&f, "demo", "1.1.0").await.unwrap());
    assert_eq!(installable(&f, "demo").await, ["1.0.0"]);
    f.server.shutdown().await;
}

/// Changes that keep the size work in a full repository again and again, because each document
/// goes before the next one comes.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_repository_takes_any_number_of_documents_of_one_size() {
    for quota in [Quota::Repository, Quota::Project] {
        let (f, project) = fixture_in_project().await;
        wordy_package(&f).await;
        assert_eq!(tag(&f, "beta", "1.0.0").await, 200);
        let limit = fill(&f, project, quota).await + STAMP;
        set_limit(&f, project, quota, Some(limit)).await;
        for version in ["1.1.0", "1.0.0", "1.1.0", "1.0.0"] {
            assert_eq!(tag(&f, "beta", version).await, 200, "{quota:?}");
            assert!(usage(&f, quota).await <= limit, "{quota:?}");
        }
        f.server.shutdown().await;
    }
}

/// Two other versions are deleted in front of every store call of the delete, so the document the
/// delete read is replaced or gone by the time it writes. The quota must not turn that lost race
/// into a refusal, which would leave the version in the document.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_quota_does_not_turn_a_lost_race_into_a_refusal() {
    for quota in QUOTAS {
        for others in [&["1.1.0"][..], &["1.1.0", "1.2.0"]] {
            for pass in 0..200 {
                if !deletes_at_once(quota, others, pass).await {
                    assert!(pass > 2, "{pass} calls only");
                    break;
                }
            }
        }
    }
}

/// Deletes 1.0.0 with the deletes of `others` in front of its store call number `pass`. False
/// when it makes fewer calls.
async fn deletes_at_once(quota: Quota, others: &'static [&'static str], pass: usize) -> bool {
    let interrupt = Arc::new(Interrupt::default());
    let hook = Arc::clone(&interrupt);
    let builder = TestServer::builder()
        .register(handler())
        .customize_ports(move |ports| hook.install(ports));
    let f = Arc::new(fixture_with(builder).await);
    let project = put_in_project(&f).await;
    for (seed, version) in [(1, "1.0.0"), (2, "1.1.0"), (3, "1.2.0"), (4, "1.3.0")] {
        wordy_version(&f, seed, version).await;
    }
    fill(&f, project, quota).await;
    let other = Arc::clone(&f);
    let action = async move {
        for version in others {
            assert!(delete(&other, "demo", version).await.unwrap());
        }
    };
    interrupt.arm(pass, Box::pin(action));
    assert!(delete(&f, "demo", "1.0.0").await.unwrap());
    if !interrupt.fired() {
        return false;
    }
    let left = installable(&f, "demo").await;
    for version in others {
        assert!(!left.iter().any(|v| v == version), "{quota:?} {pass}");
    }
    assert_eq!(left.len(), 3 - others.len(), "{quota:?} {pass}: {left:?}");
    true
}

/// What the credit is worth when the old document stays: one document per package, not one per
/// change, also when no change grows it.
#[tokio::test(flavor = "multi_thread")]
async fn must_not_pass_the_limit_by_more_than_one_document_while_old_ones_cannot_go() {
    for quota in QUOTAS {
        for hold in [false, true] {
            let (f, project) = fixture_in_project().await;
            wordy_package(&f).await;
            assert_eq!(tag(&f, "beta", "1.0.0").await, 200);
            let limit = fill(&f, project, quota).await + STAMP;
            set_limit(&f, project, quota, Some(limit)).await;
            if hold {
                let hold = LifecycleHold::new(
                    LifecycleHoldId::generate(),
                    HoldKind::Legal,
                    HoldTarget::Repository(repository(&f).await.id),
                    "litigation",
                    OffsetDateTime::now_utc(),
                );
                let store = f.server.store();
                LifecycleHoldRepo::create(store, &hold).await.unwrap();
            } else {
                freeze_documents(&f).await;
            }
            for version in ["1.1.0", "1.0.0", "1.1.0", "1.0.0", "1.1.0", "1.0.0"] {
                let status = tag(&f, "beta", version).await;
                assert!([200, 507].contains(&status), "{status}");
            }
            let (now, document) = (usage(&f, quota).await, document_size(&f).await);
            assert!(now <= limit + document, "{quota:?}: {now} of {limit}");
            // A full blob store takes no change of a client at all.
            let stored = generations(&f, "demo").await.len();
            let expected = if quota == Quota::BlobStore { 1 } else { 2 };
            assert_eq!(stored, expected, "{quota:?}, hold {hold}");
            f.server.shutdown().await;
        }
    }
}
