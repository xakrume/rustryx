//! `UploadSpec::replaces`: the room of a file at another path that the format deletes after the
//! upload, in the checks before the body and in the options of the publish.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::large_futures,
    reason = "tests: a panic is the failure signal"
)]

mod support;

use std::sync::Arc;

use axum_core::body::Body;
use http::Method;
use rustryx_core::ids::AssetId;
use rustryx_core::model::Repository;
use rustryx_core::ports::{AssetRepo, BlobStoreRepo, RepositoryRepo};
use rustryx_format_core::{FormatError, Limits, NormalizedPath, UploadSpec};
use rustryx_testkit::fixtures::BLOB_STORE_ID;
use support::doubles::AssetSpy;
use support::{World, principal};

/// Uploads `size` bytes, with a declared length or without one.
async fn upload(
    world: &World,
    repo: &Arc<Repository>,
    path: &str,
    size: usize,
    replaces: Option<AssetId>,
    declared: bool,
) -> Result<AssetId, FormatError> {
    upload_as(world, repo, path, size, (replaces, false), declared).await
}

/// The same with `UploadSpec::replaces` and `UploadSpec::after_removal`.
async fn upload_as(
    world: &World,
    repo: &Arc<Repository>,
    path: &str,
    size: usize,
    (replaces, after_removal): (Option<AssetId>, bool),
    declared: bool,
) -> Result<AssetId, FormatError> {
    // The repository as it is now: a limit may have changed since the last upload.
    let repo = RepositoryRepo::get_by_name(&world.store, &repo.name).await;
    let head = world.head(Method::PUT, path, &principal("alice"));
    let cx = world
        .engine
        .context(Arc::new(repo.unwrap().unwrap()), &head);
    let mut spec = UploadSpec::new(NormalizedPath::parse(path).unwrap());
    spec.content_length = declared.then_some(size as u64);
    spec.replaces = replaces;
    spec.after_removal = after_removal;
    let outcome = cx.hosted().upload(spec, Body::from(vec![7; size])).await?;
    Ok(outcome.asset.id)
}

async fn stored(world: &World, repo: &Arc<Repository>, path: &str, size: usize) -> AssetId {
    let id = upload(world, repo, path, size, None, true).await;
    id.unwrap()
}

async fn limit_repository(world: &World, repo: &Arc<Repository>, bytes: u64) {
    let mut changed = (**repo).clone();
    changed.quota_bytes = Some(bytes);
    RepositoryRepo::update(&world.store, &changed)
        .await
        .unwrap();
}

async fn limit_store(world: &World, bytes: u64) {
    let found = BlobStoreRepo::get(&world.store, BLOB_STORE_ID).await;
    let mut definition = found.unwrap().unwrap();
    definition.quota_bytes = Some(bytes);
    let version = definition.version;
    BlobStoreRepo::update(&world.store, &definition, version)
        .await
        .unwrap();
}

/// Uploads to a new path both ways and expects the same answer.
async fn fits(world: &World, repo: &Arc<Repository>, size: usize, id: Option<AssetId>) -> bool {
    fits_as(world, repo, size, (id, false)).await
}

/// [`fits`] for an upload that finishes a removal.
async fn fits_removal(world: &World, repo: &Arc<Repository>, size: usize, id: AssetId) -> bool {
    fits_as(world, repo, size, (Some(id), true)).await
}

async fn fits_as(
    world: &World,
    repo: &Arc<Repository>,
    size: usize,
    replaces: (Option<AssetId>, bool),
) -> bool {
    let mut answers = Vec::new();
    for declared in [true, false] {
        match upload_as(world, repo, "probe", size, replaces, declared).await {
            Ok(_) => {
                let assets: &dyn AssetRepo = &world.store;
                assets.delete_by_path(repo.id, "probe").await.unwrap();
                answers.push(true);
            }
            Err(FormatError::QuotaExceeded) => answers.push(false),
            Err(other) => panic!("{other:?}"),
        }
    }
    assert_eq!(answers[0], answers[1], "declared and not, {size} bytes");
    answers[0]
}

#[tokio::test]
async fn a_full_repository_takes_what_the_replaced_file_gives_back() {
    let world = World::new();
    let repo = world.hosted("files").await;
    stored(&world, &repo, "keep", 60).await;
    let old = stored(&world, &repo, "old", 40).await;
    limit_repository(&world, &repo, 100).await;
    assert!(!fits(&world, &repo, 1, None).await, "it is full");
    assert!(fits(&world, &repo, 40, Some(old)).await);
    assert!(!fits(&world, &repo, 41, Some(old)).await);
    // Below what is there: no larger than the replaced file is still no growth.
    limit_repository(&world, &repo, 10).await;
    assert!(fits(&world, &repo, 40, Some(old)).await);
    assert!(!fits(&world, &repo, 41, Some(old)).await);
}

#[tokio::test]
async fn must_not_give_room_for_a_file_that_is_not_in_the_repository() {
    let world = World::new();
    let repo = world.hosted("files").await;
    let other = world.hosted("other").await;
    let foreign = stored(&world, &other, "old", 40).await;
    let gone = stored(&world, &repo, "gone", 40).await;
    let assets: &dyn AssetRepo = &world.store;
    assets.delete_by_path(repo.id, "gone").await.unwrap();
    stored(&world, &repo, "keep", 60).await;
    limit_repository(&world, &repo, 60).await;
    for id in [foreign, gone, AssetId::generate()] {
        assert!(!fits(&world, &repo, 1, Some(id)).await);
    }
}

/// The file at the path of the upload is credited already. Naming it must not do so again.
#[tokio::test]
async fn must_not_count_the_overwritten_file_twice() {
    let world = World::new();
    let repo = world.hosted("files").await;
    stored(&world, &repo, "keep", 60).await;
    let old = stored(&world, &repo, "old", 40).await;
    limit_repository(&world, &repo, 100).await;
    for declared in [true, false] {
        let refused = upload(&world, &repo, "old", 41, Some(old), declared).await;
        assert!(matches!(refused, Err(FormatError::QuotaExceeded)));
    }
    let same = upload(&world, &repo, "old", 40, Some(old), true).await;
    assert_eq!(same.unwrap(), old);
}

/// Replaced content stays in the store until garbage collection, so a file of the same size would
/// fill it further each time. A smaller one passes when it finishes a removal, and not otherwise.
#[tokio::test]
async fn a_full_blob_store_takes_a_smaller_file_after_a_removal_only() {
    let world = World::new();
    let repo = world.hosted("files").await;
    let old = stored(&world, &repo, "old", 40).await;
    for limit in [40, 10] {
        limit_store(&world, limit).await;
        assert!(!fits(&world, &repo, 1, None).await);
        assert!(!fits(&world, &repo, 39, Some(old)).await);
        assert!(!fits_removal(&world, &repo, 40, old).await);
        assert!(fits_removal(&world, &repo, 39, old).await);
    }
}

/// The transaction does not look at the blob store, so this check is the only one there is.
#[tokio::test]
async fn must_not_open_a_full_blob_store_with_any_other_file() {
    let world = World::new();
    let repo = world.hosted("files").await;
    let other = world.hosted("other").await;
    let foreign = stored(&world, &other, "old", 40).await;
    let same = stored(&world, &repo, "same", 40).await;
    limit_store(&world, 80).await;
    assert!(!fits_removal(&world, &repo, 1, foreign).await);
    assert!(!fits_removal(&world, &repo, 1, AssetId::generate()).await);
    // An overwrite is refused as it is without the name.
    for replaces in [None, Some(same)] {
        let refused = upload_as(&world, &repo, "same", 39, (replaces, true), true).await;
        assert!(matches!(refused, Err(FormatError::QuotaExceeded)));
    }
}

#[tokio::test]
async fn the_blob_size_cap_is_not_lifted() {
    let limits = Limits {
        max_blob_bytes: 50,
        ..Limits::default()
    };
    let world = World::with(limits);
    let repo = world.hosted("files").await;
    let old = stored(&world, &repo, "old", 50).await;
    for declared in [true, false] {
        let refused = upload(&world, &repo, "new", 51, Some(old), declared).await;
        let error = refused.unwrap_err();
        assert!(
            matches!(error, FormatError::PayloadTooLarge { limit: 50 }),
            "{error:?}"
        );
    }
}

#[tokio::test]
async fn the_publish_gets_the_id_and_a_delete_does_not() {
    let spy = AssetSpy::new();
    let world = World::with_ports(|ports| spy.install(ports));
    let repo = world.hosted("files").await;
    let old = stored(&world, &repo, "old", 4).await;
    upload(&world, &repo, "new", 4, Some(old), true)
        .await
        .unwrap();
    let head = world.head(Method::DELETE, "old", &principal("alice"));
    let cx = world.engine.context(repo, &head);
    let path = NormalizedPath::parse("old").unwrap();
    cx.hosted().delete(&path).await.unwrap();
    let published = spy.publish_options.lock().unwrap().clone();
    let named: Vec<_> = published.iter().map(|options| options.replaces).collect();
    assert_eq!(named, [None, Some(old)]);
    assert_eq!(spy.delete_options.lock().unwrap()[0].replaces, None);
}
