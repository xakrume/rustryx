//! `If-Match` on the blob store routes.

use std::sync::Arc;

use async_trait::async_trait;
use http::StatusCode;
use rustryx_core::error::StoreError;
use rustryx_core::ids::BlobStoreId;
use rustryx_core::model::{BlobStoreDef, BlobStoreKind};
use rustryx_core::ports::BlobStoreRepo;
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::blob_store_def;
use serde_json::json;

use super::tests::{router_over, router_storing};
use crate::wiring::if_match::test_client::send;

const REQUIRED: (StatusCode, &str) = (StatusCode::PRECONDITION_REQUIRED, "precondition_required");
const FAILED: (StatusCode, &str) = (StatusCode::PRECONDITION_FAILED, "precondition_failed");

/// The router, the path of the default store and the tag its GET returned.
async fn node() -> (axum::Router, String, String) {
    let app = router_over(&MemStore::with_builtin_roles().with_default_blob_store());
    let stores = send(&app, "GET", "/api/v1/blob-stores", None, None).await;
    let name = stores.body["items"][0]["name"].as_str().expect("name");
    let uri = format!("/api/v1/blob-stores/{name}");
    let tag = send(&app, "GET", &uri, None, None).await.etag.expect("tag");
    (app, uri, tag)
}

#[tokio::test]
async fn a_change_of_a_blob_store_needs_the_tag_that_was_read() {
    let (app, uri, tag) = node().await;
    let patch = json!({ "quota_bytes": 4096 });

    let missing = send(&app, "PATCH", &uri, None, Some(&patch)).await;
    assert_eq!(missing.refusal(), REQUIRED);
    let bare = tag.trim_matches('"').to_owned();
    for wrong in ["\"1\"", "", "*", &bare, &format!("W/{tag}")] {
        let refused = send(&app, "PATCH", &uri, Some(wrong), Some(&patch)).await;
        assert_eq!(refused.refusal(), FAILED, "{wrong}");
    }
    let untouched = send(&app, "GET", &uri, None, None).await;
    assert_ne!(untouched.body["quota_bytes"], 4096);

    let changed = send(&app, "PATCH", &uri, Some(&tag), Some(&patch)).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["quota_bytes"], 4096);
}

/// The contract makes the header optional on DELETE and binding when it is there.
#[tokio::test]
async fn a_delete_of_a_blob_store_enforces_the_tag_only_when_it_is_sent() {
    let (app, uri, tag) = node().await;
    let bare = tag.trim_matches('"').to_owned();
    for wrong in ["\"1\"", "", "*", &bare, &format!("W/{tag}")] {
        let refused = send(&app, "DELETE", &uri, Some(wrong), None).await;
        assert_eq!(refused.refusal(), FAILED, "{wrong}");
    }
    let deleted = send(&app, "DELETE", &uri, Some(&tag), None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);

    let (app, uri, _) = node().await;
    let unguarded = send(&app, "DELETE", &uri, None, None).await;
    assert_eq!(unguarded.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn the_second_edit_with_one_tag_is_412_and_keeps_the_first() {
    let (app, uri, tag) = node().await;
    let (first, second) = (json!({ "quota_bytes": 1 }), json!({ "quota_bytes": 2 }));

    let won = send(&app, "PATCH", &uri, Some(&tag), Some(&first)).await;
    assert_eq!(won.status, StatusCode::OK, "{}", won.body);
    let moved = won.etag.expect("tag");
    assert_ne!(moved, tag, "an edit moves the tag");
    let lost = send(&app, "PATCH", &uri, Some(&tag), Some(&second)).await;
    assert_eq!(lost.refusal(), FAILED);

    let kept = send(&app, "GET", &uri, None, None).await;
    assert_eq!(kept.body["quota_bytes"], 1);
    assert_eq!(kept.etag.as_deref(), Some(moved.as_str()));
    let retried = send(&app, "PATCH", &uri, Some(&moved), Some(&second)).await;
    assert_eq!(retried.status, StatusCode::OK, "{}", retried.body);
}

#[tokio::test]
async fn a_delete_with_the_tag_of_an_older_state_is_412() {
    let (app, uri, tag) = node().await;
    let patch = json!({ "quota_bytes": 1 });
    let changed = send(&app, "PATCH", &uri, Some(&tag), Some(&patch)).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);

    let refused = send(&app, "DELETE", &uri, Some(&tag), None).await;
    assert_eq!(refused.refusal(), FAILED);
    let kept = send(&app, "GET", &uri, None, None).await;
    assert_eq!(kept.status, StatusCode::OK);
    let unguarded = send(&app, "DELETE", &uri, None, None).await;
    assert_eq!(unguarded.status, StatusCode::NO_CONTENT);
}

/// Two stores created in the same second, both never edited.
#[tokio::test]
async fn the_tag_of_one_store_does_not_fit_another() {
    let store = MemStore::with_builtin_roles();
    let first = blob_store_def();
    let mut second = first.clone();
    second.id = BlobStoreId::generate();
    second.name = "second".to_owned();
    for def in [&first, &second] {
        BlobStoreRepo::create(&store, def).await.expect("create");
    }
    let app = router_over(&store);
    let uri = format!("/api/v1/blob-stores/{}", first.name);
    let tag = send(&app, "GET", &uri, None, None).await.etag;
    let patch = json!({ "quota_bytes": 1 });
    let other = "/api/v1/blob-stores/second";
    let refused = send(&app, "PATCH", other, tag.as_deref(), Some(&patch)).await;
    assert_eq!(refused.refusal(), FAILED);
}

#[tokio::test]
async fn a_created_blob_store_answers_with_the_tag_its_read_returns() {
    let dir = tempfile::tempdir().expect("directory");
    let app = router_over(&MemStore::with_builtin_roles());
    let body = json!({ "name": "fresh", "kind": "local", "config": { "path": dir.path() } });
    let created = send(&app, "POST", "/api/v1/blob-stores", None, Some(&body)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert!(created.etag.is_some());
    let read = send(&app, "GET", "/api/v1/blob-stores/fresh", None, None).await;
    assert_eq!(read.etag, created.etag);
}

/// What happens to the row between the read and the write of a request.
#[derive(Clone, Copy)]
enum Meanwhile {
    Edited,
    Deleted,
    /// Nothing moves the version, but the write names another kind, which the store refuses.
    Reclassified,
}

/// A store in which [`Meanwhile`] happens right before an update. The update itself then runs
/// against the real store with the version the caller expects, so only a conditional write
/// refuses it.
struct Raced {
    store: MemStore,
    meanwhile: Meanwhile,
}

#[async_trait]
impl BlobStoreRepo for Raced {
    async fn create(&self, store: &BlobStoreDef) -> Result<(), StoreError> {
        BlobStoreRepo::create(&self.store, store).await
    }

    async fn get(&self, id: BlobStoreId) -> Result<Option<BlobStoreDef>, StoreError> {
        BlobStoreRepo::get(&self.store, id).await
    }

    async fn get_by_name(&self, name: &str) -> Result<Option<BlobStoreDef>, StoreError> {
        BlobStoreRepo::get_by_name(&self.store, name).await
    }

    async fn list(&self) -> Result<Vec<BlobStoreDef>, StoreError> {
        BlobStoreRepo::list(&self.store).await
    }

    async fn update(&self, store: &BlobStoreDef, expected: i64) -> Result<(), StoreError> {
        let mut mine = store.clone();
        match self.meanwhile {
            Meanwhile::Edited => {
                let mut theirs = BlobStoreRepo::get(&self.store, store.id)
                    .await?
                    .expect("the store exists");
                theirs.quota_bytes = Some(77);
                BlobStoreRepo::update(&self.store, &theirs, theirs.version).await?;
            }
            Meanwhile::Deleted => BlobStoreRepo::delete(&self.store, store.id).await?,
            Meanwhile::Reclassified => mine.kind = BlobStoreKind::S3,
        }
        BlobStoreRepo::update(&self.store, &mine, expected).await
    }

    async fn delete(&self, id: BlobStoreId) -> Result<(), StoreError> {
        BlobStoreRepo::delete(&self.store, id).await
    }
}

/// Edits the default store while `meanwhile` happens. Returns the refusal and the store.
async fn lose_the_race(meanwhile: Meanwhile) -> (StatusCode, String, MemStore) {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let raced = Raced {
        store: store.clone(),
        meanwhile,
    };
    let app = router_storing(&store, Arc::new(raced), Arc::new(store.audit_sink()));
    let uri = format!("/api/v1/blob-stores/{}", blob_store_def().name);
    let tag = send(&app, "GET", &uri, None, None).await.etag;
    let mine = json!({ "quota_bytes": 1 });
    let answer = send(&app, "PATCH", &uri, tag.as_deref(), Some(&mine)).await;
    let (status, code) = answer.refusal();
    (status, code.to_owned(), store)
}

#[tokio::test]
async fn an_edit_that_lost_the_race_after_the_check_is_412() {
    let (status, code, store) = lose_the_race(Meanwhile::Edited).await;
    assert_eq!((status, code.as_str()), FAILED);
    let kept = BlobStoreRepo::get(&store, blob_store_def().id)
        .await
        .expect("read")
        .expect("store");
    assert_eq!(kept.quota_bytes, Some(77), "their edit is kept");
}

#[tokio::test]
async fn an_edit_of_a_store_deleted_after_the_check_is_404() {
    let (status, code, _) = lose_the_race(Meanwhile::Deleted).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::NOT_FOUND, "not_found")
    );
}

/// The port has one `Conflict` for every refusal; only a moved version is 412.
#[tokio::test]
async fn a_conflict_without_a_moved_version_is_still_409() {
    let (status, code, _) = lose_the_race(Meanwhile::Reclassified).await;
    assert_eq!((status, code.as_str()), (StatusCode::CONFLICT, "conflict"));
}
