//! The usage in the blob store views: blobs, used and available bytes.

use std::sync::Arc;

use http::StatusCode;
use rustryx_core::ids::BlobStoreId;
use rustryx_core::model::{BlobStoreDef, BlobStoreKind};
use rustryx_core::ports::{BlobRepo, BlobStoreRepo, SystemClock};
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::blob_record;
use serde_json::{Value, json};
use time::OffsetDateTime;

use super::tests::{Gate, router_with};
use super::{RepoHttp, RepositoriesModule};
use crate::wiring::if_match::test_client::send;

/// The blob store routes over one store that holds two blobs of 120 bytes together.
async fn app_with(kind: BlobStoreKind, config: Value, quota: Option<u64>) -> axum::Router {
    let store = MemStore::with_builtin_roles();
    let mut definition = BlobStoreDef::new(
        BlobStoreId::generate(),
        "measured",
        kind,
        config,
        OffsetDateTime::UNIX_EPOCH,
    );
    definition.quota_bytes = quota;
    BlobStoreRepo::create(&store, &definition)
        .await
        .expect("store");
    for (key, size) in [("a", 100_usize), ("b", 20)] {
        let mut blob = blob_record(key, &vec![0; size]);
        blob.blob_store_id = definition.id;
        BlobRepo::insert(&store, &blob).await.expect("blob");
    }
    let module = RepositoriesModule::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        Arc::new(Gate),
        Arc::new(store.audit_sink()),
        Arc::new(SystemClock),
        RepoHttp {
            base_url: None,
            require_https: false,
            anonymous_enabled: false,
            upstream: UpstreamUrlPolicy::any_public(),
        },
    )
    .with_blobs(Arc::new(store));
    router_with(Arc::new(module))
}

fn local() -> Value {
    json!({ "path": std::env::temp_dir() })
}

fn s3() -> Value {
    json!({ "bucket": "artifacts" })
}

async fn usage(app: &axum::Router) -> Value {
    let answer = send(app, "GET", "/api/v1/blob-stores/measured/usage", None, None).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["blob_count"], 2);
    assert_eq!(answer.body["used_bytes"], 120);
    answer.body
}

#[tokio::test]
async fn a_local_store_without_a_quota_shows_the_free_space_of_its_disk() {
    let body = usage(&app_with(BlobStoreKind::Local, local(), None).await).await;
    assert!(body["available_bytes"].is_u64(), "{body}");
    assert!(body["total_bytes"].is_u64(), "{body}");
}

#[tokio::test]
async fn available_space_stops_at_the_quota_in_the_usage_the_view_and_the_list() {
    let app = app_with(BlobStoreKind::Local, local(), Some(121)).await;
    assert_eq!(usage(&app).await["available_bytes"], 1);
    let view = send(&app, "GET", "/api/v1/blob-stores/measured", None, None).await;
    assert_eq!(view.body["usage"]["available_bytes"], 1, "{}", view.body);
    assert_eq!(view.body["usage"]["blob_count"], 2);
    let list = send(&app, "GET", "/api/v1/blob-stores", None, None).await;
    assert_eq!(
        list.body["items"][0]["usage"]["available_bytes"], 1,
        "{}",
        list.body
    );
}

#[tokio::test]
async fn an_s3_store_shows_the_room_in_its_quota_and_null_without_one() {
    let limited = usage(&app_with(BlobStoreKind::S3, s3(), Some(1000)).await).await;
    assert_eq!(limited["available_bytes"], 880);
    assert!(limited["total_bytes"].is_null());
    let open = usage(&app_with(BlobStoreKind::S3, s3(), None).await).await;
    assert!(open["available_bytes"].is_null());
}

#[tokio::test]
async fn a_store_over_its_quota_has_zero_available_bytes() {
    let over = usage(&app_with(BlobStoreKind::S3, s3(), Some(50)).await).await;
    assert_eq!(over["available_bytes"], 0);
}
