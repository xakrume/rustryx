//! The usage in the blob store views: blobs, used and available bytes.

use std::path::Path;
use std::sync::Arc;

use http::StatusCode;
use rustryx_blob::{DiskProbe, DiskUsage};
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

/// A disk of a fixed size, so that no test depends on how full the disk of the machine is.
struct FixedDisk(DiskUsage);

impl DiskProbe for FixedDisk {
    fn usage(&self, _path: &Path) -> std::io::Result<DiskUsage> {
        Ok(self.0)
    }
}

/// The blob store routes over one store that holds two blobs of 120 bytes together.
async fn module_with(kind: BlobStoreKind, config: Value, quota: Option<u64>) -> RepositoriesModule {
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
    RepositoriesModule::new(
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
    .with_blobs(Arc::new(store))
}

async fn app_with(kind: BlobStoreKind, config: Value, quota: Option<u64>) -> axum::Router {
    router_with(Arc::new(module_with(kind, config, quota).await))
}

/// A local store on a disk of `total` bytes with `free` of them free.
async fn app_on_disk((total, free): (u64, u64), config: Value, quota: Option<u64>) -> axum::Router {
    let disk = FixedDisk(DiskUsage {
        total_bytes: total,
        free_bytes: free,
    });
    let module = module_with(BlobStoreKind::Local, config, quota)
        .await
        .with_disk_probe(Arc::new(disk));
    router_with(Arc::new(module))
}

fn local() -> Value {
    json!({ "path": std::env::temp_dir() })
}

fn local_with_floor(percent: u8) -> Value {
    json!({ "path": std::env::temp_dir(), "min_free_percent": percent })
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
async fn a_local_store_without_a_quota_reads_the_real_disk() {
    let body = usage(&app_with(BlobStoreKind::Local, local(), None).await).await;
    assert!(body["available_bytes"].is_u64(), "{body}");
    assert!(body["total_bytes"].is_u64(), "{body}");
}

#[tokio::test]
async fn available_space_leaves_out_the_reserve_of_a_local_disk() {
    for (disk, config, available) in [
        // Without the setting the default of 10 percent applies, as it does for writes.
        ((1000, 300), local(), 200),
        ((1000, 101), local(), 1),
        ((1000, 100), local(), 0),
        ((1000, 80), local(), 0),
        // 10 percent of 1001 is 100.1, and the reserve is rounded up.
        ((1001, 300), local(), 199),
        ((1000, 300), local_with_floor(25), 50),
        ((1000, 80), local_with_floor(0), 80),
    ] {
        let body = usage(&app_on_disk(disk, config.clone(), None).await).await;
        assert_eq!(body["available_bytes"], available, "{disk:?} {config}");
        assert_eq!(body["total_bytes"], disk.0, "the size of the disk is raw");
    }
}

#[tokio::test]
async fn the_reserve_and_the_quota_limit_available_space_together() {
    let quota_first = app_on_disk((1000, 300), local(), Some(170)).await;
    assert_eq!(usage(&quota_first).await["available_bytes"], 50);
    let disk_first = app_on_disk((1000, 300), local(), Some(370)).await;
    assert_eq!(usage(&disk_first).await["available_bytes"], 200);
    let full_disk = app_on_disk((1000, 80), local(), Some(170)).await;
    assert_eq!(usage(&full_disk).await["available_bytes"], 0);
}

#[tokio::test]
async fn a_local_store_that_cannot_be_opened_has_nothing_available() {
    let body = usage(&app_on_disk((1000, 990), local_with_floor(95), None).await).await;
    assert_eq!(body["available_bytes"], 0);
    assert_eq!(body["total_bytes"], 1000);
}

#[tokio::test]
async fn available_space_stops_at_the_quota_in_the_usage_the_view_and_the_list() {
    let app = app_on_disk((1000, 300), local(), Some(121)).await;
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
