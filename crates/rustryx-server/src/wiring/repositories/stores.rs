//! The handlers of `/api/v1/blob-stores`.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::header::ETAG;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use http::HeaderMap;
use rustryx_api::{
    AdminGrant, ApiError, ApiJson, ApiPath, ApiQuery, Authorized, Requires, RouteSet,
};
use rustryx_blob::{DiskUsage, LocalConfig};
use rustryx_core::error::StoreError;
use rustryx_core::ids::BlobStoreId;
use rustryx_core::model::{BlobStoreDef, BlobStoreKind, Repository};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::view::RedactedAuth;
use super::{ListQuery, Page, RepoApi};
use crate::wiring::if_match;
use crate::wiring::store_health::StoreReport;

/// Adds the blob store routes to `routes`.
pub(super) fn mount(routes: RouteSet, state: RepoApi) -> RouteSet {
    routes
        .route(
            "/api/v1/blob-stores",
            Requires::Admin,
            get(list).with_state(state.clone()),
        )
        .route(
            "/api/v1/blob-stores/{name}",
            Requires::Admin,
            get(get_one).with_state(state.clone()),
        )
        .route(
            "/api/v1/blob-stores/{name}/usage",
            Requires::Admin,
            get(usage).with_state(state.clone()),
        )
        .route(
            "/api/v1/blob-stores",
            Requires::Admin,
            post(create).with_state(state.clone()),
        )
        .route(
            "/api/v1/blob-stores/{name}",
            Requires::Admin,
            patch(update).delete(delete).with_state(state.clone()),
        )
        .route(
            "/api/v1/blob-stores/{name}/actions/test-connection",
            Requires::Admin,
            post(test_connection).with_state(state),
        )
}

#[derive(Serialize)]
struct StoreView {
    id: BlobStoreId,
    name: String,
    kind: BlobStoreKind,
    config: serde_json::Value,
    quota_bytes: Option<u64>,
    #[serde(with = "rustryx_core::rfc3339")]
    created_at: OffsetDateTime,
    usage: Option<StoreUsage>,
    health: StoreReport,
    repository_count: u64,
    credentials: Option<RedactedAuth>,
}

#[derive(Serialize)]
struct StoreUsage {
    used_bytes: u64,
    blob_count: u64,
    available_bytes: Option<u64>,
    total_bytes: Option<u64>,
    #[serde(with = "rustryx_core::rfc3339")]
    as_of: OffsetDateTime,
}

async fn list(
    State(api): State<RepoApi>,
    _proof: Authorized<AdminGrant>,
    ApiQuery(query): ApiQuery<ListQuery>,
) -> Result<Json<Page<StoreView>>, ApiError> {
    let repos = api.repositories.list().await?;
    let mut stores = api.blob_stores.list().await?;
    stores.retain(|store| store_matches(store, &query));
    stores.sort_by(|left, right| left.name.cmp(&right.name));
    let health = health_of(&api, &stores).await;
    let now = api.clock.now();
    let mut items = Vec::with_capacity(stores.len());
    for (store, health) in stores.iter().zip(health) {
        items.push(store_view(&api, store, health, &repos, now).await);
    }
    Ok(Json(Page { items, next: None }))
}

#[derive(Debug, Deserialize)]
struct StorePath {
    name: String,
}

async fn load_store(api: &RepoApi, name: &str) -> Result<BlobStoreDef, ApiError> {
    api.blob_stores
        .get_by_name(name)
        .await?
        .ok_or_else(ApiError::route_not_found)
}

async fn get_one(
    State(api): State<RepoApi>,
    _proof: Authorized<AdminGrant>,
    ApiPath(path): ApiPath<StorePath>,
) -> Result<Response, ApiError> {
    let store = load_store(&api, &path.name).await?;
    let repos = api.repositories.list().await?;
    let body = checked_view(&api, &store, &repos).await;
    let mut response = Json(body).into_response();
    if let Ok(value) = http::HeaderValue::from_str(&store_tag(&store)) {
        response.headers_mut().insert(ETAG, value);
    }
    Ok(response)
}

async fn usage(
    State(api): State<RepoApi>,
    _proof: Authorized<AdminGrant>,
    ApiPath(path): ApiPath<StorePath>,
) -> Result<Json<StoreUsage>, ApiError> {
    let store = load_store(&api, &path.name).await?;
    let usage = store_usage(&api, &store, api.clock.now())
        .await
        .ok_or_else(ApiError::route_not_found)?;
    Ok(Json(usage))
}

#[derive(Debug, Deserialize)]
struct StoreCreate {
    name: String,
    kind: BlobStoreKind,
    config: serde_json::Value,
    #[serde(default)]
    quota_bytes: Option<u64>,
}

/// The entity tag of a store. The route finds a store by name, and a name can be deleted and
/// taken again, so the tag names the row as well as its version.
fn store_tag(store: &BlobStoreDef) -> String {
    format!("\"{}-{}\"", store.id, store.version)
}

fn check_store_config(kind: BlobStoreKind, config: &serde_json::Value) -> Result<(), ApiError> {
    if !matches!(kind, BlobStoreKind::Local | BlobStoreKind::S3) {
        return Err(ApiError::bad_request(
            "invalid_input",
            "Only local and s3 blob stores can be created",
        ));
    }
    let Some(object) = config.as_object() else {
        return Err(ApiError::bad_request(
            "invalid_input",
            "config must be an object",
        ));
    };
    if kind == BlobStoreKind::Local {
        let path = object
            .get("path")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if !path.starts_with('/') || path.contains('\0') {
            return Err(ApiError::bad_request(
                "invalid_input",
                "A local blob store needs an absolute path",
            ));
        }
    }
    if kind == BlobStoreKind::S3
        && object
            .get("bucket")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .is_empty()
    {
        return Err(ApiError::bad_request(
            "invalid_input",
            "An S3 blob store needs a bucket",
        ));
    }
    Ok(())
}

async fn store_response(
    api: &RepoApi,
    store: &BlobStoreDef,
    status: http::StatusCode,
) -> Result<Response, ApiError> {
    let repos = api.repositories.list().await?;
    let body = checked_view(api, store, &repos).await;
    let mut response = (status, Json(body)).into_response();
    if let Ok(value) = http::HeaderValue::from_str(&store_tag(store)) {
        response.headers_mut().insert(ETAG, value);
    }
    Ok(response)
}

async fn create(
    State(api): State<RepoApi>,
    _proof: Authorized<AdminGrant>,
    ApiJson(body): ApiJson<StoreCreate>,
) -> Result<Response, ApiError> {
    let name = body.name.trim();
    if name.is_empty() || name.len() > 128 || name.contains('/') {
        return Err(ApiError::bad_request(
            "invalid_input",
            "The blob store name is not valid",
        ));
    }
    check_store_config(body.kind, &body.config)?;
    if body.kind == BlobStoreKind::Local {
        let path = body.config["path"].as_str().unwrap_or("");
        std::fs::create_dir_all(path).map_err(|_| {
            ApiError::bad_request("invalid_input", "The blob store path cannot be created")
        })?;
    }
    let mut store = BlobStoreDef::new(
        BlobStoreId::generate(),
        name,
        body.kind,
        body.config,
        api.clock.now(),
    );
    store.quota_bytes = body.quota_bytes;
    match api.blob_stores.create(&store).await {
        Ok(()) => {}
        Err(StoreError::Conflict(_)) => {
            return Err(ApiError::new(
                http::StatusCode::CONFLICT,
                "already_exists",
                "A blob store with this name already exists",
            ));
        }
        Err(error) => return Err(error.into()),
    }
    store_response(&api, &store, http::StatusCode::CREATED).await
}

async fn update(
    State(api): State<RepoApi>,
    _proof: Authorized<AdminGrant>,
    headers: HeaderMap,
    ApiPath(path): ApiPath<StorePath>,
    ApiJson(body): ApiJson<serde_json::Value>,
) -> Result<Response, ApiError> {
    let current = load_store(&api, &path.name).await?;
    if_match::require(&headers, &store_tag(&current), "blob store")?;
    let repos = api.repositories.list().await?;
    let used = repos.iter().any(|repo| repo.blob_store_id == current.id);
    let next = patched(&current, &body, used)?;
    if let Err(error) = api.blob_stores.update(&next, current.version).await {
        return Err(update_refusal(&api, &current, error).await);
    }
    forget_health(&api, current.id);
    let stored = api
        .blob_stores
        .get(current.id)
        .await?
        .ok_or_else(ApiError::route_not_found)?;
    store_response(&api, &stored, http::StatusCode::OK).await
}

/// `current` with the merge patch `body` applied. `used` says that a repository keeps its content
/// in the store.
fn patched(
    current: &BlobStoreDef,
    body: &serde_json::Value,
    used: bool,
) -> Result<BlobStoreDef, ApiError> {
    let mut next = current.clone();
    if let Some(patch) = body.get("config") {
        next.config = patched_config(&current.config, patch, used)?;
        check_store_config(next.kind, &next.config)?;
    }
    if let Some(quota) = body.get("quota_bytes") {
        next.quota_bytes = quota_of(quota)?;
    }
    Ok(next)
}

fn patched_config(
    current: &serde_json::Value,
    patch: &serde_json::Value,
    used: bool,
) -> Result<serde_json::Value, ApiError> {
    let patch = patch
        .as_object()
        .ok_or_else(|| ApiError::bad_request("invalid_input", "config must be an object"))?;
    let mut merged = current.as_object().cloned().unwrap_or_default();
    for (key, value) in patch {
        let fixed = used && matches!(key.as_str(), "path" | "bucket" | "endpoint");
        if fixed && current.get(key) != Some(value) {
            return Err(ApiError::new(
                http::StatusCode::CONFLICT,
                "in_use",
                "path, bucket and endpoint cannot change while repositories use the store",
            ));
        }
        if value.is_null() {
            merged.remove(key);
        } else {
            merged.insert(key.clone(), value.clone());
        }
    }
    Ok(serde_json::Value::Object(merged))
}

fn quota_of(value: &serde_json::Value) -> Result<Option<u64>, ApiError> {
    match value {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Number(number) => number
            .as_u64()
            .map(Some)
            .ok_or_else(|| ApiError::bad_request("invalid_input", "quota_bytes is out of range")),
        _ => Err(ApiError::bad_request(
            "invalid_input",
            "quota_bytes must be a number or null",
        )),
    }
}

/// Why the store refused an edit of the row that was read as `read`. The port has one `Conflict`
/// for a moved version and for a changed identity, so the row is read again to tell them apart.
async fn update_refusal(api: &RepoApi, read: &BlobStoreDef, error: StoreError) -> ApiError {
    if !matches!(error, StoreError::Conflict(_)) {
        return error.into();
    }
    match api.blob_stores.get(read.id).await {
        Ok(Some(now)) if now.version == read.version => error.into(),
        Ok(Some(_)) => if_match::stale("blob store"),
        Ok(None) => ApiError::route_not_found(),
        Err(error) => error.into(),
    }
}

async fn delete(
    State(api): State<RepoApi>,
    _proof: Authorized<AdminGrant>,
    headers: HeaderMap,
    ApiPath(path): ApiPath<StorePath>,
) -> Result<http::StatusCode, ApiError> {
    let store = load_store(&api, &path.name).await?;
    if_match::check_if_present(&headers, &store_tag(&store), "blob store")?;
    match api.blob_stores.delete(store.id).await {
        Ok(()) => {
            forget_health(&api, store.id);
            Ok(http::StatusCode::NO_CONTENT)
        }
        Err(StoreError::Conflict(_)) => Err(ApiError::new(
            http::StatusCode::CONFLICT,
            "in_use",
            "A repository still uses this blob store",
        )),
        Err(error) => Err(error.into()),
    }
}

async fn test_connection(
    State(api): State<RepoApi>,
    _proof: Authorized<AdminGrant>,
    ApiPath(path): ApiPath<StorePath>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let store = load_store(&api, &path.name).await?;
    if store.kind != BlobStoreKind::Local {
        return Ok(Json(serde_json::json!({
            "ok": false,
            "latency_ms": null,
            "error_code": "blob_store_unavailable"
        })));
    }
    let path = store
        .config
        .get("path")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let started = std::time::Instant::now();
    let probe = std::path::Path::new(path).join(".rustryx-probe");
    let ok = std::fs::write(&probe, b"ok")
        .and_then(|()| std::fs::remove_file(&probe))
        .is_ok();
    Ok(Json(serde_json::json!({
        "ok": ok,
        "latency_ms": i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
        "error_code": if ok { serde_json::Value::Null } else { serde_json::json!("blob_store_unavailable") }
    })))
}

/// How `stores` are, in their order.
async fn health_of(api: &RepoApi, stores: &[BlobStoreDef]) -> Vec<StoreReport> {
    match &api.store_health {
        Some(health) => health.check_all(stores.iter().map(|store| store.id)).await,
        None => vec![StoreReport::UNCHECKED; stores.len()],
    }
}

/// What was measured before a change of the definition is not the health of the store any more.
fn forget_health(api: &RepoApi, id: BlobStoreId) {
    if let Some(health) = &api.store_health {
        health.forget(id);
    }
}

/// The view of one store with its health.
async fn checked_view(
    api: &RepoApi,
    store: &BlobStoreDef,
    repositories: &[Repository],
) -> StoreView {
    let health = match &api.store_health {
        Some(health) => health.check(store.id).await,
        None => StoreReport::UNCHECKED,
    };
    store_view(api, store, health, repositories, api.clock.now()).await
}

async fn store_view(
    api: &RepoApi,
    store: &BlobStoreDef,
    health: StoreReport,
    repositories: &[Repository],
    now: OffsetDateTime,
) -> StoreView {
    let repository_count = repositories
        .iter()
        .filter(|repository| repository.blob_store_id == store.id)
        .count() as u64;
    StoreView {
        id: store.id,
        name: store.name.clone(),
        kind: store.kind,
        config: store.config.clone(),
        quota_bytes: store.quota_bytes,
        created_at: store.created_at,
        usage: store_usage(api, store, now).await,
        health,
        repository_count,
        credentials: None,
    }
}

async fn store_usage(
    api: &RepoApi,
    store: &BlobStoreDef,
    now: OffsetDateTime,
) -> Option<StoreUsage> {
    let blobs = api.blobs.as_ref()?;
    let used_bytes = blobs.used_bytes_by_store(store.id).await.ok()?;
    // A failed count is no usage at all: zero would read as an empty store.
    let blob_count = blobs.count_by_store(store.id).await.ok()?;
    let disk = local_disk(api, store).await;
    Some(StoreUsage {
        used_bytes,
        blob_count,
        available_bytes: available_bytes(
            disk.map(|disk| writable_bytes(store, disk)),
            store.quota_bytes,
            used_bytes,
        ),
        total_bytes: disk.map(|disk| disk.total_bytes),
        as_of: now,
    })
}

/// What a write may still take: the free space of the disk above the reserve or the room left in
/// the quota, whichever is smaller. `None` when neither is known.
fn available_bytes(disk_writable: Option<u64>, quota: Option<u64>, used: u64) -> Option<u64> {
    let quota_room = quota.map(|quota| quota.saturating_sub(used));
    match (disk_writable, quota_room) {
        (Some(disk), Some(room)) => Some(disk.min(room)),
        (disk, room) => disk.or(room),
    }
}

/// The free space of `disk` above the `min_free_percent` reserve of `store`, as the write path
/// counts it. A definition the registry refuses to open takes no writes, so it has none.
fn writable_bytes(store: &BlobStoreDef, disk: DiskUsage) -> u64 {
    LocalConfig::from_definition(&store.config)
        .map_or(0, |config| disk.writable_bytes(config.min_free_percent))
}

async fn local_disk(api: &RepoApi, store: &BlobStoreDef) -> Option<DiskUsage> {
    if store.kind != BlobStoreKind::Local {
        return None;
    }
    let path = store.config.get("path")?.as_str()?.to_owned();
    let probe = Arc::clone(&api.disk_probe);
    tokio::task::spawn_blocking(move || probe.usage(std::path::Path::new(&path)))
        .await
        .ok()?
        .ok()
}

fn store_matches(store: &BlobStoreDef, query: &ListQuery) -> bool {
    if query.q.as_ref().is_some_and(|prefix| {
        !store
            .name
            .to_ascii_lowercase()
            .starts_with(&prefix.to_ascii_lowercase())
    }) {
        return false;
    }
    query
        .kind
        .as_ref()
        .is_none_or(|kind| kind_name(store.kind) == kind)
}

fn kind_name(kind: BlobStoreKind) -> &'static str {
    match kind {
        BlobStoreKind::Local => "local",
        BlobStoreKind::S3 => "s3",
        BlobStoreKind::Azure => "azure",
        BlobStoreKind::Group => "group",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::available_bytes;

    #[test]
    fn available_is_the_smaller_of_the_disk_and_the_quota_room() {
        assert_eq!(available_bytes(Some(50), Some(100), 20), Some(50));
        assert_eq!(available_bytes(Some(500), Some(100), 20), Some(80));
        assert_eq!(available_bytes(Some(500), None, 20), Some(500));
        assert_eq!(available_bytes(None, Some(100), 20), Some(80));
        assert_eq!(available_bytes(None, None, 20), None);
    }

    #[test]
    fn a_store_over_its_quota_has_nothing_available() {
        assert_eq!(available_bytes(Some(500), Some(100), 100), Some(0));
        assert_eq!(available_bytes(Some(500), Some(100), 101), Some(0));
    }
}
