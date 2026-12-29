//! `GET /api/v1/assets/{asset_id}`.

use axum::Json;
use axum::extract::State;
use axum::http::header::ETAG;
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, StatusCode};
use rustryx_api::{ApiError, ApiPath, ApiQuery, RequestPrincipal};
use rustryx_core::error::BlobError;
use rustryx_core::identity::{Principal, UserSource};
use rustryx_core::ids::{AssetId, BlobId, UserId};
use rustryx_core::model::{Asset, BlobRecord, Repository};
use rustryx_core::ports::BlobKey;
use serde::{Deserialize, Serialize};

use super::AssetsApi;
use crate::wiring::browse::{AssetItem, asset_item};
use crate::wiring::visibility::{may_browse_file, sight};

/// Days `download_count_30d` sums, today (UTC) included.
const COUNTED_DAYS: u32 = 30;

#[derive(Debug, Deserialize)]
pub(super) struct AssetPath {
    pub(super) asset_id: AssetId,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DetailQuery {
    #[serde(default)]
    check_blob: bool,
}

/// `AssetDetail` of the API document.
#[derive(Serialize)]
struct AssetDetail {
    #[serde(flatten)]
    asset: AssetItem,
    /// The store keeps no attributes for a file, so this is always an empty object.
    attributes: serde_json::Map<String, serde_json::Value>,
    download_count_30d: Option<u64>,
    uploader: Option<Uploader>,
    blob: BlobView,
    blob_state: BlobState,
}

#[derive(Serialize)]
struct Uploader {
    id: UserId,
    username: String,
    display_name: Option<String>,
    source: UserSource,
}

#[derive(Serialize)]
struct BlobView {
    id: BlobId,
    /// Name of the store, present only for an administrator. `None` writes no key at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    blob_store: Option<String>,
    /// Only for an administrator, `null` for any other caller.
    key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum BlobState {
    Ok,
    Missing,
    Unknown,
}

/// The one answer for a file that does not exist and for one the caller may not see.
pub(super) fn asset_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "asset_not_found",
        "The asset was not found",
    )
}

pub(super) async fn get_one(
    State(api): State<AssetsApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiPath(path): ApiPath<AssetPath>,
    ApiQuery(query): ApiQuery<DetailQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let origin = api.origin(&headers)?;
    let (asset, repository) = load_visible(&api, &principal, path.asset_id).await?;
    let record = api
        .0
        .blobs
        .get(asset.blob_id)
        .await?
        .ok_or_else(|| ApiError::internal("the blob row of an asset is missing"))?;
    let blob_state = if query.check_blob {
        blob_state(&api, &record).await
    } else {
        BlobState::Unknown
    };
    let etag = etag_of(&asset);
    let body = AssetDetail {
        attributes: serde_json::Map::new(),
        download_count_30d: Some(downloads(&api, asset.id).await?),
        uploader: uploader(&api, &principal, asset.created_by).await?,
        blob: blob_view(&api, &principal, record).await?,
        blob_state,
        asset: asset_item(&repository, &origin, asset),
    };
    let mut response = Json(body).into_response();
    if let Ok(value) = http::HeaderValue::from_str(&etag) {
        response.headers_mut().insert(ETAG, value);
    }
    Ok(response)
}

/// The entity tag of a file, for `GET` and for the `If-Match` of `DELETE`. A publish and a
/// revalidation both move `updated_at`; whole seconds would give two publishes within one second
/// the same tag.
pub(super) fn etag_of(asset: &Asset) -> String {
    format!("\"{}\"", asset.updated_at.unix_timestamp_nanos())
}

/// The file and its repository, or the 404 of a missing one when the caller may not browse it.
pub(super) async fn load_visible(
    api: &AssetsApi,
    principal: &Principal,
    id: AssetId,
) -> Result<(Asset, Repository), ApiError> {
    let asset = api.0.assets.get(id).await?.ok_or_else(asset_not_found)?;
    let repository = api
        .0
        .repositories
        .get(asset.repository_id)
        .await?
        .ok_or_else(asset_not_found)?;
    let rbac = api.0.rbac.as_ref();
    let Some(sight) = sight(rbac, principal, &repository).await? else {
        return Err(asset_not_found());
    };
    if may_browse_file(rbac, principal, &repository, sight, &asset.path).await? {
        Ok((asset, repository))
    } else {
        Err(asset_not_found())
    }
}

async fn downloads(api: &AssetsApi, id: AssetId) -> Result<u64, ApiError> {
    let days = api.0.downloads.daily(id, COUNTED_DAYS).await?;
    Ok(days
        .iter()
        .fold(0, |sum, (_, count)| count.saturating_add(sum)))
}

/// `None` when no account is stored with the file and when the account was deleted. An
/// anonymous caller never learns a user name.
async fn uploader(
    api: &AssetsApi,
    principal: &Principal,
    created_by: Option<UserId>,
) -> Result<Option<Uploader>, ApiError> {
    let Some(id) = created_by.filter(|_| !principal.is_anonymous()) else {
        return Ok(None);
    };
    Ok(api.0.users.get(id).await?.map(|user| Uploader {
        id: user.id,
        username: user.username,
        display_name: user.display_name,
        source: user.source,
    }))
}

/// The store is looked up only for an administrator, the one caller who gets its name.
async fn blob_view(
    api: &AssetsApi,
    principal: &Principal,
    record: BlobRecord,
) -> Result<BlobView, ApiError> {
    if !api.0.rbac.is_admin(principal).await? {
        return Ok(BlobView {
            id: record.id,
            blob_store: None,
            key: None,
        });
    }
    let store = api
        .0
        .blob_stores
        .get(record.blob_store_id)
        .await?
        .ok_or_else(|| ApiError::internal("the blob store of a blob is missing"))?;
    Ok(BlobView {
        id: record.id,
        blob_store: Some(store.name),
        key: Some(record.key),
    })
}

/// One request to the store that holds the blob. A store that does not answer says nothing
/// about the object, so that is `unknown`, never `missing`.
async fn blob_state(api: &AssetsApi, record: &BlobRecord) -> BlobState {
    let found = match api.0.stores.store_for_blob(record).await {
        Ok(store) => store.head(&BlobKey::new(record.key.clone())).await,
        Err(error) => Err(error),
    };
    match found {
        Ok(Some(_)) => BlobState::Ok,
        Ok(None) | Err(BlobError::NotFound) => BlobState::Missing,
        Err(error) => {
            tracing::warn!(blob = %record.id, %error, "the blob of an asset could not be checked");
            BlobState::Unknown
        }
    }
}
