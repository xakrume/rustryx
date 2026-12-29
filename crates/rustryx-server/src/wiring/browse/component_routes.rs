//! `GET /api/v1/components` and `GET /api/v1/components/{id}`.
//!
//! A caller who holds less than the whole repository sees a component only when at least one of
//! its files may be browsed, with those files and counts of them alone. By id any other
//! component answers exactly like one that does not exist.

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::HeaderMap;
use rustryx_api::{ApiError, ApiPath, ApiQuery, RequestPrincipal};
use rustryx_core::identity::Principal;
use rustryx_core::ids::ComponentId;
use rustryx_core::model::{Asset, Component, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{ComponentFilter, ContentStats, PageRequest};
use serde::{Deserialize, Serialize};

use super::visible_components::VisibleComponents;
use super::{
    AssetItem, BrowseApi, ComponentPath, ComponentView, asset_item, component_view, visible,
};
use crate::wiring::if_match;

/// The files `GET /api/v1/components/{id}` lists; the rest comes from `GET /assets`.
const DETAIL_ASSET_CAP: usize = 200;

#[derive(Debug, Deserialize)]
pub(super) struct ComponentQuery {
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Serialize)]
pub(super) struct ComponentPage {
    items: Vec<ComponentView>,
    next: Option<String>,
}

/// A component with its files, the answer of `GET /api/v1/components/{id}`.
#[derive(Serialize)]
struct ComponentDetail {
    #[serde(flatten)]
    component: ComponentView,
    assets: Vec<AssetItem>,
    assets_truncated: bool,
    attributes: serde_json::Value,
}

/// A component the caller may browse, with the files of it the caller may browse.
pub(super) struct Opened {
    pub(super) component: Component,
    pub(super) repository: Repository,
    files: Vec<Asset>,
    counted: ContentStats,
}

/// Every route that names a component by id starts here. A hidden component answers 404, not
/// 403, before anything else can fail, so it differs in nothing from a missing one.
pub(super) async fn open(
    api: &BrowseApi,
    principal: &Principal,
    id: ComponentId,
) -> Result<Opened, ApiError> {
    let Some(component) = api.components.get(id).await? else {
        return Err(ApiError::route_not_found());
    };
    let Some(repository) = api.repositories.get(component.repository_id).await? else {
        return Err(ApiError::route_not_found());
    };
    let (repository, sight) = visible(api, principal, &repository.name).await?;
    let content = VisibleComponents {
        api,
        principal,
        repository: &repository,
        sight,
    };
    let Some((files, counted)) = content.content(id).await? else {
        return Err(ApiError::route_not_found());
    };
    Ok(Opened {
        component,
        repository,
        files,
        counted,
    })
}

impl Opened {
    /// The `ETag` of a component, for its GET and the `If-Match` of its DELETE. No publish and no
    /// delete of a file moves the time of the component, so the tag is made of its files. Those
    /// the caller may not browse have no part in it: the tag would tell when they change.
    pub(super) fn etag(&self) -> String {
        let mut files: Vec<_> = self.files.iter().collect();
        files.sort_unstable_by_key(|file| file.id);
        let mut state = vec![self.component.updated_at.unix_timestamp_nanos().to_string()];
        state.extend(files.iter().map(|file| {
            let changed = file.updated_at.unix_timestamp_nanos();
            format!("{}:{changed}", file.id)
        }));
        if_match::content_tag(state.join(";").as_bytes())
    }
}

pub(super) async fn component(
    State(api): State<BrowseApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiPath(path): ApiPath<ComponentPath>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let opened = open(&api, &principal, path.component_id).await?;
    let etag = opened.etag();
    let Opened {
        component: found,
        repository,
        files: assets,
        counted,
    } = opened;
    let origin = crate::wiring::public_url::origin(
        api.http.base_url.as_ref(),
        api.http.fallback_scheme,
        &headers,
    )?;
    let assets_truncated = assets.len() > DETAIL_ASSET_CAP;
    let items = assets
        .into_iter()
        .take(DETAIL_ASSET_CAP)
        .map(|asset| asset_item(&repository, &origin, asset))
        .collect();
    let body = ComponentDetail {
        component: component_view(&repository, found, counted),
        assets: items,
        assets_truncated,
        attributes: serde_json::json!({}),
    };
    let mut response = Json(body).into_response();
    if let Ok(value) = http::HeaderValue::from_str(&etag) {
        response.headers_mut().insert(http::header::ETAG, value);
    }
    Ok(response)
}

pub(super) async fn components(
    State(api): State<BrowseApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiQuery(query): ApiQuery<ComponentQuery>,
) -> Result<Json<ComponentPage>, ApiError> {
    let Some(name) = query.repository.as_deref() else {
        return Err(ApiError::bad_request(
            "invalid_query",
            "repository is required",
        ));
    };
    let name = RepoName::parse(name)
        .map_err(|_| ApiError::bad_request("invalid_query", "Invalid repository name"))?;
    let (repository, sight) = visible(&api, &principal, &name).await?;
    let filter = ComponentFilter {
        repository_id: Some(repository.id),
        group_id: query.group,
        name: query.name,
        version: query.version,
        query: query.q,
    };
    let request = PageRequest {
        limit: query.limit.unwrap_or(50).clamp(1, 200),
        after: query.after,
    };
    let content = VisibleComponents {
        api: &api,
        principal: &principal,
        repository: &repository,
        sight,
    };
    let page = content.page(&filter, &request).await?;
    let items = page
        .items
        .into_iter()
        .map(|(component, counted)| component_view(&repository, component, counted))
        .collect();
    Ok(Json(ComponentPage {
        items,
        next: page.next,
    }))
}
