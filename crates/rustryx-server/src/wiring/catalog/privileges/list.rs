//! `GET /api/v1/privileges`: the filters and the page.

use axum::Json;
use axum::extract::State;
use rustryx_api::{AdminGrant, ApiError, ApiQuery, Authorized};
use rustryx_core::ports::{GrantKind, PageRequest, PrivilegeFilter};
use serde::Deserialize;
use serde_json::{Value, json};

use super::view::views;
use crate::wiring::assets::page_limit;
use crate::wiring::catalog::CatalogApi;
use crate::wiring::catalog::roles::list::{DEFAULT_LIMIT, MAX_LIMIT, query_text};

/// The query of the list. `kind` is read as a text, so a value that is not a kind gets a
/// message that names the kinds.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PrivilegesQuery {
    #[serde(default)]
    limit: Option<u64>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    builtin: Option<bool>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    repository: Option<String>,
}

fn kind(name: Option<&str>) -> Result<Option<GrantKind>, ApiError> {
    let Some(name) = name else {
        return Ok(None);
    };
    let message = "kind must be admin, repository-view or repository-content-selector";
    let kind = GrantKind::parse(name);
    kind.map(Some)
        .ok_or_else(|| ApiError::bad_request("invalid_query", message))
}

/// The filters and the order (the name) are applied by the store before it cuts the page.
/// `repository` is compared with the name a grant stores, so `*` selects the grants on every
/// repository and not every grant.
pub(super) async fn list(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    ApiQuery(query): ApiQuery<PrivilegesQuery>,
) -> Result<Json<Value>, ApiError> {
    let filter = PrivilegeFilter {
        prefix: query_text(query.q, "q must have 1 to 128 characters")?,
        builtin: query.builtin,
        kind: kind(query.kind.as_deref())?,
        repository: query_text(query.repository, "repository must have 1 to 128 characters")?,
    };
    let page = PageRequest {
        limit: page_limit(query.limit, DEFAULT_LIMIT, MAX_LIMIT)?,
        after: query.after,
    };
    let page = api.privileges.list_filtered(&filter, &page).await?;
    let items = views(&api, &page.items).await?;
    Ok(Json(json!({ "items": items, "next": page.next })))
}
