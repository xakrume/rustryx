//! `GET /api/v1/roles`: the filters and the page.

use axum::Json;
use axum::extract::State;
use rustryx_api::{AdminGrant, ApiError, ApiQuery, Authorized};
use rustryx_core::ports::{PageRequest, RoleFilter};
use serde::Deserialize;
use serde_json::{Value, json};

use super::view::page_views;
use crate::wiring::assets::page_limit;
use crate::wiring::catalog::CatalogApi;

pub(in crate::wiring::catalog) const DEFAULT_LIMIT: u32 = 100;
pub(in crate::wiring::catalog) const MAX_LIMIT: u32 = 1000;
/// `maxLength` of `q` in the contract. A name is bounded the same way.
const MAX_TEXT_CHARS: usize = 128;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RolesQuery {
    #[serde(default)]
    limit: Option<u64>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    builtin: Option<bool>,
}

/// A text of the query: 1 to 128 characters, as the contract bounds it, and none of the
/// characters no stored name holds. `problem` names the parameter and its bounds.
pub(in crate::wiring::catalog) fn query_text(
    value: Option<String>,
    problem: &'static str,
) -> Result<Option<String>, ApiError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let length = value.chars().count();
    if length == 0 || length > MAX_TEXT_CHARS || value.chars().any(char::is_control) {
        return Err(ApiError::bad_request("invalid_query", problem));
    }
    Ok(Some(value))
}

/// The filter and the order (the name) are applied by the store before it cuts the page.
pub(super) async fn list(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    ApiQuery(query): ApiQuery<RolesQuery>,
) -> Result<Json<Value>, ApiError> {
    let filter = RoleFilter {
        prefix: query_text(query.q, "q must have 1 to 128 characters")?,
        builtin: query.builtin,
    };
    let page = PageRequest {
        limit: page_limit(query.limit, DEFAULT_LIMIT, MAX_LIMIT)?,
        after: query.after,
    };
    let page = api.roles.list_filtered(&filter, &page).await?;
    let items = page_views(&api, page.items).await?;
    Ok(Json(json!({ "items": items, "next": page.next })))
}
