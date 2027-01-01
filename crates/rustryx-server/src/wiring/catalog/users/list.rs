//! `GET /api/v1/users`: the filters, the order and the page.

use axum::Json;
use axum::extract::State;
use rustryx_api::{AdminGrant, ApiError, ApiQuery, Authorized};
use rustryx_core::identity::UserSource;
use rustryx_core::ports::{PageRequest, UserFilter, UserSort};
use serde::Deserialize;
use serde_json::{Value, json};

use super::view::page_views;
use crate::wiring::assets::page_limit;
use crate::wiring::catalog::CatalogApi;
use crate::wiring::catalog::roles::list::query_text;

const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 1000;
/// `maxLength` of `q` in the contract. A role name is bounded the same way.
const MAX_TEXT_CHARS: usize = 128;

/// The query of the list. `source` and `sort` are read as texts, so a value that is not one of
/// theirs gets the code of its own rule and not the one of a query that cannot be parsed.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UsersQuery {
    #[serde(default)]
    limit: Option<u64>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    sort: Option<String>,
}

fn invalid(message: &'static str) -> ApiError {
    ApiError::bad_request("invalid_query", message)
}

/// The name of a role in the query, bounded and without the characters no stored name holds.
/// The contract sets no lower bound for it: an empty one filters nothing.
fn role_name(value: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if value.chars().count() > MAX_TEXT_CHARS || value.chars().any(char::is_control) {
        return Err(invalid("role may have at most 128 characters"));
    }
    Ok(Some(value))
}

fn source(label: Option<&str>) -> Result<Option<UserSource>, ApiError> {
    match label {
        None => Ok(None),
        Some("local") => Ok(Some(UserSource::Local)),
        Some("ldap") => Ok(Some(UserSource::Ldap)),
        Some("oidc") => Ok(Some(UserSource::Oidc)),
        Some(_) => Err(invalid("source must be local, ldap or oidc")),
    }
}

fn sort(name: Option<&str>) -> Result<UserSort, ApiError> {
    let Some(name) = name else {
        return Ok(UserSort::default());
    };
    UserSort::parse(name).ok_or_else(|| {
        ApiError::bad_request(
            "unsupported_sort",
            "sort must be username, -username, created_at or -created_at",
        )
    })
}

impl UsersQuery {
    fn filter(self) -> Result<(UserFilter, PageRequest), ApiError> {
        let filter = UserFilter {
            // `q` has a lower bound in the contract: an empty one is refused, not ignored.
            prefix: query_text(self.q, "q must have 1 to 128 characters")?,
            source: source(self.source.as_deref())?,
            enabled: self.enabled,
            role: role_name(self.role)?,
            sort: sort(self.sort.as_deref())?,
        };
        let page = PageRequest {
            limit: page_limit(self.limit, DEFAULT_LIMIT, MAX_LIMIT)?,
            after: self.after,
        };
        Ok((filter, page))
    }
}

/// Every filter and the order are applied by the store before it cuts the page, and the token of
/// a page belongs to its order: the store refuses it under another one.
pub(super) async fn list(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    ApiQuery(query): ApiQuery<UsersQuery>,
) -> Result<Json<Value>, ApiError> {
    let (filter, page) = query.filter()?;
    let page = api.users.list_filtered(&filter, &page).await?;
    let items = page_views(&api, page.items).await?;
    Ok(Json(json!({ "items": items, "next": page.next })))
}
