//! Privileges: `/api/v1/privileges`, administrators only.
//!
//! This file holds the routes, the read of one privilege and the delete. The list is in
//! [`list`], what a privilege looks like in [`view`], the body of the writes in [`input`], and
//! the writes that take one in [`write`].
//!
//! The order of the refusals, the entity tag and what the node forgets after a write are those
//! of the roles (`roles`). A client creates grants on repositories only: the grant of everything
//! is built in (400 with a field error). The repository a grant names need not exist, so a
//! privilege can be prepared before its repository; a content selector it names must.
//!
//! **The delete** is refused with 409 `resource_in_use` while a role holds the privilege itself.
//! The answer names at most 100 of those roles. `force=true` takes it from every role and
//! deletes it in one transaction of the store.

use axum::extract::State;
use axum::http::header::IF_MATCH;
use axum::response::Response;
use axum::routing::get;
use http::{HeaderMap, StatusCode};
use rustryx_api::{
    AdminGrant, ApiError, ApiPath, ApiQuery, Authorized, Dependent, Requires, RouteSet,
};
use rustryx_core::error::StoreError;
use rustryx_core::ids::PrivilegeId;
use rustryx_core::ports::{PrivilegeHolders, PrivilegeRemoval, PrivilegeState};
use serde::Deserialize;
use serde_json::json;

use super::CatalogApi;
use super::roles::{RemovalQuery, record};
use crate::wiring::if_match;
use crate::wiring::mutation_audit::AuditedCaller;

mod input;
mod list;
pub(super) mod view;
mod write;

const PATH: &str = "/api/v1/privileges";
/// How the refusals of `If-Match` name the object.
const RESOURCE: &str = "privilege";

/// Adds the routes of this area.
pub(super) fn mount(routes: RouteSet, state: &CatalogApi) -> RouteSet {
    routes
        .route(
            PATH,
            Requires::Admin,
            get(list::list)
                .post(write::create)
                .with_state(state.clone()),
        )
        .route(
            "/api/v1/privileges/{privilege_id}",
            Requires::Admin,
            get(get_one)
                .put(write::replace)
                .delete(remove)
                .with_state(state.clone()),
        )
}

#[derive(Debug, Deserialize)]
struct PrivilegePath {
    privilege_id: PrivilegeId,
}

fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "privilege_not_found",
        "The privilege does not exist",
    )
}

/// The refusal of a store that no longer finds the privilege: it was deleted since it was read.
fn gone(error: StoreError) -> ApiError {
    match error {
        StoreError::NotFound(_) => not_found(),
        other => other.into(),
    }
}

async fn get_one(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    ApiPath(path): ApiPath<PrivilegePath>,
) -> Result<Response, ApiError> {
    view::respond(&api, path.privilege_id, StatusCode::OK).await
}

/// The roles that hold the privilege, as the refusal names them.
fn dependents(holders: &PrivilegeHolders) -> Vec<Dependent> {
    let roles = holders.roles.iter();
    roles
        .map(|role| Dependent::new("role", role.name.as_str()).with_id(role.id.as_uuid()))
        .collect()
}

async fn remove(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    headers: HeaderMap,
    ApiPath(path): ApiPath<PrivilegePath>,
    ApiQuery(query): ApiQuery<RemovalQuery>,
) -> Result<StatusCode, ApiError> {
    let current = view::load(&api, path.privilege_id).await?;
    let state = PrivilegeState::of(&current);
    if_match::check_if_present(&headers, &view::tag(&state), RESOURCE)?;
    if current.builtin {
        return Err(ApiError::builtin_read_only());
    }
    // A caller that named a version deletes that version only; `force` does not replace it.
    let seen = headers.contains_key(IF_MATCH).then_some(&state);
    let removed = api.privileges.delete_seen(current.id, seen, query.force);
    let holders = match removed.await.map_err(gone)? {
        PrivilegeRemoval::Removed { holders } => holders,
        PrivilegeRemoval::Stale => return Err(if_match::stale(RESOURCE)),
        PrivilegeRemoval::Builtin => return Err(ApiError::builtin_read_only()),
        PrivilegeRemoval::InUse(holders) => {
            return Err(ApiError::resource_in_use(dependents(&holders)));
        }
    };
    api.accounts.forget_rights();
    let detail = json!({
        "id": current.id,
        "force": query.force,
        "removed_from_roles": holders.total,
    });
    record(&api, &caller, "privilege.delete", &current.name, detail).await?;
    Ok(StatusCode::NO_CONTENT)
}
