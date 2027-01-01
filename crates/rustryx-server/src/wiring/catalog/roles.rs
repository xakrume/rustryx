//! Roles: `/api/v1/roles`, administrators only. The privileges are in `privileges`.
//!
//! This file holds the routes, the reads of one role and the delete. The list is in [`list`],
//! what a role looks like in [`view`], the body of the writes in [`input`], and the writes that
//! take one in [`write`].
//!
//! **Order of the refusals.** Every write answers in this order, the one of the accounts: 404
//! for a role that does not exist, 428 or 412 for `If-Match`, 400 for the body and for what it
//! refers to, 409 `builtin_read_only`, and last what only the store can know: 412 when another
//! writer was faster, 409 `already_exists`, 409 `role_cycle`, 409 `resource_in_use`.
//!
//! **What a custom role may not hold.** `nx-admin` and `nx-anonymous` are never nested in
//! another role, and the privilege that grants everything is never attached to one (400 with a
//! field error). An administrator is whoever holds the built-in `nx-admin`, which no write of
//! this file changes or deletes: no role write can remove the last administrator.
//!
//! **The delete** is refused with 409 `resource_in_use` while something holds the role: a role
//! that nests it, a group mapping that grants it, an account with a manual row. The answer names
//! them in that order, at most 100 in all; the counts of the view are complete. `force=true`
//! takes the role from all of them and deletes it in one transaction of the store. The rows a
//! group mapping wrote for an account do not hold a role: they go with it, and return with the
//! next sign-in only if a mapping still grants a role.
//!
//! **After a write** that changes what a caller may do, the node forgets the rights and the
//! principals it resolved ([`AccountKeeper::forget_rights`]) before the audit record is written.
//! The store publishes the change with the write, which reaches the other nodes; without the
//! call the next request on this node could be decided by what it kept until then.
//!
//! [`AccountKeeper::forget_rights`]: crate::wiring::account_security::AccountKeeper::forget_rights

use axum::Json;
use axum::extract::State;
use axum::http::header::IF_MATCH;
use axum::response::Response;
use axum::routing::get;
use http::{HeaderMap, StatusCode};
use rustryx_api::{
    AdminGrant, ApiError, ApiPath, ApiQuery, Authorized, Dependent, Requires, RouteSet,
};
use rustryx_core::audit::AuditKind;
use rustryx_core::error::StoreError;
use rustryx_core::ids::RoleId;
use rustryx_core::ports::role_admin::MAX_LISTED_HOLDERS;
use rustryx_core::ports::{RoleHolders, RoleRemoval};
use serde::Deserialize;
use serde_json::{Value, json};

use super::CatalogApi;
use super::privileges::view::privilege_json;
use crate::wiring::if_match;
use crate::wiring::mutation_audit::{AuditedCaller, Change};

pub(super) mod input;
pub(super) mod list;
pub(super) mod view;
mod write;

const PATH: &str = "/api/v1/roles";
/// How the refusals of `If-Match` name the object.
const RESOURCE: &str = "role";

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
            "/api/v1/roles/{role_id}",
            Requires::Admin,
            get(get_one)
                .put(write::replace)
                .delete(remove)
                .with_state(state.clone()),
        )
        .route(
            "/api/v1/roles/{role_id}/effective-privileges",
            Requires::Admin,
            get(effective_privileges).with_state(state.clone()),
        )
}

#[derive(Debug, Deserialize)]
struct RolePath {
    role_id: RoleId,
}

/// The query of a delete, of a role and of a privilege.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RemovalQuery {
    #[serde(default)]
    pub(super) force: bool,
}

fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "role_not_found",
        "The role does not exist",
    )
}

/// The refusal of a store that no longer finds the role: it was deleted since it was read.
fn gone(error: StoreError) -> ApiError {
    match error {
        StoreError::NotFound(_) => not_found(),
        other => other.into(),
    }
}

/// One record per stored change of a role or a privilege, with its name as the target.
pub(super) async fn record(
    api: &CatalogApi,
    caller: &AuditedCaller,
    action: &'static str,
    name: &str,
    detail: Value,
) -> Result<(), ApiError> {
    let change = Change::new(AuditKind::RbacChange, action, name).with_detail(detail);
    caller
        .record(api.audit.as_ref(), api.clock.now(), change)
        .await
        .map_err(ApiError::from)
}

async fn get_one(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    ApiPath(path): ApiPath<RolePath>,
) -> Result<Response, ApiError> {
    view::respond(&api, path.role_id, StatusCode::OK).await
}

/// Every privilege the role grants, its own and those of the roles nested in it at any depth,
/// each once and in the order of the names.
async fn effective_privileges(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    ApiPath(path): ApiPath<RolePath>,
) -> Result<Json<Value>, ApiError> {
    let found = api.roles.get(path.role_id).await?;
    let role = found.ok_or_else(not_found)?;
    let mut privileges = api.roles.effective_privileges(&[role.id]).await?;
    privileges.sort_unstable_by(|a, b| (&a.name, a.id).cmp(&(&b.name, b.id)));
    privileges.dedup_by_key(|privilege| privilege.id);
    let items: Vec<Value> = privileges.iter().map(privilege_json).collect();
    Ok(Json(json!({ "items": items })))
}

/// What holds the role, as the refusal names it: the roles that nest it, the group mappings
/// that grant it, the accounts with a manual row. At most 100 in all.
fn dependents(holders: &RoleHolders) -> Vec<Dependent> {
    let parents = holders
        .parents
        .iter()
        .map(|role| Dependent::new("role", role.name.as_str()).with_id(role.id.as_uuid()));
    let mappings = holders.mappings.iter().map(|mapping| {
        let named = Dependent::new("idp_group_mapping", mapping.external_group.as_str());
        named.with_id(mapping.id.as_uuid())
    });
    let users = holders
        .users
        .iter()
        .map(|user| Dependent::new("user", user.username.as_str()).with_id(user.id.as_uuid()));
    let all = parents.chain(mappings).chain(users);
    all.take(MAX_LISTED_HOLDERS).collect()
}

/// Deletes the role with its own rows: the privileges attached to it, the roles nested in it
/// and the rows a group mapping wrote for accounts. What holds it decides the rest (see the
/// module).
async fn remove(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    headers: HeaderMap,
    ApiPath(path): ApiPath<RolePath>,
    ApiQuery(query): ApiQuery<RemovalQuery>,
) -> Result<StatusCode, ApiError> {
    let current = view::load(&api, path.role_id).await?;
    let state = current.state();
    if_match::check_if_present(&headers, &view::tag(&state), RESOURCE)?;
    if current.role.builtin {
        return Err(ApiError::builtin_read_only());
    }
    // A caller that named a version deletes that version only; `force` does not replace it.
    let seen = headers.contains_key(IF_MATCH).then_some(&state);
    let id = current.role.id;
    let removed = api.roles.delete_seen(id, seen, query.force).await;
    let holders = match removed.map_err(gone)? {
        RoleRemoval::Removed { holders } => holders,
        RoleRemoval::Stale => return Err(if_match::stale(RESOURCE)),
        RoleRemoval::Builtin => return Err(ApiError::builtin_read_only()),
        RoleRemoval::InUse(holders) => {
            return Err(ApiError::resource_in_use(dependents(&holders)));
        }
    };
    api.accounts.forget_rights();
    let detail = json!({
        "id": id,
        "force": query.force,
        "removed_from": {
            "roles": holders.parents_total,
            "group_mappings": holders.mappings_total,
            "users": holders.users_total,
        },
    });
    record(&api, &caller, "role.delete", &current.role.name, detail).await?;
    Ok(StatusCode::NO_CONTENT)
}
