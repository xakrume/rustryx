//! Accounts: `/api/v1/users`, administrators only.
//!
//! This file holds the routes, the read of one account, the delete and the end of the sessions.
//! The list is in [`list`], what an account looks like in [`view`], the bodies of the writes in
//! [`input`], the writes that take one in [`write`], and the password reset in [`password`].
//!
//! **Order of the refusals.** Every write answers in this order: 404 for an account that does not
//! exist, 428 or 412 for `If-Match`, 400 for the body, 409 `external_identity`, 409
//! `cannot_modify_self`, and last what only the store can know: 412 when another writer was
//! faster, 409 `last_admin`.
//!
//! **The last administrator** is an enabled local account that holds `nx-admin` through a manual
//! row. The store counts them and writes in one transaction (`ports::user_admin`), so no check
//! here could decide it; this file only maps the outcome.
//!
//! **After a write** that ends sessions or changes rights the principals of the account are
//! forgotten ([`AccountKeeper::forget`]) before the audit record is written: a record that cannot
//! be written fails the request, and the old sessions must not outlive that.
//!
//! [`AccountKeeper::forget`]: crate::wiring::account_security::AccountKeeper::forget

use axum::extract::State;
use axum::http::header::IF_MATCH;
use axum::response::Response;
use axum::routing::{get, post, put};
use http::{HeaderMap, StatusCode};
use rustryx_api::{AdminGrant, ApiError, ApiPath, Authorized, Requires, RouteSet};
use rustryx_core::audit::AuditKind;
use rustryx_core::error::StoreError;
use rustryx_core::identity::User;
use rustryx_core::ids::UserId;
use rustryx_core::ports::UserRemoval;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{CatalogApi, source_name};
use crate::wiring::if_match;
use crate::wiring::mutation_audit::{AuditedCaller, Change};

// The helpers that read a body field by field also read the bodies of roles and privileges.
pub(super) mod input;
mod list;
mod password;
mod view;
mod write;

const PATH: &str = "/api/v1/users";
/// How the refusals of `If-Match` name the object.
const RESOURCE: &str = "user";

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
            "/api/v1/users/{user_id}",
            Requires::Admin,
            get(get_one)
                .patch(write::patch)
                .delete(remove)
                .with_state(state.clone()),
        )
        .route(
            "/api/v1/users/{user_id}/roles",
            Requires::Admin,
            put(write::set_roles).with_state(state.clone()),
        )
        .route(
            "/api/v1/users/{user_id}/actions/reset-password",
            Requires::Admin,
            post(password::reset).with_state(state.clone()),
        )
        .route(
            "/api/v1/users/{user_id}/actions/sign-out",
            Requires::Admin,
            post(sign_out).with_state(state.clone()),
        )
}

#[derive(Debug, Deserialize)]
struct UserPath {
    user_id: UserId,
}

fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "user_not_found",
        "The user does not exist",
    )
}

/// The refusal of a store that no longer finds the account: it was deleted since it was read.
fn gone(error: StoreError) -> ApiError {
    match error {
        StoreError::NotFound(_) => not_found(),
        other => other.into(),
    }
}

/// True when the caller acts on the account it is signed in with.
fn is_self(caller: &AuditedCaller, user: &User) -> bool {
    caller.principal().user_id == Some(user.id)
}

/// One record per stored change, with the account name as the target.
async fn record(
    api: &CatalogApi,
    caller: &AuditedCaller,
    kind: AuditKind,
    action: &'static str,
    user: &User,
    detail: Value,
) -> Result<(), ApiError> {
    let change = Change::new(kind, action, user.username.as_str()).with_detail(detail);
    caller
        .record(api.audit.as_ref(), api.clock.now(), change)
        .await
        .map_err(ApiError::from)
}

async fn get_one(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    ApiPath(path): ApiPath<UserPath>,
) -> Result<Response, ApiError> {
    view::respond(&api, path.user_id, StatusCode::OK).await
}

/// Deletes the account with its role rows, its personal tokens and its own project memberships.
///
/// An account that is the last project administrator of a project may be deleted: the record
/// names the projects it leaves without one. Robot accounts it created keep working and lose
/// their `created_by`.
async fn remove(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    headers: HeaderMap,
    ApiPath(path): ApiPath<UserPath>,
) -> Result<StatusCode, ApiError> {
    let current = view::load(&api, path.user_id).await?;
    if_match::check_if_present(&headers, &view::tag(&current.state()), RESOURCE)?;
    if is_self(&caller, &current.user) {
        return Err(ApiError::cannot_modify_self());
    }
    // A caller that named a version deletes that version only; one that named none asked for
    // the account to go, whatever it holds.
    let state = current.state();
    let seen = headers.contains_key(IF_MATCH).then_some(&state);
    let removed = api.users.delete_seen(current.user.id, seen).await;
    let orphaned = match removed.map_err(gone)? {
        UserRemoval::Removed {
            projects_without_admin,
        } => projects_without_admin,
        UserRemoval::Stale => return Err(if_match::stale(RESOURCE)),
        UserRemoval::LastAdmin => return Err(ApiError::last_admin()),
    };
    api.accounts.forget(current.user.id).await;
    let detail = json!({
        "id": current.user.id,
        "source": source_name(current.user.source),
        "projects_without_admin": orphaned,
    });
    let kind = AuditKind::RbacChange;
    record(&api, &caller, kind, "user.delete", &current.user, detail).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ends every session of the account. Its API tokens and its password stay as they are.
async fn sign_out(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<UserPath>,
) -> Result<StatusCode, ApiError> {
    let user = api.users.get(path.user_id).await?.ok_or_else(not_found)?;
    let cut = api.accounts.cut();
    let written = api.users.set_tokens_valid_after(user.id, cut).await;
    written.map_err(gone)?;
    api.accounts.forget(user.id).await;
    let detail = json!({ "id": user.id });
    let kind = AuditKind::TokenChange;
    record(&api, &caller, kind, "session.revoke_all", &user, detail).await?;
    Ok(StatusCode::NO_CONTENT)
}
