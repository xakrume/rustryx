//! The writes that take a body: create, the merge patch and the manual roles.

use axum::extract::{FromRequest, Request, State};
use axum::http::header::LOCATION;
use axum::response::Response;
use http::{HeaderValue, StatusCode};
use rustryx_api::{AdminGrant, ApiError, ApiJson, ApiPath, Authorized};
use rustryx_core::audit::AuditKind;
use rustryx_core::identity::{NewUser, ROLE_NX_ADMIN, ROLE_NX_ANONYMOUS, UserSource};
use rustryx_core::ids::RoleId;
use rustryx_core::ports::{UserCreation, UserProfile, UserWrite};
use serde_json::{Value, json};

use super::input::{NewAccount, ProfilePatch, invalid_field, role_ids};
use super::{PATH, RESOURCE, UserPath, gone, is_self, record, view};
use crate::wiring::catalog::{CatalogApi, source_name};
use crate::wiring::if_match;
use crate::wiring::mutation_audit::AuditedCaller;

const ROLES: &str = "/role_ids";

fn unknown_role() -> ApiError {
    invalid_field(ROLES, "unknown", "A role does not exist")
}

/// The names of the roles `ids`, which must all exist and be assignable by hand. The store
/// checks their existence again inside the write.
async fn assignable(
    api: &CatalogApi,
    ids: &[RoleId],
    external: bool,
) -> Result<Vec<String>, ApiError> {
    let mut names = Vec::with_capacity(ids.len());
    for id in ids {
        let role = api.roles.get(*id).await?.ok_or_else(unknown_role)?;
        if role.name == ROLE_NX_ANONYMOUS {
            let message = "nx-anonymous cannot be assigned to a user";
            return Err(invalid_field(ROLES, "not_assignable", message));
        }
        if external && role.name == ROLE_NX_ADMIN {
            let message = "nx-admin can be granted to local accounts only. External accounts get \
                           it from the administrator groups of their identity provider";
            return Err(invalid_field(ROLES, "not_assignable", message));
        }
        names.push(role.name);
    }
    names.sort_unstable();
    Ok(names)
}

/// The name belongs to a local account, or to one of another source that would be shadowed.
fn name_taken(holder: UserSource) -> ApiError {
    let (code, message) = match holder {
        UserSource::Local => ("already_exists", "A user with this name already exists"),
        UserSource::Ldap | UserSource::Oidc => (
            "username_conflict",
            "The username is used by an account of an identity provider",
        ),
    };
    ApiError::new(StatusCode::CONFLICT, code, message)
}

pub(super) async fn create(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    ApiJson(body): ApiJson<Value>,
) -> Result<Response, ApiError> {
    let new = NewAccount::parse(&body, api.accounts.as_ref())?;
    let roles = assignable(&api, &new.role_ids, false).await?;
    // Asked before the hash is computed, which is expensive on purpose. The unique index still
    // decides: of two requests for one name the store lets one through.
    if let Some(holder) = api.users.find_by_username(&new.username).await? {
        return Err(name_taken(holder.source));
    }
    let hash = api.accounts.hash(&new.password).await?;
    let account = NewUser {
        username: new.username,
        source: UserSource::Local,
        issuer: None,
        subject: None,
        email: new.email,
        display_name: new.display_name,
        password_hash: Some(hash),
    };
    let created = api.users.create_with_roles(&account, &new.role_ids).await?;
    let user = match created {
        UserCreation::Created(user) => user,
        UserCreation::NameTaken(holder) => return Err(name_taken(holder)),
        UserCreation::UnknownRole(_) => return Err(unknown_role()),
    };
    let detail = json!({
        "id": user.id,
        "source": source_name(user.source),
        "enabled": user.enabled,
        "roles": roles,
    });
    let kind = AuditKind::RbacChange;
    record(&api, &caller, kind, "user.create", &user, detail).await?;
    let mut response = view::respond(&api, user.id, StatusCode::CREATED).await?;
    if let Ok(value) = HeaderValue::from_str(&format!("{PATH}/{}", user.id)) {
        response.headers_mut().insert(LOCATION, value);
    }
    Ok(response)
}

/// What the store made of a write that expected the state the caller read.
fn written(outcome: UserWrite) -> Result<(), ApiError> {
    match outcome {
        UserWrite::Written => Ok(()),
        UserWrite::Stale => Err(if_match::stale(RESOURCE)),
        UserWrite::LastAdmin => Err(ApiError::last_admin()),
        UserWrite::UnknownRole(_) => Err(unknown_role()),
    }
}

fn changed_fields(before: &UserProfile, after: &UserProfile) -> Vec<&'static str> {
    [
        ("display_name", before.display_name != after.display_name),
        ("email", before.email != after.email),
        ("enabled", before.enabled != after.enabled),
    ]
    .into_iter()
    .filter_map(|(field, differs)| differs.then_some(field))
    .collect()
}

/// The body is read after the account and its version, so it is no extractor of this handler.
/// A patch that changes nothing writes nothing: no record, and the sessions go on.
pub(super) async fn patch(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<UserPath>,
    request: Request,
) -> Result<Response, ApiError> {
    let current = view::load(&api, path.user_id).await?;
    let seen = current.state();
    if_match::require(request.headers(), &view::tag(&seen), RESOURCE)?;
    let ApiJson(body) = ApiJson::<Value>::from_request(request, &()).await?;
    let patch = ProfilePatch::parse(&body)?;
    if current.is_external() && patch.names_profile() {
        return Err(ApiError::external_identity());
    }
    let next = patch.applied_to(&seen.profile);
    let id = current.user.id;
    if next == seen.profile {
        return view::respond(&api, id, StatusCode::OK).await;
    }
    if is_self(&caller, &current.user) && seen.profile.enabled && !next.enabled {
        return Err(ApiError::cannot_modify_self());
    }
    let cut = api.accounts.cut();
    let outcome = api.users.edit_seen(id, &seen, &next, cut).await;
    written(outcome.map_err(gone)?)?;
    api.accounts.forget(id).await;
    let detail = json!({
        "id": id,
        "changed": changed_fields(&seen.profile, &next),
        "enabled": next.enabled,
        "previous_enabled": seen.profile.enabled,
    });
    let kind = AuditKind::RbacChange;
    record(&api, &caller, kind, "user.update", &current.user, detail).await?;
    view::respond(&api, id, StatusCode::OK).await
}

/// Replaces the rows of origin `manual`. The rows a group mapping wrote are not touched.
pub(super) async fn set_roles(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<UserPath>,
    request: Request,
) -> Result<Response, ApiError> {
    let current = view::load(&api, path.user_id).await?;
    let seen = current.state();
    if_match::require(request.headers(), &view::tag(&seen), RESOURCE)?;
    let ApiJson(body) = ApiJson::<Value>::from_request(request, &()).await?;
    let ids = role_ids(&body)?;
    let names = assignable(&api, &ids, current.is_external()).await?;
    let id = current.user.id;
    let mut previous = current.manual_names();
    previous.sort_unstable();
    if previous == names {
        return view::respond(&api, id, StatusCode::OK).await;
    }
    let keeps_admin = names.iter().any(|name| name == ROLE_NX_ADMIN);
    if is_self(&caller, &current.user) && current.is_manual_admin() && !keeps_admin {
        return Err(ApiError::cannot_modify_self());
    }
    let outcome = api.users.set_manual_roles_seen(id, &seen, &ids).await;
    written(outcome.map_err(gone)?)?;
    api.accounts.forget(id).await;
    let detail = json!({ "id": id, "roles": names, "previous_roles": previous });
    let kind = AuditKind::RbacChange;
    record(&api, &caller, kind, "user.roles_set", &current.user, detail).await?;
    view::respond(&api, id, StatusCode::OK).await
}
