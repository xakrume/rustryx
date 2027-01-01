//! What a role looks like in an answer: `RoleView` of the contract, and its entity tag.

use axum::Json;
use axum::http::header::ETAG;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode};
use rustryx_api::ApiError;
use rustryx_core::identity::Role;
use rustryx_core::ids::RoleId;
use rustryx_core::ports::{RoleState, RoleUsage};
use serde_json::{Value, json};

use super::not_found;
use crate::wiring::catalog::CatalogApi;
use crate::wiring::if_match;

/// A role with what it refers to and how much it is used.
pub(super) struct Stored {
    pub(super) role: Role,
    pub(super) usage: RoleUsage,
}

impl Stored {
    /// The writable state: what the entity tag is made of and what a write expects to find.
    pub(super) fn state(&self) -> RoleState {
        RoleState::of(&self.role)
    }

    /// The names of the privileges of the role itself, in the order of the names.
    pub(super) fn privilege_names(&self) -> Vec<&str> {
        let privileges = self.usage.privileges.iter();
        privileges
            .map(|privilege| privilege.name.as_str())
            .collect()
    }

    /// The names of the roles nested in it, in the order of the names.
    pub(super) fn nested_names(&self) -> Vec<&str> {
        let nested = self.usage.nested_roles.iter();
        nested.map(|role| role.name.as_str()).collect()
    }
}

/// The role as it is stored now, or 404.
pub(super) async fn load(api: &CatalogApi, id: RoleId) -> Result<Stored, ApiError> {
    let role = api.roles.get(id).await?.ok_or_else(not_found)?;
    let mut usage = api.roles.usage_of_many(&[id]).await?;
    // No entry: the role was deleted between the two reads.
    let usage = usage.remove(&id).ok_or_else(not_found)?;
    Ok(Stored { role, usage })
}

/// The entity tag: the writable state, so the accounts and the groups that hold the role are
/// not in it.
pub(super) fn tag(state: &RoleState) -> String {
    let privileges: Vec<String> = state
        .privilege_ids
        .iter()
        .map(ToString::to_string)
        .collect();
    let nested: Vec<String> = state
        .nested_role_ids
        .iter()
        .map(ToString::to_string)
        .collect();
    let writable = json!([state.name, state.description, privileges, nested]);
    if_match::content_tag(writable.to_string().as_bytes())
}

/// `RoleView` of the contract. The ids are in the order of the ids, the names in the order of
/// the names: neither depends on what the write said first.
pub(super) fn role_view(stored: &Stored) -> Value {
    let (role, usage) = (&stored.role, &stored.usage);
    let state = stored.state();
    let privileges: Vec<Value> = usage
        .privileges
        .iter()
        .map(|p| json!({ "id": p.id, "name": p.name, "builtin": p.builtin }))
        .collect();
    let nested: Vec<Value> = usage
        .nested_roles
        .iter()
        .map(|nested| json!({ "id": nested.id, "name": nested.name }))
        .collect();
    json!({
        "id": role.id,
        "name": role.name,
        "description": role.description,
        "builtin": role.builtin,
        "privilege_ids": state.privilege_ids,
        "nested_role_ids": state.nested_role_ids,
        "privileges": privileges,
        "nested_roles": nested,
        "assigned_users": usage.assigned_users,
        "mapped_groups": usage.mapped_groups,
    })
}

/// The views of one page, with the usage of all its roles read at once.
pub(super) async fn page_views(api: &CatalogApi, roles: Vec<Role>) -> Result<Vec<Value>, ApiError> {
    let ids: Vec<RoleId> = roles.iter().map(|role| role.id).collect();
    let mut usage = api.roles.usage_of_many(&ids).await?;
    let stored = roles.into_iter().map(|role| {
        let usage = usage.remove(&role.id).unwrap_or_default();
        role_view(&Stored { role, usage })
    });
    Ok(stored.collect())
}

/// An answer with its entity tag.
pub(in crate::wiring::catalog) fn tagged(status: StatusCode, body: Value, etag: &str) -> Response {
    let mut response = (status, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(etag) {
        response.headers_mut().insert(ETAG, value);
    }
    response
}

/// The role as it is stored now, with its entity tag. An answer never shows what was sent.
pub(super) async fn respond(
    api: &CatalogApi,
    id: RoleId,
    status: StatusCode,
) -> Result<Response, ApiError> {
    let stored = load(api, id).await?;
    Ok(tagged(status, role_view(&stored), &tag(&stored.state())))
}
