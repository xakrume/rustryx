//! What a privilege looks like in an answer: `Privilege` and `PrivilegeView` of the contract,
//! and the entity tag.

use std::collections::HashMap;

use axum::response::Response;
use http::StatusCode;
use rustryx_api::ApiError;
use rustryx_core::identity::{Privilege, RoleRef};
use rustryx_core::ids::{ContentSelectorId, PrivilegeId};
use rustryx_core::ports::PrivilegeState;
use rustryx_core::ports::role_admin::selector_of;
use serde_json::{Value, json};

use super::not_found;
use crate::wiring::catalog::CatalogApi;
use crate::wiring::catalog::roles::view::tagged;
use crate::wiring::if_match;

/// The privilege as it is stored now, or 404.
pub(super) async fn load(api: &CatalogApi, id: PrivilegeId) -> Result<Privilege, ApiError> {
    api.privileges.get(id).await?.ok_or_else(not_found)
}

/// The entity tag: the writable state. The roles that hold the privilege are not in it.
pub(super) fn tag(state: &PrivilegeState) -> String {
    let writable = json!([state.name, state.description, state.grant, state.actions]);
    if_match::content_tag(writable.to_string().as_bytes())
}

/// `Privilege` of the contract. The actions are in the order of the contract, whatever order
/// they were stored in.
pub(in crate::wiring::catalog) fn privilege_json(privilege: &Privilege) -> Value {
    let state = PrivilegeState::of(privilege);
    json!({
        "id": privilege.id,
        "name": privilege.name,
        "description": privilege.description,
        "builtin": privilege.builtin,
        "grant": state.grant,
        "actions": state.actions,
    })
}

/// `PrivilegeView` of the contract: the privilege, the roles that hold it themselves, and the
/// name of its selector.
fn privilege_view(
    privilege: &Privilege,
    roles: &[RoleRef],
    selectors: &HashMap<ContentSelectorId, String>,
) -> Value {
    let mut view = privilege_json(privilege);
    let roles: Vec<Value> = roles
        .iter()
        .map(|role| json!({ "id": role.id, "name": role.name }))
        .collect();
    let selector = selector_of(&privilege.grant).and_then(|id| {
        let name = selectors.get(&id)?;
        Some(json!({ "id": id, "name": name }))
    });
    view["roles"] = json!(roles);
    view["selector"] = selector.unwrap_or(Value::Null);
    view
}

/// The names of the selectors `privileges` go through. One selector is read by its id; for
/// more, all of them are read at once, which is one read whatever the page holds.
async fn selector_names(
    api: &CatalogApi,
    privileges: &[Privilege],
) -> Result<HashMap<ContentSelectorId, String>, ApiError> {
    let mut wanted: Vec<ContentSelectorId> = privileges
        .iter()
        .filter_map(|privilege| selector_of(&privilege.grant))
        .collect();
    wanted.sort_unstable();
    wanted.dedup();
    let found = match wanted.as_slice() {
        [] => Vec::new(),
        [id] => api.selectors.get(*id).await?.into_iter().collect(),
        _ => api.selectors.list().await?,
    };
    let named = found
        .into_iter()
        .map(|selector| (selector.id, selector.name));
    Ok(named.collect())
}

/// The views of `privileges`, with their roles and their selectors read for all at once.
pub(super) async fn views(
    api: &CatalogApi,
    privileges: &[Privilege],
) -> Result<Vec<Value>, ApiError> {
    let ids: Vec<PrivilegeId> = privileges.iter().map(|privilege| privilege.id).collect();
    let roles = api.privileges.roles_of_many(&ids).await?;
    let selectors = selector_names(api, privileges).await?;
    let views = privileges.iter().map(|privilege| {
        let roles = roles.get(&privilege.id).map_or(&[][..], Vec::as_slice);
        privilege_view(privilege, roles, &selectors)
    });
    Ok(views.collect())
}

/// The privilege as it is stored now, with its entity tag. An answer never shows what was sent.
pub(super) async fn respond(
    api: &CatalogApi,
    id: PrivilegeId,
    status: StatusCode,
) -> Result<Response, ApiError> {
    let privilege = load(api, id).await?;
    let etag = tag(&PrivilegeState::of(&privilege));
    let mut views = views(api, std::slice::from_ref(&privilege)).await?;
    let view = views.pop().unwrap_or(Value::Null);
    Ok(tagged(status, view, &etag))
}
