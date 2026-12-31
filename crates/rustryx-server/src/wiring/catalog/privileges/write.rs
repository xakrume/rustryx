//! The writes that take a body: create and replace.

use axum::extract::{FromRequest, Request, State};
use axum::http::header::LOCATION;
use axum::response::Response;
use http::{HeaderValue, StatusCode};
use rustryx_api::{AdminGrant, ApiError, ApiJson, ApiPath, Authorized};
use rustryx_core::identity::Privilege;
use rustryx_core::ids::PrivilegeId;
use rustryx_core::ports::role_admin::selector_of;
use rustryx_core::ports::{PrivilegeCreation, PrivilegeState, PrivilegeWrite};
use serde_json::{Value, json};

use super::input::PrivilegeInput;
use super::{PATH, PrivilegePath, RESOURCE, gone, view};
use crate::wiring::catalog::CatalogApi;
use crate::wiring::catalog::roles::record;
use crate::wiring::catalog::users::input::invalid_field;
use crate::wiring::if_match;
use crate::wiring::mutation_audit::AuditedCaller;

fn unknown_selector() -> ApiError {
    let message = "The content selector does not exist";
    invalid_field("/grant/selector_id", "unknown", message)
}

fn name_taken() -> ApiError {
    let message = "A privilege with this name already exists";
    ApiError::new(StatusCode::CONFLICT, "already_exists", message)
}

/// The privilege a body describes. It is never built in, whatever the body says. The selector
/// of its grant must exist; the store checks that again inside the write.
async fn privilege_of(
    api: &CatalogApi,
    id: PrivilegeId,
    input: PrivilegeInput,
) -> Result<Privilege, ApiError> {
    if let Some(selector) = selector_of(&input.grant) {
        let found = api.selectors.get(selector).await?;
        found.ok_or_else(unknown_selector)?;
    }
    Ok(Privilege {
        id,
        name: input.name,
        description: input.description,
        builtin: false,
        grant: input.grant,
        actions: input.actions,
    })
}

pub(super) async fn create(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    ApiJson(body): ApiJson<Value>,
) -> Result<Response, ApiError> {
    let input = PrivilegeInput::parse(&body)?;
    let privilege = privilege_of(&api, PrivilegeId::generate(), input).await?;
    match api.privileges.create_checked(&privilege).await? {
        PrivilegeCreation::Created => {}
        PrivilegeCreation::NameTaken => return Err(name_taken()),
        PrivilegeCreation::UnknownSelector => return Err(unknown_selector()),
    }
    // No role holds a privilege that did not exist: no caller's rights change with this write.
    let detail = json!({
        "id": privilege.id,
        "grant": privilege.grant,
        "actions": privilege.actions,
    });
    record(&api, &caller, "privilege.create", &privilege.name, detail).await?;
    let id = privilege.id;
    let mut response = view::respond(&api, id, StatusCode::CREATED).await?;
    if let Ok(value) = HeaderValue::from_str(&format!("{PATH}/{id}")) {
        response.headers_mut().insert(LOCATION, value);
    }
    Ok(response)
}

/// What the store made of a replacement that expected the state the caller read.
fn written(outcome: PrivilegeWrite) -> Result<(), ApiError> {
    match outcome {
        PrivilegeWrite::Written => Ok(()),
        PrivilegeWrite::Stale => Err(if_match::stale(RESOURCE)),
        PrivilegeWrite::Builtin => Err(ApiError::builtin_read_only()),
        PrivilegeWrite::NameTaken => Err(name_taken()),
        PrivilegeWrite::UnknownSelector => Err(unknown_selector()),
    }
}

/// What the record of a replacement says: which parts differ, and the grant and the actions
/// before and after.
fn change_detail(id: PrivilegeId, seen: &PrivilegeState, next: &PrivilegeState) -> Value {
    let changed: Vec<&str> = [
        ("name", seen.name != next.name),
        ("description", seen.description != next.description),
        ("grant", seen.grant != next.grant),
        ("actions", seen.actions != next.actions),
    ]
    .into_iter()
    .filter_map(|(part, differs)| differs.then_some(part))
    .collect();
    json!({
        "id": id,
        "changed": changed,
        "previous_name": seen.name,
        "grant": next.grant,
        "previous_grant": seen.grant,
        "actions": next.actions,
        "previous_actions": seen.actions,
    })
}

/// The body is read after the privilege and its version, so it is no extractor of this handler.
/// A replacement that changes nothing writes nothing: no record, and nothing is forgotten.
pub(super) async fn replace(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<PrivilegePath>,
    request: Request,
) -> Result<Response, ApiError> {
    let current = view::load(&api, path.privilege_id).await?;
    let seen = PrivilegeState::of(&current);
    if_match::require(request.headers(), &view::tag(&seen), RESOURCE)?;
    let ApiJson(body) = ApiJson::<Value>::from_request(request, &()).await?;
    let input = PrivilegeInput::parse(&body)?;
    let id = current.id;
    let next = privilege_of(&api, id, input).await?;
    if current.builtin {
        return Err(ApiError::builtin_read_only());
    }
    let state = PrivilegeState::of(&next);
    if state == seen {
        return view::respond(&api, id, StatusCode::OK).await;
    }
    let outcome = api.privileges.replace_seen(&next, &seen).await;
    written(outcome.map_err(gone)?)?;
    api.accounts.forget_rights();
    let detail = change_detail(id, &seen, &state);
    record(&api, &caller, "privilege.update", &next.name, detail).await?;
    view::respond(&api, id, StatusCode::OK).await
}
