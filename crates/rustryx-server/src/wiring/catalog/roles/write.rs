//! The writes that take a body: create and replace.

use axum::extract::{FromRequest, Request, State};
use axum::http::header::LOCATION;
use axum::response::Response;
use http::{HeaderValue, StatusCode};
use rustryx_api::{AdminGrant, ApiError, ApiJson, ApiPath, Authorized};
use rustryx_core::identity::{PrivilegeGrant, ROLE_NX_ADMIN, ROLE_NX_ANONYMOUS, Role};
use rustryx_core::ids::RoleId;
use rustryx_core::ports::{RoleCreation, RoleState, RoleWrite};
use serde_json::{Value, json};

use super::input::RoleInput;
use super::view::Stored;
use super::{PATH, RESOURCE, RolePath, gone, record, view};
use crate::wiring::catalog::CatalogApi;
use crate::wiring::catalog::users::input::invalid_field;
use crate::wiring::if_match;
use crate::wiring::mutation_audit::AuditedCaller;

const PRIVILEGES: &str = "/privilege_ids";
const NESTED: &str = "/nested_role_ids";

fn unknown_privilege() -> ApiError {
    invalid_field(PRIVILEGES, "unknown", "A privilege does not exist")
}

fn unknown_role() -> ApiError {
    invalid_field(NESTED, "unknown", "A role does not exist")
}

fn name_taken() -> ApiError {
    let message = "A role with this name already exists";
    ApiError::new(StatusCode::CONFLICT, "already_exists", message)
}

/// The names of what a role is to refer to, each list in the order of the names.
struct Referred {
    privileges: Vec<String>,
    nested: Vec<String>,
}

/// What `input` refers to, which must all exist and be open to a custom role. The store checks
/// the existence again inside the write. The two bans need no second check there: what they
/// name is built in, so neither its grant nor its name ever changes.
async fn referred(api: &CatalogApi, input: &RoleInput) -> Result<Referred, ApiError> {
    let mut privileges = Vec::with_capacity(input.privilege_ids.len());
    for id in &input.privilege_ids {
        let found = api.privileges.get(*id).await?;
        let privilege = found.ok_or_else(unknown_privilege)?;
        // Whatever its name is: the grant of everything belongs to `nx-admin` alone, and who
        // administers is decided by holding that role, not by a role that copies its privilege.
        if privilege.grant == PrivilegeGrant::Admin {
            let message = "The privilege that grants everything belongs to nx-admin alone";
            return Err(invalid_field(PRIVILEGES, "not_attachable", message));
        }
        privileges.push(privilege.name);
    }
    let mut nested = Vec::with_capacity(input.nested_role_ids.len());
    for id in &input.nested_role_ids {
        let role = api.roles.get(*id).await?.ok_or_else(unknown_role)?;
        if role.builtin && (role.name == ROLE_NX_ADMIN || role.name == ROLE_NX_ANONYMOUS) {
            let message = "nx-admin and nx-anonymous cannot be nested in another role";
            return Err(invalid_field(NESTED, "not_nestable", message));
        }
        nested.push(role.name);
    }
    privileges.sort_unstable();
    nested.sort_unstable();
    Ok(Referred { privileges, nested })
}

/// The role a body describes. It is never built in, whatever the body says.
fn role_of(id: RoleId, input: RoleInput) -> Role {
    Role {
        id,
        name: input.name,
        description: input.description,
        builtin: false,
        privilege_ids: input.privilege_ids,
        nested_role_ids: input.nested_role_ids,
    }
}

pub(super) async fn create(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    ApiJson(body): ApiJson<Value>,
) -> Result<Response, ApiError> {
    let input = RoleInput::parse(&body)?;
    let referred = referred(&api, &input).await?;
    let role = role_of(RoleId::generate(), input);
    match api.roles.create_checked(&role).await? {
        RoleCreation::Created => {}
        RoleCreation::NameTaken => return Err(name_taken()),
        RoleCreation::Cycle => return Err(ApiError::role_cycle()),
        RoleCreation::UnknownPrivilege(_) => return Err(unknown_privilege()),
        RoleCreation::UnknownRole(_) => return Err(unknown_role()),
    }
    // Nobody holds a role that did not exist: no caller's rights change with this write.
    let detail = json!({
        "id": role.id,
        "privileges": referred.privileges,
        "nested_roles": referred.nested,
    });
    record(&api, &caller, "role.create", &role.name, detail).await?;
    let mut response = view::respond(&api, role.id, StatusCode::CREATED).await?;
    if let Ok(value) = HeaderValue::from_str(&format!("{PATH}/{}", role.id)) {
        response.headers_mut().insert(LOCATION, value);
    }
    Ok(response)
}

/// What the store made of a replacement that expected the state the caller read.
fn written(outcome: RoleWrite) -> Result<(), ApiError> {
    match outcome {
        RoleWrite::Written => Ok(()),
        RoleWrite::Stale => Err(if_match::stale(RESOURCE)),
        RoleWrite::Builtin => Err(ApiError::builtin_read_only()),
        RoleWrite::NameTaken => Err(name_taken()),
        RoleWrite::Cycle => Err(ApiError::role_cycle()),
        RoleWrite::UnknownPrivilege(_) => Err(unknown_privilege()),
        RoleWrite::UnknownRole(_) => Err(unknown_role()),
    }
}

/// What the record of a replacement says: which parts differ, and the names before and after.
fn change_detail(current: &Stored, next: &RoleState, referred: &Referred) -> Value {
    let seen = current.state();
    let changed: Vec<&str> = [
        ("name", seen.name != next.name),
        ("description", seen.description != next.description),
        ("privileges", seen.privilege_ids != next.privilege_ids),
        ("nested_roles", seen.nested_role_ids != next.nested_role_ids),
    ]
    .into_iter()
    .filter_map(|(part, differs)| differs.then_some(part))
    .collect();
    json!({
        "id": current.role.id,
        "changed": changed,
        "previous_name": seen.name,
        "privileges": referred.privileges,
        "previous_privileges": current.privilege_names(),
        "nested_roles": referred.nested,
        "previous_nested_roles": current.nested_names(),
    })
}

/// The body is read after the role and its version, so it is no extractor of this handler.
/// A replacement that changes nothing writes nothing: no record, and nothing is forgotten.
pub(super) async fn replace(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<RolePath>,
    request: Request,
) -> Result<Response, ApiError> {
    let current = view::load(&api, path.role_id).await?;
    let seen = current.state();
    if_match::require(request.headers(), &view::tag(&seen), RESOURCE)?;
    let ApiJson(body) = ApiJson::<Value>::from_request(request, &()).await?;
    let input = RoleInput::parse(&body)?;
    let referred = referred(&api, &input).await?;
    if current.role.builtin {
        return Err(ApiError::builtin_read_only());
    }
    let id = current.role.id;
    let next = role_of(id, input);
    let state = RoleState::of(&next);
    if state == seen {
        return view::respond(&api, id, StatusCode::OK).await;
    }
    let outcome = api.roles.replace_seen(&next, &seen).await;
    written(outcome.map_err(gone)?)?;
    api.accounts.forget_rights();
    let detail = change_detail(&current, &state, &referred);
    record(&api, &caller, "role.update", &next.name, detail).await?;
    view::respond(&api, id, StatusCode::OK).await
}
