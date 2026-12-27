//! Content selectors: `/api/v1/content-selectors`, administrators only.
//!
//! This file holds the stored selectors: list, read, create, replace and delete. The helpers of
//! the editor (`language`, `validate`, `test`) are in [`helpers`], `preview` is in [`preview`],
//! and what all of them know about an expression is in [`expression`].
//!
//! A change reaches the authorizer through the invalidation the store publishes with it, so it
//! decides the next request. A node that misses the message follows within the 60 seconds after
//! which its caches expire.

use std::collections::HashMap;

use axum::Json;
use axum::extract::State;
use axum::http::header::{ETAG, IF_MATCH, LOCATION};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::{HeaderMap, HeaderValue, StatusCode};
use rustryx_api::{
    AdminGrant, ApiError, ApiJson, ApiPath, Authorized, Dependent, ErrorDetails, FieldError,
    Requires, RouteSet,
};
use rustryx_core::audit::AuditKind;
use rustryx_core::error::StoreError;
use rustryx_core::identity::{ContentSelector, PrivilegeGrant};
use rustryx_core::ids::{ContentSelectorId, PrivilegeId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::CatalogApi;
use crate::wiring::if_match;
use crate::wiring::mutation_audit::{AuditedCaller, Change};

mod expression;
mod helpers;
mod preview;

const PATH: &str = "/api/v1/content-selectors";
/// How the refusals of `If-Match` name the object.
const RESOURCE: &str = "content selector";
/// `maxLength` of `name` in `ContentSelectorInput`.
const MAX_NAME_CHARS: usize = 128;
/// `maxLength` of `description` in `ContentSelectorInput`.
const MAX_DESCRIPTION_CHARS: usize = 1024;

/// Adds the routes of this area.
pub(super) fn mount(routes: RouteSet, state: &CatalogApi) -> RouteSet {
    routes
        .route(
            PATH,
            Requires::Admin,
            get(list).post(create).with_state(state.clone()),
        )
        .route(
            "/api/v1/content-selectors/language",
            Requires::Admin,
            get(helpers::language),
        )
        .route(
            "/api/v1/content-selectors/validate",
            Requires::Admin,
            post(helpers::validate),
        )
        .route(
            "/api/v1/content-selectors/test",
            Requires::Admin,
            post(helpers::test),
        )
        .route(
            "/api/v1/content-selectors/preview",
            Requires::Admin,
            post(preview::preview).with_state(state.clone()),
        )
        .route(
            "/api/v1/content-selectors/{selector_id}",
            Requires::Admin,
            get(get_one)
                .put(replace)
                .delete(remove)
                .with_state(state.clone()),
        )
}

#[derive(Debug, Deserialize)]
struct SelectorPath {
    selector_id: ContentSelectorId,
}

/// `ContentSelectorInput` of the contract.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectorInput {
    name: String,
    #[serde(default)]
    description: String,
    expression: String,
}

impl SelectorInput {
    /// Everything the store would refuse is refused here: past this check its `Conflict` can only
    /// mean a taken name.
    fn check(&self) -> Result<(), ApiError> {
        let problems: Vec<_> = [self.name_problem(), self.description_problem()]
            .into_iter()
            .flatten()
            .collect();
        if !problems.is_empty() {
            return Err(ApiError::bad_request(
                "invalid_input",
                "The content selector is not valid",
            )
            .with_details(ErrorDetails::new().with_fields(problems)));
        }
        expression::compile(&self.expression)
            .map(drop)
            .map_err(|error| expression::refusal(&error))
    }

    fn name_problem(&self) -> Option<FieldError> {
        let (code, message) = if self.name.trim().is_empty() {
            ("required", "The name must not be empty")
        } else if self.name.chars().count() > MAX_NAME_CHARS {
            ("too_long", "The name may have at most 128 characters")
        } else if self.name.chars().any(char::is_control) {
            (
                "invalid_characters",
                "The name must not hold control characters",
            )
        } else {
            return None;
        };
        Some(FieldError::new("/name", code, message))
    }

    fn description_problem(&self) -> Option<FieldError> {
        let (code, message) = if self.description.chars().count() > MAX_DESCRIPTION_CHARS {
            (
                "too_long",
                "The description may have at most 1024 characters",
            )
        } else if self.description.contains('\0') {
            // PostgreSQL stores every character but this one.
            (
                "invalid_characters",
                "The description must not hold a null character",
            )
        } else {
            return None;
        };
        Some(FieldError::new("/description", code, message))
    }
}

/// `ContentSelectorView` of the contract.
#[derive(Debug, Serialize)]
struct SelectorView {
    #[serde(flatten)]
    selector: ContentSelector,
    used_by_privileges: Vec<PrivilegeUser>,
}

#[derive(Debug, Serialize)]
struct PrivilegeUser {
    id: PrivilegeId,
    name: String,
}

/// The privileges that grant through a selector, by selector.
async fn users_by_selector(
    api: &CatalogApi,
) -> Result<HashMap<ContentSelectorId, Vec<PrivilegeUser>>, ApiError> {
    let mut users: HashMap<_, Vec<_>> = HashMap::new();
    for privilege in api.privileges.list().await? {
        if let PrivilegeGrant::RepositoryContentSelector { selector_id, .. } = privilege.grant {
            users.entry(selector_id).or_default().push(PrivilegeUser {
                id: privilege.id,
                name: privilege.name,
            });
        }
    }
    Ok(users)
}

async fn users_of(api: &CatalogApi, id: ContentSelectorId) -> Result<Vec<PrivilegeUser>, ApiError> {
    Ok(users_by_selector(api)
        .await?
        .remove(&id)
        .unwrap_or_default())
}

fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "content_selector_not_found",
        "The content selector does not exist",
    )
}

async fn load(api: &CatalogApi, id: ContentSelectorId) -> Result<ContentSelector, ApiError> {
    api.selectors.get(id).await?.ok_or_else(not_found)
}

/// The entity tag: the writable state, so neither the change time nor the users are in it.
fn tag(selector: &ContentSelector) -> String {
    let writable = json!([selector.name, selector.description, selector.expression]);
    if_match::content_tag(writable.to_string().as_bytes())
}

/// The selector as it is stored now. The store may round the change time, so an answer never
/// shows the value that was sent to it.
async fn respond(
    api: &CatalogApi,
    id: ContentSelectorId,
    status: StatusCode,
) -> Result<Response, ApiError> {
    let selector = load(api, id).await?;
    let etag = tag(&selector);
    let view = SelectorView {
        used_by_privileges: users_of(api, id).await?,
        selector,
    };
    let mut response = (status, Json(view)).into_response();
    if let Ok(value) = HeaderValue::from_str(&etag) {
        response.headers_mut().insert(ETAG, value);
    }
    Ok(response)
}

fn write_refusal(error: StoreError) -> ApiError {
    match error {
        StoreError::Conflict(_) => ApiError::new(
            StatusCode::CONFLICT,
            "already_exists",
            "A content selector with this name already exists",
        ),
        StoreError::NotFound(_) => not_found(),
        other => other.into(),
    }
}

fn in_use(users: Vec<PrivilegeUser>) -> ApiError {
    ApiError::resource_in_use(
        users
            .into_iter()
            .map(|user| Dependent::new("privilege", user.name).with_id(user.id.as_uuid()))
            .collect(),
    )
}

async fn record(
    api: &CatalogApi,
    caller: &AuditedCaller,
    action: &'static str,
    selector: &ContentSelector,
    detail: Value,
) -> Result<(), ApiError> {
    let change = Change::new(AuditKind::RbacChange, action, selector.name.as_str());
    caller
        .record(
            api.audit.as_ref(),
            api.clock.now(),
            change.with_detail(detail),
        )
        .await
        .map_err(ApiError::from)
}

async fn list(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
) -> Result<Json<Value>, ApiError> {
    let mut users = users_by_selector(&api).await?;
    let items: Vec<_> = api
        .selectors
        .list()
        .await?
        .into_iter()
        .map(|selector| SelectorView {
            used_by_privileges: users.remove(&selector.id).unwrap_or_default(),
            selector,
        })
        .collect();
    Ok(Json(json!({ "items": items, "next": null })))
}

async fn get_one(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    ApiPath(path): ApiPath<SelectorPath>,
) -> Result<Response, ApiError> {
    respond(&api, path.selector_id, StatusCode::OK).await
}

async fn create(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    ApiJson(input): ApiJson<SelectorInput>,
) -> Result<Response, ApiError> {
    input.check()?;
    let selector = ContentSelector {
        id: ContentSelectorId::generate(),
        name: input.name,
        description: input.description,
        expression: input.expression,
        updated_at: api.clock.now(),
    };
    api.selectors
        .create(&selector)
        .await
        .map_err(write_refusal)?;
    let detail = json!({ "id": selector.id, "expression": selector.expression });
    record(&api, &caller, "content_selector.create", &selector, detail).await?;
    let mut response = respond(&api, selector.id, StatusCode::CREATED).await?;
    if let Ok(value) = HeaderValue::from_str(&format!("{PATH}/{}", selector.id)) {
        response.headers_mut().insert(LOCATION, value);
    }
    Ok(response)
}

async fn replace(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    headers: HeaderMap,
    ApiPath(path): ApiPath<SelectorPath>,
    ApiJson(input): ApiJson<SelectorInput>,
) -> Result<Response, ApiError> {
    let current = load(&api, path.selector_id).await?;
    if_match::require(&headers, &tag(&current), RESOURCE)?;
    input.check()?;
    // The authorizer keeps compiled programs by change time, so the time moves with every edit,
    // also when the clock stands still or went back.
    let after_current = current.updated_at + time::Duration::microseconds(1);
    let next = ContentSelector {
        id: current.id,
        name: input.name,
        description: input.description,
        expression: input.expression,
        updated_at: api.clock.now().max(after_current),
    };
    // The store compares the change time inside the write: of two requests that passed the
    // check above with the same state, the second finds it moved.
    let seen = current.updated_at;
    let written = api.selectors.update_seen(&next, seen).await;
    if !written.map_err(write_refusal)? {
        return Err(if_match::stale(RESOURCE));
    }
    let detail = update_detail(&current, &next);
    record(&api, &caller, "content_selector.update", &next, detail).await?;
    respond(&api, next.id, StatusCode::OK).await
}

fn update_detail(before: &ContentSelector, after: &ContentSelector) -> Value {
    let changed: Vec<_> = [
        ("name", before.name != after.name),
        ("description", before.description != after.description),
        ("expression", before.expression != after.expression),
    ]
    .into_iter()
    .filter_map(|(field, differs)| differs.then_some(field))
    .collect();
    json!({
        "id": after.id,
        "changed": changed,
        "previous_name": before.name,
        "expression": after.expression,
        "previous_expression": before.expression,
    })
}

async fn remove(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    headers: HeaderMap,
    ApiPath(path): ApiPath<SelectorPath>,
) -> Result<StatusCode, ApiError> {
    let current = load(&api, path.selector_id).await?;
    if_match::check_if_present(&headers, &tag(&current), RESOURCE)?;
    let users = users_of(&api, current.id).await?;
    if !users.is_empty() {
        return Err(in_use(users));
    }
    // A caller that named a version deletes that version only; one that named none asked for
    // the selector to go, whatever it holds.
    let deleted = if headers.contains_key(IF_MATCH) {
        api.selectors
            .delete_seen(current.id, current.updated_at)
            .await
    } else {
        api.selectors.delete(current.id).await.map(|()| true)
    };
    match deleted {
        Ok(true) => {}
        Ok(false) => return Err(if_match::stale(RESOURCE)),
        Err(StoreError::NotFound(_)) => return Err(not_found()),
        // A privilege took the selector after the check above.
        Err(StoreError::Conflict(_)) => return Err(in_use(users_of(&api, current.id).await?)),
        Err(error) => return Err(error.into()),
    }
    let detail = json!({ "id": current.id, "expression": current.expression });
    record(&api, &caller, "content_selector.delete", &current, detail).await?;
    Ok(StatusCode::NO_CONTENT)
}
