//! Project robots and the robot half of `/api/v1/api-tokens` (TEN-04).
//!
//! Creating a robot returns the secret once. Later reads return the name, the scopes, the
//! expiry and the state. The display name is `robot+<project>+<short name>`. A disabled
//! robot is refused; a robot past its expiry is HTTP 401.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, ETAG, LOCATION};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::{HeaderValue, StatusCode};
use rustryx_api::{
    ApiError, ApiJson, ApiPath, ApiQuery, Authorized, InteractiveGrant, RequestPrincipal, Requires,
    RouteModule, RouteSet,
};
use rustryx_auth::robots::issue_robot;
use rustryx_core::audit::AuditKind;
use rustryx_core::error::{AuthError, StoreError};
use rustryx_core::identity::{Action, Principal};
use rustryx_core::ids::{ProjectId, RobotTokenId, UserId};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{
    AuditSink, Clock, Decision, PageRequest, ProjectRepo, RbacChecker, RepositoryRepo, RobotFilter,
    RobotTokenRepo, UserRepo,
};
use rustryx_core::project::{Project, ProjectPermission, ProjectVisibility};
use rustryx_core::robot::{NewRobotToken, RobotScopeSet, RobotToken};
use serde::Deserialize;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use super::mutation_audit::{AuditedCaller, Change, Unrecorded};

/// Default lifetime of a robot created through the API.
const DEFAULT_TTL_DAYS: i64 = 30;
/// Longest lifetime a robot may be given.
const MAX_TTL_DAYS: i64 = 365;
/// The prefix of a robot display name.
const NAME_PREFIX: &str = "robot";

/// What the robot routes need.
pub struct RobotsDeps {
    /// Projects, for the name in `robot+<project>+<short>`.
    pub projects: Arc<dyn ProjectRepo>,
    /// Robot tokens.
    pub robots: Arc<dyn RobotTokenRepo>,
    /// Repositories named by a `repo:` scope.
    pub repositories: Arc<dyn RepositoryRepo>,
    /// Creator lookup for the token view.
    pub users: Arc<dyn UserRepo>,
    /// `ManageRobots` in the project, and the whole-repository check for a delegated scope.
    pub rbac: Arc<dyn RbacChecker>,
    /// Token changes.
    pub audit: Arc<dyn AuditSink>,
    /// Wall clock.
    pub clock: Arc<dyn Clock>,
}

/// Routes of project robots.
pub struct RobotsModule {
    api: RobotsApi,
}

impl RobotsModule {
    /// Builds the module.
    #[must_use]
    pub fn new(deps: RobotsDeps) -> Self {
        Self {
            api: RobotsApi(Arc::new(deps)),
        }
    }
}

#[derive(Clone)]
struct RobotsApi(Arc<RobotsDeps>);

impl RouteModule for RobotsModule {
    fn name(&self) -> &'static str {
        "robots"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        let api = self.api.clone();
        routes
            .route(
                "/api/v1/projects/{project_id}/robots",
                Requires::Authenticated,
                get(list_project).with_state(api.clone()),
            )
            .route(
                "/api/v1/projects/{project_id}/robots",
                Requires::Interactive,
                post(create_project).with_state(api.clone()),
            )
            .route(
                "/api/v1/api-tokens",
                Requires::Interactive,
                post(create_token).with_state(api.clone()),
            )
            .route(
                "/api/v1/api-tokens/{token_id}/actions/set-enabled",
                Requires::Authenticated,
                post(set_enabled).with_state(api),
            )
    }
}

#[derive(Debug, Deserialize)]
struct ProjectPath {
    project_id: ProjectId,
}

#[derive(Debug, Deserialize)]
struct TokenPath {
    token_id: RobotTokenId,
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    after: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    name: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    project_id: Option<ProjectId>,
    scopes: Vec<String>,
    #[serde(default)]
    expires_in_days: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetEnabledBody {
    enabled: bool,
}

fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "project_not_found",
        "The project was not found",
    )
}

fn robot_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "token_not_found",
        "The token was not found",
    )
}

async fn may_see(
    api: &RobotsApi,
    principal: &Principal,
    project: &Project,
) -> Result<bool, ApiError> {
    if project.visibility == ProjectVisibility::Public {
        return Ok(true);
    }
    let decision = api
        .0
        .rbac
        .check_project(principal, project.id, ProjectPermission::ViewProject)
        .await?;
    Ok(decision == Decision::Allow)
}

async fn load_visible(
    api: &RobotsApi,
    principal: &Principal,
    id: ProjectId,
) -> Result<Project, ApiError> {
    let project = api.0.projects.get(id).await?.ok_or_else(not_found)?;
    if may_see(api, principal, &project).await? {
        Ok(project)
    } else {
        Err(not_found())
    }
}

async fn allowed(
    api: &RobotsApi,
    principal: &Principal,
    project: ProjectId,
    permission: ProjectPermission,
) -> Result<bool, ApiError> {
    if api.0.rbac.is_admin(principal).await? {
        return Ok(true);
    }
    let decision = api
        .0
        .rbac
        .check_project(principal, project, permission)
        .await?;
    Ok(decision == Decision::Allow)
}

async fn require_manage(
    api: &RobotsApi,
    principal: &Principal,
    project: ProjectId,
) -> Result<(), ApiError> {
    if allowed(api, principal, project, ProjectPermission::ManageRobots).await? {
        Ok(())
    } else {
        Err(ApiError::forbidden())
    }
}

/// The contract names the project maintainer for the list. The role table gives the
/// maintainer `ManageWebhooks` and keeps `ManageRobots` for the project admin, so either
/// grant is enough to read the robot list.
async fn require_list(
    api: &RobotsApi,
    principal: &Principal,
    project: ProjectId,
) -> Result<(), ApiError> {
    if allowed(api, principal, project, ProjectPermission::ManageRobots).await?
        || allowed(api, principal, project, ProjectPermission::ManageWebhooks).await?
    {
        Ok(())
    } else {
        Err(ApiError::forbidden())
    }
}

fn invalid_input(message: impl Into<String>) -> ApiError {
    ApiError::bad_request("invalid_input", message)
}

fn scope_action(scope: &str) -> Result<Action, ApiError> {
    match scope.rsplit_once(':').map(|(_, action)| action) {
        Some("browse") => Ok(Action::Browse),
        Some("read") => Ok(Action::Read),
        Some("write") => Ok(Action::Write),
        Some("delete") => Ok(Action::Delete),
        _ => Err(invalid_input("a robot scope action cannot be delegated")),
    }
}

/// A project robot may carry only scopes of its own project. A named `repo:` scope is
/// allowed only for a repository of that project, and only when the creator holds that
/// action on the whole repository. `repo:*` is reserved for a node administrator. A robot
/// cannot exceed its creator. Missing, foreign and unheld repositories share one answer,
/// so create is not a name oracle.
async fn scopes_of(
    api: &RobotsApi,
    principal: &Principal,
    project: ProjectId,
    raw: &[String],
) -> Result<RobotScopeSet, ApiError> {
    let scopes = RobotScopeSet::parse(raw).map_err(|error| invalid_input(error.to_string()))?;
    let own = project.as_uuid().to_string();
    let admin = api.0.rbac.is_admin(principal).await?;
    for scope in scopes.as_slice() {
        if let Some(rest) = scope.strip_prefix("project:") {
            let target = rest.split_once(':').map_or("", |(target, _)| target);
            if target != own {
                return Err(invalid_input(
                    "a project robot carries only scopes of its own project",
                ));
            }
            if !holds_project_scope(api, principal, project, scope).await? {
                return Err(invalid_input(
                    "a robot cannot carry a project action its creator does not hold",
                ));
            }
            continue;
        }
        let Some(rest) = scope.strip_prefix("repo:") else {
            return Err(invalid_input(
                "a robot scope must start with repo: or project:",
            ));
        };
        let target = rest.split_once(':').map_or("", |(target, _)| target);
        if target == "*" {
            if !admin {
                return Err(invalid_input(
                    "repo:* may be granted only by a node administrator",
                ));
            }
            continue;
        }
        let name = RepoName::parse(target).map_err(|error| invalid_input(error.to_string()))?;
        let Some(repository) = api.0.repositories.get_by_name(&name).await? else {
            return Err(repo_scope_refused());
        };
        let in_project = repository
            .project
            .as_ref()
            .is_some_and(|bound| bound.id == project);
        let action = scope_action(scope)?;
        let holds = api
            .0
            .rbac
            .holds_whole_repository(principal, &repository, action)
            .await?;
        if !in_project || !holds {
            return Err(repo_scope_refused());
        }
    }
    Ok(scopes)
}

fn repo_scope_refused() -> ApiError {
    invalid_input(
        "a project robot may carry a named repository scope only for a repository of its own project that its creator holds on the whole repository",
    )
}

/// True when the creator may hand this `project:` action to a robot of the same project.
async fn holds_project_scope(
    api: &RobotsApi,
    principal: &Principal,
    project: ProjectId,
    scope: &str,
) -> Result<bool, ApiError> {
    if api.0.rbac.is_admin(principal).await? {
        return Ok(true);
    }
    let Some(role) = api.0.rbac.project_role(principal, project).await? else {
        return Ok(false);
    };
    let grant = role.template();
    Ok(match scope.rsplit_once(':').map(|(_, action)| action) {
        Some("browse") => grant.content.contains(&Action::Browse),
        Some("read") => grant.content.contains(&Action::Read),
        Some("write") => grant.content.contains(&Action::Write),
        Some("delete") => grant.content.contains(&Action::Delete),
        Some("scan") => grant.allows_project(ProjectPermission::RunScans),
        _ => false,
    })
}

fn expiry_of(days: Option<i64>, now: OffsetDateTime) -> Result<OffsetDateTime, ApiError> {
    let days = days.unwrap_or(DEFAULT_TTL_DAYS);
    if !(1..=MAX_TTL_DAYS).contains(&days) {
        return Err(invalid_input("expires_in_days must be between 1 and 365"));
    }
    now.checked_add(Duration::days(days))
        .ok_or_else(|| invalid_input("expires_in_days is out of range"))
}

fn stamp(at: Option<OffsetDateTime>) -> Value {
    at.and_then(|at| at.format(&Rfc3339).ok())
        .map_or(Value::Null, Value::String)
}

fn state_of(token: &RobotToken, now: OffsetDateTime) -> &'static str {
    if token.revoked_at.is_some() {
        "revoked"
    } else if token.disabled_at.is_some() {
        "disabled"
    } else if token.expires_at.is_some_and(|expires| expires <= now) {
        "expired"
    } else {
        "active"
    }
}

async fn owner_of(
    api: &RobotsApi,
    token: &RobotToken,
    fallback: &Principal,
) -> Result<Value, ApiError> {
    let Some(id) = token.created_by else {
        return Ok(deleted_owner(None));
    };
    if let Some(user) = api.0.users.get(id).await? {
        return Ok(json!({
            "id": user.id.to_string(),
            "username": user.username,
            "display_name": user.display_name,
            "source": user.source,
        }));
    }
    // The creator is reading the token they just issued, and the account row is not in
    // the user store of this request. Any other viewer must not be written in as owner.
    if fallback.user_id == Some(id) {
        return Ok(json!({
            "id": id.to_string(),
            "username": fallback.username,
            "display_name": fallback.display_name,
            "source": fallback.source,
        }));
    }
    // A missing creator must not turn the whole robot list into HTTP 500. The schema
    // still wants a UserRef, so the view keeps the id and marks the account gone.
    Ok(deleted_owner(Some(id)))
}

fn deleted_owner(id: Option<UserId>) -> Value {
    json!({
        "id": id.map_or_else(|| "00000000-0000-0000-0000-000000000000".to_owned(), |id| id.to_string()),
        "username": "deleted",
        "display_name": Value::Null,
        "source": "local",
    })
}

async fn view(
    api: &RobotsApi,
    token: &RobotToken,
    fallback: &Principal,
    secret: Option<&str>,
) -> Result<Value, ApiError> {
    let now = api.0.clock.now();
    let mut body = json!({
        "id": token.id.to_string(),
        "user_id": token.created_by.map(|id| id.to_string()),
        "name": token.name,
        "display_prefix": token.display_prefix,
        "scopes": token.scopes,
        "expires_at": stamp(token.expires_at),
        "revoked_at": stamp(token.revoked_at),
        "last_used_at": stamp(token.last_used_at),
        "created_at": stamp(Some(token.created_at)),
        "kind": "robot",
        "state": state_of(token, now),
        "owner": owner_of(api, token, fallback).await?,
        "never_used": token.last_used_at.is_none(),
        "project_id": token.project_id.map(|id| id.to_string()),
    });
    if let Some(secret) = secret {
        body["secret"] = json!(secret);
    }
    Ok(body)
}

fn with_headers(
    body: Value,
    status: StatusCode,
    version: i64,
    location: Option<String>,
) -> Response {
    let mut response = (status, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&format!("\"{version}\"")) {
        response.headers_mut().insert(ETAG, value);
    }
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(location) = location
        && let Ok(value) = HeaderValue::from_str(&location)
    {
        response.headers_mut().insert(LOCATION, value);
    }
    response
}

/// True when `issue_robot` failed because the display name is already stored.
fn robot_name_taken(error: &AuthError) -> bool {
    let AuthError::Backend { source, .. } = error else {
        return false;
    };
    source
        .downcast_ref::<StoreError>()
        .is_some_and(|store| matches!(store, StoreError::Conflict(_)))
}

fn robot_name_exists() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "already_exists",
        "A robot with this name already exists",
    )
}

/// Removes a robot whose secret was never shown, and returns the answer to its request.
///
/// The row is deleted so the name can be used again. If the delete fails, the robot is
/// revoked so the unused secret cannot authenticate.
async fn withdraw(api: &RobotsApi, token: &RobotToken, unrecorded: Unrecorded) -> ApiError {
    match api.0.robots.delete(token.id).await {
        Ok(()) => unrecorded.answer(
            "The robot was not created, because its audit record could not be written. \
             Try again later",
        ),
        Err(delete_error) => {
            tracing::error!(%delete_error, token_id = %token.id, "a robot without an audit record could not be deleted");
            match api.0.robots.revoke(token.id, api.0.clock.now()).await {
                Ok(()) => unrecorded.answer(
                    "The robot was not created, because its audit record could not be written. \
                     Try again later",
                ),
                Err(error) => {
                    tracing::error!(%error, token_id = %token.id, "a robot without an audit record could not be revoked");
                    unrecorded.into()
                }
            }
        }
    }
}

async fn list_project(
    State(api): State<RobotsApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiPath(path): ApiPath<ProjectPath>,
    ApiQuery(query): ApiQuery<ListQuery>,
) -> Result<Response, ApiError> {
    let project = load_visible(&api, &principal, path.project_id).await?;
    require_list(&api, &principal, project.id).await?;
    let page = api
        .0
        .robots
        .list(
            &RobotFilter {
                project: Some(project.id),
                ..RobotFilter::default()
            },
            &PageRequest {
                limit: query.limit.unwrap_or(50),
                after: query.after,
            },
        )
        .await?;
    let mut items = Vec::with_capacity(page.items.len());
    for token in &page.items {
        items.push(view(&api, token, &principal, None).await?);
    }
    let mut response = Json(json!({ "items": items, "next": page.next })).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn create_project(
    State(api): State<RobotsApi>,
    _proof: Authorized<InteractiveGrant>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<ProjectPath>,
    ApiJson(body): ApiJson<CreateBody>,
) -> Result<Response, ApiError> {
    if let Some(project_id) = body.project_id
        && project_id != path.project_id
    {
        return Err(invalid_input(
            "project_id must match the project in the path",
        ));
    }
    create_robot(&api, &caller, path.project_id, body).await
}

async fn create_token(
    State(api): State<RobotsApi>,
    _proof: Authorized<InteractiveGrant>,
    caller: AuditedCaller,
    ApiJson(body): ApiJson<CreateBody>,
) -> Result<Response, ApiError> {
    let Some(project_id) = body.project_id else {
        return Err(invalid_input("project_id is required for a project robot"));
    };
    create_robot(&api, &caller, project_id, body).await
}

async fn create_robot(
    api: &RobotsApi,
    caller: &AuditedCaller,
    project_id: ProjectId,
    body: CreateBody,
) -> Result<Response, ApiError> {
    let principal = caller.principal();
    if body.kind.as_deref().is_some_and(|kind| kind != "robot") {
        return Err(invalid_input("this route creates a robot token"));
    }
    let project = load_visible(api, principal, project_id).await?;
    require_manage(api, principal, project.id).await?;
    let now = api.0.clock.now();
    let expires_at = expiry_of(body.expires_in_days, now)?;
    let scopes = scopes_of(api, principal, project.id, &body.scopes).await?;
    let mut request = NewRobotToken::new(body.name, scopes);
    request.project_id = Some(project.id);
    request.expires_at = Some(expires_at);
    request.created_by = principal.user_id;
    let issued = match issue_robot(
        api.0.robots.as_ref(),
        api.0.clock.as_ref(),
        NAME_PREFIX,
        Some(&project.name),
        request,
    )
    .await
    {
        Ok(issued) => issued,
        Err(AuthError::InvalidToken(_)) => {
            return Err(invalid_input(
                "the robot name must be 1 to 64 letters, digits, '.', '_' or '-', starting with a letter or digit",
            ));
        }
        Err(error) if robot_name_taken(&error) => return Err(robot_name_exists()),
        Err(error) => return Err(ApiError::from(error)),
    };
    let change = Change::new(
        AuditKind::TokenChange,
        "token.create",
        issued.record.id.to_string(),
    )
    .in_project(project.id)
    .with_detail(json!({
        "name": issued.record.name,
        "scopes": issued.record.scopes,
        "expires_at": stamp(issued.record.expires_at),
    }));
    if let Err(unrecorded) = caller
        .record(&*api.0.audit, api.0.clock.now(), change)
        .await
    {
        return Err(withdraw(api, &issued.record, unrecorded).await);
    }
    let body = view(api, &issued.record, principal, Some(issued.secret.expose())).await?;
    Ok(with_headers(
        body,
        StatusCode::CREATED,
        issued.record.version,
        Some(format!("/api/v1/api-tokens/{}", issued.record.id)),
    ))
}

async fn set_enabled(
    State(api): State<RobotsApi>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<TokenPath>,
    ApiJson(body): ApiJson<SetEnabledBody>,
) -> Result<Response, ApiError> {
    let principal = caller.principal();
    let current = api
        .0
        .robots
        .get(path.token_id)
        .await?
        .ok_or_else(robot_not_found)?;
    let Some(project_id) = current.project_id else {
        return Err(robot_not_found());
    };
    // A hidden project and a missing token are the same answer: the status must not
    // say that the token id is real.
    let project = match load_visible(&api, principal, project_id).await {
        Ok(project) => project,
        Err(error) if error.status() == StatusCode::NOT_FOUND => return Err(robot_not_found()),
        Err(error) => return Err(error),
    };
    require_manage(&api, principal, project.id).await?;
    api.0
        .robots
        .set_disabled(
            current.id,
            !body.enabled,
            api.0.clock.now(),
            current.version,
        )
        .await?;
    let updated = api
        .0
        .robots
        .get(current.id)
        .await?
        .ok_or_else(robot_not_found)?;
    let change = Change::new(
        AuditKind::TokenChange,
        "token.set_enabled",
        updated.id.to_string(),
    )
    .in_project(project.id)
    .with_detail(json!({ "enabled": body.enabled }));
    caller
        .record(&*api.0.audit, api.0.clock.now(), change)
        .await?;
    let body = view(&api, &updated, principal, None).await?;
    Ok(with_headers(body, StatusCode::OK, updated.version, None))
}

#[cfg(test)]
#[path = "robots_tests.rs"]
mod tests;
