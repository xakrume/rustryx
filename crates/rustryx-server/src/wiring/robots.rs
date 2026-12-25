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
use rustryx_core::error::AuthError;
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

/// Makes a robot without an audit record unusable, and returns the answer to its request.
///
/// The secret is never shown, so nobody could use or miss the robot. The row stays, revoked.
async fn withdraw(api: &RobotsApi, token: &RobotToken, unrecorded: Unrecorded) -> ApiError {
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
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use axum::body::{Body, to_bytes};
    use axum::extract::Request;
    use http::StatusCode;
    use rustryx_api::{ApiSettings, AppState, RouterBuilder};
    use rustryx_auth::robots::RobotAuthenticator;
    use rustryx_core::error::AuthError;
    use rustryx_core::identity::{
        AuthContext, AuthMethod, Credentials, Principal, ROLE_NX_ADMIN, UserSource,
    };
    use rustryx_core::ids::{ProjectId, ProjectMemberId, UserId};
    use rustryx_core::model::{RepoFormat, RepoType};
    use rustryx_core::ports::{
        Authenticator, Clock, ProjectMemberRepo, ProjectRepo, RbacChecker, RepositoryRepo, UserRepo,
    };
    use rustryx_core::project::{Project, ProjectMember, ProjectName, ProjectRole, ProjectSubject};
    use rustryx_testkit::fixtures::{principal_with_roles, repository, user};
    use rustryx_testkit::{FixedClock, MemStore};
    use serde_json::{Value, json};
    use time::OffsetDateTime;
    use tower::ServiceExt;

    use super::RobotsModule;
    use crate::wiring::authorizer::{AuthorizerStores, authorizer};
    use crate::wiring::robots::RobotsDeps;

    struct Gate {
        tokens: HashMap<String, Principal>,
        robots: RobotAuthenticator,
    }

    #[async_trait]
    impl Authenticator for Gate {
        async fn authenticate(
            &self,
            credentials: &Credentials,
            context: &AuthContext,
        ) -> Result<Option<Principal>, AuthError> {
            match credentials {
                Credentials::Bearer(token) => {
                    if let Some(principal) = self.tokens.get(token.expose()) {
                        return Ok(Some(principal.clone()));
                    }
                    self.robots.authenticate(credentials, context).await
                }
                other => self.robots.authenticate(other, context).await,
            }
        }
    }

    async fn stored_user(store: &MemStore, name: &str) -> Principal {
        let account = UserRepo::create(store, &user(name, UserSource::Local))
            .await
            .expect("account");
        let mut principal = Principal::new(name, UserSource::Local, AuthMethod::InternalJwt);
        principal.user_id = Some(account.id);
        principal.display_name = account.display_name;
        principal
    }

    async fn member(
        store: &MemStore,
        name: &str,
        project: ProjectId,
        role: ProjectRole,
    ) -> Principal {
        let mut principal = stored_user(store, name).await;
        let row = ProjectMember::new(
            ProjectMemberId::generate(),
            project,
            ProjectSubject::User {
                user_id: principal.user_id.expect("stored user"),
            },
            role,
            OffsetDateTime::now_utc(),
        );
        ProjectMemberRepo::add(store, &row).await.expect("member");
        principal.auth_method = AuthMethod::InternalJwt;
        principal
    }

    async fn node_admin(store: &MemStore) -> Principal {
        let stored = stored_user(store, "node-admin").await;
        let mut principal = principal_with_roles(&[ROLE_NX_ADMIN]);
        principal.user_id = stored.user_id;
        principal.username = stored.username;
        principal.display_name = stored.display_name;
        principal.auth_method = AuthMethod::InternalJwt;
        principal
    }

    struct Node {
        store: MemStore,
        router: axum::Router,
        clock: FixedClock,
        project: Project,
        other: Project,
        creator_id: UserId,
    }

    async fn node() -> Node {
        let store = MemStore::with_builtin_roles().with_default_blob_store();
        let clock = FixedClock::default();
        let admin = node_admin(&store).await;
        let project = Project::new(
            ProjectId::generate(),
            ProjectName::parse("payments").unwrap(),
            clock.now(),
        );
        let other = Project::new(
            ProjectId::generate(),
            ProjectName::parse("billing").unwrap(),
            clock.now(),
        );
        ProjectRepo::create(&store, &project, admin.user_id)
            .await
            .unwrap();
        ProjectRepo::create(&store, &other, admin.user_id)
            .await
            .unwrap();
        let mut payments_raw = repository("payments-raw", RepoFormat::Raw, RepoType::Hosted);
        payments_raw.project = Some(rustryx_core::model::ProjectRef {
            id: project.id,
            name: project.name.clone(),
            visibility: project.visibility,
        });
        let mut billing_raw = repository("billing-raw", RepoFormat::Raw, RepoType::Hosted);
        billing_raw.project = Some(rustryx_core::model::ProjectRef {
            id: other.id,
            name: other.name.clone(),
            visibility: other.visibility,
        });
        RepositoryRepo::create(&store, &payments_raw).await.unwrap();
        RepositoryRepo::create(&store, &billing_raw).await.unwrap();

        let project_admin =
            member(&store, "proj-admin", project.id, ProjectRole::ProjectAdmin).await;
        let creator_id = project_admin.user_id.expect("project admin id");
        let maintainer = member(&store, "maint", project.id, ProjectRole::Maintainer).await;
        let developer = member(&store, "dev", project.id, ProjectRole::Developer).await;
        let outsider = stored_user(&store, "outsider").await;
        let mut token_admin = admin.clone();
        token_admin.auth_method = AuthMethod::ApiToken;

        let rbac = Arc::new(authorizer(
            AuthorizerStores {
                roles: Arc::new(store.clone()),
                selectors: Arc::new(store.clone()),
                projects: Arc::new(store.clone()),
            },
            false,
        ));
        let auth = Arc::new(Gate {
            tokens: HashMap::from([
                ("admin".to_owned(), admin),
                ("admin-token".to_owned(), token_admin),
                ("proj-admin".to_owned(), project_admin),
                ("maint".to_owned(), maintainer),
                ("dev".to_owned(), developer),
                ("outsider".to_owned(), outsider),
            ]),
            robots: RobotAuthenticator::new(Arc::new(store.clone()), Arc::new(clock.clone())),
        });
        let mut settings = ApiSettings::default();
        settings.require_https = false;
        let state = AppState::unwired()
            .with_settings(settings)
            .with_authenticator(auth)
            .with_rbac(Arc::clone(&rbac) as Arc<dyn RbacChecker>);
        let router = RouterBuilder::new(state)
            .module(Arc::new(RobotsModule::new(RobotsDeps {
                projects: Arc::new(store.clone()),
                robots: Arc::new(store.clone()),
                repositories: Arc::new(store.clone()),
                users: Arc::new(store.clone()),
                rbac,
                audit: Arc::new(store.clone()),
                clock: Arc::new(clock.clone()),
            })))
            .build();
        Node {
            store,
            router,
            clock,
            project,
            other,
            creator_id,
        }
    }

    struct Reply {
        status: StatusCode,
        body: Value,
    }

    async fn call(
        router: &axum::Router,
        method: &str,
        uri: &str,
        bearer: Option<&str>,
        body: Option<&Value>,
    ) -> Reply {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(bearer) = bearer {
            request = request.header("authorization", format!("Bearer {bearer}"));
        }
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        let bytes = body
            .map(std::string::ToString::to_string)
            .unwrap_or_default();
        let response = router
            .clone()
            .oneshot(request.body(Body::from(bytes)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let raw = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        Reply {
            status,
            body: serde_json::from_slice(&raw).unwrap_or(Value::Null),
        }
    }

    fn robots_uri(project: ProjectId) -> String {
        format!("/api/v1/projects/{project}/robots")
    }

    fn project_scope(project: ProjectId) -> String {
        format!("project:{project}:browse")
    }

    #[tokio::test]
    async fn a_robot_secret_is_shown_once_and_an_expired_one_is_401() {
        let node = node().await;
        let uri = robots_uri(node.project.id);
        let created = call(
            &node.router,
            "POST",
            &uri,
            Some("admin"),
            Some(&json!({
                "name": "ci",
                "scopes": ["repo:*:browse", "repo:*:read"],
                "expires_in_days": 1,
            })),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        assert_eq!(created.body["name"], "robot+payments+ci");
        assert_eq!(created.body["kind"], "robot");
        assert_eq!(created.body["state"], "active");
        let secret = created.body["secret"].as_str().unwrap().to_owned();
        assert!(secret.starts_with("ryx_"));
        assert!(!created.body.to_string().contains("token_hash"));
        let id = created.body["id"].as_str().unwrap().to_owned();

        let listed = call(&node.router, "GET", &uri, Some("admin"), None).await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
        assert!(listed.body["items"][0].get("secret").is_none());
        assert!(!listed.body.to_string().contains(&secret));

        let accepted = call(&node.router, "GET", &uri, Some(&secret), None).await;
        assert_ne!(
            accepted.status,
            StatusCode::UNAUTHORIZED,
            "a live robot secret is accepted: {}",
            accepted.body
        );

        let disabled = call(
            &node.router,
            "POST",
            &format!("/api/v1/api-tokens/{id}/actions/set-enabled"),
            Some("admin"),
            Some(&json!({ "enabled": false })),
        )
        .await;
        assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.body);
        assert_eq!(disabled.body["state"], "disabled");
        let refused = call(&node.router, "GET", &uri, Some(&secret), None).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);

        let enabled = call(
            &node.router,
            "POST",
            &format!("/api/v1/api-tokens/{id}/actions/set-enabled"),
            Some("admin"),
            Some(&json!({ "enabled": true })),
        )
        .await;
        assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);

        node.clock.advance(Duration::from_secs(86_401));
        let expired = call(&node.router, "GET", &uri, Some(&secret), None).await;
        assert_eq!(expired.status, StatusCode::UNAUTHORIZED, "{}", expired.body);
        assert_eq!(expired.body["error"]["code"], "token_expired");
    }

    #[tokio::test]
    async fn must_not_let_a_project_admin_grant_repo_star_or_a_foreign_repository() {
        let node = node().await;
        let uri = robots_uri(node.project.id);
        let star = call(
            &node.router,
            "POST",
            &uri,
            Some("proj-admin"),
            Some(&json!({
                "name": "wide",
                "scopes": ["repo:*:browse", "repo:*:read"],
            })),
        )
        .await;
        assert_eq!(star.status, StatusCode::BAD_REQUEST, "{}", star.body);
        assert_eq!(star.body["error"]["code"], "invalid_input");

        let foreign = call(
            &node.router,
            "POST",
            &uri,
            Some("proj-admin"),
            Some(&json!({
                "name": "foreign",
                "scopes": ["repo:billing-raw:browse"],
            })),
        )
        .await;
        assert_eq!(foreign.status, StatusCode::BAD_REQUEST, "{}", foreign.body);
        assert_eq!(foreign.body["error"]["code"], "invalid_input");

        // A node administrator holds every repository, and still must not bind a
        // payments robot to a billing repository.
        let admin_foreign = call(
            &node.router,
            "POST",
            &uri,
            Some("admin"),
            Some(&json!({
                "name": "cross",
                "scopes": ["repo:billing-raw:browse"],
            })),
        )
        .await;
        assert_eq!(
            admin_foreign.status,
            StatusCode::BAD_REQUEST,
            "{}",
            admin_foreign.body
        );
        assert_eq!(admin_foreign.body["error"]["code"], "invalid_input");
        assert_eq!(
            admin_foreign.body["error"]["message"],
            foreign.body["error"]["message"]
        );

        let missing = call(
            &node.router,
            "POST",
            &uri,
            Some("admin"),
            Some(&json!({
                "name": "ghost",
                "scopes": ["repo:no-such-raw:browse"],
            })),
        )
        .await;
        assert_eq!(missing.status, StatusCode::BAD_REQUEST, "{}", missing.body);
        assert_eq!(
            missing.body["error"]["message"],
            foreign.body["error"]["message"]
        );

        let own_repo = call(
            &node.router,
            "POST",
            &uri,
            Some("admin"),
            Some(&json!({
                "name": "own-repo",
                "scopes": ["repo:payments-raw:browse"],
            })),
        )
        .await;
        assert_eq!(own_repo.status, StatusCode::CREATED, "{}", own_repo.body);

        let own = call(
            &node.router,
            "POST",
            &uri,
            Some("proj-admin"),
            Some(&json!({
                "name": "own",
                "scopes": [project_scope(node.project.id)],
            })),
        )
        .await;
        assert_eq!(own.status, StatusCode::CREATED, "{}", own.body);
        assert_eq!(own.body["owner"]["username"], "proj-admin");
    }

    #[tokio::test]
    async fn must_not_create_or_toggle_a_robot_without_manage_robots() {
        let node = node().await;
        let uri = robots_uri(node.project.id);
        let created = call(
            &node.router,
            "POST",
            &uri,
            Some("proj-admin"),
            Some(&json!({
                "name": "ci",
                "scopes": [project_scope(node.project.id)],
            })),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        let id = created.body["id"].as_str().unwrap().to_owned();

        let denied_create = call(
            &node.router,
            "POST",
            &uri,
            Some("dev"),
            Some(&json!({
                "name": "nope",
                "scopes": [project_scope(node.project.id)],
            })),
        )
        .await;
        assert_eq!(
            denied_create.status,
            StatusCode::FORBIDDEN,
            "{}",
            denied_create.body
        );

        let denied_toggle = call(
            &node.router,
            "POST",
            &format!("/api/v1/api-tokens/{id}/actions/set-enabled"),
            Some("dev"),
            Some(&json!({ "enabled": false })),
        )
        .await;
        assert_eq!(
            denied_toggle.status,
            StatusCode::FORBIDDEN,
            "{}",
            denied_toggle.body
        );
    }

    #[tokio::test]
    async fn a_maintainer_lists_robots_and_must_not_create_one() {
        let node = node().await;
        let uri = robots_uri(node.project.id);
        let created = call(
            &node.router,
            "POST",
            &uri,
            Some("proj-admin"),
            Some(&json!({
                "name": "ci",
                "scopes": [project_scope(node.project.id)],
            })),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

        let listed = call(&node.router, "GET", &uri, Some("maint"), None).await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
        assert_eq!(listed.body["items"][0]["owner"]["username"], "proj-admin");
        assert_ne!(listed.body["items"][0]["owner"]["username"], "maint");

        let denied = call(
            &node.router,
            "POST",
            &uri,
            Some("maint"),
            Some(&json!({
                "name": "nope",
                "scopes": [project_scope(node.project.id)],
            })),
        )
        .await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.body);
    }

    #[tokio::test]
    async fn must_not_reveal_a_closed_project_to_an_outsider() {
        let node = node().await;
        let uri = robots_uri(node.project.id);
        let created = call(
            &node.router,
            "POST",
            &uri,
            Some("admin"),
            Some(&json!({
                "name": "ci",
                "scopes": [project_scope(node.project.id)],
            })),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        let id = created.body["id"].as_str().unwrap().to_owned();

        let list = call(&node.router, "GET", &uri, Some("outsider"), None).await;
        assert_eq!(list.status, StatusCode::NOT_FOUND, "{}", list.body);
        assert_eq!(list.body["error"]["code"], "project_not_found");

        let create = call(
            &node.router,
            "POST",
            &uri,
            Some("outsider"),
            Some(&json!({
                "name": "nope",
                "scopes": [project_scope(node.project.id)],
            })),
        )
        .await;
        assert_eq!(create.status, StatusCode::NOT_FOUND, "{}", create.body);

        let create_token = call(
            &node.router,
            "POST",
            "/api/v1/api-tokens",
            Some("outsider"),
            Some(&json!({
                "name": "nope",
                "project_id": node.project.id,
                "scopes": [project_scope(node.project.id)],
            })),
        )
        .await;
        assert_eq!(
            create_token.status,
            StatusCode::NOT_FOUND,
            "{}",
            create_token.body
        );

        let toggle = call(
            &node.router,
            "POST",
            &format!("/api/v1/api-tokens/{id}/actions/set-enabled"),
            Some("outsider"),
            Some(&json!({ "enabled": false })),
        )
        .await;
        assert_eq!(toggle.status, StatusCode::NOT_FOUND, "{}", toggle.body);
        assert_eq!(toggle.body["error"]["code"], "token_not_found");

        let missing = call(
            &node.router,
            "POST",
            "/api/v1/api-tokens/0192f6c4-5a1e-7000-8000-000000000099/actions/set-enabled",
            Some("outsider"),
            Some(&json!({ "enabled": false })),
        )
        .await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.body);
        assert_eq!(missing.body["error"]["code"], "token_not_found");
    }

    #[tokio::test]
    async fn must_not_grant_a_scope_of_another_project() {
        let node = node().await;
        let refused = call(
            &node.router,
            "POST",
            &robots_uri(node.project.id),
            Some("proj-admin"),
            Some(&json!({
                "name": "cross",
                "scopes": [project_scope(node.other.id)],
            })),
        )
        .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert_eq!(refused.body["error"]["code"], "invalid_input");
    }

    #[tokio::test]
    async fn must_not_create_a_robot_with_a_token_instead_of_an_interactive_login() {
        let node = node().await;
        let refused = call(
            &node.router,
            "POST",
            &robots_uri(node.project.id),
            Some("admin-token"),
            Some(&json!({
                "name": "ci",
                "scopes": [project_scope(node.project.id)],
            })),
        )
        .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    }

    #[tokio::test]
    async fn a_robot_list_still_answers_after_the_creator_account_is_gone() {
        let node = node().await;
        let uri = robots_uri(node.project.id);
        let created = call(
            &node.router,
            "POST",
            &uri,
            Some("proj-admin"),
            Some(&json!({
                "name": "ci",
                "scopes": [project_scope(node.project.id)],
            })),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        UserRepo::delete(&node.store, node.creator_id)
            .await
            .expect("delete creator");

        let listed = call(&node.router, "GET", &uri, Some("maint"), None).await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
        assert_eq!(listed.body["items"][0]["owner"]["username"], "deleted");
        assert_eq!(
            listed.body["items"][0]["owner"]["id"],
            node.creator_id.to_string()
        );
    }
}
