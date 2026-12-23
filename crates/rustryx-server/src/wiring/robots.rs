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
    ApiError, ApiJson, ApiPath, ApiQuery, RequestPrincipal, Requires, RouteModule, RouteSet,
};
use rustryx_auth::robots::issue_robot;
use rustryx_core::audit::{AuditEvent, AuditKind};
use rustryx_core::error::AuthError;
use rustryx_core::identity::Principal;
use rustryx_core::ids::{ProjectId, RobotTokenId};
use rustryx_core::ports::{
    AuditSink, Clock, Decision, PageRequest, ProjectRepo, RbacChecker, RobotFilter, RobotTokenRepo,
    UserRepo,
};
use rustryx_core::project::{Project, ProjectPermission, ProjectVisibility};
use rustryx_core::robot::{NewRobotToken, RobotScopeSet, RobotToken};
use serde::Deserialize;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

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
    /// Creator lookup for the token view.
    pub users: Arc<dyn UserRepo>,
    /// `ManageRobots` in the project.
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

fn scopes_of(project: ProjectId, raw: &[String]) -> Result<RobotScopeSet, ApiError> {
    let scopes = RobotScopeSet::parse(raw)
        .map_err(|error| ApiError::bad_request("invalid_scopes", error.to_string()))?;
    let own = project.as_uuid().to_string();
    for scope in scopes.as_slice() {
        let Some(rest) = scope.strip_prefix("project:") else {
            continue;
        };
        let target = rest.split_once(':').map_or("", |(target, _)| target);
        if target != own {
            return Err(ApiError::bad_request(
                "invalid_scopes",
                "a project robot carries only scopes of its own project",
            ));
        }
    }
    Ok(scopes)
}

fn expiry_of(days: Option<i64>, now: OffsetDateTime) -> Result<OffsetDateTime, ApiError> {
    let days = days.unwrap_or(DEFAULT_TTL_DAYS);
    if !(1..=MAX_TTL_DAYS).contains(&days) {
        return Err(ApiError::bad_request(
            "invalid_expiry",
            "expires_in_days must be between 1 and 365",
        ));
    }
    now.checked_add(Duration::days(days))
        .ok_or_else(|| ApiError::bad_request("invalid_expiry", "expires_in_days is out of range"))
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

async fn owner_of(api: &RobotsApi, token: &RobotToken, fallback: &Principal) -> Value {
    if let Some(id) = token.created_by
        && let Ok(Some(user)) = api.0.users.get(id).await
    {
        return json!({
            "id": user.id.to_string(),
            "username": user.username,
            "display_name": user.display_name,
            "source": user.source,
        });
    }
    json!({
        "id": fallback.user_id.map(|id| id.to_string()),
        "username": fallback.username,
        "display_name": fallback.display_name,
        "source": fallback.source,
    })
}

async fn view(
    api: &RobotsApi,
    token: &RobotToken,
    fallback: &Principal,
    secret: Option<&str>,
) -> Value {
    let now = api.0.clock.now();
    let mut body = json!({
        "id": token.id.to_string(),
        "user_id": token.created_by.or(fallback.user_id).map(|id| id.to_string()),
        "name": token.name,
        "display_prefix": token.display_prefix,
        "scopes": token.scopes,
        "expires_at": stamp(token.expires_at),
        "revoked_at": stamp(token.revoked_at),
        "last_used_at": stamp(token.last_used_at),
        "created_at": stamp(Some(token.created_at)),
        "kind": "robot",
        "state": state_of(token, now),
        "owner": owner_of(api, token, fallback).await,
        "never_used": token.last_used_at.is_none(),
        "project_id": token.project_id.map(|id| id.to_string()),
    });
    if let Some(secret) = secret {
        body["secret"] = json!(secret);
    }
    body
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

async fn record_audit(
    api: &RobotsApi,
    principal: &Principal,
    action: &'static str,
    target: &str,
    project: ProjectId,
) {
    let mut event = AuditEvent::new(
        AuditKind::TokenChange,
        principal.username.clone(),
        action,
        "success",
    );
    event.at = api.0.clock.now();
    event.actor_id = principal.user_id;
    event.actor_kind = principal.actor_kind();
    event.target = Some(target.to_owned());
    event.project_id = Some(project);
    if let Err(error) = api.0.audit.record(event).await {
        tracing::error!(%error, action, "robot audit record failed");
    }
}

async fn list_project(
    State(api): State<RobotsApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiPath(path): ApiPath<ProjectPath>,
    ApiQuery(query): ApiQuery<ListQuery>,
) -> Result<Json<Value>, ApiError> {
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
        items.push(view(&api, token, &principal, None).await);
    }
    Ok(Json(json!({ "items": items, "next": page.next })))
}

async fn create_project(
    State(api): State<RobotsApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiPath(path): ApiPath<ProjectPath>,
    ApiJson(body): ApiJson<CreateBody>,
) -> Result<Response, ApiError> {
    if let Some(project_id) = body.project_id
        && project_id != path.project_id
    {
        return Err(ApiError::bad_request(
            "invalid_project",
            "project_id must match the project in the path",
        ));
    }
    create_robot(&api, &principal, path.project_id, body).await
}

async fn create_token(
    State(api): State<RobotsApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiJson(body): ApiJson<CreateBody>,
) -> Result<Response, ApiError> {
    let Some(project_id) = body.project_id else {
        return Err(ApiError::bad_request(
            "invalid_project",
            "project_id is required for a project robot",
        ));
    };
    create_robot(&api, &principal, project_id, body).await
}

async fn create_robot(
    api: &RobotsApi,
    principal: &Principal,
    project_id: ProjectId,
    body: CreateBody,
) -> Result<Response, ApiError> {
    if body.kind.as_deref().is_some_and(|kind| kind != "robot") {
        return Err(ApiError::bad_request(
            "invalid_kind",
            "this route creates a robot token",
        ));
    }
    let project = load_visible(api, principal, project_id).await?;
    require_manage(api, principal, project.id).await?;
    let now = api.0.clock.now();
    let expires_at = expiry_of(body.expires_in_days, now)?;
    let scopes = scopes_of(project.id, &body.scopes)?;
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
            return Err(ApiError::bad_request(
                "invalid_robot",
                "the robot name must be 1 to 64 letters, digits, '.', '_' or '-', starting with a letter or digit",
            ));
        }
        Err(error) => return Err(ApiError::from(error)),
    };
    record_audit(
        api,
        principal,
        "token.create",
        &issued.record.name,
        project.id,
    )
    .await;
    let body = view(api, &issued.record, principal, Some(issued.secret.expose())).await;
    Ok(with_headers(
        body,
        StatusCode::CREATED,
        issued.record.version,
        Some(format!("/api/v1/api-tokens/{}", issued.record.id)),
    ))
}

async fn set_enabled(
    State(api): State<RobotsApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiPath(path): ApiPath<TokenPath>,
    ApiJson(body): ApiJson<SetEnabledBody>,
) -> Result<Response, ApiError> {
    let current = api
        .0
        .robots
        .get(path.token_id)
        .await?
        .ok_or_else(robot_not_found)?;
    let Some(project_id) = current.project_id else {
        return Err(robot_not_found());
    };
    let project = load_visible(&api, &principal, project_id).await?;
    require_manage(&api, &principal, project.id).await?;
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
    record_audit(
        &api,
        &principal,
        "token.set_enabled",
        &updated.name,
        project.id,
    )
    .await;
    let body = view(&api, &updated, &principal, None).await;
    Ok(with_headers(body, StatusCode::OK, updated.version, None))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use axum::body::{Body, to_bytes};
    use axum::extract::Request;
    use http::StatusCode;
    use rustryx_api::{ApiSettings, AppState, RouterBuilder};
    use rustryx_auth::robots::RobotAuthenticator;
    use rustryx_core::error::AuthError;
    use rustryx_core::identity::{AuthContext, AuthMethod, Credentials, Principal, ROLE_NX_ADMIN};
    use rustryx_core::ids::ProjectId;
    use rustryx_core::ports::{Authenticator, Clock, ProjectRepo, RbacChecker};
    use rustryx_core::project::{Project, ProjectName};
    use rustryx_testkit::fixtures::principal_with_roles;
    use rustryx_testkit::{FixedClock, MemStore};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::RobotsModule;
    use crate::wiring::authorizer::{AuthorizerStores, authorizer};
    use crate::wiring::robots::RobotsDeps;

    struct Gate {
        admin: Principal,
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
                Credentials::Bearer(token) if token.expose() == "admin" => {
                    Ok(Some(self.admin.clone()))
                }
                other => self.robots.authenticate(other, context).await,
            }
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

    #[tokio::test]
    async fn a_robot_secret_is_shown_once_and_an_expired_one_is_401() {
        let store = MemStore::with_builtin_roles();
        let clock = FixedClock::default();
        let mut admin = principal_with_roles(&[ROLE_NX_ADMIN]);
        admin.auth_method = AuthMethod::InternalJwt;
        let project = Project::new(
            ProjectId::generate(),
            ProjectName::parse("payments").unwrap(),
            clock.now(),
        );
        ProjectRepo::create(&store, &project, admin.user_id)
            .await
            .unwrap();
        let rbac = Arc::new(authorizer(
            AuthorizerStores {
                roles: Arc::new(store.clone()),
                selectors: Arc::new(store.clone()),
                projects: Arc::new(store.clone()),
            },
            false,
        ));
        let auth = Arc::new(Gate {
            admin: admin.clone(),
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
                users: Arc::new(store.clone()),
                rbac,
                audit: Arc::new(store.clone()),
                clock: Arc::new(clock.clone()),
            })))
            .build();
        let uri = format!("/api/v1/projects/{}/robots", project.id);
        let created = call(
            &router,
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

        let listed = call(&router, "GET", &uri, Some("admin"), None).await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
        assert!(listed.body["items"][0].get("secret").is_none());
        assert!(!listed.body.to_string().contains(&secret));

        let accepted = call(&router, "GET", &uri, Some(&secret), None).await;
        assert_ne!(
            accepted.status,
            StatusCode::UNAUTHORIZED,
            "a live robot secret is accepted: {}",
            accepted.body
        );

        let disabled = call(
            &router,
            "POST",
            &format!("/api/v1/api-tokens/{id}/actions/set-enabled"),
            Some("admin"),
            Some(&json!({ "enabled": false })),
        )
        .await;
        assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.body);
        assert_eq!(disabled.body["state"], "disabled");
        let refused = call(&router, "GET", &uri, Some(&secret), None).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);

        let enabled = call(
            &router,
            "POST",
            &format!("/api/v1/api-tokens/{id}/actions/set-enabled"),
            Some("admin"),
            Some(&json!({ "enabled": true })),
        )
        .await;
        assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);

        clock.advance(Duration::from_secs(86_401));
        let expired = call(&router, "GET", &uri, Some(&secret), None).await;
        assert_eq!(expired.status, StatusCode::UNAUTHORIZED, "{}", expired.body);
        assert_eq!(expired.body["error"]["code"], "token_expired");
    }
}
