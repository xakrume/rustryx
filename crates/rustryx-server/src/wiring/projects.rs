//! `/api/v1/projects` (TEN-01): list, read, create and change projects, attach and detach
//! repositories.
//!
//! | Route | Requires |
//! |---|---|
//! | `GET /api/v1/projects` | `Public`: public projects plus the caller's, all for `nx-admin` |
//! | `GET /api/v1/projects/{project_id}` | `Public`: a private project is a 404 without a role |
//! | `POST /api/v1/projects` | `Admin` (ADR-W2-3: creation is admins only until the setting exists) |
//! | `PATCH /api/v1/projects/{project_id}` | `Public`, then `ManageSettings` in the handler |
//! | `POST /api/v1/projects/{project_id}/repositories` | `Admin` |
//! | `DELETE /api/v1/projects/{project_id}/repositories/{name}` | `Admin` |
//!
//! The reads are `Public` because a public project is readable anonymously, which
//! `authorize_project` refuses outright. The handler therefore makes the decision: public, or
//! `check_project(ViewProject)`, otherwise the same 404 as a project that does not exist. A
//! change asks `ManageSettings` only after the project is visible, so a stranger cannot learn
//! that a private project exists from a 403.
//!
//! Attaching moves a repository under the project's members and visibility, so it needs
//! administrator rights over the repository as well as over the project; until a privilege for
//! that exists, only `nx-admin` attaches and detaches.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::header::{ETAG, LOCATION};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use http::{HeaderMap, StatusCode};
use rustryx_api::{
    AdminGrant, ApiError, ApiJson, ApiPath, ApiQuery, Authorized, RequestPrincipal, Requires,
    RouteModule, RouteSet,
};
use rustryx_core::audit::{ActorRef, AuditEvent, AuditKind};
use rustryx_core::error::StoreError;
use rustryx_core::identity::Principal;
use rustryx_core::ids::{ProjectId, RepositoryId};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{
    AuditSink, Clock, Decision, PageRequest, ProjectRepo, ProjectSummary, QuotaRepo, RbacChecker,
    RepositoryRepo,
};
use rustryx_core::project::{
    Project, ProjectName, ProjectPermission, ProjectRole, ProjectVisibility,
};
use rustryx_core::quota::{DEFAULT_WARN_PERCENT, QuotaScope};
use serde::Deserialize;
use serde_json::json;

use super::project_view::{ProjectView, view};

/// Most repositories a create may attach (`ProjectCreate.repository_names`).
const MAX_ATTACH_ON_CREATE: usize = 32;
/// Page size when the caller gives none.
const DEFAULT_LIMIT: u32 = 50;

/// What the project routes need.
pub struct ProjectsDeps {
    /// Projects.
    pub projects: Arc<dyn ProjectRepo>,
    /// Repositories, to attach by name.
    pub repositories: Arc<dyn RepositoryRepo>,
    /// Project limits, shown next to the usage and set on create.
    pub quotas: Arc<dyn QuotaRepo>,
    /// Decisions and the caller's role.
    pub rbac: Arc<dyn RbacChecker>,
    /// `project.*` events.
    pub audit: Arc<dyn AuditSink>,
    /// Wall clock.
    pub clock: Arc<dyn Clock>,
    /// Global anonymous switch: without it an anonymous caller gets 401, not a list.
    pub anonymous_enabled: bool,
}

/// Routes of `/api/v1/projects`.
pub struct ProjectsModule {
    api: ProjectsApi,
}

impl ProjectsModule {
    /// Builds the module.
    #[must_use]
    pub fn new(deps: ProjectsDeps) -> Self {
        Self {
            api: ProjectsApi(Arc::new(deps)),
        }
    }
}

#[derive(Clone)]
struct ProjectsApi(Arc<ProjectsDeps>);

impl RouteModule for ProjectsModule {
    fn name(&self) -> &'static str {
        "projects"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        let api = self.api.clone();
        routes
            .route(
                "/api/v1/projects",
                Requires::Public,
                get(list).with_state(api.clone()),
            )
            .route(
                "/api/v1/projects",
                Requires::Admin,
                post(create).with_state(api.clone()),
            )
            .route(
                "/api/v1/projects/{project_id}",
                Requires::Public,
                get(get_one).patch(patch_one).with_state(api.clone()),
            )
            .route(
                "/api/v1/projects/{project_id}/repositories",
                Requires::Admin,
                post(attach).with_state(api.clone()),
            )
            .route(
                "/api/v1/projects/{project_id}/repositories/{name}",
                Requires::Admin,
                delete(detach).with_state(api),
            )
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    visibility: Option<ProjectVisibility>,
    #[serde(default)]
    member: Option<bool>,
    #[serde(default)]
    sort: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default = "private")]
    visibility: ProjectVisibility,
    #[serde(default)]
    repository_names: Vec<RepoName>,
    #[serde(default)]
    quota_bytes: Option<u64>,
}

const fn private() -> ProjectVisibility {
    ProjectVisibility::Private
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchBody {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    visibility: Option<ProjectVisibility>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachBody {
    name: RepoName,
}

#[derive(Debug, Deserialize)]
struct ProjectPath {
    project_id: ProjectId,
}

#[derive(Debug, Deserialize)]
struct RepositoryPath {
    project_id: ProjectId,
    name: RepoName,
}

#[derive(serde::Serialize)]
struct Page {
    items: Vec<ProjectView>,
    next: Option<String>,
}

fn project_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "project_not_found",
        "The project was not found",
    )
}

fn repository_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "repository_not_found",
        "The repository was not found",
    )
}

/// 401 for an anonymous caller while anonymous access is off, the same answer as every other
/// route gives.
fn require_caller(api: &ProjectsApi, principal: &Principal) -> Result<(), ApiError> {
    if principal.is_anonymous() && !api.0.anonymous_enabled {
        return Err(ApiError::unauthenticated());
    }
    Ok(())
}

/// True when the principal may see the project: it is public, or the principal holds
/// `ViewProject` there (a role in it, or `nx-admin`).
async fn may_see(
    api: &ProjectsApi,
    principal: &Principal,
    project: &Project,
) -> Result<bool, ApiError> {
    if project.visibility == ProjectVisibility::Public {
        return Ok(true);
    }
    if principal.is_anonymous() {
        return Ok(false);
    }
    let decision = api
        .0
        .rbac
        .check_project(principal, project.id, ProjectPermission::ViewProject)
        .await?;
    Ok(decision == Decision::Allow)
}

/// The project as the principal may see it, or 404 (also for one that exists but is hidden).
async fn load_visible(
    api: &ProjectsApi,
    principal: &Principal,
    id: ProjectId,
) -> Result<ProjectSummary, ApiError> {
    require_caller(api, principal)?;
    let summary = api
        .0
        .projects
        .summary(id)
        .await?
        .ok_or_else(project_not_found)?;
    if may_see(api, principal, &summary.project).await? {
        Ok(summary)
    } else {
        Err(project_not_found())
    }
}

async fn render(
    api: &ProjectsApi,
    principal: &Principal,
    summary: &ProjectSummary,
) -> Result<ProjectView, ApiError> {
    render_knowing(api, principal, summary, None).await
}

/// `known` is a role this request itself just wrote. The authorizer learns of new rows through
/// the invalidation that follows the commit, which may not have arrived yet; the answer to the
/// request that made the row must still show it.
async fn render_knowing(
    api: &ProjectsApi,
    principal: &Principal,
    summary: &ProjectSummary,
    known: Option<ProjectRole>,
) -> Result<ProjectView, ApiError> {
    let role = api
        .0
        .rbac
        .project_role(principal, summary.project.id)
        .await?
        .max(known);
    let quota = api
        .0
        .quotas
        .get(QuotaScope::Project(summary.project.id))
        .await?;
    Ok(view(summary, role, quota.as_ref()))
}

fn with_etag(body: ProjectView, status: StatusCode, version: i64) -> Response {
    let mut response = (status, Json(body)).into_response();
    if let Ok(value) = http::HeaderValue::from_str(&format!("\"{version}\"")) {
        response.headers_mut().insert(ETAG, value);
    }
    response
}

async fn list(
    State(api): State<ProjectsApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiQuery(query): ApiQuery<ListQuery>,
) -> Result<Json<Page>, ApiError> {
    require_caller(&api, &principal)?;
    if query.sort.as_deref().is_some_and(|sort| sort != "name") {
        return Err(ApiError::bad_request(
            "invalid_sort",
            "Projects are listed by name only",
        ));
    }
    let filter = api.0.rbac.visible_projects(&principal).await?;
    let request = PageRequest {
        limit: query.limit.unwrap_or(DEFAULT_LIMIT),
        after: query.after.clone(),
    };
    let page = api
        .0
        .projects
        .list_visible(&filter, query.q.as_deref(), &request)
        .await?;
    let mut items = Vec::with_capacity(page.items.len());
    for summary in &page.items {
        if query
            .visibility
            .is_some_and(|wanted| wanted != summary.project.visibility)
        {
            continue;
        }
        let item = render(&api, &principal, summary).await?;
        if query.member == Some(true) && item.my_role.is_none() {
            continue;
        }
        items.push(item);
    }
    // The filters above may leave a short page; `next` still continues after the last row
    // the store read, so no project is skipped.
    Ok(Json(Page {
        items,
        next: page.next,
    }))
}

async fn get_one(
    State(api): State<ProjectsApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiPath(path): ApiPath<ProjectPath>,
) -> Result<Response, ApiError> {
    let summary = load_visible(&api, &principal, path.project_id).await?;
    let body = render(&api, &principal, &summary).await?;
    Ok(with_etag(body, StatusCode::OK, summary.project.version))
}

/// Repositories named on create, checked before anything is written.
async fn repositories_to_attach(
    api: &ProjectsApi,
    names: &[RepoName],
) -> Result<Vec<RepositoryId>, ApiError> {
    if names.len() > MAX_ATTACH_ON_CREATE {
        return Err(ApiError::bad_request(
            "invalid_input",
            "At most 32 repositories can be attached when a project is created",
        ));
    }
    let mut ids = Vec::with_capacity(names.len());
    for name in names {
        let repository = api.0.repositories.get_by_name(name).await?.ok_or_else(|| {
            ApiError::bad_request("invalid_input", format!("Repository {name} does not exist"))
        })?;
        if repository.project.is_some() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "conflict",
                format!("Repository {name} already belongs to a project"),
            ));
        }
        if !ids.contains(&repository.id) {
            ids.push(repository.id);
        }
    }
    Ok(ids)
}

fn new_project(
    api: &ProjectsApi,
    principal: &Principal,
    body: CreateBody,
) -> Result<Project, ApiError> {
    let name = ProjectName::parse(&body.name)
        .map_err(|error| ApiError::bad_request("invalid_input", error.to_string()))?;
    let mut project = Project::new(ProjectId::generate(), name, api.0.clock.now());
    project.description = body.description;
    project.visibility = body.visibility;
    project.created_by = principal.user_id;
    project
        .validate()
        .map_err(|error| ApiError::bad_request("invalid_input", error.to_string()))?;
    Ok(project)
}

fn already_exists(error: StoreError) -> ApiError {
    match error {
        StoreError::Conflict(_) => ApiError::new(
            StatusCode::CONFLICT,
            "already_exists",
            "A project with this name already exists",
        ),
        other => other.into(),
    }
}

async fn create(
    State(api): State<ProjectsApi>,
    proof: Authorized<AdminGrant>,
    ApiJson(body): ApiJson<CreateBody>,
) -> Result<Response, ApiError> {
    let principal = proof.principal().clone();
    let attach = repositories_to_attach(&api, &body.repository_names).await?;
    let quota_bytes = body.quota_bytes;
    let project = new_project(&api, &principal, body)?;
    api.0
        .projects
        .create(&project, principal.user_id)
        .await
        .map_err(already_exists)?;
    for repository in &attach {
        api.0
            .projects
            .attach_repository(project.id, *repository)
            .await?;
    }
    if let Some(limit) = quota_bytes {
        api.0
            .quotas
            .set_limit(
                QuotaScope::Project(project.id),
                Some(limit),
                DEFAULT_WARN_PERCENT,
                None,
                &ActorRef::of(&principal),
            )
            .await?;
    }
    record(
        &api,
        &principal,
        &project,
        "project.create",
        json!({
            "visibility": project.visibility,
            "repositories": attach.len(),
            "quota_bytes": quota_bytes,
        }),
    )
    .await;
    let summary = api
        .0
        .projects
        .summary(project.id)
        .await?
        .ok_or_else(project_not_found)?;
    let creator_role = principal.user_id.map(|_| ProjectRole::ProjectAdmin);
    let body = render_knowing(&api, &principal, &summary, creator_role).await?;
    let mut response = with_etag(body, StatusCode::CREATED, summary.project.version);
    if let Ok(value) = http::HeaderValue::from_str(&format!("/api/v1/projects/{}", project.id)) {
        response.headers_mut().insert(LOCATION, value);
    }
    Ok(response)
}

fn precondition(status: StatusCode, code: &'static str, message: &'static str) -> ApiError {
    ApiError::new(status, code, message)
}

/// The version the caller read, from `If-Match`. Missing is 428, unreadable is 412.
fn expected_version(headers: &HeaderMap) -> Result<i64, ApiError> {
    let Some(raw) = headers.get(http::header::IF_MATCH) else {
        return Err(precondition(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "Send If-Match with the ETag you read",
        ));
    };
    raw.to_str()
        .ok()
        .map(|text| text.trim().trim_start_matches("W/").trim_matches('"'))
        .and_then(|text| text.parse::<i64>().ok())
        .ok_or_else(stale)
}

fn stale() -> ApiError {
    precondition(
        StatusCode::PRECONDITION_FAILED,
        "precondition_failed",
        "The project changed. Reload it and try again",
    )
}

async fn patch_one(
    State(api): State<ProjectsApi>,
    RequestPrincipal(principal): RequestPrincipal,
    headers: HeaderMap,
    ApiPath(path): ApiPath<ProjectPath>,
    ApiJson(body): ApiJson<PatchBody>,
) -> Result<Response, ApiError> {
    let summary = load_visible(&api, &principal, path.project_id).await?;
    if principal.is_anonymous() {
        return Err(ApiError::unauthenticated());
    }
    let decision = api
        .0
        .rbac
        .check_project(
            &principal,
            summary.project.id,
            ProjectPermission::ManageSettings,
        )
        .await?;
    if decision != Decision::Allow {
        return Err(ApiError::forbidden());
    }
    let expected = expected_version(&headers)?;
    if expected != summary.project.version {
        return Err(stale());
    }
    let mut next = summary.project.clone();
    if let Some(description) = body.description {
        next.description = description;
    }
    if let Some(visibility) = body.visibility {
        next.visibility = visibility;
    }
    next.validate()
        .map_err(|error| ApiError::bad_request("invalid_input", error.to_string()))?;
    api.0
        .projects
        .update(&next, expected)
        .await
        .map_err(|error| match error {
            StoreError::Conflict(_) => stale(),
            other => other.into(),
        })?;
    record(
        &api,
        &principal,
        &next,
        "project.update",
        json!({
            "visibility": next.visibility,
            "visibility_changed": next.visibility != summary.project.visibility,
            "description_changed": next.description != summary.project.description,
        }),
    )
    .await;
    let summary = api
        .0
        .projects
        .summary(next.id)
        .await?
        .ok_or_else(project_not_found)?;
    let body = render(&api, &principal, &summary).await?;
    Ok(with_etag(body, StatusCode::OK, summary.project.version))
}

async fn attach(
    State(api): State<ProjectsApi>,
    proof: Authorized<AdminGrant>,
    ApiPath(path): ApiPath<ProjectPath>,
    ApiJson(body): ApiJson<AttachBody>,
) -> Result<Response, ApiError> {
    let principal = proof.principal().clone();
    let project = api
        .0
        .projects
        .get(path.project_id)
        .await?
        .ok_or_else(project_not_found)?;
    let repository = api
        .0
        .repositories
        .get_by_name(&body.name)
        .await?
        .ok_or_else(repository_not_found)?;
    api.0
        .projects
        .attach_repository(project.id, repository.id)
        .await
        .map_err(|error| match error {
            StoreError::Conflict(_) => ApiError::new(
                StatusCode::CONFLICT,
                "conflict",
                "The repository belongs to another project",
            ),
            other => other.into(),
        })?;
    record(
        &api,
        &principal,
        &project,
        "project.attach_repository",
        json!({ "repository": body.name.as_str() }),
    )
    .await;
    let summary = api
        .0
        .projects
        .summary(project.id)
        .await?
        .ok_or_else(project_not_found)?;
    let body = render(&api, &principal, &summary).await?;
    Ok(with_etag(body, StatusCode::OK, summary.project.version))
}

async fn detach(
    State(api): State<ProjectsApi>,
    proof: Authorized<AdminGrant>,
    ApiPath(path): ApiPath<RepositoryPath>,
) -> Result<StatusCode, ApiError> {
    let principal = proof.principal().clone();
    let project = api
        .0
        .projects
        .get(path.project_id)
        .await?
        .ok_or_else(project_not_found)?;
    let repository = api
        .0
        .repositories
        .get_by_name(&path.name)
        .await?
        .filter(|repository| {
            repository
                .project
                .as_ref()
                .is_some_and(|attached| attached.id == project.id)
        })
        .ok_or_else(repository_not_found)?;
    api.0.projects.detach_repository(repository.id).await?;
    record(
        &api,
        &principal,
        &project,
        "project.detach_repository",
        json!({ "repository": path.name.as_str() }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// A `config_change` event scoped to the project. A failed write is logged; the change itself
/// is already committed and is not undone.
async fn record(
    api: &ProjectsApi,
    principal: &Principal,
    project: &Project,
    action: &'static str,
    detail: serde_json::Value,
) {
    let mut event = AuditEvent::new(
        AuditKind::ConfigChange,
        principal.username.clone(),
        action,
        "success",
    );
    event.at = api.0.clock.now();
    event.actor_id = principal.user_id;
    event.actor_kind = principal.actor_kind();
    event.target = Some(project.name.as_str().to_owned());
    event.project_id = Some(project.id);
    event.detail = detail;
    if let Err(error) = api.0.audit.record(event).await {
        tracing::error!(%error, action, "project audit record failed");
    }
}
