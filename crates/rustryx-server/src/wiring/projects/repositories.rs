//! `GET /api/v1/projects/{project_id}/repositories` (API-09): the repositories of a project.
//!
//! Two rules apply, one after the other. The project must be visible, by the rule of
//! `GET /api/v1/projects/{project_id}`: otherwise the answer is that of an unknown project. Then
//! each repository must be one the caller may browse, by the rule of `GET /api/v1/repositories`.
//! A role in the project covers every repository in it, but a token restricted to some
//! repositories sees only those.

use std::cmp::Ordering;

use axum::Json;
use axum::extract::State;
use http::HeaderMap;
use rustryx_api::{ApiError, ApiPath, ApiQuery, RequestPrincipal};
use rustryx_core::identity::Principal;
use rustryx_core::ids::ProjectId;
use rustryx_core::model::Repository;
use rustryx_core::names::RepoName;
use rustryx_core::ports::ContentStats;
use serde::Deserialize;

use super::{ProjectPath, ProjectsApi, load_visible};
use crate::wiring::repositories::{Page, RepositoryView, first_page, invalid_page_token};

/// Page size when the caller gives none (`docs/api-conventions.md`, section 6).
const DEFAULT_LIMIT: u64 = 100;
/// Largest page. A larger `limit` is clamped to it.
const MAX_LIMIT: u64 = 1000;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ListQuery {
    #[serde(default)]
    limit: Option<u64>,
    #[serde(default)]
    after: Option<String>,
}

impl ListQuery {
    fn limit(&self) -> Result<usize, ApiError> {
        let limit = self.limit.unwrap_or(DEFAULT_LIMIT);
        if limit == 0 {
            return Err(ApiError::bad_request(
                "invalid_query",
                "limit must be at least 1",
            ));
        }
        usize::try_from(limit.min(MAX_LIMIT)).map_err(|_| ApiError::internal("page size"))
    }

    /// The name the page starts after. The token is a position, so the repository it names may
    /// have left the project since.
    fn after(&self) -> Result<Option<RepoName>, ApiError> {
        self.after
            .as_deref()
            .map(|token| RepoName::parse(token).map_err(|_| invalid_page_token()))
            .transpose()
    }
}

pub(super) async fn list(
    State(api): State<ProjectsApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiPath(path): ApiPath<ProjectPath>,
    ApiQuery(query): ApiQuery<ListQuery>,
    headers: HeaderMap,
) -> Result<Json<Page<RepositoryView>>, ApiError> {
    let project = load_visible(&api, &principal, path.project_id).await?;
    let limit = query.limit()?;
    let after = query.after()?;
    let views = &api.0.repository_views;
    let origin = views.public_origin(&headers)?;
    let rows = browsable(&api, &principal, project.project.id, after.as_ref()).await?;
    let (rows, next) = first_page(rows, limit);
    let mut items = Vec::with_capacity(rows.len());
    for repository in &rows {
        let item = views
            .view(
                &principal,
                repository,
                &origin,
                false,
                None,
                ContentStats::default(),
            )
            .await?;
        items.push(item);
    }
    Ok(Json(Page { items, next }))
}

/// The repositories of the project after the given name that the principal may browse, by name.
async fn browsable(
    api: &ProjectsApi,
    principal: &Principal,
    project: ProjectId,
    after: Option<&RepoName>,
) -> Result<Vec<Repository>, ApiError> {
    let mut kept = Vec::new();
    for repository in api.0.repositories.list().await? {
        let attached = repository
            .project
            .as_ref()
            .is_some_and(|attached| attached.id == project);
        let follows = after.is_none_or(|after| repository.name.cmp(after) == Ordering::Greater);
        if attached
            && follows
            && api
                .0
                .repository_views
                .may_browse(principal, &repository)
                .await?
        {
            kept.push(repository);
        }
    }
    // Byte order, the order `after` is compared in. The store sorts by its own collation.
    kept.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(kept)
}
