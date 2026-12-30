//! `DELETE /api/v1/repositories/{name}`.

use axum::extract::{FromRequestParts, Request, State};
use http::StatusCode;
use http::header::IF_MATCH;
use rustryx_api::{ApiError, ApiPath, ApiQuery};
use rustryx_core::repository_edit::RepositoryDelete;
use serde::Deserialize;

use super::super::if_match;
use super::super::mutation_audit::AuditedCaller;
use super::{NamePath, RepoApi, changes, load_for_change, refusal};

#[derive(Deserialize)]
struct RemoveQuery {
    #[serde(default)]
    include_content: bool,
}

pub(super) async fn remove(
    State(api): State<RepoApi>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<NamePath>,
    request: Request,
) -> Result<StatusCode, ApiError> {
    let (mut parts, _) = request.into_parts();
    let current = load_for_change(&api, caller.principal(), &path.name).await?;
    let tag = if_match::version_tag(current.version);
    if_match::check_if_present(&parts.headers, &tag, refusal::RESOURCE)?;
    let ApiQuery(query) = ApiQuery::<RemoveQuery>::from_request_parts(&mut parts, &()).await?;
    let request = RepositoryDelete {
        // The store checks it again, under the lock of the row.
        expected_version: parts
            .headers
            .contains_key(IF_MATCH)
            .then_some(current.version),
        include_content: query.include_content,
    };
    let outcome = api
        .repositories
        .delete_checked(current.id, &request)
        .await
        .map_err(refusal::of_deletion)?;
    caller
        .record(
            api.audit.as_ref(),
            api.clock.now(),
            changes::deleted(&current, outcome),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
