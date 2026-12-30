//! Creating and deleting a repository: how the refusals of the store read in this API.

use axum::extract::State;
use http::StatusCode;
use rustryx_api::{AdminGrant, ApiJson, ApiPath, Authorized};
use rustryx_core::error::PolicyViolation;
use rustryx_core::repository_edit::{RepositoryDelete, RepositoryDeleteError, RepositoryEditError};

use super::{
    CompatApi, CompatFail, CreateBody, NamePath, RecipePath, build, fail, missing, parse_name,
    store,
};
use crate::wiring::mutation_audit::AuditedCaller;
use crate::wiring::repositories::{changes, refusal};

/// The clients of this API expect a repository to go with everything in it, so the content is no
/// reason to refuse. A group that lists the repository is one.
const WITH_CONTENT: RepositoryDelete = RepositoryDelete {
    expected_version: None,
    include_content: true,
};

pub(super) async fn delete_repository(
    State(api): State<CompatApi>,
    _proof: Authorized<AdminGrant>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<NamePath>,
) -> Result<StatusCode, CompatFail> {
    let name = parse_name(&path.name)?;
    let Some(repository) = api.repositories.get_by_name(&name).await.map_err(store)? else {
        return Err(missing());
    };
    let outcome = api
        .repositories
        .delete_checked(repository.id, &WITH_CONTENT)
        .await
        .map_err(kept)?;
    caller
        .record(
            api.audit.as_ref(),
            api.clock.now(),
            changes::deleted(&repository, outcome),
        )
        .await
        .map_err(|error| CompatFail::Stored(Box::new(error.into())))?;
    Ok(StatusCode::NO_CONTENT)
}

fn kept(error: RepositoryDeleteError) -> CompatFail {
    let message = match error {
        RepositoryDeleteError::Missing => return missing(),
        RepositoryDeleteError::HeldByGroups(_) => "The repository is a member of a group",
        RepositoryDeleteError::Referenced => "A promotion refers to the repository",
        RepositoryDeleteError::Violation(PolicyViolation::Held { .. }) => {
            "The repository is under a hold"
        }
        RepositoryDeleteError::Violation(PolicyViolation::Immutable { .. }) => {
            "The repository holds an immutable version"
        }
        other => return CompatFail::Stored(Box::new(refusal::of_deletion(other))),
    };
    fail(StatusCode::CONFLICT, message)
}

pub(super) async fn create_repository(
    State(api): State<CompatApi>,
    _proof: Authorized<AdminGrant>,
    ApiPath(path): ApiPath<RecipePath>,
    ApiJson(body): ApiJson<CreateBody>,
) -> Result<StatusCode, CompatFail> {
    let repository = build(&api, &path, body).await?;
    match api.repositories.create_checked(&repository).await {
        Ok(_) => Ok(StatusCode::CREATED),
        Err(RepositoryEditError::NameTaken) => {
            Err(fail(StatusCode::BAD_REQUEST, "Repository already exists"))
        }
        Err(RepositoryEditError::Membership(_)) => Err(fail(
            StatusCode::BAD_REQUEST,
            "The group members are missing, of another format, or nested too deep",
        )),
        Err(other) => Err(CompatFail::Stored(Box::new(refusal::of_edit(other)))),
    }
}
