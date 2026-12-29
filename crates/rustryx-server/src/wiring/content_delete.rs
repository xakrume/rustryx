//! What the routes that delete content share: who may, from which repository, and how a refusal of
//! the format pipeline reads in the API.

use std::net::IpAddr;

use http::header::USER_AGENT;
use http::{HeaderMap, Method, StatusCode};
use rustryx_api::{ApiError, ErrorDetails, current_request_id};
use rustryx_core::error::{DomainError, PolicyViolation};
use rustryx_core::identity::{Action, Principal};
use rustryx_core::model::{RepoType, Repository, WritePolicy};
use rustryx_core::ports::{Decision, RbacChecker, ResourceRef};
use rustryx_format_core::{ClientInfo, FormatError, RequestHead};
use url::Url;

/// Requires `delete` on every path, so a content selector counts. The caller is known to see the
/// content, so a refusal may say so: 401 for an anonymous caller, 403 for any other, and never
/// which path it was.
pub(super) async fn require_delete(
    rbac: &dyn RbacChecker,
    principal: &Principal,
    repository: &Repository,
    paths: &[&str],
) -> Result<(), ApiError> {
    if principal.is_anonymous() {
        return Err(ApiError::unauthenticated());
    }
    if rbac.is_admin(principal).await? {
        return Ok(());
    }
    for path in paths {
        let resource = ResourceRef::for_repository(repository, *path);
        if rbac.check(principal, Action::Delete, &resource).await? != Decision::Allow {
            return Err(ApiError::forbidden());
        }
    }
    Ok(())
}

/// Refuses a group: what it shows belongs to its members. An offline repository is not refused:
/// the switch stops serving clients, and it is no protection of the content.
pub(super) fn require_content(repository: &Repository) -> Result<(), ApiError> {
    if repository.repo_type != RepoType::Group {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::CONFLICT,
        "repository_not_hosted",
        "A group repository has no files of its own",
    ))
}

/// Who sent the request.
pub(super) struct Caller {
    pub(super) principal: Principal,
    pub(super) ip: Option<IpAddr>,
}

impl Caller {
    /// The request as the format engine takes it, so its audit names the actor, the address and
    /// the request.
    pub(super) fn request(&self, path: String, base: Url, headers: &HeaderMap) -> RequestHead {
        let user_agent = headers
            .get(USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        RequestHead::new(Method::DELETE, path, self.principal.clone(), base).with_client(
            ClientInfo {
                ip: self.ip,
                user_agent,
                request_id: current_request_id().map(|id| id.as_str().to_owned()),
                ..ClientInfo::default()
            },
        )
    }
}

/// A refusal of the pipeline in the codes of the API. The pipeline speaks the status of the
/// format protocols, where a repository that denies writes is 403; here 403 means a missing
/// right, and the write policy is a 409 of its own. `what` names the object in a message,
/// `missing` is the answer for one that does not exist.
pub(super) fn refusal(error: FormatError, what: &str, missing: fn() -> ApiError) -> ApiError {
    match error {
        FormatError::NotFound => missing(),
        FormatError::Forbidden => {
            let denied = PolicyViolation::WritePolicy(WritePolicy::Deny);
            ApiError::from(DomainError::Violation(denied))
                .with_details(ErrorDetails::new().with_policy(WritePolicy::Deny))
        }
        // The code of the contract is the generic `conflict`, so the message has to say it.
        FormatError::Policy(PolicyViolation::Held { .. }) => ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            format!("The {what} is under a hold and cannot be deleted"),
        ),
        FormatError::Policy(violation) => DomainError::Violation(violation).into(),
        FormatError::Store(error) => error.into(),
        FormatError::Blob(error) => error.into(),
        // Nothing else comes out of a delete. The codes of the format protocols are not in the
        // catalogue of the API, so one that does is not passed on.
        other => ApiError::internal(format!("deleting the {what} failed: {other}")),
    }
}
