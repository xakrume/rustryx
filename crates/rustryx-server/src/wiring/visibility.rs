//! Who may see a repository and its files: one rule for the browse routes and the asset routes.

use rustryx_api::ApiError;
use rustryx_core::identity::{Action, Principal};
use rustryx_core::model::Repository;
use rustryx_core::ports::{Decision, RbacChecker, ResourceRef};

/// True for an administrator and for a
/// principal the authorizer grants `Browse` on the repository. Project roles, project
/// visibility and the two anonymous gates are decided inside `check`.
pub(super) async fn may_browse(
    rbac: &dyn RbacChecker,
    principal: &Principal,
    repository: &Repository,
) -> Result<bool, ApiError> {
    if rbac.is_admin(principal).await? {
        return Ok(true);
    }
    browses(rbac, principal, repository, "").await
}

/// Refuses everyone but an administrator, for a route that is open to all callers while one use
/// of it is not: 401 for an anonymous caller, 403 for any other.
pub(super) async fn require_admin(
    rbac: &dyn RbacChecker,
    principal: &Principal,
) -> Result<(), ApiError> {
    if rbac.is_admin(principal).await? {
        return Ok(());
    }
    Err(if principal.is_anonymous() {
        ApiError::unauthenticated()
    } else {
        ApiError::forbidden()
    })
}

/// How much of a repository a caller may browse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sight {
    /// Every file: an administrator, or a privilege on the repository as a whole.
    Whole,
    /// What a narrower grant covers, such as a content selector or a project role: every file
    /// is asked about with its own path.
    ByPath,
}

/// `None` when nothing of the repository can be shown to the caller.
///
/// A content selector is decided per path, so the answer for the root says nothing about a
/// file: a selector that leaves a directory out matches the root, one that names a directory
/// does not. Such a caller gets `ByPath` whenever a grant applies to the repository at all.
pub(super) async fn sight(
    rbac: &dyn RbacChecker,
    principal: &Principal,
    repository: &Repository,
) -> Result<Option<Sight>, ApiError> {
    // `can_see_repository` below gets a name and a format, so it cannot apply this flag.
    if principal.is_anonymous() && !repository.allow_anonymous {
        return Ok(None);
    }
    if rbac.is_admin(principal).await?
        || rbac
            .holds_whole_repository(principal, repository, Action::Browse)
            .await?
    {
        return Ok(Some(Sight::Whole));
    }
    let some = browses(rbac, principal, repository, "").await?
        || rbac
            .can_see_repository(principal, repository.name.as_str(), repository.format)
            .await?;
    Ok(some.then_some(Sight::ByPath))
}

/// True when the caller may browse the file at `path`. The coordinate of the file is not known
/// here, so a selector that asks for one does not match: the file stays hidden.
pub(super) async fn may_browse_file(
    rbac: &dyn RbacChecker,
    principal: &Principal,
    repository: &Repository,
    sight: Sight,
    path: &str,
) -> Result<bool, ApiError> {
    match sight {
        Sight::Whole => Ok(true),
        Sight::ByPath => browses(rbac, principal, repository, path).await,
    }
}

async fn browses(
    rbac: &dyn RbacChecker,
    principal: &Principal,
    repository: &Repository,
    path: &str,
) -> Result<bool, ApiError> {
    let resource = ResourceRef::for_repository(repository, path);
    let decision = rbac.check(principal, Action::Browse, &resource).await?;
    Ok(decision == Decision::Allow)
}
