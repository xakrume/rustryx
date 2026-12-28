//! Who may see a repository and its files: one rule for the repository lists and cards, the
//! browse routes, the asset routes and the component searches.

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
    /// Every file: an administrator, a privilege on the repository as a whole, a role in its
    /// project, a public project.
    Whole,
    /// What a content selector covers: every file is asked about with its own path.
    ByPath,
}

/// `None` when nothing of the repository can be shown to the caller.
///
/// A content selector is decided per path, so the answer for the root says nothing about a
/// file: a selector that leaves a directory out matches the root, one that names a directory
/// does not. Such a caller gets `ByPath` whenever a selector of the caller may match something in
/// the repository, which the authorizer tells from its format and name.
pub(super) async fn sight(
    rbac: &dyn RbacChecker,
    principal: &Principal,
    repository: &Repository,
) -> Result<Option<Sight>, ApiError> {
    let admin = rbac.is_admin(principal).await?;
    sight_of(rbac, principal, repository, admin).await
}

/// The repositories of which something can be shown to the caller, each with its [`sight`].
/// Whether the caller is an administrator is asked once, not for every repository.
pub(super) async fn sights(
    rbac: &dyn RbacChecker,
    principal: &Principal,
    repositories: Vec<Repository>,
) -> Result<Vec<(Repository, Sight)>, ApiError> {
    let admin = rbac.is_admin(principal).await?;
    let mut seen = Vec::new();
    for repository in repositories {
        if let Some(sight) = sight_of(rbac, principal, &repository, admin).await? {
            seen.push((repository, sight));
        }
    }
    Ok(seen)
}

/// [`sight`] for a caller of whom it is known whether it is an administrator.
async fn sight_of(
    rbac: &dyn RbacChecker,
    principal: &Principal,
    repository: &Repository,
    admin: bool,
) -> Result<Option<Sight>, ApiError> {
    // Not left to the authorizer alone: a test double may answer without looking at the flag.
    if principal.is_anonymous() && !repository.allow_anonymous {
        return Ok(None);
    }
    // The second question is the wider one: a role in the project, a public project and what
    // an anonymous caller holds also open every path. The first stays for an authorizer that
    // answers only it.
    if admin
        || rbac
            .holds_whole_repository(principal, repository, Action::Browse)
            .await?
        || rbac
            .holds_every_path_of_repository(principal, repository, Action::Browse)
            .await?
    {
        return Ok(Some(Sight::Whole));
    }
    // Not `can_see_repository`: that one is true for any action, and a caller who may only
    // read or write here would have every component judged by its files to be shown none.
    let some = browses(rbac, principal, repository, "").await?
        || rbac
            .holds_some_of_repository(principal, repository, Action::Browse)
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
