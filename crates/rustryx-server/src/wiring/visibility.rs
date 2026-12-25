//! Who may see a repository: one rule for the browse routes and the asset routes.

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
    let resource = ResourceRef::for_repository(repository, "");
    let decision = rbac.check(principal, Action::Browse, &resource).await?;
    Ok(decision == Decision::Allow)
}
