//! The 409 refusals of the mutating operations. Nothing was changed when one is returned.
//!
//! The messages are fixed and hold for every operation the contract documents the code for:
//! `builtin_read_only` also answers for system tasks, `last_admin` and `external_identity`
//! also for the members of a project.

use http::StatusCode;

use super::{ApiError, Dependent, ErrorDetails};

impl ApiError {
    /// 409 `resource_in_use`: other objects reference this one. `dependents` go to the client
    /// as `error.details.dependents`.
    #[must_use]
    pub fn resource_in_use(dependents: Vec<Dependent>) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "resource_in_use",
            "The object is used by other objects, nothing was changed",
        )
        .with_details(ErrorDetails::new().with_dependents(dependents))
    }

    /// 409 `last_admin`: the change would leave nobody to administer the system or the project.
    #[must_use]
    pub fn last_admin() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "last_admin",
            "The change would remove the last administrator",
        )
    }

    /// 409 `builtin_read_only`: a built-in role, privilege or system task.
    #[must_use]
    pub fn builtin_read_only() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "builtin_read_only",
            "Built-in objects cannot be edited or deleted",
        )
    }

    /// 409 `role_cycle`: the nesting of roles would lead back to the role.
    #[must_use]
    pub fn role_cycle() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "role_cycle",
            "The nesting of roles would form a cycle",
        )
    }

    /// 409 `external_identity`: the value belongs to the identity provider (LDAP, OIDC).
    #[must_use]
    pub fn external_identity() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "external_identity",
            "This value is managed by the identity provider and cannot be changed here",
        )
    }

    /// 409 `cannot_modify_self`: an administrator acts on the account in use.
    #[must_use]
    pub fn cannot_modify_self() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "cannot_modify_self",
            "You cannot disable, delete or demote the account in use",
        )
    }
}

#[cfg(test)]
mod tests;
