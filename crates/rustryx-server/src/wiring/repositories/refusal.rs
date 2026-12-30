//! How the refusals of the store read in the API. The text of a store error is never shown.

use http::StatusCode;
use rustryx_api::{ApiError, Dependent, ErrorDetails};
use rustryx_core::repository_edit::{
    MAX_GROUP_DEPTH, MemberFault, MembershipError, RepositoryDeleteError, RepositoryEditError,
};
use rustryx_format_core::FormatError;

use super::super::content_delete;
use super::super::if_match;
use super::fields::{Faults, invalid};

/// The name of the resource in the message of a 412.
pub(super) const RESOURCE: &str = "repository";

/// Why a repository was not created or changed.
pub(in crate::wiring) fn of_edit(error: RepositoryEditError) -> ApiError {
    match error {
        RepositoryEditError::Missing => ApiError::route_not_found(),
        RepositoryEditError::Stale => if_match::stale(RESOURCE),
        RepositoryEditError::NameTaken => ApiError::new(
            StatusCode::CONFLICT,
            "already_exists",
            "A repository with this name already exists",
        ),
        RepositoryEditError::Membership(error) => of_membership(error),
        // Checked before the write, so it went away in between.
        RepositoryEditError::UnknownReference => {
            invalid("The routing rule or the blob store does not exist any more")
        }
        RepositoryEditError::Store(error) => error.into(),
        other => ApiError::internal(format!("writing a repository failed: {other}")),
    }
}

fn of_membership(error: MembershipError) -> ApiError {
    match error {
        MembershipError::Members(faults) => {
            let mut fields = Faults::default();
            for (index, fault) in faults {
                let (code, message) = of_member(fault);
                fields.add(format!("/group/members/{index}"), code, message);
            }
            fields
                .into_result()
                .err()
                .unwrap_or_else(|| invalid("The members of the group are not valid"))
        }
        MembershipError::Cycle(members) => {
            let through = members
                .iter()
                .map(|name| Dependent::new("repository", name.as_str()))
                .collect();
            conflict("The new membership would make the group contain itself")
                .with_details(ErrorDetails::new().with_dependents(through))
        }
        MembershipError::TooDeep => conflict(&format!(
            "Groups can be nested at most {MAX_GROUP_DEPTH} levels deep"
        )),
        other => ApiError::internal(format!("judging the members of a group failed: {other}")),
    }
}

const fn of_member(fault: MemberFault) -> (&'static str, &'static str) {
    match fault {
        MemberFault::Unknown => ("unknown_repository", "The repository does not exist"),
        MemberFault::OtherFormat => ("format_mismatch", "The repository has another format"),
        MemberFault::Itself => ("self_reference", "A group cannot contain itself"),
        _ => ("invalid_member", "The repository cannot be a member"),
    }
}

/// Why a repository was not deleted.
pub(in crate::wiring) fn of_deletion(error: RepositoryDeleteError) -> ApiError {
    match error {
        RepositoryDeleteError::Missing => ApiError::route_not_found(),
        RepositoryDeleteError::Stale => if_match::stale(RESOURCE),
        // Only an administrator gets here, who sees every repository.
        RepositoryDeleteError::HeldByGroups(groups) => ApiError::resource_in_use(
            groups
                .into_iter()
                .map(|(id, name)| Dependent::new("repository", name.as_str()).with_id(id.as_uuid()))
                .collect(),
        ),
        RepositoryDeleteError::NotEmpty { component_count } => ApiError::new(
            StatusCode::CONFLICT,
            "repository_not_empty",
            "The repository still holds content",
        )
        .with_details(ErrorDetails::new().with_component_count(component_count)),
        RepositoryDeleteError::Referenced => {
            conflict("A promotion refers to the repository, so it cannot be deleted")
        }
        RepositoryDeleteError::Violation(violation) => content_delete::refusal(
            FormatError::Policy(violation),
            RESOURCE,
            ApiError::route_not_found,
        ),
        RepositoryDeleteError::Store(error) => error.into(),
        other => ApiError::internal(format!("deleting a repository failed: {other}")),
    }
}

pub(super) fn conflict(message: &str) -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "conflict", message)
}
