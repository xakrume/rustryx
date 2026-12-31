//! The ports of access control: roles, privileges, content selectors and group mappings.
//!
//! They are re-exported from [`repos`](super::repos), where they were first, so every importer
//! finds them at the path it always used. The contract of that module (cancel safety, what an
//! absent target answers, what a delete takes with it) holds for these traits too.
//!
//! The guarded writes of the administration (`create_checked`, `replace_seen`, `delete_seen`)
//! answer with the typed outcomes of [`role_admin`](super::role_admin). They have a provided
//! body that refuses, so a double that is no store of roles builds without them.

use std::collections::HashMap;

use async_trait::async_trait;
use time::OffsetDateTime;

use crate::error::StoreError;
use crate::identity::{ContentSelector, IdpGroupMapping, IdpProvider, Privilege, Role, RoleRef};
use crate::ids::{ContentSelectorId, IdpGroupMappingId, PrivilegeId, RoleId};
use crate::ports::repos::{Page, PageRequest};
use crate::ports::role_admin as admin;
use crate::ports::user_admin::unsupported;

/// Roles.
#[async_trait]
pub trait RoleRepo: Send + Sync {
    /// Finds by id.
    async fn get(&self, id: RoleId) -> Result<Option<Role>, StoreError>;
    /// Finds by name.
    async fn get_by_name(&self, name: &str) -> Result<Option<Role>, StoreError>;
    /// Lists all.
    async fn list(&self) -> Result<Vec<Role>, StoreError>;
    /// Inserts. `Conflict` on duplicate name or a nesting cycle.
    async fn create(&self, role: &Role) -> Result<(), StoreError>;
    /// Replaces a non built-in role. `Conflict` on a nesting cycle.
    async fn update(&self, role: &Role) -> Result<(), StoreError>;
    /// Deletes a non built-in role.
    async fn delete(&self, id: RoleId) -> Result<(), StoreError>;
    /// All privileges reachable from `roles` through nesting (recursive, cycle safe).
    async fn effective_privileges(&self, roles: &[RoleId]) -> Result<Vec<Privilege>, StoreError>;
    /// Lists what `filter` selects, ordered by name.
    async fn list_filtered(
        &self,
        _filter: &admin::RoleFilter,
        _page: &PageRequest,
    ) -> Result<Page<Role>, StoreError> {
        unsupported("list_filtered")
    }
    /// What each role refers to and how much it is used, in one read. No entry for a role that
    /// does not exist.
    async fn usage_of_many(
        &self,
        _ids: &[RoleId],
    ) -> Result<HashMap<RoleId, admin::RoleUsage>, StoreError> {
        unsupported("usage_of_many")
    }
    /// Inserts the role with its privileges and its nesting, never as a built-in one. The
    /// checks and the insert are ONE unit.
    async fn create_checked(&self, _role: &Role) -> Result<admin::RoleCreation, StoreError> {
        unsupported("create_checked")
    }
    /// Replaces the role if the stored state is `seen`. The comparison, the checks (built in,
    /// name, existence of what it refers to, cycle) and the write are ONE unit.
    async fn replace_seen(
        &self,
        _role: &Role,
        _seen: &admin::RoleState,
    ) -> Result<admin::RoleWrite, StoreError> {
        unsupported("replace_seen")
    }
    /// Deletes the role. With `seen`, only while the stored state is that one. Without `force`
    /// it is refused while something holds it; with `force` its holders lose it in the same
    /// unit. `NotFound` when absent.
    async fn delete_seen(
        &self,
        _id: RoleId,
        _seen: Option<&admin::RoleState>,
        _force: bool,
    ) -> Result<admin::RoleRemoval, StoreError> {
        unsupported("delete_seen")
    }
}

/// Privileges.
#[async_trait]
pub trait PrivilegeRepo: Send + Sync {
    /// Finds by id.
    async fn get(&self, id: PrivilegeId) -> Result<Option<Privilege>, StoreError>;
    /// Lists all.
    async fn list(&self) -> Result<Vec<Privilege>, StoreError>;
    /// Inserts.
    async fn create(&self, privilege: &Privilege) -> Result<(), StoreError>;
    /// Replaces a non built-in privilege.
    async fn update(&self, privilege: &Privilege) -> Result<(), StoreError>;
    /// Deletes a non built-in privilege.
    async fn delete(&self, id: PrivilegeId) -> Result<(), StoreError>;
    /// Lists what `filter` selects, ordered by name.
    async fn list_filtered(
        &self,
        _filter: &admin::PrivilegeFilter,
        _page: &PageRequest,
    ) -> Result<Page<Privilege>, StoreError> {
        unsupported("list_filtered")
    }
    /// The roles that hold each privilege themselves, by name, in one read. No entry for a
    /// privilege no role holds.
    async fn roles_of_many(
        &self,
        _ids: &[PrivilegeId],
    ) -> Result<HashMap<PrivilegeId, Vec<RoleRef>>, StoreError> {
        unsupported("roles_of_many")
    }
    /// Inserts the privilege, never as a built-in one. The checks and the insert are ONE unit.
    async fn create_checked(
        &self,
        _privilege: &Privilege,
    ) -> Result<admin::PrivilegeCreation, StoreError> {
        unsupported("create_checked")
    }
    /// Replaces the privilege if the stored state is `seen`, in ONE unit with the checks.
    async fn replace_seen(
        &self,
        _privilege: &Privilege,
        _seen: &admin::PrivilegeState,
    ) -> Result<admin::PrivilegeWrite, StoreError> {
        unsupported("replace_seen")
    }
    /// Deletes the privilege. With `seen`, only while the stored state is that one. Without
    /// `force` it is refused while a role holds it; with `force` the roles lose it in the same
    /// unit. `NotFound` when absent.
    async fn delete_seen(
        &self,
        _id: PrivilegeId,
        _seen: Option<&admin::PrivilegeState>,
        _force: bool,
    ) -> Result<admin::PrivilegeRemoval, StoreError> {
        unsupported("delete_seen")
    }
}

/// Content selectors.
#[async_trait]
pub trait SelectorRepo: Send + Sync {
    /// Finds by id.
    async fn get(&self, id: ContentSelectorId) -> Result<Option<ContentSelector>, StoreError>;
    /// Lists all.
    async fn list(&self) -> Result<Vec<ContentSelector>, StoreError>;
    /// Inserts.
    async fn create(&self, selector: &ContentSelector) -> Result<(), StoreError>;
    /// Replaces.
    async fn update(&self, selector: &ContentSelector) -> Result<(), StoreError>;
    /// Deletes. `Conflict` while a privilege references it.
    async fn delete(&self, id: ContentSelectorId) -> Result<(), StoreError>;
    /// Replaces as [`Self::update`], only while the stored change time is `seen`. `false`, and
    /// nothing written, when the selector changed since. The comparison is part of the write:
    /// of two callers that read the same state one gets `false`.
    async fn update_seen(
        &self,
        _selector: &ContentSelector,
        _seen: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        Err(StoreError::Invalid(
            "update_seen is not supported by this store".to_owned(),
        ))
    }
    /// Deletes as [`Self::delete`], only while the stored change time is `seen`. `false`, and
    /// nothing deleted, when the selector changed since.
    async fn delete_seen(
        &self,
        _id: ContentSelectorId,
        _seen: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        Err(StoreError::Invalid(
            "delete_seen is not supported by this store".to_owned(),
        ))
    }
}

/// Group to role mappings.
#[async_trait]
pub trait IdpMappingRepo: Send + Sync {
    /// Mappings of one provider ordered by priority.
    async fn list(&self, provider: IdpProvider) -> Result<Vec<IdpGroupMapping>, StoreError>;
    /// Inserts or replaces by `(provider, external_group)`.
    async fn upsert(&self, mapping: &IdpGroupMapping) -> Result<(), StoreError>;
    /// Deletes.
    async fn delete(&self, id: IdpGroupMappingId) -> Result<(), StoreError>;
}
