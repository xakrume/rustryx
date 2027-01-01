//! The administration of roles and privileges: the guarded writes, the holders and the filtered
//! lists of `rustryx_core::ports::role_admin`.
//!
//! Every method holds the one lock of the store from its first read to its last write, which is
//! what the advisory lock of the role graph and the locked row are in the real schema: the
//! comparison with the expected state, the checks and the write are one unit.
//!
//! The foreign keys of the real schema are stated here by hand. A delete takes the rows that
//! cascade there (role to privilege, role to role, user to role). A group mapping restricts
//! there, so the plain delete refuses while one names the role, and only the forced delete of
//! [`MemStore::remove_role`] removes the mappings first.

use std::collections::HashMap;

use rustryx_core::error::StoreError;
use rustryx_core::identity::{Privilege, Role, RoleOrigin, RoleRef};
use rustryx_core::ids::{PrivilegeId, RoleId};
use rustryx_core::ports::role_admin::{MAX_LISTED_HOLDERS, nests_itself, selector_of, sorted_once};
use rustryx_core::ports::{
    InvalidationEvent, Page, PageRequest, PrivilegeCreation, PrivilegeFilter, PrivilegeHolders,
    PrivilegeRef, PrivilegeRemoval, PrivilegeState, PrivilegeWrite, RoleCreation, RoleFilter,
    RoleHolders, RoleMapping, RoleRemoval, RoleState, RoleUsage, RoleUser, RoleWrite,
};

use super::paging::paginate_ordered;
use super::state::State;
use super::{MemStore, conflict, not_found};

/// Why a role cannot be written as asked.
enum RoleFault {
    NameTaken,
    Cycle,
    UnknownPrivilege(PrivilegeId),
    UnknownRole(RoleId),
}

/// The first `MAX_LISTED_HOLDERS` of `all`, and how many there are.
fn listed<T>(mut all: Vec<T>) -> (Vec<T>, u64) {
    let total = u64::try_from(all.len()).unwrap_or(u64::MAX);
    all.truncate(MAX_LISTED_HOLDERS);
    (all, total)
}

fn role_ref(role: &Role) -> RoleRef {
    RoleRef {
        id: role.id,
        name: role.name.clone(),
    }
}

fn by_name(mut roles: Vec<RoleRef>) -> Vec<RoleRef> {
    roles.sort_by(|a, b| a.name.cmp(&b.name));
    roles
}

/// The role as a store keeps it: never built in, its lists sorted and without repeats.
fn stored_role(role: &Role) -> Role {
    Role {
        builtin: false,
        privilege_ids: sorted_once(role.privilege_ids.iter().copied()),
        nested_role_ids: sorted_once(role.nested_role_ids.iter().copied()),
        ..role.clone()
    }
}

fn stored_privilege(privilege: &Privilege) -> Privilege {
    Privilege {
        builtin: false,
        actions: sorted_once(privilege.actions.iter().copied()),
        ..privilege.clone()
    }
}

impl State {
    /// The first reason `role` cannot be written, in the order every store checks them.
    fn role_fault(&self, role: &Role) -> Option<RoleFault> {
        let taken = |other: &Role| other.id != role.id && other.name == role.name;
        if self.roles.values().any(taken) {
            return Some(RoleFault::NameTaken);
        }
        let nested_of = |id: RoleId| {
            let stored = self.roles.get(&id);
            stored
                .map(|r| r.nested_role_ids.clone())
                .unwrap_or_default()
        };
        if nests_itself(role.id, &role.nested_role_ids, nested_of) {
            return Some(RoleFault::Cycle);
        }
        let privileges = sorted_once(role.privilege_ids.iter().copied());
        if let Some(id) = privileges
            .iter()
            .find(|id| !self.privileges.contains_key(id))
        {
            return Some(RoleFault::UnknownPrivilege(*id));
        }
        let nested = sorted_once(role.nested_role_ids.iter().copied());
        let unknown = nested.iter().find(|id| !self.roles.contains_key(id));
        unknown.map(|id| RoleFault::UnknownRole(*id))
    }

    fn mapped_to(&self, id: RoleId) -> Vec<RoleMapping> {
        let mut mappings: Vec<RoleMapping> = self
            .mappings
            .values()
            .filter(|mapping| mapping.role_id == id)
            .map(|mapping| RoleMapping {
                id: mapping.id,
                provider: mapping.provider,
                external_group: mapping.external_group.clone(),
            })
            .collect();
        mappings.sort_by(|a, b| (&a.external_group, a.id).cmp(&(&b.external_group, b.id)));
        mappings
    }

    /// The accounts that hold the role through a row of origin `manual`, by name.
    fn assigned_by_hand(&self, id: RoleId) -> Vec<RoleUser> {
        let manual = (id, RoleOrigin::Manual);
        let mut users: Vec<RoleUser> = self
            .users
            .values()
            .filter(|user| {
                let rows = self.user_roles.get(&user.id);
                rows.is_some_and(|rows| rows.contains(&manual))
            })
            .map(|user| RoleUser {
                id: user.id,
                username: user.username.clone(),
            })
            .collect();
        users.sort_by_key(|user| user.username.to_lowercase());
        users
    }

    fn role_holders(&self, id: RoleId) -> RoleHolders {
        let nesting = |role: &&Role| role.nested_role_ids.contains(&id);
        let parents = by_name(self.roles.values().filter(nesting).map(role_ref).collect());
        let (parents, parents_total) = listed(parents);
        let (mappings, mappings_total) = listed(self.mapped_to(id));
        let (users, users_total) = listed(self.assigned_by_hand(id));
        RoleHolders {
            parents,
            parents_total,
            mappings,
            mappings_total,
            users,
            users_total,
        }
    }

    fn privilege_holders(&self, id: PrivilegeId) -> PrivilegeHolders {
        let holding = |role: &&Role| role.privilege_ids.contains(&id);
        let roles = by_name(self.roles.values().filter(holding).map(role_ref).collect());
        let (roles, total) = listed(roles);
        PrivilegeHolders { roles, total }
    }

    fn role_usage(&self, role: &Role) -> RoleUsage {
        let mut privileges: Vec<PrivilegeRef> = role
            .privilege_ids
            .iter()
            .filter_map(|id| self.privileges.get(id))
            .map(|privilege| PrivilegeRef {
                id: privilege.id,
                name: privilege.name.clone(),
                builtin: privilege.builtin,
            })
            .collect();
        privileges.sort_by(|a, b| a.name.cmp(&b.name));
        let nested = role.nested_role_ids.iter();
        let nested_roles = by_name(
            nested
                .filter_map(|id| self.roles.get(id))
                .map(role_ref)
                .collect(),
        );
        let count = |len: usize| u64::try_from(len).unwrap_or(u64::MAX);
        RoleUsage {
            privileges,
            nested_roles,
            assigned_users: count(self.assigned_by_hand(role.id).len()),
            mapped_groups: count(self.mapped_to(role.id).len()),
        }
    }

    /// True when the selector `privilege` grants through is not stored.
    fn lacks_selector_of(&self, privilege: &Privilege) -> bool {
        selector_of(&privilege.grant).is_some_and(|id| !self.selectors.contains_key(&id))
    }

    fn privilege_name_taken(&self, privilege: &Privilege) -> bool {
        let taken = |other: &Privilege| other.id != privilege.id && other.name == privilege.name;
        self.privileges.values().any(taken)
    }

    /// Takes the role from everything that refers to it, as the cascading foreign keys do, and
    /// with `mappings` also the group mappings, which restrict in the real schema.
    fn detach_role(&mut self, id: RoleId, mappings: bool) {
        self.roles.remove(&id);
        for assigned in self.user_roles.values_mut() {
            assigned.retain(|(role_id, _)| *role_id != id);
        }
        for other in self.roles.values_mut() {
            other.nested_role_ids.retain(|nested| *nested != id);
        }
        if mappings {
            self.mappings.retain(|_, mapping| mapping.role_id != id);
        }
    }
}

impl MemStore {
    pub(super) fn create_role_checked(&self, role: &Role) -> Result<RoleCreation, StoreError> {
        let mut state = self.tables()?;
        if state.roles.contains_key(&role.id) {
            return Err(conflict(format!("role id {} already exists", role.id)));
        }
        if let Some(fault) = state.role_fault(role) {
            return Ok(match fault {
                RoleFault::NameTaken => RoleCreation::NameTaken,
                RoleFault::Cycle => RoleCreation::Cycle,
                RoleFault::UnknownPrivilege(id) => RoleCreation::UnknownPrivilege(id),
                RoleFault::UnknownRole(id) => RoleCreation::UnknownRole(id),
            });
        }
        state.roles.insert(role.id, stored_role(role));
        drop(state);
        self.notify(InvalidationEvent::Rbac);
        Ok(RoleCreation::Created)
    }

    pub(super) fn replace_role_seen(
        &self,
        role: &Role,
        seen: &RoleState,
    ) -> Result<RoleWrite, StoreError> {
        let mut state = self.tables()?;
        let stored = state.roles.get(&role.id);
        let stored = stored.ok_or_else(|| not_found("role", role.id))?;
        if stored.builtin {
            return Ok(RoleWrite::Builtin);
        }
        if RoleState::of(stored) != *seen {
            return Ok(RoleWrite::Stale);
        }
        if let Some(fault) = state.role_fault(role) {
            return Ok(match fault {
                RoleFault::NameTaken => RoleWrite::NameTaken,
                RoleFault::Cycle => RoleWrite::Cycle,
                RoleFault::UnknownPrivilege(id) => RoleWrite::UnknownPrivilege(id),
                RoleFault::UnknownRole(id) => RoleWrite::UnknownRole(id),
            });
        }
        state.roles.insert(role.id, stored_role(role));
        drop(state);
        self.notify(InvalidationEvent::Rbac);
        Ok(RoleWrite::Written)
    }

    pub(super) fn remove_role(
        &self,
        id: RoleId,
        seen: Option<&RoleState>,
        force: bool,
    ) -> Result<RoleRemoval, StoreError> {
        let mut state = self.tables()?;
        let stored = state.roles.get(&id).ok_or_else(|| not_found("role", id))?;
        if stored.builtin {
            return Ok(RoleRemoval::Builtin);
        }
        if seen.is_some_and(|seen| RoleState::of(stored) != *seen) {
            return Ok(RoleRemoval::Stale);
        }
        let holders = state.role_holders(id);
        if !force && !holders.is_empty() {
            return Ok(RoleRemoval::InUse(holders));
        }
        state.detach_role(id, true);
        drop(state);
        self.notify(InvalidationEvent::Rbac);
        Ok(RoleRemoval::Removed { holders })
    }

    /// The delete of the port without force: it takes what cascades and refuses for a group
    /// mapping, as the real schema does.
    pub(super) fn remove_role_plainly(&self, id: RoleId) -> Result<(), StoreError> {
        let mut state = self.tables()?;
        let stored = state.roles.get(&id).ok_or_else(|| not_found("role", id))?;
        if stored.builtin {
            return Err(conflict("built-in roles cannot be deleted"));
        }
        if !state.mapped_to(id).is_empty() {
            return Err(conflict("role is referenced by a group mapping"));
        }
        state.detach_role(id, false);
        drop(state);
        self.notify(InvalidationEvent::Rbac);
        Ok(())
    }

    pub(super) fn list_roles(
        &self,
        filter: &RoleFilter,
        page: &PageRequest,
    ) -> Result<Page<Role>, StoreError> {
        let state = self.tables()?;
        let selected = state.roles.values().filter(|role| filter.matches(role));
        let rows = selected.map(|role| (role.name.clone(), role.clone()));
        paginate_ordered(rows.collect(), page, "roles", false)
    }

    pub(super) fn usage_of_roles(
        &self,
        ids: &[RoleId],
    ) -> Result<HashMap<RoleId, RoleUsage>, StoreError> {
        let state = self.tables()?;
        let stored = ids.iter().filter_map(|id| state.roles.get(id));
        Ok(stored
            .map(|role| (role.id, state.role_usage(role)))
            .collect())
    }

    pub(super) fn create_privilege_checked(
        &self,
        privilege: &Privilege,
    ) -> Result<PrivilegeCreation, StoreError> {
        let mut state = self.tables()?;
        if state.privileges.contains_key(&privilege.id) {
            let id = privilege.id;
            return Err(conflict(format!("privilege id {id} already exists")));
        }
        if state.privilege_name_taken(privilege) {
            return Ok(PrivilegeCreation::NameTaken);
        }
        if state.lacks_selector_of(privilege) {
            return Ok(PrivilegeCreation::UnknownSelector);
        }
        let stored = stored_privilege(privilege);
        state.privileges.insert(privilege.id, stored);
        drop(state);
        self.notify(InvalidationEvent::Rbac);
        Ok(PrivilegeCreation::Created)
    }

    pub(super) fn replace_privilege_seen(
        &self,
        privilege: &Privilege,
        seen: &PrivilegeState,
    ) -> Result<PrivilegeWrite, StoreError> {
        let mut state = self.tables()?;
        let stored = state.privileges.get(&privilege.id);
        let stored = stored.ok_or_else(|| not_found("privilege", privilege.id))?;
        if stored.builtin {
            return Ok(PrivilegeWrite::Builtin);
        }
        if PrivilegeState::of(stored) != *seen {
            return Ok(PrivilegeWrite::Stale);
        }
        if state.privilege_name_taken(privilege) {
            return Ok(PrivilegeWrite::NameTaken);
        }
        if state.lacks_selector_of(privilege) {
            return Ok(PrivilegeWrite::UnknownSelector);
        }
        let stored = stored_privilege(privilege);
        state.privileges.insert(privilege.id, stored);
        drop(state);
        self.notify(InvalidationEvent::Rbac);
        Ok(PrivilegeWrite::Written)
    }

    pub(super) fn remove_privilege(
        &self,
        id: PrivilegeId,
        seen: Option<&PrivilegeState>,
        force: bool,
    ) -> Result<PrivilegeRemoval, StoreError> {
        let mut state = self.tables()?;
        let stored = state.privileges.get(&id);
        let stored = stored.ok_or_else(|| not_found("privilege", id))?;
        if stored.builtin {
            return Ok(PrivilegeRemoval::Builtin);
        }
        if seen.is_some_and(|seen| PrivilegeState::of(stored) != *seen) {
            return Ok(PrivilegeRemoval::Stale);
        }
        let holders = state.privilege_holders(id);
        if !force && holders.total > 0 {
            return Ok(PrivilegeRemoval::InUse(holders));
        }
        state.privileges.remove(&id);
        for role in state.roles.values_mut() {
            role.privilege_ids.retain(|attached| *attached != id);
        }
        drop(state);
        self.notify(InvalidationEvent::Rbac);
        Ok(PrivilegeRemoval::Removed { holders })
    }

    pub(super) fn list_privileges(
        &self,
        filter: &PrivilegeFilter,
        page: &PageRequest,
    ) -> Result<Page<Privilege>, StoreError> {
        let state = self.tables()?;
        let selected = state.privileges.values().filter(|p| filter.matches(p));
        let rows = selected.map(|p| (p.name.clone(), p.clone()));
        paginate_ordered(rows.collect(), page, "privileges", false)
    }

    pub(super) fn roles_of_privileges(
        &self,
        ids: &[PrivilegeId],
    ) -> Result<HashMap<PrivilegeId, Vec<RoleRef>>, StoreError> {
        let state = self.tables()?;
        let held = ids.iter().filter_map(|id| {
            let holding = |role: &&Role| role.privilege_ids.contains(id);
            let roles = by_name(state.roles.values().filter(holding).map(role_ref).collect());
            (!roles.is_empty()).then_some((*id, roles))
        });
        Ok(held.collect())
    }
}
