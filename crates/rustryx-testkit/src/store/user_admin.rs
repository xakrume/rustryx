//! The administration of accounts: the guarded writes and the filtered list of
//! `rustryx_core::ports::user_admin`.
//!
//! Every method holds the one lock of the store from its first read to its last write, which is
//! what the advisory lock and the locked row are in the real schema: the comparison with the
//! expected state, the count of the administrators and the write are one unit.

use std::collections::HashMap;

use rustryx_core::Secret;
use rustryx_core::error::StoreError;
use rustryx_core::identity::{NewUser, ROLE_NX_ADMIN, RoleOrigin, RoleRef, User, UserSource};
use rustryx_core::ids::{RoleId, UserId};
use rustryx_core::ports::user_admin::{counts_as_administrator, sorted_roles};
use rustryx_core::ports::{
    InvalidationEvent, Page, PageRequest, PasswordReset, TokenState, UserCreation, UserFilter,
    UserProfile, UserRemoval, UserState, UserWrite,
};
use rustryx_core::project::{ProjectRole, ProjectSubject};
use time::OffsetDateTime;

use super::paging::paginate_ordered;
use super::state::State;
use super::users::{creation_key, new_account, origin_rank, same_name};
use super::{MemStore, not_found};

impl State {
    fn manual_roles(&self, id: UserId) -> Vec<RoleId> {
        let rows = self.user_roles.get(&id).into_iter().flatten();
        sorted_roles(
            rows.filter(|(_, origin)| *origin == RoleOrigin::Manual)
                .map(|(role, _)| *role),
        )
    }

    fn names(&self, roles: &[RoleId]) -> Vec<&str> {
        roles
            .iter()
            .filter_map(|role| self.roles.get(role))
            .map(|role| role.name.as_str())
            .collect()
    }

    fn is_administrator(&self, user: &User) -> bool {
        let manual = self.manual_roles(user.id);
        counts_as_administrator(user, self.names(&manual).contains(&ROLE_NX_ADMIN))
    }

    /// True when another account than `id` is an administrator.
    fn has_other_administrator(&self, id: UserId) -> bool {
        self.users
            .values()
            .any(|user| user.id != id && self.is_administrator(user))
    }

    /// True when taking the administration from `user` would leave nobody with it.
    fn is_last_administrator(&self, user: &User) -> bool {
        self.is_administrator(user) && !self.has_other_administrator(user.id)
    }

    fn state_of(&self, user: &User) -> UserState {
        UserState::of(user, self.manual_roles(user.id))
    }

    fn unknown_role(&self, roles: &[RoleId]) -> Option<RoleId> {
        roles
            .iter()
            .find(|role| !self.roles.contains_key(role))
            .copied()
    }

    fn set_manual_roles(&mut self, id: UserId, roles: &[RoleId]) {
        let assigned = self.user_roles.entry(id).or_default();
        assigned.retain(|(_, origin)| *origin != RoleOrigin::Manual);
        assigned.extend(
            sorted_roles(roles.iter().copied())
                .into_iter()
                .map(|role| (role, RoleOrigin::Manual)),
        );
    }

    /// The names of the roles of every origin, for the filter of the list.
    fn role_names_of(&self, id: UserId) -> Vec<&str> {
        let rows = self.user_roles.get(&id).into_iter().flatten();
        let ids: Vec<RoleId> = rows.map(|(role, _)| *role).collect();
        self.names(&ids)
    }

    pub(super) fn roles_with_origin(&self, id: UserId) -> Vec<(RoleRef, RoleOrigin)> {
        let rows = self.user_roles.get(&id).into_iter().flatten();
        let mut roles: Vec<(RoleRef, RoleOrigin)> = rows
            .filter_map(|(role_id, origin)| {
                let role = self.roles.get(role_id)?;
                let role = RoleRef {
                    id: role.id,
                    name: role.name.clone(),
                };
                Some((role, *origin))
            })
            .collect();
        roles.sort_by_key(|(role, origin)| (role.name.clone(), origin_rank(*origin)));
        roles
    }

    /// The projects in which `id` is a project administrator in person.
    fn administered_projects(&self, id: UserId) -> Vec<rustryx_core::ids::ProjectId> {
        let own = ProjectSubject::User { user_id: id };
        self.members
            .values()
            .filter(|member| member.subject == own && member.role == ProjectRole::ProjectAdmin)
            .map(|member| member.project_id)
            .collect()
    }
}

impl MemStore {
    pub(super) fn create_account_with_roles(
        &self,
        new: &NewUser,
        manual_roles: &[RoleId],
    ) -> Result<UserCreation, StoreError> {
        let now = self.now();
        let mut state = self.tables()?;
        let holder = state.users.values().find(|user| same_name(user, new));
        if let Some(holder) = holder {
            return Ok(UserCreation::NameTaken(holder.source));
        }
        if let Some(unknown) = state.unknown_role(manual_roles) {
            return Ok(UserCreation::UnknownRole(unknown));
        }
        let user = new_account(new, now);
        state.users.insert(user.id, user.clone());
        state.set_manual_roles(user.id, manual_roles);
        drop(state);
        self.notify(InvalidationEvent::User(user.id.as_uuid()));
        Ok(UserCreation::Created(user))
    }

    pub(super) fn edit_account_seen(
        &self,
        id: UserId,
        seen: &UserState,
        next: &UserProfile,
        cut: OffsetDateTime,
    ) -> Result<UserWrite, StoreError> {
        let mut state = self.tables()?;
        let user = state.users.get(&id).ok_or_else(|| not_found("user", id))?;
        if state.state_of(user) != *seen {
            return Ok(UserWrite::Stale);
        }
        if !next.enabled && state.is_last_administrator(user) {
            return Ok(UserWrite::LastAdmin);
        }
        // `GREATEST` of the real statement, and only when the account is switched off.
        let disabling = user.enabled && !next.enabled;
        let cut = if disabling {
            user.tokens_valid_after.max(Some(cut))
        } else {
            user.tokens_valid_after
        };
        let edited = User {
            display_name: next.display_name.clone(),
            email: next.email.clone(),
            enabled: next.enabled,
            tokens_valid_after: cut,
            ..user.clone()
        };
        state.users.insert(id, edited);
        drop(state);
        self.notify(InvalidationEvent::User(id.as_uuid()));
        Ok(UserWrite::Written)
    }

    pub(super) fn set_account_roles_seen(
        &self,
        id: UserId,
        seen: &UserState,
        roles: &[RoleId],
    ) -> Result<UserWrite, StoreError> {
        let mut state = self.tables()?;
        let user = state.users.get(&id).ok_or_else(|| not_found("user", id))?;
        if state.state_of(user) != *seen {
            return Ok(UserWrite::Stale);
        }
        if let Some(unknown) = state.unknown_role(roles) {
            return Ok(UserWrite::UnknownRole(unknown));
        }
        let keeps_admin = state.names(roles).contains(&ROLE_NX_ADMIN);
        if !keeps_admin && state.is_last_administrator(user) {
            return Ok(UserWrite::LastAdmin);
        }
        state.set_manual_roles(id, roles);
        drop(state);
        self.notify(InvalidationEvent::User(id.as_uuid()));
        Ok(UserWrite::Written)
    }

    pub(super) fn delete_account_seen(
        &self,
        id: UserId,
        seen: Option<&UserState>,
    ) -> Result<UserRemoval, StoreError> {
        let mut state = self.tables()?;
        let user = state.users.get(&id).ok_or_else(|| not_found("user", id))?;
        if seen.is_some_and(|seen| state.state_of(user) != *seen) {
            return Ok(UserRemoval::Stale);
        }
        if state.is_last_administrator(user) {
            return Ok(UserRemoval::LastAdmin);
        }
        let administered = state.administered_projects(id);
        state.remove_account(id);
        let mut projects_without_admin: Vec<String> = administered
            .into_iter()
            .filter(|project| state.admin_count(*project) == 0)
            .filter_map(|project| state.projects.get(&project))
            .map(|project| project.name.to_string())
            .collect();
        projects_without_admin.sort_unstable();
        drop(state);
        self.notify(InvalidationEvent::User(id.as_uuid()));
        Ok(UserRemoval::Removed {
            projects_without_admin,
        })
    }

    pub(super) fn reset_account_password(
        &self,
        id: UserId,
        new_hash: &str,
        cut: OffsetDateTime,
    ) -> Result<PasswordReset, StoreError> {
        let mut state = self.tables()?;
        let user = state
            .users
            .get_mut(&id)
            .ok_or_else(|| not_found("user", id))?;
        if user.source != UserSource::Local {
            return Ok(PasswordReset::NotLocal);
        }
        user.password_hash = Some(Secret::new(new_hash));
        // `GREATEST` of the real statement: a cut that is already later stays.
        user.tokens_valid_after = user.tokens_valid_after.max(Some(cut));
        drop(state);
        self.notify(InvalidationEvent::User(id.as_uuid()));
        Ok(PasswordReset::Reset)
    }

    pub(super) fn list_accounts(
        &self,
        filter: &UserFilter,
        page: &PageRequest,
    ) -> Result<Page<User>, StoreError> {
        let state = self.tables()?;
        let rows: Vec<(String, User)> = state
            .users
            .values()
            .filter(|user| filter.matches(user, &state.role_names_of(user.id)))
            .map(|user| {
                let key = if filter.sort.by_creation() {
                    creation_key(user.created_at, user.id)
                } else {
                    user.username.to_lowercase()
                };
                (key, user.clone())
            })
            .collect();
        paginate_ordered(rows, page, filter.sort.as_str(), filter.sort.descending())
    }

    pub(super) fn roles_of_accounts(
        &self,
        ids: &[UserId],
    ) -> Result<HashMap<UserId, Vec<(RoleRef, RoleOrigin)>>, StoreError> {
        let state = self.tables()?;
        Ok(ids
            .iter()
            .map(|id| (*id, state.roles_with_origin(*id)))
            .filter(|(_, roles)| !roles.is_empty())
            .collect())
    }

    pub(super) fn count_active_tokens(
        &self,
        owners: &[UserId],
        now: OffsetDateTime,
    ) -> Result<HashMap<UserId, u64>, StoreError> {
        let state = self.tables()?;
        let mut counts = HashMap::new();
        let active = state
            .tokens
            .values()
            .filter(|token| owners.contains(&token.user_id))
            .filter(|token| TokenState::of(token, now) == TokenState::Active);
        for token in active {
            *counts.entry(token.user_id).or_insert(0) += 1;
        }
        Ok(counts)
    }
}
