//! Users, role assignments, API tokens and failed-login counters.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use rustryx_core::Secret;
use rustryx_core::error::StoreError;
use rustryx_core::identity::{ApiToken, NewUser, RoleOrigin, RoleRef, User, UserSource};
use rustryx_core::ids::{ApiTokenId, RoleId, UserId};
use rustryx_core::ports::{
    InvalidationEvent, LoginAttemptRepo, LoginKey, LoginState, OwnedToken, Page, PageRequest,
    PasswordReset, Revocation, TokenFilter, TokenOwner, TokenRepo, UserCreation, UserFilter,
    UserProfile, UserRemoval, UserRepo, UserState, UserWrite,
};
use rustryx_core::project::ProjectSubject;
use time::OffsetDateTime;

use super::paging::{paginate, paginate_towards};
use super::state::State;
use super::{MemStore, conflict, not_found};
use crate::support::add_std;

/// Stable sort rank so `roles_of` returns the same order on every call.
pub(super) const fn origin_rank(origin: RoleOrigin) -> u8 {
    match origin {
        RoleOrigin::Manual => 0,
        RoleOrigin::Oidc => 1,
        RoleOrigin::Ldap => 2,
    }
}

/// True when the account holds the name of `new`. Names are compared without case, as the
/// unique index on `lower(username)` of the real schema compares them.
pub(super) fn same_name(user: &User, new: &NewUser) -> bool {
    user.username.to_lowercase() == new.username.to_lowercase()
}

/// The account `new` describes, created at `now` and enabled.
pub(super) fn new_account(new: &NewUser, now: OffsetDateTime) -> User {
    User {
        id: UserId::generate(),
        username: new.username.clone(),
        source: new.source,
        issuer: new.issuer.clone(),
        subject: new.subject.clone(),
        email: new.email.clone(),
        display_name: new.display_name.clone(),
        enabled: true,
        password_hash: new.password_hash.clone(),
        tokens_valid_after: None,
        created_at: now,
    }
}

impl State {
    /// Removes the account with what the real schema deletes along with it: its role rows, its
    /// tokens and its own project roles. Group rows are not its own.
    pub(super) fn remove_account(&mut self, id: UserId) -> bool {
        if self.users.remove(&id).is_none() {
            return false;
        }
        self.user_roles.remove(&id);
        let owned: Vec<ApiTokenId> = self
            .tokens
            .values()
            .filter(|token| token.user_id == id)
            .map(|token| token.id)
            .collect();
        for token in owned {
            self.tokens.remove(&token);
            self.token_notified.remove(&token);
        }
        self.members
            .retain(|_, member| member.subject != ProjectSubject::User { user_id: id });
        true
    }
}

#[async_trait]
impl UserRepo for MemStore {
    async fn get(&self, id: UserId) -> Result<Option<User>, StoreError> {
        Ok(self.tables()?.users.get(&id).cloned())
    }

    async fn find_by_username(&self, username: &str) -> Result<Option<User>, StoreError> {
        let state = self.tables()?;
        let wanted = username.to_lowercase();
        Ok(state
            .users
            .values()
            .find(|u| u.username.to_lowercase() == wanted)
            .cloned())
    }

    async fn find_external(
        &self,
        source: UserSource,
        issuer: Option<&str>,
        subject: Option<&str>,
    ) -> Result<Option<User>, StoreError> {
        // Without a subject there is nothing to match on. Falling back to username or
        // email here would let an identity provider claim someone else's account.
        let Some(subject) = subject else {
            return Ok(None);
        };
        let state = self.tables()?;
        Ok(state
            .users
            .values()
            .find(|u| {
                u.source == source
                    && u.issuer.as_deref() == issuer
                    && u.subject.as_deref() == Some(subject)
            })
            .cloned())
    }

    async fn create(&self, new: &NewUser) -> Result<User, StoreError> {
        let now = self.now();
        let mut state = self.tables()?;
        if state.users.values().any(|u| same_name(u, new)) {
            return Err(conflict(format!(
                "username {} already exists",
                new.username
            )));
        }
        let external_taken = new.source != UserSource::Local
            && new.subject.is_some()
            && state.users.values().any(|u| {
                u.source == new.source && u.issuer == new.issuer && u.subject == new.subject
            });
        if external_taken {
            return Err(conflict("external identity already exists"));
        }
        let user = new_account(new, now);
        state.users.insert(user.id, user.clone());
        Ok(user)
    }

    async fn list(&self, page: &PageRequest) -> Result<Page<User>, StoreError> {
        let rows: Vec<(String, User)> = self
            .tables()?
            .users
            .values()
            .map(|u| (u.username.clone(), u.clone()))
            .collect();
        paginate(rows, page)
    }

    async fn set_password_hash(&self, id: UserId, hash: &str) -> Result<(), StoreError> {
        let mut state = self.tables()?;
        let user = state
            .users
            .get_mut(&id)
            .ok_or_else(|| not_found("user", id))?;
        user.password_hash = Some(Secret::new(hash));
        Ok(())
    }

    async fn set_password_hash_if(
        &self,
        id: UserId,
        old_hash: &str,
        new_hash: &str,
    ) -> Result<bool, StoreError> {
        let mut state = self.tables()?;
        let user = state
            .users
            .get_mut(&id)
            .ok_or_else(|| not_found("user", id))?;
        // Compare and set under the one lock, the stand in for
        // `UPDATE ... WHERE password_hash = $old`. A user without a hash never matches.
        if user.password_hash.as_ref().map(Secret::expose) != Some(old_hash) {
            return Ok(false);
        }
        user.password_hash = Some(Secret::new(new_hash));
        Ok(true)
    }

    async fn change_password_if(
        &self,
        id: UserId,
        old_hash: &str,
        new_hash: &str,
        valid_after: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut state = self.tables()?;
        let user = state
            .users
            .get_mut(&id)
            .ok_or_else(|| not_found("user", id))?;
        if user.password_hash.as_ref().map(Secret::expose) != Some(old_hash) {
            return Ok(false);
        }
        user.password_hash = Some(Secret::new(new_hash));
        // `GREATEST` of the real statement: a cut that is already later stays, and none loses.
        user.tokens_valid_after = user.tokens_valid_after.max(Some(valid_after));
        drop(state);
        self.notify(InvalidationEvent::User(id.as_uuid()));
        Ok(true)
    }

    async fn set_enabled(&self, id: UserId, enabled: bool) -> Result<(), StoreError> {
        let mut state = self.tables()?;
        let user = state
            .users
            .get_mut(&id)
            .ok_or_else(|| not_found("user", id))?;
        user.enabled = enabled;
        drop(state);
        self.notify(InvalidationEvent::User(id.as_uuid()));
        Ok(())
    }

    async fn set_tokens_valid_after(
        &self,
        id: UserId,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let mut state = self.tables()?;
        let user = state
            .users
            .get_mut(&id)
            .ok_or_else(|| not_found("user", id))?;
        // `GREATEST` of the real statement, as above.
        user.tokens_valid_after = user.tokens_valid_after.max(Some(at));
        drop(state);
        self.notify(InvalidationEvent::User(id.as_uuid()));
        Ok(())
    }

    async fn roles_of(&self, id: UserId) -> Result<Vec<(RoleRef, RoleOrigin)>, StoreError> {
        Ok(self.tables()?.roles_with_origin(id))
    }

    async fn replace_roles_for_origin(
        &self,
        id: UserId,
        origin: RoleOrigin,
        roles: &[RoleId],
    ) -> Result<(), StoreError> {
        let mut state = self.tables()?;
        if !state.users.contains_key(&id) {
            return Err(not_found("user", id));
        }
        // Validate everything first so a bad role id cannot leave the user half updated.
        if let Some(missing) = roles.iter().find(|r| !state.roles.contains_key(r)) {
            return Err(not_found("role", missing));
        }
        let mut seen = HashSet::new();
        let assigned = state.user_roles.entry(id).or_default();
        // Only rows of `origin` are replaced: a manual grant must survive an OIDC or LDAP
        // sync that no longer lists the group, and the reverse.
        assigned.retain(|(_, existing)| *existing != origin);
        assigned.extend(
            roles
                .iter()
                .filter(|role| seen.insert(**role))
                .map(|role| (*role, origin)),
        );
        drop(state);
        self.notify(InvalidationEvent::User(id.as_uuid()));
        Ok(())
    }

    async fn delete(&self, id: UserId) -> Result<(), StoreError> {
        let mut state = self.tables()?;
        if !state.remove_account(id) {
            return Err(not_found("user", id));
        }
        drop(state);
        self.notify(InvalidationEvent::User(id.as_uuid()));
        Ok(())
    }

    async fn create_with_roles(
        &self,
        new: &NewUser,
        manual_roles: &[RoleId],
    ) -> Result<UserCreation, StoreError> {
        self.create_account_with_roles(new, manual_roles)
    }

    async fn edit_seen(
        &self,
        id: UserId,
        seen: &UserState,
        next: &UserProfile,
        cut: OffsetDateTime,
    ) -> Result<UserWrite, StoreError> {
        self.edit_account_seen(id, seen, next, cut)
    }

    async fn set_manual_roles_seen(
        &self,
        id: UserId,
        seen: &UserState,
        roles: &[RoleId],
    ) -> Result<UserWrite, StoreError> {
        self.set_account_roles_seen(id, seen, roles)
    }

    async fn delete_seen(
        &self,
        id: UserId,
        seen: Option<&UserState>,
    ) -> Result<UserRemoval, StoreError> {
        self.delete_account_seen(id, seen)
    }

    async fn reset_password(
        &self,
        id: UserId,
        new_hash: &str,
        cut: OffsetDateTime,
    ) -> Result<PasswordReset, StoreError> {
        self.reset_account_password(id, new_hash, cut)
    }

    async fn list_filtered(
        &self,
        filter: &UserFilter,
        page: &PageRequest,
    ) -> Result<Page<User>, StoreError> {
        self.list_accounts(filter, page)
    }

    async fn roles_of_many(
        &self,
        ids: &[UserId],
    ) -> Result<HashMap<UserId, Vec<(RoleRef, RoleOrigin)>>, StoreError> {
        self.roles_of_accounts(ids)
    }
}

/// The token with its owner. A token whose owner is not stored has no row in the database, where
/// a foreign key ties the two, so a read by id or a listing does not show it here either.
fn with_owner(state: &State, token: &ApiToken) -> Option<OwnedToken> {
    let owner = state.users.get(&token.user_id)?;
    Some(OwnedToken {
        token: token.clone(),
        owner: TokenOwner::from(owner),
    })
}

/// `(created_at, id)` as a text that sorts like the pair.
pub(super) fn creation_key(created_at: OffsetDateTime, id: impl fmt::Display) -> String {
    /// More nanoseconds than any representable time lies before 1970, so no number is negative.
    const EPOCH: i128 = 1_000_000_000_000_000_000_000;
    let instant = EPOCH + created_at.unix_timestamp_nanos();
    format!("{instant:022}:{id}")
}

#[async_trait]
impl TokenRepo for MemStore {
    async fn create(&self, token: &ApiToken) -> Result<(), StoreError> {
        let mut state = self.tables()?;
        let duplicate = state
            .tokens
            .values()
            .any(|t| t.id == token.id || t.token_hash == token.token_hash);
        if duplicate {
            return Err(conflict("api token already exists"));
        }
        state.tokens.insert(token.id, token.clone());
        Ok(())
    }

    async fn find_by_hash(&self, token_hash: &str) -> Result<Option<ApiToken>, StoreError> {
        let state = self.tables()?;
        Ok(state
            .tokens
            .values()
            .find(|t| t.token_hash == token_hash)
            .cloned())
    }

    async fn list_for_user(&self, user_id: UserId) -> Result<Vec<ApiToken>, StoreError> {
        let state = self.tables()?;
        let mut tokens: Vec<ApiToken> = state
            .tokens
            .values()
            .filter(|t| t.user_id == user_id)
            .cloned()
            .collect();
        tokens.sort_by_key(|t| (t.created_at, t.id));
        Ok(tokens)
    }

    async fn get_owned(&self, id: ApiTokenId) -> Result<Option<OwnedToken>, StoreError> {
        let state = self.tables()?;
        Ok(state
            .tokens
            .get(&id)
            .and_then(|token| with_owner(&state, token)))
    }

    async fn list_owned(
        &self,
        filter: &TokenFilter,
        now: OffsetDateTime,
        page: &PageRequest,
    ) -> Result<Page<OwnedToken>, StoreError> {
        let state = self.tables()?;
        let rows = state
            .tokens
            .values()
            .filter(|token| filter.matches(token, now))
            .filter_map(|token| {
                let key = creation_key(token.created_at, token.id);
                Some((key, with_owner(&state, token)?))
            })
            .collect();
        paginate_towards(rows, page, true)
    }

    async fn revoke(&self, id: ApiTokenId, at: OffsetDateTime) -> Result<Revocation, StoreError> {
        let mut state = self.tables()?;
        let token = state
            .tokens
            .get_mut(&id)
            .ok_or_else(|| not_found("api token", id))?;
        // Revoking twice keeps the first time: the audit trail says when access ended.
        let first = token.revoked_at.is_none();
        let revoked_at = *token.revoked_at.get_or_insert(at);
        let owner = token.user_id;
        drop(state);
        self.notify(InvalidationEvent::User(owner.as_uuid()));
        Ok(Revocation { revoked_at, first })
    }

    async fn touch_last_used(&self, id: ApiTokenId, at: OffsetDateTime) -> Result<(), StoreError> {
        let mut state = self.tables()?;
        // A token deleted between the request and the flush is not an error: the `touch_*`
        // calls are idempotent counters and the authenticator coalesces them anyway.
        if let Some(token) = state.tokens.get_mut(&id) {
            token.last_used_at = Some(token.last_used_at.map_or(at, |old| old.max(at)));
        }
        Ok(())
    }

    async fn list_expiring(
        &self,
        within: Duration,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<ApiToken>, StoreError> {
        let horizon = add_std(now, within);
        let state = self.tables()?;
        // Not yet expired and expiring inside the window, still usable (a revoked token needs
        // no warning), and without a notice. Soonest expiry first.
        let mut tokens: Vec<ApiToken> = state
            .tokens
            .values()
            .filter(|t| t.revoked_at.is_none())
            .filter(|t| t.expires_at.is_some_and(|at| at > now && at <= horizon))
            .filter(|t| !state.token_notified.contains_key(&t.id))
            .cloned()
            .collect();
        tokens.sort_by_key(|t| (t.expires_at, t.id));
        tokens.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(tokens)
    }

    async fn mark_expiry_notified(
        &self,
        id: ApiTokenId,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let mut state = self.tables()?;
        // Idempotent for a token that is gone: the notice job can race a delete.
        if state.tokens.contains_key(&id) {
            state.token_notified.entry(id).or_insert(at);
        }
        Ok(())
    }

    async fn count_active(
        &self,
        owners: &[UserId],
        now: OffsetDateTime,
    ) -> Result<HashMap<UserId, u64>, StoreError> {
        self.count_active_tokens(owners, now)
    }
}

#[async_trait]
impl LoginAttemptRepo for MemStore {
    async fn register_failure(
        &self,
        key: &LoginKey,
        at: OffsetDateTime,
    ) -> Result<LoginState, StoreError> {
        let mut state = self.tables()?;
        // Read-modify-write under the one lock stands in for the atomic SQL upsert.
        let entry = state
            .login_attempts
            .entry(key.clone())
            .or_insert(LoginState {
                failures: 0,
                last_failure_at: None,
            });
        entry.failures = entry.failures.saturating_add(1);
        entry.last_failure_at = Some(at);
        Ok(entry.clone())
    }

    async fn state(&self, key: &LoginKey) -> Result<LoginState, StoreError> {
        let state = self.tables()?;
        Ok(state
            .login_attempts
            .get(key)
            .cloned()
            .unwrap_or(LoginState {
                failures: 0,
                last_failure_at: None,
            }))
    }

    async fn reset(&self, key: &LoginKey) -> Result<(), StoreError> {
        self.tables()?.login_attempts.remove(key);
        Ok(())
    }
}
