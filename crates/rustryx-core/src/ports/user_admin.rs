//! What the administration of accounts asks of [`UserRepo`](super::UserRepo): the state an edit
//! expects to find, the outcomes of the guarded writes and the filter of the list.
//!
//! **The last administrator.** An administrator in the sense of this rule is an enabled, local
//! account that holds `nx-admin` through a row of origin `manual`
//! ([`counts_as_administrator`]). An edit that disables the last one, a role set that takes
//! `nx-admin` from it and its deletion are refused with a typed outcome and write nothing. The
//! count and the write are one unit in every store, so of two requests that each remove one of
//! the last two administrators exactly one is refused. An account that is not such an
//! administrator itself is never refused by this rule.
//!
//! **The expected state.** An edit names the [`UserState`] its caller read. The store compares
//! it with the stored one inside the write, so of two edits that read the same state one is
//! [`UserWrite::Stale`].
//!
//! The rules that need no store are plain functions here, so the in-memory double applies the
//! ones the SQL of `rustryx-db` states.

use crate::error::StoreError;
use crate::identity::{User, UserSource};
use crate::ids::RoleId;

/// The profile and the status of an account: what an edit stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserProfile {
    /// Human readable name.
    pub display_name: Option<String>,
    /// Contact address.
    pub email: Option<String>,
    /// Whether the account may authenticate.
    pub enabled: bool,
}

/// The writable state of an account: what its entity tag covers and what an edit expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserState {
    /// Profile and status.
    pub profile: UserProfile,
    /// The roles held through a row of origin `manual`, sorted and without repeats.
    pub manual_roles: Vec<RoleId>,
}

impl UserState {
    /// The state of `user` with these manual roles, in any order.
    #[must_use]
    pub fn of(user: &User, manual_roles: impl IntoIterator<Item = RoleId>) -> Self {
        Self {
            profile: UserProfile {
                display_name: user.display_name.clone(),
                email: user.email.clone(),
                enabled: user.enabled,
            },
            manual_roles: sorted_roles(manual_roles),
        }
    }
}

/// `roles` sorted and without repeats: the order [`UserState`] keeps them in.
#[must_use]
pub fn sorted_roles(roles: impl IntoIterator<Item = RoleId>) -> Vec<RoleId> {
    let mut roles: Vec<RoleId> = roles.into_iter().collect();
    roles.sort_unstable();
    roles.dedup();
    roles
}

/// True for an account the rule of the last administrator counts and protects.
/// `holds_manual_admin` says whether it holds `nx-admin` through a row of origin `manual`.
#[must_use]
pub fn counts_as_administrator(user: &User, holds_manual_admin: bool) -> bool {
    user.enabled && user.source == UserSource::Local && holds_manual_admin
}

/// What [`UserRepo::create_with_roles`](super::UserRepo::create_with_roles) found.
#[derive(Debug, Clone)]
pub enum UserCreation {
    /// The account and its roles are stored.
    Created(User),
    /// The name is taken, compared without case, by an account of this source. Nothing is stored.
    NameTaken(UserSource),
    /// This role does not exist. Nothing is stored, the account included.
    UnknownRole(RoleId),
}

/// What a guarded edit of an account found. Only [`UserWrite::Written`] changed anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserWrite {
    /// The change is stored.
    Written,
    /// The stored state is not the expected one: somebody changed the account since it was read.
    Stale,
    /// The change would leave no administrator.
    LastAdmin,
    /// This role does not exist.
    UnknownRole(RoleId),
}

/// What [`UserRepo::delete_seen`](super::UserRepo::delete_seen) found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserRemoval {
    /// The account is gone.
    Removed {
        /// Names of the projects whose last project administrator it was, sorted. They have
        /// none now.
        projects_without_admin: Vec<String>,
    },
    /// The stored state is not the expected one.
    Stale,
    /// The account is the last administrator.
    LastAdmin,
}

/// What [`UserRepo::reset_password`](super::UserRepo::reset_password) found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordReset {
    /// The hash and the cut of the sessions are stored.
    Reset,
    /// The account belongs to an identity provider and has no password here.
    NotLocal,
}

/// The order of [`UserRepo::list_filtered`](super::UserRepo::list_filtered). A page token is
/// bound to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UserSort {
    /// By name without case, in byte order.
    #[default]
    Username,
    /// [`UserSort::Username`] backwards.
    UsernameDescending,
    /// Oldest first, accounts of one instant by id.
    CreatedAt,
    /// [`UserSort::CreatedAt`] backwards.
    CreatedAtDescending,
}

impl UserSort {
    /// Every order, for the tests of a store.
    pub const ALL: [Self; 4] = [
        Self::Username,
        Self::UsernameDescending,
        Self::CreatedAt,
        Self::CreatedAtDescending,
    ];

    /// The value of the query parameter `sort`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Username => "username",
            Self::UsernameDescending => "-username",
            Self::CreatedAt => "created_at",
            Self::CreatedAtDescending => "-created_at",
        }
    }

    /// The order a value of `sort` names.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|sort| sort.as_str() == text)
    }

    /// True for the two orders that run backwards.
    #[must_use]
    pub const fn descending(self) -> bool {
        matches!(self, Self::UsernameDescending | Self::CreatedAtDescending)
    }

    /// True for the two orders by creation time.
    #[must_use]
    pub const fn by_creation(self) -> bool {
        matches!(self, Self::CreatedAt | Self::CreatedAtDescending)
    }
}

/// What the accounts of a listing are narrowed by. The parts combine with AND and are applied
/// before the page is cut.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserFilter {
    /// A prefix of the name, the e-mail address or the display name, compared without case.
    /// The characters `%`, `_` and `\` stand for themselves.
    pub prefix: Option<String>,
    /// The source of the account.
    pub source: Option<UserSource>,
    /// The status of the account.
    pub enabled: Option<bool>,
    /// The name of a role the account holds through a row of any origin.
    pub role: Option<String>,
    /// The order of the result.
    pub sort: UserSort,
}

impl UserFilter {
    /// True when `user`, which holds the roles `role_names`, is selected.
    #[must_use]
    pub fn matches(&self, user: &User, role_names: &[&str]) -> bool {
        self.prefix.as_deref().is_none_or(|prefix| {
            let prefix = prefix.to_lowercase();
            let starts = |text: &str| text.to_lowercase().starts_with(&prefix);
            starts(&user.username)
                || user.email.as_deref().is_some_and(starts)
                || user.display_name.as_deref().is_some_and(starts)
        }) && self.source.is_none_or(|source| user.source == source)
            && self.enabled.is_none_or(|enabled| user.enabled == enabled)
            && self
                .role
                .as_deref()
                .is_none_or(|role| role_names.contains(&role))
    }
}

/// The answer of a store that does not implement a method of this file.
pub(super) fn unsupported<T>(method: &'static str) -> Result<T, StoreError> {
    Err(StoreError::Invalid(format!(
        "{method} is not supported by this store"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::UserId;
    use crate::testing::at;

    fn account(name: &str, source: UserSource) -> User {
        User {
            id: UserId::generate(),
            username: name.to_owned(),
            source,
            issuer: None,
            subject: None,
            email: Some("Ada@Example.org".to_owned()),
            display_name: Some("Countess".to_owned()),
            enabled: true,
            password_hash: None,
            tokens_valid_after: None,
            created_at: at(),
        }
    }

    #[test]
    fn only_an_enabled_local_holder_of_the_manual_role_counts() {
        let local = account("ada", UserSource::Local);
        assert!(counts_as_administrator(&local, true));
        assert!(!counts_as_administrator(&local, false));
        let disabled = User {
            enabled: false,
            ..local.clone()
        };
        assert!(!counts_as_administrator(&disabled, true));
        for source in [UserSource::Ldap, UserSource::Oidc] {
            assert!(!counts_as_administrator(&account("ada", source), true));
        }
    }

    #[test]
    fn the_state_keeps_its_roles_sorted_and_once() {
        let (low, high) = {
            let (a, b) = (RoleId::generate(), RoleId::generate());
            (a.min(b), a.max(b))
        };
        let user = account("ada", UserSource::Local);
        let state = UserState::of(&user, [high, low, high]);
        assert_eq!(state.manual_roles, [low, high]);
        assert_eq!(state, UserState::of(&user, [low, high]));
        assert_eq!(state.profile.email.as_deref(), Some("Ada@Example.org"));
    }

    #[test]
    fn a_sort_is_read_back_from_its_name_and_nothing_else_is() {
        for sort in UserSort::ALL {
            assert_eq!(UserSort::parse(sort.as_str()), Some(sort));
        }
        assert_eq!(UserSort::default(), UserSort::Username);
        for other in ["", "name", "Username", "+username", "-id"] {
            assert_eq!(UserSort::parse(other), None, "{other}");
        }
        assert!(UserSort::CreatedAtDescending.descending());
        assert!(UserSort::CreatedAtDescending.by_creation());
        assert!(!UserSort::Username.descending());
        assert!(!UserSort::UsernameDescending.by_creation());
    }

    #[test]
    fn a_prefix_matches_any_of_the_three_texts_without_case() {
        let user = account("ada", UserSource::Local);
        let with = |prefix: &str| UserFilter {
            prefix: Some(prefix.to_owned()),
            ..UserFilter::default()
        };
        for prefix in ["AD", "ada@", "count", ""] {
            assert!(with(prefix).matches(&user, &[]), "{prefix}");
        }
        for prefix in ["da", "example", "ess", "%", "a_a"] {
            assert!(!with(prefix).matches(&user, &[]), "{prefix}");
        }
    }

    #[test]
    fn every_part_of_a_filter_has_to_match() {
        let user = account("ada", UserSource::Local);
        let all = UserFilter {
            prefix: Some("a".to_owned()),
            source: Some(UserSource::Local),
            enabled: Some(true),
            role: Some("nx-admin".to_owned()),
            sort: UserSort::Username,
        };
        assert!(UserFilter::default().matches(&user, &[]));
        assert!(all.matches(&user, &["nx-developer", "nx-admin"]));
        assert!(!all.matches(&user, &["nx-developer"]));
        for other in [
            UserFilter {
                source: Some(UserSource::Ldap),
                ..all.clone()
            },
            UserFilter {
                enabled: Some(false),
                ..all.clone()
            },
            UserFilter {
                prefix: Some("b".to_owned()),
                ..all.clone()
            },
        ] {
            assert!(!other.matches(&user, &["nx-admin"]), "{other:?}");
        }
    }
}
