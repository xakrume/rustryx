//! What the administration of roles and privileges asks of [`RoleRepo`](super::RoleRepo) and
//! [`PrivilegeRepo`](super::PrivilegeRepo): the state an edit expects to find, the outcomes of
//! the guarded writes, what holds a role or a privilege, and the filters of the lists.
//!
//! **The expected state.** A replace and a delete name the [`RoleState`] or [`PrivilegeState`]
//! their caller read. The store compares it with the stored one inside the write, so of two
//! writers that read the same state one is `Stale`. The state is canonical: the ids and the
//! actions are sorted and without repeats, so two stores that keep them in another order give
//! the same state, and the entity tag made of it is the same on both.
//!
//! **Built-in rows** are read only. Every guarded write answers `Builtin` for one and writes
//! nothing. `nx-admin` is built in, so no write of this file can take the administration from
//! an account: the rule of the last administrator (`user_admin`) needs no check here.
//!
//! **What holds a role** ([`RoleHolders`]): the roles that nest it, the group mappings that
//! grant it and the accounts that hold it through a row of origin `manual`. Rows of the origins
//! `oidc` and `ldap` are written by the group mappings and are no holders of their own: they go
//! with the role. A delete without `force` is refused while a holder exists; with `force` the
//! holders lose the role and the role goes, in one unit.
//!
//! The rules that need no store are plain functions here, so the in-memory double applies the
//! ones the SQL of `rustryx-db` states.

use crate::identity::{Action, IdpProvider, Privilege, PrivilegeGrant, Role, RoleRef};
use crate::ids::{ContentSelectorId, IdpGroupMappingId, PrivilegeId, RoleId, UserId};

/// How many holders of each kind a refusal names. The totals are counted in full.
pub const MAX_LISTED_HOLDERS: usize = 100;

/// `values` sorted and without repeats: the order the states keep their lists in.
#[must_use]
pub fn sorted_once<T: Ord>(values: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut sorted: Vec<T> = values.into_iter().collect();
    sorted.sort_unstable();
    sorted.dedup();
    sorted
}

/// The writable state of a role: what its entity tag covers and what an edit expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleState {
    /// Unique name.
    pub name: String,
    /// Description.
    pub description: String,
    /// The privileges attached to the role itself, sorted and without repeats.
    pub privilege_ids: Vec<PrivilegeId>,
    /// The roles nested in it, sorted and without repeats.
    pub nested_role_ids: Vec<RoleId>,
}

impl RoleState {
    /// The state of `role`, whatever order it lists its privileges and roles in.
    #[must_use]
    pub fn of(role: &Role) -> Self {
        Self {
            name: role.name.clone(),
            description: role.description.clone(),
            privilege_ids: sorted_once(role.privilege_ids.iter().copied()),
            nested_role_ids: sorted_once(role.nested_role_ids.iter().copied()),
        }
    }
}

/// The writable state of a privilege: what its entity tag covers and what an edit expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegeState {
    /// Unique name.
    pub name: String,
    /// Description.
    pub description: String,
    /// What it applies to.
    pub grant: PrivilegeGrant,
    /// The allowed actions, sorted (browse, read, write, delete) and without repeats.
    pub actions: Vec<Action>,
}

impl PrivilegeState {
    /// The state of `privilege`, whatever order it lists its actions in.
    #[must_use]
    pub fn of(privilege: &Privilege) -> Self {
        Self {
            name: privilege.name.clone(),
            description: privilege.description.clone(),
            grant: privilege.grant.clone(),
            actions: sorted_once(privilege.actions.iter().copied()),
        }
    }
}

/// The selector a grant goes through, if it is of that kind.
#[must_use]
pub fn selector_of(grant: &PrivilegeGrant) -> Option<ContentSelectorId> {
    match grant {
        PrivilegeGrant::RepositoryContentSelector { selector_id, .. } => Some(*selector_id),
        _ => None,
    }
}

/// The repository a grant names (`*` for every one), if it is a grant on repositories.
#[must_use]
pub fn repository_of(grant: &PrivilegeGrant) -> Option<&str> {
    match grant {
        PrivilegeGrant::RepositoryView { repository, .. }
        | PrivilegeGrant::RepositoryContentSelector { repository, .. } => Some(repository),
        _ => None,
    }
}

/// The kind of a grant as the list filters by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantKind {
    /// Everything, including administration.
    Admin,
    /// Actions on a repository.
    RepositoryView,
    /// Actions on the part of a repository a selector matches.
    RepositoryContentSelector,
}

impl GrantKind {
    /// Every kind the list filters by.
    pub const ALL: [Self; 3] = [
        Self::Admin,
        Self::RepositoryView,
        Self::RepositoryContentSelector,
    ];

    /// The name of the kind in the API and in the store.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::RepositoryView => "repository-view",
            Self::RepositoryContentSelector => "repository-content-selector",
        }
    }

    /// The kind with that name.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }

    /// The kind of `grant`. `None` for a grant the list does not filter by.
    #[must_use]
    pub fn of(grant: &PrivilegeGrant) -> Option<Self> {
        match grant {
            PrivilegeGrant::Admin => Some(Self::Admin),
            PrivilegeGrant::RepositoryView { .. } => Some(Self::RepositoryView),
            PrivilegeGrant::RepositoryContentSelector { .. } => {
                Some(Self::RepositoryContentSelector)
            }
            _ => None,
        }
    }
}

/// True when `name` starts with `prefix`, compared without case. No prefix selects every name.
#[must_use]
pub fn name_has_prefix(name: &str, prefix: Option<&str>) -> bool {
    prefix.is_none_or(|prefix| name.to_lowercase().starts_with(&prefix.to_lowercase()))
}

/// What the list of roles selects. Every part that is set has to match. The order is the name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleFilter {
    /// A prefix of the name, compared without case. `%`, `_` and `\` stand for themselves.
    pub prefix: Option<String>,
    /// Only built-in or only custom roles.
    pub builtin: Option<bool>,
}

impl RoleFilter {
    /// True when `role` is selected.
    #[must_use]
    pub fn matches(&self, role: &Role) -> bool {
        name_has_prefix(&role.name, self.prefix.as_deref())
            && self.builtin.is_none_or(|builtin| role.builtin == builtin)
    }
}

/// What the list of privileges selects. Every part that is set has to match. The order is the
/// name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrivilegeFilter {
    /// A prefix of the name, compared without case. `%`, `_` and `\` stand for themselves.
    pub prefix: Option<String>,
    /// Only built-in or only custom privileges.
    pub builtin: Option<bool>,
    /// The kind of the grant.
    pub kind: Option<GrantKind>,
    /// The repository the grant names, as it is stored: `*` selects the grants on every
    /// repository and nothing else.
    pub repository: Option<String>,
}

impl PrivilegeFilter {
    /// True when `privilege` is selected.
    #[must_use]
    pub fn matches(&self, privilege: &Privilege) -> bool {
        name_has_prefix(&privilege.name, self.prefix.as_deref())
            && self
                .builtin
                .is_none_or(|builtin| privilege.builtin == builtin)
            && self
                .kind
                .is_none_or(|kind| GrantKind::of(&privilege.grant) == Some(kind))
            && self
                .repository
                .as_deref()
                .is_none_or(|wanted| repository_of(&privilege.grant) == Some(wanted))
    }
}

/// A privilege by id and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegeRef {
    /// Privilege id.
    pub id: PrivilegeId,
    /// Privilege name.
    pub name: String,
    /// Whether it is built in.
    pub builtin: bool,
}

/// What a role refers to and how much it is used: what its view adds to the role itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleUsage {
    /// The privileges attached to the role itself, by name.
    pub privileges: Vec<PrivilegeRef>,
    /// The roles nested in it, by name.
    pub nested_roles: Vec<RoleRef>,
    /// The accounts that hold it through a row of origin `manual`.
    pub assigned_users: u64,
    /// The group mappings that grant it.
    pub mapped_groups: u64,
}

/// An account that holds a role through a row of origin `manual`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleUser {
    /// Account id.
    pub id: UserId,
    /// Account name.
    pub username: String,
}

/// A group mapping that grants a role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleMapping {
    /// Mapping id.
    pub id: IdpGroupMappingId,
    /// The provider of the group.
    pub provider: IdpProvider,
    /// The group as the provider names it.
    pub external_group: String,
}

/// What holds a role. Each list is sorted by name and names at most [`MAX_LISTED_HOLDERS`];
/// the totals count all of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleHolders {
    /// The roles that nest it.
    pub parents: Vec<RoleRef>,
    /// How many roles nest it.
    pub parents_total: u64,
    /// The group mappings that grant it.
    pub mappings: Vec<RoleMapping>,
    /// How many group mappings grant it.
    pub mappings_total: u64,
    /// The accounts that hold it through a row of origin `manual`.
    pub users: Vec<RoleUser>,
    /// How many accounts hold it that way.
    pub users_total: u64,
}

impl RoleHolders {
    /// True when nothing holds the role.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.parents_total == 0 && self.mappings_total == 0 && self.users_total == 0
    }
}

/// What a store made of a role to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleCreation {
    /// The role is stored with its privileges and its nesting.
    Created,
    /// Another role has the name. Nothing was written.
    NameTaken,
    /// A privilege to attach does not exist. Nothing was written.
    UnknownPrivilege(PrivilegeId),
    /// A role to nest does not exist. Nothing was written.
    UnknownRole(RoleId),
    /// The nesting would lead back to the role. Nothing was written.
    Cycle,
}

/// What a store made of the replacement of a role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleWrite {
    /// The role is replaced.
    Written,
    /// The stored state is not the expected one. Nothing was written.
    Stale,
    /// The role is built in. Nothing was written.
    Builtin,
    /// Another role has the new name. Nothing was written.
    NameTaken,
    /// The nesting would lead back to the role. Nothing was written.
    Cycle,
    /// A privilege to attach does not exist. Nothing was written.
    UnknownPrivilege(PrivilegeId),
    /// A role to nest does not exist. Nothing was written.
    UnknownRole(RoleId),
}

/// What a store made of the deletion of a role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleRemoval {
    /// The role is gone, and so is every row that referred to it. `holders` is what held it
    /// until then and lost it with this delete.
    Removed {
        /// What held the role.
        holders: RoleHolders,
    },
    /// The stored state is not the expected one. Nothing was deleted.
    Stale,
    /// The role is built in. Nothing was deleted.
    Builtin,
    /// Something holds the role and the delete was not forced. Nothing was deleted.
    InUse(RoleHolders),
}

/// What a store made of a privilege to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivilegeCreation {
    /// The privilege is stored.
    Created,
    /// Another privilege has the name. Nothing was written.
    NameTaken,
    /// The selector of the grant does not exist. Nothing was written.
    UnknownSelector,
}

/// What a store made of the replacement of a privilege.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivilegeWrite {
    /// The privilege is replaced.
    Written,
    /// The stored state is not the expected one. Nothing was written.
    Stale,
    /// The privilege is built in. Nothing was written.
    Builtin,
    /// Another privilege has the new name. Nothing was written.
    NameTaken,
    /// The selector of the grant does not exist. Nothing was written.
    UnknownSelector,
}

/// The roles that hold a privilege themselves, sorted by name. At most
/// [`MAX_LISTED_HOLDERS`] are named; `total` counts all of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrivilegeHolders {
    /// The roles.
    pub roles: Vec<RoleRef>,
    /// How many roles hold it.
    pub total: u64,
}

/// What a store made of the deletion of a privilege.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivilegeRemoval {
    /// The privilege is gone. `holders` are the roles that held it until then.
    Removed {
        /// The roles that held the privilege.
        holders: PrivilegeHolders,
    },
    /// The stored state is not the expected one. Nothing was deleted.
    Stale,
    /// The privilege is built in. Nothing was deleted.
    Builtin,
    /// A role holds the privilege and the delete was not forced. Nothing was deleted.
    InUse(PrivilegeHolders),
}

/// Whether nesting `nested` into the role `id` would lead back to it. `nested_of` gives the
/// roles a stored role nests; the role `id` itself is never expanded, so its stored nesting,
/// which the write replaces, does not count.
#[must_use]
pub fn nests_itself(
    id: RoleId,
    nested: &[RoleId],
    nested_of: impl Fn(RoleId) -> Vec<RoleId>,
) -> bool {
    let mut seen = std::collections::HashSet::new();
    let mut pending = nested.to_vec();
    while let Some(next) = pending.pop() {
        if next == id {
            return true;
        }
        if seen.insert(next) {
            pending.extend(nested_of(next));
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::model::RepoFormat;

    fn role(name: &str, privileges: Vec<PrivilegeId>, nested: Vec<RoleId>) -> Role {
        Role {
            id: RoleId::generate(),
            name: name.to_owned(),
            description: String::new(),
            builtin: false,
            privilege_ids: privileges,
            nested_role_ids: nested,
        }
    }

    fn privilege(name: &str, grant: PrivilegeGrant, actions: Vec<Action>) -> Privilege {
        Privilege {
            id: PrivilegeId::generate(),
            name: name.to_owned(),
            description: String::new(),
            builtin: false,
            grant,
            actions,
        }
    }

    fn view(repository: &str) -> PrivilegeGrant {
        PrivilegeGrant::RepositoryView {
            format: Some(RepoFormat::Raw),
            repository: repository.to_owned(),
        }
    }

    #[test]
    fn the_state_of_a_role_does_not_depend_on_the_order_of_its_lists() {
        let (p, q) = (PrivilegeId::generate(), PrivilegeId::generate());
        let (a, b) = (RoleId::generate(), RoleId::generate());
        let one = role("r", vec![p, q, p], vec![a, b]);
        let other = Role {
            privilege_ids: vec![q, p],
            nested_role_ids: vec![b, a, a],
            ..one.clone()
        };
        assert_eq!(RoleState::of(&one), RoleState::of(&other));
        assert_eq!(RoleState::of(&one).privilege_ids.len(), 2);
        let renamed = Role {
            name: "s".to_owned(),
            ..one.clone()
        };
        assert_ne!(RoleState::of(&one), RoleState::of(&renamed));
    }

    #[test]
    fn the_state_of_a_privilege_keeps_its_actions_in_one_order() {
        let one = privilege("p", view("raw"), vec![Action::Write, Action::Browse]);
        let other = Privilege {
            actions: vec![Action::Browse, Action::Write, Action::Browse],
            ..one.clone()
        };
        assert_eq!(PrivilegeState::of(&one), PrivilegeState::of(&other));
        assert_eq!(
            PrivilegeState::of(&one).actions,
            [Action::Browse, Action::Write]
        );
        let wider = Privilege {
            grant: view("*"),
            ..one.clone()
        };
        assert_ne!(PrivilegeState::of(&one), PrivilegeState::of(&wider));
    }

    #[test]
    fn a_prefix_is_compared_without_case() {
        assert!(name_has_prefix("Maven-Publishers", Some("maven")));
        assert!(name_has_prefix("maven", Some("MAV")));
        assert!(!name_has_prefix("npm-readers", Some("maven")));
        assert!(name_has_prefix("anything", None));
    }

    #[test]
    fn every_part_of_the_filter_of_roles_has_to_match() {
        let custom = role("maven-publishers", Vec::new(), Vec::new());
        let builtin = Role {
            builtin: true,
            ..role("nx-developer", Vec::new(), Vec::new())
        };
        assert!(RoleFilter::default().matches(&custom));
        let only_custom = RoleFilter {
            prefix: Some("M".to_owned()),
            builtin: Some(false),
        };
        assert!(only_custom.matches(&custom));
        assert!(!only_custom.matches(&builtin));
        let other_prefix = RoleFilter {
            prefix: Some("nx".to_owned()),
            builtin: Some(false),
        };
        assert!(!other_prefix.matches(&custom));
        assert!(!other_prefix.matches(&builtin));
    }

    #[test]
    fn the_filter_of_privileges_knows_the_kind_and_the_repository() {
        const NONE: [&str; 0] = [];
        let all = privilege("all", PrivilegeGrant::Admin, vec![Action::Read]);
        let raw = privilege("raw-read", view("raw"), vec![Action::Read]);
        let every = privilege("every-read", view("*"), vec![Action::Read]);
        let by = |filter: &PrivilegeFilter| {
            [&all, &raw, &every]
                .into_iter()
                .filter(|p| filter.matches(p))
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>()
        };
        let kind = |kind| PrivilegeFilter {
            kind: Some(kind),
            ..PrivilegeFilter::default()
        };
        let repository = |name: &str| PrivilegeFilter {
            repository: Some(name.to_owned()),
            ..PrivilegeFilter::default()
        };
        assert_eq!(by(&PrivilegeFilter::default()).len(), 3);
        assert_eq!(by(&kind(GrantKind::Admin)), ["all"]);
        assert_eq!(by(&kind(GrantKind::RepositoryView)).len(), 2);
        assert_eq!(by(&kind(GrantKind::RepositoryContentSelector)), NONE);
        // `*` is the stored value of a grant on every repository, not a pattern.
        assert_eq!(by(&repository("*")), ["every-read"]);
        assert_eq!(by(&repository("raw")), ["raw-read"]);
        assert_eq!(by(&repository("ra")), NONE);
    }

    #[test]
    fn the_kinds_have_the_names_of_the_grants() {
        for kind in GrantKind::ALL {
            assert_eq!(GrantKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(GrantKind::parse("application"), None);
        assert_eq!(GrantKind::of(&view("raw")), Some(GrantKind::RepositoryView));
        assert_eq!(repository_of(&PrivilegeGrant::Admin), None);
        assert_eq!(selector_of(&view("raw")), None);
    }

    #[test]
    fn a_nesting_that_leads_back_is_a_cycle() {
        let (a, b, c) = (RoleId::generate(), RoleId::generate(), RoleId::generate());
        // a nests b, b nests c.
        let stored: HashMap<RoleId, Vec<RoleId>> =
            [(a, vec![b]), (b, vec![c]), (c, Vec::new())].into();
        let nested_of = |id: RoleId| stored.get(&id).cloned().unwrap_or_default();
        assert!(nests_itself(c, &[a], nested_of));
        assert!(nests_itself(a, &[a], nested_of));
        assert!(!nests_itself(a, &[b, c], nested_of));
        // The stored nesting of the written role is replaced, so it closes no cycle.
        assert!(!nests_itself(a, &[c], nested_of));
        assert!(!nests_itself(a, &[RoleId::generate()], nested_of));
    }

    #[test]
    fn holders_are_empty_only_without_any() {
        assert!(RoleHolders::default().is_empty());
        let held = RoleHolders {
            parents_total: 1,
            ..RoleHolders::default()
        };
        assert!(!held.is_empty());
    }
}
