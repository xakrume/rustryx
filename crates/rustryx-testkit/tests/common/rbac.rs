//! What the `MemStore` tests of roles and of privileges both build and read.

#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "shared by two test binaries, each of which uses a part; a panic is the failure signal"
)]

use rustryx_core::identity::{
    Action, IdpGroupMapping, IdpProvider, Privilege, PrivilegeGrant, ROLE_NX_DEVELOPER, Role, User,
    UserSource,
};
use rustryx_core::ids::{IdpGroupMappingId, PrivilegeId, RoleId};
use rustryx_core::model::RepoFormat;
use rustryx_core::ports::{
    IdpMappingRepo, PageRequest, PrivilegeCreation, PrivilegeHolders, PrivilegeRemoval,
    PrivilegeRepo, PrivilegeState, RoleCreation, RoleHolders, RoleRemoval, RoleRepo, RoleState,
    UserCreation, UserRepo,
};
use rustryx_testkit::fixtures::user;
use rustryx_testkit::{MemStore, builtin_role_id};

pub fn role(name: &str, privileges: &[PrivilegeId], nested: &[RoleId]) -> Role {
    Role {
        id: RoleId::generate(),
        name: name.to_owned(),
        description: format!("about {name}"),
        builtin: false,
        privilege_ids: privileges.to_vec(),
        nested_role_ids: nested.to_vec(),
    }
}

pub fn view(repository: &str) -> PrivilegeGrant {
    PrivilegeGrant::RepositoryView {
        format: Some(RepoFormat::Raw),
        repository: repository.to_owned(),
    }
}

pub fn privilege(name: &str, grant: PrivilegeGrant) -> Privilege {
    Privilege {
        id: PrivilegeId::generate(),
        name: name.to_owned(),
        description: String::new(),
        builtin: false,
        grant,
        actions: vec![Action::Read, Action::Browse],
    }
}

pub async fn made_role(
    store: &MemStore,
    name: &str,
    privileges: &[PrivilegeId],
    nested: &[RoleId],
) -> Role {
    let role = role(name, privileges, nested);
    let made = RoleRepo::create_checked(store, &role).await.unwrap();
    assert_eq!(made, RoleCreation::Created, "{name}");
    role
}

pub async fn made_privilege(store: &MemStore, name: &str, repository: &str) -> Privilege {
    let privilege = privilege(name, view(repository));
    let made = PrivilegeRepo::create_checked(store, &privilege)
        .await
        .unwrap();
    assert_eq!(made, PrivilegeCreation::Created, "{name}");
    privilege
}

pub async fn account(store: &MemStore, name: &str, roles: &[RoleId]) -> User {
    let new = user(name, UserSource::Local);
    let made = UserRepo::create_with_roles(store, &new, roles)
        .await
        .unwrap();
    let made = match made {
        UserCreation::Created(user) => Some(user),
        UserCreation::NameTaken(_) | UserCreation::UnknownRole(_) => None,
    };
    made.expect("the account is created")
}

pub async fn mapped(store: &MemStore, group: &str, role: RoleId) -> IdpGroupMapping {
    let mapping = IdpGroupMapping {
        id: IdpGroupMappingId::generate(),
        provider: IdpProvider::Oidc,
        external_group: group.to_owned(),
        role_id: role,
        priority: 0,
    };
    IdpMappingRepo::upsert(store, &mapping).await.unwrap();
    mapping
}

pub async fn stored_role(store: &MemStore, id: RoleId) -> Option<Role> {
    RoleRepo::get(store, id).await.unwrap()
}

pub async fn role_state(store: &MemStore, id: RoleId) -> RoleState {
    RoleState::of(&stored_role(store, id).await.expect("the role is stored"))
}

pub async fn privilege_state(store: &MemStore, id: PrivilegeId) -> PrivilegeState {
    let stored = PrivilegeRepo::get(store, id).await.unwrap();
    PrivilegeState::of(&stored.expect("the privilege is stored"))
}

pub async fn role_names(store: &MemStore, user: &User) -> Vec<String> {
    let rows = UserRepo::roles_of(store, user.id).await.unwrap();
    rows.into_iter().map(|(role, _)| role.name).collect()
}

/// What held a role that a delete removed.
pub fn gone_role(removal: RoleRemoval) -> RoleHolders {
    let holders = match removal {
        RoleRemoval::Removed { holders } => Some(holders),
        RoleRemoval::Stale | RoleRemoval::Builtin | RoleRemoval::InUse(_) => None,
    };
    holders.expect("the role is deleted")
}

/// What holds a role that a delete kept.
pub fn kept_role(removal: RoleRemoval) -> RoleHolders {
    let holders = match removal {
        RoleRemoval::InUse(holders) => Some(holders),
        RoleRemoval::Stale | RoleRemoval::Builtin | RoleRemoval::Removed { .. } => None,
    };
    holders.expect("the role is in use")
}

/// The roles that held a privilege a delete removed.
pub fn gone_privilege(removal: PrivilegeRemoval) -> PrivilegeHolders {
    let holders = match removal {
        PrivilegeRemoval::Removed { holders } => Some(holders),
        PrivilegeRemoval::Stale | PrivilegeRemoval::Builtin | PrivilegeRemoval::InUse(_) => None,
    };
    holders.expect("the privilege is deleted")
}

/// The roles that hold a privilege a delete kept.
pub fn kept_privilege(removal: PrivilegeRemoval) -> PrivilegeHolders {
    let holders = match removal {
        PrivilegeRemoval::InUse(holders) => Some(holders),
        PrivilegeRemoval::Stale | PrivilegeRemoval::Builtin | PrivilegeRemoval::Removed { .. } => {
            None
        }
    };
    holders.expect("the privilege is in use")
}

pub fn all() -> PageRequest {
    PageRequest {
        limit: 1000,
        after: None,
    }
}

pub fn developer() -> RoleId {
    builtin_role_id(ROLE_NX_DEVELOPER).unwrap()
}
