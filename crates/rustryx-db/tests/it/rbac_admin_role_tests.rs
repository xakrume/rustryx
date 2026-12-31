//! The administration of roles: the guarded writes, what holds a role, the list and the usage.
//! `rustryx-testkit/tests/store_role_admin.rs` checks the same behaviours on `MemStore`.

use std::time::Duration;

use rustryx_core::StoreError;
use rustryx_core::identity::{
    Action, IdpGroupMapping, IdpProvider, Privilege, PrivilegeGrant, ROLE_NX_ADMIN,
    ROLE_NX_DEVELOPER, Role, RoleOrigin, User, UserSource,
};
use rustryx_core::ids::{IdpGroupMappingId, PrivilegeId, RoleId};
use rustryx_core::model::RepoFormat;
use rustryx_core::ports::{
    IdpMappingRepo, PageRequest, PrivilegeCreation, PrivilegeHolders, PrivilegeRemoval,
    PrivilegeRepo, PrivilegeState, RoleCreation, RoleFilter, RoleHolders, RoleRemoval, RoleRepo,
    RoleState, RoleWrite, UserRepo,
};
use rustryx_db::PgStore;
use uuid::uuid;

use crate::support::{TestDb, listen_rbac, next_payload};
use crate::user_admin_tests::created;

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
    store: &PgStore,
    name: &str,
    privileges: &[PrivilegeId],
    nested: &[RoleId],
) -> Role {
    let role = role(name, privileges, nested);
    let made = store.roles.create_checked(&role).await.unwrap();
    assert_eq!(made, RoleCreation::Created, "{name}");
    role
}

pub async fn made_privilege(store: &PgStore, name: &str, repository: &str) -> Privilege {
    let privilege = privilege(name, view(repository));
    let made = store.privileges.create_checked(&privilege).await.unwrap();
    assert_eq!(made, PrivilegeCreation::Created, "{name}");
    privilege
}

pub async fn account(store: &PgStore, name: &str, roles: &[RoleId]) -> User {
    created(
        store,
        &crate::user_admin_tests::account(name, UserSource::Local),
        roles,
    )
    .await
}

pub async fn mapped(store: &PgStore, group: &str, role: RoleId) -> IdpGroupMapping {
    let mapping = IdpGroupMapping {
        id: IdpGroupMappingId::generate(),
        provider: IdpProvider::Oidc,
        external_group: group.to_owned(),
        role_id: role,
        priority: 0,
    };
    store.idp_mappings.upsert(&mapping).await.unwrap();
    mapping
}

pub async fn stored_role(store: &PgStore, id: RoleId) -> Option<Role> {
    store.roles.get(id).await.unwrap()
}

pub async fn role_state(store: &PgStore, id: RoleId) -> RoleState {
    RoleState::of(&stored_role(store, id).await.expect("the role is stored"))
}

pub async fn privilege_state(store: &PgStore, id: PrivilegeId) -> PrivilegeState {
    let stored = store.privileges.get(id).await.unwrap();
    PrivilegeState::of(&stored.expect("the privilege is stored"))
}

pub async fn role_names(store: &PgStore, user: &User) -> Vec<String> {
    let rows = store.users.roles_of(user.id).await.unwrap();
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

/// The ids of the built-in roles, as migration 4 seeds them.
pub fn developer() -> RoleId {
    RoleId::from_uuid(uuid!("01900000-0000-7000-8000-000000000013"))
}

pub fn admin() -> RoleId {
    RoleId::from_uuid(uuid!("01900000-0000-7000-8000-000000000011"))
}

// create

#[tokio::test(flavor = "multi_thread")]
async fn a_created_role_is_stored_with_what_it_refers_to_and_never_built_in() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let read = made_privilege(&store, "raw-read", "raw").await;
    let mut events = listen_rbac(&db).await;
    let mut wanted = role("readers", &[read.id, read.id], &[developer()]);
    wanted.builtin = true;
    let made = store.roles.create_checked(&wanted).await.unwrap();
    assert_eq!(made, RoleCreation::Created);
    let stored = stored_role(&store, wanted.id).await.unwrap();
    assert!(!stored.builtin, "a caller cannot mint a built-in role");
    assert_eq!(stored.privilege_ids, [read.id]);
    assert_eq!(stored.nested_role_ids, [developer()]);
    assert_eq!(stored.description, "about readers");
    let payload = next_payload(&mut events, Duration::from_secs(5)).await;
    assert_eq!(payload.as_deref(), Some("rbac"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_role_that_cannot_be_created_writes_nothing() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let read = made_privilege(&store, "raw-read", "raw").await;
    made_role(&store, "readers", &[], &[]).await;
    let (ghost_privilege, ghost_role) = (PrivilegeId::generate(), RoleId::generate());
    let mut own = role("own", &[], &[]);
    own.nested_role_ids = vec![own.id];
    let cases = [
        (role("readers", &[read.id], &[]), RoleCreation::NameTaken),
        (
            role("a", &[read.id, ghost_privilege], &[]),
            RoleCreation::UnknownPrivilege(ghost_privilege),
        ),
        (
            role("b", &[], &[developer(), ghost_role]),
            RoleCreation::UnknownRole(ghost_role),
        ),
        (own, RoleCreation::Cycle),
    ];
    for (wanted, expected) in cases {
        let made = store.roles.create_checked(&wanted).await.unwrap();
        assert_eq!(made, expected, "{}", wanted.name);
        assert!(
            stored_role(&store, wanted.id).await.is_none(),
            "{}",
            wanted.name
        );
    }
    assert_eq!(store.roles.list().await.unwrap().len(), 4);
}

// roles: replace

#[tokio::test(flavor = "multi_thread")]
async fn a_replacement_stores_the_new_state_when_the_expected_one_is_there() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let read = made_privilege(&store, "raw-read", "raw").await;
    let write = made_privilege(&store, "raw-write", "raw").await;
    let inner = made_role(&store, "inner", &[], &[]).await;
    let stored = made_role(&store, "team", &[read.id], &[developer()]).await;
    let seen = role_state(&store, stored.id).await;
    let next = Role {
        name: "crew".to_owned(),
        description: "renamed".to_owned(),
        privilege_ids: vec![write.id],
        nested_role_ids: vec![inner.id],
        builtin: true,
        ..stored.clone()
    };
    let written = store.roles.replace_seen(&next, &seen).await.unwrap();
    assert_eq!(written, RoleWrite::Written);
    let after = stored_role(&store, stored.id).await.unwrap();
    assert_eq!(RoleState::of(&after), RoleState::of(&next));
    assert!(!after.builtin);

    // The state the first writer read is gone: a second one with it writes nothing.
    let again = Role {
        description: "late".to_owned(),
        ..next.clone()
    };
    let late = store.roles.replace_seen(&again, &seen).await.unwrap();
    assert_eq!(late, RoleWrite::Stale);
    assert_eq!(role_state(&store, stored.id).await.description, "renamed");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replacement_that_is_refused_writes_nothing() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let read = made_privilege(&store, "raw-read", "raw").await;
    made_role(&store, "taken", &[], &[]).await;
    let child = made_role(&store, "child", &[], &[]).await;
    let parent = made_role(&store, "parent", &[read.id], &[child.id]).await;
    let top = made_role(&store, "top", &[], &[parent.id]).await;
    let (ghost_privilege, ghost_role) = (PrivilegeId::generate(), RoleId::generate());
    let before = role_state(&store, child.id).await;
    let with = |change: fn(&mut Role)| {
        let mut next = child.clone();
        change(&mut next);
        next
    };
    let mut cases = vec![
        (with(|r| r.name = "taken".to_owned()), RoleWrite::NameTaken),
        (with(|r| r.nested_role_ids = vec![r.id]), RoleWrite::Cycle),
    ];
    // child would nest top, which reaches child through parent.
    let mut closing = child.clone();
    closing.nested_role_ids = vec![top.id];
    cases.push((closing, RoleWrite::Cycle));
    let mut unknown = child.clone();
    unknown.privilege_ids = vec![ghost_privilege];
    cases.push((unknown, RoleWrite::UnknownPrivilege(ghost_privilege)));
    let mut unknown = child.clone();
    unknown.nested_role_ids = vec![ghost_role];
    cases.push((unknown, RoleWrite::UnknownRole(ghost_role)));
    for (next, expected) in cases {
        let written = store.roles.replace_seen(&next, &before).await.unwrap();
        assert_eq!(written, expected);
        assert_eq!(role_state(&store, child.id).await, before);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_built_in_role_and_an_absent_one_are_not_replaced() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let admin = admin();
    let seen = role_state(&store, admin).await;
    let mut next = stored_role(&store, admin).await.unwrap();
    next.description = "mine".to_owned();
    next.privilege_ids = Vec::new();
    let written = store.roles.replace_seen(&next, &seen).await.unwrap();
    assert_eq!(written, RoleWrite::Builtin);
    assert_eq!(role_state(&store, admin).await, seen);

    let absent = role("absent", &[], &[]);
    let gone = store
        .roles
        .replace_seen(&absent, &RoleState::of(&absent))
        .await;
    assert!(matches!(gone, Err(StoreError::NotFound(_))), "{gone:?}");
}

// roles: delete

#[tokio::test(flavor = "multi_thread")]
async fn a_role_nothing_holds_is_deleted_with_the_rows_a_group_wrote() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let read = made_privilege(&store, "raw-read", "raw").await;
    let doomed = made_role(&store, "doomed", &[read.id], &[developer()]).await;
    let synced = account(&store, "synced", &[]).await;
    store
        .users
        .replace_roles_for_origin(synced.id, RoleOrigin::Oidc, &[doomed.id])
        .await
        .unwrap();
    let removed = store.roles.delete_seen(doomed.id, None, false).await;
    let holders = gone_role(removed.unwrap());
    assert!(holders.is_empty());
    assert!(stored_role(&store, doomed.id).await.is_none());
    assert_eq!(role_names(&store, &synced).await, Vec::<String>::new());
    // What the role referred to stays.
    assert!(store.privileges.get(read.id).await.unwrap().is_some());
    assert!(stored_role(&store, developer()).await.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_role_in_use_is_kept_and_names_what_holds_it() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let held = made_role(&store, "held", &[], &[]).await;
    let parent = made_role(&store, "parent", &[], &[held.id]).await;
    let mapping = mapped(&store, "/team/held", held.id).await;
    let zoe = account(&store, "zoe", &[held.id]).await;
    let adam = account(&store, "adam", &[held.id, developer()]).await;
    account(&store, "other", &[developer()]).await;
    let kept = store.roles.delete_seen(held.id, None, false).await;
    let holders = kept_role(kept.unwrap());
    assert_eq!((holders.parents_total, holders.mappings_total), (1, 1));
    assert_eq!(holders.users_total, 2);
    assert_eq!(holders.parents[0].id, parent.id);
    assert_eq!(holders.parents[0].name, "parent");
    assert_eq!(holders.mappings[0].id, mapping.id);
    assert_eq!(holders.mappings[0].external_group, "/team/held");
    assert_eq!(holders.mappings[0].provider, IdpProvider::Oidc);
    let users: Vec<_> = holders.users.iter().map(|u| (u.id, &*u.username)).collect();
    assert_eq!(users, [(adam.id, "adam"), (zoe.id, "zoe")]);
    assert!(stored_role(&store, held.id).await.is_some());
    assert_eq!(role_names(&store, &zoe).await, ["held"]);
    assert_eq!(
        stored_role(&store, parent.id)
            .await
            .unwrap()
            .nested_role_ids,
        [held.id]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn each_kind_of_holder_alone_keeps_the_role() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let nested = made_role(&store, "nested", &[], &[]).await;
    made_role(&store, "parent", &[], &[nested.id]).await;
    let granted = made_role(&store, "granted", &[], &[]).await;
    mapped(&store, "/g", granted.id).await;
    let assigned = made_role(&store, "assigned", &[], &[]).await;
    account(&store, "holder", &[assigned.id]).await;
    for role in [&nested, &granted, &assigned] {
        let kept = store.roles.delete_seen(role.id, None, false).await;
        assert!(matches!(kept, Ok(RoleRemoval::InUse(_))), "{}", role.name);
        assert!(
            stored_role(&store, role.id).await.is_some(),
            "{}",
            role.name
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forced_delete_takes_the_role_from_everything_that_holds_it() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let held = made_role(&store, "held", &[], &[developer()]).await;
    let parent = made_role(&store, "parent", &[], &[held.id, developer()]).await;
    mapped(&store, "/team/held", held.id).await;
    let other = mapped(&store, "/team/dev", developer()).await;
    let zoe = account(&store, "zoe", &[held.id, developer()]).await;
    let mut events = listen_rbac(&db).await;
    let removed = store.roles.delete_seen(held.id, None, true).await;
    let holders = gone_role(removed.unwrap());
    assert_eq!(
        (
            holders.parents_total,
            holders.mappings_total,
            holders.users_total
        ),
        (1, 1, 1)
    );
    assert_eq!(holders.users[0].username, "zoe");
    assert!(stored_role(&store, held.id).await.is_none());
    assert_eq!(
        stored_role(&store, parent.id)
            .await
            .unwrap()
            .nested_role_ids,
        [developer()]
    );
    assert_eq!(role_names(&store, &zoe).await, [ROLE_NX_DEVELOPER]);
    let left = store.idp_mappings.list(IdpProvider::Oidc).await.unwrap();
    let left: Vec<_> = left.iter().map(|m| m.id).collect();
    assert_eq!(left, [other.id]);
    let payload = next_payload(&mut events, Duration::from_secs(5)).await;
    assert_eq!(payload.as_deref(), Some("rbac"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delete_of_another_state_a_built_in_role_or_an_absent_one_deletes_nothing() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let role = made_role(&store, "team", &[], &[]).await;
    let mut other = role_state(&store, role.id).await;
    other.description = "what somebody else read".to_owned();
    let stale = store.roles.delete_seen(role.id, Some(&other), true).await;
    assert_eq!(stale.unwrap(), RoleRemoval::Stale);
    assert!(stored_role(&store, role.id).await.is_some());

    let seen = role_state(&store, role.id).await;
    let removed = store.roles.delete_seen(role.id, Some(&seen), false).await;
    assert!(matches!(removed, Ok(RoleRemoval::Removed { .. })));

    let gone = store.roles.delete_seen(role.id, None, true).await;
    assert!(matches!(gone, Err(StoreError::NotFound(_))), "{gone:?}");
}

/// `nx-admin` cannot go, forced or not, so no delete of a role takes the administration from
/// the last administrator.
#[tokio::test(flavor = "multi_thread")]
async fn the_role_of_the_administrators_is_never_deleted() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let admin = admin();
    let root = account(&store, "root", &[admin]).await;
    for force in [false, true] {
        let kept = store.roles.delete_seen(admin, None, force).await;
        assert_eq!(kept.unwrap(), RoleRemoval::Builtin, "force {force}");
    }
    assert_eq!(role_names(&store, &root).await, [ROLE_NX_ADMIN]);
    // A role the last administrator also holds goes without touching the administration.
    let extra = made_role(&store, "extra", &[], &[]).await;
    store
        .users
        .replace_roles_for_origin(root.id, RoleOrigin::Manual, &[admin, extra.id])
        .await
        .unwrap();
    let removed = store.roles.delete_seen(extra.id, None, true).await;
    assert!(matches!(removed, Ok(RoleRemoval::Removed { .. })));
    assert_eq!(role_names(&store, &root).await, [ROLE_NX_ADMIN]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_names_at_most_a_hundred_holders_of_a_kind_and_counts_all() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let held = made_role(&store, "held", &[], &[]).await;
    for index in 0..103 {
        account(&store, &format!("user-{index:03}"), &[held.id]).await;
    }
    let kept = store.roles.delete_seen(held.id, None, false).await;
    let holders = kept_role(kept.unwrap());
    assert_eq!(holders.users.len(), 100);
    assert_eq!(holders.users_total, 103);
    assert_eq!(holders.users[0].username, "user-000");
    assert_eq!(holders.users[99].username, "user-099");
}

/// The foreign key of a group mapping restricts: the plain delete of the port, which has no
/// force, refuses while a mapping names the role.
#[tokio::test(flavor = "multi_thread")]
async fn the_plain_delete_refuses_a_role_a_group_mapping_names() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let granted = made_role(&store, "granted", &[], &[]).await;
    let mapping = mapped(&store, "/g", granted.id).await;
    let refused = store.roles.delete(granted.id).await;
    assert!(
        matches!(refused, Err(StoreError::Conflict(_))),
        "{refused:?}"
    );
    assert!(stored_role(&store, granted.id).await.is_some());
    let left = store.idp_mappings.list(IdpProvider::Oidc).await.unwrap();
    assert_eq!(left.len(), 1);
    store.idp_mappings.delete(mapping.id).await.unwrap();
    store.roles.delete(granted.id).await.unwrap();
}

// roles: list and usage

#[tokio::test(flavor = "multi_thread")]
async fn the_list_of_roles_filters_before_it_cuts_the_page() {
    let db = TestDb::new().await;
    let store = db.store().await;
    for name in ["team-b", "Team-a", "team-c", "other"] {
        made_role(&store, name, &[], &[]).await;
    }
    let names = |page: &rustryx_core::ports::Page<Role>| {
        page.items
            .iter()
            .map(|r| r.name.clone())
            .collect::<Vec<_>>()
    };
    let team = RoleFilter {
        prefix: Some("TEAM".to_owned()),
        builtin: None,
    };
    let first = PageRequest {
        limit: 2,
        after: None,
    };
    let page = store.roles.list_filtered(&team, &first).await.unwrap();
    assert_eq!(names(&page), ["Team-a", "team-b"]);
    let second = PageRequest {
        limit: 2,
        after: page.next.clone(),
    };
    let rest = store.roles.list_filtered(&team, &second).await.unwrap();
    assert_eq!(names(&rest), ["team-c"]);
    assert_eq!(rest.next, None);

    let builtin = RoleFilter {
        prefix: None,
        builtin: Some(true),
    };
    let page = store.roles.list_filtered(&builtin, &all()).await.unwrap();
    assert_eq!(names(&page), ["nx-admin", "nx-anonymous", "nx-developer"]);
    let custom = RoleFilter {
        prefix: None,
        builtin: Some(false),
    };
    let page = store.roles.list_filtered(&custom, &all()).await.unwrap();
    assert_eq!(names(&page), ["Team-a", "other", "team-b", "team-c"]);

    let broken = PageRequest {
        limit: 2,
        after: Some("not a token".to_owned()),
    };
    let refused = store.roles.list_filtered(&team, &broken).await;
    assert!(
        matches!(refused, Err(StoreError::Invalid(_))),
        "{refused:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_usage_of_a_role_names_what_it_refers_to_and_counts_its_holders() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let write = made_privilege(&store, "raw-write", "raw").await;
    let read = made_privilege(&store, "raw-read", "raw").await;
    let inner = made_role(&store, "inner", &[], &[]).await;
    let team = made_role(
        &store,
        "team",
        &[write.id, read.id],
        &[inner.id, developer()],
    )
    .await;
    mapped(&store, "/a", team.id).await;
    mapped(&store, "/b", team.id).await;
    account(&store, "manual", &[team.id]).await;
    let synced = account(&store, "synced", &[]).await;
    store
        .users
        .replace_roles_for_origin(synced.id, RoleOrigin::Oidc, &[team.id])
        .await
        .unwrap();
    let ids = [team.id, inner.id, RoleId::generate()];
    let usage = store.roles.usage_of_many(&ids).await.unwrap();
    assert_eq!(usage.len(), 2);
    let of_team = &usage[&team.id];
    let privileges: Vec<_> = of_team.privileges.iter().map(|p| &*p.name).collect();
    assert_eq!(privileges, ["raw-read", "raw-write"]);
    assert!(of_team.privileges.iter().all(|p| !p.builtin));
    let nested: Vec<_> = of_team.nested_roles.iter().map(|r| &*r.name).collect();
    assert_eq!(nested, ["inner", ROLE_NX_DEVELOPER]);
    // A row a group wrote is no assignment by hand.
    assert_eq!((of_team.assigned_users, of_team.mapped_groups), (1, 2));
    assert_eq!(usage[&inner.id], rustryx_core::ports::RoleUsage::default());
}
