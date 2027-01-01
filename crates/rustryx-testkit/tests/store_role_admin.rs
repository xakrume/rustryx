//! `MemStore`: the administration of roles. The same behaviours are checked on PostgreSQL in
//! `rustryx-db/tests/it/rbac_admin_role_tests.rs`. The privileges are in
//! `store_privilege_admin.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration tests: a panic is the failure signal"
)]

#[path = "common/rbac.rs"]
mod rbac;

use rustryx_core::StoreError;
use rustryx_core::identity::{IdpProvider, ROLE_NX_ADMIN, ROLE_NX_DEVELOPER, Role, RoleOrigin};
use rustryx_core::ids::{PrivilegeId, RoleId};
use rustryx_core::ports::{
    IdpMappingRepo, InvalidationBus, InvalidationEvent, PageRequest, PrivilegeRepo, RoleCreation,
    RoleFilter, RoleRemoval, RoleRepo, RoleState, RoleWrite, UserRepo,
};
use rustryx_testkit::{MemInvalidationBus, MemStore, builtin_role_id};

use rbac::{
    account, all, developer, gone_role, kept_role, made_privilege, made_role, mapped, role,
    role_names, role_state, stored_role,
};

// roles: create

#[tokio::test]
async fn a_created_role_is_stored_with_what_it_refers_to_and_never_built_in() {
    let bus = MemInvalidationBus::new();
    let store = MemStore::with_builtin_roles().with_invalidation_bus(bus.clone());
    let read = made_privilege(&store, "raw-read", "raw").await;
    let mut events = bus.subscribe();
    let mut wanted = role("readers", &[read.id, read.id], &[developer()]);
    wanted.builtin = true;
    let made = RoleRepo::create_checked(&store, &wanted).await.unwrap();
    assert_eq!(made, RoleCreation::Created);
    let stored = stored_role(&store, wanted.id).await.unwrap();
    assert!(!stored.builtin, "a caller cannot mint a built-in role");
    assert_eq!(stored.privilege_ids, [read.id]);
    assert_eq!(stored.nested_role_ids, [developer()]);
    assert_eq!(stored.description, "about readers");
    let event = futures::StreamExt::next(&mut events).await;
    assert_eq!(event, Some(InvalidationEvent::Rbac));
}

#[tokio::test]
async fn a_role_that_cannot_be_created_writes_nothing() {
    let store = MemStore::with_builtin_roles();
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
        let made = RoleRepo::create_checked(&store, &wanted).await.unwrap();
        assert_eq!(made, expected, "{}", wanted.name);
        assert!(
            stored_role(&store, wanted.id).await.is_none(),
            "{}",
            wanted.name
        );
    }
    assert_eq!(RoleRepo::list(&store).await.unwrap().len(), 4);
}

// roles: replace

#[tokio::test]
async fn a_replacement_stores_the_new_state_when_the_expected_one_is_there() {
    let store = MemStore::with_builtin_roles();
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
    let written = RoleRepo::replace_seen(&store, &next, &seen).await.unwrap();
    assert_eq!(written, RoleWrite::Written);
    let after = stored_role(&store, stored.id).await.unwrap();
    assert_eq!(RoleState::of(&after), RoleState::of(&next));
    assert!(!after.builtin);

    // The state the first writer read is gone: a second one with it writes nothing.
    let again = Role {
        description: "late".to_owned(),
        ..next.clone()
    };
    let late = RoleRepo::replace_seen(&store, &again, &seen).await.unwrap();
    assert_eq!(late, RoleWrite::Stale);
    assert_eq!(role_state(&store, stored.id).await.description, "renamed");
}

#[tokio::test]
async fn a_replacement_that_is_refused_writes_nothing() {
    let store = MemStore::with_builtin_roles();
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
        let written = RoleRepo::replace_seen(&store, &next, &before)
            .await
            .unwrap();
        assert_eq!(written, expected);
        assert_eq!(role_state(&store, child.id).await, before);
    }
}

#[tokio::test]
async fn a_built_in_role_and_an_absent_one_are_not_replaced() {
    let store = MemStore::with_builtin_roles();
    let admin = builtin_role_id(ROLE_NX_ADMIN).unwrap();
    let seen = role_state(&store, admin).await;
    let mut next = stored_role(&store, admin).await.unwrap();
    next.description = "mine".to_owned();
    next.privilege_ids = Vec::new();
    let written = RoleRepo::replace_seen(&store, &next, &seen).await.unwrap();
    assert_eq!(written, RoleWrite::Builtin);
    assert_eq!(role_state(&store, admin).await, seen);

    let absent = role("absent", &[], &[]);
    let gone = RoleRepo::replace_seen(&store, &absent, &RoleState::of(&absent)).await;
    assert!(matches!(gone, Err(StoreError::NotFound(_))), "{gone:?}");
}

// roles: delete

#[tokio::test]
async fn a_role_nothing_holds_is_deleted_with_the_rows_a_group_wrote() {
    let store = MemStore::with_builtin_roles();
    let read = made_privilege(&store, "raw-read", "raw").await;
    let doomed = made_role(&store, "doomed", &[read.id], &[developer()]).await;
    let synced = account(&store, "synced", &[]).await;
    UserRepo::replace_roles_for_origin(&store, synced.id, RoleOrigin::Oidc, &[doomed.id])
        .await
        .unwrap();
    let removed = RoleRepo::delete_seen(&store, doomed.id, None, false).await;
    let holders = gone_role(removed.unwrap());
    assert!(holders.is_empty());
    assert!(stored_role(&store, doomed.id).await.is_none());
    assert_eq!(role_names(&store, &synced).await, Vec::<String>::new());
    // What the role referred to stays.
    assert!(PrivilegeRepo::get(&store, read.id).await.unwrap().is_some());
    assert!(stored_role(&store, developer()).await.is_some());
}

#[tokio::test]
async fn a_role_in_use_is_kept_and_names_what_holds_it() {
    let store = MemStore::with_builtin_roles();
    let held = made_role(&store, "held", &[], &[]).await;
    let parent = made_role(&store, "parent", &[], &[held.id]).await;
    let mapping = mapped(&store, "/team/held", held.id).await;
    let zoe = account(&store, "zoe", &[held.id]).await;
    let adam = account(&store, "adam", &[held.id, developer()]).await;
    account(&store, "other", &[developer()]).await;
    let kept = RoleRepo::delete_seen(&store, held.id, None, false).await;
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

#[tokio::test]
async fn each_kind_of_holder_alone_keeps_the_role() {
    let store = MemStore::with_builtin_roles();
    let nested = made_role(&store, "nested", &[], &[]).await;
    made_role(&store, "parent", &[], &[nested.id]).await;
    let granted = made_role(&store, "granted", &[], &[]).await;
    mapped(&store, "/g", granted.id).await;
    let assigned = made_role(&store, "assigned", &[], &[]).await;
    account(&store, "holder", &[assigned.id]).await;
    for role in [&nested, &granted, &assigned] {
        let kept = RoleRepo::delete_seen(&store, role.id, None, false).await;
        assert!(matches!(kept, Ok(RoleRemoval::InUse(_))), "{}", role.name);
        assert!(
            stored_role(&store, role.id).await.is_some(),
            "{}",
            role.name
        );
    }
}

#[tokio::test]
async fn a_forced_delete_takes_the_role_from_everything_that_holds_it() {
    let bus = MemInvalidationBus::new();
    let store = MemStore::with_builtin_roles().with_invalidation_bus(bus.clone());
    let held = made_role(&store, "held", &[], &[developer()]).await;
    let parent = made_role(&store, "parent", &[], &[held.id, developer()]).await;
    mapped(&store, "/team/held", held.id).await;
    let other = mapped(&store, "/team/dev", developer()).await;
    let zoe = account(&store, "zoe", &[held.id, developer()]).await;
    let mut events = bus.subscribe();
    let removed = RoleRepo::delete_seen(&store, held.id, None, true).await;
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
    let left = IdpMappingRepo::list(&store, IdpProvider::Oidc)
        .await
        .unwrap();
    let left: Vec<_> = left.iter().map(|m| m.id).collect();
    assert_eq!(left, [other.id]);
    let event = futures::StreamExt::next(&mut events).await;
    assert_eq!(event, Some(InvalidationEvent::Rbac));
}

#[tokio::test]
async fn a_delete_of_another_state_a_built_in_role_or_an_absent_one_deletes_nothing() {
    let store = MemStore::with_builtin_roles();
    let role = made_role(&store, "team", &[], &[]).await;
    let mut other = role_state(&store, role.id).await;
    other.description = "what somebody else read".to_owned();
    let stale = RoleRepo::delete_seen(&store, role.id, Some(&other), true).await;
    assert_eq!(stale.unwrap(), RoleRemoval::Stale);
    assert!(stored_role(&store, role.id).await.is_some());

    let seen = role_state(&store, role.id).await;
    let removed = RoleRepo::delete_seen(&store, role.id, Some(&seen), false).await;
    assert!(matches!(removed, Ok(RoleRemoval::Removed { .. })));

    let gone = RoleRepo::delete_seen(&store, role.id, None, true).await;
    assert!(matches!(gone, Err(StoreError::NotFound(_))), "{gone:?}");
}

/// `nx-admin` cannot go, forced or not, so no delete of a role takes the administration from
/// the last administrator.
#[tokio::test]
async fn the_role_of_the_administrators_is_never_deleted() {
    let store = MemStore::with_builtin_roles();
    let admin = builtin_role_id(ROLE_NX_ADMIN).unwrap();
    let root = account(&store, "root", &[admin]).await;
    for force in [false, true] {
        let kept = RoleRepo::delete_seen(&store, admin, None, force).await;
        assert_eq!(kept.unwrap(), RoleRemoval::Builtin, "force {force}");
    }
    assert_eq!(role_names(&store, &root).await, [ROLE_NX_ADMIN]);
    // A role the last administrator also holds goes without touching the administration.
    let extra = made_role(&store, "extra", &[], &[]).await;
    UserRepo::replace_roles_for_origin(&store, root.id, RoleOrigin::Manual, &[admin, extra.id])
        .await
        .unwrap();
    let removed = RoleRepo::delete_seen(&store, extra.id, None, true).await;
    assert!(matches!(removed, Ok(RoleRemoval::Removed { .. })));
    assert_eq!(role_names(&store, &root).await, [ROLE_NX_ADMIN]);
}

#[tokio::test]
async fn a_refusal_names_at_most_a_hundred_holders_of_a_kind_and_counts_all() {
    let store = MemStore::with_builtin_roles();
    let held = made_role(&store, "held", &[], &[]).await;
    for index in 0..103 {
        account(&store, &format!("user-{index:03}"), &[held.id]).await;
    }
    let kept = RoleRepo::delete_seen(&store, held.id, None, false).await;
    let holders = kept_role(kept.unwrap());
    assert_eq!(holders.users.len(), 100);
    assert_eq!(holders.users_total, 103);
    assert_eq!(holders.users[0].username, "user-000");
    assert_eq!(holders.users[99].username, "user-099");
}

/// The foreign key of a group mapping restricts: the plain delete of the port, which has no
/// force, refuses while a mapping names the role.
#[tokio::test]
async fn the_plain_delete_refuses_a_role_a_group_mapping_names() {
    let store = MemStore::with_builtin_roles();
    let granted = made_role(&store, "granted", &[], &[]).await;
    let mapping = mapped(&store, "/g", granted.id).await;
    let refused = RoleRepo::delete(&store, granted.id).await;
    assert!(
        matches!(refused, Err(StoreError::Conflict(_))),
        "{refused:?}"
    );
    assert!(stored_role(&store, granted.id).await.is_some());
    let left = IdpMappingRepo::list(&store, IdpProvider::Oidc)
        .await
        .unwrap();
    assert_eq!(left.len(), 1);
    IdpMappingRepo::delete(&store, mapping.id).await.unwrap();
    RoleRepo::delete(&store, granted.id).await.unwrap();
}

// roles: list and usage

#[tokio::test]
async fn the_list_of_roles_filters_before_it_cuts_the_page() {
    let store = MemStore::with_builtin_roles();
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
    let page = RoleRepo::list_filtered(&store, &team, &first)
        .await
        .unwrap();
    assert_eq!(names(&page), ["Team-a", "team-b"]);
    let second = PageRequest {
        limit: 2,
        after: page.next.clone(),
    };
    let rest = RoleRepo::list_filtered(&store, &team, &second)
        .await
        .unwrap();
    assert_eq!(names(&rest), ["team-c"]);
    assert_eq!(rest.next, None);

    let builtin = RoleFilter {
        prefix: None,
        builtin: Some(true),
    };
    let page = RoleRepo::list_filtered(&store, &builtin, &all())
        .await
        .unwrap();
    assert_eq!(names(&page), ["nx-admin", "nx-anonymous", "nx-developer"]);
    let custom = RoleFilter {
        prefix: None,
        builtin: Some(false),
    };
    let page = RoleRepo::list_filtered(&store, &custom, &all())
        .await
        .unwrap();
    assert_eq!(names(&page), ["Team-a", "other", "team-b", "team-c"]);

    let broken = PageRequest {
        limit: 2,
        after: Some("not a token".to_owned()),
    };
    let refused = RoleRepo::list_filtered(&store, &team, &broken).await;
    assert!(
        matches!(refused, Err(StoreError::Invalid(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn the_usage_of_a_role_names_what_it_refers_to_and_counts_its_holders() {
    let store = MemStore::with_builtin_roles();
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
    UserRepo::replace_roles_for_origin(&store, synced.id, RoleOrigin::Oidc, &[team.id])
        .await
        .unwrap();
    let ids = [team.id, inner.id, RoleId::generate()];
    let usage = RoleRepo::usage_of_many(&store, &ids).await.unwrap();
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
