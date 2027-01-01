//! `MemStore`: the administration of privileges. The same behaviours are checked on PostgreSQL
//! in `rustryx-db/tests/it/rbac_admin_privilege_tests.rs`. The roles are in
//! `store_role_admin.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration tests: a panic is the failure signal"
)]

#[path = "common/rbac.rs"]
mod rbac;

use rustryx_core::StoreError;
use rustryx_core::identity::{Action, ContentSelector, Privilege, PrivilegeGrant};
use rustryx_core::ids::ContentSelectorId;
use rustryx_core::ports::{
    GrantKind, InvalidationBus, InvalidationEvent, PageRequest, PrivilegeCreation, PrivilegeFilter,
    PrivilegeRemoval, PrivilegeRepo, PrivilegeState, PrivilegeWrite, SelectorRepo,
};
use rustryx_testkit::{MemInvalidationBus, MemStore};
use time::macros::datetime;

use rbac::{
    all, gone_privilege, kept_privilege, made_privilege, made_role, privilege, privilege_state,
    role_state, view,
};

async fn selector(store: &MemStore, name: &str) -> ContentSelectorId {
    let selector = ContentSelector {
        id: ContentSelectorId::generate(),
        name: name.to_owned(),
        description: String::new(),
        expression: "true".to_owned(),
        updated_at: datetime!(2026-01-01 10:00:00 UTC),
    };
    SelectorRepo::create(store, &selector).await.unwrap();
    selector.id
}

fn through(selector_id: ContentSelectorId) -> PrivilegeGrant {
    PrivilegeGrant::RepositoryContentSelector {
        repository: "raw".to_owned(),
        selector_id,
    }
}

#[tokio::test]
async fn a_created_privilege_is_stored_and_never_built_in() {
    let bus = MemInvalidationBus::new();
    let store = MemStore::with_builtin_roles().with_invalidation_bus(bus.clone());
    let docs = selector(&store, "docs").await;
    let mut events = bus.subscribe();
    let mut wanted = privilege("docs-read", through(docs));
    wanted.builtin = true;
    let made = PrivilegeRepo::create_checked(&store, &wanted)
        .await
        .unwrap();
    assert_eq!(made, PrivilegeCreation::Created);
    let stored = PrivilegeRepo::get(&store, wanted.id)
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.builtin, "a caller cannot mint a built-in privilege");
    assert_eq!(PrivilegeState::of(&stored), PrivilegeState::of(&wanted));
    let event = futures::StreamExt::next(&mut events).await;
    assert_eq!(event, Some(InvalidationEvent::Rbac));

    let twice = privilege("docs-read", view("raw"));
    let made = PrivilegeRepo::create_checked(&store, &twice).await.unwrap();
    assert_eq!(made, PrivilegeCreation::NameTaken);
    let lost = privilege("lost", through(ContentSelectorId::generate()));
    let made = PrivilegeRepo::create_checked(&store, &lost).await.unwrap();
    assert_eq!(made, PrivilegeCreation::UnknownSelector);
    for absent in [twice.id, lost.id] {
        assert!(PrivilegeRepo::get(&store, absent).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn a_privilege_is_replaced_only_in_the_expected_state() {
    let store = MemStore::with_builtin_roles();
    made_privilege(&store, "taken", "raw").await;
    let stored = made_privilege(&store, "raw-read", "raw").await;
    let seen = privilege_state(&store, stored.id).await;
    let next = Privilege {
        name: "all-write".to_owned(),
        description: "wider".to_owned(),
        grant: view("*"),
        actions: vec![Action::Write],
        builtin: true,
        ..stored.clone()
    };
    let written = PrivilegeRepo::replace_seen(&store, &next, &seen).await;
    assert_eq!(written.unwrap(), PrivilegeWrite::Written);
    let after = PrivilegeRepo::get(&store, stored.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(PrivilegeState::of(&after), PrivilegeState::of(&next));
    assert!(!after.builtin);

    let late = PrivilegeRepo::replace_seen(&store, &stored, &seen).await;
    assert_eq!(late.unwrap(), PrivilegeWrite::Stale);
    let seen = privilege_state(&store, stored.id).await;
    let renamed = Privilege {
        name: "taken".to_owned(),
        ..next.clone()
    };
    let lost = Privilege {
        grant: through(ContentSelectorId::generate()),
        ..next.clone()
    };
    for (wanted, expected) in [
        (renamed, PrivilegeWrite::NameTaken),
        (lost, PrivilegeWrite::UnknownSelector),
    ] {
        let refused = PrivilegeRepo::replace_seen(&store, &wanted, &seen).await;
        assert_eq!(refused.unwrap(), expected);
        assert_eq!(privilege_state(&store, stored.id).await, seen);
    }
}

#[tokio::test]
async fn a_built_in_privilege_and_an_absent_one_are_not_replaced_or_deleted() {
    let store = MemStore::with_builtin_roles();
    let all_privileges = PrivilegeRepo::list(&store).await.unwrap();
    let builtin = all_privileges.into_iter().find(|p| p.builtin).unwrap();
    let seen = PrivilegeState::of(&builtin);
    let next = Privilege {
        description: "mine".to_owned(),
        ..builtin.clone()
    };
    let written = PrivilegeRepo::replace_seen(&store, &next, &seen).await;
    assert_eq!(written.unwrap(), PrivilegeWrite::Builtin);
    let removed = PrivilegeRepo::delete_seen(&store, builtin.id, None, true).await;
    assert_eq!(removed.unwrap(), PrivilegeRemoval::Builtin);
    assert_eq!(privilege_state(&store, builtin.id).await, seen);

    let absent = privilege("absent", view("raw"));
    let state = PrivilegeState::of(&absent);
    let gone = PrivilegeRepo::replace_seen(&store, &absent, &state).await;
    assert!(matches!(gone, Err(StoreError::NotFound(_))), "{gone:?}");
    let gone = PrivilegeRepo::delete_seen(&store, absent.id, None, true).await;
    assert!(matches!(gone, Err(StoreError::NotFound(_))), "{gone:?}");
}

#[tokio::test]
async fn a_privilege_a_role_holds_is_deleted_only_with_force() {
    let bus = MemInvalidationBus::new();
    let store = MemStore::with_builtin_roles().with_invalidation_bus(bus.clone());
    let read = made_privilege(&store, "raw-read", "raw").await;
    let write = made_privilege(&store, "raw-write", "raw").await;
    let b = made_role(&store, "b-team", &[read.id, write.id], &[]).await;
    let a = made_role(&store, "a-team", &[read.id], &[]).await;
    let kept = PrivilegeRepo::delete_seen(&store, read.id, None, false).await;
    let holders = kept_privilege(kept.unwrap());
    let names: Vec<_> = holders.roles.iter().map(|r| &*r.name).collect();
    assert_eq!(names, ["a-team", "b-team"]);
    assert_eq!(holders.total, 2);
    assert!(PrivilegeRepo::get(&store, read.id).await.unwrap().is_some());
    assert_eq!(role_state(&store, a.id).await.privilege_ids, [read.id]);

    let mut other = privilege_state(&store, read.id).await;
    other.description = "what somebody else read".to_owned();
    let stale = PrivilegeRepo::delete_seen(&store, read.id, Some(&other), true).await;
    assert_eq!(stale.unwrap(), PrivilegeRemoval::Stale);

    let mut events = bus.subscribe();
    let seen = privilege_state(&store, read.id).await;
    let removed = PrivilegeRepo::delete_seen(&store, read.id, Some(&seen), true).await;
    let holders = gone_privilege(removed.unwrap());
    assert_eq!(holders.total, 2);
    assert!(PrivilegeRepo::get(&store, read.id).await.unwrap().is_none());
    assert_eq!(role_state(&store, a.id).await.privilege_ids, Vec::new());
    assert_eq!(role_state(&store, b.id).await.privilege_ids, [write.id]);
    let event = futures::StreamExt::next(&mut events).await;
    assert_eq!(event, Some(InvalidationEvent::Rbac));

    let free = PrivilegeRepo::delete_seen(&store, write.id, None, false).await;
    assert!(matches!(free, Ok(PrivilegeRemoval::InUse(_))));
}

#[tokio::test]
async fn the_list_of_privileges_filters_before_it_cuts_the_page() {
    let store = MemStore::with_builtin_roles();
    let docs = selector(&store, "docs").await;
    made_privilege(&store, "raw-read", "raw").await;
    made_privilege(&store, "Raw-write", "raw").await;
    made_privilege(&store, "every-read", "*").await;
    let through_docs = privilege("raw-docs", through(docs));
    PrivilegeRepo::create_checked(&store, &through_docs)
        .await
        .unwrap();
    let names = |filter: PrivilegeFilter, page: PageRequest| {
        let store = store.clone();
        async move {
            let page = PrivilegeRepo::list_filtered(&store, &filter, &page)
                .await
                .unwrap();
            let names: Vec<_> = page.items.into_iter().map(|p| p.name).collect();
            (names, page.next)
        }
    };
    let raw = || PrivilegeFilter {
        prefix: Some("RAW".to_owned()),
        ..PrivilegeFilter::default()
    };
    let first = PageRequest {
        limit: 2,
        after: None,
    };
    let (page, next) = names(raw(), first).await;
    assert_eq!(page, ["Raw-write", "raw-docs"]);
    let second = PageRequest {
        limit: 2,
        after: next,
    };
    assert_eq!(
        names(raw(), second).await,
        (vec!["raw-read".to_owned()], None)
    );

    let custom = PrivilegeFilter {
        builtin: Some(false),
        ..PrivilegeFilter::default()
    };
    assert_eq!(names(custom, all()).await.0.len(), 4);
    let selectors = PrivilegeFilter {
        kind: Some(GrantKind::RepositoryContentSelector),
        ..PrivilegeFilter::default()
    };
    assert_eq!(names(selectors, all()).await.0, ["raw-docs"]);
    let admin = PrivilegeFilter {
        kind: Some(GrantKind::Admin),
        ..PrivilegeFilter::default()
    };
    // The double names its seeded privileges in its own way; there is one of this kind.
    assert_eq!(names(admin, all()).await.0.len(), 1);
    let on_raw = PrivilegeFilter {
        repository: Some("raw".to_owned()),
        ..PrivilegeFilter::default()
    };
    assert_eq!(
        names(on_raw, all()).await.0,
        ["Raw-write", "raw-docs", "raw-read"]
    );
    let on_every = PrivilegeFilter {
        repository: Some("*".to_owned()),
        builtin: Some(false),
        ..PrivilegeFilter::default()
    };
    assert_eq!(names(on_every, all()).await.0, ["every-read"]);
}

#[tokio::test]
async fn the_roles_of_privileges_are_read_at_once() {
    let store = MemStore::with_builtin_roles();
    let read = made_privilege(&store, "raw-read", "raw").await;
    let free = made_privilege(&store, "free", "raw").await;
    made_role(&store, "b-team", &[read.id], &[]).await;
    let a = made_role(&store, "a-team", &[read.id], &[]).await;
    // A role that reaches the privilege through nesting does not hold it itself.
    made_role(&store, "outer", &[], &[a.id]).await;
    let roles = PrivilegeRepo::roles_of_many(&store, &[read.id, free.id])
        .await
        .unwrap();
    assert_eq!(roles.len(), 1);
    let names: Vec<_> = roles[&read.id].iter().map(|r| &*r.name).collect();
    assert_eq!(names, ["a-team", "b-team"]);
}
