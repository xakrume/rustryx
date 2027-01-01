//! The administration of privileges: the guarded writes, the roles that hold one and the list.
//! `rustryx-testkit/tests/store_privilege_admin.rs` checks the same behaviours on `MemStore`.

use std::time::Duration;

use rustryx_core::StoreError;
use rustryx_core::identity::{Action, ContentSelector, Privilege, PrivilegeGrant};
use rustryx_core::ids::ContentSelectorId;
use rustryx_core::ports::{
    GrantKind, PageRequest, PrivilegeCreation, PrivilegeFilter, PrivilegeRemoval, PrivilegeRepo,
    PrivilegeState, PrivilegeWrite, SelectorRepo,
};
use rustryx_db::PgStore;
use time::macros::datetime;

use crate::rbac_admin_role_tests::{
    all, gone_privilege, kept_privilege, made_privilege, made_role, privilege, privilege_state,
    role_state, view,
};
use crate::support::{TestDb, listen_rbac, next_payload};

async fn selector(store: &PgStore, name: &str) -> ContentSelectorId {
    let selector = ContentSelector {
        id: ContentSelectorId::generate(),
        name: name.to_owned(),
        description: String::new(),
        expression: "true".to_owned(),
        updated_at: datetime!(2026-01-01 10:00:00 UTC),
    };
    store.selectors.create(&selector).await.unwrap();
    selector.id
}

fn through(selector_id: ContentSelectorId) -> PrivilegeGrant {
    PrivilegeGrant::RepositoryContentSelector {
        repository: "raw".to_owned(),
        selector_id,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_created_privilege_is_stored_and_never_built_in() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let docs = selector(&store, "docs").await;
    let mut events = listen_rbac(&db).await;
    let mut wanted = privilege("docs-read", through(docs));
    wanted.builtin = true;
    let made = store.privileges.create_checked(&wanted).await.unwrap();
    assert_eq!(made, PrivilegeCreation::Created);
    let stored = store.privileges.get(wanted.id).await.unwrap().unwrap();
    assert!(!stored.builtin, "a caller cannot mint a built-in privilege");
    assert_eq!(PrivilegeState::of(&stored), PrivilegeState::of(&wanted));
    let payload = next_payload(&mut events, Duration::from_secs(5)).await;
    assert_eq!(payload.as_deref(), Some("rbac"));

    let twice = privilege("docs-read", view("raw"));
    let made = store.privileges.create_checked(&twice).await.unwrap();
    assert_eq!(made, PrivilegeCreation::NameTaken);
    let lost = privilege("lost", through(ContentSelectorId::generate()));
    let made = store.privileges.create_checked(&lost).await.unwrap();
    assert_eq!(made, PrivilegeCreation::UnknownSelector);
    for absent in [twice.id, lost.id] {
        assert!(store.privileges.get(absent).await.unwrap().is_none());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_privilege_is_replaced_only_in_the_expected_state() {
    let db = TestDb::new().await;
    let store = db.store().await;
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
    let written = store.privileges.replace_seen(&next, &seen).await;
    assert_eq!(written.unwrap(), PrivilegeWrite::Written);
    let after = store.privileges.get(stored.id).await.unwrap().unwrap();
    assert_eq!(PrivilegeState::of(&after), PrivilegeState::of(&next));
    assert!(!after.builtin);

    let late = store.privileges.replace_seen(&stored, &seen).await;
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
        let refused = store.privileges.replace_seen(&wanted, &seen).await;
        assert_eq!(refused.unwrap(), expected);
        assert_eq!(privilege_state(&store, stored.id).await, seen);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_built_in_privilege_and_an_absent_one_are_not_replaced_or_deleted() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let all_privileges = store.privileges.list().await.unwrap();
    let builtin = all_privileges.into_iter().find(|p| p.builtin).unwrap();
    let seen = PrivilegeState::of(&builtin);
    let next = Privilege {
        description: "mine".to_owned(),
        ..builtin.clone()
    };
    let written = store.privileges.replace_seen(&next, &seen).await;
    assert_eq!(written.unwrap(), PrivilegeWrite::Builtin);
    let removed = store.privileges.delete_seen(builtin.id, None, true).await;
    assert_eq!(removed.unwrap(), PrivilegeRemoval::Builtin);
    assert_eq!(privilege_state(&store, builtin.id).await, seen);

    let absent = privilege("absent", view("raw"));
    let state = PrivilegeState::of(&absent);
    let gone = store.privileges.replace_seen(&absent, &state).await;
    assert!(matches!(gone, Err(StoreError::NotFound(_))), "{gone:?}");
    let gone = store.privileges.delete_seen(absent.id, None, true).await;
    assert!(matches!(gone, Err(StoreError::NotFound(_))), "{gone:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_privilege_a_role_holds_is_deleted_only_with_force() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let read = made_privilege(&store, "raw-read", "raw").await;
    let write = made_privilege(&store, "raw-write", "raw").await;
    let b = made_role(&store, "b-team", &[read.id, write.id], &[]).await;
    let a = made_role(&store, "a-team", &[read.id], &[]).await;
    let kept = store.privileges.delete_seen(read.id, None, false).await;
    let holders = kept_privilege(kept.unwrap());
    let names: Vec<_> = holders.roles.iter().map(|r| &*r.name).collect();
    assert_eq!(names, ["a-team", "b-team"]);
    assert_eq!(holders.total, 2);
    assert!(store.privileges.get(read.id).await.unwrap().is_some());
    assert_eq!(role_state(&store, a.id).await.privilege_ids, [read.id]);

    let mut other = privilege_state(&store, read.id).await;
    other.description = "what somebody else read".to_owned();
    let stale = store
        .privileges
        .delete_seen(read.id, Some(&other), true)
        .await;
    assert_eq!(stale.unwrap(), PrivilegeRemoval::Stale);

    let mut events = listen_rbac(&db).await;
    let seen = privilege_state(&store, read.id).await;
    let removed = store
        .privileges
        .delete_seen(read.id, Some(&seen), true)
        .await;
    let holders = gone_privilege(removed.unwrap());
    assert_eq!(holders.total, 2);
    assert!(store.privileges.get(read.id).await.unwrap().is_none());
    assert_eq!(role_state(&store, a.id).await.privilege_ids, Vec::new());
    assert_eq!(role_state(&store, b.id).await.privilege_ids, [write.id]);
    let payload = next_payload(&mut events, Duration::from_secs(5)).await;
    assert_eq!(payload.as_deref(), Some("rbac"));

    let free = store.privileges.delete_seen(write.id, None, false).await;
    assert!(matches!(free, Ok(PrivilegeRemoval::InUse(_))));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_list_of_privileges_filters_before_it_cuts_the_page() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let docs = selector(&store, "docs").await;
    made_privilege(&store, "raw-read", "raw").await;
    made_privilege(&store, "Raw-write", "raw").await;
    made_privilege(&store, "every-read", "*").await;
    let through_docs = privilege("raw-docs", through(docs));
    store
        .privileges
        .create_checked(&through_docs)
        .await
        .unwrap();
    let names = |filter: PrivilegeFilter, page: PageRequest| {
        let store = store.clone();
        async move {
            let page = store
                .privileges
                .list_filtered(&filter, &page)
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
    assert_eq!(names(admin, all()).await.0, ["nx-all"]);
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

#[tokio::test(flavor = "multi_thread")]
async fn the_roles_of_privileges_are_read_at_once() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let read = made_privilege(&store, "raw-read", "raw").await;
    let free = made_privilege(&store, "free", "raw").await;
    made_role(&store, "b-team", &[read.id], &[]).await;
    let a = made_role(&store, "a-team", &[read.id], &[]).await;
    // A role that reaches the privilege through nesting does not hold it itself.
    made_role(&store, "outer", &[], &[a.id]).await;
    let roles = store
        .privileges
        .roles_of_many(&[read.id, free.id])
        .await
        .unwrap();
    assert_eq!(roles.len(), 1);
    let names: Vec<_> = roles[&read.id].iter().map(|r| &*r.name).collect();
    assert_eq!(names, ["a-team", "b-team"]);
}
