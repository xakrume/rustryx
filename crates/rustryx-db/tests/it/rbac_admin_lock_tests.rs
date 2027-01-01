//! The locks of the writes of roles and privileges, shown with transactions that are held open
//! on purpose: which lock a write takes first, which ones it never takes, and what a role that
//! is deleted and assigned at the same moment ends as.
//!
//! The order under test is the one `rustryx_db::repos::role` documents. A test of this file
//! holds a lock in a transaction of its own (the gate), starts the write and looks at
//! `pg_locks`: a write that waits is seen waiting, not guessed from a sleep.

use std::future::Future;
use std::time::Duration;

use rustryx_core::StoreError;
use rustryx_core::identity::{
    IdpGroupMapping, IdpProvider, Privilege, Role, RoleOrigin, UserSource,
};
use rustryx_core::ids::{IdpGroupMappingId, RoleId, UserId};
use rustryx_core::ports::{
    IdpMappingRepo, PrivilegeRemoval, PrivilegeRepo, PrivilegeState, RoleRemoval, RoleRepo,
    RoleState, UserCreation, UserRepo, UserState, UserWrite,
};
use rustryx_db::PgStore;
use sqlx::{PgPool, Postgres, Transaction};
use tokio::task::JoinHandle;

use crate::rbac_admin_role_tests::{
    account, developer, gone_role, kept_role, made_privilege, made_role, privilege, role, view,
};
use crate::support::TestDb;
use crate::user_admin_tests::account as new_account;

const GRAPH_LOCK: &str = "SELECT pg_advisory_xact_lock(hashtextextended('rustryx.role_roles', 0))";
const ADMIN_LOCK: &str = "SELECT pg_advisory_xact_lock(hashtextextended('rustryx.last_admin', 0))";
/// Far longer than a write takes, far shorter than the patience of a reader of a failed run.
const SOON: Duration = Duration::from_secs(10);

/// The sessions of this database that wait for a lock. Other tests use other databases of the
/// same server, so the view is asked for this one only.
async fn waiting(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity \
         WHERE datname = current_database() AND wait_event_type = 'Lock'",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Returns once `count` sessions wait for a lock. Panics when that does not happen in time.
async fn until_waiting(pool: &PgPool, count: i64) {
    let seen = async {
        while waiting(pool).await < count {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let in_time = tokio::time::timeout(SOON, seen).await;
    assert!(in_time.is_ok(), "{count} sessions never waited for a lock");
}

/// Returns once `count` sessions wait for a lock while `running` has not finished: the write
/// `name` is one of them. Panics when it finishes instead, which means it did not wait.
async fn must_wait<T>(pool: &PgPool, count: i64, running: &mut JoinHandle<T>, name: &str) {
    tokio::select! {
        done = running => {
            drop(done);
            panic!("{name} did not wait");
        }
        () = until_waiting(pool, count) => {}
    }
}

/// A transaction of the test that holds what `statement` locks.
async fn gate(pool: &PgPool, statement: &str) -> Transaction<'static, Postgres> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

/// The rows that point at a role that does not exist. The foreign keys allow none; a test
/// that deletes and assigns at once says so explicitly.
async fn orphans(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM user_roles ur WHERE NOT EXISTS \
                    (SELECT 1 FROM roles r WHERE r.id = ur.role_id)) \
              + (SELECT count(*) FROM idp_group_mappings m WHERE NOT EXISTS \
                    (SELECT 1 FROM roles r WHERE r.id = m.role_id)) \
              + (SELECT count(*) FROM role_roles rr WHERE NOT EXISTS \
                    (SELECT 1 FROM roles r WHERE r.id = rr.child_role_id))",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn user_state(store: &PgStore, id: UserId) -> UserState {
    let user = store.users.get(id).await.unwrap().unwrap();
    let roles = store.users.roles_of(id).await.unwrap();
    let manual = roles
        .into_iter()
        .filter(|(_, origin)| *origin == RoleOrigin::Manual)
        .map(|(role, _)| role.id);
    UserState::of(&user, manual)
}

fn mapping(group: &str, role: RoleId) -> IdpGroupMapping {
    IdpGroupMapping {
        id: IdpGroupMappingId::generate(),
        provider: IdpProvider::Oidc,
        external_group: group.to_owned(),
        role_id: role,
        priority: 0,
    }
}

/// Runs `write` while the test holds the lock of the role graph: it must wait for it, and it
/// must finish once the lock is free.
async fn waits_for_the_graph<T, F>(pool: &PgPool, name: &str, write: F) -> T
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    let held = gate(pool, GRAPH_LOCK).await;
    let mut running: JoinHandle<T> = tokio::spawn(write);
    must_wait(pool, 1, &mut running, name).await;
    held.rollback().await.unwrap();
    let finished = tokio::time::timeout(SOON, running).await;
    finished
        .unwrap_or_else(|_| panic!("{name} did not finish after the lock was free"))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn every_write_of_a_role_starts_with_the_lock_of_the_graph() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let pool = db.pool().await;
    let stored = made_role(&store, "stored", &[], &[]).await;
    let seen = RoleState::of(&stored);
    let fresh = [role("one", &[], &[]), role("two", &[], &[])];
    let next = Role {
        description: "edited".to_owned(),
        ..stored.clone()
    };
    let (s, r) = (store.clone(), fresh[0].clone());
    let made = waits_for_the_graph(&pool, "create_checked", async move {
        s.roles.create_checked(&r).await
    });
    made.await.unwrap();
    let (s, r) = (store.clone(), fresh[1].clone());
    waits_for_the_graph(&pool, "create", async move { s.roles.create(&r).await })
        .await
        .unwrap();
    let (s, r, expected) = (store.clone(), next.clone(), seen.clone());
    let replaced = waits_for_the_graph(&pool, "replace_seen", async move {
        s.roles.replace_seen(&r, &expected).await
    });
    replaced.await.unwrap();
    let (s, r) = (store.clone(), stored.clone());
    waits_for_the_graph(&pool, "update", async move { s.roles.update(&r).await })
        .await
        .unwrap();
    let (s, id) = (store.clone(), fresh[0].id);
    let removed = waits_for_the_graph(&pool, "delete_seen", async move {
        s.roles.delete_seen(id, None, true).await
    });
    removed.await.unwrap();
    let (s, id) = (store.clone(), fresh[1].id);
    waits_for_the_graph(&pool, "delete", async move { s.roles.delete(id).await })
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn every_write_of_a_privilege_starts_with_the_lock_of_the_graph() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let pool = db.pool().await;
    let stored = made_privilege(&store, "stored", "raw").await;
    let seen = PrivilegeState::of(&stored);
    let fresh = [privilege("one", view("raw")), privilege("two", view("raw"))];
    let next = Privilege {
        description: "edited".to_owned(),
        ..stored.clone()
    };
    let (s, p) = (store.clone(), fresh[0].clone());
    let made = waits_for_the_graph(&pool, "create_checked", async move {
        s.privileges.create_checked(&p).await
    });
    made.await.unwrap();
    let (s, p) = (store.clone(), fresh[1].clone());
    waits_for_the_graph(
        &pool,
        "create",
        async move { s.privileges.create(&p).await },
    )
    .await
    .unwrap();
    let (s, p, expected) = (store.clone(), next.clone(), seen.clone());
    let replaced = waits_for_the_graph(&pool, "replace_seen", async move {
        s.privileges.replace_seen(&p, &expected).await
    });
    replaced.await.unwrap();
    let (s, p) = (store.clone(), stored.clone());
    waits_for_the_graph(
        &pool,
        "update",
        async move { s.privileges.update(&p).await },
    )
    .await
    .unwrap();
    let (s, id) = (store.clone(), fresh[0].id);
    let removed = waits_for_the_graph(&pool, "delete_seen", async move {
        s.privileges.delete_seen(id, None, true).await
    });
    removed.await.unwrap();
    let (s, id) = (store.clone(), fresh[1].id);
    waits_for_the_graph(
        &pool,
        "delete",
        async move { s.privileges.delete(id).await },
    )
    .await
    .unwrap();
}

/// The other half of the order: a write of a role never asks for what the writes of accounts
/// take first. With the lock of the administrators and the row of a holder both held, a forced
/// delete of the role that account holds still finishes.
#[tokio::test(flavor = "multi_thread")]
async fn no_write_of_a_role_waits_for_the_administrators_or_for_an_account() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let pool = db.pool().await;
    let read = made_privilege(&store, "raw-read", "raw").await;
    let held = made_role(&store, "held", &[read.id], &[]).await;
    let parent = made_role(&store, "parent", &[], &[held.id]).await;
    let holder = account(&store, "holder", &[held.id]).await;
    let admins = gate(&pool, ADMIN_LOCK).await;
    let mut row = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(holder.id.as_uuid())
        .execute(&mut *row)
        .await
        .unwrap();

    let writes = async {
        let next = Role {
            description: "edited".to_owned(),
            ..parent.clone()
        };
        let seen = RoleState::of(&parent);
        store.roles.replace_seen(&next, &seen).await.unwrap();
        let detached = store.privileges.delete_seen(read.id, None, true).await;
        assert!(matches!(detached, Ok(PrivilegeRemoval::Removed { .. })));
        gone_role(store.roles.delete_seen(held.id, None, true).await.unwrap())
    };
    let holders = tokio::time::timeout(SOON, writes).await;
    let holders = holders.expect("a write of a role waited for a lock of the accounts");
    assert_eq!(holders.users[0].id, holder.id);
    row.rollback().await.unwrap();
    admins.rollback().await.unwrap();
    assert!(store.users.roles_of(holder.id).await.unwrap().is_empty());
}

/// The assignment has locked the role it assigns and waits at the gate, before its insert. A
/// delete that starts now must wait for it, and then it sees the new holder. Without the lock
/// on the role row the delete would go first and the insert would hit the foreign key.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_waits_for_an_assignment_that_holds_the_role() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let pool = db.pool().await;
    let wanted = made_role(&store, "wanted", &[], &[]).await;
    let holder = account(&store, "holder", &[developer()]).await;
    let seen = user_state(&store, holder.id).await;
    // The gate: the row the assignment deletes after it locked the role it assigns.
    let mut held = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM user_roles WHERE user_id = $1 FOR UPDATE")
        .bind(holder.id.as_uuid())
        .execute(&mut *held)
        .await
        .unwrap();
    let (s, roles) = (store.clone(), [wanted.id]);
    let assigning = tokio::spawn(async move {
        s.users
            .set_manual_roles_seen(holder.id, &seen, &roles)
            .await
    });
    until_waiting(&pool, 1).await;
    let s = store.clone();
    let mut deleting =
        tokio::spawn(async move { s.roles.delete_seen(wanted.id, None, false).await });
    must_wait(
        &pool,
        2,
        &mut deleting,
        "the delete of a role that is being assigned",
    )
    .await;

    held.rollback().await.unwrap();
    let assigned = assigning.await.unwrap();
    assert_eq!(
        assigned.unwrap(),
        UserWrite::Written,
        "never a foreign key error"
    );
    let holders = kept_role(deleting.await.unwrap().unwrap());
    assert_eq!(holders.users[0].id, holder.id);
    assert!(store.roles.get(wanted.id).await.unwrap().is_some());
    assert_eq!(orphans(&pool).await, 0);
}

/// The other order: the forced delete holds the role row and waits at the gate. An assignment
/// and a new account that name the role wait for it and then answer that the role is unknown.
#[tokio::test(flavor = "multi_thread")]
async fn an_assignment_that_meets_a_delete_answers_that_the_role_is_unknown() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let pool = db.pool().await;
    let doomed = made_role(&store, "doomed", &[], &[]).await;
    let mapped = mapping("/team/doomed", doomed.id);
    store.idp_mappings.upsert(&mapped).await.unwrap();
    let holder = account(&store, "holder", &[developer()]).await;
    let seen = user_state(&store, holder.id).await;
    // The gate: the mapping the forced delete removes after it locked the role row.
    let mut held = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM idp_group_mappings WHERE id = $1 FOR UPDATE")
        .bind(mapped.id.as_uuid())
        .execute(&mut *held)
        .await
        .unwrap();
    let s = store.clone();
    let deleting = tokio::spawn(async move { s.roles.delete_seen(doomed.id, None, true).await });
    until_waiting(&pool, 1).await;
    let (s, roles) = (store.clone(), [doomed.id, developer()]);
    let assigning = tokio::spawn(async move {
        s.users
            .set_manual_roles_seen(holder.id, &seen, &roles)
            .await
    });
    let s = store.clone();
    let creating = tokio::spawn(async move {
        let new = new_account("late", UserSource::Local);
        s.users.create_with_roles(&new, &[doomed.id]).await
    });
    until_waiting(&pool, 3).await;

    held.rollback().await.unwrap();
    let holders = gone_role(deleting.await.unwrap().unwrap());
    assert_eq!(holders.mappings_total, 1);
    let assigned = assigning.await.unwrap();
    assert_eq!(assigned.unwrap(), UserWrite::UnknownRole(doomed.id));
    let created = creating.await.unwrap();
    let unknown = matches!(created, Ok(UserCreation::UnknownRole(role)) if role == doomed.id);
    assert!(unknown, "the new account names a role that is gone");
    assert!(
        store
            .users
            .find_by_username("late")
            .await
            .unwrap()
            .is_none()
    );
    let roles = store.users.roles_of(holder.id).await.unwrap();
    assert_eq!(roles.len(), 1, "the refused assignment wrote nothing");
    assert_eq!(orphans(&pool).await, 0);
}

/// What one round of [`writers_of_roles_and_of_accounts_never_deadlock`] found in the store.
struct Round {
    role: Role,
    parent: Role,
    privilege: Privilege,
    manual: UserId,
    synced: UserId,
    /// Holds the role through a row a group wrote before the round starts.
    kept: UserId,
}

async fn round(store: &PgStore, index: usize) -> Round {
    let privilege = made_privilege(store, &format!("p-{index}"), "raw").await;
    let role = made_role(store, &format!("r-{index}"), &[privilege.id], &[]).await;
    let parent = made_role(
        store,
        &format!("parent-{index}"),
        &[privilege.id],
        &[role.id],
    )
    .await;
    let manual = account(store, &format!("manual-{index}"), &[role.id]).await;
    let synced = account(store, &format!("synced-{index}"), &[]).await;
    let kept = account(store, &format!("kept-{index}"), &[]).await;
    store
        .users
        .replace_roles_for_origin(kept.id, RoleOrigin::Oidc, &[role.id])
        .await
        .unwrap();
    Round {
        role,
        parent,
        privilege,
        manual: manual.id,
        synced: synced.id,
        kept: kept.id,
    }
}

/// A database that found a deadlock ends one of the transactions with an error that is neither
/// a refusal nor an absence.
fn is_fault<T>(result: &Result<T, StoreError>) -> bool {
    matches!(
        result,
        Err(StoreError::Backend { .. } | StoreError::Unavailable(_))
    )
}

/// Every writer that touches a role at once, round after round: the assignment by hand, the one
/// a group writes for an account that gets the role and for one that keeps it, a new account, a
/// new mapping, the replacement of the parent, the forced delete of the privilege and the forced
/// delete of the role. None may end in a deadlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writers_of_roles_and_of_accounts_never_deadlock() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let pool = db.pool().await;
    for index in 0..12 {
        let at = round(&store, index).await;
        let seen = user_state(&store, at.manual).await;
        let wanted = [at.role.id, developer()];
        let late = new_account(&format!("late-{index}"), UserSource::Local);
        let next = Role {
            description: "edited".to_owned(),
            ..at.parent.clone()
        };
        let parent_seen = RoleState::of(&at.parent);
        let only = [at.role.id];
        let mapped = mapping(&format!("/g/{index}"), at.role.id);
        let all = async {
            tokio::join!(
                store.users.set_manual_roles_seen(at.manual, &seen, &wanted),
                store
                    .users
                    .replace_roles_for_origin(at.synced, RoleOrigin::Oidc, &wanted),
                store
                    .users
                    .replace_roles_for_origin(at.kept, RoleOrigin::Oidc, &wanted),
                store.users.create_with_roles(&late, &only),
                store.idp_mappings.upsert(&mapped),
                store.roles.replace_seen(&next, &parent_seen),
                store.privileges.delete_seen(at.privilege.id, None, true),
                store.roles.delete_seen(at.role.id, None, true),
            )
        };
        let done = tokio::time::timeout(SOON, all).await;
        let (manual, synced, kept, created, mapping, replaced, detached, removed) =
            done.expect("the writers of one round never finished");
        assert!(!is_fault(&manual), "round {index}: {manual:?}");
        assert!(!is_fault(&synced), "round {index}: {synced:?}");
        assert!(!is_fault(&kept), "round {index}: {kept:?}");
        assert!(!is_fault(&created), "round {index}: {created:?}");
        assert!(!is_fault(&mapping), "round {index}: {mapping:?}");
        assert!(!is_fault(&replaced), "round {index}: {replaced:?}");
        assert!(matches!(detached, Ok(PrivilegeRemoval::Removed { .. })));
        assert!(matches!(removed, Ok(RoleRemoval::Removed { .. })));
        assert_eq!(orphans(&pool).await, 0, "round {index}");
        assert!(store.roles.get(at.role.id).await.unwrap().is_none());
    }
}
