//! The administration of accounts: the last administrator, the expected state of an edit, the
//! account that is created with its roles, and the delete that leaves a project behind.
//! `rustryx-testkit/tests/store_user_admin.rs` checks the same behaviours on `MemStore`.

use std::time::Duration;

use rustryx_core::identity::{NewUser, ROLE_NX_ADMIN, RoleOrigin, User, UserSource};
use rustryx_core::ids::{ProjectId, ProjectMemberId, RoleId, UserId};
use rustryx_core::ports::{
    PasswordReset, ProjectMemberRepo, UserCreation, UserProfile, UserRemoval, UserRepo, UserState,
    UserWrite,
};
use rustryx_core::project::{ProjectMember, ProjectRole, ProjectSubject};
use rustryx_core::{Secret, StoreError};
use rustryx_db::PgStore;
use rustryx_db::repos::project_member::PgProjectMemberRepo;
use sqlx::PgPool;
use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;

use crate::support::{TestDb, listen_rbac, next_payload};

const ARGON2: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";
const CUT: OffsetDateTime = datetime!(2026-01-01 10:00:00.400000 UTC);

pub fn account(username: &str, source: UserSource) -> NewUser {
    let oidc = source == UserSource::Oidc;
    NewUser {
        username: username.to_owned(),
        source,
        issuer: oidc.then(|| "https://idp.example.org".to_owned()),
        subject: oidc.then(|| format!("sub-{username}")),
        email: Some(format!("{username}@example.org")),
        display_name: Some(username.to_owned()),
        password_hash: (source == UserSource::Local).then(|| Secret::new(ARGON2)),
    }
}

fn local(username: &str) -> NewUser {
    account(username, UserSource::Local)
}

pub async fn role_id(pool: &PgPool, name: &str) -> RoleId {
    let id: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = $1")
        .bind(name)
        .fetch_one(pool)
        .await
        .unwrap();
    RoleId::from_uuid(id)
}

pub async fn created(store: &PgStore, new: &NewUser, roles: &[RoleId]) -> User {
    let made = store.users.create_with_roles(new, roles).await.unwrap();
    let user = match made {
        UserCreation::Created(user) => Some(user),
        UserCreation::NameTaken(_) | UserCreation::UnknownRole(_) => None,
    };
    user.expect("the account is created")
}

async fn state(store: &PgStore, id: UserId) -> UserState {
    let user = store.users.get(id).await.unwrap().unwrap();
    let roles = store.users.roles_of(id).await.unwrap();
    let manual = roles
        .into_iter()
        .filter(|(_, origin)| *origin == RoleOrigin::Manual)
        .map(|(role, _)| role.id);
    UserState::of(&user, manual)
}

fn disabled(state: &UserState) -> UserProfile {
    UserProfile {
        enabled: false,
        ..state.profile.clone()
    }
}

async fn insert_project(pool: &PgPool, name: &str) -> ProjectId {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO projects (id, name) VALUES ($1, $2)")
        .bind(id)
        .bind(name)
        .execute(pool)
        .await
        .unwrap();
    ProjectId::from_uuid(id)
}

async fn project_admin(pool: &PgPool, project: ProjectId, user: UserId) {
    let member = ProjectMember::new(
        ProjectMemberId::generate(),
        project,
        ProjectSubject::User { user_id: user },
        ProjectRole::ProjectAdmin,
        OffsetDateTime::UNIX_EPOCH,
    );
    PgProjectMemberRepo::new(pool.clone())
        .add(&member)
        .await
        .unwrap();
}

async fn count(pool: &PgPool, statement: &'static str) -> i64 {
    sqlx::query_scalar(statement).fetch_one(pool).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_is_created_with_its_roles_or_not_at_all() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let store = db.store().await;
    let admin = role_id(&pool, ROLE_NX_ADMIN).await;
    let mut events = listen_rbac(&db).await;

    let ada = created(&store, &local("ada"), &[admin, admin]).await;
    assert!(ada.enabled);
    assert_eq!(ada.password_hash.as_ref().unwrap().expose(), ARGON2);
    assert_eq!(state(&store, ada.id).await.manual_roles, [admin]);
    let payload = next_payload(&mut events, Duration::from_secs(5)).await;
    assert_eq!(payload.unwrap(), format!("user:{}", ada.id));

    let unknown = RoleId::generate();
    let refused = store
        .users
        .create_with_roles(&local("bob"), &[admin, unknown])
        .await
        .unwrap();
    assert!(
        matches!(refused, UserCreation::UnknownRole(id) if id == unknown),
        "{refused:?}"
    );
    let bob = store.users.find_by_username("bob").await.unwrap();
    assert!(bob.is_none(), "an unknown role leaves no account");
    assert_eq!(count(&pool, "SELECT count(*) FROM users").await, 1);
    assert_eq!(count(&pool, "SELECT count(*) FROM user_roles").await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_taken_name_is_reported_with_the_source_of_its_holder_whatever_the_case() {
    let db = TestDb::new().await;
    let store = db.store().await;
    created(&store, &local("Ada"), &[]).await;
    created(&store, &account("Kc", UserSource::Oidc), &[]).await;
    created(&store, &account("Dir", UserSource::Ldap), &[]).await;
    for (name, source) in [
        ("ada", UserSource::Local),
        ("ADA", UserSource::Local),
        ("kc", UserSource::Oidc),
        ("dIR", UserSource::Ldap),
    ] {
        let taken = store.users.create_with_roles(&local(name), &[]).await;
        let taken = taken.unwrap();
        assert!(
            matches!(taken, UserCreation::NameTaken(holder) if holder == source),
            "{name}: {taken:?}"
        );
    }
    let found = store.users.find_by_username("aDa").await.unwrap();
    assert_eq!(found.unwrap().username, "Ada");
}

/// The unique index decides between requests for one name that differ in case only.
#[tokio::test(flavor = "multi_thread")]
async fn of_several_creations_of_one_name_at_once_exactly_one_succeeds() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let store = db.store().await;
    let tasks: Vec<_> = ["ada", "Ada", "ADA", "aDa", "adA", "AdA"]
        .into_iter()
        .map(|name| {
            let store = store.clone();
            tokio::spawn(async move { store.users.create_with_roles(&local(name), &[]).await })
        })
        .collect();
    let mut made = 0;
    for task in tasks {
        let outcome = task.await.unwrap().unwrap();
        if matches!(outcome, UserCreation::Created(_)) {
            made += 1;
        } else {
            assert!(
                matches!(outcome, UserCreation::NameTaken(UserSource::Local)),
                "{outcome:?}"
            );
        }
    }
    assert_eq!(made, 1);
    assert_eq!(count(&pool, "SELECT count(*) FROM users").await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edit_writes_the_profile_and_cuts_the_sessions_only_when_it_disables() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let ada = created(&store, &local("ada"), &[]).await;
    let seen = state(&store, ada.id).await;
    let cleared = UserProfile {
        display_name: None,
        email: None,
        enabled: true,
    };
    let edited = store.users.edit_seen(ada.id, &seen, &cleared, CUT).await;
    assert_eq!(edited.unwrap(), UserWrite::Written);
    let after = store.users.get(ada.id).await.unwrap().unwrap();
    assert_eq!((after.display_name, after.email), (None, None));
    assert!(after.tokens_valid_after.is_none());

    let seen = state(&store, ada.id).await;
    let off = store
        .users
        .edit_seen(ada.id, &seen, &disabled(&seen), CUT)
        .await;
    assert_eq!(off.unwrap(), UserWrite::Written);
    let after = store.users.get(ada.id).await.unwrap().unwrap();
    assert!(!after.enabled);
    assert_eq!(after.tokens_valid_after, Some(CUT));

    // An account that is off already is not cut again.
    let seen = state(&store, ada.id).await;
    let later = CUT + Duration::from_secs(60);
    let again = store
        .users
        .edit_seen(ada.id, &seen, &disabled(&seen), later)
        .await;
    assert_eq!(again.unwrap(), UserWrite::Written);
    let after = store.users.get(ada.id).await.unwrap().unwrap();
    assert_eq!(after.tokens_valid_after, Some(CUT));

    let missing = store
        .users
        .edit_seen(UserId::generate(), &seen, &cleared, CUT)
        .await;
    assert!(matches!(missing, Err(StoreError::NotFound(_))));
}

/// Both read the same state, both send it back: the row lock lets one through.
#[tokio::test(flavor = "multi_thread")]
async fn of_two_edits_with_one_expected_state_exactly_one_is_written() {
    let db = TestDb::new().await;
    let store = db.store().await;
    for round in 0..10 {
        let ada = created(&store, &local(&format!("ada{round}")), &[]).await;
        let seen = state(&store, ada.id).await;
        let edit = |name: &'static str| {
            let (store, seen) = (store.clone(), seen.clone());
            let next = UserProfile {
                display_name: Some(name.to_owned()),
                ..seen.profile.clone()
            };
            tokio::spawn(async move { store.users.edit_seen(ada.id, &seen, &next, CUT).await })
        };
        let (one, two) = (edit("one"), edit("two"));
        let outcomes = [one.await.unwrap().unwrap(), two.await.unwrap().unwrap()];
        let written = outcomes.iter().filter(|o| **o == UserWrite::Written);
        assert_eq!(written.count(), 1, "round {round}: {outcomes:?}");
        assert!(outcomes.contains(&UserWrite::Stale), "round {round}");

        // The same stale state is refused by the two other writes.
        let roles = store.users.set_manual_roles_seen(ada.id, &seen, &[]).await;
        assert_eq!(roles.unwrap(), UserWrite::Stale);
        let gone = store.users.delete_seen(ada.id, Some(&seen)).await;
        assert_eq!(gone.unwrap(), UserRemoval::Stale);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_last_administrator_is_neither_disabled_nor_demoted_nor_deleted() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let store = db.store().await;
    let admin = role_id(&pool, ROLE_NX_ADMIN).await;
    let developer = role_id(&pool, "nx-developer").await;
    let root = created(&store, &local("root"), &[admin]).await;
    // Accounts that hold the role and do not count: disabled, external, through a group.
    let off = created(&store, &local("off"), &[admin]).await;
    store.users.set_enabled(off.id, false).await.unwrap();
    let kc = created(&store, &account("kc", UserSource::Oidc), &[admin]).await;
    let mapped = created(&store, &local("mapped"), &[]).await;
    let by_group = store
        .users
        .replace_roles_for_origin(mapped.id, RoleOrigin::Ldap, &[admin])
        .await;
    by_group.unwrap();

    let seen = state(&store, root.id).await;
    let disable = store
        .users
        .edit_seen(root.id, &seen, &disabled(&seen), CUT)
        .await;
    assert_eq!(disable.unwrap(), UserWrite::LastAdmin);
    let demote = store
        .users
        .set_manual_roles_seen(root.id, &seen, &[developer])
        .await;
    assert_eq!(demote.unwrap(), UserWrite::LastAdmin);
    let gone = store.users.delete_seen(root.id, Some(&seen)).await;
    assert_eq!(gone.unwrap(), UserRemoval::LastAdmin);
    assert_eq!(state(&store, root.id).await, seen, "nothing was written");

    // What keeps the administration is written.
    let both = [admin, developer];
    let widened = store
        .users
        .set_manual_roles_seen(root.id, &seen, &both)
        .await;
    assert_eq!(widened.unwrap(), UserWrite::Written);

    // An account that is no administrator in the sense of the rule is never held back.
    for id in [off.id, kc.id, mapped.id] {
        let seen = state(&store, id).await;
        let demoted = store.users.set_manual_roles_seen(id, &seen, &[]).await;
        assert_eq!(demoted.unwrap(), UserWrite::Written);
        let gone = store.users.delete_seen(id, None).await.unwrap();
        assert!(matches!(gone, UserRemoval::Removed { .. }), "{gone:?}");
    }
}

#[derive(Debug, Clone, Copy)]
enum Removal {
    Delete,
    Disable,
    Demote,
}

impl Removal {
    /// True when the administrator was removed, false when the rule held it back.
    async fn run(self, store: PgStore, id: UserId) -> bool {
        let seen = state(&store, id).await;
        match self {
            Self::Delete => {
                let gone = store.users.delete_seen(id, Some(&seen)).await.unwrap();
                assert_ne!(gone, UserRemoval::Stale);
                gone != UserRemoval::LastAdmin
            }
            Self::Disable => {
                let off = store
                    .users
                    .edit_seen(id, &seen, &disabled(&seen), CUT)
                    .await;
                off.unwrap() == UserWrite::Written
            }
            Self::Demote => {
                let demoted = store.users.set_manual_roles_seen(id, &seen, &[]).await;
                demoted.unwrap() == UserWrite::Written
            }
        }
    }
}

/// The three ways to remove an administrator, two at a time, each pair several times: one of
/// the two last administrators always stays. Without the shared lock both transactions count
/// the other one and both commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_last_administrators_removed_at_once_exactly_one_goes() {
    const ADMINISTRATORS: &str = "SELECT count(*) FROM users u \
        JOIN user_roles ur ON ur.user_id = u.id AND ur.origin = 'manual' \
        JOIN roles r ON r.id = ur.role_id AND r.name = 'nx-admin' \
        WHERE u.enabled AND u.source = 'local'";
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let store = db.store().await;
    let admin = role_id(&pool, ROLE_NX_ADMIN).await;
    let pairs = [
        (Removal::Delete, Removal::Delete),
        (Removal::Disable, Removal::Delete),
        (Removal::Demote, Removal::Disable),
    ];
    for round in 0..24 {
        let (first, second) = pairs[round % pairs.len()];
        let one = created(&store, &local(&format!("one{round}")), &[admin]).await;
        let two = created(&store, &local(&format!("two{round}")), &[admin]).await;
        let a = tokio::spawn(first.run(store.clone(), one.id));
        let b = tokio::spawn(second.run(store.clone(), two.id));
        let outcomes = [a.await.unwrap(), b.await.unwrap()];
        let refused = outcomes.iter().filter(|done| !**done).count();
        assert_eq!(
            refused, 1,
            "round {round} {first:?}+{second:?}: {outcomes:?}"
        );
        assert_eq!(count(&pool, ADMINISTRATORS).await, 1, "round {round}");
        // The next round starts without an administrator again.
        sqlx::query("DELETE FROM users")
            .execute(&pool)
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_manual_roles_are_replaced_and_the_others_stay() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let store = db.store().await;
    let admin = role_id(&pool, ROLE_NX_ADMIN).await;
    let developer = role_id(&pool, "nx-developer").await;
    let ada = created(&store, &local("ada"), &[developer]).await;
    let by_group = store
        .users
        .replace_roles_for_origin(ada.id, RoleOrigin::Ldap, &[developer])
        .await;
    by_group.unwrap();
    let seen = state(&store, ada.id).await;

    let unknown = RoleId::generate();
    let refused = store
        .users
        .set_manual_roles_seen(ada.id, &seen, &[admin, unknown])
        .await;
    assert_eq!(refused.unwrap(), UserWrite::UnknownRole(unknown));
    assert_eq!(state(&store, ada.id).await, seen);

    let mut events = listen_rbac(&db).await;
    let set = store
        .users
        .set_manual_roles_seen(ada.id, &seen, &[admin, admin])
        .await;
    assert_eq!(set.unwrap(), UserWrite::Written);
    let payload = next_payload(&mut events, Duration::from_secs(5)).await;
    assert_eq!(payload.unwrap(), format!("user:{}", ada.id));
    let roles = store.users.roles_of(ada.id).await.unwrap();
    let held: Vec<_> = roles
        .iter()
        .map(|(role, origin)| (role.name.as_str(), *origin))
        .collect();
    assert_eq!(
        held,
        [
            (ROLE_NX_ADMIN, RoleOrigin::Manual),
            ("nx-developer", RoleOrigin::Ldap)
        ]
    );
    let many = store
        .users
        .roles_of_many(&[ada.id, UserId::generate()])
        .await;
    let many = many.unwrap();
    assert_eq!(many.len(), 1, "no entry for an account without a role");
    assert_eq!(many[&ada.id], roles);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reset_stores_the_hash_and_the_cut_for_a_local_account_only() {
    const NEW: &str = "$argon2id$v=19$m=19456,t=2,p=1$bmV3c2FsdG5ld3NhbHQ$bmV3aGFzaG5ld2hhc2huZXdoYXNobmV3aGFzaG5ld2g";
    let db = TestDb::new().await;
    let store = db.store().await;
    let ada = created(&store, &local("ada"), &[]).await;
    let kc = created(&store, &account("kc", UserSource::Oidc), &[]).await;
    let mut events = listen_rbac(&db).await;

    let reset = store.users.reset_password(ada.id, NEW, CUT).await;
    assert_eq!(reset.unwrap(), PasswordReset::Reset);
    let after = store.users.get(ada.id).await.unwrap().unwrap();
    assert_eq!(after.password_hash.as_ref().unwrap().expose(), NEW);
    assert_eq!(after.tokens_valid_after, Some(CUT));
    let payload = next_payload(&mut events, Duration::from_secs(5)).await;
    assert_eq!(payload.unwrap(), format!("user:{}", ada.id));
    // A cut never moves back.
    let earlier = CUT - Duration::from_secs(60);
    let again = store.users.reset_password(ada.id, ARGON2, earlier).await;
    assert_eq!(again.unwrap(), PasswordReset::Reset);
    let after = store.users.get(ada.id).await.unwrap().unwrap();
    assert_eq!(after.tokens_valid_after, Some(CUT));

    let external = store.users.reset_password(kc.id, NEW, CUT).await;
    assert_eq!(external.unwrap(), PasswordReset::NotLocal);
    let after = store.users.get(kc.id).await.unwrap().unwrap();
    assert!(after.password_hash.is_none());
    assert!(after.tokens_valid_after.is_none());
    let missing = store
        .users
        .reset_password(UserId::generate(), NEW, CUT)
        .await;
    assert!(matches!(missing, Err(StoreError::NotFound(_))));
}

/// The trigger of `project_members` refuses the cascade of a plain delete (`RX008`), which is
/// what the older method still reports. The guarded delete lifts it for its own transaction and
/// names the project that is left without an administrator.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_project_admin_of_a_project_can_be_deleted() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let store = db.store().await;
    let ada = created(&store, &local("ada"), &[]).await.id;
    let bob = created(&store, &local("bob"), &[]).await.id;
    let alone = insert_project(&pool, "payments").await;
    project_admin(&pool, alone, ada).await;
    let shared = insert_project(&pool, "shared").await;
    project_admin(&pool, shared, ada).await;
    project_admin(&pool, shared, bob).await;

    let plain = store.users.delete(ada).await;
    assert!(matches!(plain, Err(StoreError::Conflict(_))), "{plain:?}");

    let gone = store.users.delete_seen(ada, None).await.unwrap();
    assert_eq!(
        gone,
        UserRemoval::Removed {
            projects_without_admin: vec!["payments".to_owned()]
        }
    );
    assert!(store.users.get(ada).await.unwrap().is_none());
    let left = "SELECT count(*) FROM project_members";
    assert_eq!(count(&pool, left).await, 1, "only the row of bob");
    // The guard is back for everybody else: the setting ended with the transaction.
    let last = store.users.delete(bob).await;
    assert!(matches!(last, Err(StoreError::Conflict(_))), "{last:?}");
    let again = store.users.delete_seen(ada, None).await;
    assert!(matches!(again, Err(StoreError::NotFound(_))));
}
