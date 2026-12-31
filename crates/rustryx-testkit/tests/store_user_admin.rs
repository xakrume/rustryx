//! `MemStore`: the administration of accounts. The same behaviours are checked on PostgreSQL in
//! `rustryx-db/tests/it/user_admin_tests.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration tests: a panic is the failure signal"
)]

use std::sync::Arc;
use std::time::Duration;

use rustryx_core::identity::{
    ApiToken, NewUser, ROLE_NX_ADMIN, ROLE_NX_DEVELOPER, RoleOrigin, User, UserSource,
};
use rustryx_core::ids::{ApiTokenId, RoleId, UserId};
use rustryx_core::ports::{
    PageRequest, PasswordReset, ProjectMemberRepo, ProjectRepo, TokenRepo, UserCreation,
    UserFilter, UserProfile, UserRemoval, UserRepo, UserSort, UserState, UserWrite,
};
use rustryx_core::project::{ProjectMember, ProjectRole, ProjectSubject};
use rustryx_core::{Secret, StoreError};
use rustryx_testkit::fixtures::{project, user};
use rustryx_testkit::{FixedClock, MemStore, builtin_role_id};
use time::OffsetDateTime;
use time::macros::datetime;

const T0: OffsetDateTime = datetime!(2026-01-01 10:00:00 UTC);
const NOBODY: [&str; 0] = [];
const CUT: OffsetDateTime = datetime!(2026-01-01 10:00:00.400000 UTC);

fn admin_role() -> RoleId {
    builtin_role_id(ROLE_NX_ADMIN).unwrap()
}

fn developer_role() -> RoleId {
    builtin_role_id(ROLE_NX_DEVELOPER).unwrap()
}

fn local(name: &str) -> NewUser {
    user(name, UserSource::Local)
}

async fn created(store: &MemStore, new: &NewUser, roles: &[RoleId]) -> User {
    let made = UserRepo::create_with_roles(store, new, roles)
        .await
        .unwrap();
    let user = match made {
        UserCreation::Created(user) => Some(user),
        UserCreation::NameTaken(_) | UserCreation::UnknownRole(_) => None,
    };
    user.expect("the account is created")
}

async fn administrator(store: &MemStore, name: &str) -> User {
    created(store, &local(name), &[admin_role()]).await
}

async fn stored(store: &MemStore, id: UserId) -> Option<User> {
    UserRepo::get(store, id).await.unwrap()
}

async fn state(store: &MemStore, id: UserId) -> UserState {
    let user = stored(store, id).await.unwrap();
    let roles = UserRepo::roles_of(store, id).await.unwrap();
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

#[tokio::test]
async fn an_account_is_created_with_its_roles_or_not_at_all() {
    let store = MemStore::with_builtin_roles();
    let ada = created(&store, &local("ada"), &[developer_role(), developer_role()]).await;
    assert_eq!(state(&store, ada.id).await.manual_roles, [developer_role()]);

    let unknown = RoleId::generate();
    let refused = UserRepo::create_with_roles(&store, &local("bob"), &[developer_role(), unknown])
        .await
        .unwrap();
    assert!(
        matches!(refused, UserCreation::UnknownRole(id) if id == unknown),
        "{refused:?}"
    );
    let bob = UserRepo::find_by_username(&store, "bob").await.unwrap();
    assert!(bob.is_none(), "an unknown role leaves no account");
}

#[tokio::test]
async fn a_taken_name_is_reported_with_the_source_of_its_holder_whatever_the_case() {
    let store = MemStore::with_builtin_roles();
    created(&store, &local("Ada"), &[]).await;
    UserRepo::create(&store, &user("Kc", UserSource::Oidc))
        .await
        .unwrap();
    UserRepo::create(&store, &user("Dir", UserSource::Ldap))
        .await
        .unwrap();
    for (name, source) in [
        ("ada", UserSource::Local),
        ("ADA", UserSource::Local),
        ("kc", UserSource::Oidc),
        ("dIR", UserSource::Ldap),
    ] {
        let taken = UserRepo::create_with_roles(&store, &local(name), &[])
            .await
            .unwrap();
        assert!(
            matches!(taken, UserCreation::NameTaken(holder) if holder == source),
            "{name}: {taken:?}"
        );
    }
    // The older methods agree with the unique index of the real schema as well.
    let found = UserRepo::find_by_username(&store, "aDa").await.unwrap();
    assert_eq!(found.unwrap().username, "Ada");
    let clash = UserRepo::create(&store, &local("ADA")).await.unwrap_err();
    assert!(matches!(clash, StoreError::Conflict(_)), "{clash}");
}

#[tokio::test]
async fn of_two_edits_with_one_expected_state_the_second_is_stale() {
    let store = MemStore::with_builtin_roles();
    let ada = created(&store, &local("ada"), &[]).await;
    let seen = state(&store, ada.id).await;
    let renamed = UserProfile {
        display_name: Some("Countess".to_owned()),
        ..seen.profile.clone()
    };
    let first = UserRepo::edit_seen(&store, ada.id, &seen, &renamed, CUT).await;
    assert_eq!(first.unwrap(), UserWrite::Written);

    let late = UserRepo::edit_seen(&store, ada.id, &seen, &disabled(&seen), CUT).await;
    assert_eq!(late.unwrap(), UserWrite::Stale);
    let roles = UserRepo::set_manual_roles_seen(&store, ada.id, &seen, &[developer_role()]).await;
    assert_eq!(roles.unwrap(), UserWrite::Stale);
    let gone = UserRepo::delete_seen(&store, ada.id, Some(&seen)).await;
    assert_eq!(gone.unwrap(), UserRemoval::Stale);

    let after = stored(&store, ada.id).await.unwrap();
    assert_eq!(after.display_name.as_deref(), Some("Countess"));
    assert!(after.enabled);
    assert!(after.tokens_valid_after.is_none());
    assert_eq!(
        state(&store, ada.id).await.manual_roles,
        Vec::<RoleId>::new()
    );

    let missing = UserRepo::edit_seen(&store, UserId::generate(), &seen, &renamed, CUT).await;
    assert!(matches!(missing, Err(StoreError::NotFound(_))));
}

#[tokio::test]
async fn disabling_moves_the_cut_of_the_sessions_and_nothing_else_does() {
    let store = MemStore::with_builtin_roles();
    let ada = created(&store, &local("ada"), &[]).await;
    let seen = state(&store, ada.id).await;
    let cleared = UserProfile {
        display_name: None,
        email: None,
        enabled: true,
    };
    let edited = UserRepo::edit_seen(&store, ada.id, &seen, &cleared, CUT).await;
    assert_eq!(edited.unwrap(), UserWrite::Written);
    let after = stored(&store, ada.id).await.unwrap();
    assert_eq!((after.display_name, after.email), (None, None));
    assert!(after.tokens_valid_after.is_none());

    let seen = state(&store, ada.id).await;
    let off = UserRepo::edit_seen(&store, ada.id, &seen, &disabled(&seen), CUT).await;
    assert_eq!(off.unwrap(), UserWrite::Written);
    let after = stored(&store, ada.id).await.unwrap();
    assert!(!after.enabled);
    assert_eq!(after.tokens_valid_after, Some(CUT));

    // An account that is off already is not cut again, and a cut never moves back.
    let seen = state(&store, ada.id).await;
    let later = CUT + Duration::from_secs(60);
    let again = UserRepo::edit_seen(&store, ada.id, &seen, &disabled(&seen), later).await;
    assert_eq!(again.unwrap(), UserWrite::Written);
    assert_eq!(
        stored(&store, ada.id).await.unwrap().tokens_valid_after,
        Some(CUT)
    );
}

#[tokio::test]
async fn the_last_administrator_is_neither_disabled_nor_demoted_nor_deleted() {
    let store = MemStore::with_builtin_roles();
    let root = administrator(&store, "root").await;
    let seen = state(&store, root.id).await;

    let off = UserRepo::edit_seen(&store, root.id, &seen, &disabled(&seen), CUT).await;
    assert_eq!(off.unwrap(), UserWrite::LastAdmin);
    let fewer = [developer_role()];
    let demoted = UserRepo::set_manual_roles_seen(&store, root.id, &seen, &fewer).await;
    assert_eq!(demoted.unwrap(), UserWrite::LastAdmin);
    let gone = UserRepo::delete_seen(&store, root.id, None).await;
    assert_eq!(gone.unwrap(), UserRemoval::LastAdmin);
    assert_eq!(state(&store, root.id).await, seen, "nothing was written");

    // What keeps the administration is not refused.
    let renamed = UserProfile {
        display_name: None,
        ..seen.profile.clone()
    };
    let edited = UserRepo::edit_seen(&store, root.id, &seen, &renamed, CUT).await;
    assert_eq!(edited.unwrap(), UserWrite::Written);
    let seen = state(&store, root.id).await;
    let both = [admin_role(), developer_role()];
    let widened = UserRepo::set_manual_roles_seen(&store, root.id, &seen, &both).await;
    assert_eq!(widened.unwrap(), UserWrite::Written);
}

/// Only an enabled local holder of the manual role counts as another administrator.
#[tokio::test]
async fn accounts_that_do_not_count_do_not_free_the_last_administrator() {
    let store = MemStore::with_builtin_roles();
    let root = administrator(&store, "root").await;
    // Disabled, external with a manual row (a state older data can hold), and local through a
    // mapped group only.
    let off = administrator(&store, "off").await;
    UserRepo::set_enabled(&store, off.id, false).await.unwrap();
    let kc = UserRepo::create(&store, &user("kc", UserSource::Oidc)).await;
    let kc = kc.unwrap().id;
    UserRepo::replace_roles_for_origin(&store, kc, RoleOrigin::Manual, &[admin_role()])
        .await
        .unwrap();
    let mapped = created(&store, &local("mapped"), &[]).await;
    UserRepo::replace_roles_for_origin(&store, mapped.id, RoleOrigin::Ldap, &[admin_role()])
        .await
        .unwrap();

    let gone = UserRepo::delete_seen(&store, root.id, None).await;
    assert_eq!(gone.unwrap(), UserRemoval::LastAdmin);

    // None of them is an administrator in the sense of the rule, so none of them is held back.
    for id in [off.id, kc, mapped.id] {
        let seen = state(&store, id).await;
        let demoted = UserRepo::set_manual_roles_seen(&store, id, &seen, &[]).await;
        assert_eq!(demoted.unwrap(), UserWrite::Written);
        let gone = UserRepo::delete_seen(&store, id, None).await.unwrap();
        assert!(matches!(gone, UserRemoval::Removed { .. }), "{gone:?}");
    }
}

/// The three ways to remove an administrator, two at a time: one of the two last ones stays.
#[tokio::test(flavor = "multi_thread")]
async fn of_two_last_administrators_removed_at_once_exactly_one_goes() {
    for round in 0..30 {
        let store = MemStore::with_builtin_roles();
        let one = administrator(&store, "one").await;
        let two = administrator(&store, "two").await;
        let (first, second) = match round % 3 {
            0 => (Removal::Delete, Removal::Delete),
            1 => (Removal::Disable, Removal::Delete),
            _ => (Removal::Demote, Removal::Disable),
        };
        let a = tokio::spawn(first.run(store.clone(), one.id));
        let b = tokio::spawn(second.run(store.clone(), two.id));
        let outcomes = [a.await.unwrap(), b.await.unwrap()];
        let refused = outcomes.iter().filter(|done| !**done).count();
        assert_eq!(refused, 1, "round {round}: {outcomes:?}");
        assert_eq!(administrators(&store).await, 1, "round {round}");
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
    async fn run(self, store: MemStore, id: UserId) -> bool {
        let seen = state(&store, id).await;
        match self {
            Self::Delete => {
                let gone = UserRepo::delete_seen(&store, id, Some(&seen))
                    .await
                    .unwrap();
                assert_ne!(gone, UserRemoval::Stale);
                gone != UserRemoval::LastAdmin
            }
            Self::Disable => {
                let off = UserRepo::edit_seen(&store, id, &seen, &disabled(&seen), CUT).await;
                off.unwrap() == UserWrite::Written
            }
            Self::Demote => {
                let demoted = UserRepo::set_manual_roles_seen(&store, id, &seen, &[]).await;
                demoted.unwrap() == UserWrite::Written
            }
        }
    }
}

async fn administrators(store: &MemStore) -> usize {
    let filter = UserFilter {
        source: Some(UserSource::Local),
        enabled: Some(true),
        role: Some(ROLE_NX_ADMIN.to_owned()),
        ..UserFilter::default()
    };
    let page = PageRequest {
        limit: 10,
        after: None,
    };
    let listed = UserRepo::list_filtered(store, &filter, &page).await;
    listed.unwrap().items.len()
}

#[tokio::test]
async fn the_manual_roles_are_replaced_and_the_others_stay() {
    let store = MemStore::with_builtin_roles();
    let ada = created(&store, &local("ada"), &[developer_role()]).await;
    UserRepo::replace_roles_for_origin(&store, ada.id, RoleOrigin::Ldap, &[developer_role()])
        .await
        .unwrap();
    let seen = state(&store, ada.id).await;

    let unknown = RoleId::generate();
    let refused = UserRepo::set_manual_roles_seen(&store, ada.id, &seen, &[unknown]).await;
    assert_eq!(refused.unwrap(), UserWrite::UnknownRole(unknown));
    assert_eq!(state(&store, ada.id).await, seen);

    let set = UserRepo::set_manual_roles_seen(&store, ada.id, &seen, &[admin_role()]).await;
    assert_eq!(set.unwrap(), UserWrite::Written);
    let roles = UserRepo::roles_of(&store, ada.id).await.unwrap();
    let held: Vec<_> = roles
        .iter()
        .map(|(role, origin)| (role.name.as_str(), *origin))
        .collect();
    assert_eq!(
        held,
        [
            (ROLE_NX_ADMIN, RoleOrigin::Manual),
            (ROLE_NX_DEVELOPER, RoleOrigin::Ldap)
        ]
    );
    let many = UserRepo::roles_of_many(&store, &[ada.id, UserId::generate()]).await;
    let many = many.unwrap();
    assert_eq!(many.len(), 1, "no entry for an account without a role");
    assert_eq!(many[&ada.id], roles);
}

#[tokio::test]
async fn a_reset_stores_the_hash_and_the_cut_for_a_local_account_only() {
    let store = MemStore::with_builtin_roles();
    let ada = created(&store, &local("ada"), &[]).await;
    let kc = UserRepo::create(&store, &user("kc", UserSource::Oidc)).await;
    let kc = kc.unwrap().id;

    let reset = UserRepo::reset_password(&store, ada.id, "$argon2id$new", CUT).await;
    assert_eq!(reset.unwrap(), PasswordReset::Reset);
    let after = stored(&store, ada.id).await.unwrap();
    assert_eq!(
        after.password_hash.as_ref().map(Secret::expose),
        Some("$argon2id$new")
    );
    assert_eq!(after.tokens_valid_after, Some(CUT));
    // A cut never moves back.
    let earlier = CUT - Duration::from_secs(60);
    let again = UserRepo::reset_password(&store, ada.id, "$argon2id$newer", earlier).await;
    assert_eq!(again.unwrap(), PasswordReset::Reset);
    assert_eq!(
        stored(&store, ada.id).await.unwrap().tokens_valid_after,
        Some(CUT)
    );

    let external = UserRepo::reset_password(&store, kc, "$argon2id$new", CUT).await;
    assert_eq!(external.unwrap(), PasswordReset::NotLocal);
    let after = stored(&store, kc).await.unwrap();
    assert!(after.password_hash.is_none());
    assert!(after.tokens_valid_after.is_none());
    let missing = UserRepo::reset_password(&store, UserId::generate(), "$argon2id$new", CUT).await;
    assert!(matches!(missing, Err(StoreError::NotFound(_))));
}

#[tokio::test]
async fn the_last_project_admin_can_be_deleted_and_the_project_is_named() {
    let store = MemStore::with_builtin_roles();
    let ada = created(&store, &local("ada"), &[]).await;
    let bob = created(&store, &local("bob"), &[]).await;
    let alone = project("payments");
    ProjectRepo::create(&store, &alone, Some(ada.id))
        .await
        .unwrap();
    let shared = project("shared");
    ProjectRepo::create(&store, &shared, Some(ada.id))
        .await
        .unwrap();
    let second = ProjectMember::new(
        rustryx_core::ids::ProjectMemberId::generate(),
        shared.id,
        ProjectSubject::User { user_id: bob.id },
        ProjectRole::ProjectAdmin,
        T0,
    );
    ProjectMemberRepo::add(&store, &second).await.unwrap();

    let gone = UserRepo::delete_seen(&store, ada.id, None).await.unwrap();
    assert_eq!(
        gone,
        UserRemoval::Removed {
            projects_without_admin: vec!["payments".to_owned()]
        }
    );
    assert!(stored(&store, ada.id).await.is_none());
    let again = UserRepo::delete_seen(&store, ada.id, None).await;
    assert!(matches!(again, Err(StoreError::NotFound(_))));
}

fn token(owner: UserId, expires_at: Option<OffsetDateTime>, revoked: bool) -> ApiToken {
    let id = ApiTokenId::generate();
    ApiToken {
        id,
        user_id: owner,
        name: "ci".to_owned(),
        token_hash: id.to_string(),
        display_prefix: "ryx_ab".to_owned(),
        scopes: Vec::new(),
        expires_at,
        revoked_at: revoked.then_some(T0),
        last_used_at: None,
        created_at: T0,
    }
}

#[tokio::test]
async fn only_the_tokens_that_are_active_now_are_counted() {
    let store = MemStore::with_builtin_roles();
    let ada = created(&store, &local("ada"), &[]).await.id;
    let bob = created(&store, &local("bob"), &[]).await.id;
    let idle = created(&store, &local("idle"), &[]).await.id;
    let soon = T0 + Duration::from_secs(60);
    for new in [
        token(ada, None, false),
        token(ada, Some(soon), false),
        token(ada, Some(T0), false),
        token(ada, None, true),
        token(bob, None, false),
        token(idle, None, true),
    ] {
        TokenRepo::create(&store, &new).await.unwrap();
    }
    let counts = TokenRepo::count_active(&store, &[ada, bob, idle], T0).await;
    let counts = counts.unwrap();
    assert_eq!(counts.get(&ada), Some(&2));
    assert_eq!(counts.get(&bob), Some(&1));
    assert_eq!(counts.get(&idle), None);
    let only = TokenRepo::count_active(&store, &[bob], soon).await.unwrap();
    assert_eq!(only.len(), 1);
}

/// Eight accounts: two created in the same instant, names with the characters `LIKE` reads.
async fn crowd() -> (MemStore, FixedClock) {
    let clock = FixedClock::new(T0);
    let store = MemStore::with_builtin_roles().with_clock(Arc::new(clock.clone()));
    for (name, source, roles) in [
        ("carol", UserSource::Local, vec![admin_role()]),
        ("Bob", UserSource::Local, vec![developer_role()]),
        ("alice", UserSource::Local, vec![]),
        ("a_b", UserSource::Local, vec![]),
        ("a%b", UserSource::Local, vec![]),
        ("axb", UserSource::Local, vec![]),
        ("kc", UserSource::Oidc, vec![]),
        ("dir", UserSource::Ldap, vec![]),
    ] {
        let mut new = user(name, source);
        new.display_name = (name == "carol").then(|| "Zed Admin".to_owned());
        new.email = (name == "Bob").then(|| "Robert@Example.test".to_owned());
        let id = created(&store, &new, &roles).await.id;
        if name == "dir" {
            UserRepo::replace_roles_for_origin(&store, id, RoleOrigin::Ldap, &[admin_role()])
                .await
                .unwrap();
            UserRepo::set_enabled(&store, id, false).await.unwrap();
        }
        // `alice` and `a_b` share an instant.
        if name != "alice" {
            clock.advance(Duration::from_secs(1));
        }
    }
    (store, clock)
}

async fn names(store: &MemStore, filter: &UserFilter, limit: u32) -> Vec<String> {
    let mut names = Vec::new();
    let mut after = None;
    loop {
        let page = PageRequest { limit, after };
        let page = UserRepo::list_filtered(store, filter, &page).await.unwrap();
        assert!(page.items.len() <= usize::try_from(limit).unwrap());
        names.extend(page.items.into_iter().map(|user| user.username));
        match page.next {
            Some(next) => after = Some(next),
            None => return names,
        }
    }
}

fn sorted_by(sort: UserSort) -> UserFilter {
    UserFilter {
        sort,
        ..UserFilter::default()
    }
}

#[tokio::test]
async fn the_list_is_sorted_both_ways_by_name_and_by_creation_across_pages() {
    let (store, _) = crowd().await;
    let by_name = ["a%b", "a_b", "alice", "axb", "Bob", "carol", "dir", "kc"];
    let listed = names(&store, &sorted_by(UserSort::Username), 3).await;
    assert_eq!(listed, by_name);
    let mut backwards = names(&store, &sorted_by(UserSort::UsernameDescending), 3).await;
    backwards.reverse();
    assert_eq!(backwards, by_name);

    for limit in [1, 2, 3, 100] {
        let oldest = names(&store, &sorted_by(UserSort::CreatedAt), limit).await;
        assert_eq!(oldest[..2], ["carol", "Bob"], "limit {limit}");
        assert_eq!(oldest[4..], ["a%b", "axb", "kc", "dir"], "limit {limit}");
        let mut tie = oldest[2..4].to_vec();
        tie.sort();
        assert_eq!(tie, ["a_b", "alice"], "limit {limit}: each once");
        let mut newest = names(&store, &sorted_by(UserSort::CreatedAtDescending), limit).await;
        newest.reverse();
        assert_eq!(newest, oldest, "limit {limit}");
    }
}

#[tokio::test]
async fn the_filters_combine_and_apply_before_the_page_is_cut() {
    let (store, _) = crowd().await;
    let listed = |filter: UserFilter| {
        let store = store.clone();
        async move { names(&store, &filter, 1).await }
    };
    let prefix = |text: &str| UserFilter {
        prefix: Some(text.to_owned()),
        ..UserFilter::default()
    };
    // A prefix of the name, the e-mail address or the display name, without case.
    assert_eq!(listed(prefix("AL")).await, ["alice"]);
    assert_eq!(listed(prefix("robert@")).await, ["Bob"]);
    assert_eq!(listed(prefix("zed")).await, ["carol"]);
    assert_eq!(listed(prefix("lice")).await, NOBODY);
    // The characters `LIKE` reads stand for themselves.
    assert_eq!(listed(prefix("a_")).await, ["a_b"]);
    assert_eq!(listed(prefix("a%")).await, ["a%b"]);
    assert_eq!(listed(prefix("%")).await, NOBODY);
    assert_eq!(listed(prefix("a\\")).await, NOBODY);

    let source = |source| UserFilter {
        source: Some(source),
        ..UserFilter::default()
    };
    assert_eq!(listed(source(UserSource::Oidc)).await, ["kc"]);
    assert_eq!(listed(source(UserSource::Ldap)).await, ["dir"]);
    let off = UserFilter {
        enabled: Some(false),
        ..UserFilter::default()
    };
    assert_eq!(listed(off).await, ["dir"]);
    // A role of any origin.
    let admins = UserFilter {
        role: Some(ROLE_NX_ADMIN.to_owned()),
        ..UserFilter::default()
    };
    assert_eq!(listed(admins.clone()).await, ["carol", "dir"]);
    let counted = UserFilter {
        source: Some(UserSource::Local),
        enabled: Some(true),
        ..admins
    };
    assert_eq!(listed(counted).await, ["carol"]);
}

#[tokio::test]
async fn a_page_token_belongs_to_the_order_it_was_issued_for() {
    let (store, _) = crowd().await;
    let first = |sort| {
        let store = store.clone();
        async move {
            let page = PageRequest {
                limit: 2,
                after: None,
            };
            let page = UserRepo::list_filtered(&store, &sorted_by(sort), &page).await;
            page.unwrap().next.expect("more accounts")
        }
    };
    for issued in UserSort::ALL {
        let token = first(issued).await;
        for used in UserSort::ALL {
            let page = PageRequest {
                limit: 2,
                after: Some(token.clone()),
            };
            let answer = UserRepo::list_filtered(&store, &sorted_by(used), &page).await;
            if used == issued {
                assert_eq!(answer.unwrap().items.len(), 2);
            } else {
                assert!(
                    matches!(&answer, Err(StoreError::Invalid(text)) if text == "invalid page token"),
                    "{issued:?} used for {used:?}"
                );
            }
        }
    }
    let plain = PageRequest {
        limit: 2,
        after: None,
    };
    let other = UserRepo::list(&store, &plain).await.unwrap().next.unwrap();
    let page = PageRequest {
        limit: 2,
        after: Some(other),
    };
    let answer = UserRepo::list_filtered(&store, &UserFilter::default(), &page).await;
    assert!(matches!(answer, Err(StoreError::Invalid(_))));
}
