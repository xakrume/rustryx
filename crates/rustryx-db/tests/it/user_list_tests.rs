//! The filtered list of accounts and the counts a page of it shows.
//! `rustryx-testkit/tests/store_user_admin.rs` checks the same behaviours on `MemStore`.

use rustryx_core::StoreError;
use rustryx_core::identity::{ApiToken, ROLE_NX_ADMIN, RoleOrigin, UserSource};
use rustryx_core::ids::{ApiTokenId, UserId};
use rustryx_core::ports::{PageRequest, TokenRepo, UserFilter, UserRepo, UserSort};
use rustryx_db::PgStore;
use time::OffsetDateTime;
use time::macros::datetime;

use crate::support::TestDb;
use crate::user_admin_tests::{account, created, role_id};

const T0: OffsetDateTime = datetime!(2026-01-01 10:00:00 UTC);
const NOBODY: [&str; 0] = [];

/// Eight accounts: two created in the same instant, names with the characters `LIKE` reads.
async fn crowd(db: &TestDb) -> PgStore {
    let pool = db.pool().await;
    let store = db.store().await;
    let admin = role_id(&pool, ROLE_NX_ADMIN).await;
    let developer = role_id(&pool, "nx-developer").await;
    let accounts = [
        ("carol", UserSource::Local, vec![admin], 0),
        ("Bob", UserSource::Local, vec![developer], 1),
        ("alice", UserSource::Local, vec![], 2),
        ("a_b", UserSource::Local, vec![], 2),
        ("a%b", UserSource::Local, vec![], 3),
        ("axb", UserSource::Local, vec![], 4),
        ("kc", UserSource::Oidc, vec![], 5),
        ("dir", UserSource::Ldap, vec![], 6),
    ];
    for (name, source, roles, second) in accounts {
        let mut new = account(name, source);
        new.display_name = (name == "carol").then(|| "Zed Admin".to_owned());
        new.email = (name == "Bob").then(|| "Robert@Example.test".to_owned());
        let id = created(&store, &new, &roles).await.id;
        if name == "dir" {
            let by_group = store
                .users
                .replace_roles_for_origin(id, RoleOrigin::Ldap, &[admin])
                .await;
            by_group.unwrap();
            store.users.set_enabled(id, false).await.unwrap();
        }
        sqlx::query("UPDATE users SET created_at = $2 WHERE id = $1")
            .bind(id.as_uuid())
            .bind(T0 + time::Duration::seconds(second))
            .execute(&pool)
            .await
            .unwrap();
    }
    store
}

async fn names(store: &PgStore, filter: &UserFilter, limit: u32) -> Vec<String> {
    let mut names = Vec::new();
    let mut after = None;
    loop {
        let page = PageRequest { limit, after };
        let page = store.users.list_filtered(filter, &page).await.unwrap();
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

#[tokio::test(flavor = "multi_thread")]
async fn the_list_is_sorted_both_ways_by_name_and_by_creation_across_pages() {
    let db = TestDb::new().await;
    let store = crowd(&db).await;
    let by_name = ["a%b", "a_b", "alice", "axb", "Bob", "carol", "dir", "kc"];
    for limit in [1, 3, 100] {
        let listed = names(&store, &sorted_by(UserSort::Username), limit).await;
        assert_eq!(listed, by_name, "limit {limit}");
        let mut backwards = names(&store, &sorted_by(UserSort::UsernameDescending), limit).await;
        backwards.reverse();
        assert_eq!(backwards, by_name, "limit {limit}");
    }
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

#[tokio::test(flavor = "multi_thread")]
async fn the_filters_combine_and_apply_before_the_page_is_cut() {
    let db = TestDb::new().await;
    let store = crowd(&db).await;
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

#[tokio::test(flavor = "multi_thread")]
async fn a_page_token_belongs_to_the_order_it_was_issued_for() {
    let db = TestDb::new().await;
    let store = crowd(&db).await;
    let first = PageRequest {
        limit: 2,
        after: None,
    };
    for issued in UserSort::ALL {
        let page = store.users.list_filtered(&sorted_by(issued), &first).await;
        let token = page.unwrap().next.expect("more accounts");
        for used in UserSort::ALL {
            let page = PageRequest {
                limit: 2,
                after: Some(token.clone()),
            };
            let answer = store.users.list_filtered(&sorted_by(used), &page).await;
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
    let other = store.users.list(&first).await.unwrap().next.unwrap();
    let page = PageRequest {
        limit: 2,
        after: Some(other),
    };
    let answer = store
        .users
        .list_filtered(&UserFilter::default(), &page)
        .await;
    assert!(matches!(answer, Err(StoreError::Invalid(_))));
}

fn token(owner: UserId, expires_at: Option<OffsetDateTime>, revoked: bool) -> ApiToken {
    let id = ApiTokenId::generate();
    ApiToken {
        id,
        user_id: owner,
        name: "ci".to_owned(),
        token_hash: format!("{0}{0}", id.as_uuid().simple()),
        display_prefix: "ryx_ab".to_owned(),
        scopes: Vec::new(),
        expires_at,
        revoked_at: revoked.then_some(T0),
        last_used_at: None,
        created_at: T0,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_tokens_that_are_active_now_are_counted() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let local = |name| account(name, UserSource::Local);
    let ada = created(&store, &local("ada"), &[]).await.id;
    let bob = created(&store, &local("bob"), &[]).await.id;
    let idle = created(&store, &local("idle"), &[]).await.id;
    let soon = T0 + time::Duration::seconds(60);
    for new in [
        token(ada, None, false),
        token(ada, Some(soon), false),
        token(ada, Some(T0), false),
        token(ada, None, true),
        token(bob, None, false),
        token(idle, None, true),
    ] {
        store.tokens.create(&new).await.unwrap();
    }
    let counts = store.tokens.count_active(&[ada, bob, idle], T0).await;
    let counts = counts.unwrap();
    assert_eq!(counts.get(&ada), Some(&2));
    assert_eq!(counts.get(&bob), Some(&1));
    assert_eq!(counts.get(&idle), None);
    let only = store.tokens.count_active(&[bob], soon).await.unwrap();
    assert_eq!(only.len(), 1);
    let none = store.tokens.count_active(&[], T0).await.unwrap();
    assert_eq!(none.len(), 0);
}
