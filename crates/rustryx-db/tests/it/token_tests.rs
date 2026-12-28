use std::time::Duration;

use rustryx_core::StoreError;
use rustryx_core::identity::{ApiToken, NewUser, UserSource};
use rustryx_core::ids::{ApiTokenId, UserId};
use rustryx_core::ports::{
    PageRequest, Revocation, TokenFilter, TokenOwner, TokenRepo, TokenState, UserRepo,
};
use sha2::{Digest, Sha256};
use time::{Duration as TimeDuration, OffsetDateTime};

use crate::fixtures::{now, unique};
use crate::support::{TestDb, listen_rbac, next_payload};

fn hash_of(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

async fn owner(store: &rustryx_db::PgStore) -> UserId {
    store
        .users
        .create(&NewUser {
            username: unique("owner"),
            source: UserSource::Ldap,
            issuer: None,
            subject: None,
            email: None,
            display_name: None,
            password_hash: None,
        })
        .await
        .unwrap()
        .id
}

fn token(user_id: UserId, secret: &str) -> ApiToken {
    ApiToken {
        id: ApiTokenId::generate(),
        user_id,
        name: "ci".to_owned(),
        token_hash: hash_of(secret),
        display_prefix: "ryx_ab".to_owned(),
        scopes: vec!["read".to_owned(), "repo:maven-*".to_owned()],
        expires_at: Some(now() + TimeDuration::days(30)),
        revoked_at: None,
        last_used_at: None,
        created_at: now(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn create_find_by_hash_and_list() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let user = owner(&store).await;
    let t = token(user, "ryx_secret-one");
    store.tokens.create(&t).await.unwrap();

    let found = store
        .tokens
        .find_by_hash(&hash_of("ryx_secret-one"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.id, t.id);
    assert_eq!(found.scopes, t.scopes);
    assert_eq!(found.expires_at, t.expires_at);
    assert_eq!(found.display_prefix, "ryx_ab");
    assert!(
        store
            .tokens
            .find_by_hash(&hash_of("ryx_other"))
            .await
            .unwrap()
            .is_none()
    );

    store
        .tokens
        .create(&token(user, "ryx_secret-two"))
        .await
        .unwrap();
    assert_eq!(store.tokens.list_for_user(user).await.unwrap().len(), 2);
    assert!(
        store
            .tokens
            .list_for_user(UserId::generate())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_store_the_token_itself() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let user = owner(&store).await;
    store
        .tokens
        .create(&token(user, "ryx_canary-token-value"))
        .await
        .unwrap();
    let dump: String = sqlx::query_scalar("SELECT row_to_json(t)::text FROM user_tokens t")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert!(!dump.contains("canary-token-value"), "{dump}");
}

#[tokio::test(flavor = "multi_thread")]
async fn hashes_must_be_unique_and_well_formed() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let user = owner(&store).await;
    let first = token(user, "ryx_dup");
    store.tokens.create(&first).await.unwrap();
    let mut clash = token(user, "ryx_dup");
    clash.id = ApiTokenId::generate();
    let err = store.tokens.create(&clash).await.unwrap_err();
    assert!(
        matches!(err, StoreError::Conflict(ref m) if m == "token already exists"),
        "{err:?}"
    );

    for bad in ["", "ABCDEF", &"g".repeat(64), &hash_of("x").to_uppercase()] {
        let mut malformed = token(user, "ryx_x");
        malformed.id = ApiTokenId::generate();
        malformed.token_hash = bad.to_owned();
        assert!(
            matches!(
                store.tokens.create(&malformed).await.unwrap_err(),
                StoreError::Conflict(_)
            ),
            "{bad}"
        );
    }
    let orphan = token(UserId::generate(), "ryx_orphan");
    assert!(matches!(
        store.tokens.create(&orphan).await.unwrap_err(),
        StoreError::Conflict(_)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_keeps_the_first_time_notifies_and_reports_unknown_ids() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let user = owner(&store).await;
    let t = token(user, "ryx_to-revoke");
    store.tokens.create(&t).await.unwrap();
    let mut listener = listen_rbac(&db).await;

    let first = now();
    let revoked = store.tokens.revoke(t.id, first).await.unwrap();
    assert_eq!((revoked.revoked_at, revoked.first), (first, true));
    assert_eq!(
        next_payload(&mut listener, Duration::from_secs(5)).await,
        Some(format!("user:{user}"))
    );
    let again = store
        .tokens
        .revoke(t.id, first + TimeDuration::hours(1))
        .await
        .unwrap();
    assert_eq!((again.revoked_at, again.first), (first, false));
    let found = store
        .tokens
        .find_by_hash(&t.token_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        found.revoked_at,
        Some(first),
        "a second revoke does not rewrite history"
    );
    assert!(matches!(
        store
            .tokens
            .revoke(ApiTokenId::generate(), first)
            .await
            .unwrap_err(),
        StoreError::NotFound(_)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn last_used_writes_are_coalesced_within_a_minute() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let user = owner(&store).await;
    let t = token(user, "ryx_used");
    store.tokens.create(&t).await.unwrap();
    let read = || async {
        store
            .tokens
            .find_by_hash(&t.token_hash)
            .await
            .unwrap()
            .unwrap()
            .last_used_at
    };

    let t0 = now();
    store.tokens.touch_last_used(t.id, t0).await.unwrap();
    assert_eq!(read().await, Some(t0));
    store
        .tokens
        .touch_last_used(t.id, t0 + TimeDuration::seconds(10))
        .await
        .unwrap();
    assert_eq!(read().await, Some(t0), "within a minute: no write");
    let t2 = t0 + TimeDuration::seconds(120);
    store.tokens.touch_last_used(t.id, t2).await.unwrap();
    assert_eq!(read().await, Some(t2));
    store.tokens.touch_last_used(t.id, t0).await.unwrap();
    assert_eq!(read().await, Some(t2), "never backwards");
    store
        .tokens
        .touch_last_used(ApiTokenId::generate(), t0)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_the_owner_removes_the_tokens() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let user = owner(&store).await;
    let t = token(user, "ryx_gone");
    store.tokens.create(&t).await.unwrap();
    store.users.delete(user).await.unwrap();
    assert!(
        store
            .tokens
            .find_by_hash(&t.token_hash)
            .await
            .unwrap()
            .is_none()
    );
}

/// Of many administrators who revoke one leaked token at once, one writes the audit record.
#[tokio::test(flavor = "multi_thread")]
async fn of_several_revocations_at_once_exactly_one_is_the_first() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let user = owner(&store).await;
    let t = token(user, "ryx_raced");
    store.tokens.create(&t).await.unwrap();

    let at = now();
    let calls = (0..8).map(|n| {
        let tokens = store.tokens.clone();
        async move { tokens.revoke(t.id, at + TimeDuration::seconds(n)).await }
    });
    let answers: Vec<Revocation> = futures::future::join_all(calls)
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect();
    assert_eq!(answers.iter().filter(|answer| answer.first).count(), 1);
    let stored = store.tokens.get_owned(t.id).await.unwrap().unwrap();
    for answer in &answers {
        assert_eq!(Some(answer.revoked_at), stored.token.revoked_at);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_is_read_by_id_with_the_account_it_belongs_to() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let account = store
        .users
        .create(&NewUser {
            username: unique("alice"),
            source: UserSource::Ldap,
            issuer: None,
            subject: None,
            email: None,
            display_name: Some("Alice Example".to_owned()),
            password_hash: None,
        })
        .await
        .unwrap();
    let t = token(account.id, "ryx_read-by-id");
    store.tokens.create(&t).await.unwrap();

    let found = store.tokens.get_owned(t.id).await.unwrap().unwrap();
    assert_eq!(found.token.id, t.id);
    assert_eq!(found.token.user_id, account.id);
    assert_eq!(found.token.scopes, t.scopes);
    assert_eq!(found.token.created_at, t.created_at);
    assert_eq!(
        found.owner,
        TokenOwner {
            username: account.username,
            display_name: Some("Alice Example".to_owned()),
            source: UserSource::Ldap,
        }
    );
    let unknown = store.tokens.get_owned(ApiTokenId::generate()).await;
    assert!(unknown.unwrap().is_none());
}

fn page(limit: u32, after: Option<String>) -> PageRequest {
    PageRequest { limit, after }
}

/// The names the filter selects at `at`, in the order of the list.
async fn selected(
    store: &rustryx_db::PgStore,
    filter: &TokenFilter,
    at: OffsetDateTime,
) -> Vec<String> {
    let listed = store
        .tokens
        .list_owned(filter, at, &page(100, None))
        .await
        .unwrap();
    assert!(listed.next.is_none());
    listed
        .items
        .into_iter()
        .map(|item| item.token.name)
        .collect()
}

type FilterCase = (TokenFilter, &'static [&'static str]);

fn in_state(state: TokenState) -> TokenFilter {
    TokenFilter {
        state: Some(state),
        ..TokenFilter::default()
    }
}

/// Filters of one part over [`one_token_per_property`] and the names each of them selects.
fn single_filters(bob: UserId, soon: OffsetDateTime) -> Vec<FilterCase> {
    let all = TokenFilter::default();
    vec![
        (
            TokenFilter {
                owner: Some(bob),
                ..all.clone()
            },
            &["expiring-next", "revoked-and-expired"],
        ),
        (
            in_state(TokenState::Active),
            &["plain", "unused", "endless", "expiring-next"],
        ),
        (in_state(TokenState::Expired), &["expiring-now"]),
        (in_state(TokenState::Revoked), &["revoked-and-expired"]),
        (
            TokenFilter {
                never_used: true,
                ..all.clone()
            },
            &["unused", "revoked-and-expired"],
        ),
        (
            TokenFilter {
                expiring_before: Some(soon),
                ..all
            },
            &["expiring-now", "revoked-and-expired"],
        ),
    ]
}

/// The filter without a part, and filters of two.
fn other_filters(bob: UserId, soon: OffsetDateTime) -> Vec<FilterCase> {
    vec![
        (
            TokenFilter::default(),
            &[
                "plain",
                "unused",
                "endless",
                "expiring-now",
                "expiring-next",
                "revoked-and-expired",
            ],
        ),
        (
            TokenFilter {
                never_used: true,
                ..in_state(TokenState::Active)
            },
            &["unused"],
        ),
        (
            TokenFilter {
                owner: Some(bob),
                expiring_before: Some(soon),
                ..TokenFilter::default()
            },
            &["revoked-and-expired"],
        ),
    ]
}

/// Every token is a minute older than the one before it, so this is the order of the list.
async fn one_token_per_property(
    store: &rustryx_db::PgStore,
    alice: UserId,
    bob: UserId,
    at: OffsetDateTime,
) {
    let base = |user: UserId, name: &str| ApiToken {
        name: name.to_owned(),
        last_used_at: Some(at),
        expires_at: Some(at + TimeDuration::days(1)),
        ..token(user, name)
    };
    let tokens = [
        base(alice, "plain"),
        ApiToken {
            last_used_at: None,
            ..base(alice, "unused")
        },
        ApiToken {
            expires_at: None,
            ..base(alice, "endless")
        },
        ApiToken {
            expires_at: Some(at),
            ..base(alice, "expiring-now")
        },
        ApiToken {
            expires_at: Some(at + TimeDuration::microseconds(1)),
            ..base(bob, "expiring-next")
        },
        ApiToken {
            expires_at: Some(at - TimeDuration::days(1)),
            revoked_at: Some(at),
            last_used_at: None,
            ..base(bob, "revoked-and-expired")
        },
    ];
    for (token, age) in tokens.into_iter().zip(1..) {
        let token = ApiToken {
            created_at: at - TimeDuration::minutes(age),
            ..token
        };
        store.tokens.create(&token).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_list_filters_by_every_part_alone_and_together() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (alice, bob) = (owner(&store).await, owner(&store).await);
    let at = now();
    one_token_per_property(&store, alice, bob, at).await;

    let soon = at + TimeDuration::microseconds(1);
    let cases = [single_filters(bob, soon), other_filters(bob, soon)];
    for (filter, expected) in cases.concat() {
        assert_eq!(selected(&store, &filter, at).await, expected, "{filter:?}");
    }
}

/// The clock of a node has nanoseconds and the column has not: the query and
/// [`TokenState::of`] still agree on every side of the boundary.
#[tokio::test(flavor = "multi_thread")]
async fn the_state_in_the_query_is_the_state_that_is_shown() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let user = owner(&store).await;
    let expires_at = now() + TimeDuration::hours(1);
    let brief = ApiToken {
        expires_at: Some(expires_at),
        ..token(user, "ryx_brief")
    };
    store.tokens.create(&brief).await.unwrap();
    for offset in [-1000, -999, -1, 0, 1, 999, 1000] {
        let at = expires_at + TimeDuration::nanoseconds(offset);
        let shown = store.tokens.get_owned(brief.id).await.unwrap().unwrap();
        let shown = TokenState::of(&shown.token, at);
        for state in [TokenState::Active, TokenState::Expired, TokenState::Revoked] {
            let filter = TokenFilter {
                state: Some(state),
                ..TokenFilter::default()
            };
            let found = selected(&store, &filter, at).await.len();
            assert_eq!(found, usize::from(state == shown), "{state:?} {offset}");
        }
    }
}

/// Three of the tokens were made at one instant, so a page ends inside the tie.
#[tokio::test(flavor = "multi_thread")]
async fn the_list_pages_newest_first_without_a_gap_or_a_repeat() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (alice, bob) = (owner(&store).await, owner(&store).await);
    let at = now();
    store
        .tokens
        .create(&token(bob, "ryx_of-bob"))
        .await
        .unwrap();
    let mut expected = Vec::new();
    for (n, age) in [1, 2, 3, 3, 3, 4, 5].into_iter().enumerate() {
        let own = ApiToken {
            created_at: at - TimeDuration::minutes(age),
            ..token(alice, &format!("ryx_{n}"))
        };
        store.tokens.create(&own).await.unwrap();
        expected.push((own.created_at, own.id.as_uuid()));
    }
    expected.sort_unstable();
    expected.reverse();

    let filter = TokenFilter {
        owner: Some(alice),
        ..TokenFilter::default()
    };
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let listed = store
            .tokens
            .list_owned(&filter, at, &page(2, after))
            .await
            .unwrap();
        assert!(listed.items.len() <= 2);
        seen.extend(
            listed
                .items
                .iter()
                .map(|item| (item.token.created_at, item.token.id.as_uuid())),
        );
        after = listed.next;
        if after.is_none() {
            break;
        }
    }
    assert_eq!(seen, expected);
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_page_tokens_from_a_position_of_another_list() {
    let db = TestDb::new().await;
    let store = db.store().await;
    for _ in 0..2 {
        owner(&store).await;
    }
    let users = store.users.list(&page(1, None)).await.unwrap();
    let foreign = users.next.expect("two users");
    for bad in [foreign, "garbage".to_owned(), String::new()] {
        let refused = store
            .tokens
            .list_owned(&TokenFilter::default(), now(), &page(1, Some(bad)))
            .await;
        assert!(
            matches!(refused, Err(StoreError::Invalid(ref m)) if m == "invalid page token"),
            "{refused:?}"
        );
    }
}
