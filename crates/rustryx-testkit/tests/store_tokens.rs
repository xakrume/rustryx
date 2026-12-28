//! `MemStore`: personal tokens read with their owner, listed page by page and revoked. The same
//! behaviour is checked against `PostgreSQL` in `crates/rustryx-db/tests/it/token_tests.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration tests: a panic is the failure signal"
)]

use rustryx_core::StoreError;
use rustryx_core::identity::{ApiToken, User, UserSource};
use rustryx_core::ids::{ApiTokenId, UserId};
use rustryx_core::ports::{
    PageRequest, Revocation, TokenFilter, TokenOwner, TokenRepo, TokenState, UserRepo,
};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::user;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

const NOW: OffsetDateTime = datetime!(2026-12-01 10:20:30.123456 UTC);

async fn account(store: &MemStore, name: &str) -> User {
    UserRepo::create(store, &user(name, UserSource::Local))
        .await
        .unwrap()
}

fn token(owner: UserId, name: &str) -> ApiToken {
    ApiToken {
        id: ApiTokenId::generate(),
        user_id: owner,
        name: name.to_owned(),
        token_hash: format!("hash-{name}"),
        display_prefix: "ryx_ab".to_owned(),
        scopes: Vec::new(),
        expires_at: Some(NOW + Duration::DAY),
        revoked_at: None,
        last_used_at: Some(NOW),
        created_at: NOW - Duration::HOUR,
    }
}

fn page(limit: u32, after: Option<String>) -> PageRequest {
    PageRequest { limit, after }
}

async fn selected(store: &MemStore, filter: &TokenFilter) -> Vec<String> {
    let listed = store
        .list_owned(filter, NOW, &page(100, None))
        .await
        .unwrap();
    assert!(listed.next.is_none());
    listed
        .items
        .into_iter()
        .map(|item| item.token.name)
        .collect()
}

#[tokio::test]
async fn a_token_is_read_by_id_with_the_account_it_belongs_to() {
    let store = MemStore::new();
    let alice = account(&store, "alice").await;
    let ci = token(alice.id, "ci");
    TokenRepo::create(&store, &ci).await.unwrap();
    let found = store.get_owned(ci.id).await.unwrap().unwrap();
    assert_eq!(found.token.id, ci.id);
    assert_eq!(
        found.owner,
        TokenOwner {
            username: "alice".to_owned(),
            display_name: alice.display_name,
            source: UserSource::Local,
        }
    );
    let unknown = store.get_owned(ApiTokenId::generate()).await.unwrap();
    assert!(unknown.is_none());
}

#[tokio::test]
async fn only_the_first_revocation_says_so_and_both_name_its_time() {
    let store = MemStore::new();
    let alice = account(&store, "alice").await;
    let ci = token(alice.id, "ci");
    TokenRepo::create(&store, &ci).await.unwrap();
    for (at, first) in [(NOW, true), (NOW + Duration::HOUR, false)] {
        let revocation = TokenRepo::revoke(&store, ci.id, at).await.unwrap();
        assert_eq!(
            revocation,
            Revocation {
                revoked_at: NOW,
                first
            }
        );
    }
}

/// Filters over the tokens of the next test and the names each of them selects.
fn filters(bob: UserId) -> Vec<(TokenFilter, &'static [&'static str])> {
    let all = TokenFilter::default();
    vec![
        (all.clone(), &["plain", "unused", "expired", "revoked"]),
        (
            TokenFilter {
                owner: Some(bob),
                ..all.clone()
            },
            &["expired", "revoked"],
        ),
        (
            TokenFilter {
                state: Some(TokenState::Expired),
                ..all.clone()
            },
            &["expired"],
        ),
        (
            TokenFilter {
                never_used: true,
                ..all.clone()
            },
            &["unused", "revoked"],
        ),
        (
            TokenFilter {
                expiring_before: Some(NOW + Duration::MICROSECOND),
                ..all.clone()
            },
            &["expired"],
        ),
        (
            TokenFilter {
                owner: Some(bob),
                never_used: true,
                ..all
            },
            &["revoked"],
        ),
    ]
}

#[tokio::test]
async fn the_list_filters_by_every_part_alone_and_together() {
    let store = MemStore::new();
    let alice = account(&store, "alice").await.id;
    let bob = account(&store, "bob").await.id;
    let tokens = [
        token(alice, "plain"),
        ApiToken {
            last_used_at: None,
            ..token(alice, "unused")
        },
        ApiToken {
            expires_at: Some(NOW),
            ..token(bob, "expired")
        },
        ApiToken {
            revoked_at: Some(NOW),
            last_used_at: None,
            ..token(bob, "revoked")
        },
    ];
    for (token, age) in tokens.into_iter().zip(1..) {
        let token = ApiToken {
            created_at: NOW - Duration::MINUTE * age,
            ..token
        };
        TokenRepo::create(&store, &token).await.unwrap();
    }
    for (filter, expected) in filters(bob) {
        assert_eq!(selected(&store, &filter).await, expected, "{filter:?}");
    }
}

/// Three of the tokens were made at one instant, and one long before 1970.
#[tokio::test]
async fn the_list_pages_newest_first_without_a_gap_or_a_repeat() {
    let store = MemStore::new();
    let alice = account(&store, "alice").await.id;
    let mut expected = Vec::new();
    for (n, age) in [1, 2, 3, 3, 3, 4, 100 * 366].into_iter().enumerate() {
        let own = ApiToken {
            created_at: NOW - Duration::DAY * age,
            ..token(alice, &format!("t{n}"))
        };
        TokenRepo::create(&store, &own).await.unwrap();
        expected.push((own.created_at, own.id));
    }
    expected.sort_unstable();
    expected.reverse();

    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let listed = store
            .list_owned(&TokenFilter::default(), NOW, &page(2, after))
            .await
            .unwrap();
        seen.extend(
            listed
                .items
                .iter()
                .map(|item| (item.token.created_at, item.token.id)),
        );
        after = listed.next;
        if after.is_none() {
            break;
        }
    }
    assert_eq!(seen, expected);

    let refused = store
        .list_owned(&TokenFilter::default(), NOW, &page(2, Some("x".to_owned())))
        .await;
    assert!(
        matches!(refused, Err(StoreError::Invalid(_))),
        "{refused:?}"
    );
}
