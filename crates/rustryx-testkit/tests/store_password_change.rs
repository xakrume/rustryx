//! `MemStore`: the password change, which stores the hash and ends the sessions in one step.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration tests: a panic is the failure signal"
)]

use futures::{FutureExt, StreamExt};
use rustryx_core::identity::{User, UserSource};
use rustryx_core::ids::UserId;
use rustryx_core::ports::{InvalidationBus, InvalidationEvent, UserRepo};
use rustryx_core::{Secret, StoreError};
use rustryx_testkit::fixtures::user;
use rustryx_testkit::{MemInvalidationBus, MemStore};
use time::OffsetDateTime;
use time::macros::datetime;

const OLD: &str = "$argon2id$old";
const NEW: &str = "$argon2id$new";
const CUT: OffsetDateTime = datetime!(2026-01-01 10:00:00.400000 UTC);

async fn account(store: &MemStore) -> UserId {
    let mut new = user("alice", UserSource::Local);
    new.password_hash = Some(Secret::new(OLD));
    UserRepo::create(store, &new).await.unwrap().id
}

async fn stored(store: &MemStore, id: UserId) -> User {
    UserRepo::get(store, id).await.unwrap().unwrap()
}

fn hash(user: &User) -> Option<&str> {
    user.password_hash.as_ref().map(Secret::expose)
}

#[tokio::test]
async fn a_password_change_stores_the_hash_and_the_cut_and_tells_the_other_nodes() {
    let bus = MemInvalidationBus::new();
    let mut events = bus.subscribe();
    let store = MemStore::new().with_invalidation_bus(bus);
    let id = account(&store).await;

    assert!(store.change_password_if(id, OLD, NEW, CUT).await.unwrap());

    let after = stored(&store, id).await;
    assert_eq!(hash(&after), Some(NEW));
    assert_eq!(after.tokens_valid_after, Some(CUT));
    assert_eq!(
        events.next().now_or_never().flatten(),
        Some(InvalidationEvent::User(id.as_uuid()))
    );
}

#[tokio::test]
async fn a_lost_comparison_writes_nothing_and_tells_nobody() {
    let bus = MemInvalidationBus::new();
    let mut events = bus.subscribe();
    let store = MemStore::new().with_invalidation_bus(bus);
    let id = account(&store).await;

    let changed = store.change_password_if(id, "$argon2id$else", NEW, CUT);
    assert!(!changed.await.unwrap());

    let after = stored(&store, id).await;
    assert_eq!(hash(&after), Some(OLD));
    assert_eq!(after.tokens_valid_after, None);
    assert!(events.next().now_or_never().is_none());
}

#[tokio::test]
async fn the_cut_never_moves_back() {
    let store = MemStore::new();
    let id = account(&store).await;
    let later = CUT + time::Duration::seconds(30);
    store.set_tokens_valid_after(id, later).await.unwrap();

    assert!(store.change_password_if(id, OLD, NEW, CUT).await.unwrap());

    let after = stored(&store, id).await;
    assert_eq!(hash(&after), Some(NEW));
    assert_eq!(after.tokens_valid_after, Some(later));
}

#[tokio::test]
async fn a_sign_out_does_not_move_the_cut_back_either() {
    let store = MemStore::new();
    let id = account(&store).await;
    let later = CUT + time::Duration::microseconds(1);
    for (at, expected) in [(CUT, CUT), (later, later), (CUT, later)] {
        store.set_tokens_valid_after(id, at).await.unwrap();
        let after = stored(&store, id).await;
        assert_eq!(after.tokens_valid_after, Some(expected));
    }
}

#[tokio::test]
async fn an_account_without_a_hash_never_matches_and_an_unknown_one_is_not_found() {
    let store = MemStore::new();
    let external = UserRepo::create(&store, &user("ldap", UserSource::Ldap))
        .await
        .unwrap();
    let changed = store.change_password_if(external.id, OLD, NEW, CUT);
    assert!(!changed.await.unwrap());

    let unknown = store.change_password_if(UserId::generate(), OLD, NEW, CUT);
    let error = unknown.await.unwrap_err();
    assert!(matches!(error, StoreError::NotFound(_)), "{error:?}");
}
