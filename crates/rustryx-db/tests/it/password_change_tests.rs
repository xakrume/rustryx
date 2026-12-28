//! The password change: one statement stores the hash and moves the cut of the sessions.

use std::time::Duration;

use rustryx_core::identity::{NewUser, User, UserSource};
use rustryx_core::ids::UserId;
use rustryx_core::ports::UserRepo;
use rustryx_core::{Secret, StoreError};
use rustryx_db::PgStore;

use crate::fixtures::now;
use crate::support::{TestDb, listen_rbac, next_payload};

const OLD: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";

fn account(username: &str, source: UserSource) -> NewUser {
    NewUser {
        username: username.to_owned(),
        source,
        issuer: None,
        subject: None,
        email: None,
        display_name: None,
        password_hash: (source == UserSource::Local).then(|| Secret::new(OLD)),
    }
}

async fn stored(store: &PgStore, id: UserId) -> User {
    store.users.get(id).await.unwrap().unwrap()
}

fn hash(user: &User) -> Option<&str> {
    user.password_hash.as_ref().map(Secret::expose)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_change_stores_the_hash_and_the_cut_and_notifies_once() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let user = account("alice", UserSource::Local);
    let id = store.users.create(&user).await.unwrap().id;
    let new = format!("{OLD}x");
    let cut = now();
    let mut listener = listen_rbac(&db).await;

    let changed = store.users.change_password_if(id, OLD, &new, cut);
    assert!(changed.await.unwrap());

    let after = stored(&store, id).await;
    assert_eq!(hash(&after), Some(new.as_str()));
    assert_eq!(after.tokens_valid_after, Some(cut), "to the microsecond");
    assert_eq!(
        next_payload(&mut listener, Duration::from_secs(5)).await,
        Some(format!("user:{id}"))
    );
    assert_eq!(
        next_payload(&mut listener, Duration::from_millis(500)).await,
        None
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_comparison_writes_nothing_and_notifies_nobody() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let user = account("bob", UserSource::Local);
    let id = store.users.create(&user).await.unwrap().id;
    let external = account("ldap-bob", UserSource::Ldap);
    let external = store.users.create(&external).await.unwrap().id;
    let new = format!("{OLD}x");
    let mut listener = listen_rbac(&db).await;

    let stale = format!("{OLD}stale");
    let changed = store.users.change_password_if(id, &stale, &new, now());
    assert!(!changed.await.unwrap());
    let changed = store.users.change_password_if(external, OLD, &new, now());
    assert!(!changed.await.unwrap(), "an external account has no hash");

    let after = stored(&store, id).await;
    assert_eq!(hash(&after), Some(OLD));
    assert_eq!(after.tokens_valid_after, None);
    let after = stored(&store, external).await;
    assert_eq!((hash(&after), after.tokens_valid_after), (None, None));
    assert_eq!(
        next_payload(&mut listener, Duration::from_millis(500)).await,
        None
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cut_never_moves_back() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let user = account("carol", UserSource::Local);
    let id = store.users.create(&user).await.unwrap().id;
    let earlier = now();
    let later = earlier + time::Duration::seconds(30);
    store.users.set_tokens_valid_after(id, later).await.unwrap();

    let new = format!("{OLD}x");
    let changed = store.users.change_password_if(id, OLD, &new, earlier);
    assert!(changed.await.unwrap());

    let after = stored(&store, id).await;
    assert_eq!(hash(&after), Some(new.as_str()));
    assert_eq!(after.tokens_valid_after, Some(later));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_out_does_not_move_the_cut_back_either() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let user = account("frank", UserSource::Local);
    let id = store.users.create(&user).await.unwrap().id;
    let earlier = now();
    let later = earlier + time::Duration::microseconds(1);
    for (at, expected) in [(earlier, earlier), (later, later), (earlier, later)] {
        store.users.set_tokens_valid_after(id, at).await.unwrap();
        let after = stored(&store, id).await;
        assert_eq!(after.tokens_valid_after, Some(expected));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_account_and_a_text_that_is_no_hash_are_refused() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let user = account("dave", UserSource::Local);
    let id = store.users.create(&user).await.unwrap().id;

    let unknown = UserId::generate();
    let changed = store.users.change_password_if(unknown, OLD, OLD, now());
    let error = changed.await.unwrap_err();
    assert!(matches!(error, StoreError::NotFound(_)), "{error:?}");

    let changed = store.users.change_password_if(id, OLD, "plain", now());
    let error = changed.await.unwrap_err();
    assert!(matches!(error, StoreError::Conflict(_)), "{error:?}");
    let after = stored(&store, id).await;
    assert_eq!((hash(&after), after.tokens_valid_after), (Some(OLD), None));
}

#[tokio::test(flavor = "multi_thread")]
async fn exactly_one_of_many_concurrent_changes_wins() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let user = account("erin", UserSource::Local);
    let id = store.users.create(&user).await.unwrap().id;
    let at = now();
    let mut tasks = tokio::task::JoinSet::new();
    for n in 0..8 {
        let users = store.users.clone();
        let new = format!("{OLD}{n}");
        tasks.spawn(async move { users.change_password_if(id, OLD, &new, at).await.unwrap() });
    }
    let results = tasks.join_all().await;
    assert_eq!(results.iter().filter(|changed| **changed).count(), 1);
}
