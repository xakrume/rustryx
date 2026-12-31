//! A password and its hash are in no answer, no audit record, no refusal and no log line.

use std::sync::Arc;

use http::StatusCode;
use rustryx_core::Secret;
use rustryx_core::ports::{AuditSink, UserRepo};
use rustryx_observability::{ObservabilityOptions, build_subscriber};
use rustryx_testkit::{FixedClock, MemStore};
use serde_json::{Value, json};

use super::{Answer, T0, URI, Users, one, users, users_of};
use crate::wiring::account_security::doubles::NotedAccounts;
use crate::wiring::catalog::CatalogDeps;
use crate::wiring::mutation_audit::tests::{BrokenSink, ErrorLog, install_subscriber, unavailable};

/// A password the rules accept, and one they refuse for its length. Neither is a text that
/// stands anywhere else.
const SECRET: &str = "Zebra-Quartz-91-secret";
const SHORT: &str = "Qz9-secret";
const HASH: &str = NotedAccounts::HASH;

fn no_secret(text: &str, place: &str) {
    for secret in [SECRET, SHORT, HASH] {
        assert!(!text.contains(secret), "{place} holds a secret: {text}");
    }
}

/// Nothing a client or an auditor reads has a secret, or a field that would hold one.
fn clean(text: &str, place: &str) {
    no_secret(text, place);
    assert!(!text.contains("password_hash"), "{place}: {text}");
}

fn clean_answer(answer: &Answer, place: &str) {
    clean(&answer.text, place);
    clean(&format!("{:?} {:?}", answer.etag, answer.location), place);
}

impl Users {
    fn clean_records(&self) {
        for event in self.events() {
            clean(&serde_json::to_string(&event).expect("json"), "a record");
            clean(&format!("{event:?}"), "the debug output of a record");
        }
    }
}

#[tokio::test]
async fn must_not_show_a_password_or_its_hash_in_an_answer_or_a_record() {
    let users = users().await;
    let new = json!({ "username": "bob", "password": SECRET });
    let made = users.send("POST", URI, None, Some(&new)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    clean_answer(&made, "the created account");
    let id = serde_json::from_value(made.body["id"].clone()).expect("an id");
    let stored = users.stored(id).await.expect("stored");
    assert_eq!(stored.password_hash.expect("a hash").expose(), HASH);

    let uri = format!("{}/actions/reset-password", one(id));
    let reset = users
        .send("POST", &uri, None, Some(&json!({ "password": SECRET })))
        .await;
    assert_eq!(reset.status, StatusCode::NO_CONTENT, "{}", reset.body);
    clean_answer(&reset, "the reset");

    let tag = made.tag().to_owned();
    let renamed = json!({ "display_name": "Bob" });
    let changed = users
        .send("PATCH", &one(id), Some(&tag), Some(&renamed))
        .await;
    clean_answer(&changed, "the changed account");
    clean_answer(&users.get(id).await, "the account");
    clean_answer(&users.send("GET", URI, None, None).await, "the list");
    assert_eq!(users.events().len(), 3);
    users.clean_records();
}

/// Bodies of a new account that are refused, each with a password in the refused place.
fn refused_accounts() -> [Value; 8] {
    [
        json!({ "username": "bob", "password": SHORT }),
        json!({ "username": "bob", "password": [SECRET] }),
        json!({ "username": "bob", "password": { "x": SECRET } }),
        json!({ "username": format!("{SECRET} x"), "password": SECRET }),
        json!({ "username": "ada", "password": SECRET }),
        json!({ "username": "b b", "password": SECRET }),
        json!({ "username": "bob", "pasword": SECRET }),
        json!([SECRET]),
    ]
}

#[tokio::test]
async fn must_not_repeat_a_password_in_a_refusal() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    let kc = super::user("kc", rustryx_core::identity::UserSource::Oidc);
    let kc = users.account(&kc, &[]).await;
    let tag = users.get(ada.id).await.tag().to_owned();
    let reset_of = |id| format!("{}/actions/reset-password", one(id));
    let roles = format!("{}/roles", one(ada.id));
    let created = refused_accounts().map(|body| ("POST", URI.to_owned(), None, body));
    let others = [
        ("POST", reset_of(ada.id), None, json!({ "password": SHORT })),
        (
            "POST",
            reset_of(ada.id),
            None,
            json!({ "password": 7, "old": SECRET }),
        ),
        ("POST", reset_of(kc.id), None, json!({ "password": SECRET })),
        (
            "PATCH",
            one(ada.id),
            Some(tag.as_str()),
            json!({ "password": SECRET }),
        ),
        (
            "PUT",
            roles,
            Some(tag.as_str()),
            json!({ "role_ids": [SECRET] }),
        ),
    ];
    for (method, uri, tag, body) in created.into_iter().chain(others) {
        let refused = users.send(method, &uri, tag, Some(&body)).await;
        let status = refused.status;
        assert!(status.is_client_error(), "{method} {uri}: {status}");
        clean_answer(&refused, "a refusal");
    }
    // A body that is cut off, so the parser stops inside the password.
    let cut = Some(format!("{{\"username\": \"bob\", \"password\": \"{SECRET}"));
    let broken = users.raw("admin", "POST", URI, None, "application/json", cut);
    let broken = broken.await;
    assert_eq!(broken.status, StatusCode::BAD_REQUEST);
    clean_answer(&broken, "the refusal of a broken body");
    assert_eq!(users.events().len(), 0);
}

/// What carries a password or its hash through a handler, formatted the way a log line or a
/// failed assertion would format it.
#[tokio::test]
async fn must_not_show_a_password_or_its_hash_in_debug_output() {
    let users = users().await;
    no_secret(&format!("{:?}", Secret::new(SECRET)), "a password");
    let mut new = super::user("bob", rustryx_core::identity::UserSource::Local);
    new.password_hash = Some(Secret::new(HASH));
    no_secret(&format!("{new:?}"), "a new account");
    let made = UserRepo::create_with_roles(&users.store, &new, &[]).await;
    no_secret(&format!("{made:?}"), "the outcome of a creation");
    let found = UserRepo::find_by_username(&users.store, "bob").await;
    let stored = found.expect("store").expect("stored");
    assert_eq!(
        stored.password_hash.as_ref().map(Secret::expose),
        Some(HASH)
    );
    no_secret(&format!("{stored:?}"), "a stored account");
}

/// Every log line of this thread, at every level.
fn capture_all() -> (ErrorLog, tracing::subscriber::DefaultGuard) {
    let log = ErrorLog::default();
    let options = ObservabilityOptions {
        log_filter: "trace".to_owned(),
        ..ObservabilityOptions::default()
    };
    let writer = log.clone();
    let subscriber = build_subscriber(&options, move || writer.clone(), None).expect("subscriber");
    (log, install_subscriber(subscriber))
}

/// The audit sink fails here, so every write ends in the line of an error with its sources.
#[tokio::test]
async fn must_not_write_a_password_or_its_hash_to_the_log() {
    let (log, _guard) = capture_all();
    let clock = FixedClock::new(T0);
    let store = MemStore::with_builtin_roles().with_clock(Arc::new(clock.clone()));
    let broken: Arc<dyn AuditSink> = Arc::new(BrokenSink(unavailable));
    let users = users_of(store, clock, |ports| CatalogDeps {
        audit: broken,
        ..ports
    })
    .await;
    let ada = users.local("ada", &[]).await;

    let new = json!({ "username": "bob", "password": SECRET });
    let made = users.send("POST", URI, None, Some(&new)).await;
    let unrecorded = (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable");
    assert_eq!(made.refusal(), unrecorded, "{}", made.body);
    clean_answer(&made, "the answer without a record");
    let uri = format!("{}/actions/reset-password", one(ada.id));
    let reset = users
        .send("POST", &uri, None, Some(&json!({ "password": SECRET })))
        .await;
    assert_eq!(reset.refusal(), unrecorded);
    let refused = users
        .send("POST", &uri, None, Some(&json!({ "password": SHORT })))
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);

    let lines = log.lines();
    assert!(!lines.is_empty(), "the failures were logged");
    for line in lines {
        clean(&line.to_string(), "a log line");
    }
    // The changes are stored, as the message of the 503 says.
    let stored = users.stored(ada.id).await.expect("stored");
    assert_eq!(stored.password_hash.expect("a hash").expose(), HASH);
}
