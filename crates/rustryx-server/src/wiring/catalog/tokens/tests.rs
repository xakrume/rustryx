//! The audit record of `POST /api/v1/me/tokens`.

use std::sync::Arc;

use async_trait::async_trait;
use http::StatusCode;
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_auth::tokens::hash_token;
use rustryx_core::audit::{AuditEvent, AuditKind};
use rustryx_core::error::{AuthError, StoreError};
use rustryx_core::identity::{AuthContext, AuthMethod, Credentials, Principal, User, UserSource};
use rustryx_core::ports::{AuditSink, Authenticator, TokenRepo, UserRepo};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::user;
use serde_json::{Value, json};

use crate::wiring::catalog::CatalogModule;
use crate::wiring::catalog_search_tests::module;
use crate::wiring::if_match::test_client::{Answer, PEER, send};
use crate::wiring::mutation_audit::tests::{BrokenSink, capture_errors, unavailable};

mod refusals;

/// Every credential signs in as one account with an interactive session.
struct Session(Principal);

#[async_trait]
impl Authenticator for Session {
    async fn authenticate(
        &self,
        _: &Credentials,
        _: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        Ok(Some(self.0.clone()))
    }
}

async fn create(store: &MemStore, audit: Arc<dyn AuditSink>) -> (User, Answer) {
    let account = UserRepo::create(store, &user("alice", UserSource::Local))
        .await
        .expect("account");
    let answer = create_as(&account, store, audit).await;
    (account, answer)
}

async fn create_as(account: &User, store: &MemStore, audit: Arc<dyn AuditSink>) -> Answer {
    let body = json!({ "name": "ci", "scopes": ["repo:raw-files:read"], "expires_in_days": 30 });
    create_with(account, store, audit, &body).await
}

async fn create_with(
    account: &User,
    store: &MemStore,
    audit: Arc<dyn AuditSink>,
    body: &Value,
) -> Answer {
    create_through(module(store, audit), account, body).await
}

async fn create_through(module: CatalogModule, account: &User, body: &Value) -> Answer {
    let mut principal = Principal::new("alice", UserSource::Local, AuthMethod::InternalJwt);
    principal.user_id = Some(account.id);
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Session(principal)));
    let app = RouterBuilder::new(state).module(Arc::new(module)).build();
    send(&app, "POST", "/api/v1/me/tokens", None, Some(body)).await
}

/// `count` scopes of which the last is the wildcard, the one a cut list would hide.
fn scopes_ending_in_a_wildcard(count: usize) -> Vec<String> {
    (1..count)
        .map(|n| format!("repo:raw-{n}:read"))
        .chain(["*".to_owned()])
        .collect()
}

#[tokio::test]
async fn creating_a_token_is_recorded_with_its_caller_and_request() {
    let store = MemStore::with_builtin_roles();
    let (account, created) = create(&store, Arc::new(store.audit_sink())).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let events = store.audit_sink().events();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.kind, AuditKind::TokenChange);
    assert_eq!(event.action, "token.create");
    assert_eq!(event.outcome, "success");
    assert_eq!(event.actor_name, "alice");
    assert_eq!(event.actor_id, Some(account.id));
    assert_eq!(event.target.as_deref(), created.body["id"].as_str());
    assert_eq!(event.client_ip.as_deref(), Some(PEER));
    assert!(event.request_id.is_some());
    assert_eq!(event.request_id, created.request_id);
    assert_eq!(event.detail["name"], "ci");
    assert_eq!(event.detail["scopes"], json!(["repo:raw-files:read"]));
    assert_eq!(event.detail["expires_at"], created.body["expires_at"]);
}

/// The record names every right of the token: a list cut short could hide the wildcard.
#[tokio::test]
async fn the_record_lists_every_scope_up_to_the_limit_of_the_contract() {
    let store = MemStore::with_builtin_roles();
    let account = UserRepo::create(&store, &user("alice", UserSource::Local))
        .await
        .expect("account");
    let scopes = scopes_ending_in_a_wildcard(64);
    let body = json!({ "name": "ci", "scopes": scopes });
    let created = create_with(&account, &store, Arc::new(store.audit_sink()), &body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let events = store.audit_sink().events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].detail["scopes"], json!(scopes));
}

/// `maxItems: 64` of `ApiTokenCreate`. Nothing is stored and nothing is recorded.
#[tokio::test]
async fn must_not_create_a_token_with_more_scopes_than_the_contract_allows() {
    let store = MemStore::with_builtin_roles();
    let account = UserRepo::create(&store, &user("alice", UserSource::Local))
        .await
        .expect("account");
    let body = json!({ "name": "ci", "scopes": scopes_ending_in_a_wildcard(65) });
    let refused = create_with(&account, &store, Arc::new(store.audit_sink()), &body).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.body["error"]["code"], "invalid_input");
    assert!(refused.body.to_string().contains("64"), "{}", refused.body);

    let stored = TokenRepo::list_for_user(&store, account.id)
        .await
        .expect("tokens");
    assert!(stored.is_empty(), "{stored:?}");
    assert!(store.audit_sink().events().is_empty());
}

/// The grammar of the contract, the one `rustryx_rbac` reads a scope with. A scope it would
/// ignore, or a repository name that cannot exist, is refused before anything is stored.
#[tokio::test]
async fn must_not_create_a_token_with_a_malformed_or_oversized_scope() {
    let store = MemStore::with_builtin_roles();
    let account = UserRepo::create(&store, &user("alice", UserSource::Local))
        .await
        .expect("account");
    let long_name = format!("repo:{}:read", "a".repeat(129));
    let huge = format!("repo:{}", "a".repeat(100_000));
    for scope in [
        "",
        "repo:",
        "repo:raw-files",
        "repo::read",
        "repo:raw-files:admin",
        "repo:raw-files:read:more",
        "repo:raw files:read",
        "repo:raw/files:read",
        "project:core:read",
        "Repo:raw-files:read",
        " *",
        long_name.as_str(),
        huge.as_str(),
    ] {
        let body = json!({ "name": "ci", "scopes": ["repo:raw-files:read", scope] });
        let refused = create_with(&account, &store, Arc::new(store.audit_sink()), &body).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{scope:.40}");
        assert_eq!(refused.body["error"]["code"], "invalid_input");
        // The answer does not echo the scope back.
        assert!(refused.body.to_string().len() < 1024, "{scope:.40}");
    }
    let stored = TokenRepo::list_for_user(&store, account.id)
        .await
        .expect("tokens");
    assert!(stored.is_empty(), "{stored:?}");
    assert!(store.audit_sink().events().is_empty());
}

#[tokio::test]
async fn every_form_of_the_scope_grammar_is_accepted() {
    let store = MemStore::with_builtin_roles();
    let account = UserRepo::create(&store, &user("alice", UserSource::Local))
        .await
        .expect("account");
    let longest = format!("repo:{}:delete", "a".repeat(128));
    let scopes = json!([
        "*",
        "repo:*:*",
        "repo:*:browse",
        "repo:raw-files:write",
        "repo:a.b_c-d:*",
        longest
    ]);
    let body = json!({ "name": "ci", "scopes": scopes });
    let created = create_with(&account, &store, Arc::new(store.audit_sink()), &body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["scopes"], scopes);
}

/// The sink here does not scrub: the handler itself must leave the secret out.
#[tokio::test]
async fn must_not_record_the_token_or_its_hash() {
    let store = MemStore::with_builtin_roles();
    let (_, created) = create(&store, Arc::new(store.audit_sink())).await;
    let secret = created.body["secret"].as_str().expect("secret");
    let prefix = created.body["display_prefix"].as_str().expect("prefix");

    let events = store.audit_sink().events();
    assert_eq!(events.len(), 1);
    let text = serde_json::to_string(&events[0]).expect("json");
    for hidden in [secret, prefix, &hash_token(secret)] {
        assert!(!text.contains(hidden), "{text}");
    }
}

/// The 503 of a create whose record was not written, without any trace of the secret.
fn assert_refused(answer: &Answer, message: &str) {
    assert_eq!(
        answer.refusal(),
        (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable")
    );
    let said = answer.body["error"]["message"].as_str().expect("message");
    assert!(said.starts_with(message), "{said}");
    assert_eq!(answer.body["secret"], Value::Null);
    assert!(!answer.body.to_string().contains("ryx_"));
}

#[tokio::test]
async fn must_not_leave_a_usable_token_when_its_record_cannot_be_written() {
    let store = MemStore::with_builtin_roles();
    let (account, answer) = create(&store, Arc::new(BrokenSink(unavailable))).await;
    assert_refused(&answer, "The token was not created");
    let stored = TokenRepo::list_for_user(&store, account.id)
        .await
        .expect("tokens");
    assert!(
        stored.iter().all(|token| token.revoked_at.is_some()),
        "{stored:?}"
    );
}

/// Token names are not unique, so the repeat that `Retry-After` invites makes a new token.
#[tokio::test]
async fn a_repeat_after_an_unrecorded_create_makes_one_usable_token() {
    let store = MemStore::with_builtin_roles();
    let (account, _) = create(&store, Arc::new(BrokenSink(unavailable))).await;
    let again = create_as(&account, &store, Arc::new(store.audit_sink())).await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.body);

    let stored = TokenRepo::list_for_user(&store, account.id)
        .await
        .expect("tokens");
    assert_eq!(stored.len(), 2);
    let usable: Vec<_> = stored
        .iter()
        .filter(|token| token.revoked_at.is_none())
        .map(|token| token.id.to_string())
        .collect();
    assert_eq!(usable, [again.body["id"].as_str().expect("id")]);
    let events = store.audit_sink().events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].target.as_deref(), again.body["id"].as_str());
}

/// The database goes away with the write of the record, so the token cannot be revoked either.
struct Outage(MemStore);

#[async_trait]
impl AuditSink for Outage {
    async fn record(&self, _event: AuditEvent) -> Result<(), StoreError> {
        self.0.set_unavailable(true);
        Err(unavailable())
    }
}

#[tokio::test]
async fn a_token_that_cannot_be_revoked_is_reported_as_stored() {
    let (logs, _guard) = capture_errors();
    let store = MemStore::with_builtin_roles();
    let (account, answer) = create(&store, Arc::new(Outage(store.clone()))).await;
    assert_refused(&answer, "The change was stored");

    store.set_unavailable(false);
    let stored = TokenRepo::list_for_user(&store, account.id)
        .await
        .expect("tokens");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].revoked_at, None);

    // One line for the record, one for the revocation, which names the token to look for.
    let lines = logs.lines();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["token_id"], stored[0].id.to_string());
    assert!(lines[1]["error"].to_string().contains("pool-detail"));
    for line in &lines {
        assert_eq!(line["request_id"].as_str(), answer.request_id.as_deref());
    }
}
