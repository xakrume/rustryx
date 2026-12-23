//! The audit record of `POST /api/v1/me/tokens`.

use std::sync::Arc;

use async_trait::async_trait;
use http::StatusCode;
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_auth::tokens::hash_token;
use rustryx_core::audit::AuditKind;
use rustryx_core::error::AuthError;
use rustryx_core::identity::{AuthContext, AuthMethod, Credentials, Principal, User, UserSource};
use rustryx_core::ports::{AuditSink, Authenticator, TokenRepo, UserRepo};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::user;
use serde_json::{Value, json};

use crate::wiring::catalog_search_tests::module;
use crate::wiring::if_match::test_client::{Answer, PEER, send};
use crate::wiring::mutation_audit::tests::{BrokenSink, unavailable};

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
    let mut principal = Principal::new("alice", UserSource::Local, AuthMethod::InternalJwt);
    principal.user_id = Some(account.id);
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Session(principal)));
    let app = RouterBuilder::new(state)
        .module(Arc::new(module(store, audit)))
        .build();
    let body = json!({ "name": "ci", "scopes": ["repo:raw-files:read"], "expires_in_days": 30 });
    let answer = send(&app, "POST", "/api/v1/me/tokens", None, Some(&body)).await;
    (account, answer)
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

#[tokio::test]
async fn must_not_show_a_token_whose_record_cannot_be_written() {
    let store = MemStore::with_builtin_roles();
    let (account, answer) = create(&store, Arc::new(BrokenSink(unavailable))).await;
    assert_eq!(
        answer.refusal(),
        (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable")
    );
    assert_eq!(answer.body["secret"], Value::Null);
    assert!(!answer.body.to_string().contains("ryx_"));
    // The ports have no shared transaction: the row stays, but nobody has ever seen its secret.
    let stored = TokenRepo::list_for_user(&store, account.id).await;
    assert_eq!(stored.expect("tokens").len(), 1);
}
