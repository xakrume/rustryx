//! `POST .../actions/revoke` on an own token and, for an administrator, on any token. That the
//! token is refused afterwards is proved with the real chain in `wiring/chain_tests.rs`.

use async_trait::async_trait;
use rustryx_core::audit::AuditKind;
use rustryx_core::error::StoreError;
use rustryx_core::ports::{OwnedToken, Page, PageRequest, Revocation, TokenFilter};

use super::*;
use crate::wiring::mutation_audit::tests::{BrokenSink, unavailable};

fn own(id: ApiTokenId) -> String {
    format!("{URI}/{id}/actions/revoke")
}

fn any(id: ApiTokenId) -> String {
    format!("{ALL}/{id}/actions/revoke")
}

async fn post(node: &Node, uri: &str, who: &str) -> (StatusCode, Value) {
    node.call(Method::POST, uri, Some(who), None).await
}

async fn revoked_at(node: &Node, token: &ApiToken) -> Option<OffsetDateTime> {
    TokenRepo::find_by_hash(&node.store, &token.token_hash)
        .await
        .expect("read")
        .expect("the token is stored")
        .revoked_at
}

/// The refusal without the one part that differs from request to request.
fn refusal(mut body: Value) -> Value {
    let error = body["error"].as_object_mut().expect("an error envelope");
    assert!(error.remove("request_id").is_some());
    body
}

#[tokio::test]
async fn an_own_token_is_answered_as_revoked_and_recorded_without_its_secret_parts() {
    let (node, _) = recorded().await;
    let ci = token(node.alice.id, "ci");
    store(&node, &ci).await;

    let (status, body) = post(&node, &own(ci.id), "alice").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after = ApiToken {
        revoked_at: Some(NOW),
        ..ci.clone()
    };
    assert_eq!(body, item(&node, &after, "revoked"));
    assert_eq!(revoked_at(&node, &ci).await, Some(NOW));

    let events = node.store.audit_sink().events();
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.kind, AuditKind::TokenChange);
    assert_eq!(event.action, "token.revoke");
    assert_eq!(event.at, NOW);
    assert_eq!(event.actor_name, "alice");
    assert_eq!(event.actor_id, Some(node.alice.id));
    assert_eq!(event.target, Some(ci.id.to_string()));
    assert_eq!(event.detail, json!({ "name": "ci" }));
    let text = serde_json::to_string(event).expect("json");
    for hidden in [&ci.token_hash, &ci.display_prefix] {
        assert!(!text.contains(hidden.as_str()), "{text}");
    }
}

#[tokio::test]
async fn must_not_tell_the_token_of_another_user_from_an_unknown_id() {
    let (node, _) = recorded().await;
    let bob = account(&node, "bob").await;
    let foreign = token(bob.id, "foreign");
    store(&node, &foreign).await;

    let (status, unknown) = post(&node, &own(ApiTokenId::generate()), "alice").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{unknown}");
    assert_eq!(unknown["error"]["code"], "api_token_not_found");
    let unknown = refusal(unknown);
    // `ghost` is a session whose account is gone: it owns nothing.
    for who in ["alice", "ghost"] {
        let (status, body) = post(&node, &own(foreign.id), who).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{who}: {body}");
        assert_eq!(refusal(body), unknown, "{who}");
    }
    assert_eq!(revoked_at(&node, &foreign).await, None);
    assert!(node.store.audit_sink().events().is_empty());
}

/// Also a foreign token that is revoked already: 200 would say that it exists.
#[tokio::test]
async fn must_not_confirm_that_a_foreign_token_was_revoked() {
    let (node, _) = recorded().await;
    let bob = account(&node, "bob").await;
    let foreign = ApiToken {
        revoked_at: Some(NOW - Duration::MINUTE),
        ..token(bob.id, "foreign")
    };
    store(&node, &foreign).await;
    let (status, body) = post(&node, &own(foreign.id), "alice").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "api_token_not_found");
}

#[tokio::test]
async fn a_repeat_answers_the_first_time_and_writes_no_second_record() {
    for (path, who) in [(own as fn(_) -> _, "alice"), (any, "admin")] {
        let (node, clock) = recorded().await;
        let ci = token(node.alice.id, "ci");
        store(&node, &ci).await;
        let (_, first) = post(&node, &path(ci.id), who).await;
        assert_eq!(first["revoked_at"], stamp(NOW), "{who}: {first}");
        clock.advance(std::time::Duration::from_secs(90));
        let (status, second) = post(&node, &path(ci.id), who).await;
        assert_eq!(status, StatusCode::OK, "{who}: {second}");
        assert_eq!(second, first, "{who}");
        assert_eq!(node.store.audit_sink().events().len(), 1, "{who}");
    }
}

#[tokio::test]
async fn a_revocation_without_its_record_is_an_error_and_still_holds() {
    for (path, who) in [(own as fn(_) -> _, "alice"), (any, "admin")] {
        let (node, _) = timed(|_| Arc::new(BrokenSink(unavailable))).await;
        let ci = token(node.alice.id, "ci");
        store(&node, &ci).await;
        let (status, body) = post(&node, &path(ci.id), who).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{who}: {body}");
        assert_eq!(body["error"]["code"], "store_unavailable");
        let said = body["error"]["message"].as_str().expect("message");
        assert!(said.starts_with("The change was stored"), "{said}");
        assert_eq!(revoked_at(&node, &ci).await, Some(NOW), "{who}");
    }
}

#[tokio::test]
async fn a_store_that_is_down_is_a_503_and_revokes_nothing() {
    let (node, _) = recorded().await;
    let ci = token(node.alice.id, "ci");
    store(&node, &ci).await;
    node.store.set_unavailable(true);
    for (uri, who) in [(own(ci.id), "alice"), (any(ci.id), "admin")] {
        let (status, body) = post(&node, &uri, who).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{who}: {body}");
        assert_eq!(body["error"]["code"], "store_unavailable");
    }
    node.store.set_unavailable(false);
    assert_eq!(revoked_at(&node, &ci).await, None);
    assert!(node.store.audit_sink().events().is_empty());
}

#[tokio::test]
async fn an_administrator_revokes_the_token_of_another_user_and_is_named_in_the_record() {
    let (node, _) = recorded().await;
    let ci = token(node.alice.id, "ci");
    store(&node, &ci).await;
    let (status, body) = post(&node, &any(ci.id), "admin").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "revoked");
    assert_eq!(body["owner"]["username"], "alice");

    let events = node.store.audit_sink().events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].action, "token.revoke");
    assert_eq!(events[0].actor_name, "fixture-user");
    assert_ne!(events[0].actor_id, Some(node.alice.id));
    assert_eq!(events[0].target, Some(ci.id.to_string()));

    let (status, body) = post(&node, &any(ApiTokenId::generate()), "admin").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "api_token_not_found");
}

/// `alice` owns the token and has a session, and still only an administrator may use the second
/// route. An administrator without an interactive credential may not use the first.
#[tokio::test]
async fn must_not_revoke_for_a_caller_the_route_is_closed_to() {
    let (node, _) = recorded().await;
    let ci = token(node.alice.id, "ci");
    store(&node, &ci).await;
    for (uri, who, expected) in [
        (own(ci.id), None, 401),
        (own(ci.id), Some("reader"), 403),
        (own(ci.id), Some("admin"), 403),
        (any(ci.id), None, 401),
        (any(ci.id), Some("reader"), 403),
        (any(ci.id), Some("alice"), 403),
    ] {
        let (status, body) = node.call(Method::POST, &uri, who, None).await;
        assert_eq!(status.as_u16(), expected, "{who:?} {uri}: {body}");
    }
    assert_eq!(revoked_at(&node, &ci).await, None);
    assert!(node.store.audit_sink().events().is_empty());
}

/// Another request revokes the token between the read and the write of this one.
struct Overtaken(MemStore);

/// When that other request came.
const EARLIER: OffsetDateTime = datetime!(2026-12-01 10:20:29.654321 UTC);

#[async_trait]
impl TokenRepo for Overtaken {
    async fn create(&self, token: &ApiToken) -> Result<(), StoreError> {
        TokenRepo::create(&self.0, token).await
    }

    async fn find_by_hash(&self, token_hash: &str) -> Result<Option<ApiToken>, StoreError> {
        TokenRepo::find_by_hash(&self.0, token_hash).await
    }

    async fn list_for_user(&self, user_id: UserId) -> Result<Vec<ApiToken>, StoreError> {
        self.0.list_for_user(user_id).await
    }

    async fn get_owned(&self, id: ApiTokenId) -> Result<Option<OwnedToken>, StoreError> {
        self.0.get_owned(id).await
    }

    async fn list_owned(
        &self,
        filter: &TokenFilter,
        now: OffsetDateTime,
        page: &PageRequest,
    ) -> Result<Page<OwnedToken>, StoreError> {
        self.0.list_owned(filter, now, page).await
    }

    async fn revoke(&self, id: ApiTokenId, at: OffsetDateTime) -> Result<Revocation, StoreError> {
        TokenRepo::revoke(&self.0, id, EARLIER).await?;
        TokenRepo::revoke(&self.0, id, at).await
    }

    async fn touch_last_used(&self, id: ApiTokenId, at: OffsetDateTime) -> Result<(), StoreError> {
        TokenRepo::touch_last_used(&self.0, id, at).await
    }
}

#[tokio::test]
async fn a_request_that_was_overtaken_answers_the_stored_time_and_records_nothing() {
    let store_of_the_test = MemStore::with_builtin_roles();
    let audit = Arc::new(store_of_the_test.audit_sink());
    let node = node_of(store_of_the_test, audit, |store, audit| {
        CatalogModule::new(CatalogDeps {
            tokens: Arc::new(Overtaken(store.clone())),
            ..deps(store, audit)
        })
    })
    .await;
    let ci = token(node.alice.id, "ci");
    store(&node, &ci).await;
    let (status, body) = post(&node, &own(ci.id), "alice").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revoked_at"], stamp(EARLIER));
    assert!(node.store.audit_sink().events().is_empty());
}
