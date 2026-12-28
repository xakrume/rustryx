//! What a refused `POST /api/v1/me/tokens` answers and what it leaves behind.
//!
//! No assertion here prints a body: that of an unexpected 201 holds the secret.

use rustryx_core::identity::ApiToken;
use rustryx_core::ids::{ApiTokenId, UserId};
use rustryx_core::ports::{OwnedToken, Page, PageRequest, Revocation, TokenFilter};
use rustryx_testkit::fixtures;
use time::OffsetDateTime;

use super::*;
use crate::wiring::catalog::CatalogDeps;
use crate::wiring::catalog_search_tests::deps;

/// The tokens of a store that does not take a new one.
struct RefusingTokens {
    store: MemStore,
    failure: fn() -> StoreError,
}

#[async_trait]
impl TokenRepo for RefusingTokens {
    async fn create(&self, _: &ApiToken) -> Result<(), StoreError> {
        Err((self.failure)())
    }

    async fn find_by_hash(&self, token_hash: &str) -> Result<Option<ApiToken>, StoreError> {
        self.store.find_by_hash(token_hash).await
    }

    async fn list_for_user(&self, user_id: UserId) -> Result<Vec<ApiToken>, StoreError> {
        self.store.list_for_user(user_id).await
    }

    async fn get_owned(&self, id: ApiTokenId) -> Result<Option<OwnedToken>, StoreError> {
        self.store.get_owned(id).await
    }

    async fn list_owned(
        &self,
        filter: &TokenFilter,
        now: OffsetDateTime,
        page: &PageRequest,
    ) -> Result<Page<OwnedToken>, StoreError> {
        self.store.list_owned(filter, now, page).await
    }

    async fn revoke(&self, id: ApiTokenId, at: OffsetDateTime) -> Result<Revocation, StoreError> {
        TokenRepo::revoke(&self.store, id, at).await
    }

    async fn touch_last_used(&self, id: ApiTokenId, at: OffsetDateTime) -> Result<(), StoreError> {
        self.store.touch_last_used(id, at).await
    }
}

async fn store_with_alice() -> (MemStore, User) {
    let store = MemStore::with_builtin_roles();
    let account = UserRepo::create(&store, &fixtures::user("alice", UserSource::Local))
        .await
        .expect("account");
    (store, account)
}

/// A create whose token write fails with `failure`, while every other port answers.
async fn create_refused_by_the_store(
    store: &MemStore,
    account: &User,
    failure: fn() -> StoreError,
    body: &Value,
) -> Answer {
    let tokens = RefusingTokens {
        store: store.clone(),
        failure,
    };
    let module = CatalogModule::new(CatalogDeps {
        tokens: Arc::new(tokens),
        ..deps(store, Arc::new(store.audit_sink()))
    });
    create_through(module, account, body).await
}

async fn assert_nothing_stored(store: &MemStore, account: &User) {
    let stored = TokenRepo::list_for_user(store, account.id)
        .await
        .expect("tokens");
    assert_eq!(stored.len(), 0, "a token was stored");
    assert_eq!(store.audit_sink().events().len(), 0, "a record was written");
}

#[tokio::test]
async fn a_store_that_is_down_is_not_a_bad_request() {
    let (store, account) = store_with_alice().await;
    let body = json!({ "name": "ci" });
    let answer = create_refused_by_the_store(&store, &account, unavailable, &body).await;
    assert_eq!(
        answer.refusal(),
        (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable")
    );
    assert_eq!(answer.retry_after.as_deref(), Some("5"));
    let text = answer.body.to_string();
    for hidden in ["pool-detail", "token create", "ryx_"] {
        assert!(!text.contains(hidden), "the answer contains {hidden}");
    }
    assert_nothing_stored(&store, &account).await;
}

/// Repeating the request does not help here, so there is no 503, and the caller did nothing
/// wrong, so there is no 4xx either.
#[tokio::test]
async fn a_store_that_refuses_the_row_is_an_internal_error() {
    let failures: [fn() -> StoreError; 2] = [
        || StoreError::Conflict("constraint-detail".to_owned()),
        || StoreError::Backend {
            context: "create token",
            source: "constraint-detail".into(),
        },
    ];
    for failure in failures {
        let (store, account) = store_with_alice().await;
        let body = json!({ "name": "ci" });
        let answer = create_refused_by_the_store(&store, &account, failure, &body).await;
        assert_eq!(
            answer.refusal(),
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        );
        let text = answer.body.to_string();
        assert!(!text.contains("constraint-detail"), "store text is shown");
        assert_nothing_stored(&store, &account).await;
    }
}

/// The store is down, and the request is still what is wrong.
#[tokio::test]
async fn a_bad_request_stays_a_bad_request_when_the_store_is_down() {
    let (store, account) = store_with_alice().await;
    for body in [
        json!({ "name": "" }),
        json!({ "name": "a".repeat(129) }),
        json!({ "name": "ci", "scopes": ["admin"] }),
        json!({ "name": "ci", "expires_in_days": 0 }),
    ] {
        let answer = create_refused_by_the_store(&store, &account, unavailable, &body).await;
        assert_eq!(
            answer.refusal(),
            (StatusCode::BAD_REQUEST, "invalid_input"),
            "{body}"
        );
    }
}

/// Only the accounts are down: the token write would succeed.
#[tokio::test]
async fn must_not_leave_a_usable_token_when_its_owner_cannot_be_read() {
    let (store, account) = store_with_alice().await;
    let accounts = MemStore::new();
    accounts.set_unavailable(true);
    let module = CatalogModule::new(CatalogDeps {
        users: Arc::new(accounts),
        ..deps(&store, Arc::new(store.audit_sink()))
    });
    let answer = create_through(module, &account, &json!({ "name": "ci" })).await;
    assert_eq!(
        answer.refusal(),
        (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable")
    );
    assert_eq!(answer.retry_after.as_deref(), Some("5"));
    assert_nothing_stored(&store, &account).await;
}

/// The record is written, and then the whole store goes away.
struct OutageAfterTheRecord(MemStore);

#[async_trait]
impl AuditSink for OutageAfterTheRecord {
    async fn record(&self, event: AuditEvent) -> Result<(), StoreError> {
        self.0.audit_sink().record(event).await?;
        self.0.set_unavailable(true);
        Ok(())
    }
}

#[tokio::test]
async fn a_recorded_token_is_shown_without_asking_the_store_again() {
    let (store, account) = store_with_alice().await;
    let sink = Arc::new(OutageAfterTheRecord(store.clone()));
    let answer = create_with(&account, &store, sink, &json!({ "name": "ci" })).await;
    assert_eq!(answer.status, StatusCode::CREATED);
    let secret = answer.body["secret"].as_str().expect("secret");
    assert_eq!(answer.body["owner"]["username"], "alice");

    store.set_unavailable(false);
    let stored = TokenRepo::list_for_user(&store, account.id)
        .await
        .expect("tokens");
    assert_eq!(stored.len(), 1);
    assert!(stored[0].token_hash == hash_token(secret), "only the hash");
}

/// The account was deleted while its session is still accepted.
#[tokio::test]
async fn must_not_create_a_token_for_an_account_that_is_gone() {
    let (_, account) = store_with_alice().await;
    let store = MemStore::with_builtin_roles();
    let sink = Arc::new(store.audit_sink());
    let answer = create_with(&account, &store, sink, &json!({ "name": "ci" })).await;
    assert_eq!(answer.refusal(), (StatusCode::BAD_REQUEST, "invalid_input"));
    assert_nothing_stored(&store, &account).await;
}

/// `minimum: 1` and `maximum: 365` of `ApiTokenCreate`.
#[tokio::test]
async fn must_not_create_a_token_with_a_lifetime_outside_the_contract() {
    let (store, account) = store_with_alice().await;
    for days in [json!(0), json!(366), json!(-1), json!(5_000_000_000_i64)] {
        let body = json!({ "name": "ci", "expires_in_days": days });
        let answer = create_with(&account, &store, Arc::new(store.audit_sink()), &body).await;
        assert_eq!(
            answer.refusal(),
            (StatusCode::BAD_REQUEST, "invalid_input"),
            "{days}"
        );
        assert_eq!(
            answer.body["error"]["details"],
            json!({ "fields": [{
                "field": "/expires_in_days",
                "code": "out_of_range",
                "message": "The lifetime must be between 1 and 365 days",
            }] }),
            "{days}"
        );
    }
    assert_nothing_stored(&store, &account).await;
}

#[tokio::test]
async fn the_shortest_and_the_longest_lifetime_are_accepted() {
    let (store, account) = store_with_alice().await;
    for days in [1, 365] {
        let body = json!({ "name": "ci", "expires_in_days": days });
        let answer = create_with(&account, &store, Arc::new(store.audit_sink()), &body).await;
        assert_eq!(answer.status, StatusCode::CREATED, "{days}");
        let at = |key: &str| {
            let text = answer.body[key].as_str().expect("time");
            let format = &time::format_description::well_known::Rfc3339;
            OffsetDateTime::parse(text, format).expect("RFC 3339")
        };
        let lifetime = at("expires_at") - at("created_at");
        assert_eq!(lifetime, time::Duration::days(days), "{days}");
    }
}
