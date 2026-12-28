use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use http::StatusCode;
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_core::audit::{AuditEvent, AuditKind};
use rustryx_core::error::AuthError;
use rustryx_core::identity::{
    Action, ApiToken, AuthContext, AuthMethod, Credentials, Principal, RoleRef, UserSource,
};
use rustryx_core::ids::{ApiTokenId, RoleId, UserId};
use rustryx_core::model::{NewAsset, RepoFormat, RepoType};
use rustryx_core::ports::{
    AssetRepo, AuditSink, Authenticator, Decision, RbacChecker, RepositoryRepo, ResourceRef,
    TokenRepo,
};
use rustryx_testkit::fixtures::{blob_record, repository};
use rustryx_testkit::{FixedClock, MemStore};
use serde_json::{Value, json};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

use super::{DashboardDeps, DashboardModule};

pub(super) const ADMIN: &str = "Basic YWRtaW46eA==";
pub(super) const READER: &str = "Basic cmVhZGVyOng=";

/// The time of every request.
const NOW: OffsetDateTime = datetime!(2026-12-06 06:00 UTC);

struct Gate;

#[async_trait]
impl RbacChecker for Gate {
    async fn check(
        &self,
        principal: &Principal,
        _: Action,
        _: &ResourceRef,
    ) -> Result<Decision, AuthError> {
        Ok(if principal.has_role("nx-admin") {
            Decision::Allow
        } else {
            Decision::Deny
        })
    }

    async fn is_admin(&self, principal: &Principal) -> Result<bool, AuthError> {
        Ok(principal.has_role("nx-admin"))
    }

    async fn can_see_repository(
        &self,
        principal: &Principal,
        _: &str,
        _: RepoFormat,
    ) -> Result<bool, AuthError> {
        Ok(principal.has_role("nx-admin"))
    }
}

/// `admin` holds `nx-admin`; `reader` is a signed in account without it.
struct TwoAccounts {
    admin_id: Option<UserId>,
}

#[async_trait]
impl Authenticator for TwoAccounts {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        _: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        let Credentials::Basic { username, .. } = credentials else {
            return Ok(None);
        };
        let mut principal =
            Principal::new(username.clone(), UserSource::Local, AuthMethod::BasicLocal);
        match username.as_str() {
            "admin" => {
                principal.user_id = self.admin_id;
                principal.roles.push(RoleRef {
                    id: RoleId::generate(),
                    name: "nx-admin".to_owned(),
                });
            }
            "reader" => {}
            _ => return Err(AuthError::InvalidCredentials),
        }
        Ok(Some(principal))
    }
}

/// What the setup checklist depends on.
#[derive(Default)]
struct Node {
    base_url_configured: bool,
    admin_id: Option<UserId>,
    tokens: Vec<ApiToken>,
}

/// A token of `owner` that never expires and is not revoked.
fn token(owner: UserId) -> ApiToken {
    let id = ApiTokenId::generate();
    ApiToken {
        id,
        user_id: owner,
        name: "ci".to_owned(),
        token_hash: format!("hash-{id}"),
        display_prefix: "ryx_AbCd".to_owned(),
        scopes: Vec::new(),
        expires_at: None,
        revoked_at: None,
        last_used_at: None,
        created_at: NOW - Duration::days(2),
    }
}

async fn app() -> axum::Router {
    app_with(Node::default()).await
}

async fn app_with(node: Node) -> axum::Router {
    let store = stocked(&node.tokens).await;
    let deps = DashboardDeps {
        base_url_configured: node.base_url_configured,
        ..deps(&store)
    };
    serve(deps, node.admin_id)
}

/// One raw repository that holds a 100 byte file, one audit event, and `tokens`.
pub(super) async fn stocked(tokens: &[ApiToken]) -> MemStore {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let repo = repository("raw-hosted", RepoFormat::Raw, RepoType::Hosted);
    RepositoryRepo::create(&store, &repo).await.expect("repo");
    let asset = NewAsset::new(
        repo.id,
        "a.bin",
        "application/octet-stream",
        blob_record("k-a", &[0; 100]),
    );
    AssetRepo::publish(&store, &asset).await.expect("publish");
    AuditSink::record(
        &store,
        AuditEvent::new(AuditKind::LoginSuccess, "admin", "login", "success"),
    )
    .await
    .expect("audit");
    for token in tokens {
        TokenRepo::create(&store, token).await.expect("token");
    }
    store
}

/// Every port of the summary over `store`.
pub(super) fn deps(store: &MemStore) -> DashboardDeps {
    let shared = || Arc::new(store.clone());
    DashboardDeps {
        repositories: shared(),
        blob_stores: shared(),
        blobs: shared(),
        audit: shared(),
        tokens: shared(),
        rbac: Arc::new(Gate),
        clock: Arc::new(FixedClock::new(NOW)),
        base_url_configured: false,
    }
}

/// The summary route over `deps`. The administrator has the account `admin_id`.
pub(super) fn serve(deps: DashboardDeps, admin_id: Option<UserId>) -> axum::Router {
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(TwoAccounts { admin_id }))
        .with_rbac(deps.rbac.clone());
    let module = DashboardModule::new(deps);
    RouterBuilder::new(state).module(Arc::new(module)).build()
}

pub(super) async fn summary(
    router: &axum::Router,
    authorization: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = http::Request::builder().uri("/api/v1/dashboard/summary");
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    let response = router
        .clone()
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn an_administrator_sees_the_space_held_and_the_newest_events() {
    let router = app().await;
    let (status, body) = summary(&router, Some(ADMIN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["repositories"]["total"], 1);
    assert_eq!(body["storage"][0]["blob_store"], "default");
    assert_eq!(body["storage"][0]["used_bytes"], 100);
    assert_eq!(body["recent_activity"][0]["action"], "login");
    assert_eq!(body["recent_activity"].as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn a_signed_in_account_without_the_admin_role_gets_no_storage_or_audit() {
    let router = app().await;
    let (status, body) = summary(&router, Some(READER)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["storage"].is_null());
    assert!(body["recent_activity"].is_null());
    assert!(body["failed_tasks"].is_null());
    assert!(body["setup_checklist"].is_null());
}

#[tokio::test]
async fn an_anonymous_caller_sees_only_the_repository_counts() {
    let router = app().await;
    let (status, body) = summary(&router, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["public_only"], true);
    assert!(body["storage"].is_null());
    assert!(body["recent_activity"].is_null());
}

/// The checklist step `id`, as the administrator of `node` sees it.
async fn step(node: Node, id: &str) -> Value {
    let router = app_with(node).await;
    let (status, body) = summary(&router, Some(ADMIN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["setup_checklist"]
        .as_array()
        .expect("checklist")
        .iter()
        .find(|step| step["id"] == id)
        .cloned()
        .expect("step")
}

/// `create_token.done` for an administrator with the account `admin` and these tokens stored.
async fn token_step_done(admin: UserId, tokens: Vec<ApiToken>) -> Value {
    let node = Node {
        admin_id: Some(admin),
        tokens,
        ..Node::default()
    };
    step(node, "create_token").await["done"].clone()
}

#[tokio::test]
async fn the_base_url_step_follows_the_configuration_and_links_to_the_settings_page() {
    for configured in [false, true] {
        let node = Node {
            base_url_configured: configured,
            ..Node::default()
        };
        assert_eq!(
            step(node, "set_base_url").await,
            json!({ "id": "set_base_url", "done": configured, "link": "/admin/settings" })
        );
    }
}

#[tokio::test]
async fn an_active_token_of_the_administrator_completes_the_token_step() {
    let admin = UserId::generate();
    assert_eq!(token_step_done(admin, vec![token(admin)]).await, true);

    let expires_later = ApiToken {
        expires_at: Some(NOW + Duration::hours(1)),
        ..token(admin)
    };
    let revoked = ApiToken {
        revoked_at: Some(NOW - Duration::hours(1)),
        ..token(admin)
    };
    assert_eq!(
        token_step_done(admin, vec![revoked, expires_later]).await,
        true
    );
}

#[tokio::test]
async fn the_token_step_is_open_without_a_token() {
    assert_eq!(token_step_done(UserId::generate(), Vec::new()).await, false);
}

#[tokio::test]
async fn a_revoked_token_leaves_the_token_step_open() {
    let admin = UserId::generate();
    let revoked = ApiToken {
        expires_at: Some(NOW + Duration::hours(1)),
        revoked_at: Some(NOW - Duration::hours(1)),
        ..token(admin)
    };
    assert_eq!(token_step_done(admin, vec![revoked]).await, false);
}

#[tokio::test]
async fn an_expired_token_leaves_the_token_step_open() {
    let admin = UserId::generate();
    let expired = ApiToken {
        expires_at: Some(NOW - Duration::hours(1)),
        ..token(admin)
    };
    assert_eq!(token_step_done(admin, vec![expired]).await, false);
}

/// The authenticator refuses a token from the instant it expires, so the step does too.
#[tokio::test]
async fn a_token_that_expires_at_this_instant_leaves_the_token_step_open() {
    let admin = UserId::generate();
    let expiring = ApiToken {
        expires_at: Some(NOW),
        ..token(admin)
    };
    assert_eq!(token_step_done(admin, vec![expiring]).await, false);
}

#[tokio::test]
async fn a_token_of_another_account_leaves_the_token_step_open() {
    let tokens = vec![token(UserId::generate())];
    assert_eq!(token_step_done(UserId::generate(), tokens).await, false);
}

#[tokio::test]
async fn an_administrator_without_an_account_id_has_no_token() {
    let node = Node {
        tokens: vec![token(UserId::generate())],
        ..Node::default()
    };
    assert_eq!(step(node, "create_token").await["done"], false);
}
