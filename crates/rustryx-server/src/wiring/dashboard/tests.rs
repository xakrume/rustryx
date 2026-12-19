use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use http::StatusCode;
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_core::audit::{AuditEvent, AuditKind};
use rustryx_core::error::AuthError;
use rustryx_core::identity::{
    Action, AuthContext, AuthMethod, Credentials, Principal, RoleRef, UserSource,
};
use rustryx_core::ids::RoleId;
use rustryx_core::model::{NewAsset, RepoFormat, RepoType};
use rustryx_core::ports::{
    AssetRepo, AuditSink, Authenticator, Decision, RbacChecker, RepositoryRepo, ResourceRef,
};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{blob_record, repository};
use serde_json::Value;
use tower::ServiceExt;

use super::{DashboardDeps, DashboardModule};

const ADMIN: &str = "Basic YWRtaW46eA==";
const READER: &str = "Basic cmVhZGVyOng=";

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
struct TwoAccounts;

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
            "admin" => principal.roles.push(RoleRef {
                id: RoleId::generate(),
                name: "nx-admin".to_owned(),
            }),
            "reader" => {}
            _ => return Err(AuthError::InvalidCredentials),
        }
        Ok(Some(principal))
    }
}

/// One raw repository that holds a 100 byte file, and one audit event.
async fn app() -> axum::Router {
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
    let gate = Arc::new(Gate);
    let module = DashboardModule::new(DashboardDeps {
        repositories: Arc::new(store.clone()),
        blob_stores: Arc::new(store.clone()),
        blobs: Arc::new(store.clone()),
        audit: Arc::new(store),
        rbac: gate.clone(),
    });
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(TwoAccounts))
        .with_rbac(gate);
    RouterBuilder::new(state).module(Arc::new(module)).build()
}

async fn summary(router: &axum::Router, authorization: Option<&str>) -> (StatusCode, Value) {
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
