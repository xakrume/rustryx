//! `GET /api/v1/search/components` reports what each component holds.

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use http::StatusCode;
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_core::error::AuthError;
use rustryx_core::identity::{
    Action, AuthContext, AuthMethod, Credentials, Principal, RoleRef, UserSource,
};
use rustryx_core::ids::{RepositoryId, RoleId};
use rustryx_core::model::{NewAsset, NewComponent, RepoFormat, RepoType};
use rustryx_core::ports::{
    AssetRepo, AuditSink, Authenticator, ComponentRepo, Decision, RbacChecker, RepositoryRepo,
    ResourceRef, SystemClock,
};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{blob_record, repository};
use serde_json::Value;
use tower::ServiceExt;

use super::account_security::doubles::NotedAccounts;
use super::catalog::{CatalogDeps, CatalogModule};
use super::store_health::doubles::healthy;

pub(super) struct Gate;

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

struct Accounts;

#[async_trait]
impl Authenticator for Accounts {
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
        if username == "admin" {
            principal.roles.push(RoleRef {
                id: RoleId::generate(),
                name: "nx-admin".to_owned(),
            });
        }
        Ok(Some(principal))
    }
}

/// The module over the in-memory store; only an administrator may browse.
pub(super) fn module(store: &MemStore, audit: Arc<dyn AuditSink>) -> CatalogModule {
    CatalogModule::new(deps(store, audit))
}

/// The ports of [`module`], for a test that replaces one of them.
pub(super) fn deps(store: &MemStore, audit: Arc<dyn AuditSink>) -> CatalogDeps {
    CatalogDeps {
        users: Arc::new(store.clone()),
        roles: Arc::new(store.clone()),
        privileges: Arc::new(store.clone()),
        selectors: Arc::new(store.clone()),
        tokens: Arc::new(store.clone()),
        mappings: Arc::new(store.clone()),
        repositories: Arc::new(store.clone()),
        routing_rules: Arc::new(store.clone()),
        config: Arc::new(store.clone()),
        blob_stores: Arc::new(store.clone()),
        store_health: healthy(Arc::new(SystemClock)),
        // No database answers here. Only the system status asks the pool, and it must not
        // wait out the default timeout for each of its questions.
        pool: sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://app:pw@127.0.0.1:1/rustryx")
            .expect("lazy pool"),
        sealing_key_configured: false,
        node: "test".to_owned(),
        components: Arc::new(store.clone()),
        assets: Arc::new(store.clone()),
        formats: Arc::new(super::formats::registry().expect("formats")),
        clock: Arc::new(SystemClock),
        audit,
        rbac: Arc::new(Gate),
        anonymous_enabled: true,
        accounts: Arc::new(NotedAccounts::default()),
    }
}

/// `junit` with two files (100 and 20 bytes) in a hosted raw repository.
async fn router() -> axum::Router {
    router_over(store_with_junit().await.0)
}

/// The store behind `router`, and its repository.
async fn store_with_junit() -> (MemStore, RepositoryId) {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let repo = repository("raw-hosted", RepoFormat::Raw, RepoType::Hosted);
    RepositoryRepo::create(&store, &repo).await.expect("repo");
    let component = ComponentRepo::find_or_create(
        &store,
        &NewComponent::new(repo.id, RepoFormat::Raw, "junit"),
    )
    .await
    .expect("component");
    for (path, size) in [("junit/a.jar", 100_usize), ("junit/a.pom", 20)] {
        let mut asset = NewAsset::new(
            repo.id,
            path,
            "application/octet-stream",
            blob_record(&format!("k-{path}"), &vec![0; size]),
        );
        asset.component_id = Some(component.id);
        AssetRepo::publish(&store, &asset).await.expect("publish");
    }
    (store, repo.id)
}

fn router_over(store: MemStore) -> axum::Router {
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    settings.anonymous_enabled = true;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Accounts))
        .with_rbac(Arc::new(Gate));
    let module = module(&store, Arc::new(store.audit_sink()));
    RouterBuilder::new(state).module(Arc::new(module)).build()
}

async fn search(router: &axum::Router, authorization: Option<&str>) -> Value {
    search_at(router, "/api/v1/search/components?q=junit", authorization).await
}

async fn search_at(router: &axum::Router, uri: &str, authorization: Option<&str>) -> Value {
    let mut request = http::Request::builder().uri(uri);
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    let response = router
        .clone()
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("json")
}

#[tokio::test]
async fn a_search_hit_carries_its_file_count_and_size() {
    let page = search(&router().await, Some("Basic YWRtaW46eA==")).await;
    assert_eq!(page["items"][0]["name"], "junit");
    assert_eq!(page["items"][0]["asset_count"], 2);
    assert_eq!(page["items"][0]["size_bytes"], 120);
}

#[tokio::test]
async fn a_hit_in_a_repository_the_caller_may_not_browse_is_left_out() {
    let router = router().await;
    for caller in [None, Some("Basic cmVhZGVyOng=")] {
        let page = search(&router, caller).await;
        assert_eq!(
            page["items"].as_array().map(Vec::len),
            Some(0),
            "{caller:?}"
        );
    }
}

#[tokio::test]
async fn must_not_tell_through_the_page_token_how_many_hidden_hits_there_are() {
    let (store, repository_id) = store_with_junit().await;
    ComponentRepo::find_or_create(
        &store,
        &NewComponent::new(repository_id, RepoFormat::Raw, "junit-params"),
    )
    .await
    .expect("component");
    let router = router_over(store);
    // Two hits and a page of one: a page cut before the filter would carry a token.
    let uri = "/api/v1/search/components?q=junit&limit=1";
    for caller in [None, Some("Basic cmVhZGVyOng=")] {
        let page = search_at(&router, uri, caller).await;
        assert_eq!(page["items"].as_array().map(Vec::len), Some(0));
        assert!(page["next"].is_null(), "{caller:?}: {page}");
    }
    let page = search_at(&router, uri, Some("Basic YWRtaW46eA==")).await;
    assert_eq!(page["items"].as_array().map(Vec::len), Some(1));
    assert!(page["next"].is_string());
}
