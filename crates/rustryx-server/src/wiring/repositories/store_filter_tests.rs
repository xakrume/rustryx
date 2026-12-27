//! `GET /api/v1/repositories?blob_store=`: a filter for an administrator. The blob store of a
//! repository is hidden from any other caller, so the filter must not tell it either.

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use http::StatusCode;
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_core::error::AuthError;
use rustryx_core::identity::{Action, AuthContext, Credentials, Principal, ROLE_NX_ADMIN};
use rustryx_core::ids::BlobStoreId;
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::{
    Authenticator, BlobStoreRepo, Decision, RbacChecker, RepositoryRepo, ResourceRef, SystemClock,
};
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{blob_store_def, principal_with_roles, repository};
use serde_json::Value;
use tower::ServiceExt;

use super::{RepoHttp, RepositoriesModule};

const URI: &str = "/api/v1/repositories";

/// Everyone may browse everything, only `nx-admin` is an administrator.
struct Browsers;

#[async_trait]
impl RbacChecker for Browsers {
    async fn check(
        &self,
        _: &Principal,
        _: Action,
        _: &ResourceRef,
    ) -> Result<Decision, AuthError> {
        Ok(Decision::Allow)
    }

    async fn is_admin(&self, principal: &Principal) -> Result<bool, AuthError> {
        Ok(principal.has_role(ROLE_NX_ADMIN))
    }

    async fn can_see_repository(
        &self,
        _: &Principal,
        _: &str,
        _: RepoFormat,
    ) -> Result<bool, AuthError> {
        Ok(true)
    }
}

/// `Bearer admin` is an administrator, any other token a caller without a role.
struct Tokens;

#[async_trait]
impl Authenticator for Tokens {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        _: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        let Credentials::Bearer(token) = credentials else {
            return Ok(None);
        };
        let roles: &[&str] = if token.expose() == "admin" {
            &[ROLE_NX_ADMIN]
        } else {
            &[]
        };
        Ok(Some(principal_with_roles(roles)))
    }
}

/// `cold-a`, `cold-b` and `cold-c` in the store `cold`, `warm-a` in the store `default`.
async fn router() -> axum::Router {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let mut cold = blob_store_def();
    cold.id = BlobStoreId::generate();
    cold.name = "cold".to_owned();
    BlobStoreRepo::create(&store, &cold).await.expect("store");
    for name in ["cold-a", "cold-b", "cold-c", "warm-a"] {
        let mut hosted = repository(name, RepoFormat::Raw, RepoType::Hosted);
        // The list shows an anonymous caller only what is open to one.
        hosted.allow_anonymous = true;
        if name.starts_with("cold") {
            hosted.blob_store_id = cold.id;
        }
        RepositoryRepo::create(&store, &hosted).await.expect(name);
    }
    let rbac: Arc<dyn RbacChecker> = Arc::new(Browsers);
    let module = RepositoriesModule::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        Arc::clone(&rbac),
        Arc::new(store.audit_sink()),
        Arc::new(SystemClock),
        RepoHttp {
            base_url: None,
            require_https: false,
            anonymous_enabled: false,
            upstream: UpstreamUrlPolicy::any_public(),
        },
    );
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Tokens))
        .with_rbac(rbac);
    RouterBuilder::new(state).module(Arc::new(module)).build()
}

async fn get(router: &axum::Router, query: &str, who: Option<&str>) -> (StatusCode, Value) {
    let mut request = http::Request::builder().uri(format!("{URI}{query}"));
    if let Some(who) = who {
        request = request.header("authorization", format!("Bearer {who}"));
    }
    let request = request.body(Body::empty()).expect("request");
    let response = router.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

/// The names on the page an administrator gets, and its `next`.
async fn page(router: &axum::Router, query: &str) -> (Vec<String>, Value) {
    let (status, body) = get(router, query, Some("admin")).await;
    assert_eq!(status, StatusCode::OK, "{query}: {body}");
    let names = body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["name"].as_str().expect("name").to_owned())
        .collect();
    (names, body["next"].clone())
}

#[tokio::test]
async fn must_not_filter_by_blob_store_for_a_caller_who_is_no_administrator() {
    let router = router().await;
    for (who, status, code) in [
        (None, StatusCode::UNAUTHORIZED, "unauthenticated"),
        (Some("reader"), StatusCode::FORBIDDEN, "forbidden"),
    ] {
        // The store of a repository, another store, no store and an empty name answer alike.
        for value in ["cold", "default", "no-such-store", ""] {
            let query = format!("?blob_store={value}");
            let (answered, body) = get(&router, &query, who).await;
            assert_eq!(answered, status, "{who:?} {value:?}: {body}");
            assert_eq!(body["error"]["code"], code, "{who:?} {value:?}");
            assert!(body.get("items").is_none(), "{who:?} {value:?}: {body}");
        }
        let (answered, body) = get(&router, "", who).await;
        assert_eq!(answered, StatusCode::OK, "{who:?}: {body}");
        assert_eq!(body["items"].as_array().map(Vec::len), Some(4), "{who:?}");
    }
}

#[tokio::test]
async fn an_administrator_filters_by_blob_store_across_pages() {
    let router = router().await;
    let (names, next) = page(&router, "?blob_store=cold&limit=2").await;
    assert_eq!(names, ["cold-a", "cold-b"]);
    assert_eq!(next, "cold-b");
    let (names, next) = page(&router, "?blob_store=cold&limit=2&after=cold-b").await;
    assert_eq!(names, ["cold-c"]);
    assert_eq!(next, Value::Null);
    let (names, _) = page(&router, "?blob_store=default").await;
    assert_eq!(names, ["warm-a"]);
    let (names, _) = page(&router, "?blob_store=cold&q=b").await;
    assert_eq!(names, ["cold-b"]);
}

#[tokio::test]
async fn an_unknown_blob_store_gives_an_administrator_an_empty_page() {
    let router = router().await;
    let (names, next) = page(&router, "?blob_store=no-such-store").await;
    assert_eq!(names, Vec::<String>::new());
    assert_eq!(next, Value::Null);
}
