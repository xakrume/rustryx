//! Tests of the compat routes over the in-memory store.

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use http::StatusCode;
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_core::error::AuthError;
use rustryx_core::identity::{
    AuthContext, AuthMethod, Credentials, Principal, RoleRef, UserSource,
};
use rustryx_core::ids::RoleId;
use rustryx_core::model::{NewComponent, RepoFormat, RepoType};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{
    Authenticator, ComponentRepo, Decision, RbacChecker, RepositoryRepo, SystemClock,
};
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{PROXY_REMOTE_URL, repository};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::{CompatDeps, CompatModule};

struct Gate;

#[async_trait]
impl RbacChecker for Gate {
    async fn check(
        &self,
        principal: &Principal,
        _: rustryx_core::identity::Action,
        _: &rustryx_core::ports::ResourceRef,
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
        _: rustryx_core::model::RepoFormat,
    ) -> Result<bool, AuthError> {
        Ok(principal.has_role("nx-admin"))
    }
}

/// Everyone may browse everything, only `nx-admin` is an administrator.
struct Browsers;

#[async_trait]
impl RbacChecker for Browsers {
    async fn check(
        &self,
        _: &Principal,
        _: rustryx_core::identity::Action,
        _: &rustryx_core::ports::ResourceRef,
    ) -> Result<Decision, AuthError> {
        Ok(Decision::Allow)
    }

    async fn is_admin(&self, principal: &Principal) -> Result<bool, AuthError> {
        Ok(principal.has_role("nx-admin"))
    }

    async fn can_see_repository(
        &self,
        _: &Principal,
        _: &str,
        _: rustryx_core::model::RepoFormat,
    ) -> Result<bool, AuthError> {
        Ok(true)
    }
}

struct AdminPassword;

#[async_trait]
impl Authenticator for AdminPassword {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        _: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        let Credentials::Basic { username, .. } = credentials else {
            return Ok(None);
        };
        if username != "admin" {
            return Err(AuthError::InvalidCredentials);
        }
        let mut principal = Principal::new("admin", UserSource::Local, AuthMethod::BasicLocal);
        principal.roles.push(RoleRef {
            id: RoleId::generate(),
            name: "nx-admin".to_owned(),
        });
        Ok(Some(principal))
    }
}

fn router() -> axum::Router {
    router_over(MemStore::with_builtin_roles().with_default_blob_store())
}

pub(super) fn router_over(store: MemStore) -> axum::Router {
    router_deciding(store, Arc::new(Gate))
}

fn router_deciding(store: MemStore, rbac: Arc<dyn RbacChecker>) -> axum::Router {
    let module = CompatModule::new(CompatDeps {
        repositories: Arc::new(store.clone()),
        blob_stores: Arc::new(store.clone()),
        components: Arc::new(store.clone()),
        assets: Arc::new(store.clone()),
        audit: Arc::new(store.audit_sink()),
        rbac: Arc::clone(&rbac),
        clock: Arc::new(SystemClock),
        base_url: None,
        require_https: false,
        upstream: UpstreamUrlPolicy::any_public(),
    });
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(AdminPassword))
        .with_rbac(rbac);
    RouterBuilder::new(state).module(Arc::new(module)).build()
}

pub(super) async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<&str>,
    admin: bool,
) -> (StatusCode, Value) {
    let mut builder = http::Request::builder().method(method).uri(uri);
    if admin {
        builder = builder.header("authorization", "Basic YWRtaW46eA==");
    }
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    let request = builder
        .body(Body::from(body.unwrap_or("").to_owned()))
        .expect("request");
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, value)
}

#[tokio::test]
async fn maven_hosted_is_created_and_listed_in_the_compat_shape() {
    let app = router();
    let body = r#"{"name":"maven-releases","online":true,"storage":{"blobStoreName":"default","writePolicy":"ALLOW_ONCE"},"maven":{"versionPolicy":"RELEASE","layoutPolicy":"STRICT"}}"#;
    let (status, _) = call(
        &app,
        "POST",
        "/service/rest/v1/repositories/maven/hosted",
        Some(body),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, list) = call(&app, "GET", "/service/rest/v1/repositories", None, true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list[0]["name"], "maven-releases");
    assert_eq!(list[0]["format"], "maven2");
    assert_eq!(list[0]["type"], "hosted");
    assert!(
        list[0]["url"]
            .as_str()
            .expect("url")
            .ends_with("/repository/maven-releases")
    );
    let (status, hidden) = call(&app, "GET", "/service/rest/v1/repositories", None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hidden.as_array().map(Vec::len), Some(0));
    let (status, page) = call(&app, "GET", "/service/rest/v1/search", None, true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().map(Vec::len), Some(0));
    assert!(page["continuationToken"].is_null());
}

#[tokio::test]
async fn must_not_accept_a_loopback_proxy_or_a_duplicate_name() {
    let app = router();
    let proxy = r#"{"name":"maven-central","storage":{"blobStoreName":"default"},"proxy":{"remoteUrl":"http://127.0.0.1/maven2"}}"#;
    let (status, rejected) = call(
        &app,
        "POST",
        "/service/rest/v1/repositories/maven/proxy",
        Some(proxy),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(rejected["message"], "The upstream URL is not allowed");
    let hosted = r#"{"name":"raw-hosted","storage":{"blobStoreName":"default"}}"#;
    assert_eq!(
        call(
            &app,
            "POST",
            "/service/rest/v1/repositories/raw/hosted",
            Some(hosted),
            true
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (status, again) = call(
        &app,
        "POST",
        "/service/rest/v1/repositories/raw/hosted",
        Some(hosted),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(again["message"], "Repository already exists");
    let (status, _) = call(&app, "GET", "/service/rest/v1/status", None, false).await;
    assert_eq!(status, StatusCode::OK);
}

/// `junit` in a hosted raw repository that only an administrator may browse (see `Gate`).
async fn router_with_a_component() -> axum::Router {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let repo = repository("raw-private", RepoFormat::Raw, RepoType::Hosted);
    RepositoryRepo::create(&store, &repo).await.expect("repo");
    ComponentRepo::find_or_create(
        &store,
        &NewComponent::new(repo.id, RepoFormat::Raw, "junit"),
    )
    .await
    .expect("component");
    router_over(store)
}

#[tokio::test]
async fn search_shows_a_component_to_a_caller_who_may_browse_its_repository() {
    let app = router_with_a_component().await;
    let (status, page) = call(&app, "GET", "/service/rest/v1/search", None, true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(page["items"][0]["repository"], "raw-private");
    assert_eq!(page["items"][0]["name"], "junit");
}

#[tokio::test]
async fn must_not_show_in_search_a_component_of_a_repository_the_caller_may_not_browse() {
    let app = router_with_a_component().await;
    for uri in [
        "/service/rest/v1/search",
        "/service/rest/v1/search?name=junit",
        "/service/rest/v1/search?q=junit",
    ] {
        let (status, page) = call(&app, "GET", uri, None, false).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_eq!(page["items"].as_array().map(Vec::len), Some(0), "{uri}");
    }
    // Naming the hidden repository answers as for a missing one, in both listings.
    for uri in [
        "/service/rest/v1/search?repository=raw-private",
        "/service/rest/v1/components?repository=raw-private",
    ] {
        let (status, _) = call(&app, "GET", uri, None, false).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
}

#[tokio::test]
async fn must_not_tell_through_the_page_token_how_many_hidden_components_match() {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let repo = repository("raw-private", RepoFormat::Raw, RepoType::Hosted);
    RepositoryRepo::create(&store, &repo).await.expect("repo");
    // More than one page of 100, so a page cut before the filter would carry a token.
    for index in 0..101 {
        let name = format!("junit-{index}");
        ComponentRepo::find_or_create(&store, &NewComponent::new(repo.id, RepoFormat::Raw, name))
            .await
            .expect("component");
    }
    let app = router_over(store);
    let (status, hidden) = call(&app, "GET", "/service/rest/v1/search", None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hidden["items"].as_array().map(Vec::len), Some(0));
    assert!(hidden["continuationToken"].is_null(), "{hidden}");
    let (_, full) = call(&app, "GET", "/service/rest/v1/search", None, true).await;
    assert_eq!(full["items"].as_array().map(Vec::len), Some(100));
    assert!(full["continuationToken"].is_string());
}

/// The proxy `raw-proxy` and the group `raw-group` with the member `raw-inner`, all of which
/// every caller may browse.
async fn router_with_a_proxy_and_a_group() -> axum::Router {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let mut proxy = repository("raw-proxy", RepoFormat::Raw, RepoType::Proxy);
    let mut group = repository("raw-group", RepoFormat::Raw, RepoType::Group);
    group.group.as_mut().expect("group settings").members =
        vec![RepoName::parse("raw-inner").expect("name")];
    for repo in [&mut proxy, &mut group] {
        // The caller who is no administrator is an anonymous one here.
        repo.allow_anonymous = true;
        RepositoryRepo::create(&store, repo).await.expect("repo");
    }
    router_deciding(store, Arc::new(Browsers))
}

/// `attributes` of the repository in the list and in the detail.
async fn attributes_of(app: &axum::Router, name: &str, admin: bool) -> [Value; 2] {
    let uri = "/service/rest/v1/repositories";
    let (status, list) = call(app, "GET", uri, None, admin).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let listed = list
        .as_array()
        .expect("list")
        .iter()
        .find(|repo| repo["name"] == name)
        .expect("listed");
    let (status, detail) = call(app, "GET", &format!("{uri}/{name}"), None, admin).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["name"], name);
    [listed["attributes"].clone(), detail["attributes"].clone()]
}

#[tokio::test]
async fn must_not_show_the_upstream_or_the_members_to_a_caller_who_is_no_administrator() {
    let app = router_with_a_proxy_and_a_group().await;
    for name in ["raw-proxy", "raw-group"] {
        for attributes in attributes_of(&app, name, false).await {
            assert_eq!(attributes, json!({}), "{name}");
        }
    }
}

#[tokio::test]
async fn an_administrator_sees_the_upstream_and_the_members() {
    let app = router_with_a_proxy_and_a_group().await;
    for attributes in attributes_of(&app, "raw-proxy", true).await {
        assert_eq!(
            attributes,
            json!({ "proxy": { "remoteUrl": PROXY_REMOTE_URL } })
        );
    }
    for attributes in attributes_of(&app, "raw-group", true).await {
        assert_eq!(
            attributes,
            json!({ "group": { "memberNames": ["raw-inner"] } })
        );
    }
}
