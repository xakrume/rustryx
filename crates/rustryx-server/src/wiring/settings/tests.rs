use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use http::{Method, StatusCode};
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_config::AppConfig;
use rustryx_core::error::AuthError;
use rustryx_core::identity::{
    Action, AuthContext, AuthMethod, Credentials, Principal, RoleRef, UserSource,
};
use rustryx_core::ids::RoleId;
use rustryx_core::model::RepoFormat;
use rustryx_core::ports::{Authenticator, Decision, RbacChecker, ResourceRef};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::SettingsModule;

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

fn configured() -> AppConfig {
    let mut config = AppConfig::default();
    config.server.base_url = Some("https://repo.example".into());
    config.auth.session.idle_timeout_secs = 900;
    config
}

fn app(config: &AppConfig) -> axum::Router {
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(TwoAccounts))
        .with_rbac(Arc::new(Gate));
    RouterBuilder::new(state)
        .module(Arc::new(SettingsModule::new(config)))
        .build()
}

struct Answer {
    status: StatusCode,
    etag: Option<String>,
    body: Value,
}

async fn call(
    router: &axum::Router,
    method: Method,
    uri: &str,
    authorization: Option<&str>,
    if_match: Option<&str>,
    body: Option<Value>,
) -> Answer {
    let mut request = http::Request::builder().method(method).uri(uri);
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    if let Some(value) = if_match {
        request = request.header("if-match", value);
    }
    let payload = match body {
        Some(value) => {
            request = request.header("content-type", "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = router
        .clone()
        .oneshot(request.body(payload).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let etag = response
        .headers()
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    Answer {
        status,
        etag,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

async fn get(router: &axum::Router, uri: &str, authorization: Option<&str>) -> Answer {
    call(router, Method::GET, uri, authorization, None, None).await
}

#[tokio::test]
async fn the_schema_describes_the_sections_the_page_builds_its_forms_from() {
    let router = app(&configured());
    let answer = get(&router, "/api/v1/settings/schema", Some(ADMIN)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let sections = answer.body["sections"].as_object().expect("sections");
    for name in ["general", "security", "storage"] {
        assert_eq!(sections[name]["type"], "object", "{name}");
        assert!(sections[name]["properties"].is_object(), "{name}");
    }
    assert_eq!(
        sections["security"]["properties"]["session_idle_timeout_secs"]["type"],
        "integer"
    );
    // An unset base URL reads as null, so its type admits null.
    assert_eq!(
        sections["general"]["properties"]["base_url"]["type"],
        json!(["string", "null"])
    );
}

#[tokio::test]
async fn a_section_shows_the_configured_values_and_where_each_comes_from() {
    let router = app(&configured());
    let answer = get(&router, "/api/v1/settings/general", Some(ADMIN)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["section"], "general");
    assert_eq!(answer.body["values"]["base_url"], "https://repo.example");
    assert_eq!(answer.body["sources"]["base_url"], "config");
    // Nothing in the file changes the environment, so the built in default applies.
    assert_eq!(answer.body["sources"]["environment"], "default");
    assert_eq!(answer.body["editable_fields"], json!([]));
    assert!(answer.body["updated_at"].is_null());
    assert!(answer.body["updated_by"].is_null());
    assert!(answer.etag.is_some_and(|tag| tag.starts_with('"')));

    let security = get(&router, "/api/v1/settings/security", Some(ADMIN)).await;
    assert_eq!(security.body["values"]["session_idle_timeout_secs"], 900);
    assert_eq!(
        security.body["sources"]["session_idle_timeout_secs"],
        "config"
    );
}

#[tokio::test]
async fn an_unset_base_url_reads_as_null_from_the_default() {
    let router = app(&AppConfig::default());
    let answer = get(&router, "/api/v1/settings/general", Some(ADMIN)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert!(answer.body["values"]["base_url"].is_null());
    assert_eq!(answer.body["sources"]["base_url"], "default");
}

#[tokio::test]
async fn no_value_of_a_section_is_a_secret() {
    let router = app(&configured());
    for name in ["general", "security", "storage"] {
        let answer = get(&router, &format!("/api/v1/settings/{name}"), Some(ADMIN)).await;
        let text = answer.body.to_string().to_lowercase();
        for forbidden in ["password", "secret", "key", "token"] {
            assert!(!text.contains(forbidden), "{name} mentions {forbidden}");
        }
    }
}

#[tokio::test]
async fn an_unknown_section_is_not_found() {
    let router = app(&configured());
    let answer = get(&router, "/api/v1/settings/nope", Some(ADMIN)).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND, "{}", answer.body);
    assert_eq!(answer.body["error"]["code"], "not_found");
}

#[tokio::test]
async fn only_an_administrator_reads_the_settings() {
    let router = app(&configured());
    for uri in [
        "/api/v1/settings/schema",
        "/api/v1/settings/general",
        "/api/v1/settings/security",
    ] {
        assert_eq!(
            get(&router, uri, None).await.status,
            StatusCode::UNAUTHORIZED,
            "{uri} anonymous"
        );
        assert_eq!(
            get(&router, uri, Some(READER)).await.status,
            StatusCode::FORBIDDEN,
            "{uri} reader"
        );
    }
}

async fn put(
    router: &axum::Router,
    section: &str,
    authorization: Option<&str>,
    if_match: Option<&str>,
    body: Value,
) -> Answer {
    call(
        router,
        Method::PUT,
        &format!("/api/v1/settings/{section}"),
        authorization,
        if_match,
        Some(body),
    )
    .await
}

#[tokio::test]
async fn a_change_needs_the_version_that_was_read() {
    let router = app(&configured());
    let read = get(&router, "/api/v1/settings/security", Some(ADMIN)).await;
    let tag = read.etag.expect("etag");
    let body = json!({"values": {"session_idle_timeout_secs": 60}});

    let missing = put(&router, "security", Some(ADMIN), None, body.clone()).await;
    assert_eq!(missing.status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(missing.body["error"]["code"], "precondition_required");

    let stale = put(
        &router,
        "security",
        Some(ADMIN),
        Some("\"old\""),
        body.clone(),
    )
    .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(stale.body["error"]["code"], "precondition_failed");

    // With the current version the request is understood, and refused for another reason.
    let current = put(&router, "security", Some(ADMIN), Some(&tag), body).await;
    assert_eq!(current.status, StatusCode::CONFLICT, "{}", current.body);
}

#[tokio::test]
async fn a_field_from_the_configuration_cannot_change_and_is_named() {
    let router = app(&configured());
    let tag = get(&router, "/api/v1/settings/security", Some(ADMIN))
        .await
        .etag
        .expect("etag");
    let answer = put(
        &router,
        "security",
        Some(ADMIN),
        Some(&tag),
        json!({"values": {"session_idle_timeout_secs": 60, "require_https": false}}),
    )
    .await;
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    assert_eq!(answer.body["error"]["code"], "setting_managed_by_config");
    let message = answer.body["error"]["message"].as_str().expect("message");
    assert!(message.contains("session_idle_timeout_secs"), "{message}");
    assert!(message.contains("require_https"), "{message}");

    // Nothing changed.
    let after = get(&router, "/api/v1/settings/security", Some(ADMIN)).await;
    assert_eq!(after.body["values"]["session_idle_timeout_secs"], 900);
    assert_eq!(after.etag.as_deref(), Some(tag.as_str()));
}

#[tokio::test]
async fn a_field_the_section_does_not_have_is_a_bad_request() {
    let router = app(&configured());
    let tag = get(&router, "/api/v1/settings/security", Some(ADMIN))
        .await
        .etag
        .expect("etag");
    let answer = put(
        &router,
        "security",
        Some(ADMIN),
        Some(&tag),
        json!({"values": {"no_such_field": 1}}),
    )
    .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
    assert_eq!(answer.body["error"]["code"], "invalid_input");
}

#[tokio::test]
async fn an_empty_change_returns_the_section_as_it_is() {
    let router = app(&configured());
    let read = get(&router, "/api/v1/settings/general", Some(ADMIN)).await;
    let tag = read.etag.clone().expect("etag");
    let answer = put(
        &router,
        "general",
        Some(ADMIN),
        Some(&tag),
        json!({"values": {}}),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body, read.body);
    assert_eq!(answer.etag, read.etag);
}

#[tokio::test]
async fn only_an_administrator_changes_the_settings() {
    let router = app(&configured());
    let body = json!({"values": {}});
    let anonymous = put(&router, "general", None, Some("\"x\""), body.clone()).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let reader = put(&router, "general", Some(READER), Some("\"x\""), body).await;
    assert_eq!(reader.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_version_follows_the_values() {
    let first = get(
        &app(&configured()),
        "/api/v1/settings/security",
        Some(ADMIN),
    )
    .await;
    let same = get(
        &app(&configured()),
        "/api/v1/settings/security",
        Some(ADMIN),
    )
    .await;
    assert_eq!(first.etag, same.etag);

    let mut other = configured();
    other.auth.session.idle_timeout_secs = 901;
    let changed = get(&app(&other), "/api/v1/settings/security", Some(ADMIN)).await;
    assert_ne!(first.etag, changed.etag);
}

#[tokio::test]
async fn the_version_is_compared_strongly_and_a_list_of_tags_may_name_it() {
    let router = app(&configured());
    let tag = get(&router, "/api/v1/settings/general", Some(ADMIN))
        .await
        .etag
        .expect("etag");
    let body = json!({"values": {}});

    let weak = put(
        &router,
        "general",
        Some(ADMIN),
        Some(&format!("W/{tag}")),
        body.clone(),
    )
    .await;
    assert_eq!(
        weak.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        weak.body
    );

    let listed = format!("\"old\", {tag}");
    let found = put(&router, "general", Some(ADMIN), Some(&listed), body.clone()).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.body);

    let any = put(&router, "general", Some(ADMIN), Some("*"), body.clone()).await;
    assert_eq!(
        any.status,
        StatusCode::PRECONDITION_FAILED,
        "the contract does not support it"
    );

    let unquoted = put(&router, "general", Some(ADMIN), Some("garbage"), body).await;
    assert_eq!(unquoted.status, StatusCode::PRECONDITION_FAILED);
}
