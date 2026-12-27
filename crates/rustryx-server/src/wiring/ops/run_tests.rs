//! `POST /api/v1/tasks/{task_id}/actions/run`.

use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use http::{Request, StatusCode};
use rustryx_api::{ApiSettings, AppState, RouteModule, RouteSet, RouterBuilder};
use rustryx_core::error::AuthError;
use rustryx_core::identity::{
    AuthContext, AuthMethod, Credentials, Principal, RoleRef, UserSource,
};
use rustryx_core::ids::{RoleId, TaskDefinitionId};
use rustryx_core::ports::{
    Authenticator, Clock, Decision, RbacChecker, SystemClock, TaskDefinitionRepo,
};
use rustryx_core::tasks::{Schedule, TaskDefinition};
use rustryx_testkit::MemStore;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::*;
use crate::wiring::if_match::test_client::{peer, send};

struct Tasks(OpsApi);

impl RouteModule for Tasks {
    fn name(&self) -> &'static str {
        "tasks"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        routes.route(
            "/api/v1/tasks/{task_id}/actions/run",
            Requires::Admin,
            post(run_task).with_state(self.0.clone()),
        )
    }
}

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

struct Password;

#[async_trait]
impl Authenticator for Password {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        _: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        let Credentials::Basic { username, .. } = credentials else {
            return Ok(None);
        };
        let mut principal = Principal::new(username, UserSource::Local, AuthMethod::BasicLocal);
        if username == "admin" {
            principal.roles.push(RoleRef {
                id: RoleId::generate(),
                name: "nx-admin".to_owned(),
            });
            return Ok(Some(principal));
        }
        if username == "alice" {
            return Ok(Some(principal));
        }
        Err(AuthError::InvalidCredentials)
    }
}

fn api(store: &MemStore) -> OpsApi {
    OpsApi {
        cleanup: Arc::new(store.clone()),
        runs: Arc::new(store.clone()),
        gc: Arc::new(store.clone()),
        repositories: Arc::new(store.clone()),
        clock: Arc::new(SystemClock),
        pool: sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://app:pw@127.0.0.1:1/rustryx")
            .expect("lazy pool"),
        definitions: Arc::new(store.clone()),
        task_runs: Arc::new(store.clone()),
        audit: Arc::new(store.audit_sink()),
    }
}

fn app(store: &MemStore) -> Router {
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Password))
        .with_rbac(Arc::new(Gate));
    RouterBuilder::new(state)
        .module(Arc::new(Tasks(api(store))))
        .build()
}

async fn seed(store: &MemStore) -> TaskDefinition {
    let now = SystemClock.now();
    let definition = TaskDefinition::new(
        TaskDefinitionId::generate(),
        "blob_gc",
        "gc",
        Schedule::Manual,
        now,
    );
    TaskDefinitionRepo::create(store, &definition)
        .await
        .expect("task");
    definition
}

async fn call(
    app: &Router,
    uri: &str,
    user: Option<&str>,
    body: Option<&Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(uri)
        .extension(peer())
        .header("content-type", "application/json");
    if let Some(user) = user {
        let token = if user == "admin" {
            "Basic YWRtaW46eA=="
        } else {
            "Basic YWxpY2U6eA=="
        };
        request = request.header("authorization", token);
    }
    let body = body.map_or_else(Body::empty, |value| Body::from(value.to_string()));
    let response = app
        .clone()
        .oneshot(request.body(body).expect("request"))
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
async fn a_manual_run_is_accepted_and_audited() {
    let store = MemStore::new();
    let definition = seed(&store).await;
    let app = app(&store);
    let uri = format!("/api/v1/tasks/{}/actions/run", definition.id.as_uuid());

    let answer = send(&app, "POST", &uri, None, Some(&json!({ "dry_run": true }))).await;
    assert_eq!(answer.status, StatusCode::ACCEPTED);
    assert_eq!(answer.body["dry_run"], true);
    assert_eq!(answer.body["status"], "queued");
    assert_eq!(answer.body["trigger"], "manual");

    let events = store.audit_sink().events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "task.run");
    assert_eq!(events[0].client_ip.as_deref(), Some("192.0.2.7"));
    assert!(events[0].request_id.is_some());
}

#[tokio::test]
async fn a_second_manual_run_is_refused_while_the_first_is_active() {
    let store = MemStore::new();
    let definition = seed(&store).await;
    let app = app(&store);
    let uri = format!("/api/v1/tasks/{}/actions/run", definition.id.as_uuid());

    let first = send(&app, "POST", &uri, None, None).await;
    assert_eq!(first.status, StatusCode::ACCEPTED);
    let second = send(&app, "POST", &uri, None, None).await;
    assert_eq!(second.refusal(), (StatusCode::CONFLICT, "run_in_progress"));
}

#[tokio::test]
async fn an_unknown_task_is_not_found() {
    let store = MemStore::new();
    let app = app(&store);
    let uri = format!(
        "/api/v1/tasks/{}/actions/run",
        TaskDefinitionId::generate().as_uuid()
    );
    let answer = send(&app, "POST", &uri, None, None).await;
    assert_eq!(answer.refusal(), (StatusCode::NOT_FOUND, "route_not_found"));
}

#[tokio::test]
async fn a_caller_who_is_not_an_administrator_is_refused() {
    let store = MemStore::new();
    let definition = seed(&store).await;
    let app = app(&store);
    let uri = format!("/api/v1/tasks/{}/actions/run", definition.id.as_uuid());

    let (status, body) = call(&app, &uri, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "unauthenticated");

    let (status, body) = call(&app, &uri, Some("alice"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "forbidden");
}
