use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use http::StatusCode;
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_auth::robots::RobotAuthenticator;
use rustryx_core::audit::AuditEvent;
use rustryx_core::error::AuthError;
use rustryx_core::error::StoreError;
use rustryx_core::identity::{
    AuthContext, AuthMethod, Credentials, Principal, ROLE_NX_ADMIN, UserSource,
};
use rustryx_core::ids::{ProjectId, ProjectMemberId, UserId};
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::{
    AuditSink, Authenticator, Clock, PageRequest, ProjectMemberRepo, ProjectRepo, RbacChecker,
    RepositoryRepo, RobotFilter, RobotTokenRepo, UserRepo,
};
use rustryx_core::project::{Project, ProjectMember, ProjectName, ProjectRole, ProjectSubject};
use rustryx_testkit::fixtures::{principal_with_roles, repository, user};
use rustryx_testkit::{FixedClock, MemStore};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tower::ServiceExt;

use super::RobotsModule;
use crate::wiring::authorizer::{AuthorizerStores, authorizer};
use crate::wiring::mutation_audit::tests::unavailable;
use crate::wiring::robots::RobotsDeps;

struct SwitchSink {
    store: MemStore,
    broken: Arc<AtomicBool>,
}

#[async_trait]
impl AuditSink for SwitchSink {
    async fn record(&self, event: AuditEvent) -> Result<(), StoreError> {
        if self.broken.load(Ordering::SeqCst) {
            Err(unavailable())
        } else {
            AuditSink::record(&self.store, event).await
        }
    }
}

struct Gate {
    tokens: HashMap<String, Principal>,
    robots: RobotAuthenticator,
}

#[async_trait]
impl Authenticator for Gate {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        context: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        match credentials {
            Credentials::Bearer(token) => {
                if let Some(principal) = self.tokens.get(token.expose()) {
                    return Ok(Some(principal.clone()));
                }
                self.robots.authenticate(credentials, context).await
            }
            other => self.robots.authenticate(other, context).await,
        }
    }
}

async fn stored_user(store: &MemStore, name: &str) -> Principal {
    let account = UserRepo::create(store, &user(name, UserSource::Local))
        .await
        .expect("account");
    let mut principal = Principal::new(name, UserSource::Local, AuthMethod::InternalJwt);
    principal.user_id = Some(account.id);
    principal.display_name = account.display_name;
    principal
}

async fn member(store: &MemStore, name: &str, project: ProjectId, role: ProjectRole) -> Principal {
    let mut principal = stored_user(store, name).await;
    let row = ProjectMember::new(
        ProjectMemberId::generate(),
        project,
        ProjectSubject::User {
            user_id: principal.user_id.expect("stored user"),
        },
        role,
        OffsetDateTime::now_utc(),
    );
    ProjectMemberRepo::add(store, &row).await.expect("member");
    principal.auth_method = AuthMethod::InternalJwt;
    principal
}

async fn node_admin(store: &MemStore) -> Principal {
    let stored = stored_user(store, "node-admin").await;
    let mut principal = principal_with_roles(&[ROLE_NX_ADMIN]);
    principal.user_id = stored.user_id;
    principal.username = stored.username;
    principal.display_name = stored.display_name;
    principal.auth_method = AuthMethod::InternalJwt;
    principal
}

struct Node {
    store: MemStore,
    router: axum::Router,
    clock: FixedClock,
    project: Project,
    other: Project,
    creator_id: UserId,
    audit_broken: Arc<AtomicBool>,
}

async fn node() -> Node {
    node_with_audit_flag(false).await
}

async fn node_with_audit_flag(broken: bool) -> Node {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let clock = FixedClock::default();
    let admin = node_admin(&store).await;
    let project = Project::new(
        ProjectId::generate(),
        ProjectName::parse("payments").unwrap(),
        clock.now(),
    );
    let other = Project::new(
        ProjectId::generate(),
        ProjectName::parse("billing").unwrap(),
        clock.now(),
    );
    ProjectRepo::create(&store, &project, admin.user_id)
        .await
        .unwrap();
    ProjectRepo::create(&store, &other, admin.user_id)
        .await
        .unwrap();
    let mut payments_raw = repository("payments-raw", RepoFormat::Raw, RepoType::Hosted);
    payments_raw.project = Some(rustryx_core::model::ProjectRef {
        id: project.id,
        name: project.name.clone(),
        visibility: project.visibility,
    });
    let mut billing_raw = repository("billing-raw", RepoFormat::Raw, RepoType::Hosted);
    billing_raw.project = Some(rustryx_core::model::ProjectRef {
        id: other.id,
        name: other.name.clone(),
        visibility: other.visibility,
    });
    RepositoryRepo::create(&store, &payments_raw).await.unwrap();
    RepositoryRepo::create(&store, &billing_raw).await.unwrap();

    let project_admin = member(&store, "proj-admin", project.id, ProjectRole::ProjectAdmin).await;
    let creator_id = project_admin.user_id.expect("project admin id");
    let maintainer = member(&store, "maint", project.id, ProjectRole::Maintainer).await;
    let developer = member(&store, "dev", project.id, ProjectRole::Developer).await;
    let outsider = stored_user(&store, "outsider").await;
    let mut token_admin = admin.clone();
    token_admin.auth_method = AuthMethod::ApiToken;

    let rbac = Arc::new(authorizer(
        AuthorizerStores {
            roles: Arc::new(store.clone()),
            selectors: Arc::new(store.clone()),
            projects: Arc::new(store.clone()),
        },
        false,
    ));
    let auth = Arc::new(Gate {
        tokens: HashMap::from([
            ("admin".to_owned(), admin),
            ("admin-token".to_owned(), token_admin),
            ("proj-admin".to_owned(), project_admin),
            ("maint".to_owned(), maintainer),
            ("dev".to_owned(), developer),
            ("outsider".to_owned(), outsider),
        ]),
        robots: RobotAuthenticator::new(Arc::new(store.clone()), Arc::new(clock.clone())),
    });
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(auth)
        .with_rbac(Arc::clone(&rbac) as Arc<dyn RbacChecker>);
    let audit_broken = Arc::new(AtomicBool::new(broken));
    let audit = Arc::new(SwitchSink {
        store: store.clone(),
        broken: Arc::clone(&audit_broken),
    });
    let router = RouterBuilder::new(state)
        .module(Arc::new(RobotsModule::new(RobotsDeps {
            projects: Arc::new(store.clone()),
            robots: Arc::new(store.clone()),
            repositories: Arc::new(store.clone()),
            users: Arc::new(store.clone()),
            rbac,
            audit,
            clock: Arc::new(clock.clone()),
        })))
        .build();
    Node {
        store,
        router,
        clock,
        project,
        other,
        creator_id,
        audit_broken,
    }
}

struct Reply {
    status: StatusCode,
    body: Value,
}

async fn call(
    router: &axum::Router,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    body: Option<&Value>,
) -> Reply {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(bearer) = bearer {
        request = request.header("authorization", format!("Bearer {bearer}"));
    }
    if body.is_some() {
        request = request.header("content-type", "application/json");
    }
    let bytes = body
        .map(std::string::ToString::to_string)
        .unwrap_or_default();
    let response = router
        .clone()
        .oneshot(request.body(Body::from(bytes)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let raw = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    Reply {
        status,
        body: serde_json::from_slice(&raw).unwrap_or(Value::Null),
    }
}

fn robots_uri(project: ProjectId) -> String {
    format!("/api/v1/projects/{project}/robots")
}

fn project_scope(project: ProjectId) -> String {
    format!("project:{project}:browse")
}

#[tokio::test]
async fn a_robot_secret_is_shown_once_and_an_expired_one_is_401() {
    let node = node().await;
    let uri = robots_uri(node.project.id);
    let created = call(
        &node.router,
        "POST",
        &uri,
        Some("admin"),
        Some(&json!({
            "name": "ci",
            "scopes": ["repo:*:browse", "repo:*:read"],
            "expires_in_days": 1,
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["name"], "robot+payments+ci");
    assert_eq!(created.body["kind"], "robot");
    assert_eq!(created.body["state"], "active");
    let secret = created.body["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("ryx_"));
    assert!(!created.body.to_string().contains("token_hash"));
    let id = created.body["id"].as_str().unwrap().to_owned();

    let listed = call(&node.router, "GET", &uri, Some("admin"), None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert!(listed.body["items"][0].get("secret").is_none());
    assert!(!listed.body.to_string().contains(&secret));

    let accepted = call(&node.router, "GET", &uri, Some(&secret), None).await;
    assert_ne!(
        accepted.status,
        StatusCode::UNAUTHORIZED,
        "a live robot secret is accepted: {}",
        accepted.body
    );

    let disabled = call(
        &node.router,
        "POST",
        &format!("/api/v1/api-tokens/{id}/actions/set-enabled"),
        Some("admin"),
        Some(&json!({ "enabled": false })),
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.body);
    assert_eq!(disabled.body["state"], "disabled");
    let refused = call(&node.router, "GET", &uri, Some(&secret), None).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);

    let enabled = call(
        &node.router,
        "POST",
        &format!("/api/v1/api-tokens/{id}/actions/set-enabled"),
        Some("admin"),
        Some(&json!({ "enabled": true })),
    )
    .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);

    node.clock.advance(Duration::from_secs(86_401));
    let expired = call(&node.router, "GET", &uri, Some(&secret), None).await;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED, "{}", expired.body);
    assert_eq!(expired.body["error"]["code"], "token_expired");
}

#[tokio::test]
async fn must_not_let_a_project_admin_grant_repo_star_or_a_foreign_repository() {
    let node = node().await;
    let uri = robots_uri(node.project.id);
    let star = call(
        &node.router,
        "POST",
        &uri,
        Some("proj-admin"),
        Some(&json!({
            "name": "wide",
            "scopes": ["repo:*:browse", "repo:*:read"],
        })),
    )
    .await;
    assert_eq!(star.status, StatusCode::BAD_REQUEST, "{}", star.body);
    assert_eq!(star.body["error"]["code"], "invalid_input");

    let foreign = call(
        &node.router,
        "POST",
        &uri,
        Some("proj-admin"),
        Some(&json!({
            "name": "foreign",
            "scopes": ["repo:billing-raw:browse"],
        })),
    )
    .await;
    assert_eq!(foreign.status, StatusCode::BAD_REQUEST, "{}", foreign.body);
    assert_eq!(foreign.body["error"]["code"], "invalid_input");

    // A node administrator holds every repository, and still must not bind a
    // payments robot to a billing repository.
    let admin_foreign = call(
        &node.router,
        "POST",
        &uri,
        Some("admin"),
        Some(&json!({
            "name": "cross",
            "scopes": ["repo:billing-raw:browse"],
        })),
    )
    .await;
    assert_eq!(
        admin_foreign.status,
        StatusCode::BAD_REQUEST,
        "{}",
        admin_foreign.body
    );
    assert_eq!(admin_foreign.body["error"]["code"], "invalid_input");
    assert_eq!(
        admin_foreign.body["error"]["message"],
        foreign.body["error"]["message"]
    );

    let missing = call(
        &node.router,
        "POST",
        &uri,
        Some("admin"),
        Some(&json!({
            "name": "ghost",
            "scopes": ["repo:no-such-raw:browse"],
        })),
    )
    .await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST, "{}", missing.body);
    assert_eq!(
        missing.body["error"]["message"],
        foreign.body["error"]["message"]
    );

    let own_repo = call(
        &node.router,
        "POST",
        &uri,
        Some("admin"),
        Some(&json!({
            "name": "own-repo",
            "scopes": ["repo:payments-raw:browse"],
        })),
    )
    .await;
    assert_eq!(own_repo.status, StatusCode::CREATED, "{}", own_repo.body);

    let own = call(
        &node.router,
        "POST",
        &uri,
        Some("proj-admin"),
        Some(&json!({
            "name": "own",
            "scopes": [project_scope(node.project.id)],
        })),
    )
    .await;
    assert_eq!(own.status, StatusCode::CREATED, "{}", own.body);
    assert_eq!(own.body["owner"]["username"], "proj-admin");
}

#[tokio::test]
async fn must_not_create_or_toggle_a_robot_without_manage_robots() {
    let node = node().await;
    let uri = robots_uri(node.project.id);
    let created = call(
        &node.router,
        "POST",
        &uri,
        Some("proj-admin"),
        Some(&json!({
            "name": "ci",
            "scopes": [project_scope(node.project.id)],
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = created.body["id"].as_str().unwrap().to_owned();

    let denied_create = call(
        &node.router,
        "POST",
        &uri,
        Some("dev"),
        Some(&json!({
            "name": "nope",
            "scopes": [project_scope(node.project.id)],
        })),
    )
    .await;
    assert_eq!(
        denied_create.status,
        StatusCode::FORBIDDEN,
        "{}",
        denied_create.body
    );

    let denied_toggle = call(
        &node.router,
        "POST",
        &format!("/api/v1/api-tokens/{id}/actions/set-enabled"),
        Some("dev"),
        Some(&json!({ "enabled": false })),
    )
    .await;
    assert_eq!(
        denied_toggle.status,
        StatusCode::FORBIDDEN,
        "{}",
        denied_toggle.body
    );
}

#[tokio::test]
async fn a_maintainer_lists_robots_and_must_not_create_one() {
    let node = node().await;
    let uri = robots_uri(node.project.id);
    let created = call(
        &node.router,
        "POST",
        &uri,
        Some("proj-admin"),
        Some(&json!({
            "name": "ci",
            "scopes": [project_scope(node.project.id)],
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let listed = call(&node.router, "GET", &uri, Some("maint"), None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(listed.body["items"][0]["owner"]["username"], "proj-admin");
    assert_ne!(listed.body["items"][0]["owner"]["username"], "maint");

    let denied = call(
        &node.router,
        "POST",
        &uri,
        Some("maint"),
        Some(&json!({
            "name": "nope",
            "scopes": [project_scope(node.project.id)],
        })),
    )
    .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.body);
}

#[tokio::test]
async fn must_not_reveal_a_closed_project_to_an_outsider() {
    let node = node().await;
    let uri = robots_uri(node.project.id);
    let created = call(
        &node.router,
        "POST",
        &uri,
        Some("admin"),
        Some(&json!({
            "name": "ci",
            "scopes": [project_scope(node.project.id)],
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = created.body["id"].as_str().unwrap().to_owned();

    let list = call(&node.router, "GET", &uri, Some("outsider"), None).await;
    assert_eq!(list.status, StatusCode::NOT_FOUND, "{}", list.body);
    assert_eq!(list.body["error"]["code"], "project_not_found");

    let create = call(
        &node.router,
        "POST",
        &uri,
        Some("outsider"),
        Some(&json!({
            "name": "nope",
            "scopes": [project_scope(node.project.id)],
        })),
    )
    .await;
    assert_eq!(create.status, StatusCode::NOT_FOUND, "{}", create.body);

    let create_token = call(
        &node.router,
        "POST",
        "/api/v1/api-tokens",
        Some("outsider"),
        Some(&json!({
            "name": "nope",
            "project_id": node.project.id,
            "scopes": [project_scope(node.project.id)],
        })),
    )
    .await;
    assert_eq!(
        create_token.status,
        StatusCode::NOT_FOUND,
        "{}",
        create_token.body
    );

    let toggle = call(
        &node.router,
        "POST",
        &format!("/api/v1/api-tokens/{id}/actions/set-enabled"),
        Some("outsider"),
        Some(&json!({ "enabled": false })),
    )
    .await;
    assert_eq!(toggle.status, StatusCode::NOT_FOUND, "{}", toggle.body);
    assert_eq!(toggle.body["error"]["code"], "token_not_found");

    let missing = call(
        &node.router,
        "POST",
        "/api/v1/api-tokens/0192f6c4-5a1e-7000-8000-000000000099/actions/set-enabled",
        Some("outsider"),
        Some(&json!({ "enabled": false })),
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.body);
    assert_eq!(missing.body["error"]["code"], "token_not_found");
}

#[tokio::test]
async fn must_not_grant_a_scope_of_another_project() {
    let node = node().await;
    let refused = call(
        &node.router,
        "POST",
        &robots_uri(node.project.id),
        Some("proj-admin"),
        Some(&json!({
            "name": "cross",
            "scopes": [project_scope(node.other.id)],
        })),
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.body["error"]["code"], "invalid_input");
}

#[tokio::test]
async fn must_not_create_a_robot_with_a_token_instead_of_an_interactive_login() {
    let node = node().await;
    let refused = call(
        &node.router,
        "POST",
        &robots_uri(node.project.id),
        Some("admin-token"),
        Some(&json!({
            "name": "ci",
            "scopes": [project_scope(node.project.id)],
        })),
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
}

#[tokio::test]
async fn a_robot_list_still_answers_after_the_creator_account_is_gone() {
    let node = node().await;
    let uri = robots_uri(node.project.id);
    let created = call(
        &node.router,
        "POST",
        &uri,
        Some("proj-admin"),
        Some(&json!({
            "name": "ci",
            "scopes": [project_scope(node.project.id)],
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    UserRepo::delete(&node.store, node.creator_id)
        .await
        .expect("delete creator");

    let listed = call(&node.router, "GET", &uri, Some("maint"), None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(listed.body["items"][0]["owner"]["username"], "deleted");
    assert_eq!(
        listed.body["items"][0]["owner"]["id"],
        node.creator_id.to_string()
    );
}

fn recorded<'a>(events: &'a [AuditEvent], action: &str) -> Vec<&'a AuditEvent> {
    events
        .iter()
        .filter(|event| event.action == action)
        .collect()
}

async fn stored_robots(node: &Node) -> Vec<rustryx_core::robot::RobotToken> {
    RobotTokenRepo::list(
        &node.store,
        &RobotFilter {
            project: Some(node.project.id),
            ..RobotFilter::default()
        },
        &PageRequest {
            limit: 50,
            after: None,
        },
    )
    .await
    .expect("list")
    .items
}

#[tokio::test]
async fn a_taken_robot_name_is_already_exists() {
    let node = node().await;
    let uri = robots_uri(node.project.id);
    let body = json!({
        "name": "ci",
        "scopes": [project_scope(node.project.id)],
    });
    let created = call(&node.router, "POST", &uri, Some("admin"), Some(&body)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let again = call(&node.router, "POST", &uri, Some("admin"), Some(&body)).await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
    assert_eq!(again.body["error"]["code"], "already_exists");
}

#[tokio::test]
async fn creating_a_robot_writes_token_create_without_the_secret() {
    let node = node().await;
    let created = call(
        &node.router,
        "POST",
        &robots_uri(node.project.id),
        Some("admin"),
        Some(&json!({
            "name": "ci",
            "scopes": [project_scope(node.project.id)],
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let secret = created.body["secret"].as_str().expect("secret");
    let id = created.body["id"].as_str().expect("id");
    let events = node.store.audit_sink().events();
    let creates = recorded(&events, "token.create");
    assert_eq!(creates.len(), 1, "{events:?}");
    let event = creates[0];
    assert_eq!(event.target.as_deref(), Some(id));
    assert_eq!(event.project_id, Some(node.project.id));
    let detail = event.detail.to_string();
    assert!(!detail.contains(secret), "{detail}");
    assert_eq!(event.detail["name"], "robot+payments+ci");
}

#[tokio::test]
async fn set_enabled_writes_its_audit_record() {
    let node = node().await;
    let created = call(
        &node.router,
        "POST",
        &robots_uri(node.project.id),
        Some("admin"),
        Some(&json!({
            "name": "ci",
            "scopes": [project_scope(node.project.id)],
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = created.body["id"].as_str().expect("id").to_owned();

    let disabled = call(
        &node.router,
        "POST",
        &format!("/api/v1/api-tokens/{id}/actions/set-enabled"),
        Some("admin"),
        Some(&json!({ "enabled": false })),
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.body);

    let events = node.store.audit_sink().events();
    let toggles = recorded(&events, "token.set_enabled");
    assert_eq!(toggles.len(), 1, "{events:?}");
    assert_eq!(toggles[0].target.as_deref(), Some(id.as_str()));
    assert_eq!(toggles[0].project_id, Some(node.project.id));
    assert_eq!(toggles[0].detail["enabled"], false);
}

#[tokio::test]
async fn an_unrecorded_create_hides_the_secret_and_frees_the_name() {
    let node = node_with_audit_flag(true).await;
    let uri = robots_uri(node.project.id);
    let body = json!({
        "name": "ci",
        "scopes": [project_scope(node.project.id)],
    });
    let refused = call(&node.router, "POST", &uri, Some("admin"), Some(&body)).await;
    assert_eq!(
        refused.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        refused.body
    );
    assert_eq!(refused.body["error"]["code"], "store_unavailable");
    assert!(refused.body.get("secret").is_none(), "{}", refused.body);
    assert!(
        !refused.body.to_string().contains("ryx_"),
        "{}",
        refused.body
    );
    assert!(stored_robots(&node).await.is_empty());
    assert!(node.store.audit_sink().events().is_empty());

    node.audit_broken.store(false, Ordering::SeqCst);
    let created = call(&node.router, "POST", &uri, Some("admin"), Some(&body)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let secret = created.body["secret"].as_str().expect("secret");
    let accepted = call(&node.router, "GET", &uri, Some(secret), None).await;
    assert_ne!(
        accepted.status,
        StatusCode::UNAUTHORIZED,
        "the retried robot authenticates: {}",
        accepted.body
    );
}
