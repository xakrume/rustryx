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
use rustryx_core::ids::{ApiTokenId, BlobStoreId, RoleId, TaskDefinitionId, UserId};
use rustryx_core::model::{NewAsset, RepoFormat, RepoType};
use rustryx_core::ports::{
    AssetRepo, AuditSink, Authenticator, BlobStoreRepo, Decision, RbacChecker, RepositoryRepo,
    ResourceRef, TaskRunRepo, TokenRepo,
};
use rustryx_core::tasks::{NewTaskRun, TaskOutcome, TaskRunStatus, TaskTrigger};
use rustryx_testkit::fixtures::{blob_record, blob_store_def, repository};
use rustryx_testkit::{FixedClock, MemStore};
use serde_json::{Value, json};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

use super::{DashboardDeps, DashboardModule};
use crate::wiring::store_health::doubles::{Behaviour, healthy, with_store};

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
        store_health: healthy(Arc::new(FixedClock::new(NOW))),
        audit: shared(),
        task_runs: shared(),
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
    assert_eq!(body["storage"][0]["health"], "ok");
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
    assert!(body["failed_tasks"].is_null());
}

/// A store that is down is news for the page, not a part of the page that failed.
#[tokio::test]
async fn an_administrator_sees_which_blob_store_does_not_answer() {
    let store = stocked(&[]).await;
    let mut lost = blob_store_def();
    lost.id = BlobStoreId::generate();
    lost.name = "lost".to_owned();
    BlobStoreRepo::create(&store, &lost).await.expect("store");
    let clock = Arc::new(FixedClock::new(NOW));
    let deps = DashboardDeps {
        store_health: with_store(lost.id, Behaviour::Fails, clock),
        ..deps(&store)
    };
    let router = serve(deps, None);

    let (status, body) = summary(&router, Some(ADMIN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut seen: Vec<_> = body["storage"]
        .as_array()
        .expect("storage")
        .iter()
        .map(|row| (row["blob_store"].as_str(), row["health"].as_str()))
        .collect();
    seen.sort_unstable();
    assert_eq!(
        seen,
        [
            (Some("default"), Some("ok")),
            (Some("lost"), Some("unreachable"))
        ]
    );
    assert_eq!(body["degraded"], false);

    for who in [Some(READER), None] {
        let (_, body) = summary(&router, who).await;
        assert!(body["storage"].is_null(), "{who:?}");
    }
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

/// A stocked store on a clock the test moves, to end task runs at chosen instants. The summary
/// itself is always asked at [`NOW`].
struct Tasks {
    store: MemStore,
    clock: FixedClock,
    definition: TaskDefinitionId,
}

impl Tasks {
    async fn new() -> Self {
        let clock = FixedClock::new(NOW);
        let store = stocked(&[]).await.with_clock(Arc::new(clock.clone()));
        Self {
            store,
            clock,
            definition: TaskDefinitionId::generate(),
        }
    }

    /// Queues a run of `blob_gc` for `scope` and ends it at `at`. Returns its id.
    async fn ended(
        &self,
        scope: &str,
        at: OffsetDateTime,
        status: TaskRunStatus,
        error: Option<&str>,
    ) -> String {
        self.clock.set(at);
        let run = self.queued(scope).await;
        self.store
            .claim("node-a", &["blob_gc"], std::time::Duration::from_secs(60))
            .await
            .expect("claim")
            .expect("a queued run");
        let outcome = TaskOutcome {
            status,
            summary: json!({ "deleted_blobs": 3 }),
            error: error.map(str::to_owned),
        };
        assert!(
            self.store
                .finish(run.id, "node-a", &outcome)
                .await
                .expect("finish")
        );
        run.id.to_string()
    }

    async fn queued(&self, scope: &str) -> rustryx_core::tasks::TaskRun {
        let run = NewTaskRun {
            task_id: Some(self.definition),
            kind: "blob_gc".to_owned(),
            scope_key: scope.to_owned(),
            trigger: TaskTrigger::Schedule,
            dry_run: false,
            params: json!({}),
        };
        TaskRunRepo::enqueue(&self.store, &run)
            .await
            .expect("enqueue")
            .expect("no active run")
    }

    /// `failed_tasks` as `who` sees it.
    async fn seen_by(&self, who: Option<&str>) -> Value {
        let (status, body) = summary(&serve(deps(&self.store), None), who).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["failed_tasks"].clone()
    }

    /// The ids in `failed_tasks` as the administrator sees them, in order.
    async fn shown(&self) -> Vec<String> {
        self.seen_by(Some(ADMIN))
            .await
            .as_array()
            .expect("failed tasks")
            .iter()
            .map(|run| run["id"].as_str().expect("id").to_owned())
            .collect()
    }
}

#[tokio::test]
async fn an_administrator_sees_a_failed_task_run_with_its_error_code() {
    let tasks = Tasks::new().await;
    let id = tasks
        .ended(
            "default",
            NOW - Duration::hours(1),
            TaskRunStatus::Failed,
            Some("blob_store_unavailable"),
        )
        .await;
    assert_eq!(
        tasks.seen_by(Some(ADMIN)).await,
        json!([{
            "id": id,
            "task_id": tasks.definition,
            "status": "failed",
            "dry_run": false,
            "trigger": "schedule",
            "triggered_by": null,
            "node": "node-a",
            "queued_at": "2026-12-06T05:00:00Z",
            "started_at": "2026-12-06T05:00:00Z",
            "finished_at": "2026-12-06T05:00:00Z",
            "duration_ms": null,
            "summary": { "deleted_blobs": 3 },
            "error_code": "blob_store_unavailable",
            "log_available": true,
            "log_expires_at": null
        }])
    );
}

#[tokio::test]
async fn must_not_show_a_failure_after_which_the_same_task_succeeded() {
    let tasks = Tasks::new().await;
    let failed = TaskRunStatus::Failed;
    tasks
        .ended("fixed", NOW - Duration::hours(3), failed, Some("x"))
        .await;
    let broken = tasks
        .ended("broken", NOW - Duration::hours(2), failed, Some("x"))
        .await;
    assert_eq!(tasks.shown().await.len(), 2);
    tasks
        .ended(
            "fixed",
            NOW - Duration::hours(1),
            TaskRunStatus::Succeeded,
            None,
        )
        .await;
    assert_eq!(tasks.shown().await, [broken]);
}

#[tokio::test]
async fn a_failure_is_shown_for_seven_days() {
    let tasks = Tasks::new().await;
    let week_ago = NOW - Duration::days(7);
    let failed = TaskRunStatus::Failed;
    let recent = tasks.ended("recent", week_ago, failed, Some("x")).await;
    tasks
        .ended("old", week_ago - Duration::seconds(1), failed, Some("x"))
        .await;
    assert_eq!(tasks.shown().await, [recent]);
}

#[tokio::test]
async fn the_ten_newest_failures_are_shown_newest_first() {
    let tasks = Tasks::new().await;
    let mut newest_first = Vec::new();
    for age in 1..=11_i64 {
        let at = NOW - Duration::hours(age);
        let scope = format!("store-{age}");
        newest_first.push(
            tasks
                .ended(&scope, at, TaskRunStatus::Failed, Some("x"))
                .await,
        );
    }
    newest_first.truncate(10);
    assert_eq!(tasks.shown().await, newest_first);
}

#[tokio::test]
async fn must_not_show_failed_tasks_to_a_caller_who_is_not_an_administrator() {
    let tasks = Tasks::new().await;
    tasks
        .ended("default", NOW, TaskRunStatus::Failed, Some("x"))
        .await;
    for who in [Some(READER), None] {
        assert!(tasks.seen_by(who).await.is_null(), "{who:?}");
    }
}
