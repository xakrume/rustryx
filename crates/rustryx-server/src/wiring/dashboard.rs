//! `GET /api/v1/dashboard/summary`: the numbers on the home page.
//!
//! The route is open to every caller, the numbers are not. The repository counts cover the
//! repositories in which the caller may browse at least something, the same rule as the
//! repository list. Storage, recent activity, the failing tasks and the setup checklist are for
//! administrators (`nx-admin`), checked against the role, not against "is signed in": the audit
//! log must not reach an ordinary account.
//!
//! A widget of an administrator whose store does not answer is null, the failure goes to the
//! log and `degraded` is true; the rest of the page is still served, because the page matters
//! most when something is broken. `degraded` is null for everyone else, which is how a client
//! tells a widget that failed from one the caller may not see. The repository list and the
//! checks of the caller's rights are not widgets: without them the call fails.
//!
//! In the checklist, `set_base_url` is done when `server.base_url` is configured, and
//! `create_token` when the calling administrator owns an active API token.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::routing::get;
use rustryx_api::{ApiError, RequestPrincipal, Requires, RouteModule, RouteSet};
use rustryx_core::error::StoreError;
use rustryx_core::identity::Principal;
use rustryx_core::model::Repository;
use rustryx_core::ports::{
    AuditQuery, AuditReadRepo, BlobRepo, BlobStoreRepo, Clock, PageRequest, RbacChecker,
    RepositoryRepo, TaskRunRepo, TokenRepo,
};
use serde_json::{Map, Value, json};
use time::Duration;

use super::audit_log::event_view;
use super::catalog::token_is_active;
use super::ops::task_run_json;
use super::store_health::StoreHealth;
use super::visibility::{Sight, sights};

/// Newest audit events shown on the home page.
const RECENT_EVENTS: u32 = 10;

/// Failing tasks shown on the home page.
const FAILED_TASKS: u32 = 10;

/// How long a failure stays on the home page when its task does not run again.
const FAILED_TASKS_WINDOW: Duration = Duration::days(7);

/// Ports the summary reads.
pub struct DashboardDeps {
    /// Repositories.
    pub repositories: Arc<dyn RepositoryRepo>,
    /// Blob store definitions.
    pub blob_stores: Arc<dyn BlobStoreRepo>,
    /// Blob rows, for the space each store holds.
    pub blobs: Arc<dyn BlobRepo>,
    /// How the blob stores are.
    pub store_health: Arc<StoreHealth>,
    /// Audit log, read side.
    pub audit: Arc<dyn AuditReadRepo>,
    /// Task runs, for the tasks that are failing.
    pub task_runs: Arc<dyn TaskRunRepo>,
    /// API tokens, for the setup checklist.
    pub tokens: Arc<dyn TokenRepo>,
    /// Decides who is an administrator.
    pub rbac: Arc<dyn RbacChecker>,
    /// Tells whether a token has expired.
    pub clock: Arc<dyn Clock>,
    /// `server.base_url` is set.
    pub base_url_configured: bool,
}

/// The dashboard route.
pub struct DashboardModule {
    state: DashboardApi,
}

impl DashboardModule {
    /// Builds the module.
    #[must_use]
    pub fn new(deps: DashboardDeps) -> Self {
        Self {
            state: DashboardApi {
                repositories: deps.repositories,
                blob_stores: deps.blob_stores,
                blobs: deps.blobs,
                store_health: deps.store_health,
                audit: deps.audit,
                task_runs: deps.task_runs,
                tokens: deps.tokens,
                rbac: deps.rbac,
                clock: deps.clock,
                base_url_configured: deps.base_url_configured,
            },
        }
    }
}

impl RouteModule for DashboardModule {
    fn name(&self) -> &'static str {
        "dashboard"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        routes.route(
            "/api/v1/dashboard/summary",
            Requires::Public,
            get(summary).with_state(self.state.clone()),
        )
    }
}

#[derive(Clone)]
struct DashboardApi {
    repositories: Arc<dyn RepositoryRepo>,
    blob_stores: Arc<dyn BlobStoreRepo>,
    blobs: Arc<dyn BlobRepo>,
    store_health: Arc<StoreHealth>,
    audit: Arc<dyn AuditReadRepo>,
    task_runs: Arc<dyn TaskRunRepo>,
    tokens: Arc<dyn TokenRepo>,
    rbac: Arc<dyn RbacChecker>,
    clock: Arc<dyn Clock>,
    base_url_configured: bool,
}

async fn summary(
    State(api): State<DashboardApi>,
    RequestPrincipal(principal): RequestPrincipal,
) -> Result<Json<Value>, ApiError> {
    let repositories = api.repositories.list().await?;
    // The checklist is about the node, so it asks the whole list, before the caller's share.
    let has_repository = !repositories.is_empty();
    let seen = sights(api.rbac.as_ref(), &principal, repositories).await?;
    let admin = api
        .rbac
        .is_admin(&principal)
        .await
        .map_err(ApiError::from)?;
    let widgets = if admin {
        Some(AdminWidgets::read(&api, &principal, has_repository).await)
    } else {
        None
    };
    let degraded = widgets.as_ref().map(AdminWidgets::any_failed);
    let widgets = widgets.unwrap_or_default();
    Ok(Json(json!({
        "public_only": principal.is_anonymous(),
        "repositories": repository_counts(&seen),
        "storage": widgets.storage,
        "recent_activity": widgets.recent_activity,
        "failed_tasks": widgets.failed_tasks,
        "setup_checklist": widgets.setup_checklist,
        "degraded": degraded
    })))
}

/// What only an administrator sees. `None` is a widget that failed.
#[derive(Default)]
struct AdminWidgets {
    storage: Option<Value>,
    recent_activity: Option<Value>,
    failed_tasks: Option<Value>,
    setup_checklist: Option<Value>,
}

impl AdminWidgets {
    async fn read(api: &DashboardApi, principal: &Principal, has_repository: bool) -> Self {
        Self {
            storage: or_log("storage", storage(api).await),
            recent_activity: or_log("recent_activity", recent_activity(api).await),
            failed_tasks: or_log("failed_tasks", failed_tasks(api).await),
            setup_checklist: or_log(
                "setup_checklist",
                setup_checklist(api, principal, has_repository).await,
            ),
        }
    }

    fn any_failed(&self) -> bool {
        [
            &self.storage,
            &self.recent_activity,
            &self.failed_tasks,
            &self.setup_checklist,
        ]
        .into_iter()
        .any(Option::is_none)
    }
}

/// The widget, or `None` with the cause in the log: the answer does not carry it.
fn or_log(widget: &'static str, read: Result<Value, StoreError>) -> Option<Value> {
    read.inspect_err(|error| {
        let cause: &(dyn std::error::Error + 'static) = error;
        tracing::error!(
            widget,
            error = cause,
            "a home page widget could not be read"
        );
    })
    .ok()
}

/// The counts of the repositories the caller sees. One seen in part counts like any other: the
/// repository list shows it too.
fn repository_counts(seen: &[(Repository, Sight)]) -> Value {
    let mut by_format = Map::new();
    let mut by_type = Map::new();
    let mut offline = 0_u64;
    for (repository, _) in seen {
        if !repository.online {
            offline += 1;
        }
        bump(&mut by_format, repository.format.as_str());
        bump(&mut by_type, repository.repo_type.as_str());
    }
    json!({
        "total": seen.len(),
        "offline": offline,
        "by_format": by_format,
        "by_type": by_type
    })
}

/// One row per blob store with the space its blob rows hold and its health, the same values
/// `GET /api/v1/blob-stores` reports. One store whose space cannot be read fails the widget: a
/// list without it would look complete. A store that does not pass its health check does not:
/// that is what its row says.
async fn storage(api: &DashboardApi) -> Result<Value, StoreError> {
    let stores = api.blob_stores.list().await?;
    let mut used = Vec::with_capacity(stores.len());
    for store in &stores {
        used.push(api.blobs.used_bytes_by_store(store.id).await?);
    }
    let health = api
        .store_health
        .check_all(stores.iter().map(|store| store.id))
        .await;
    let rows = stores
        .iter()
        .zip(used)
        .zip(health)
        .map(|((store, used_bytes), health)| {
            json!({
                "blob_store": store.name,
                "used_bytes": used_bytes,
                "quota_bytes": store.quota_bytes,
                "health": health.state
            })
        })
        .collect();
    Ok(Value::Array(rows))
}

async fn recent_activity(api: &DashboardApi) -> Result<Value, StoreError> {
    let page = api
        .audit
        .query(
            &AuditQuery::new(),
            &PageRequest {
                limit: RECENT_EVENTS,
                after: None,
            },
        )
        .await?;
    Ok(Value::Array(
        page.items.into_iter().map(event_view).collect(),
    ))
}

/// The tasks whose latest finished run failed, not every failure: one that was followed by a
/// success needs no attention.
async fn failed_tasks(api: &DashboardApi) -> Result<Value, StoreError> {
    let since = api.clock.now() - FAILED_TASKS_WINDOW;
    let runs = api.task_runs.failing(since, FAILED_TASKS).await?;
    Ok(Value::Array(runs.iter().map(task_run_json).collect()))
}

/// The setup steps of the node, and of the calling administrator for the token.
async fn setup_checklist(
    api: &DashboardApi,
    principal: &Principal,
    has_repository: bool,
) -> Result<Value, StoreError> {
    let has_token = has_active_token(api, principal).await?;
    // The settings page shows the base URL and says where it is set.
    Ok(json!([
        { "id": "create_blob_store", "done": true, "link": "/admin/blob-stores" },
        { "id": "create_repository", "done": has_repository, "link": "/repositories" },
        { "id": "set_base_url", "done": api.base_url_configured, "link": "/admin/settings" },
        { "id": "create_token", "done": has_token, "link": "/me/tokens" }
    ]))
}

/// Whether the caller owns an API token that works now. A caller without an account has none.
async fn has_active_token(api: &DashboardApi, principal: &Principal) -> Result<bool, StoreError> {
    let Some(user_id) = principal.user_id else {
        return Ok(false);
    };
    let now = api.clock.now();
    let tokens = api.tokens.list_for_user(user_id).await?;
    Ok(tokens.iter().any(|token| token_is_active(token, now)))
}

fn bump(map: &mut Map<String, Value>, key: &str) {
    let count = map.get(key).and_then(Value::as_u64).unwrap_or(0) + 1;
    map.insert(key.to_owned(), json!(count));
}

#[cfg(test)]
mod failure_tests;
#[cfg(test)]
mod sight_tests;
#[cfg(test)]
mod tests;
