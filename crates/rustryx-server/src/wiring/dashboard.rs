//! `GET /api/v1/dashboard/summary`: the numbers on the home page.
//!
//! Repository counts are open to every caller. Storage, recent activity and the setup
//! checklist are for administrators (`nx-admin`), checked against the role, not against
//! "is signed in": the audit log must not reach an ordinary account.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::routing::get;
use rustryx_api::{ApiError, RequestPrincipal, Requires, RouteModule, RouteSet};
use rustryx_core::ports::{
    AuditQuery, AuditReadRepo, BlobRepo, BlobStoreRepo, PageRequest, RbacChecker, RepositoryRepo,
};
use serde_json::{Map, Value, json};

use super::audit_log::event_view;

/// Newest audit events shown on the home page.
const RECENT_EVENTS: u32 = 10;

/// Ports the summary reads.
pub struct DashboardDeps {
    /// Repositories.
    pub repositories: Arc<dyn RepositoryRepo>,
    /// Blob store definitions.
    pub blob_stores: Arc<dyn BlobStoreRepo>,
    /// Blob rows, for the space each store holds.
    pub blobs: Arc<dyn BlobRepo>,
    /// Audit log, read side.
    pub audit: Arc<dyn AuditReadRepo>,
    /// Decides who is an administrator.
    pub rbac: Arc<dyn RbacChecker>,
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
                audit: deps.audit,
                rbac: deps.rbac,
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
    audit: Arc<dyn AuditReadRepo>,
    rbac: Arc<dyn RbacChecker>,
}

async fn summary(
    State(api): State<DashboardApi>,
    RequestPrincipal(principal): RequestPrincipal,
) -> Result<Json<Value>, ApiError> {
    let repos = api.repositories.list().await?;
    let mut by_format = Map::new();
    let mut by_type = Map::new();
    let mut offline = 0_u64;
    for repository in &repos {
        if !repository.online {
            offline += 1;
        }
        bump(&mut by_format, repository.format.as_str());
        bump(&mut by_type, repository.repo_type.as_str());
    }
    let admin = api
        .rbac
        .is_admin(&principal)
        .await
        .map_err(ApiError::from)?;
    let (storage, recent_activity) = if admin {
        (
            Some(storage(&api).await?),
            Some(recent_activity(&api).await?),
        )
    } else {
        (None, None)
    };
    Ok(Json(json!({
        "public_only": principal.is_anonymous(),
        "repositories": {
            "total": repos.len(),
            "offline": offline,
            "by_format": by_format,
            "by_type": by_type
        },
        "storage": storage,
        "recent_activity": recent_activity,
        "failed_tasks": if admin { json!([]) } else { Value::Null },
        "setup_checklist": if admin {
            json!([
                { "id": "create_blob_store", "done": true, "link": "/admin/blob-stores" },
                { "id": "create_repository", "done": !repos.is_empty(), "link": "/repositories" },
                { "id": "set_base_url", "done": false, "link": "/admin/system/status" },
                { "id": "create_token", "done": false, "link": "/me/tokens" }
            ])
        } else {
            Value::Null
        },
        "degraded": if admin { json!(false) } else { Value::Null }
    })))
}

/// One row per blob store with the space its blob rows hold, the same number
/// `GET /api/v1/blob-stores` reports.
async fn storage(api: &DashboardApi) -> Result<Value, ApiError> {
    let mut rows = Vec::new();
    for store in api.blob_stores.list().await? {
        let used_bytes = api.blobs.used_bytes_by_store(store.id).await?;
        rows.push(json!({
            "blob_store": store.name,
            "used_bytes": used_bytes,
            "quota_bytes": store.quota_bytes,
            "health": "ok"
        }));
    }
    Ok(Value::Array(rows))
}

async fn recent_activity(api: &DashboardApi) -> Result<Value, ApiError> {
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

fn bump(map: &mut Map<String, Value>, key: &str) {
    let count = map.get(key).and_then(Value::as_u64).unwrap_or(0) + 1;
    map.insert(key.to_owned(), json!(count));
}

#[cfg(test)]
mod tests;
