//! The read routes the web UI opens from the menu, plus personal tokens.
//!
//! Lists come from the metadata store. Cleanup policies, tasks and audit events
//! answer an empty page until those stores are mounted here: the page renders
//! its empty state instead of `route_not_found`.
//!
//! This file holds the module, its route table and the reads of the node itself (system info and
//! status, formats, provider details, component search). Each area that gets its own changes is a
//! file below: `users`, `roles` (with the privileges), `content_selectors`, `routing_rules`,
//! `anonymous_access`, `idp_mappings` and `tokens`. What several of them use stays here.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::routing::get;
use rustryx_api::{
    AdminGrant, ApiError, ApiQuery, Authorized, RequestPrincipal, Requires, RouteModule, RouteSet,
    read_only_state,
};
use rustryx_core::identity::{Action, Principal, UserSource};
use rustryx_core::ids::RepositoryId;
use rustryx_core::model::{RepoFormat, Repository};
use rustryx_core::ports::{
    AuditSink, BlobStoreRepo, Clock, ComponentFilter, ComponentRepo, Decision, IdpMappingRepo,
    PageRequest, PrivilegeRepo, RbacChecker, RepositoryRepo, ResourceRef, RoleRepo,
    RoutingRuleRepo, SecretView, SelectorRepo, SystemConfigRepo, TokenRepo, UserRepo,
};
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

mod anonymous_access;
mod content_selectors;
mod idp_mappings;
mod roles;
mod routing_rules;
mod tokens;
mod users;

pub(super) use tokens::token_is_active;

/// Ports the menu routes read.
pub struct CatalogDeps {
    /// Accounts.
    pub users: Arc<dyn UserRepo>,
    /// Roles.
    pub roles: Arc<dyn RoleRepo>,
    /// Privileges.
    pub privileges: Arc<dyn PrivilegeRepo>,
    /// Content selectors.
    pub selectors: Arc<dyn SelectorRepo>,
    /// Personal tokens.
    pub tokens: Arc<dyn TokenRepo>,
    /// Group mappings.
    pub mappings: Arc<dyn IdpMappingRepo>,
    /// Repositories.
    pub repositories: Arc<dyn RepositoryRepo>,
    /// Routing rules.
    pub routing_rules: Arc<dyn RoutingRuleRepo>,
    /// Components for search.
    pub components: Arc<dyn ComponentRepo>,
    /// Clock for new tokens.
    pub clock: Arc<dyn Clock>,
    /// `token.create`.
    pub audit: Arc<dyn AuditSink>,
    /// Decides which repositories a search caller may browse.
    pub rbac: Arc<dyn RbacChecker>,
    /// Runtime settings, including the write freeze.
    pub config: Arc<dyn SystemConfigRepo>,
    /// Blob store definitions.
    pub blob_stores: Arc<dyn BlobStoreRepo>,
    /// Metadata pool for the scheduler counts.
    pub pool: sqlx::PgPool,
    /// `database.sealing_key` is set. The key is not stored here.
    pub sealing_key_configured: bool,
    /// Host name, read once when the process starts.
    pub node: String,
    /// `auth.anonymous_enabled`.
    pub anonymous_enabled: bool,
}

/// Menu and account routes.
pub struct CatalogModule {
    state: CatalogApi,
}

impl CatalogModule {
    /// Builds the module.
    #[must_use]
    pub fn new(deps: CatalogDeps) -> Self {
        Self {
            state: CatalogApi {
                users: deps.users,
                roles: deps.roles,
                privileges: deps.privileges,
                selectors: deps.selectors,
                tokens: deps.tokens,
                mappings: deps.mappings,
                repositories: deps.repositories,
                routing_rules: deps.routing_rules,
                components: deps.components,
                clock: deps.clock,
                audit: deps.audit,
                rbac: deps.rbac,
                config: deps.config,
                blob_stores: deps.blob_stores,
                pool: deps.pool,
                sealing_key_configured: deps.sealing_key_configured,
                node: deps.node,
                anonymous_enabled: deps.anonymous_enabled,
            },
        }
    }
}

impl RouteModule for CatalogModule {
    fn name(&self) -> &'static str {
        "catalog"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        let state = self.state.clone();
        routes
            .route(
                "/api/v1/system/info",
                Requires::Public,
                get(system_info).with_state(state.clone()),
            )
            .route(
                "/api/v1/formats",
                Requires::Public,
                get(formats).with_state(state.clone()),
            )
            .route(
                "/api/v1/system/status",
                Requires::Admin,
                get(system_status).with_state(state.clone()),
            )
            .route(
                "/api/v1/users",
                Requires::Admin,
                get(users::users).with_state(state.clone()),
            )
            .route(
                "/api/v1/roles",
                Requires::Admin,
                get(roles::roles).with_state(state.clone()),
            )
            .route(
                "/api/v1/privileges",
                Requires::Admin,
                get(roles::privileges).with_state(state.clone()),
            )
            .route(
                "/api/v1/content-selectors",
                Requires::Admin,
                get(content_selectors::selectors).with_state(state.clone()),
            )
            .route(
                "/api/v1/routing-rules",
                Requires::Admin,
                get(routing_rules::routing_rules).with_state(state.clone()),
            )
            .route(
                "/api/v1/anonymous-access",
                Requires::Admin,
                get(anonymous_access::anonymous_access).with_state(state.clone()),
            )
            .route(
                "/api/v1/auth/providers/details",
                Requires::Admin,
                get(providers).with_state(state.clone()),
            )
            .route(
                "/api/v1/idp-group-mappings",
                Requires::Admin,
                get(idp_mappings::mappings).with_state(state.clone()),
            )
            .route(
                "/api/v1/search/components",
                Requires::Public,
                get(search_components).with_state(state.clone()),
            )
            .route(
                "/api/v1/search/assets",
                Requires::Public,
                get(empty_page).with_state(state.clone()),
            )
            .route(
                "/api/v1/me/tokens",
                Requires::Interactive,
                get(tokens::my_tokens)
                    .post(tokens::create_token)
                    .with_state(state),
            )
    }
}

#[derive(Clone)]
struct CatalogApi {
    users: Arc<dyn UserRepo>,
    roles: Arc<dyn RoleRepo>,
    privileges: Arc<dyn PrivilegeRepo>,
    selectors: Arc<dyn SelectorRepo>,
    tokens: Arc<dyn TokenRepo>,
    mappings: Arc<dyn IdpMappingRepo>,
    repositories: Arc<dyn RepositoryRepo>,
    routing_rules: Arc<dyn RoutingRuleRepo>,
    components: Arc<dyn ComponentRepo>,
    clock: Arc<dyn Clock>,
    audit: Arc<dyn AuditSink>,
    rbac: Arc<dyn RbacChecker>,
    config: Arc<dyn SystemConfigRepo>,
    blob_stores: Arc<dyn BlobStoreRepo>,
    pool: sqlx::PgPool,
    sealing_key_configured: bool,
    node: String,
    anonymous_enabled: bool,
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    provider: Option<String>,
}

async fn system_info(State(api): State<CatalogApi>) -> Json<Value> {
    let (banner, dismissible) = match api.config.get("system.banner", SecretView::Mask).await {
        Ok(Some(entry)) => maintenance_notice(&entry.value),
        _ => (None, false),
    };
    Json(json!({
        "name": "rustryx",
        "version": env!("CARGO_PKG_VERSION"),
        "license": "MIT",
        "build": super::build_info::build(),
        "supply_chain": { "sbom_url": null, "signature_hint": null },
        "third_party_licenses_url": null,
        "banner": banner,
        "banner_dismissible": dismissible
    }))
}

/// Plain text from `system.banner`. A string is not dismissible. An object may set
/// `dismissible`. Empty text is no banner. Longer text is cut at 500 characters.
fn maintenance_notice(value: &Value) -> (Option<String>, bool) {
    let (text, dismissible) = if let Some(text) = value.as_str() {
        (text, false)
    } else {
        (
            value.get("text").and_then(Value::as_str).unwrap_or(""),
            value
                .get("dismissible")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        )
    };
    let text: String = text.trim().chars().take(500).collect();
    if text.is_empty() {
        (None, false)
    } else {
        (Some(text), dismissible)
    }
}

async fn formats() -> Json<Value> {
    let items: Vec<Value> = RepoFormat::ALL
        .iter()
        .copied()
        .map(|format| {
            json!({
                "format": format.as_str(),
                "label": format_label(format),
                "supports": { "hosted": true, "proxy": true, "group": true },
                "default_write_policy": "allow_once",
                "uploadable_in_ui": super::upload_schema::uploadable_in_ui(format),
                "cleanup_criteria": [],
                "config_schema": {},
                "client_ids": []
            })
        })
        .collect();
    Json(json!({ "items": items }))
}

async fn system_status(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
) -> Result<Json<Value>, ApiError> {
    let frozen = read_only_state(api.config.as_ref()).await?;
    let mut stores = match api.blob_stores.list().await {
        Ok(stores) => Some(
            stores
                .into_iter()
                .map(|store| super::node_status::StoreQuota {
                    name: store.name,
                    quota_bytes: store.quota_bytes,
                    blob_count: None,
                    used_bytes: None,
                })
                .collect::<Vec<_>>(),
        ),
        Err(_) => None,
    };
    if let Some(stores) = stores.as_mut() {
        super::node_status::measure_stores(&api.pool, stores).await;
    }
    let scheduler = super::node_status::scheduler(&api.pool).await;
    let mut usage = super::node_status::usage(&api.pool).await;
    if let Ok(Some(entry)) = api
        .config
        .get("system.usage_thresholds", SecretView::Mask)
        .await
        && let Ok(limits) = serde_json::from_value::<UsageThresholds>(entry.value)
    {
        usage.component_warn_at = limits.components;
        usage.request_warn_at = limits.requests_per_day;
    }
    let processors = std::thread::available_parallelism()
        .ok()
        .map(std::num::NonZero::get);
    Ok(Json(super::node_status::document(
        super::node_status::Facts {
            now: api.clock.now(),
            node: &api.node,
            processors,
            sealing_key_configured: api.sealing_key_configured,
            stores: stores.as_deref(),
            scheduler,
            frozen: &frozen,
            usage,
        },
    )))
}

async fn empty_page(_proof: Authorized<AdminGrant>) -> Json<Value> {
    Json(json!({ "items": [], "next": null }))
}

async fn providers(_proof: Authorized<AdminGrant>) -> Json<Value> {
    Json(json!({
        "source": "file",
        "editable": false,
        "local": {
            "min_password_length": 12,
            "max_password_length": 1024,
            "lockout_threshold": 5,
            "max_lockout_secs": 1800
        },
        "ldap": {
            "enabled": false,
            "url": null,
            "starttls": false,
            "admin_groups": [],
            "bind_password_set": false
        },
        "oidc": {
            "enabled": false,
            "client_secret_set": false,
            "scopes": [],
            "groups_claim": "groups",
            "admin_groups": [],
            "discovery": {
                "loaded": false,
                "reachable": false,
                "last_success_at": null,
                "jwks_keys": 0
            }
        }
    }))
}

/// Ids of the repositories among `repos` that the caller may browse.
async fn browsable_ids(
    api: &CatalogApi,
    principal: &Principal,
    repos: &[Repository],
) -> Result<Vec<RepositoryId>, ApiError> {
    if api.rbac.is_admin(principal).await.map_err(ApiError::from)? {
        return Ok(repos.iter().map(|repository| repository.id).collect());
    }
    let mut allowed = Vec::new();
    for repository in repos {
        let resource = ResourceRef::for_repository(repository, "");
        let decision = api
            .rbac
            .check(principal, Action::Browse, &resource)
            .await
            .map_err(ApiError::from)?;
        if matches!(decision, Decision::Allow) {
            allowed.push(repository.id);
        }
    }
    Ok(allowed)
}

async fn search_components(
    State(api): State<CatalogApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiQuery(query): ApiQuery<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    let repos = api.repositories.list().await?;
    // Only repositories the caller may browse are searched. The restriction is part of the
    // query, so a page is full and its token does not tell how many hidden components match.
    let within = browsable_ids(&api, &principal, &repos).await?;
    let page = api
        .components
        .list_within(
            &within,
            &ComponentFilter {
                repository_id: None,
                group_id: None,
                name: None,
                version: None,
                query: query.q.or(query.repository),
            },
            &PageRequest {
                limit: query.limit.unwrap_or(50).clamp(1, 200),
                after: query.after,
            },
        )
        .await?;
    let visible = page.items;
    let ids: Vec<_> = visible.iter().map(|component| component.id).collect();
    let stats = api.components.component_stats(&ids).await?;
    let items: Vec<Value> = visible
        .into_iter()
        .map(|component| {
            let counted = stats.get(&component.id).copied().unwrap_or_default();
            let name = repos
                .iter()
                .find(|repository| repository.id == component.repository_id)
                .map(|repository| repository.name.to_string())
                .unwrap_or_default();
            json!({
                "id": component.id.to_string(),
                "repository_id": component.repository_id.to_string(),
                "format": component.format.as_str(),
                "group_id": component.group_id,
                "name": component.name,
                "version": component.version,
                "created_at": stamp(component.created_at),
                "updated_at": stamp(component.updated_at),
                "repository": name,
                "asset_count": counted.assets,
                "size_bytes": counted.size_bytes,
                "attributes_summary": {}
            })
        })
        .collect();
    Ok(Json(json!({ "items": items, "next": page.next })))
}

fn source_name(source: UserSource) -> &'static str {
    match source {
        UserSource::Local => "local",
        UserSource::Ldap => "ldap",
        UserSource::Oidc => "oidc",
    }
}

fn format_label(format: RepoFormat) -> &'static str {
    match format {
        RepoFormat::Maven2 => "Maven 2",
        RepoFormat::Npm => "npm",
        RepoFormat::Pypi => "PyPI",
        RepoFormat::Docker => "Docker",
        RepoFormat::Oci => "OCI",
        RepoFormat::Helm => "Helm",
        RepoFormat::Raw => "Raw",
        RepoFormat::Pub => "Dart pub",
        RepoFormat::Rpm => "RPM (yum, dnf)",
        RepoFormat::Apt => "APT",
        RepoFormat::Apk => "APK (Alpine)",
        _ => "Other",
    }
}

#[derive(Debug, Deserialize, Default)]
struct UsageThresholds {
    #[serde(default)]
    components: Option<u64>,
    #[serde(default)]
    requests_per_day: Option<u64>,
}

fn stamp(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).unwrap_or_else(|_| String::new())
}

#[cfg(test)]
mod route_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_plain_banner_cannot_be_closed_and_an_empty_one_is_absent() {
        assert_eq!(
            maintenance_notice(&json!("  window on Friday  ")),
            (Some("window on Friday".to_owned()), false)
        );
        assert_eq!(maintenance_notice(&json!("   ")), (None, false));
        assert_eq!(maintenance_notice(&json!(null)), (None, false));
    }

    #[test]
    fn a_notice_may_say_that_it_can_be_closed() {
        assert_eq!(
            maintenance_notice(&json!({"text": "window", "dismissible": true})),
            (Some("window".to_owned()), true)
        );
        assert_eq!(
            maintenance_notice(&json!({"text": "window"})),
            (Some("window".to_owned()), false)
        );
    }
}
