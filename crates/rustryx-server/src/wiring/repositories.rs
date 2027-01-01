//! `/api/v1/repositories`, `GET /api/v1/blob-stores` and `POST /api/v1/upstream-checks`.
//!
//! The list omits a repository of which the caller may browse nothing. Creating, changing and
//! deleting one needs `nx-admin`, and so do the two actions on the upstream of a proxy (the
//! manual block and the cache reset, `actions.rs`). The routes that change one are open to every
//! caller and check that themselves, because a caller who cannot see the repository gets the 404
//! of an unknown name and not 403.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::header::ETAG;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::{HeaderMap, HeaderValue, StatusCode};
use rustryx_api::{
    ApiError, ApiPath, ApiQuery, RateLimiter, RequestPrincipal, Requires, RouteModule, RouteSet,
};
use rustryx_blob::{DiskProbe, StatvfsProbe};
use rustryx_core::identity::Principal;
use rustryx_core::model::{RepoFormat, RepoType, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{
    AuditSink, BlobRepo, BlobStoreRepo, CleanupPolicyRepo, Clock, ComponentRepo, RbacChecker,
    RepositoryRepo, RoutingRuleRepo, ScanRepo,
};
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use serde::{Deserialize, Serialize};
use url::Url;

use super::if_match;
use super::store_health::StoreHealth;
use super::visibility::{Sight, require_admin, sight};

mod actions;
pub(super) mod changes;
mod create;
mod fields;
mod listing;
mod merge;
mod numbers;
mod patch;
mod probe;
pub(super) mod refusal;
mod remove;
mod stores;
mod upstreams;
mod view;

use fields::References;
use numbers::Counted;
pub use upstreams::Upstreams;
pub(super) use view::{RepositoryView, RepositoryViews};

/// Why the route table does not refuse the callers of PATCH, DELETE and the actions itself.
const CHANGE_REASON: &str =
    "needs nx-admin; the handler asks, so a caller who cannot see the repository gets 404";

/// Public URL and upstream rules the repository routes need.
pub struct RepoHttp {
    /// `server.base_url`.
    pub base_url: Option<Url>,
    /// When no base URL is set, client URLs use this scheme with the request host.
    pub require_https: bool,
    /// Global anonymous switch. A repository URL is anonymously readable only when this is on too.
    pub anonymous_enabled: bool,
    /// Same SSRF policy the format engine uses for upstream fetches.
    pub upstream: UpstreamUrlPolicy,
}

/// Routes for repositories and the blob store picker the create form needs.
pub struct RepositoriesModule {
    state: RepoApi,
}

impl RepositoriesModule {
    /// `base_url` is `server.base_url`. Without it, client URLs use the request host.
    #[must_use]
    pub fn new(
        repositories: Arc<dyn RepositoryRepo>,
        blob_stores: Arc<dyn BlobStoreRepo>,
        rbac: Arc<dyn RbacChecker>,
        audit: Arc<dyn AuditSink>,
        clock: Arc<dyn Clock>,
        http: RepoHttp,
    ) -> Self {
        let views = RepositoryViews {
            blob_stores: Arc::clone(&blob_stores),
            rbac,
            clock: Arc::clone(&clock),
            base_url: http.base_url,
            fallback_scheme: super::public_url::fallback_scheme(http.require_https),
            anonymous_enabled: http.anonymous_enabled,
            upstreams: None,
        };
        Self {
            state: RepoApi {
                repositories,
                blob_stores,
                views,
                audit,
                clock,
                upstream: http.upstream,
                references: References::default(),
                scans: None,
                blobs: None,
                disk_probe: Arc::new(StatvfsProbe),
                components: None,
                store_health: None,
                upstreams: None,
                probes: probe::limiter(),
            },
        }
    }

    /// The proxy side of the node: what it knows of the upstreams, and the request of an
    /// upstream check. Without it the upstream of a proxy reads `unknown` and a check is
    /// answered 503, so the composition root always passes the format engine.
    #[must_use]
    pub fn with_upstreams(mut self, upstreams: Arc<dyn Upstreams>) -> Self {
        self.state.views.upstreams = Some(Arc::clone(&upstreams));
        self.state.upstreams = Some(upstreams);
        self
    }

    /// Fills blob store usage from blob rows and, for a local store, the file system.
    #[must_use]
    pub fn with_blobs(mut self, blobs: Arc<dyn BlobRepo>) -> Self {
        self.state.blobs = Some(blobs);
        self
    }

    /// Replaces `statvfs` as the source of the disk numbers, so that a test does not depend on
    /// how full the disk of the machine is.
    #[cfg(test)]
    #[must_use]
    pub fn with_disk_probe(mut self, probe: Arc<dyn DiskProbe>) -> Self {
        self.state.disk_probe = probe;
        self
    }

    /// The objects a repository refers to by id. Without them no such id is known, so the routes
    /// refuse every one, and the composition root always passes them.
    #[must_use]
    pub fn with_references(
        mut self,
        cleanup_policies: Arc<dyn CleanupPolicyRepo>,
        routing_rules: Arc<dyn RoutingRuleRepo>,
    ) -> Self {
        self.state.references = References {
            cleanup_policies: Some(cleanup_policies),
            routing_rules: Some(routing_rules),
        };
        self
    }

    /// Checks how the blob stores are. Without it their state is `unknown`, so the composition
    /// root always passes it.
    #[must_use]
    pub fn with_store_health(mut self, health: Arc<StoreHealth>) -> Self {
        self.state.store_health = Some(health);
        self
    }

    /// Source of `include=stats` counters. Without it every counter reads zero, so the
    /// composition root always passes it.
    #[must_use]
    pub fn with_components(mut self, components: Arc<dyn ComponentRepo>) -> Self {
        self.state.components = Some(components);
        self
    }

    /// Counts repository health from stored findings. Without this, `include=stats` still
    /// returns zeros and `scanned: false`.
    #[must_use]
    #[allow(
        dead_code,
        reason = "the PostgreSQL store does not implement ScanRepo yet"
    )]
    pub fn with_scans(mut self, scans: Arc<dyn ScanRepo>) -> Self {
        self.state.scans = Some(scans);
        self
    }
}

impl RouteModule for RepositoriesModule {
    fn name(&self) -> &'static str {
        "repositories"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        let state = self.state.clone();
        let routes = routes
            .route(
                "/api/v1/repositories",
                Requires::Public,
                get(list).with_state(state.clone()),
            )
            .route(
                "/api/v1/repositories",
                Requires::Admin,
                post(create::create).with_state(state.clone()),
            )
            .route(
                "/api/v1/repositories/{name}",
                Requires::Public,
                get(get_one).with_state(state.clone()),
            )
            .route(
                "/api/v1/repositories/{name}",
                Requires::Delegated(CHANGE_REASON),
                axum::routing::patch(patch::patch)
                    .delete(remove::remove)
                    .with_state(state.clone()),
            )
            .route(
                "/api/v1/repositories/{name}/actions/set-blocked",
                Requires::Delegated(CHANGE_REASON),
                post(actions::set_blocked).with_state(state.clone()),
            )
            .route(
                "/api/v1/repositories/{name}/actions/invalidate-cache",
                Requires::Delegated(CHANGE_REASON),
                post(actions::invalidate_cache).with_state(state.clone()),
            )
            .route(
                "/api/v1/upstream-checks",
                Requires::Admin,
                post(probe::check).with_state(state.clone()),
            );
        stores::mount(routes, state)
    }
}

#[derive(Clone)]
struct RepoApi {
    repositories: Arc<dyn RepositoryRepo>,
    blob_stores: Arc<dyn BlobStoreRepo>,
    views: RepositoryViews,
    audit: Arc<dyn AuditSink>,
    clock: Arc<dyn Clock>,
    upstream: UpstreamUrlPolicy,
    references: References,
    scans: Option<Arc<dyn ScanRepo>>,
    blobs: Option<Arc<dyn BlobRepo>>,
    /// Reads the capacity of the disk under a local blob store.
    disk_probe: Arc<dyn DiskProbe>,
    components: Option<Arc<dyn ComponentRepo>>,
    store_health: Option<Arc<StoreHealth>>,
    upstreams: Option<Arc<dyn Upstreams>>,
    /// The limit of upstream checks by caller.
    probes: Arc<RateLimiter>,
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    format: Option<RepoFormat>,
    #[serde(default)]
    repo_type: Option<RepoType>,
    #[serde(default)]
    online: Option<bool>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    sort: Option<String>,
    #[serde(default)]
    include: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    blob_store: Option<String>,
}

#[derive(Serialize)]
pub(super) struct Page<T> {
    pub(super) items: Vec<T>,
    pub(super) next: Option<String>,
}

async fn list(
    State(api): State<RepoApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiQuery(query): ApiQuery<ListQuery>,
    headers: HeaderMap,
) -> Result<Json<Page<RepositoryView>>, ApiError> {
    let origin = api.views.public_origin(&headers)?;
    let (rows, next) = listing::visible(&api, &principal, &query).await?;
    let counted = if wants_stats(&query) {
        Some(Counted::of(&api, &rows).await?)
    } else {
        None
    };
    let mut items = Vec::with_capacity(rows.len());
    for (repository, sight) in &rows {
        let numbers = counted
            .as_ref()
            .map(|counted| counted.numbers(repository.id));
        items.push(
            api.views
                .view(&principal, repository, *sight, &origin, numbers)
                .await?,
        );
    }
    Ok(Json(Page { items, next }))
}

#[derive(Debug, Deserialize)]
struct NamePath {
    name: RepoName,
}

async fn get_one(
    State(api): State<RepoApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiPath(path): ApiPath<NamePath>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let origin = api.views.public_origin(&headers)?;
    let row = load_visible(&api, &principal, &path.name).await?;
    let counted = Counted::of(&api, std::slice::from_ref(&row)).await?;
    let (repository, sight) = row;
    let numbers = Some(counted.numbers(repository.id));
    let body = api
        .views
        .view(&principal, &repository, sight, &origin, numbers)
        .await?;
    Ok(tagged(StatusCode::OK, body, repository.version))
}

fn wants_stats(query: &ListQuery) -> bool {
    query
        .include
        .as_ref()
        .is_some_and(|value| value.split(',').any(|part| part.trim() == "stats"))
}

/// The first `limit` rows and the token of the page after them: the name of the last row.
pub(super) fn first_page(
    mut rows: Vec<(Repository, Sight)>,
    limit: usize,
) -> (Vec<(Repository, Sight)>, Option<String>) {
    let more = rows.len() > limit;
    rows.truncate(limit);
    let next = more
        .then(|| rows.last().map(|(last, _)| last.name.to_string()))
        .flatten();
    (rows, next)
}

/// 400 for an `after` this list did not hand out.
pub(super) fn invalid_page_token() -> ApiError {
    ApiError::bad_request(
        "invalid_page_token",
        "The page token is malformed or was issued for another request",
    )
}

/// The repository and how much of it the caller may browse. One of which nothing can be shown
/// answers 404, like one that does not exist.
async fn load_visible(
    api: &RepoApi,
    principal: &Principal,
    name: &RepoName,
) -> Result<(Repository, Sight), ApiError> {
    let Some(repository) = api.repositories.get_by_name(name).await? else {
        return Err(ApiError::route_not_found());
    };
    let Some(sight) = sight(api.views.rbac.as_ref(), principal, &repository).await? else {
        return Err(ApiError::route_not_found());
    };
    Ok((repository, sight))
}

/// A repository with its entity tag.
fn tagged(status: StatusCode, body: RepositoryView, version: i64) -> Response {
    let mut response = (status, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&if_match::version_tag(version)) {
        response.headers_mut().insert(ETAG, value);
    }
    response
}

/// The repository for a caller who changes or deletes it. The order of the refusals keeps the
/// secret of a hidden repository: who cannot see it learns nothing but 404.
async fn load_for_change(
    api: &RepoApi,
    principal: &Principal,
    name: &RepoName,
) -> Result<Repository, ApiError> {
    if principal.is_anonymous() && !api.views.anonymous_enabled {
        return Err(ApiError::unauthenticated());
    }
    let (repository, _) = load_visible(api, principal, name).await?;
    require_admin(api.views.rbac.as_ref(), principal).await?;
    Ok(repository)
}

#[cfg(test)]
mod actions_tests;
#[cfg(test)]
mod address_tests;
#[cfg(test)]
mod audit_tests;
#[cfg(test)]
mod edit_tests;
#[cfg(test)]
mod if_match_tests;
#[cfg(test)]
mod probe_tests;
#[cfg(test)]
mod remove_tests;
#[cfg(test)]
mod sight_tests;
#[cfg(test)]
mod store_filter_tests;
#[cfg(test)]
mod store_health_tests;
#[cfg(test)]
mod store_usage_tests;
#[cfg(test)]
mod view_tests;
#[cfg(test)]
pub(super) mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use axum::body::{Body, to_bytes};
    use http::StatusCode;
    use rustryx_api::{AppState, RouteModule, RouterBuilder};
    use rustryx_core::error::AuthError;
    use rustryx_core::identity::{
        AuthContext, AuthMethod, Credentials, Principal, RoleRef, UserSource,
    };
    use rustryx_core::ids::RoleId;
    use rustryx_core::ports::{AuditSink, Authenticator, BlobStoreRepo, Decision, RbacChecker};
    use rustryx_format_core::proxy::ssrf::{HostPattern, UpstreamUrlPolicy};
    use rustryx_testkit::MemStore;
    use serde_json::Value;
    use tower::ServiceExt;

    use super::RepositoriesModule;

    pub(in crate::wiring) struct Gate;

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
        router_over(&MemStore::with_builtin_roles().with_default_blob_store())
    }

    pub(super) fn router_over(store: &MemStore) -> axum::Router {
        router_auditing(store, Arc::new(store.audit_sink()))
    }

    pub(super) fn router_auditing(store: &MemStore, audit: Arc<dyn AuditSink>) -> axum::Router {
        router_storing(store, Arc::new(store.clone()), audit)
    }

    /// The router over `store`, except that blob store definitions go through `blob_stores`.
    pub(super) fn router_storing(
        store: &MemStore,
        blob_stores: Arc<dyn BlobStoreRepo>,
        audit: Arc<dyn AuditSink>,
    ) -> axum::Router {
        let module = RepositoriesModule::new(
            Arc::new(store.clone()),
            blob_stores,
            Arc::new(Gate),
            audit,
            Arc::new(rustryx_core::ports::SystemClock),
            super::RepoHttp {
                base_url: None,
                require_https: false,
                anonymous_enabled: false,
                upstream: UpstreamUrlPolicy {
                    http_hosts: vec![HostPattern::Exact("upstream.example".to_owned())],
                    ..UpstreamUrlPolicy::any_public()
                },
            },
        )
        .with_references(Arc::new(store.clone()), Arc::new(store.clone()))
        .with_components(Arc::new(store.clone()));
        router_with(Arc::new(module))
    }

    pub(in crate::wiring) fn router_with(module: Arc<dyn RouteModule>) -> axum::Router {
        let mut settings = rustryx_api::ApiSettings::default();
        settings.require_https = false;
        let state = AppState::unwired()
            .with_settings(settings)
            .with_authenticator(Arc::new(AdminPassword))
            .with_rbac(Arc::new(Gate));
        RouterBuilder::new(state).module(module).build()
    }

    async fn call(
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
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    fn store_id(value: &Value) -> String {
        value["items"][0]["id"]
            .as_str()
            .expect("store id")
            .to_owned()
    }

    #[tokio::test]
    async fn the_list_counts_what_a_repository_holds() {
        use rustryx_core::ids::{BlobId, RepositoryId};
        use rustryx_core::model::{NewAsset, NewComponent, RepoFormat};
        use rustryx_core::ports::{AssetRepo, ComponentRepo};
        use rustryx_testkit::fixtures::blob_record;

        let store = MemStore::with_builtin_roles().with_default_blob_store();
        let app = router_over(&store);
        let (_, stores) = call(&app, "GET", "/api/v1/blob-stores", None, true).await;
        let id = store_id(&stores);
        let body = format!(
            r#"{{"name":"raw-files","format":"raw","repo_type":"hosted","blob_store_id":"{id}"}}"#
        );
        let (status, created) = call(&app, "POST", "/api/v1/repositories", Some(&body), true).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let repository: RepositoryId = created["id"].as_str().expect("id").parse().expect("uuid");
        let component = ComponentRepo::find_or_create(
            &store,
            &NewComponent::new(repository, RepoFormat::Raw, "bundle"),
        )
        .await
        .expect("component");
        for (path, size) in [("bundle/a", 100_usize), ("bundle/b", 20)] {
            let mut asset = NewAsset::new(
                repository,
                path,
                "application/octet-stream",
                blob_record(&format!("k-{path}-{}", BlobId::generate()), &vec![0; size]),
            );
            asset.component_id = Some(component.id);
            AssetRepo::publish(&store, &asset).await.expect("publish");
        }

        let (status, page) = call(
            &app,
            "GET",
            "/api/v1/repositories?include=stats",
            None,
            true,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let stats = &page["items"][0]["stats"];
        assert_eq!(stats["component_count"], 1);
        assert_eq!(stats["asset_count"], 2);
        assert_eq!(stats["size_bytes"], 120);
    }

    #[tokio::test]
    async fn an_administrator_creates_a_hosted_repository_and_lists_it() {
        let app = router();
        let (status, stores) = call(&app, "GET", "/api/v1/blob-stores", None, true).await;
        assert_eq!(status, StatusCode::OK);
        let id = store_id(&stores);
        let body = format!(
            r#"{{"name":"maven-releases","format":"maven2","repo_type":"hosted","blob_store_id":"{id}","format_config":{{"version_policy":"release"}}}}"#
        );
        let (status, created) = call(&app, "POST", "/api/v1/repositories", Some(&body), true).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert_eq!(created["name"], "maven-releases");
        assert_eq!(created["write_policy"], "allow_once");
        assert_eq!(created["blob_store"]["name"], "default");
        assert!(
            created["url"]
                .as_str()
                .expect("url")
                .ends_with("/repository/maven-releases/")
        );
        let (status, page) = call(
            &app,
            "GET",
            "/api/v1/repositories?include=stats",
            None,
            true,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page["items"][0]["name"], "maven-releases");
        assert_eq!(page["items"][0]["stats"]["component_count"], 0);
        assert_eq!(page["items"][0]["health"]["scanned"], false);
        assert_eq!(page["items"][0]["health"]["critical"], 0);
        assert!(page["next"].is_null());
        let (status, hidden) = call(&app, "GET", "/api/v1/repositories", None, false).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(hidden["items"].as_array().map(Vec::len), Some(0));
    }

    #[tokio::test]
    async fn a_taken_name_is_already_exists_and_a_loopback_upstream_is_rejected() {
        let app = router();
        let (status, stores) = call(&app, "GET", "/api/v1/blob-stores", None, true).await;
        assert_eq!(status, StatusCode::OK);
        let id = store_id(&stores);
        let body = format!(
            r#"{{"name":"raw-hosted","format":"raw","repo_type":"hosted","blob_store_id":"{id}"}}"#
        );
        assert_eq!(
            call(&app, "POST", "/api/v1/repositories", Some(&body), true)
                .await
                .0,
            StatusCode::CREATED
        );
        let (status, again) = call(&app, "POST", "/api/v1/repositories", Some(&body), true).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(again["error"]["code"], "already_exists");
        let proxy = format!(
            r#"{{"name":"npm-proxy","format":"npm","repo_type":"proxy","blob_store_id":"{id}","proxy":{{"remote_url":"http://127.0.0.1/npm"}}}}"#
        );
        let (status, rejected) =
            call(&app, "POST", "/api/v1/repositories", Some(&proxy), true).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(rejected["error"]["code"], "upstream_url_rejected");
    }
}
