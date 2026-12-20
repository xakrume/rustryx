//! `GET /api/v1/repositories/{name}/tree` and `GET /api/v1/components`.
//!
//! The tree is one folder level. A proxy shows cached assets only, so a proxy that
//! has not been read yet is an empty folder, not a 404. Docker and OCI have no
//! path tree: `409 unsupported_for_format`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::{HeaderMap, StatusCode};
use rustryx_api::{ApiError, ApiPath, ApiQuery, RequestPrincipal, Requires, RouteModule, RouteSet};
use rustryx_core::error::StoreError;
use rustryx_core::identity::{Action, Principal};
use rustryx_core::ids::ComponentId;
use rustryx_core::model::{Asset, Component, RepoFormat, RepoType, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{
    AssetRepo, ComponentFilter, ComponentRepo, ContentStats, Decision, PageRequest, RbacChecker,
    RepositoryRepo, ResourceRef,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

const ASSET_PAGE: u32 = 500;
const ASSET_CAP: usize = 2_000;

/// Browse routes over the metadata store.
pub struct BrowseModule {
    state: BrowseApi,
}

impl BrowseModule {
    /// `repositories` decides visibility. `assets` and `components` are what a folder lists.
    #[must_use]
    pub fn new(
        repositories: Arc<dyn RepositoryRepo>,
        assets: Arc<dyn AssetRepo>,
        components: Arc<dyn ComponentRepo>,
        rbac: Arc<dyn RbacChecker>,
        http: crate::wiring::client_setup::SetupHttp,
    ) -> Self {
        Self {
            state: BrowseApi {
                repositories,
                assets,
                components,
                rbac,
                http,
            },
        }
    }
}

impl RouteModule for BrowseModule {
    fn name(&self) -> &'static str {
        "browse"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        let state = self.state.clone();
        routes
            .route(
                "/api/v1/repositories/{name}/tree",
                Requires::Public,
                get(tree).with_state(state.clone()),
            )
            .route(
                "/api/v1/components",
                Requires::Public,
                get(components).with_state(state.clone()),
            )
            .route(
                "/api/v1/components/{component_id}",
                Requires::Public,
                get(component)
                    .delete(delete_component)
                    .with_state(state.clone()),
            )
            .route(
                "/api/v1/client-setup",
                Requires::Public,
                get(client_setup).with_state(state),
            )
    }
}

#[derive(Clone)]
struct BrowseApi {
    repositories: Arc<dyn RepositoryRepo>,
    assets: Arc<dyn AssetRepo>,
    components: Arc<dyn ComponentRepo>,
    rbac: Arc<dyn RbacChecker>,
    http: crate::wiring::client_setup::SetupHttp,
}

#[derive(Debug, Deserialize)]
struct NamePath {
    name: RepoName,
}

#[derive(Debug, Deserialize)]
struct TreeQuery {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    after: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ComponentQuery {
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Serialize)]
struct TreePage {
    path: String,
    items: Vec<TreeNode>,
    next: Option<String>,
}

#[derive(Serialize)]
struct TreeNode {
    name: String,
    path: String,
    kind: &'static str,
    asset_id: Option<rustryx_core::ids::AssetId>,
    component_id: Option<rustryx_core::ids::ComponentId>,
    size_bytes: Option<u64>,
    content_type: Option<String>,
    #[serde(with = "rustryx_core::rfc3339::option")]
    updated_at: Option<OffsetDateTime>,
    child_count: Option<u64>,
    source_repository: Option<String>,
}

#[derive(Serialize)]
struct ComponentPage {
    items: Vec<ComponentView>,
    next: Option<String>,
}

#[derive(Serialize)]
pub(super) struct ComponentView {
    id: rustryx_core::ids::ComponentId,
    repository_id: rustryx_core::ids::RepositoryId,
    format: RepoFormat,
    group_id: Option<String>,
    name: String,
    version: Option<String>,
    #[serde(with = "rustryx_core::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "rustryx_core::rfc3339")]
    updated_at: OffsetDateTime,
    repository: String,
    asset_count: u64,
    size_bytes: u64,
    attributes_summary: serde_json::Value,
}

/// A component with its files, the answer of `GET /api/v1/components/{id}`.
#[derive(Serialize)]
struct ComponentDetail {
    #[serde(flatten)]
    component: ComponentView,
    assets: Vec<AssetItem>,
    assets_truncated: bool,
    attributes: serde_json::Value,
}

#[derive(Serialize)]
pub(super) struct AssetItem {
    id: rustryx_core::ids::AssetId,
    repository_id: rustryx_core::ids::RepositoryId,
    component_id: Option<ComponentId>,
    path: String,
    blob_id: rustryx_core::ids::BlobId,
    content_type: String,
    size_bytes: u64,
    checksums: rustryx_core::model::Checksums,
    #[serde(with = "rustryx_core::rfc3339::option")]
    last_downloaded_at: Option<OffsetDateTime>,
    #[serde(with = "rustryx_core::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "rustryx_core::rfc3339")]
    updated_at: OffsetDateTime,
    repository: String,
    download_url: String,
}

/// The files `GET /api/v1/components/{id}` lists; the rest comes from `GET /assets`.
const DETAIL_ASSET_CAP: usize = 200;

async fn component(
    State(api): State<BrowseApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiPath(path): ApiPath<ComponentPath>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Some(found) = api.components.get(path.component_id).await? else {
        return Err(ApiError::route_not_found());
    };
    let Some(repository) = api.repositories.get(found.repository_id).await? else {
        return Err(ApiError::route_not_found());
    };
    // The same visibility rule as the list: a hidden repository answers 404, not 403.
    let repository = visible(&api, &principal, &repository.name).await?;
    let origin = super::public_url::origin(
        api.http.base_url.as_ref(),
        api.http.fallback_scheme,
        &headers,
    )?;
    let assets = api.assets.list_by_component(found.id).await?;
    let counted = api
        .components
        .component_stats(&[found.id])
        .await?
        .remove(&found.id)
        .unwrap_or_default();
    let etag = format!("\"{}\"", found.updated_at.unix_timestamp());
    let assets_truncated = assets.len() > DETAIL_ASSET_CAP;
    let items = assets
        .into_iter()
        .take(DETAIL_ASSET_CAP)
        .map(|asset| asset_item(&repository, &origin, asset))
        .collect();
    let body = ComponentDetail {
        component: component_view(&repository, found, counted),
        assets: items,
        assets_truncated,
        attributes: serde_json::json!({}),
    };
    let mut response = Json(body).into_response();
    if let Ok(value) = http::HeaderValue::from_str(&etag) {
        response.headers_mut().insert(http::header::ETAG, value);
    }
    Ok(response)
}

pub(super) fn asset_item(repository: &Repository, origin: &str, asset: Asset) -> AssetItem {
    AssetItem {
        download_url: format!("{origin}/repository/{}/{}", repository.name, asset.path),
        id: asset.id,
        repository_id: asset.repository_id,
        component_id: asset.component_id,
        path: asset.path,
        blob_id: asset.blob_id,
        content_type: asset.content_type,
        size_bytes: asset.size_bytes,
        checksums: asset.checksums,
        last_downloaded_at: asset.last_downloaded_at,
        created_at: asset.created_at,
        updated_at: asset.updated_at,
        repository: repository.name.to_string(),
    }
}

async fn tree(
    State(api): State<BrowseApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiPath(path): ApiPath<NamePath>,
    ApiQuery(query): ApiQuery<TreeQuery>,
) -> Result<Json<TreePage>, ApiError> {
    let repository = visible(&api, &principal, &path.name).await?;
    if matches!(repository.format, RepoFormat::Docker | RepoFormat::Oci) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "unsupported_for_format",
            "This format has no file tree",
        ));
    }
    let folder = folder_of(query.path.as_deref())?;
    let assets = assets_under(&api, &repository, &folder).await?;
    let mut nodes = children(&folder, &assets, query.q.as_deref());
    let limit = usize::try_from(query.limit.unwrap_or(200).clamp(1, 500)).unwrap_or(200);
    if let Some(after) = query.after.as_deref() {
        let Some(position) = nodes.iter().position(|node| node.path == after) else {
            return Err(ApiError::bad_request(
                "invalid_page_token",
                "The page token is malformed or was issued for another request",
            ));
        };
        nodes = nodes.split_off(position.saturating_add(1));
    }
    let more = nodes.len() > limit;
    nodes.truncate(limit);
    let next = more
        .then(|| nodes.last().map(|node| node.path.clone()))
        .flatten();
    Ok(Json(TreePage {
        path: folder.display,
        items: nodes,
        next,
    }))
}

#[derive(Debug, Deserialize)]
struct SetupQuery {
    repository: String,
}

async fn client_setup(
    State(api): State<BrowseApi>,
    RequestPrincipal(principal): RequestPrincipal,
    headers: HeaderMap,
    ApiQuery(query): ApiQuery<SetupQuery>,
) -> Result<Json<crate::wiring::client_setup::Setup>, ApiError> {
    let name = RepoName::parse(&query.repository)
        .map_err(|_| ApiError::bad_request("invalid_query", "Invalid repository name"))?;
    let repository = visible(&api, &principal, &name).await?;
    let body = crate::wiring::client_setup::build(
        &api.repositories,
        &api.rbac,
        &api.http,
        &headers,
        &principal,
        &repository,
    )
    .await?;
    Ok(Json(body))
}

#[derive(Debug, Deserialize)]
struct ComponentPath {
    component_id: ComponentId,
}

/// The route is `Public` because `GET` is, so the check `Requires::Admin` used to make for
/// `DELETE` lives here: an anonymous caller gets 401, any other non-admin 403.
async fn delete_component(
    State(api): State<BrowseApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiPath(path): ApiPath<ComponentPath>,
) -> Result<StatusCode, ApiError> {
    if !api
        .rbac
        .is_admin(&principal)
        .await
        .map_err(ApiError::from)?
    {
        return Err(if principal.is_anonymous() {
            ApiError::unauthenticated()
        } else {
            ApiError::forbidden()
        });
    }
    let Some(component) = api.components.get(path.component_id).await? else {
        return Err(ApiError::route_not_found());
    };
    let Some(repository) = api.repositories.get(component.repository_id).await? else {
        return Err(ApiError::route_not_found());
    };
    if repository.repo_type == RepoType::Group {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "repository_not_hosted",
            "A group repository has no files of its own",
        ));
    }
    let assets = api.assets.list_by_component(component.id).await?;
    for asset in &assets {
        if let Err(error) = super::rpm_sync::remember_sync_exclusion(
            api.repositories.as_ref(),
            asset.repository_id,
            &asset.path,
        )
        .await
        {
            tracing::error!(%error, "sync exclusion was not stored");
        }
    }
    match api.components.delete(component.id).await {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(StoreError::NotFound(_)) => Err(ApiError::route_not_found()),
        Err(StoreError::Conflict(_)) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "immutable_tag",
            "The component is protected",
        )),
        Err(error) => Err(error.into()),
    }
}

async fn components(
    State(api): State<BrowseApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiQuery(query): ApiQuery<ComponentQuery>,
) -> Result<Json<ComponentPage>, ApiError> {
    let Some(name) = query.repository.as_deref() else {
        return Err(ApiError::bad_request(
            "invalid_query",
            "repository is required",
        ));
    };
    let name = RepoName::parse(name)
        .map_err(|_| ApiError::bad_request("invalid_query", "Invalid repository name"))?;
    let repository = visible(&api, &principal, &name).await?;
    let page = api
        .components
        .list(
            &ComponentFilter {
                repository_id: Some(repository.id),
                group_id: query.group,
                name: query.name,
                version: query.version,
                query: query.q,
            },
            &PageRequest {
                limit: query.limit.unwrap_or(50).clamp(1, 200),
                after: query.after,
            },
        )
        .await?;
    let ids: Vec<ComponentId> = page.items.iter().map(|component| component.id).collect();
    let stats = api.components.component_stats(&ids).await?;
    let items = page
        .items
        .into_iter()
        .map(|component| {
            let counted = stats.get(&component.id).copied().unwrap_or_default();
            component_view(&repository, component, counted)
        })
        .collect();
    Ok(Json(ComponentPage {
        items,
        next: page.next,
    }))
}

struct Folder {
    /// Asset prefix, without a leading slash. The root is empty. A nested folder ends with `/`.
    prefix: String,
    /// The path the client sent, starting and ending with `/`.
    display: String,
}

fn folder_of(raw: Option<&str>) -> Result<Folder, ApiError> {
    let raw = raw.unwrap_or("/");
    if !raw.starts_with('/') || raw.contains('\\') {
        return Err(ApiError::bad_request(
            "invalid_query",
            "path must start with /",
        ));
    }
    let body = raw.trim_matches('/');
    let unsafe_segment = !body.is_empty()
        && body
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..");
    if unsafe_segment {
        return Err(ApiError::bad_request(
            "invalid_query",
            "path is not a folder",
        ));
    }
    if body.is_empty() {
        return Ok(Folder {
            prefix: String::new(),
            display: "/".to_owned(),
        });
    }
    Ok(Folder {
        prefix: format!("{body}/"),
        display: format!("/{body}/"),
    })
}

async fn assets_under(
    api: &BrowseApi,
    repository: &Repository,
    folder: &Folder,
) -> Result<Vec<(Asset, Option<String>)>, ApiError> {
    let grouped = repository.repo_type == RepoType::Group;
    let mut sources = Vec::new();
    if grouped {
        let members = repository
            .group
            .as_ref()
            .map(|group| group.members.clone())
            .unwrap_or_default();
        for member in members {
            if let Some(existing) = api.repositories.get_by_name(&member).await? {
                sources.push(existing);
            }
        }
    } else {
        sources.push(repository.clone());
    }
    let mut seen = BTreeMap::new();
    for source in sources {
        let label = grouped.then(|| source.name.to_string());
        for asset in collect(&api.assets, source.id, &folder.prefix).await? {
            seen.entry(asset.path.clone())
                .or_insert((asset, label.clone()));
        }
    }
    Ok(seen.into_values().collect())
}

async fn collect(
    assets: &Arc<dyn AssetRepo>,
    repository: rustryx_core::ids::RepositoryId,
    prefix: &str,
) -> Result<Vec<Asset>, ApiError> {
    let mut after = None;
    let mut collected = Vec::new();
    loop {
        let page = assets
            .list(
                repository,
                prefix,
                &PageRequest {
                    limit: ASSET_PAGE,
                    after: after.clone(),
                },
            )
            .await?;
        let finished = page.next.is_none() || page.items.len() < ASSET_PAGE as usize;
        collected.extend(page.items);
        if finished || collected.len() >= ASSET_CAP {
            collected.truncate(ASSET_CAP);
            return Ok(collected);
        }
        after = page.next;
    }
}

fn children(
    folder: &Folder,
    assets: &[(Asset, Option<String>)],
    query: Option<&str>,
) -> Vec<TreeNode> {
    let mut folders = BTreeSet::new();
    let mut files: BTreeMap<String, usize> = BTreeMap::new();
    for (index, (asset, _)) in assets.iter().enumerate() {
        let Some(rest) = asset.path.strip_prefix(&folder.prefix) else {
            continue;
        };
        if rest.is_empty() {
            continue;
        }
        let (name, nested) = rest
            .split_once('/')
            .map_or((rest, false), |(name, _)| (name, true));
        if name.is_empty() {
            continue;
        }
        if nested {
            folders.insert(name.to_owned());
            files.remove(name);
        } else if !folders.contains(name) {
            files.entry(name.to_owned()).or_insert(index);
        }
    }
    let needle = query.map(str::to_ascii_lowercase);
    let mut nodes = Vec::new();
    for name in folders {
        if prefix_match(&name, needle.as_deref()) {
            nodes.push(folder_node(folder, &name));
        }
    }
    for (name, index) in files {
        if prefix_match(&name, needle.as_deref()) {
            let (asset, source) = &assets[index];
            nodes.push(file_node(folder, &name, asset, source.as_ref()));
        }
    }
    nodes
}

fn node_path(folder: &Folder, name: &str, directory: bool) -> String {
    let base = folder.display.trim_end_matches('/');
    if directory {
        format!("{base}/{name}/")
    } else {
        format!("{base}/{name}")
    }
}

fn folder_node(folder: &Folder, name: &str) -> TreeNode {
    TreeNode {
        path: node_path(folder, name, true),
        name: name.to_owned(),
        kind: "folder",
        asset_id: None,
        component_id: None,
        size_bytes: None,
        content_type: None,
        updated_at: None,
        child_count: None,
        source_repository: None,
    }
}

fn file_node(folder: &Folder, name: &str, asset: &Asset, source: Option<&String>) -> TreeNode {
    TreeNode {
        path: node_path(folder, name, false),
        name: name.to_owned(),
        kind: "asset",
        asset_id: Some(asset.id),
        component_id: asset.component_id,
        size_bytes: Some(asset.size_bytes),
        content_type: Some(asset.content_type.clone()),
        updated_at: Some(asset.updated_at),
        child_count: None,
        source_repository: source.cloned(),
    }
}

fn prefix_match(name: &str, needle: Option<&str>) -> bool {
    needle.is_none_or(|needle| name.to_ascii_lowercase().starts_with(needle))
}

pub(super) fn component_view(
    repository: &Repository,
    component: Component,
    stats: ContentStats,
) -> ComponentView {
    ComponentView {
        id: component.id,
        repository_id: component.repository_id,
        format: component.format,
        group_id: component.group_id,
        name: component.name,
        version: component.version,
        created_at: component.created_at,
        updated_at: component.updated_at,
        repository: repository.name.to_string(),
        asset_count: stats.assets,
        size_bytes: stats.size_bytes,
        attributes_summary: serde_json::json!({}),
    }
}

async fn visible(
    api: &BrowseApi,
    principal: &Principal,
    name: &RepoName,
) -> Result<Repository, ApiError> {
    let Some(repository) = api.repositories.get_by_name(name).await? else {
        return Err(ApiError::route_not_found());
    };
    let allowed = if api.rbac.is_admin(principal).await.map_err(ApiError::from)? {
        true
    } else {
        let resource = ResourceRef::for_repository(&repository, "");
        match api.rbac.check(principal, Action::Browse, &resource).await {
            Ok(Decision::Allow) => true,
            Ok(Decision::Deny) => false,
            Err(error) => return Err(ApiError::from(error)),
        }
    };
    if allowed {
        Ok(repository)
    } else {
        Err(ApiError::route_not_found())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use axum::body::{Body, to_bytes};
    use http::StatusCode;
    use rustryx_api::{ApiSettings, AppState, RouterBuilder};
    use rustryx_core::error::AuthError;
    use rustryx_core::identity::{
        AuthContext, AuthMethod, Credentials, Principal, RoleRef, UserSource,
    };
    use rustryx_core::ids::{ComponentId, RoleId};
    use rustryx_core::model::{NewAsset, NewComponent, RepoFormat, RepoType};
    use rustryx_core::ports::{
        AssetRepo, Authenticator, ComponentRepo, Decision, RbacChecker, RepositoryRepo,
    };
    use rustryx_testkit::MemStore;
    use rustryx_testkit::fixtures::{blob_record, repository};
    use serde_json::Value;
    use tower::ServiceExt;

    use super::BrowseModule;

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
            _: RepoFormat,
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

    async fn app() -> axum::Router {
        app_over(MemStore::with_builtin_roles().with_default_blob_store()).await
    }

    async fn app_over(store: MemStore) -> axum::Router {
        RepositoryRepo::create(
            &store,
            &repository("pub.dev", RepoFormat::Pub, RepoType::Proxy),
        )
        .await
        .expect("proxy");
        RepositoryRepo::create(
            &store,
            &repository("docker-hosted", RepoFormat::Docker, RepoType::Hosted),
        )
        .await
        .expect("docker");
        let gate = Arc::new(Gate);
        let module = BrowseModule::new(
            Arc::new(store.clone()),
            Arc::new(store.clone()),
            Arc::new(store),
            gate.clone(),
            crate::wiring::client_setup::SetupHttp {
                base_url: None,
                fallback_scheme: "http",
                anonymous_enabled: false,
            },
        );
        let mut settings = ApiSettings::default();
        settings.require_https = false;
        let state = AppState::unwired()
            .with_settings(settings)
            .with_authenticator(Arc::new(AdminPassword))
            .with_rbac(gate);
        RouterBuilder::new(state).module(Arc::new(module)).build()
    }

    async fn get(router: &axum::Router, uri: &str) -> (StatusCode, Value) {
        send(router, uri, true).await
    }

    async fn send(router: &axum::Router, uri: &str, signed_in: bool) -> (StatusCode, Value) {
        let mut request = http::Request::builder().uri(uri);
        if signed_in {
            request = request.header("authorization", "Basic YWRtaW46eA==");
        }
        let request = request.body(Body::empty()).expect("request");
        let response = router.clone().oneshot(request).await.expect("response");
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
    async fn an_empty_proxy_folder_is_an_empty_page() {
        let router = app().await;
        let (status, body) = get(&router, "/api/v1/repositories/pub.dev/tree?path=/").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["path"], "/");
        assert_eq!(body["items"].as_array().map(Vec::len), Some(0));
        assert!(body["next"].is_null());
        let (status, page) = get(&router, "/api/v1/components?repository=pub.dev").await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["items"].as_array().map(Vec::len), Some(0));
    }

    /// A hosted raw repository with one component of two files: 100 and 20 bytes.
    async fn with_content() -> (axum::Router, ComponentId) {
        let store = MemStore::with_builtin_roles().with_default_blob_store();
        let repo = repository("raw-hosted", RepoFormat::Raw, RepoType::Hosted);
        RepositoryRepo::create(&store, &repo).await.expect("repo");
        let component = ComponentRepo::find_or_create(
            &store,
            &NewComponent::new(repo.id, RepoFormat::Raw, "bundle"),
        )
        .await
        .expect("component");
        for (path, size) in [("bundle/a.bin", 100_usize), ("bundle/b.bin", 20)] {
            let mut asset = NewAsset::new(
                repo.id,
                path,
                "application/octet-stream",
                blob_record(&format!("k-{path}"), &vec![0; size]),
            );
            asset.component_id = Some(component.id);
            AssetRepo::publish(&store, &asset).await.expect("publish");
        }
        (app_over(store).await, component.id)
    }

    #[tokio::test]
    async fn the_component_list_reports_files_and_size() {
        let (router, _) = with_content().await;
        let (status, page) = get(&router, "/api/v1/components?repository=raw-hosted").await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["items"][0]["asset_count"], 2);
        assert_eq!(page["items"][0]["size_bytes"], 120);
    }

    #[tokio::test]
    async fn a_component_opens_by_id_with_its_files() {
        let (router, id) = with_content().await;
        let (status, body) = get(&router, &format!("/api/v1/components/{id}")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["name"], "bundle");
        assert_eq!(body["repository"], "raw-hosted");
        assert_eq!(body["asset_count"], 2);
        assert_eq!(body["size_bytes"], 120);
        assert_eq!(body["assets_truncated"], false);
        let assets = body["assets"].as_array().expect("assets");
        assert_eq!(assets.len(), 2);
        let first = &assets[0];
        assert_eq!(first["repository"], "raw-hosted");
        assert_eq!(first["component_id"], id.to_string());
        assert_eq!(
            first["download_url"],
            format!(
                "http://localhost/repository/raw-hosted/{}",
                first["path"].as_str().unwrap_or_default()
            )
        );
        assert!(first["checksums"]["sha256"].is_string());
        assert!(body["attributes"].is_object());
    }

    #[tokio::test]
    async fn a_component_the_caller_may_not_browse_is_not_found() {
        let (router, id) = with_content().await;
        let (status, body) = send(&router, &format!("/api/v1/components/{id}"), false).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let (status, _) = get(
            &router,
            &format!("/api/v1/components/{}", ComponentId::generate()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn only_an_administrator_deletes_a_component() {
        let (router, id) = with_content().await;
        let uri = format!("/api/v1/components/{id}");
        let anonymous = http::Request::builder()
            .method("DELETE")
            .uri(&uri)
            .body(Body::empty())
            .expect("request");
        let response = router.clone().oneshot(anonymous).await.expect("response");
        assert!(
            matches!(
                response.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ),
            "{}",
            response.status()
        );
        let (status, _) = get(&router, &uri).await;
        assert_eq!(status, StatusCode::OK);
        let admin = http::Request::builder()
            .method("DELETE")
            .uri(&uri)
            .header("authorization", "Basic YWRtaW46eA==")
            .body(Body::empty())
            .expect("request");
        let response = router.clone().oneshot(admin).await.expect("response");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn must_not_offer_a_file_tree_for_docker() {
        let router = app().await;
        let (status, body) = get(&router, "/api/v1/repositories/docker-hosted/tree?path=/").await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["error"]["code"], "unsupported_for_format");
    }

    #[tokio::test]
    async fn pub_proxy_setup_explains_dart_and_does_not_offer_publish() {
        let router = app().await;
        let (status, body) = get(&router, "/api/v1/client-setup?repository=pub.dev").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["variant"], "authenticated");
        assert!(body["publish_target"].is_null());
        let snippets = body["snippets"].as_array().expect("snippets");
        assert!(
            snippets
                .iter()
                .any(|snippet| snippet["id"] == "dart-hosted")
        );
        assert!(
            snippets
                .iter()
                .all(|snippet| snippet["purpose"] != "publish")
        );
        assert!(
            snippets
                .iter()
                .all(|snippet| !snippet["content"].as_str().unwrap_or("").contains("ryx_"))
        );
    }
}
