//! The node of the asset tests: the asset and repository routes over one in-memory store and
//! the node's own authorizer.
//!
//! | Repository | Who may browse it |
//! |---|---|
//! | `open-raw` | everybody while anonymous access is on, and the administrator |
//! | `hidden-raw` | the administrator |
//! | `team-raw` | the administrator and `guest`, through the private project `team` |
//! | `all-raw` | a group of the three, as `open-raw` |
//!
//! Two more accounts browse a part of `hidden-raw` through a content selector: `docs-only`
//! what lies below `/docs/`, `no-docs` everything else. `docs-keeper` sees what `docs-only`
//! sees and may delete it, `docs-cleaner` sees everything there and may delete the same part.
//! `maintainer` maintains the project `team`.
//!
//! The browse routes are there as well, for the components of these repositories.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use http::{Method, StatusCode};
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_core::error::{AuthError, BlobError};
use rustryx_core::identity::{
    Action, AuthContext, AuthMethod, ContentSelector, Credentials, Principal, Privilege,
    PrivilegeGrant, ROLE_NX_ADMIN, Role, RoleRef, UserSource,
};
use rustryx_core::ids::{
    AssetId, BlobStoreId, ComponentId, ContentSelectorId, PrivilegeId, ProjectMemberId, RoleId,
    UserId,
};
use rustryx_core::model::{Asset, NewAsset, NewComponent, RepoFormat, RepoType, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{
    AssetRepo, Authenticator, BlobStore, BlobStoreRepo, ComponentRepo, PrivilegeRepo,
    ProjectMemberRepo, ProjectRepo, RbacChecker, RepositoryRepo, RoleRepo, SelectorRepo,
    SystemClock, UserRepo,
};
use rustryx_core::project::{ProjectMember, ProjectRole, ProjectSubject};
use rustryx_format_core::context::{BlobStoreRegistry, Ports};
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use rustryx_format_core::{FormatEngine, RequestHead};
use rustryx_testkit::fixtures::{blob_record, principal_with_roles, project, repository, user};
use rustryx_testkit::{MemAuditSink, MemBlobStore, MemStore};
use serde_json::Value;
use time::OffsetDateTime;
use tower::ServiceExt;

use crate::wiring::assets::{AssetsDeps, AssetsModule, ScanBudget};
use crate::wiring::authorizer::{AuthorizerStores, authorizer};
use crate::wiring::browse::BrowseModule;
use crate::wiring::client_setup::SetupHttp;
use crate::wiring::formats;
use crate::wiring::repositories::{RepoHttp, RepositoriesModule};

struct Tokens(HashMap<&'static str, Principal>);

#[async_trait]
impl Authenticator for Tokens {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        _: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        Ok(match credentials {
            Credentials::Bearer(token) => self.0.get(token.expose()).cloned(),
            _ => None,
        })
    }
}

struct OneStore(Arc<MemBlobStore>);

#[async_trait]
impl BlobStoreRegistry for OneStore {
    async fn store_by_id(&self, _: BlobStoreId) -> Result<Arc<dyn BlobStore>, BlobError> {
        Ok(Arc::clone(&self.0) as Arc<dyn BlobStore>)
    }
}

pub(super) struct Node {
    router: axum::Router,
    /// Serves the clients of the formats, whose routes this node does not mount.
    engine: FormatEngine,
    pub(super) store: MemStore,
    pub(super) objects: Arc<MemBlobStore>,
    /// What the format engine records.
    pub(super) audit: MemAuditSink,
    pub(super) guest: UserId,
}

pub(super) struct Reply {
    pub(super) status: StatusCode,
    pub(super) etag: Option<String>,
    pub(super) body: Value,
}

impl Reply {
    async fn read(response: http::Response<Body>) -> Self {
        let status = response.status();
        let etag = response
            .headers()
            .get("etag")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
            .await
            .expect("body");
        Reply {
            status,
            etag,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    pub(super) fn code(&self) -> &str {
        self.body["error"]["code"].as_str().unwrap_or_default()
    }

    /// `repository/path` of every item.
    pub(super) fn files(&self) -> Vec<String> {
        assert_eq!(self.status, StatusCode::OK, "{}", self.body);
        let text = |value: &Value| value.as_str().expect("text").to_owned();
        self.body["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|item| format!("{}/{}", text(&item["repository"]), text(&item["path"])))
            .collect()
    }
}

impl Node {
    /// `who` is `admin`, `guest`, `nobody`, or `None` for an anonymous caller.
    pub(super) async fn get(&self, uri: &str, who: Option<&str>) -> Reply {
        self.send(Method::GET, uri, who, None).await
    }

    /// `DELETE` of the file `id`, with `If-Match` when `tag` is given.
    pub(super) async fn delete(&self, id: AssetId, who: Option<&str>, tag: Option<&str>) -> Reply {
        let uri = format!("/api/v1/assets/{id}");
        self.send(Method::DELETE, &uri, who, tag).await
    }

    /// `DELETE` of the component `id`, with `If-Match` when `tag` is given.
    pub(super) async fn delete_component(
        &self,
        id: ComponentId,
        who: Option<&str>,
        tag: Option<&str>,
    ) -> Reply {
        let uri = format!("/api/v1/components/{id}");
        self.send(Method::DELETE, &uri, who, tag).await
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        who: Option<&str>,
        if_match: Option<&str>,
    ) -> Reply {
        let mut request = http::Request::builder().method(method).uri(uri);
        if let Some(who) = who {
            request = request.header("authorization", format!("Bearer {who}"));
        }
        if let Some(tag) = if_match {
            request = request.header("if-match", tag);
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        Reply::read(response).await
    }

    /// What a client of the format of `repository` gets, as an administrator.
    pub(super) async fn client(
        &self,
        method: Method,
        repository: &str,
        path: &str,
        body: String,
    ) -> Reply {
        let base = "https://rustryx.test".parse().expect("url");
        let admin = principal_with_roles(&[ROLE_NX_ADMIN]);
        let head = RequestHead::new(method, path, admin, base);
        let repository = Arc::new(self.repository(repository).await);
        let served = self.engine.serve(repository, head, Body::from(body)).await;
        Reply::read(served).await
    }

    pub(super) async fn repository(&self, name: &str) -> Repository {
        RepositoryRepo::get_by_name(&self.store, &RepoName::parse(name).expect("name"))
            .await
            .expect("read")
            .expect("repository")
    }

    /// Publishes one file, uploaded by `guest`, whose object is in the blob store.
    pub(super) async fn publish(
        &self,
        repository: &str,
        path: &str,
        component: Option<ComponentId>,
    ) -> Asset {
        let repository = self.repository(repository).await;
        let content = path.as_bytes().to_vec();
        let key = format!("{}-{path}", repository.name);
        let mut asset = NewAsset::new(
            repository.id,
            path,
            "application/octet-stream",
            blob_record(&key, &content),
        );
        asset.component_id = component;
        asset.created_by = Some(self.guest);
        self.objects
            .put(&rustryx_core::ports::BlobKey::new(key), content);
        AssetRepo::publish(&self.store, &asset)
            .await
            .expect("publish")
            .asset
    }

    pub(super) async fn component(&self, repository: &str, name: &str) -> ComponentId {
        let repository = self.repository(repository).await;
        let mut new = NewComponent::new(repository.id, repository.format, name);
        new.group_id = Some("org.example".to_owned());
        new.version = Some("1.0".to_owned());
        ComponentRepo::find_or_create(&self.store, &new)
            .await
            .expect("component")
            .id
    }
}

async fn account(store: &MemStore, name: &str) -> Principal {
    let stored = UserRepo::create(store, &user(name, UserSource::Local))
        .await
        .expect("account");
    let mut principal = Principal::new(name, UserSource::Local, AuthMethod::BasicLocal);
    principal.user_id = Some(stored.id);
    principal
}

/// An account whose one role grants `actions` on the part of `hidden-raw` that `expression`
/// matches.
async fn selective(
    store: &MemStore,
    name: &str,
    expression: &str,
    actions: &[Action],
) -> Principal {
    let selector = ContentSelector {
        id: ContentSelectorId::generate(),
        name: name.to_owned(),
        description: String::new(),
        expression: expression.to_owned(),
        updated_at: OffsetDateTime::now_utc(),
    };
    SelectorRepo::create(store, &selector)
        .await
        .expect("selector");
    let privilege = Privilege {
        id: PrivilegeId::generate(),
        name: name.to_owned(),
        description: String::new(),
        builtin: false,
        grant: PrivilegeGrant::RepositoryContentSelector {
            repository: "hidden-raw".to_owned(),
            selector_id: selector.id,
        },
        actions: actions.to_vec(),
    };
    PrivilegeRepo::create(store, &privilege)
        .await
        .expect("privilege");
    let role = Role {
        id: RoleId::generate(),
        name: name.to_owned(),
        description: String::new(),
        builtin: false,
        privilege_ids: vec![privilege.id],
        nested_role_ids: Vec::new(),
    };
    RoleRepo::create(store, &role).await.expect("role");
    let mut principal = account(store, name).await;
    principal.roles = vec![RoleRef {
        id: role.id,
        name: role.name,
    }];
    principal
}

/// Sees all of `hidden-raw` and may delete what lies below `/docs/`.
async fn cleaner(store: &MemStore) -> Principal {
    let docs = r#"path =~ "^/docs/.*""#;
    let mut cleaner = selective(store, "docs-cleaner", docs, &[Action::Delete]).await;
    let sees = selective(store, "all-seeing", "true", &[Action::Browse, Action::Read]).await;
    cleaner.roles.extend(sees.roles);
    cleaner
}

async fn repositories(store: &MemStore) {
    for (name, anonymous) in [
        ("open-raw", true),
        ("hidden-raw", false),
        ("team-raw", false),
    ] {
        let mut hosted = repository(name, RepoFormat::Raw, RepoType::Hosted);
        hosted.allow_anonymous = anonymous;
        RepositoryRepo::create(store, &hosted).await.expect(name);
    }
    let mut group = repository("all-raw", RepoFormat::Raw, RepoType::Group);
    group.allow_anonymous = true;
    if let Some(config) = group.group.as_mut() {
        config.members = ["open-raw", "hidden-raw", "team-raw"]
            .map(|name| RepoName::parse(name).expect("name"))
            .to_vec();
    }
    RepositoryRepo::create(store, &group).await.expect("group");
}

/// The private project `team` with `team-raw`, and its members.
async fn team(store: &MemStore, members: &[(UserId, ProjectRole)]) {
    let team = project("team");
    let owner = account(store, "owner").await.user_id;
    ProjectRepo::create(store, &team, owner)
        .await
        .expect("project");
    for (user_id, role) in members {
        let member = ProjectMember::new(
            ProjectMemberId::generate(),
            team.id,
            ProjectSubject::User { user_id: *user_id },
            *role,
            OffsetDateTime::now_utc(),
        );
        ProjectMemberRepo::add(store, &member)
            .await
            .expect("member");
    }
    let attached = RepositoryRepo::get_by_name(store, &RepoName::parse("team-raw").expect("name"))
        .await
        .expect("read")
        .expect("repository");
    ProjectRepo::attach_repository(store, team.id, attached.id)
        .await
        .expect("attach");
}

pub(super) async fn node(anonymous: bool) -> Node {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let blob_stores = Arc::new(store.clone());
    node_over(store, blob_stores, anonymous).await
}

/// The node with anonymous access on, where the asset routes find no blob store definition.
pub(super) async fn node_without_blob_stores() -> Node {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    node_over(store, Arc::new(MemStore::with_builtin_roles()), true).await
}

/// The node over `store`, except that the asset routes read blob store definitions from
/// `blob_stores`.
async fn node_over(store: MemStore, blob_stores: Arc<dyn BlobStoreRepo>, anonymous: bool) -> Node {
    repositories(&store).await;
    let guest = account(&store, "guest").await;
    let guest_id = guest.user_id.expect("stored");
    let maintainer = account(&store, "maintainer").await;
    let members = [
        (guest_id, ProjectRole::LimitedGuest),
        (maintainer.user_id.expect("stored"), ProjectRole::Maintainer),
    ];
    team(&store, &members).await;
    let see = [Action::Browse, Action::Read];
    let keep = [Action::Browse, Action::Read, Action::Delete];
    let tokens = HashMap::from([
        ("admin", principal_with_roles(&[ROLE_NX_ADMIN])),
        ("guest", guest),
        ("maintainer", maintainer),
        ("nobody", account(&store, "nobody").await),
        (
            "docs-only",
            selective(&store, "docs-only", r#"path =~ "^/docs/.*""#, &see).await,
        ),
        (
            "docs-keeper",
            selective(&store, "docs-keeper", r#"path =~ "^/docs/.*""#, &keep).await,
        ),
        ("docs-cleaner", cleaner(&store).await),
        (
            "no-docs",
            selective(&store, "no-docs", r#"!(path =~ "^/docs/.*")"#, &see).await,
        ),
    ]);
    let objects = Arc::new(MemBlobStore::new());
    let audit = MemAuditSink::new();
    let (router, engine) = router(&store, blob_stores, (&objects, &audit), tokens, anonymous);
    Node {
        router,
        engine,
        store,
        objects,
        audit,
        guest: guest_id,
    }
}

fn repositories_module(
    store: &MemStore,
    rbac: &Arc<dyn RbacChecker>,
    anonymous: bool,
) -> RepositoriesModule {
    let shared = || Arc::new(store.clone());
    RepositoriesModule::new(
        shared(),
        shared(),
        Arc::clone(rbac),
        Arc::new(MemAuditSink::new()),
        Arc::new(SystemClock),
        RepoHttp {
            base_url: None,
            require_https: false,
            anonymous_enabled: anonymous,
            upstream: UpstreamUrlPolicy::any_public(),
        },
    )
}

fn browse_module(
    store: &MemStore,
    rbac: &Arc<dyn RbacChecker>,
    engine: FormatEngine,
    anonymous: bool,
) -> BrowseModule {
    let shared = || Arc::new(store.clone());
    let http = SetupHttp {
        base_url: None,
        fallback_scheme: "http",
        anonymous_enabled: anonymous,
    };
    let rbac = Arc::clone(rbac);
    BrowseModule::new(shared(), shared(), shared(), rbac, engine, http)
}

/// The engine of the node, with every format it serves.
fn engine(
    store: &MemStore,
    rbac: &Arc<dyn RbacChecker>,
    stores: Arc<dyn BlobStoreRegistry>,
    audit: &MemAuditSink,
) -> FormatEngine {
    let ports = Ports::from_store(
        Arc::new(store.clone()),
        Arc::clone(rbac),
        Arc::new(audit.clone()),
        Arc::new(SystemClock),
        stores,
    );
    FormatEngine::builder(ports, formats::registry().expect("formats"))
        .build()
        .expect("engine")
}

fn router(
    store: &MemStore,
    blob_stores: Arc<dyn BlobStoreRepo>,
    (objects, audit): (&Arc<MemBlobStore>, &MemAuditSink),
    tokens: HashMap<&'static str, Principal>,
    anonymous: bool,
) -> (axum::Router, FormatEngine) {
    let shared = || Arc::new(store.clone());
    let rbac: Arc<dyn RbacChecker> = Arc::new(authorizer(
        AuthorizerStores {
            roles: shared(),
            selectors: shared(),
            projects: shared(),
        },
        anonymous,
    ));
    let stores: Arc<dyn BlobStoreRegistry> = Arc::new(OneStore(Arc::clone(objects)));
    let engine = engine(store, &rbac, Arc::clone(&stores), audit);
    let assets = AssetsModule::new(AssetsDeps {
        repositories: shared(),
        assets: shared(),
        blobs: shared(),
        blob_stores,
        users: shared(),
        downloads: shared(),
        rbac: Arc::clone(&rbac),
        engine: engine.clone(),
        stores,
        base_url: None,
        require_https: false,
        // Small, so a few files show what happens at its end.
        budget: ScanBudget {
            reads: 3,
            scan_rows: 5,
        },
    });
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    settings.anonymous_enabled = anonymous;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Tokens(tokens)))
        .with_rbac(Arc::clone(&rbac));
    let repositories = repositories_module(store, &rbac, anonymous);
    let browse = browse_module(store, &rbac, engine.clone(), anonymous);
    let router = RouterBuilder::new(state).module(Arc::new(assets));
    let router = router.module(Arc::new(repositories));
    (router.module(Arc::new(browse)).build(), engine)
}
