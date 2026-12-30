//! The node of the TEN-01 tests: project, repository and artifact routes over one
//! in-memory store, the principals that call them, and the projects they start with.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use http::StatusCode;
use rustryx_api::{ApiSettings, AppState, REQUEST_ID_HEADER, RouterBuilder};
use rustryx_core::Secret;
use rustryx_core::audit::AuditEvent;
use rustryx_core::error::{AuthError, BlobError, StoreError};
use rustryx_core::identity::{
    AuthContext, AuthMethod, Credentials, Principal, ROLE_NX_ADMIN, UserSource,
};
use rustryx_core::ids::{BlobStoreId, ProjectId, ProjectMemberId};
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::{
    AuditSink, Authenticator, BlobStore, ProjectMemberRepo, RbacChecker, RepositoryRepo,
    SystemClock, UserRepo,
};
use rustryx_core::project::{ProjectMember, ProjectRole, ProjectSubject};
use rustryx_format_core::FormatEngine;
use rustryx_format_core::context::{BlobStoreRegistry, Ports};
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use rustryx_format_oci::{CatalogService, OciConfig};
use rustryx_testkit::fixtures::{principal_with_roles, repository, user};
use rustryx_testkit::{MemAuditSink, MemBlobStore, MemStore};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tower::ServiceExt;

use crate::wiring::artifacts::ArtifactModule;
use crate::wiring::authorizer::{AuthorizerStores, authorizer};
use crate::wiring::if_match::test_client::peer;
use crate::wiring::registry_login::RegistryLogin;
use crate::wiring::{formats, projects, repositories};

/// `Bearer <name>` signs in as the principal registered under that name.
pub(super) struct Tokens(HashMap<&'static str, Principal>);

#[async_trait]
impl Authenticator for Tokens {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        _context: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        match credentials {
            Credentials::Bearer(token) => match self.0.get(token.expose()).cloned() {
                Some(principal) => Ok(Some(principal)),
                None => Err(AuthError::InvalidToken("unsupported bearer token")),
            },
            _ => Ok(None),
        }
    }
}

pub(super) struct OneStore(Arc<dyn BlobStore>);

#[async_trait]
impl BlobStoreRegistry for OneStore {
    async fn store_by_id(&self, _id: BlobStoreId) -> Result<Arc<dyn BlobStore>, BlobError> {
        Ok(Arc::clone(&self.0))
    }
}

pub(super) struct Node {
    pub(super) router: axum::Router,
    pub(super) store: MemStore,
    pub(super) audit: Arc<TestSink>,
}

/// The audit log of the node, which a test can break and repair.
#[derive(Default)]
pub(super) struct TestSink {
    stored: MemAuditSink,
    broken: AtomicBool,
}

impl TestSink {
    pub(super) fn events(&self) -> Vec<AuditEvent> {
        self.stored.events()
    }

    pub(super) fn set_broken(&self, broken: bool) {
        self.broken.store(broken, Ordering::SeqCst);
    }
}

#[async_trait]
impl AuditSink for TestSink {
    async fn record(&self, event: AuditEvent) -> Result<(), StoreError> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable("pool-detail".to_owned()));
        }
        self.stored.record(event).await
    }
}

/// A stored local account without any global role.
pub(super) async fn account(store: &MemStore, name: &str) -> Principal {
    let stored = UserRepo::create(store, &user(name, UserSource::Local))
        .await
        .expect("account");
    let mut principal = Principal::new(name, UserSource::Local, AuthMethod::BasicLocal);
    principal.user_id = Some(stored.id);
    principal
}

pub(super) async fn grant(
    store: &MemStore,
    who: &Principal,
    project: ProjectId,
    role: ProjectRole,
) {
    let row = ProjectMember::new(
        ProjectMemberId::generate(),
        project,
        ProjectSubject::User {
            user_id: who.user_id.expect("stored account"),
        },
        role,
        OffsetDateTime::now_utc(),
    );
    ProjectMemberRepo::add(store, &row).await.expect("member");
}

/// Raw repositories `open-raw`, `secret-raw`, `spare-raw` (hosted) and `mirror-raw` (proxy),
/// no projects yet, and the principals `admin` (nx-admin) plus the plain accounts `guest`,
/// `dev`, `maint`, `padmin`, `other` and `nobody`. `scoped` is the account `nobody` with a token
/// that may only browse `open-raw`. [`setup`] makes the projects.
pub(super) async fn node(anonymous: bool) -> Node {
    node_of(anonymous, None).await
}

/// [`node`] with one more principal that signs in as `name`.
pub(super) async fn node_with(anonymous: bool, name: &'static str, who: Principal) -> Node {
    node_of(anonymous, Some((name, who))).await
}

async fn node_of(anonymous: bool, extra: Option<(&'static str, Principal)>) -> Node {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    for (name, kind) in [
        ("open-raw", RepoType::Hosted),
        ("secret-raw", RepoType::Hosted),
        ("spare-raw", RepoType::Hosted),
        ("mirror-raw", RepoType::Proxy),
    ] {
        let mut repo = repository(name, RepoFormat::Raw, kind);
        repo.allow_anonymous = true;
        RepositoryRepo::create(&store, &repo)
            .await
            .expect("repository");
    }
    let mut tokens = HashMap::from([("admin", principal_with_roles(&[ROLE_NX_ADMIN]))]);
    for name in ["guest", "dev", "maint", "padmin", "other", "nobody"] {
        tokens.insert(name, account(&store, name).await);
    }
    let mut scoped = tokens["nobody"].clone();
    scoped.token_scopes = Some(vec!["repo:open-raw:browse".to_owned()]);
    tokens.insert("scoped", scoped);
    tokens.extend(extra);
    let rbac = Arc::new(authorizer(
        AuthorizerStores {
            roles: Arc::new(store.clone()),
            selectors: Arc::new(store.clone()),
            projects: Arc::new(store.clone()),
        },
        anonymous,
    ));
    let checker = Arc::clone(&rbac) as Arc<dyn RbacChecker>;
    let audit = Arc::new(TestSink::default());
    let ports = Ports::from_store(
        Arc::new(store.clone()),
        Arc::clone(&checker),
        Arc::new(MemAuditSink::new()),
        Arc::new(SystemClock),
        Arc::new(OneStore(Arc::new(MemBlobStore::new()))),
    );
    let engine = FormatEngine::builder(ports, formats::registry().expect("formats"))
        .build()
        .expect("engine");
    let registry_tokens = formats::token_service(
        Arc::new(store.clone()),
        Arc::clone(&checker),
        Arc::new(SystemClock),
        &Secret::new("test-cookie-key"),
    )
    .expect("token service");
    let catalog = CatalogService::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        rbac,
        OciConfig::default(),
    );
    let login = Arc::new(RegistryLogin::in_memory(&registry_tokens, &store));
    let upstreams: Arc<dyn repositories::Upstreams> = Arc::new(engine.clone());
    let artifacts = ArtifactModule::new(
        engine,
        Arc::new(store.clone()),
        None,
        false,
        registry_tokens,
        catalog,
    );
    let repos = repositories::RepositoriesModule::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        Arc::clone(&checker),
        Arc::clone(&audit) as _,
        Arc::new(SystemClock),
        repositories::RepoHttp {
            base_url: None,
            require_https: false,
            anonymous_enabled: anonymous,
            upstream: UpstreamUrlPolicy::any_public(),
        },
    )
    .with_upstreams(upstreams);
    let projects = projects::ProjectsModule::new(projects::ProjectsDeps {
        projects: Arc::new(store.clone()),
        repositories: Arc::new(store.clone()),
        repository_views: repositories::RepositoryViews {
            blob_stores: Arc::new(store.clone()),
            rbac: Arc::clone(&checker),
            clock: Arc::new(SystemClock),
            base_url: None,
            fallback_scheme: "http",
            anonymous_enabled: anonymous,
            upstreams: None,
        },
        quotas: Arc::new(store.clone()),
        rbac: Arc::clone(&checker),
        audit: Arc::clone(&audit) as _,
        clock: Arc::new(SystemClock),
        anonymous_enabled: anonymous,
    });
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    settings.anonymous_enabled = anonymous;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Tokens(tokens)))
        .with_registry_bearer(login)
        .with_rbac(checker);
    let router = RouterBuilder::new(state)
        .module(Arc::new(artifacts))
        .module(Arc::new(repos))
        .module(Arc::new(projects))
        .build();
    Node {
        router,
        store,
        audit,
    }
}

pub(super) struct Reply {
    pub(super) status: StatusCode,
    pub(super) etag: Option<String>,
    /// `X-Request-Id` of the answer.
    pub(super) request_id: Option<String>,
    pub(super) body: Vec<u8>,
}

impl Reply {
    pub(super) fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    pub(super) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// `who` is a token name, or `None` for an anonymous caller.
pub(super) async fn call(
    node: &Node,
    method: &str,
    uri: &str,
    who: Option<&str>,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Reply {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .extension(peer())
        .header("content-type", "application/json");
    if let Some(who) = who {
        request = request.header("authorization", format!("Bearer {who}"));
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = node
        .router
        .clone()
        .oneshot(request.body(Body::from(body)).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let header = |name: &str| {
        let value = response.headers().get(name)?;
        value.to_str().ok().map(str::to_owned)
    };
    let etag = header("etag");
    let request_id = header(REQUEST_ID_HEADER.as_str());
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body")
        .to_vec();
    Reply {
        status,
        etag,
        request_id,
        body,
    }
}

pub(super) async fn get(node: &Node, uri: &str, who: Option<&str>) -> Reply {
    call(node, "GET", uri, who, &[], Vec::new()).await
}

pub(super) async fn post(node: &Node, uri: &str, who: Option<&str>, body: &Value) -> Reply {
    call(node, "POST", uri, who, &[], body.to_string().into_bytes()).await
}

pub(super) async fn patch(
    node: &Node,
    uri: &str,
    who: Option<&str>,
    etag: &str,
    body: &Value,
) -> Reply {
    call(
        node,
        "PATCH",
        uri,
        who,
        &[
            ("if-match", etag),
            ("content-type", "application/merge-patch+json"),
        ],
        body.to_string().into_bytes(),
    )
    .await
}

pub(super) struct Projects {
    pub(super) open: String,
    pub(super) secret: String,
    pub(super) mirror: String,
}

/// Projects made through the API by the administrator: `open` (public, `open-raw`), `secret`
/// (private, `secret-raw`, quota 100 bytes) and `mirror` (private, the proxy `mirror-raw`).
/// Roles: `guest` limited guest, `dev` developer, `maint` maintainer and `padmin` project admin
/// of `secret`; `other` project admin of `open`. Content: 8 bytes in `open-raw`, 8 + 5 bytes
/// in `secret-raw`.
pub(super) async fn setup(node: &Node) -> Projects {
    let mut ids = HashMap::new();
    for (name, visibility, repo, quota) in [
        ("open", "public", "open-raw", Value::Null),
        ("secret", "private", "secret-raw", json!(100)),
        ("mirror", "private", "mirror-raw", Value::Null),
    ] {
        let reply = post(
            node,
            "/api/v1/projects",
            Some("admin"),
            &json!({
                "name": name,
                "description": format!("{name} team"),
                "visibility": visibility,
                "repository_names": [repo],
                "quota_bytes": quota,
            }),
        )
        .await;
        assert_eq!(
            reply.status,
            StatusCode::CREATED,
            "{name}: {}",
            reply.text()
        );
        assert_eq!(
            reply.json()["my_role"],
            "project-admin",
            "{name}: the creator is its first admin"
        );
        assert_eq!(reply.etag.as_deref(), Some("\"1\""));
        ids.insert(name, reply.json()["id"].as_str().expect("id").to_owned());
    }
    let project_id =
        |name: &str| ProjectId::from_uuid(uuid::Uuid::parse_str(&ids[name]).expect("uuid"));
    let secret = project_id("secret");
    for (who, role) in [
        ("guest", ProjectRole::LimitedGuest),
        ("dev", ProjectRole::Developer),
        ("maint", ProjectRole::Maintainer),
        ("padmin", ProjectRole::ProjectAdmin),
    ] {
        grant(&node.store, &principal_named(node, who).await, secret, role).await;
    }
    grant(
        &node.store,
        &principal_named(node, "other").await,
        project_id("open"),
        ProjectRole::ProjectAdmin,
    )
    .await;
    for (repo, path, bytes) in [
        ("open-raw", "pkg/x.bin", &b"original"[..]),
        ("secret-raw", "pkg/x.bin", &b"original"[..]),
        ("secret-raw", "pkg/y.bin", &b"extra"[..]),
    ] {
        let uri = format!("/repository/{repo}/{path}");
        let reply = call(node, "PUT", &uri, Some("admin"), &[], bytes.to_vec()).await;
        assert!(reply.status.is_success(), "publish {uri}: {}", reply.status);
    }
    Projects {
        open: ids["open"].clone(),
        secret: ids["secret"].clone(),
        mirror: ids["mirror"].clone(),
    }
}

pub(super) async fn principal_named(node: &Node, name: &str) -> Principal {
    let stored = UserRepo::find_by_username(&node.store, name)
        .await
        .expect("read")
        .expect("account");
    let mut principal = Principal::new(name, UserSource::Local, AuthMethod::BasicLocal);
    principal.user_id = Some(stored.id);
    principal
}

pub(super) fn listed(reply: &Reply) -> Vec<String> {
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    reply.json()["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["name"].as_str().expect("name").to_owned())
        .collect()
}

pub(super) fn item<'a>(list: &'a Value, name: &str) -> &'a Value {
    list["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["name"] == name)
        .unwrap_or_else(|| panic!("{name} is listed"))
}
