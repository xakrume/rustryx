//! REG-10 through the artifact routes, with the node's own authorizer construction
//! (`wiring::authorizer`) and the real raw format handler: a project role acts in the
//! repositories of its own project, as its template says, and nowhere else. Nobody here holds
//! a global role except the administrator who publishes the fixtures.

use std::collections::HashMap;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use rustryx_api::{AppState, RouterBuilder};
use rustryx_core::Secret;
use rustryx_core::error::{AuthError, BlobError};
use rustryx_core::identity::{
    AuthContext, AuthMethod, Credentials, Principal, ROLE_NX_ADMIN, UserSource,
};
use rustryx_core::ids::{BlobStoreId, ProjectId, ProjectMemberId};
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::{
    BlobStore, ProjectMemberRepo, ProjectRepo, RbacChecker, RepositoryRepo, SystemClock, UserRepo,
};
use rustryx_core::project::{Project, ProjectMember, ProjectName, ProjectRole, ProjectSubject};
use rustryx_format_core::FormatEngine;
use rustryx_format_core::context::{BlobStoreRegistry, Ports};
use rustryx_format_oci::{CatalogService, OciConfig};
use rustryx_testkit::fixtures::{principal_with_roles, repository, user};
use rustryx_testkit::{MemAuditSink, MemBlobStore, MemStore};
use serde_json::Value;
use time::OffsetDateTime;
use tower::ServiceExt;

use super::*;
use crate::wiring::authorizer::{AuthorizerStores, authorizer};
use crate::wiring::formats;
use crate::wiring::registry_login::RegistryLogin;

/// `Bearer <name>` signs in as the principal registered under that name.
struct Tokens(HashMap<&'static str, Principal>);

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

/// Every repository writes to the same in-memory store.
struct OneStore(Arc<dyn BlobStore>);

#[async_trait]
impl BlobStoreRegistry for OneStore {
    async fn store_by_id(&self, _id: BlobStoreId) -> Result<Arc<dyn BlobStore>, BlobError> {
        Ok(Arc::clone(&self.0))
    }
}

async fn create_project(store: &MemStore, name: &str) -> ProjectId {
    let project = Project::new(
        ProjectId::generate(),
        ProjectName::parse(name).expect("project name"),
        OffsetDateTime::now_utc(),
    );
    ProjectRepo::create(store, &project, None)
        .await
        .expect("project");
    project.id
}

async fn create_repository(
    store: &MemStore,
    name: &str,
    format: RepoFormat,
    project: Option<ProjectId>,
) {
    let hosted = repository(name, format, RepoType::Hosted);
    RepositoryRepo::create(store, &hosted)
        .await
        .expect("repository");
    if let Some(project) = project {
        store
            .attach_repository(project, hosted.id)
            .await
            .expect("attach");
    }
}

/// A local account without any global role, member of `project` with `role`. The account is
/// stored, because a registry token is resolved back to its account on every request.
async fn member(store: &MemStore, name: &str, project: ProjectId, role: ProjectRole) -> Principal {
    let account = UserRepo::create(store, &user(name, UserSource::Local))
        .await
        .expect("account");
    let row = ProjectMember::new(
        ProjectMemberId::generate(),
        project,
        ProjectSubject::User {
            user_id: account.id,
        },
        role,
        OffsetDateTime::now_utc(),
    );
    ProjectMemberRepo::add(store, &row).await.expect("member");
    let mut principal = Principal::new(name, UserSource::Local, AuthMethod::BasicLocal);
    principal.user_id = Some(account.id);
    principal
}

/// A node with projects `alpha` and `beta`, raw repositories `alpha-raw`, `beta-raw` (one in
/// each project) and `loose-raw` (in none), Docker repositories `alpha-images` and
/// `beta-images`, and the principals `admin`, `dev` (developer in
/// alpha) and `guest` (guest in alpha).
async fn node() -> axum::Router {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let alpha = create_project(&store, "alpha").await;
    let beta = create_project(&store, "beta").await;
    for (name, format, project) in [
        ("alpha-raw", RepoFormat::Raw, Some(alpha)),
        ("beta-raw", RepoFormat::Raw, Some(beta)),
        ("loose-raw", RepoFormat::Raw, None),
        ("alpha-images", RepoFormat::Docker, Some(alpha)),
        ("beta-images", RepoFormat::Docker, Some(beta)),
    ] {
        create_repository(&store, name, format, project).await;
    }
    let tokens = Tokens(HashMap::from([
        ("admin", principal_with_roles(&[ROLE_NX_ADMIN])),
        (
            "dev",
            member(&store, "dev", alpha, ProjectRole::Developer).await,
        ),
        (
            "guest",
            member(&store, "guest", alpha, ProjectRole::Guest).await,
        ),
    ]));

    let rbac = Arc::new(authorizer(
        AuthorizerStores {
            roles: Arc::new(store.clone()),
            selectors: Arc::new(store.clone()),
            projects: Arc::new(store.clone()),
        },
        false,
    ));
    let checker = Arc::clone(&rbac) as Arc<dyn RbacChecker>;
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
        checker,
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
    let login = Arc::new(RegistryLogin::new(
        registry_tokens.clone(),
        Arc::new(store.clone()),
    ));
    let module = ArtifactModule::new(
        engine,
        Arc::new(store),
        None,
        false,
        registry_tokens,
        catalog,
        None,
    );
    let state = AppState::unwired()
        .with_authenticator(Arc::new(tokens))
        .with_registry_bearer(login);
    RouterBuilder::new(state).module(Arc::new(module)).build()
}

async fn send(
    router: &axum::Router,
    method: &str,
    uri: &str,
    who: &str,
    body: &'static [u8],
) -> (StatusCode, Vec<u8>) {
    send_as(router, method, uri, &format!("Bearer {who}"), body).await
}

async fn send_as(
    router: &axum::Router,
    method: &str,
    uri: &str,
    authorization: &str,
    body: &'static [u8],
) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", authorization)
        .body(Body::from(body))
        .expect("request");
    let response = router.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    (status, bytes.to_vec())
}

async fn publish(router: &axum::Router, repository: &str) {
    let uri = format!("/repository/{repository}/pkg/x.bin");
    let (status, body) = send(router, "PUT", &uri, "admin", b"original").await;
    assert!(
        status.is_success(),
        "the administrator publishes to {repository}: {status} {}",
        String::from_utf8_lossy(&body)
    );
}

/// The administrator still reads what it published.
async fn assert_untouched(router: &axum::Router, repository: &str) {
    let uri = format!("/repository/{repository}/pkg/x.bin");
    let (status, body) = send(router, "GET", &uri, "admin", b"").await;
    assert_eq!(
        (status, body.as_slice()),
        (StatusCode::OK, &b"original"[..])
    );
}

#[tokio::test]
async fn a_project_member_reads_and_writes_per_its_role_inside_its_project() {
    let router = node().await;
    publish(&router, "alpha-raw").await;

    let (status, body) = send(
        &router,
        "GET",
        "/repository/alpha-raw/pkg/x.bin",
        "guest",
        b"",
    )
    .await;
    assert_eq!(
        (status, body.as_slice()),
        (StatusCode::OK, &b"original"[..])
    );
    let (status, _) = send(
        &router,
        "PUT",
        "/repository/alpha-raw/pkg/x.bin",
        "guest",
        b"by-guest",
    )
    .await;
    assert!(
        !status.is_success(),
        "a guest role does not publish: {status}"
    );
    assert_untouched(&router, "alpha-raw").await;

    let (status, body) = send(
        &router,
        "PUT",
        "/repository/alpha-raw/pkg/y.bin",
        "dev",
        b"by-dev",
    )
    .await;
    assert!(
        status.is_success(),
        "a developer publishes in its project: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let (status, body) = send(
        &router,
        "GET",
        "/repository/alpha-raw/pkg/y.bin",
        "dev",
        b"",
    )
    .await;
    assert_eq!((status, body.as_slice()), (StatusCode::OK, &b"by-dev"[..]));
}

#[tokio::test]
async fn must_not_let_a_project_role_cross_into_another_project_or_a_loose_repository() {
    let router = node().await;
    for repository in ["beta-raw", "loose-raw"] {
        publish(&router, repository).await;
        let uri = format!("/repository/{repository}/pkg/x.bin");
        let (status, _) = send(&router, "GET", &uri, "dev", b"").await;
        assert!(!status.is_success(), "dev reads {repository}: {status}");
        let (status, _) = send(&router, "PUT", &uri, "dev", b"by-dev").await;
        assert!(!status.is_success(), "dev writes {repository}: {status}");
        let (status, _) = send(&router, "DELETE", &uri, "dev", b"").await;
        assert!(
            !status.is_success(),
            "dev deletes in {repository}: {status}"
        );
        assert_untouched(&router, repository).await;
    }
}

/// Decodes unpadded base64url (a JWT segment). Test code: the server has no base64 dependency.
fn base64url(text: &str) -> Vec<u8> {
    let value = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("not base64url: {c}"),
        }
    };
    let mut out = Vec::new();
    for chunk in text.as_bytes().chunks(4) {
        let bits = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, c)| acc | (value(*c) << (18 - 6 * i)));
        let bytes = bits.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    out
}

/// The registry token `who` gets for `repository`, and the actions it carries.
async fn registry_token(
    router: &axum::Router,
    who: &str,
    repository: &str,
) -> (String, Vec<String>) {
    let uri = format!("/v2/token?service=rustryx&scope=repository:{repository}/app:pull,push");
    let (status, body) = send(router, "GET", &uri, who, b"").await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let token = serde_json::from_slice::<Value>(&body).expect("json")["token"]
        .as_str()
        .expect("token")
        .to_owned();
    let payload = token.split('.').nth(1).expect("a JWT");
    let claims: Value = serde_json::from_slice(&base64url(payload)).expect("claims");
    let actions = claims["access"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| entry["name"] == format!("{repository}/app"))
        .flat_map(|entry| entry["actions"].as_array().cloned().unwrap_or_default())
        .filter_map(|action| action.as_str().map(str::to_owned))
        .collect();
    (token, actions)
}

#[tokio::test]
async fn a_project_role_pulls_and_pushes_through_the_registry_only_in_its_project() {
    let router = node().await;
    let (token, actions) = registry_token(&router, "dev", "alpha-images").await;
    assert_eq!(
        actions,
        ["pull", "push"],
        "a developer of alpha in alpha-images"
    );
    let bearer = format!("Bearer {token}");
    let (push, body) = send_as(
        &router,
        "POST",
        "/v2/alpha-images/app/blobs/uploads/",
        &bearer,
        b"",
    )
    .await;
    assert_eq!(
        push,
        StatusCode::ACCEPTED,
        "the push starts: {}",
        String::from_utf8_lossy(&body)
    );

    let (_, actions) = registry_token(&router, "guest", "alpha-images").await;
    assert_eq!(actions, ["pull"], "a guest of alpha reads and never pushes");

    let (token, actions) = registry_token(&router, "dev", "beta-images").await;
    assert!(
        actions.is_empty(),
        "nothing in another project: {actions:?}"
    );
    let bearer = format!("Bearer {token}");
    let (push, _) = send_as(
        &router,
        "POST",
        "/v2/beta-images/app/blobs/uploads/",
        &bearer,
        b"",
    )
    .await;
    assert_ne!(push, StatusCode::ACCEPTED, "no push across the boundary");
}
