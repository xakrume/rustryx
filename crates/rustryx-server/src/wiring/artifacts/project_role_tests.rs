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
use rustryx_core::identity::{AuthContext, Credentials, Principal, ROLE_NX_ADMIN};
use rustryx_core::ids::{BlobStoreId, ProjectId, ProjectMemberId};
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::{
    BlobStore, ProjectMemberRepo, ProjectRepo, RbacChecker, RepositoryRepo, SystemClock,
};
use rustryx_core::project::{Project, ProjectMember, ProjectName, ProjectRole, ProjectSubject};
use rustryx_format_core::FormatEngine;
use rustryx_format_core::context::{BlobStoreRegistry, Ports};
use rustryx_format_oci::{CatalogService, OciConfig};
use rustryx_testkit::fixtures::{principal_with_roles, repository};
use rustryx_testkit::{MemAuditSink, MemBlobStore, MemStore};
use time::OffsetDateTime;
use tower::ServiceExt;

use super::*;
use crate::wiring::authorizer::{AuthorizerStores, authorizer};
use crate::wiring::formats;

/// `Bearer <name>` signs in as the principal registered under that name.
struct Tokens(HashMap<&'static str, Principal>);

#[async_trait]
impl Authenticator for Tokens {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        _context: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        Ok(match credentials {
            Credentials::Bearer(token) => self.0.get(token.expose()).cloned(),
            _ => None,
        })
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

async fn create_repository(store: &MemStore, name: &str, project: Option<ProjectId>) {
    let hosted = repository(name, RepoFormat::Raw, RepoType::Hosted);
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

/// A user without any global role, member of `project` with `role`.
async fn member(store: &MemStore, project: ProjectId, role: ProjectRole) -> Principal {
    let user = principal_with_roles(&[]);
    let row = ProjectMember::new(
        ProjectMemberId::generate(),
        project,
        ProjectSubject::User {
            user_id: user.user_id.expect("user id"),
        },
        role,
        OffsetDateTime::now_utc(),
    );
    ProjectMemberRepo::add(store, &row).await.expect("member");
    user
}

/// A node with projects `alpha` and `beta`, raw repositories `alpha-raw`, `beta-raw` (one in
/// each project) and `loose-raw` (in none), and the principals `admin`, `dev` (developer in
/// alpha) and `guest` (guest in alpha).
async fn node() -> axum::Router {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let alpha = create_project(&store, "alpha").await;
    let beta = create_project(&store, "beta").await;
    create_repository(&store, "alpha-raw", Some(alpha)).await;
    create_repository(&store, "beta-raw", Some(beta)).await;
    create_repository(&store, "loose-raw", None).await;
    let tokens = Tokens(HashMap::from([
        ("admin", principal_with_roles(&[ROLE_NX_ADMIN])),
        ("dev", member(&store, alpha, ProjectRole::Developer).await),
        ("guest", member(&store, alpha, ProjectRole::Guest).await),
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
    let module = ArtifactModule::new(
        engine,
        Arc::new(store),
        None,
        false,
        registry_tokens,
        catalog,
        None,
    );
    let state = AppState::unwired().with_authenticator(Arc::new(tokens));
    RouterBuilder::new(state).module(Arc::new(module)).build()
}

async fn send(
    router: &axum::Router,
    method: &str,
    uri: &str,
    who: &str,
    body: &'static [u8],
) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {who}"))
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
