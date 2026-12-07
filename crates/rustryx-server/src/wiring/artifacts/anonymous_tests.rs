//! REG-09 through the artifact routes with the real authorizer and real format handlers: an
//! anonymous read of a repository that allows it succeeds and leaves its access log line, an
//! anonymous write is refused, and either anonymous gate being off refuses the read.

use std::io::Write;
use std::sync::{LazyLock, Mutex, PoisonError};

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use rustryx_api::{AppState, RouterBuilder};
use rustryx_core::Secret;
use rustryx_core::error::{AuthError, BlobError};
use rustryx_core::identity::{AuthContext, Credentials, Principal, ROLE_NX_ADMIN};
use rustryx_core::ids::BlobStoreId;
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::{BlobStore, RepositoryRepo, SystemClock};
use rustryx_format_core::FormatEngine;
use rustryx_format_core::context::{BlobStoreRegistry, Ports};
use rustryx_format_oci::{CatalogService, OciConfig};
use rustryx_rbac::{Rbac, RbacConfig};
use rustryx_testkit::fixtures::{principal_with_roles, repository};
use rustryx_testkit::{MemAuditSink, MemBlobStore, MemStore};
use serde_json::Value;
use tower::ServiceExt;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::{DefaultGuard, Interest};
use tracing::{Dispatch, Event, Metadata, Subscriber};

use super::*;
use crate::wiring::formats;
use crate::wiring::registry_login::RegistryLogin;

/// The only credential the tests use: `Bearer admin` signs in as an administrator. Anything
/// else claims nothing, so a request without a credential stays anonymous.
const ADMIN: &str = "Bearer admin";

struct AdminOnly;

#[async_trait]
impl Authenticator for AdminOnly {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        _context: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        Ok(match credentials {
            Credentials::Bearer(token) if token.expose() == "admin" => {
                let mut admin = principal_with_roles(&[ROLE_NX_ADMIN]);
                admin.username = "admin".to_owned();
                Some(admin)
            }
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

/// The JSON lines the node writes while a test holds the guard.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

/// A second, permanent dispatcher that is interested in every callsite. Without it the
/// capture lost lines when the whole test binary ran in parallel, including lines of a
/// callsite first reached on the capturing thread. tracing-core computes interest from the
/// current thread's default alone while just one dispatcher is registered
/// (`Dispatchers::has_just_one`); with two it consults every live one and each event is
/// decided per thread.
static INTERESTED: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(Interested));

struct Interested;

impl Subscriber for Interested {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        false
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, _event: &Event<'_>) {}

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

impl Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    fn capture() -> (Self, DefaultGuard) {
        LazyLock::force(&INTERESTED);
        let logs = Self::default();
        let options = rustryx_observability::ObservabilityOptions {
            log_filter: "info".to_owned(),
            ..rustryx_observability::ObservabilityOptions::default()
        };
        let writer = logs.clone();
        let subscriber =
            rustryx_observability::build_subscriber(&options, move || writer.clone(), None)
                .expect("subscriber");
        (logs, tracing::subscriber::set_default(subscriber))
    }

    /// The access log lines (`request completed`), oldest first.
    fn completed(&self) -> Vec<Value> {
        let text = String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
            .into_owned();
        text.lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("log lines are JSON"))
            .filter(|line| line["msg"] == "request completed")
            .collect()
    }
}

/// The two anonymous gates: `auth.anonymous_enabled` and the repository's own flag.
#[derive(Clone, Copy)]
struct Gates {
    global: bool,
    repository: bool,
}

const OPEN: Gates = Gates {
    global: true,
    repository: true,
};

async fn node(gates: Gates) -> axum::Router {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    for (name, format) in [("open", RepoFormat::Raw), ("images", RepoFormat::Docker)] {
        let mut hosted = repository(name, format, RepoType::Hosted);
        hosted.allow_anonymous = gates.repository;
        RepositoryRepo::create(&store, &hosted)
            .await
            .expect("repository");
    }
    let rbac = Arc::new(Rbac::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        &RbacConfig {
            anonymous_enabled: gates.global,
            ..RbacConfig::default()
        },
    ));
    let ports = Ports::from_store(
        Arc::new(store.clone()),
        Arc::clone(&rbac) as Arc<dyn rustryx_core::ports::RbacChecker>,
        Arc::new(MemAuditSink::new()),
        Arc::new(SystemClock),
        Arc::new(OneStore(Arc::new(MemBlobStore::new()))),
    );
    let engine = FormatEngine::builder(ports, formats::registry().expect("formats"))
        .build()
        .expect("engine");
    let tokens = formats::token_service(
        Arc::new(store.clone()),
        Arc::clone(&rbac) as Arc<dyn rustryx_core::ports::RbacChecker>,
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
    let login = Arc::new(RegistryLogin::new(tokens.clone(), Arc::new(store.clone())));
    let module = ArtifactModule::new(engine, Arc::new(store), None, false, tokens, catalog, None);
    let state = AppState::unwired()
        .with_authenticator(Arc::new(AdminOnly))
        .with_registry_bearer(login);
    RouterBuilder::new(state).module(Arc::new(module)).build()
}

async fn send(
    router: &axum::Router,
    method: &str,
    uri: &str,
    authorization: Option<&str>,
    body: &'static [u8],
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    let request = request.body(Body::from(body)).expect("request");
    let response = router.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    (status, bytes.to_vec())
}

/// Publishes `pkg/x.bin` as the administrator.
async fn publish(router: &axum::Router) {
    let (status, body) = send(
        router,
        "PUT",
        "/repository/open/pkg/x.bin",
        Some(ADMIN),
        b"payload",
    )
    .await;
    assert!(
        status.is_success(),
        "the administrator publishes: {status} {}",
        String::from_utf8_lossy(&body)
    );
}

#[tokio::test]
async fn an_anonymous_read_of_an_open_repository_succeeds_and_is_in_the_access_log() {
    let router = node(OPEN).await;
    publish(&router).await;

    let (logs, _guard) = Logs::capture();
    let (status, body) = send(&router, "GET", "/repository/open/pkg/x.bin", None, b"").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"payload");
    let lines = logs.completed();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    assert_eq!(line["user"], "anonymous");
    assert_eq!(line["repo"], "open");
    assert_eq!(line["method"], "GET");
    assert_eq!(line["route"], "/repository/{name}/{*path}");
    assert_eq!(line["status"], 200);
}

#[tokio::test]
async fn must_not_let_an_anonymous_caller_write_or_delete_in_an_open_repository() {
    let router = node(OPEN).await;
    publish(&router).await;

    let (logs, _guard) = Logs::capture();
    let (put, _) = send(
        &router,
        "PUT",
        "/repository/open/pkg/x.bin",
        None,
        b"replaced",
    )
    .await;
    let (new, _) = send(&router, "PUT", "/repository/open/pkg/new.bin", None, b"new").await;
    let (delete, _) = send(&router, "DELETE", "/repository/open/pkg/x.bin", None, b"").await;

    for status in [put, new, delete] {
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "an anonymous write is asked to sign in, never accepted"
        );
    }
    let lines = logs.completed();
    assert_eq!(lines.len(), 3, "{lines:?}");
    for line in &lines {
        assert_eq!(line["user"], "anonymous");
        assert_eq!(line["repo"], "open");
        assert_eq!(line["status"], 401);
    }
    let (status, body) = send(&router, "GET", "/repository/open/pkg/x.bin", None, b"").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"payload", "the content is unchanged");
    let (status, _) = send(&router, "GET", "/repository/open/pkg/new.bin", None, b"").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "nothing new was stored");
}

#[tokio::test]
async fn must_not_serve_an_anonymous_read_unless_both_gates_are_open() {
    let closed = [
        Gates {
            global: false,
            repository: true,
        },
        Gates {
            global: true,
            repository: false,
        },
    ];
    for gates in closed {
        let router = node(gates).await;
        publish(&router).await;
        let (status, body) = send(&router, "GET", "/repository/open/pkg/x.bin", None, b"").await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "global {} repository {}",
            gates.global,
            gates.repository
        );
        assert_ne!(body, b"payload");
        let (status, body) = send(
            &router,
            "GET",
            "/repository/open/pkg/x.bin",
            Some(ADMIN),
            b"",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "a signed in reader is not affected");
        assert_eq!(body, b"payload");
    }
}

#[tokio::test]
async fn an_anonymous_distribution_request_names_its_repository_in_the_access_log() {
    let router = node(OPEN).await;
    let (logs, _guard) = Logs::capture();
    let (status, _) = send(&router, "GET", "/v2/images/app/manifests/latest", None, b"").await;
    let (push, _) = send(&router, "POST", "/v2/images/app/blobs/uploads/", None, b"").await;

    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the read is allowed and finds no manifest"
    );
    assert_eq!(
        push,
        StatusCode::UNAUTHORIZED,
        "an anonymous push is refused"
    );
    let lines = logs.completed();
    assert_eq!(lines.len(), 2, "{lines:?}");
    for line in &lines {
        assert_eq!(line["user"], "anonymous");
        assert_eq!(line["repo"], "images");
    }
}

#[tokio::test]
async fn an_anonymous_registry_token_pulls_and_never_pushes() {
    let router = node(OPEN).await;
    let (status, body) = send(
        &router,
        "GET",
        "/v2/token?service=rustryx&scope=repository:images/app:pull,push",
        None,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let token = serde_json::from_slice::<Value>(&body).expect("json")["token"]
        .as_str()
        .expect("token")
        .to_owned();
    let bearer = format!("Bearer {token}");

    let (logs, _guard) = Logs::capture();
    let manifest = "/v2/images/app/manifests/latest";
    let (pull, _) = send(&router, "GET", manifest, Some(&bearer), b"").await;
    let uploads = "/v2/images/app/blobs/uploads/";
    let (push, _) = send(&router, "POST", uploads, Some(&bearer), b"").await;

    assert_eq!(
        pull,
        StatusCode::NOT_FOUND,
        "the token reads and finds no manifest"
    );
    assert_eq!(
        push,
        StatusCode::UNAUTHORIZED,
        "a token issued to an anonymous caller carries no push"
    );
    let lines = logs.completed();
    assert_eq!(lines.len(), 2, "{lines:?}");
    for line in &lines {
        assert_eq!(line["user"], "anonymous");
        assert_eq!(line["repo"], "images");
    }
}
