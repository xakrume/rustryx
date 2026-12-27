//! `npm login` through the artifact routes: the real authenticator chain with local accounts and
//! the login guard, the node's own authorizer and the npm handler with the token issuer of the
//! node, over an in-memory store. The requests are the ones the client sends: the password in the
//! body and, on the first login, no `Authorization` header.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use http::{HeaderMap, StatusCode};
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_auth::tokens::DEFAULT_TOKEN_TTL;
use rustryx_config::AppConfig;
use rustryx_core::Secret;
use rustryx_core::audit::{ActorKind, AuditEvent, AuditKind};
use rustryx_core::error::{AuthError, BlobError, StoreError};
use rustryx_core::identity::{
    ApiToken, AuthContext, AuthFailure, Credentials, Principal, ROLE_NX_DEVELOPER, RoleOrigin,
    User, UserSource,
};
use rustryx_core::ids::BlobStoreId;
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::{
    AuditSink, Authenticator, BlobStore, LoginAttemptRepo, LoginKey, RbacChecker, RepositoryRepo,
    SystemClock, TokenRepo, UserRepo,
};
use rustryx_format_core::FormatEngine;
use rustryx_format_core::context::{BlobStoreRegistry, Ports};
use rustryx_format_oci::{CatalogService, OciConfig};
use rustryx_testkit::fixtures::{repository, user};
use rustryx_testkit::{MemAuditSink, MemBlobStore, MemStore, builtin_role_id};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::ArtifactModule;
use crate::wiring::authorizer::{AuthorizerStores, authorizer};
use crate::wiring::client_url_tests::npm_publish_body;
use crate::wiring::if_match::test_client::{PEER, peer};
use crate::wiring::npm_tokens::{NpmTokens, TOKEN_NAME};
use crate::wiring::store::Repos;
use crate::wiring::{formats, identity};

pub(super) const ALICE_PASSWORD: &str = "alice-long-password-1";
pub(super) const BOB_PASSWORD: &str = "bob-long-password-22";
/// `alice` with [`ALICE_PASSWORD`].
pub(super) const ALICE_BASIC: &str = "Basic YWxpY2U6YWxpY2UtbG9uZy1wYXNzd29yZC0x";
pub(super) const WRONG_PASSWORD: &str = "not-the-password-123";
/// Failures after which the login guard locks an account.
const GUARD_THRESHOLD: usize = 5;

struct OneStore(Arc<dyn BlobStore>);

#[async_trait]
impl BlobStoreRegistry for OneStore {
    async fn store_by_id(&self, _id: BlobStoreId) -> Result<Arc<dyn BlobStore>, BlobError> {
        Ok(Arc::clone(&self.0))
    }
}

/// The audit log of the node, which a test can break.
#[derive(Default)]
struct TestSink {
    stored: MemAuditSink,
    broken: AtomicBool,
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

/// The real chain, and how often it was asked.
struct Counting {
    chain: Arc<dyn Authenticator>,
    calls: AtomicUsize,
}

#[async_trait]
impl Authenticator for Counting {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        context: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.chain.authenticate(credentials, context).await
    }

    async fn authenticate_detailed(
        &self,
        credentials: &Credentials,
        context: &AuthContext,
    ) -> Result<Option<Principal>, AuthFailure> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.chain.authenticate_detailed(credentials, context).await
    }
}

pub(super) struct Node {
    router: axum::Router,
    engine: FormatEngine,
    pub(super) store: MemStore,
    audit: Arc<TestSink>,
    chain: Arc<Counting>,
    pub(super) alice: User,
    pub(super) bob: User,
}

pub(super) struct Reply {
    pub(super) status: StatusCode,
    pub(super) headers: HeaderMap,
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

fn plain_http() -> ApiSettings {
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    settings
}

/// Two developers, and the hosted repositories `packages` (npm) and `files` (raw), both closed to
/// anonymous callers.
pub(super) async fn node() -> Node {
    node_with(plain_http()).await
}

async fn node_with(settings: ApiSettings) -> Node {
    node_from(settings, by_hand).await
}

async fn node_from(settings: ApiSettings, engine_of: EngineOf) -> Node {
    node_of(by_settings(settings), engine_of, false).await
}

/// How the state of the HTTP layer of a test node is made, from the chain and the authorizer.
pub(super) type StateOf = Box<dyn FnOnce(Arc<dyn Authenticator>, Arc<dyn RbacChecker>) -> AppState>;

/// The state of most tests: assembled by hand, with the hook of the artifact routes a node has.
fn by_settings(settings: ApiSettings) -> StateOf {
    Box::new(move |chain, rbac| {
        AppState::unwired()
            .with_settings(settings)
            .with_authenticator(chain)
            .with_rbac(rbac)
            .with_body_sign_in(super::body_sign_in())
    })
}

/// A node over the state `state_of` makes. `anonymous` is the global anonymous switch of the
/// authorizer; no repository of the node allows anonymous access by itself.
pub(super) async fn node_of(state_of: StateOf, engine_of: EngineOf, anonymous: bool) -> Node {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    for (name, format, repo_type) in [
        ("packages", RepoFormat::Npm, RepoType::Hosted),
        ("all", RepoFormat::Npm, RepoType::Group),
        ("mirror", RepoFormat::Npm, RepoType::Proxy),
        ("files", RepoFormat::Raw, RepoType::Hosted),
    ] {
        RepositoryRepo::create(&store, &repository(name, format, repo_type))
            .await
            .expect("repository");
    }
    let audit = Arc::new(TestSink::default());
    let mut repos = Repos::from_mem(&store);
    repos.audit = Arc::clone(&audit) as Arc<dyn AuditSink>;
    let config = AppConfig::default();
    let identity = identity::build(&config, &repos, &identity::cookie_key(&config))
        .await
        .expect("the chain assembles over in-memory ports");
    let alice = account(&store, &identity, "alice", ALICE_PASSWORD).await;
    let bob = account(&store, &identity, "bob", BOB_PASSWORD).await;
    let chain = Arc::new(Counting {
        chain: Arc::clone(&identity.service) as Arc<dyn Authenticator>,
        calls: AtomicUsize::new(0),
    });
    let (engine, router) = artifacts(&store, &repos, &chain, state_of, engine_of, anonymous);
    Node {
        router,
        engine,
        store,
        audit,
        chain,
        alice,
        bob,
    }
}

async fn account(
    store: &MemStore,
    identity: &identity::Identity,
    name: &str,
    password: &str,
) -> User {
    let stored = UserRepo::create(store, &user(name, UserSource::Local))
        .await
        .expect("account");
    let hash = identity
        .passwords
        .hash(&Secret::new(password))
        .await
        .expect("hash");
    UserRepo::set_password_hash(store, stored.id, hash.expose())
        .await
        .expect("password");
    let developer = builtin_role_id(ROLE_NX_DEVELOPER).expect("built-in role");
    UserRepo::replace_roles_for_origin(store, stored.id, RoleOrigin::Manual, &[developer])
        .await
        .expect("role");
    stored
}

/// How the engine of a test node is made.
pub(super) type EngineOf = fn(&MemStore, &Repos, Arc<dyn RbacChecker>) -> FormatEngine;

/// The engine of most tests: the handlers and the token issuer of a node, with a blob store in
/// memory so that a package can be published.
pub(super) fn by_hand(store: &MemStore, repos: &Repos, rbac: Arc<dyn RbacChecker>) -> FormatEngine {
    let ports = Ports::from_store(
        Arc::new(store.clone()),
        rbac,
        Arc::clone(&repos.audit),
        Arc::new(SystemClock),
        Arc::new(OneStore(Arc::new(MemBlobStore::new()))),
    );
    let npm_tokens = NpmTokens::new(
        Arc::clone(&repos.tokens),
        Arc::clone(&repos.audit),
        Arc::clone(&repos.clock),
    );
    let registry = formats::serving(Arc::new(npm_tokens)).expect("formats");
    FormatEngine::builder(ports, registry)
        .build()
        .expect("engine")
}

/// The engine exactly as a node builds it. No test stores a blob through this one.
fn of_the_node(store: &MemStore, repos: &Repos, rbac: Arc<dyn RbacChecker>) -> FormatEngine {
    let blobs = rustryx_blob::BlobStoreRegistry::new(
        Arc::new(store.clone()),
        Arc::new(rustryx_blob::MapSecretResolver::default()),
    );
    formats::build(&AppConfig::default(), repos, rbac, Arc::new(blobs))
        .expect("the engine of a node")
        .engine
}

fn artifacts(
    store: &MemStore,
    repos: &Repos,
    chain: &Arc<Counting>,
    state_of: StateOf,
    engine_of: EngineOf,
    anonymous: bool,
) -> (FormatEngine, axum::Router) {
    let rbac = Arc::new(authorizer(
        AuthorizerStores {
            roles: Arc::new(store.clone()),
            selectors: Arc::new(store.clone()),
            projects: Arc::new(store.clone()),
        },
        anonymous,
    ));
    let checker = Arc::clone(&rbac) as Arc<dyn RbacChecker>;
    let engine = engine_of(store, repos, Arc::clone(&checker));
    let tokens = formats::token_service(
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
    let module = ArtifactModule::new(
        engine.clone(),
        Arc::new(store.clone()),
        None,
        false,
        tokens,
        catalog,
        None,
    );
    let state = state_of(Arc::clone(chain) as Arc<dyn Authenticator>, checker);
    let router = RouterBuilder::new(state).module(Arc::new(module)).build();
    (engine, router)
}

impl Node {
    async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/repository/{path}"))
            .extension(peer())
            .header("content-type", "application/json");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Body::from(body)).expect("request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body")
            .to_vec();
        Reply {
            status,
            headers,
            body,
        }
    }

    pub(super) async fn send(
        &self,
        method: &str,
        path: &str,
        authorization: Option<&str>,
        body: Vec<u8>,
    ) -> Reply {
        let headers: Vec<(&str, &str)> = authorization
            .map(|value| ("authorization", value))
            .into_iter()
            .collect();
        self.request(method, path, &headers, body).await
    }

    pub(super) async fn login(
        &self,
        name: &str,
        password: &str,
        authorization: Option<&str>,
    ) -> Reply {
        let body = login_document(name, password);
        self.send("PUT", &login_path(name), authorization, body)
            .await
    }

    /// Signs in and returns the token.
    pub(super) async fn token_of(&self, name: &str, password: &str) -> String {
        let reply = self.login(name, password, None).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text());
        reply.json()["token"].as_str().expect("token").to_owned()
    }

    pub(super) async fn whoami(&self, token: &str) -> Reply {
        let bearer = format!("Bearer {token}");
        self.send("GET", "packages/-/whoami", Some(&bearer), Vec::new())
            .await
    }

    pub(super) async fn tokens(&self, owner: &User) -> Vec<ApiToken> {
        TokenRepo::list_for_user(&self.store, owner.id)
            .await
            .expect("tokens")
    }

    pub(super) fn break_audit(&self) {
        self.audit.broken.store(true, Ordering::SeqCst);
    }

    /// Every audit row, the ones the engine writes in the background included.
    pub(super) async fn rows(&self) -> Vec<AuditEvent> {
        self.engine.drain().await;
        self.audit.stored.events()
    }

    pub(super) fn calls(&self) -> usize {
        self.chain.calls.load(Ordering::SeqCst)
    }

    async fn failures_of(&self, account: &str) -> u32 {
        let key = LoginKey {
            account: account.to_owned(),
            ip: None,
        };
        LoginAttemptRepo::state(&self.store, &key)
            .await
            .expect("counter")
            .failures
    }
}

pub(super) fn login_path(name: &str) -> String {
    format!("packages/-/user/org.couchdb.user:{name}")
}

/// The document as the client writes it.
pub(super) fn login_document(name: &str, password: &str) -> Vec<u8> {
    json!({
        "_id": format!("org.couchdb.user:{name}"),
        "name": name,
        "password": password,
        "type": "user",
        "roles": [],
        "date": "2026-01-01T00:00:00.000Z",
    })
    .to_string()
    .into_bytes()
}

pub(super) fn assert_absent(rows: &[AuditEvent], secret: &str) {
    for row in rows {
        let text = serde_json::to_string(row).expect("json");
        assert!(
            !text.contains(secret),
            "a secret is in the audit log: {text}"
        );
    }
}

pub(super) fn with_action<'a>(rows: &'a [AuditEvent], action: &str) -> Vec<&'a AuditEvent> {
    rows.iter().filter(|row| row.action == action).collect()
}

// ---- a login that succeeds ---------------------------------------------------------------

/// The repository is closed to anonymous callers and the request has no `Authorization` header:
/// only the password in the body can open it.
#[tokio::test]
async fn a_first_login_with_the_password_in_the_body_returns_a_token_that_publishes() {
    let node = node().await;
    let reply = node.login("alice", ALICE_PASSWORD, None).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text());
    let answer = reply.json();
    assert_eq!(answer["ok"], true);
    assert_eq!(answer["id"], "org.couchdb.user:alice");
    let token = answer["token"].as_str().expect("token");

    let bearer = format!("Bearer {token}");
    let published = node
        .send(
            "PUT",
            "packages/left-pad",
            Some(&bearer),
            npm_publish_body(),
        )
        .await;
    assert!(published.status.is_success(), "{}", published.text());
    let read = node
        .send("GET", "packages/left-pad", Some(&bearer), Vec::new())
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.text());
    assert_eq!(node.whoami(token).await.json()["username"], "alice");
}

/// The other tests assemble their engine by hand. This is the engine a node builds, so a node that
/// serves without the token issuer fails here.
#[tokio::test]
async fn the_engine_a_node_builds_issues_the_token() {
    let node = node_from(plain_http(), of_the_node).await;
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    assert_eq!(node.whoami(&token).await.json()["username"], "alice");
}

/// The client hint tells a user to sign in to a group, and the client signs out where it signed
/// in. Neither a group nor a proxy stores anything for it.
#[tokio::test]
async fn a_group_and_a_proxy_sign_in_and_out_like_a_hosted_repository() {
    let node = node().await;
    for repository in ["all", "mirror"] {
        let path = format!("{repository}/-/user/org.couchdb.user:alice");
        let wrong = login_document("alice", WRONG_PASSWORD);
        let refused = node.send("PUT", &path, None, wrong).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{repository}");
        let right = login_document("alice", ALICE_PASSWORD);
        let reply = node.send("PUT", &path, None, right).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text());
        let token = reply.json()["token"].as_str().expect("token").to_owned();
        assert_eq!(node.whoami(&token).await.json()["username"], "alice");

        let bearer = format!("Bearer {token}");
        let out = format!("{repository}/-/user/token/{token}");
        let reply = node.send("DELETE", &out, Some(&bearer), Vec::new()).await;
        assert!(reply.status.is_success(), "{}", reply.text());
        assert_eq!(node.whoami(&token).await.status, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn the_issued_token_has_the_agreed_name_no_scopes_and_the_default_lifetime() {
    let node = node().await;
    node.token_of("alice", ALICE_PASSWORD).await;
    let tokens = node.tokens(&node.alice).await;
    assert_eq!(tokens.len(), 1);
    let token = &tokens[0];
    assert_eq!(token.name, TOKEN_NAME);
    assert_eq!(token.name, "npm login");
    assert!(token.scopes.is_empty());
    assert!(token.revoked_at.is_none());
    let lifetime = token.expires_at.expect("a lifetime") - token.created_at;
    assert_eq!(lifetime.unsigned_abs(), DEFAULT_TOKEN_TTL);
}

#[tokio::test]
async fn an_issued_token_is_recorded_with_its_caller_and_no_row_holds_a_secret() {
    let node = node().await;
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    let _refused = node.login("alice", WRONG_PASSWORD, None).await;
    assert_eq!(node.whoami(&token).await.status, StatusCode::OK);

    let rows = node.rows().await;
    let created = with_action(&rows, "token.create");
    assert_eq!(created.len(), 1, "{rows:?}");
    let row = created[0];
    let stored = &node.tokens(&node.alice).await[0];
    assert_eq!(row.kind, AuditKind::TokenChange);
    assert_eq!(row.outcome, "success");
    assert_eq!(row.actor_name, "alice");
    assert_eq!(row.actor_id, Some(node.alice.id));
    assert_eq!(row.actor_kind, ActorKind::User);
    assert_eq!(row.client_ip.as_deref(), Some(PEER));
    assert!(row.request_id.is_some());
    assert_eq!(row.target, Some(stored.id.to_string()));
    assert_eq!(row.detail["name"], TOKEN_NAME);
    assert_eq!(row.detail["scopes"], json!([]));
    for secret in [
        token.as_str(),
        ALICE_PASSWORD,
        WRONG_PASSWORD,
        &stored.token_hash,
    ] {
        assert_absent(&rows, secret);
    }
}

/// The token in the header is valid, so the request reaches the route as `alice`.
#[tokio::test]
async fn the_password_in_the_body_wins_over_the_token_of_another_user() {
    let node = node().await;
    let old = node.token_of("alice", ALICE_PASSWORD).await;
    let bearer = format!("Bearer {old}");
    let reply = node.login("bob", BOB_PASSWORD, Some(&bearer)).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text());
    let token = reply.json()["token"].as_str().expect("token").to_owned();
    assert_eq!(node.whoami(&token).await.json()["username"], "bob");
    assert_eq!(node.tokens(&node.bob).await.len(), 1);
    assert_eq!(node.tokens(&node.alice).await.len(), 1, "only the old one");
}

#[tokio::test]
async fn a_password_verified_from_the_header_is_not_hashed_again() {
    let node = node().await;
    let reply = node.login("alice", ALICE_PASSWORD, Some(ALICE_BASIC)).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text());
    assert_eq!(node.calls(), 1);

    let without_password = br#"{"name":"alice"}"#.to_vec();
    let reply = node
        .send(
            "PUT",
            &login_path("alice"),
            Some(ALICE_BASIC),
            without_password,
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text());
}

// ---- a login that is refused -------------------------------------------------------------

#[tokio::test]
async fn a_wrong_password_and_an_unknown_user_answer_alike() {
    let node = node().await;
    let wrong = node.login("alice", WRONG_PASSWORD, None).await;
    let unknown = node.login("nobody", WRONG_PASSWORD, None).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(wrong.headers.contains_key("www-authenticate"));
    assert_eq!(wrong.json()["code"], "unauthenticated");
    assert!(wrong.json()["error"].is_string(), "{}", wrong.text());
    assert_eq!(unknown.status, wrong.status);
    assert_eq!(unknown.body, wrong.body);
    assert_eq!(
        unknown.headers.get("www-authenticate"),
        wrong.headers.get("www-authenticate")
    );
    assert!(node.tokens(&node.alice).await.is_empty());

    let rows = node.rows().await;
    let failures = with_action(&rows, "auth.login");
    assert_eq!(failures.len(), 2, "{rows:?}");
    for (row, name) in failures.iter().zip(["alice", "nobody"]) {
        assert_eq!(row.kind, AuditKind::LoginFailure);
        assert_eq!(row.outcome, "failure");
        assert_eq!(row.actor_name, name);
        assert_eq!(row.actor_id, None);
        assert_eq!(row.client_ip.as_deref(), Some(PEER));
        assert!(row.request_id.is_some());
    }
}

#[tokio::test]
async fn the_login_guard_counts_wrong_passwords_and_locks_the_account() {
    let node = node().await;
    for attempt in 1..=GUARD_THRESHOLD {
        let reply = node.login("alice", WRONG_PASSWORD, None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "attempt {attempt}");
    }
    assert_eq!(node.failures_of("alice").await, 5);
    let locked = node.login("alice", ALICE_PASSWORD, None).await;
    assert_eq!(
        locked.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        locked.text()
    );
    assert!(locked.headers.contains_key("retry-after"));
    assert!(node.tokens(&node.alice).await.is_empty());
}

#[tokio::test]
async fn must_not_let_a_valid_token_rescue_a_wrong_password() {
    let node = node().await;
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    let bearer = format!("Bearer {token}");
    let reply = node.login("alice", WRONG_PASSWORD, Some(&bearer)).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.text());
    assert_eq!(node.tokens(&node.alice).await.len(), 1);
}

#[tokio::test]
async fn must_not_try_a_password_over_plain_http_when_https_is_required() {
    let node = node_with(ApiSettings::default()).await;
    let reply = node.login("alice", ALICE_PASSWORD, None).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.json()["error"]["code"], "https_required");
    assert_eq!(node.calls(), 0);
    assert!(node.tokens(&node.alice).await.is_empty());
}

/// The header counts only when the peer is a trusted proxy.
#[tokio::test]
async fn https_is_what_a_trusted_proxy_says() {
    let path = login_path("alice");
    let https = [("x-forwarded-proto", "https")];
    let untrusted = node_with(ApiSettings::default()).await;
    let body = login_document("alice", ALICE_PASSWORD);
    let reply = untrusted.request("PUT", &path, &https, body.clone()).await;
    assert_eq!(reply.json()["error"]["code"], "https_required");
    assert_eq!(untrusted.calls(), 0);

    let mut settings = ApiSettings::default();
    settings.trusted_proxies = vec![format!("{PEER}/32").parse().expect("network")];
    let trusted = node_with(settings).await;
    let reply = trusted.request("PUT", &path, &https, body).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text());
}

#[tokio::test]
async fn must_not_accept_an_api_token_as_the_password() {
    let node = node().await;
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    let before = node.calls();
    let reply = node.login("alice", &token, None).await;
    let wrong = node.login("nobody", WRONG_PASSWORD, None).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.body, wrong.body, "the answer to a wrong password");
    assert_eq!(node.calls(), before + 1, "only the second was looked at");
    assert_eq!(node.tokens(&node.alice).await.len(), 1);
    assert_absent(&node.rows().await, &token);
}

#[tokio::test]
async fn must_not_read_a_login_document_over_the_limit() {
    let node = node().await;
    let huge = "p".repeat(17 * 1024);
    let reply = node.login("alice", &huge, None).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.json()["code"], "bad_request");
    assert_eq!(node.calls(), 0);
}

#[tokio::test]
async fn must_not_try_the_password_of_a_document_that_names_another_user() {
    let node = node().await;
    let body = login_document("bob", BOB_PASSWORD);
    let reply = node.send("PUT", &login_path("alice"), None, body).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(node.calls(), 0);
}

#[tokio::test]
async fn a_document_without_a_password_is_an_anonymous_request() {
    let node = node().await;
    for body in [r#"{"name":"alice"}"#, r#"{"password":7}"#, "not json", ""] {
        let reply = node
            .send("PUT", &login_path("alice"), None, body.as_bytes().to_vec())
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{body}");
    }
    assert_eq!(node.calls(), 0);
}

#[tokio::test]
async fn must_not_leave_a_usable_token_when_its_audit_record_cannot_be_written() {
    let node = node().await;
    node.break_audit();
    let reply = node.login("alice", ALICE_PASSWORD, None).await;
    assert_eq!(
        reply.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        reply.text()
    );
    assert!(reply.json()["token"].is_null());
    assert!(!reply.text().contains("pool-detail"), "{}", reply.text());
    let tokens = node.tokens(&node.alice).await;
    assert_eq!(tokens.len(), 1);
    assert!(tokens[0].revoked_at.is_some());
}

// ---- requests that are not a login --------------------------------------------------------

/// The same path in a raw repository is a file. Its body is longer than a login document may be.
#[tokio::test]
async fn must_not_touch_the_same_path_in_another_format() {
    let node = node().await;
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    let bearer = format!("Bearer {token}");
    let path = "files/-/user/org.couchdb.user:alice";
    let padding = "x".repeat(20 * 1024);
    let body = json!({ "name": "alice", "password": WRONG_PASSWORD, "padding": padding })
        .to_string()
        .into_bytes();
    let before = node.calls();
    let stored = node.send("PUT", path, Some(&bearer), body.clone()).await;
    assert!(stored.status.is_success(), "{}", stored.text());
    assert_eq!(node.calls(), before + 1, "the header only");
    let read = node.send("GET", path, Some(&bearer), Vec::new()).await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body, body);
}

/// On a 4xx the client falls back to the password document. It gives up on a 5xx.
#[tokio::test]
async fn the_web_login_is_not_found_so_that_the_client_falls_back() {
    let node = node().await;
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    let bearer = format!("Bearer {token}");
    for authorization in [None, Some(bearer.as_str())] {
        let body = br#"{"hostname":"laptop"}"#.to_vec();
        let reply = node
            .send("POST", "packages/-/v1/login", authorization, body)
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.text());
    }
}
