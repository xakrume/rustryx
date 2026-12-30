//! A node for the tests of the registry bearer: the real authentication chain, installed the way
//! `assemble` installs it, with the real token service, acceptor and format engine. Only the
//! stores are in memory. The clock is the test's, and its instants have a fraction of a second.

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, Request};
use http::header::{RETRY_AFTER, WWW_AUTHENTICATE};
use rustryx_api::{ApiSettings, AppState, RouterBuilder, SessionIssuer, SessionRequest};
use rustryx_auth::tokens::{IssuedToken, TokenSpec, create_token};
use rustryx_config::AppConfig;
use rustryx_core::Secret;
use rustryx_core::error::BlobError;
use rustryx_core::identity::{ROLE_NX_ADMIN, RoleOrigin, User, UserSource};
use rustryx_core::ids::BlobStoreId;
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::{Authenticator, BlobStore, RbacChecker, RepositoryRepo, UserRepo};
use rustryx_format_core::FormatEngine;
use rustryx_format_core::context::{BlobStoreRegistry, Ports};
use rustryx_format_oci::{CatalogService, OciConfig, OciTokenService};
use rustryx_observability::MetricsHandle;
use rustryx_rbac::{Rbac, RbacConfig};
use rustryx_testkit::fixtures::{repository, user};
use rustryx_testkit::{
    FixedClock, MemAuditSink, MemBlobStore, MemInvalidationBus, MemStore, builtin_role_id,
};
use serde_json::Value;
use std::net::SocketAddr;
use std::time::Duration;
use time::OffsetDateTime;
use time::macros::datetime;
use tower::ServiceExt;

use super::npm_stale_token_tests::{Chain, switched};
use super::*;
use crate::wiring::api_settings;
use crate::wiring::catalog_search_tests::module as catalog_module;
use crate::wiring::formats;
use crate::wiring::identity::{self, Identity};
use crate::wiring::if_match::test_client::peer;
use crate::wiring::registry_login::RegistryLogin;
use crate::wiring::sso::JwtSessionIssuer;
use crate::wiring::store::Repos;

pub(super) const NOW: OffsetDateTime = datetime!(2026-12-01 10:20:30.123456 UTC);
pub(super) const PASSWORD: &str = "a-long-enough-password-1";
/// The issuer of the identity provider of a node with OIDC. Nothing is ever fetched from it.
const OIDC_ISSUER: &str = "https://idp.example/realms/r";
/// Opens an upload: a request a client makes with the bearer, on the format engine.
pub(super) const UPLOAD: &str = "/v2/images/app/blobs/uploads/";

/// Every repository writes to the same in-memory store.
struct OneStore(Arc<dyn BlobStore>);

#[async_trait]
impl BlobStoreRegistry for OneStore {
    async fn store_by_id(&self, _id: BlobStoreId) -> Result<Arc<dyn BlobStore>, BlobError> {
        Ok(Arc::clone(&self.0))
    }
}

pub(super) struct Node {
    router: axum::Router,
    pub(super) store: MemStore,
    /// Where the acceptor looks API tokens up: [`Node::store`], unless the test chose another.
    pub(super) api_tokens: MemStore,
    pub(super) bearers: OciTokenService,
    pub(super) identity: Identity,
    pub(super) clock: FixedClock,
    pub(super) alice: User,
    /// The address the requests come from.
    pub(super) peer: SocketAddr,
    metrics: MetricsHandle,
}

pub(super) async fn node() -> Node {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    node_of(store.clone(), store, &AppConfig::default()).await
}

/// The node without an identity provider, and the one whose chain has the OIDC member too.
pub(super) async fn nodes() -> [Node; 2] {
    let mut config = AppConfig::default();
    config.auth.oidc.enabled = true;
    config.auth.oidc.issuer = Some(OIDC_ISSUER.to_owned());
    config.auth.oidc.client_id = Some("rustryx".to_owned());
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    [node().await, node_of(store.clone(), store, &config).await]
}

/// `alice` is an administrator with a password, and `images` a hosted Docker repository.
///
/// The rate limit is off, and with it the limit of failed credential checks.
pub(super) async fn node_of(store: MemStore, api_tokens: MemStore, config: &AppConfig) -> Node {
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    node_behind(store, api_tokens, config, settings, |chain| chain).await
}

/// A node with the settings a node makes of `config`, so with the default one the limit of failed
/// credential checks is on, and the switches of its chain.
pub(super) async fn limited_node(config: &AppConfig) -> (Node, Arc<Chain>) {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let switch = Arc::new(Chain::default());
    let behind = |chain| switched(chain, &switch);
    let node = node_behind(store.clone(), store, config, api_settings(config), behind).await;
    (node, switch)
}

/// `behind` puts something in front of the authentication chain of the node.
async fn node_behind(
    store: MemStore,
    api_tokens: MemStore,
    config: &AppConfig,
    settings: ApiSettings,
    behind: impl FnOnce(Arc<dyn Authenticator>) -> Arc<dyn Authenticator>,
) -> Node {
    let hosted = repository("images", RepoFormat::Docker, RepoType::Hosted);
    RepositoryRepo::create(&store, &hosted)
        .await
        .expect("repository");
    let clock = FixedClock::new(NOW);
    let repos = Repos {
        clock: Arc::new(clock.clone()),
        ..Repos::from_mem(&store)
    };
    let identity = identity::build(config, &repos, &identity::cookie_key(config))
        .await
        .expect("identity");
    let alice = account(&store, &identity, "alice").await;
    let rbac = Arc::new(Rbac::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        &RbacConfig::default(),
    ));
    let (bearers, login) = registry_tokens(&store, &api_tokens, &rbac, &clock);
    let metrics = MetricsHandle::new().expect("metrics");
    let chain = behind(Arc::clone(&identity.service) as Arc<dyn Authenticator>);
    let module = artifacts(&store, Arc::clone(&rbac), &bearers, &clock);
    let state = AppState::unwired()
        .with_settings(settings)
        .with_metrics(metrics.clone())
        .with_authenticator(chain)
        .with_rbac(rbac)
        .with_registry_bearer(Arc::new(login));
    Node {
        router: router(&store, state, module),
        store,
        api_tokens,
        bearers,
        identity,
        clock,
        alice,
        peer: peer().0,
        metrics,
    }
}

/// The service that signs the bearers of `/v2/token`, and the acceptor of them.
fn registry_tokens(
    store: &MemStore,
    api_tokens: &MemStore,
    rbac: &Arc<Rbac>,
    clock: &FixedClock,
) -> (OciTokenService, RegistryLogin) {
    let bearers = formats::token_service(
        Arc::new(store.clone()),
        Arc::clone(rbac) as Arc<dyn RbacChecker>,
        Arc::new(clock.clone()),
        &Secret::new("test-cookie-key"),
    )
    .expect("token service");
    let login = RegistryLogin::new(
        bearers.clone(),
        Arc::new(store.clone()),
        Arc::new(api_tokens.clone()),
        Arc::new(clock.clone()),
    );
    (bearers, login)
}

fn router(store: &MemStore, state: AppState, module: ArtifactModule) -> axum::Router {
    RouterBuilder::new(state)
        .module(Arc::new(module))
        .module(Arc::new(catalog_module(
            store,
            Arc::new(store.audit_sink()),
        )))
        .build()
}

pub(super) async fn account(store: &MemStore, identity: &Identity, name: &str) -> User {
    let account = UserRepo::create(store, &user(name, UserSource::Local))
        .await
        .expect("account");
    let password = Secret::new(PASSWORD);
    let hash = identity.passwords.hash(&password).await.expect("hash");
    UserRepo::set_password_hash(store, account.id, hash.expose())
        .await
        .expect("password");
    let admin = builtin_role_id(ROLE_NX_ADMIN).expect("built-in role");
    UserRepo::replace_roles_for_origin(store, account.id, RoleOrigin::Manual, &[admin])
        .await
        .expect("role");
    account
}

fn artifacts(
    store: &MemStore,
    rbac: Arc<Rbac>,
    bearers: &OciTokenService,
    clock: &FixedClock,
) -> ArtifactModule {
    let ports = Ports::from_store(
        Arc::new(store.clone()),
        Arc::clone(&rbac) as Arc<dyn RbacChecker>,
        Arc::new(MemAuditSink::new()),
        Arc::new(clock.clone()),
        Arc::new(OneStore(Arc::new(MemBlobStore::new()))),
    );
    let engine = FormatEngine::builder(ports, formats::registry().expect("formats"))
        .build()
        .expect("engine");
    let catalog = CatalogService::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        rbac,
        OciConfig::default(),
    );
    ArtifactModule::new(
        engine,
        Arc::new(store.clone()),
        None,
        false,
        bearers.clone(),
        catalog,
    )
}

#[derive(Debug, PartialEq)]
pub(super) struct Reply {
    pub(super) status: StatusCode,
    pub(super) challenge: Option<String>,
    pub(super) retry_after: Option<String>,
    pub(super) body: Value,
}

impl Node {
    pub(super) async fn send(
        &self,
        method: &str,
        uri: &str,
        bearer: Option<&str>,
        form: &str,
    ) -> Reply {
        let authorization = bearer.map(|bearer| format!("Bearer {bearer}"));
        self.send_as(method, uri, authorization.as_deref(), form)
            .await
    }

    /// With the whole `Authorization` header.
    pub(super) async fn send_as(
        &self,
        method: &str,
        uri: &str,
        authorization: Option<&str>,
        form: &str,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .extension(ConnectInfo(self.peer))
            .header("host", "node.test")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("content-length", form.len().to_string());
        if let Some(authorization) = authorization {
            request = request.header("authorization", authorization);
        }
        let request = request.body(Body::from(form.to_owned())).expect("request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let header = |name| {
            let value = response.headers().get(name);
            value.map(|value| value.to_str().expect("text").to_owned())
        };
        let (challenge, retry_after) = (header(WWW_AUTHENTICATE), header(RETRY_AFTER));
        let bytes = to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        Reply {
            status,
            challenge,
            retry_after,
            body: serde_json::from_slice(&bytes).unwrap_or_default(),
        }
    }

    pub(super) async fn api_token(&self, ttl: Duration) -> IssuedToken {
        let spec = TokenSpec {
            ttl,
            ..TokenSpec::new("ci")
        };
        create_token(&self.store, &self.clock, self.alice.id, spec)
            .await
            .expect("API token")
    }

    /// `docker login`: the password grant, with a password or an API token in its place.
    pub(super) async fn login(&self, password: &str) -> String {
        let form = format!(
            "grant_type=password&service=rustryx&username=alice&password={password}\
             &scope=repository:images/app:pull,push"
        );
        let reply = self.send("POST", "/v2/token", None, &form).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["access_token"].as_str().expect("token").into()
    }

    pub(super) async fn assert_works(&self, bearer: &str) {
        let ping = self.send("GET", "/v2/", Some(bearer), "").await;
        assert_eq!(ping.status, StatusCode::OK, "{}", ping.body);
        let upload = self.send("POST", UPLOAD, Some(bearer), "").await;
        assert_eq!(upload.status, StatusCode::ACCEPTED, "{}", upload.body);
    }

    /// Every use of the bearer is the 401, with the challenge, of a bearer that never was one.
    pub(super) async fn assert_refused(&self, bearer: &str, code: &str) {
        let usual = self.send("GET", "/v2/", Some("not-a-token"), "").await;
        assert_eq!(usual.status, StatusCode::UNAUTHORIZED);
        assert!(usual.challenge.is_some());
        for (method, uri) in [
            ("GET", "/v2/"),
            ("POST", UPLOAD),
            ("GET", "/v2/_catalog"),
            ("GET", "/v2/token?service=rustryx"),
        ] {
            let reply = self.send(method, uri, Some(bearer), "").await;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{uri}");
            assert_eq!(reply.body["error"]["code"], code, "{uri}");
            assert_eq!(reply.challenge, usual.challenge, "{uri}");
        }
    }

    /// A session of `alice`, as the bearer of a client that has no cookies.
    pub(super) fn session(&self) -> String {
        let issuer = JwtSessionIssuer::new(
            Arc::clone(&self.identity.jwt),
            Arc::clone(&self.identity.service),
            Arc::new(MemInvalidationBus::new()),
        );
        let request = SessionRequest::new(self.alice.id, Duration::from_secs(3600));
        let session = issuer.issue(&request).expect("a session");
        session.token.expose().to_owned()
    }

    /// The lines of `auth_attempts_total`, one for every method and result so far.
    pub(super) fn attempts(&self) -> Vec<String> {
        let metrics = self.metrics.render();
        let attempts = metrics
            .lines()
            .filter(|line| line.starts_with("auth_attempts_total{"));
        attempts.map(str::to_owned).collect()
    }
}
