//! The writes of an administrator with nothing mocked between the HTTP layer and the store: the
//! real chain, its caches, the token service and the adapter that forgets principals.
//!
//! Every credential of the account is used before the change, so that whatever the chain keeps
//! of it is warm, and the request after the change shows the documented answer on the same node.
//! The store has no bus of its own here: what makes the chain forget is the operation itself.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use http::{Method, Request, StatusCode, header};
use rustryx_api::{ApiSettings, AppState, CSRF_COOKIE, RouterBuilder};
use rustryx_config::AppConfig;
use rustryx_core::Secret;
use rustryx_core::identity::{ROLE_NX_ADMIN, UserSource};
use rustryx_core::ids::UserId;
use rustryx_core::ports::{AuditSink, InvalidationBus, UserCreation, UserRepo};
use rustryx_rbac::{Rbac, RbacConfig};
use rustryx_testkit::{FixedClock, MemInvalidationBus, MemStore, fixtures};
use serde_json::{Value, json};
use time::macros::datetime;
use tower::ServiceExt;

use super::role;
use crate::wiring::account_security::{CachedPrincipals, KeptAccounts};
use crate::wiring::catalog::{CatalogDeps, CatalogModule};
use crate::wiring::catalog_search_tests::{Gate, deps};
use crate::wiring::store::Repos;
use crate::wiring::{identity, native_auth_module, session_manager};

const ORIGIN: &str = "https://repo.example.test";
const ROOT: &str = "the-password-of-root-1";
const OLD: &str = "a-long-enough-password-1";
const NEW: &str = "another-long-password-2";
const ME: &str = "/api/v1/me";
const USERS: &str = "/api/v1/users";

struct Node {
    store: MemStore,
    clock: FixedClock,
    router: Router,
    bob: UserId,
}

/// The administrator `root` and a second one, `bob`, both local and with a password.
async fn node() -> Node {
    let clock = FixedClock::new(datetime!(2026-01-01 10:00:00.200000789 UTC));
    let store = MemStore::with_builtin_roles().with_clock(Arc::new(clock.clone()));
    let mut repos = Repos::from_mem(&store);
    repos.clock = Arc::new(clock.clone());
    let config = AppConfig::default();
    let cookie_key = identity::cookie_key(&config);
    let identity = identity::build(&config, &repos, &cookie_key)
        .await
        .expect("identity");
    let bus = MemInvalidationBus::new();
    let shared = || Arc::new(bus.clone()) as Arc<dyn InvalidationBus>;
    let sessions =
        session_manager(&config, &identity, &repos, &cookie_key, shared()).expect("sessions");

    administrator(&store, &identity, "root", ROOT).await;
    let bob = administrator(&store, &identity, "bob", OLD).await;

    let mut settings = ApiSettings::default();
    settings.require_https = false;
    settings.service_origin = Some(ORIGIN.to_owned());
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::clone(&identity.service) as _)
        .with_rbac(Arc::new(Gate))
        .with_sessions(sessions);
    let accounts = KeptAccounts::new(
        Arc::clone(&identity.passwords),
        Arc::new(clock.clone()),
        CachedPrincipals::new(Arc::clone(&identity.service), shared()),
        // No test of this file changes a role, so nothing reads these rights.
        Arc::new(Rbac::new(
            Arc::new(store.clone()),
            Arc::new(store.clone()),
            &RbacConfig::default(),
        )),
        Duration::from_secs(30),
    );
    let audit: Arc<dyn AuditSink> = Arc::new(store.audit_sink());
    let catalog = CatalogModule::new(CatalogDeps {
        accounts: Arc::new(accounts),
        clock: Arc::new(clock.clone()),
        ..deps(&store, audit)
    });
    let router = RouterBuilder::new(state)
        .module(native_auth_module(&config, &identity, &repos, shared()))
        .module(Arc::new(catalog))
        .build();
    Node {
        store,
        clock,
        router,
        bob,
    }
}

/// A stored local administrator with a password the real service hashed.
async fn administrator(
    store: &MemStore,
    identity: &identity::Identity,
    name: &str,
    password: &str,
) -> UserId {
    let mut new = fixtures::user(name, UserSource::Local);
    let hash = identity.passwords.hash(&Secret::new(password)).await;
    new.password_hash = Some(hash.expect("hash"));
    let admin = [role(ROLE_NX_ADMIN)];
    let made = UserRepo::create_with_roles(store, &new, &admin).await;
    let made = match made.expect("store") {
        UserCreation::Created(user) => Some(user.id),
        UserCreation::NameTaken(_) | UserCreation::UnknownRole(_) => None,
    };
    made.expect("the account is created")
}

/// The header a client sends for a name and a password, or a token in place of one.
fn basic(name: &str, password: &str) -> String {
    let request = reqwest::Client::new()
        .get(ORIGIN)
        .basic_auth(name, Some(password))
        .build()
        .expect("request");
    let value = &request.headers()[header::AUTHORIZATION];
    value.to_str().expect("text").to_owned()
}

impl Node {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Vec<String>, Value) {
        let response = self.router.clone().oneshot(request).await.expect("reply");
        let status = response.status();
        let cookies = response.headers().get_all(header::SET_COOKIE).iter();
        let cookies = cookies
            .map(|value| value.to_str().expect("text").to_owned())
            .collect();
        let body = to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        let json = serde_json::from_slice(&body).unwrap_or_default();
        (status, cookies, json)
    }

    /// A GET with an `Authorization` header: the status and the code of a refusal.
    async fn get_with(&self, uri: &str, authorization: &str) -> (StatusCode, Value) {
        let request = Request::builder()
            .uri(uri)
            .header(header::AUTHORIZATION, authorization)
            .body(Body::empty())
            .expect("request");
        let (status, _, json) = self.send(request).await;
        (status, json["error"]["code"].clone())
    }

    /// A write of `root`, signed in with its password.
    async fn root(&self, method: Method, uri: &str, tag: Option<&str>, body: Option<Value>) {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, basic("root", ROOT))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(tag) = tag {
            request = request.header(header::IF_MATCH, tag);
        }
        let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
        let (status, _, json) = self.send(request.body(body).expect("request")).await;
        assert!(status.is_success(), "{uri}: {status} {json}");
    }

    fn bob_uri(&self) -> String {
        format!("{USERS}/{}", self.bob)
    }

    /// The entity tag of `bob`, as `root` reads it.
    async fn tag_of_bob(&self) -> String {
        let request = Request::builder()
            .uri(self.bob_uri())
            .header(header::AUTHORIZATION, basic("root", ROOT))
            .body(Body::empty())
            .expect("request");
        let response = self.router.clone().oneshot(request).await.expect("reply");
        assert_eq!(response.status(), StatusCode::OK);
        let tag = response.headers().get(header::ETAG).expect("an ETag");
        tag.to_str().expect("text").to_owned()
    }
}

/// A browser of `bob` with its cookies.
struct Browser<'a> {
    node: &'a Node,
    jar: BTreeMap<String, String>,
}

impl<'a> Browser<'a> {
    async fn signed_in(node: &'a Node, password: &str) -> Browser<'a> {
        let mut browser = Self {
            node,
            jar: BTreeMap::new(),
        };
        let (status, json) = browser.login(password).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        browser
    }

    async fn login(&mut self, password: &str) -> (StatusCode, Value) {
        let body = json!({ "username": "bob", "password": password });
        self.send(Method::POST, "/api/v1/auth/login", Some(body))
            .await
    }

    async fn send(
        &mut self,
        method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let jar: Vec<_> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, jar.join("; "))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = self.jar.get(CSRF_COOKIE) {
            request = request.header("x-csrf-token", token);
        }
        let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
        let (status, cookies, json) = self.node.send(request.body(body).expect("request")).await;
        for cookie in cookies {
            let (pair, attributes) = cookie.split_once(';').expect("attributes");
            let (name, value) = pair.split_once('=').expect("a pair");
            if attributes.contains("Max-Age=0") {
                self.jar.remove(name);
            } else {
                self.jar.insert(name.to_owned(), value.to_owned());
            }
        }
        (status, json)
    }

    async fn get(&mut self, uri: &str) -> (StatusCode, Value) {
        let (status, json) = self.send(Method::GET, uri, None).await;
        (status, json["error"]["code"].clone())
    }

    /// A request that only a live session may make.
    async fn live(&mut self) -> StatusCode {
        self.send(Method::GET, "/api/v1/auth/csrf", None).await.0
    }
}

/// The three credentials of `bob`, each used twice so that the chain keeps what it keeps.
struct Bob<'a> {
    node: &'a Node,
    browser: Browser<'a>,
    /// `Bearer` with an API token.
    token: String,
}

const OK: StatusCode = StatusCode::OK;
const REFUSED: StatusCode = StatusCode::UNAUTHORIZED;

impl<'a> Bob<'a> {
    async fn warm(node: &'a Node) -> Bob<'a> {
        let mut browser = Browser::signed_in(node, OLD).await;
        let new = Some(json!({ "name": "ci" }));
        let (status, created) = browser.send(Method::POST, "/api/v1/me/tokens", new).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let token = format!("Bearer {}", created["secret"].as_str().expect("secret"));
        let mut bob = Self {
            node,
            browser,
            token,
        };
        for _ in 0..2 {
            assert_eq!(bob.taken(OLD).await, [OK, OK, OK]);
            assert_eq!(bob.reads_accounts(OLD).await, [OK, OK, OK]);
        }
        // An instant later, as every change is: a session of the same instant as a cut is kept.
        node.clock.advance(Duration::from_millis(100));
        bob
    }

    /// Whether the session, the password and the API token are taken, in this order. An ended
    /// session makes an anonymous caller of a browser, so it is asked what only a session gets.
    async fn taken(&mut self, password: &str) -> [StatusCode; 3] {
        let session = self.browser.live().await;
        let with_password = self.node.get_with(ME, &basic("bob", password)).await;
        let with_token = self.node.get_with(ME, &self.token).await;
        [session, with_password.0, with_token.0]
    }

    /// What the list of accounts, which only an administrator reads, answers the three.
    async fn reads_accounts(&mut self, password: &str) -> [StatusCode; 3] {
        let session = self.browser.get(USERS).await;
        let with_password = self.node.get_with(USERS, &basic("bob", password)).await;
        let with_token = self.node.get_with(USERS, &self.token).await;
        [session.0, with_password.0, with_token.0]
    }
}

#[tokio::test]
async fn a_disabled_account_is_refused_with_every_credential_at_once() {
    let node = node().await;
    let mut bob = Bob::warm(&node).await;
    let tag = node.tag_of_bob().await;
    let off = Some(json!({ "enabled": false }));
    node.root(Method::PATCH, &node.bob_uri(), Some(&tag), off)
        .await;

    assert_eq!(bob.taken(OLD).await, [REFUSED, REFUSED, REFUSED]);
    assert_eq!(bob.reads_accounts(OLD).await, [REFUSED, REFUSED, REFUSED]);
    let (status, json) = bob.browser.login(OLD).await;
    assert_eq!(status, REFUSED, "a new login: {json}");

    // Enabled again, the password and the token work at once. The old session stays ended.
    let tag = node.tag_of_bob().await;
    let on = Some(json!({ "enabled": true }));
    node.root(Method::PATCH, &node.bob_uri(), Some(&tag), on)
        .await;
    assert_eq!(bob.taken(OLD).await, [REFUSED, OK, OK]);
}

#[tokio::test]
async fn a_deleted_account_is_refused_with_every_credential_at_once() {
    let node = node().await;
    let mut bob = Bob::warm(&node).await;
    node.root(Method::DELETE, &node.bob_uri(), None, None).await;

    assert_eq!(bob.taken(OLD).await, [REFUSED, REFUSED, REFUSED]);
    assert_eq!(bob.reads_accounts(OLD).await, [REFUSED, REFUSED, REFUSED]);
    let stored = UserRepo::get(&node.store, node.bob).await.expect("store");
    assert!(stored.is_none());
}

#[tokio::test]
async fn a_reset_ends_the_sessions_and_the_old_password_and_keeps_the_api_tokens() {
    let node = node().await;
    let mut bob = Bob::warm(&node).await;
    let uri = format!("{}/actions/reset-password", node.bob_uri());
    node.root(Method::POST, &uri, None, Some(json!({ "password": NEW })))
        .await;

    // A reset does not revoke an API token.
    assert_eq!(bob.taken(OLD).await, [REFUSED, REFUSED, OK]);
    assert_eq!(bob.reads_accounts(OLD).await, [REFUSED, REFUSED, OK]);
    let (status, _) = node.get_with(ME, &basic("bob", NEW)).await;
    assert_eq!(status, OK, "the new password");
    let (status, json) = bob.browser.login(OLD).await;
    assert_eq!(status, REFUSED, "{json}");
    let mut again = Browser::signed_in(&node, NEW).await;
    assert_eq!(again.live().await, OK);
}

#[tokio::test]
async fn signing_a_user_out_ends_the_sessions_and_nothing_else() {
    let node = node().await;
    let mut bob = Bob::warm(&node).await;
    let mut elsewhere = Browser::signed_in(&node, OLD).await;
    assert_eq!(elsewhere.live().await, OK);
    assert_eq!(elsewhere.get(USERS).await.0, OK);
    node.clock.advance(Duration::from_millis(100));
    let uri = format!("{}/actions/sign-out", node.bob_uri());
    node.root(Method::POST, &uri, None, None).await;

    assert_eq!(bob.taken(OLD).await, [REFUSED, OK, OK]);
    assert_eq!(bob.reads_accounts(OLD).await, [REFUSED, OK, OK]);
    assert_eq!(elsewhere.live().await, REFUSED);
    // The same instant, begun after the cut: a new session is not taken for an old one.
    let mut again = Browser::signed_in(&node, OLD).await;
    assert_eq!(again.live().await, OK);
}

#[tokio::test]
async fn a_role_that_was_taken_away_stops_granting_with_the_next_request() {
    let node = node().await;
    let mut bob = Bob::warm(&node).await;
    let tag = node.tag_of_bob().await;
    let uri = format!("{}/roles", node.bob_uri());
    let none = Some(json!({ "role_ids": [] }));
    node.root(Method::PUT, &uri, Some(&tag), none).await;

    let forbidden = StatusCode::FORBIDDEN;
    assert_eq!(
        bob.reads_accounts(OLD).await,
        [forbidden, forbidden, forbidden]
    );
    // The account itself is what it was: only the right is gone.
    assert_eq!(bob.taken(OLD).await, [OK, OK, OK]);

    let tag = node.tag_of_bob().await;
    let admin = Some(json!({ "role_ids": [role(ROLE_NX_ADMIN)] }));
    node.root(Method::PUT, &uri, Some(&tag), admin).await;
    assert_eq!(bob.reads_accounts(OLD).await, [OK, OK, OK]);
}
