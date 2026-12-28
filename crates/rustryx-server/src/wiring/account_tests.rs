//! The password change and the sign-out from every session with nothing mocked between the HTTP
//! layer and the stores: the real chain, its caches, the token service and the adapters.
//!
//! Every credential is used before the change, so that whatever the chain keeps of it is warm.
//! The store has no bus of its own here: what makes the chain forget is the operation itself.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use futures::{FutureExt, StreamExt};
use http::{Method, Request, StatusCode, header};
use rustryx_api::{ApiSettings, AppState, CSRF_COOKIE, RouterBuilder, SESSION_COOKIE};
use rustryx_auth::chain::AuthService;
use rustryx_auth::passwords::{BlockingGate, GateConfig, PasswordConfig, Passwords};
use rustryx_config::AppConfig;
use rustryx_core::Secret;
use rustryx_core::error::AuthError;
use rustryx_core::identity::{AuthContext, AuthFailure, Credentials, Principal, UserSource};
use rustryx_core::ids::UserId;
use rustryx_core::ports::{Authenticator, InvalidationBus, InvalidationEvent, UserRepo};
use rustryx_testkit::{FixedClock, MemInvalidationBus, MemStore, fixtures};
use serde_json::{Value, json};
use time::macros::datetime;
use tokio::sync::oneshot;
use tower::ServiceExt;

use super::catalog_search_tests::{Gate, module};
use super::store::Repos;
use super::{identity, native_auth_module, session_manager};

const ORIGIN: &str = "https://repo.example.test";
const OLD: &str = "a-long-enough-password-1";
const NEW: &str = "another-long-password-2";
const PASSWORD: &str = "/api/v1/me/password";
const EVERYWHERE: &str = "/api/v1/me/actions/sign-out-everywhere";

/// The real chain. It can hold back the answer to one password that it has verified.
struct HeldChain {
    chain: Arc<AuthService>,
    hold: Mutex<Option<Hold>>,
}

struct Hold {
    verified: oneshot::Sender<()>,
    go_on: oneshot::Receiver<()>,
}

impl HeldChain {
    /// Holds the next password. The first end tells when it was verified, the second lets go.
    fn hold(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (verified, was_verified) = oneshot::channel();
        let (let_go, go_on) = oneshot::channel();
        *self.hold.lock().expect("lock") = Some(Hold { verified, go_on });
        (was_verified, let_go)
    }

    fn held(&self, credentials: &Credentials) -> Option<Hold> {
        let password = matches!(credentials, Credentials::Basic { .. });
        let mut hold = self.hold.lock().expect("lock");
        password.then(|| hold.take()).flatten()
    }
}

#[async_trait]
impl Authenticator for HeldChain {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        context: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        let answer = self.authenticate_detailed(credentials, context).await;
        answer.map_err(|failure| failure.error)
    }

    async fn authenticate_detailed(
        &self,
        credentials: &Credentials,
        context: &AuthContext,
    ) -> Result<Option<Principal>, AuthFailure> {
        let hold = self.held(credentials);
        let answer = self.chain.authenticate_detailed(credentials, context).await;
        if let Some(hold) = hold {
            hold.verified.send(()).expect("the test waits");
            hold.go_on.await.expect("the test lets go");
        }
        answer
    }
}

struct Node {
    chain: Arc<HeldChain>,
    store: MemStore,
    clock: FixedClock,
    bus: MemInvalidationBus,
    router: Router,
    alice: UserId,
}

/// A node at a fraction of a second, with nanoseconds, as the wall clock has them.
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

    let new = fixtures::user("alice", UserSource::Local);
    let alice = UserRepo::create(&store, &new).await.expect("alice").id;
    let hash = identity.passwords.hash(&Secret::new(OLD)).await;
    UserRepo::set_password_hash(&store, alice, hash.expect("hash").expose())
        .await
        .expect("password");

    let chain = Arc::new(HeldChain {
        chain: Arc::clone(&identity.service),
        hold: Mutex::new(None),
    });
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    settings.service_origin = Some(ORIGIN.to_owned());
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::clone(&chain) as _)
        .with_rbac(Arc::new(Gate))
        .with_sessions(sessions);
    let tokens = module(&store, Arc::new(store.audit_sink()));
    let router = RouterBuilder::new(state)
        .module(native_auth_module(&config, &identity, &repos, shared()))
        .module(Arc::new(tokens))
        .build();
    Node {
        chain,
        store,
        clock,
        bus,
        router,
        alice,
    }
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

    /// `GET /me` with an `Authorization` header: 200 and the name, or the refusal.
    async fn me_with(&self, authorization: &str) -> (StatusCode, Value) {
        let request = Request::builder()
            .uri("/api/v1/me")
            .header(header::AUTHORIZATION, authorization)
            .body(Body::empty())
            .expect("request");
        let (status, _, json) = self.send(request).await;
        (status, json["user"]["username"].clone())
    }

    async fn stored_hash(&self) -> String {
        let user = UserRepo::get(&self.store, self.alice).await.expect("store");
        let hash = user.expect("alice").password_hash.expect("hash");
        hash.expose().to_owned()
    }
}

/// The header a client sends for `alice` and `password`.
fn basic(password: &str) -> String {
    let request = reqwest::Client::new()
        .get(ORIGIN)
        .basic_auth("alice", Some(password))
        .build()
        .expect("request");
    let value = &request.headers()[header::AUTHORIZATION];
    value.to_str().expect("text").to_owned()
}

/// A browser with its cookies.
struct Browser<'a> {
    node: &'a Node,
    jar: BTreeMap<String, String>,
}

impl<'a> Browser<'a> {
    fn new(node: &'a Node) -> Self {
        let jar = BTreeMap::new();
        Self { node, jar }
    }

    async fn signed_in(node: &'a Node, password: &str) -> Browser<'a> {
        let mut browser = Self::new(node);
        let (status, json) = browser.login(password).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        browser
    }

    async fn login(&mut self, password: &str) -> (StatusCode, Value) {
        let body = json!({ "username": "alice", "password": password });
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

    /// A request that only a live session may make.
    async fn session(&mut self) -> StatusCode {
        self.send(Method::GET, "/api/v1/auth/csrf", None).await.0
    }

    async fn change(&mut self, current: &str) -> (StatusCode, Value) {
        let body = json!({ "current_password": current, "new_password": NEW });
        self.send(Method::PUT, PASSWORD, Some(body)).await
    }

    /// The same browser before it received new cookies.
    fn copy(&self) -> Self {
        let jar = self.jar.clone();
        Self {
            node: self.node,
            jar,
        }
    }
}

#[tokio::test]
async fn a_new_password_ends_every_other_session_and_the_old_password_at_once() {
    let node = node().await;
    let mut here = Browser::signed_in(&node, OLD).await;
    let mut elsewhere = Browser::signed_in(&node, OLD).await;
    for _ in 0..2 {
        assert_eq!(here.session().await, StatusCode::OK);
        assert_eq!(elsewhere.session().await, StatusCode::OK);
        let (status, name) = node.me_with(&basic(OLD)).await;
        assert_eq!((status, name), (StatusCode::OK, json!("alice")));
    }
    let mut before = here.copy();
    let mut events = node.bus.subscribe();
    node.clock.advance(Duration::from_millis(100));

    let (status, json) = here.change(OLD).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{json}");

    // The clock has not moved since the cut: the new cookie is from the same instant.
    assert_eq!(here.session().await, StatusCode::OK);
    let refresh = "/api/v1/auth/session/refresh";
    let (status, json) = here.send(Method::POST, refresh, None).await;
    assert_eq!(status, StatusCode::OK, "the CSRF cookie is new too: {json}");
    assert_eq!(elsewhere.session().await, StatusCode::UNAUTHORIZED);
    assert_eq!(before.session().await, StatusCode::UNAUTHORIZED);

    let (status, _) = node.me_with(&basic(OLD)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "Basic, cached until now");
    let (status, _) = node.me_with(&basic(NEW)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = Browser::new(&node).login(OLD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Browser::signed_in(&node, NEW).await;

    let told = events.next().now_or_never().flatten();
    assert_eq!(told, Some(InvalidationEvent::User(node.alice.as_uuid())));
}

#[tokio::test]
async fn signing_out_everywhere_holds_at_once_and_a_login_in_the_same_second_works() {
    let node = node().await;
    let mut here = Browser::signed_in(&node, OLD).await;
    let mut elsewhere = Browser::signed_in(&node, OLD).await;
    assert_eq!(here.session().await, StatusCode::OK);
    assert_eq!(elsewhere.session().await, StatusCode::OK);
    let mut copied = here.copy();
    let mut events = node.bus.subscribe();
    node.clock.advance(Duration::from_millis(100));

    let (status, json) = here.send(Method::POST, EVERYWHERE, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{json}");
    assert!(here.jar.is_empty(), "the browser forgot the session");
    assert_eq!(copied.session().await, StatusCode::UNAUTHORIZED);
    assert_eq!(elsewhere.session().await, StatusCode::UNAUTHORIZED);
    let told = events.next().now_or_never().flatten();
    assert_eq!(told, Some(InvalidationEvent::User(node.alice.as_uuid())));

    node.clock.advance(Duration::from_millis(100));
    let mut again = Browser::signed_in(&node, OLD).await;
    assert_eq!(again.session().await, StatusCode::OK);
}

/// The old password is verified, and stops being the password before the login is answered.
#[tokio::test]
async fn must_not_sign_in_with_a_password_that_was_changed_during_the_login() {
    let node = node().await;
    let mut here = Browser::signed_in(&node, OLD).await;
    let mut late = Browser::new(&node);
    let (verified, let_go) = node.chain.hold();
    let meanwhile = async {
        verified.await.expect("the old password was verified");
        node.clock.advance(Duration::from_millis(1));
        let (status, json) = here.change(OLD).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{json}");
        let_go.send(()).expect("the login waits");
    };
    let ((status, json), ()) = tokio::join!(late.login(OLD), meanwhile);

    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    assert_eq!(json["error"]["code"], "invalid_credentials");
    assert!(late.jar.is_empty(), "no session");
    assert_eq!(here.session().await, StatusCode::OK);
    // The clock stands still since the change: a login begun after it is not taken for an old one.
    let mut after = Browser::signed_in(&node, NEW).await;
    assert_eq!(after.session().await, StatusCode::OK);
}

#[tokio::test]
async fn must_not_sign_in_across_a_sign_out_from_every_session() {
    let node = node().await;
    let mut here = Browser::signed_in(&node, OLD).await;
    let mut late = Browser::new(&node);
    let (verified, let_go) = node.chain.hold();
    let meanwhile = async {
        verified.await.expect("the password was verified");
        node.clock.advance(Duration::from_millis(1));
        let (status, json) = here.send(Method::POST, EVERYWHERE, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{json}");
        let_go.send(()).expect("the login waits");
    };
    let ((status, json), ()) = tokio::join!(late.login(OLD), meanwhile);

    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    assert!(late.jar.is_empty(), "no session");
    let (status, json) = late.login(OLD).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the same second, begun after: {json}"
    );
    assert_eq!(late.session().await, StatusCode::OK);
}

/// The contract: both end sessions, and a token is revoked on its own.
#[tokio::test]
async fn api_tokens_survive_both_and_open_neither() {
    let node = node().await;
    let mut browser = Browser::signed_in(&node, OLD).await;
    let new = Some(json!({ "name": "ci" }));
    let (status, created) = browser.send(Method::POST, "/api/v1/me/tokens", new).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let token = created["secret"].as_str().expect("secret").to_owned();
    let bearer = format!("Bearer {token}");
    let works = || async {
        for authorization in [bearer.clone(), basic(&token)] {
            let (status, name) = node.me_with(&authorization).await;
            assert_eq!((status, name), (StatusCode::OK, json!("alice")));
        }
    };
    works().await;

    for (method, uri) in [(Method::PUT, PASSWORD), (Method::POST, EVERYWHERE)] {
        let body = json!({ "current_password": OLD, "new_password": NEW });
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, &bearer)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let (status, _, json) = node.send(request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {json}");
    }
    // Nor does it stand in for the current password.
    assert_eq!(browser.change(&token).await.0, StatusCode::UNAUTHORIZED);

    assert_eq!(browser.change(OLD).await.0, StatusCode::NO_CONTENT);
    works().await;
    let (status, _) = browser.send(Method::POST, EVERYWHERE, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    works().await;
}

#[tokio::test]
async fn wrong_current_passwords_lock_the_account_like_failed_logins() {
    let node = node().await;
    let mut browser = Browser::signed_in(&node, OLD).await;
    let hash = node.stored_hash().await;
    let mut refusals = Vec::new();
    for _ in 0..12 {
        let (status, json) = browser.change("not-the-password-1").await;
        refusals.push(
            json["error"]["code"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        );
        if status == StatusCode::TOO_MANY_REQUESTS {
            break;
        }
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    }
    assert_eq!(
        refusals.first().map(String::as_str),
        Some("invalid_credentials")
    );
    assert_eq!(refusals.last().map(String::as_str), Some("locked_out"));

    // The lock is the one of the login: the right password waits as well, in both places.
    let (status, json) = browser.change(OLD).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{json}");
    let (status, _) = Browser::new(&node).login(OLD).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(node.stored_hash().await, hash);
    assert_eq!(
        browser.session().await,
        StatusCode::OK,
        "the session goes on"
    );
}

/// The chain itself stores the current password with the parameters of today while it verifies
/// it, so the first comparison is lost to this very request.
#[tokio::test]
async fn a_hash_that_the_verification_renews_does_not_stop_the_change() {
    let node = node().await;
    let mut browser = Browser::signed_in(&node, OLD).await;
    let mut weak = PasswordConfig::recommended();
    weak.memory_kib = PasswordConfig::MIN_MEMORY_KIB;
    weak.iterations = PasswordConfig::MIN_ITERATIONS;
    let gate = Arc::new(BlockingGate::new(GateConfig::default()));
    let weak = Passwords::new(weak, gate).expect("parameters");
    let hash = weak.hash(&Secret::new(OLD)).await.expect("hash");
    UserRepo::set_password_hash(&node.store, node.alice, hash.expose())
        .await
        .expect("password");

    let (status, json) = browser.change(OLD).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{json}");
    Browser::signed_in(&node, NEW).await;
}

#[tokio::test]
async fn two_pages_that_refresh_with_one_cookie_both_get_a_session() {
    let node = node().await;
    let mut one = Browser::signed_in(&node, OLD).await;
    let mut two = one.copy();
    let first = one.jar.get(SESSION_COOKIE).cloned();
    let refresh = "/api/v1/auth/session/refresh";
    let (a, b) = tokio::join!(
        one.send(Method::POST, refresh, None),
        two.send(Method::POST, refresh, None)
    );
    assert_eq!((a.0, b.0), (StatusCode::OK, StatusCode::OK));
    for mut browser in [one, two] {
        assert_ne!(browser.jar.get(SESSION_COOKIE).cloned(), first);
        assert_eq!(browser.session().await, StatusCode::OK);
    }
}

#[tokio::test]
async fn a_store_that_is_down_changes_nothing() {
    let node = node().await;
    let mut browser = Browser::signed_in(&node, OLD).await;
    assert_eq!(browser.session().await, StatusCode::OK);
    let hash = node.stored_hash().await;
    node.store.set_unavailable(true);
    for (status, json) in [
        browser.change(OLD).await,
        browser.send(Method::POST, EVERYWHERE, None).await,
    ] {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
        assert_eq!(json["error"]["code"], "store_unavailable");
    }
    node.store.set_unavailable(false);
    assert_eq!(node.stored_hash().await, hash);
    assert_eq!(browser.session().await, StatusCode::OK);
}
