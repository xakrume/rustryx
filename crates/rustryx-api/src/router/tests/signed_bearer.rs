//! A bearer the registry signed and an address that has no failed check left. Registry clients
//! take a new bearer for almost every pull, so the guard has never seen it. It asks the registry
//! hook whether the token is signed, on `/v2` only, and leaves the verdict to the middleware.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::routing::{get, post};
use http::request::Parts;
use http::{Method, StatusCode};
use rustryx_core::identity::{AuthMethod, Principal};
use rustryx_core::{AuthError, Secret};

use super::body_password::{
    Document, PEER, answer, assert_refused, attempt_at, failures_left, from_peer, limited,
    passwords_seen, verdict,
};
use crate::test_support::{Reply, StubAuth, TestModule, call, principal, request};
use crate::{
    ApiError, ApiJson, AppState, RegistryBearerTokens, Requires, RouteModule, RouteSet,
    RouterBuilder, verify_body_basic,
};

const SIGNED: &str = "Bearer reg_signed";
/// Signed too, but the API token behind it was revoked.
const REVOKED: &str = "Bearer reg_signed_revoked";
const FORGED: &str = "Bearer reg_forged";

/// Signed every token that begins with `reg_signed`, and counts what it is asked.
#[derive(Default)]
struct Registry {
    accepted: Mutex<Vec<String>>,
    signatures: AtomicUsize,
}

impl Registry {
    /// How often it was asked for a signature, and for a verdict.
    fn asked(&self) -> (usize, usize) {
        let verdicts = self.accepted.lock().expect("lock").len();
        (self.signatures.load(Ordering::SeqCst), verdicts)
    }
}

#[async_trait]
impl RegistryBearerTokens for Registry {
    async fn accept(&self, token: &str) -> Result<Option<Principal>, AuthError> {
        self.accepted.lock().expect("lock").push(token.to_owned());
        match token {
            "reg_signed" => Ok(Some(principal("puller", AuthMethod::ApiToken, "r"))),
            "reg_signed_revoked" => Err(AuthError::TokenRevoked),
            "reg_forged" => Err(AuthError::InvalidToken("forged")),
            _ => Ok(None),
        }
    }

    fn is_signed(&self, token: &str) -> bool {
        self.signatures.fetch_add(1, Ordering::SeqCst);
        token.starts_with("reg_signed")
    }
}

/// `/v2/` answers whoever asks. `POST /v2/token` takes a password from its body.
struct Distribution;

impl RouteModule for Distribution {
    fn name(&self) -> &'static str {
        "distribution"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        routes
            .route("/v2/", Requires::Public, get(|| async { "ok" }))
            .route("/v2x", Requires::Public, get(|| async { "ok" }))
            .route("/v2/token", Requires::Public, post(sign_in))
    }
}

async fn sign_in(
    State(state): State<AppState>,
    parts: Parts,
    ApiJson(document): ApiJson<Document>,
) -> Result<String, ApiError> {
    let secret = Secret::new(document.password);
    answer(verify_body_basic(&state, &parts, &document.name, secret).await)
}

struct TestNode {
    router: Router,
    chain: Arc<StubAuth>,
    registry: Arc<Registry>,
}

fn router(state: AppState) -> Router {
    RouterBuilder::new(state)
        .module(Arc::new(Distribution))
        .module(TestModule::new())
        .build()
}

fn node() -> TestNode {
    let chain = StubAuth::new(|credentials, _| verdict(credentials));
    let registry = Arc::new(Registry::default());
    let state = limited(|_| {})
        .with_authenticator(chain.clone())
        .with_registry_bearer(registry.clone());
    TestNode {
        router: router(state),
        chain,
        registry,
    }
}

/// A node whose failed checks from [`PEER`] are all spent.
async fn spent_node() -> TestNode {
    let node = node();
    assert_eq!(failures_left(&node.router, PEER).await, 10);
    assert_eq!(node.registry.asked(), (0, 0), "nothing was asked on /api");
    node
}

async fn ask(router: &Router, uri: &str, authorization: &[&str]) -> Reply {
    let mut builder = request(Method::GET, uri);
    for value in authorization {
        builder = builder.header("authorization", *value);
    }
    let request = builder.body(Body::empty()).expect("request");
    call(router, from_peer(Some(PEER), request)).await
}

#[tokio::test(start_paused = true)]
async fn a_signed_bearer_nobody_has_used_passes_with_the_budget_spent() {
    let node = spent_node().await;
    for _ in 0..3 {
        let reply = ask(&node.router, "/v2/", &[SIGNED]).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    }
    // It verified the first time, so the guard knew it afterwards.
    assert_eq!(node.registry.asked(), (1, 3));
}

#[tokio::test(start_paused = true)]
async fn must_not_let_an_unsigned_bearer_pass_with_the_budget_spent() {
    let node = spent_node().await;
    let seen = node.chain.seen().len();
    for (asked, header) in [FORGED, "Bearer ryx_good"].into_iter().enumerate() {
        assert_refused(&ask(&node.router, "/v2/", &[header]).await);
        assert_eq!(node.registry.asked(), (asked + 1, 0), "{header}");
    }
    assert_eq!(node.chain.seen().len(), seen, "the chain was not asked");
}

#[tokio::test(start_paused = true)]
async fn must_not_let_a_signed_bearer_pass_outside_the_distribution_api() {
    let node = spent_node().await;
    let seen = node.chain.seen().len();
    for uri in ["/api/whoami", "/v2x"] {
        assert_refused(&ask(&node.router, uri, &[SIGNED]).await);
    }
    assert_eq!(node.registry.asked(), (0, 0));
    assert_eq!(node.chain.seen().len(), seen);
}

/// A signature is no login. The refusal costs the address a check it does not have, so its wait
/// grows by the six seconds of one check, and the bearer is asked about again every time.
#[tokio::test(start_paused = true)]
async fn a_signed_bearer_the_registry_refuses_is_charged_and_not_remembered() {
    let node = spent_node().await;
    for asked in 1..=2 {
        let reply = ask(&node.router, "/v2/", &[REVOKED]).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.error_code(), "token_revoked");
        assert_eq!(node.registry.asked(), (asked, asked));
    }
    // Without the two charges the first check would be back after six seconds.
    tokio::time::advance(Duration::from_secs(17)).await;
    assert_refused(&ask(&node.router, "/api/whoami", &["Bearer ryx_guess"]).await);
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(failures_left(&node.router, PEER).await, 1);
}

#[tokio::test(start_paused = true)]
async fn the_signature_is_not_asked_for_while_the_address_has_checks_left() {
    let node = node();
    for (header, status) in [
        (SIGNED, StatusCode::OK),
        (REVOKED, StatusCode::UNAUTHORIZED),
        (FORGED, StatusCode::UNAUTHORIZED),
    ] {
        let reply = ask(&node.router, "/v2/", &[header]).await;
        assert_eq!(reply.status, status, "{header}");
    }
    assert_eq!(node.registry.asked(), (0, 3));
    assert_eq!(failures_left(&node.router, PEER).await, 8);
}

#[tokio::test(start_paused = true)]
async fn must_not_let_a_header_that_is_not_one_bearer_pass() {
    let node = spent_node().await;
    let seen = node.chain.seen().len();
    let headers: [&[&str]; 6] = [
        &["Basic YWxpY2U6cmlnaHQ="],
        &["Bearer"],
        &["Digest reg_signed"],
        &["reg_signed"],
        &[SIGNED, SIGNED],
        &[SIGNED, "Bearer ryx_guess"],
    ];
    for header in headers {
        assert_refused(&ask(&node.router, "/v2/", header).await);
    }
    assert_eq!(node.registry.asked(), (0, 0));
    assert_eq!(node.chain.seen().len(), seen);
}

#[tokio::test(start_paused = true)]
async fn without_a_registry_every_unknown_bearer_waits() {
    let chain = StubAuth::new(|credentials, _| verdict(credentials));
    let router = router(limited(|_| {}).with_authenticator(chain.clone()));
    assert_eq!(failures_left(&router, PEER).await, 10);
    let seen = chain.seen().len();
    assert_refused(&ask(&router, "/v2/", &[SIGNED]).await);
    assert_eq!(chain.seen().len(), seen);
}

/// Anyone can get a signed bearer: the registry issues one to an anonymous caller. It must not
/// be a way to try passwords.
#[tokio::test(start_paused = true)]
async fn must_not_let_a_signed_bearer_lift_the_limit_from_a_pair_in_the_body() {
    let node = spent_node().await;
    let passwords = passwords_seen(&node.chain);
    for pair in [("user", "guess"), ("alice", "right")] {
        let attempt = attempt_at("/v2/token", Some(PEER), pair, Some(SIGNED));
        assert_refused(&call(&node.router, attempt).await);
    }
    assert_eq!(passwords_seen(&node.chain), passwords);
    // The guard let both requests in. What refused them is the budget of the pair.
    assert_eq!(node.registry.asked(), (1, 2));
}

/// The composition root may call the `with_*` of the state in any order.
#[tokio::test(start_paused = true)]
async fn the_guard_has_the_registry_whatever_the_order_of_the_wiring() {
    let settings = limited(|_| {}).settings().clone();
    let registry = Arc::new(Registry::default());
    let chain = || StubAuth::new(|credentials, _| verdict(credentials));
    let first = AppState::unwired()
        .with_registry_bearer(registry.clone())
        .with_authenticator(chain())
        .with_settings(settings.clone());
    let last = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(chain())
        .with_registry_bearer(registry);
    for state in [first, last] {
        let router = router(state);
        assert_eq!(failures_left(&router, PEER).await, 10);
        let reply = ask(&router, "/v2/", &[SIGNED]).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    }
}
