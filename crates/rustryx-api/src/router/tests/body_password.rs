//! The failure limit of a client address for a password that arrives in a request body, through
//! the whole stack: the guard around the middleware, and a route that calls
//! `verify_body_password` as a route module outside this crate does.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::routing::post;
use http::request::Parts;
use http::{Method, StatusCode};
use rustryx_core::identity::{AuthMethod, Credentials, Principal};
use rustryx_core::{AuthError, Secret};

use crate::rate_limit::address_key;
use crate::test_support::{
    Reply, StubAuth, TestModule, call, get_uri, principal, request, state_with_settings,
};
use crate::{
    ApiError, ApiJson, ApiSettings, AppState, BodyPasswordRefusal, RateLimitSettings, Requires,
    RouteModule, RouteSet, RouterBuilder, verify_body_password,
};

/// The address the attempts come from.
pub(super) const PEER: [u8; 4] = [198, 51, 100, 7];
/// A token the chain accepts, as a header.
pub(super) const GOOD_TOKEN: &str = "Bearer ryx_good";

/// A route that takes a user name and a password from its body.
pub(super) struct SignIn;

#[derive(serde::Deserialize)]
pub(super) struct Document {
    pub(super) name: String,
    pub(super) password: String,
}

impl RouteModule for SignIn {
    fn name(&self) -> &'static str {
        "sign-in"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        routes.route("/api/sign-in", Requires::Public, post(sign_in))
    }
}

async fn sign_in(
    State(state): State<AppState>,
    parts: Parts,
    ApiJson(document): ApiJson<Document>,
) -> Result<String, ApiError> {
    let password = Secret::new(document.password);
    answer(verify_body_password(&state, &parts, &document.name, password).await)
}

pub(super) fn answer(verified: Result<Principal, BodyPasswordRefusal>) -> Result<String, ApiError> {
    match verified {
        Ok(principal) => Ok(principal.username),
        Err(BodyPasswordRefusal::NotAttempted(error)) => Err(error),
        Err(BodyPasswordRefusal::Failed(error)) => Err(error.into()),
    }
}

/// `alice` has the password `right` and the token `ryx_good`. Four accounts cannot be verified
/// at all, each for its own reason. Everything else is refused.
fn chain() -> Arc<StubAuth> {
    StubAuth::new(|credentials, _| verdict(credentials))
}

pub(super) fn verdict(credentials: &Credentials) -> Result<Option<Principal>, AuthError> {
    match credentials {
        Credentials::Basic { username, password } => match username.as_str() {
            "alice" if password.expose() == "right" => {
                Ok(Some(principal("alice", AuthMethod::BasicLocal, "r")))
            }
            "down" => Err(AuthError::ProviderUnavailable("ldap".into())),
            "busy" => Err(AuthError::Overloaded),
            "blind" => Err(AuthError::GuardUnavailable),
            "locked" => Err(AuthError::LockedOut {
                retry_after: Duration::from_secs(60),
            }),
            _ => Err(AuthError::InvalidCredentials),
        },
        Credentials::Bearer(token) if token.expose() == "ryx_good" => {
            Ok(Some(principal("alice", AuthMethod::ApiToken, "r")))
        }
        _ => Err(AuthError::InvalidToken("unknown")),
    }
}

fn router(state: AppState) -> Router {
    RouterBuilder::new(state)
        .module(Arc::new(SignIn))
        .module(TestModule::new())
        .build()
}

/// A state with the rate limit on, so far above the test traffic that only the failure limit
/// can refuse anything.
pub(super) fn limited(edit: impl FnOnce(&mut ApiSettings)) -> AppState {
    state_with_settings(|settings| {
        settings.rate_limit = Some(RateLimitSettings {
            requests_per_second: 1000,
            burst: 1000,
        });
        edit(settings);
    })
}

pub(super) fn from_peer(
    peer: Option<[u8; 4]>,
    mut request: http::Request<Body>,
) -> http::Request<Body> {
    if let Some(peer) = peer {
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((peer, 4000))));
    }
    request
}

/// A sign-in with the password in the body, and the header a client may send along.
fn attempt(
    peer: Option<[u8; 4]>,
    name: &str,
    password: &str,
    authorization: Option<&str>,
) -> http::Request<Body> {
    attempt_at("/api/sign-in", peer, (name, password), authorization)
}

pub(super) fn attempt_at(
    uri: &str,
    peer: Option<[u8; 4]>,
    (name, password): (&str, &str),
    authorization: Option<&str>,
) -> http::Request<Body> {
    let mut builder = request(Method::POST, uri).header("content-type", "application/json");
    if let Some(value) = authorization {
        builder = builder.header("authorization", value);
    }
    let body = serde_json::json!({ "name": name, "password": password }).to_string();
    from_peer(peer, builder.body(Body::from(body)).expect("request"))
}

/// A request that authenticates with the header alone.
pub(super) fn with_header(peer: [u8; 4], authorization: &str) -> http::Request<Body> {
    let builder = request(Method::GET, "/api/whoami").header("authorization", authorization);
    from_peer(Some(peer), builder.body(Body::empty()).expect("request"))
}

async fn wrong(router: &Router, account: &str, authorization: Option<&str>) -> Reply {
    call(router, attempt(Some(PEER), account, "guess", authorization)).await
}

/// The passwords the chain was asked about.
pub(super) fn passwords_seen(auth: &StubAuth) -> usize {
    auth.seen()
        .iter()
        .filter(|(credentials, _)| matches!(credentials, Credentials::Basic { .. }))
        .count()
}

/// How many failed credential checks the address has left: wrong tokens in the header, until
/// the guard refuses one.
pub(super) async fn failures_left(router: &Router, peer: [u8; 4]) -> usize {
    for spent in 0..=20 {
        let guess = format!("Bearer ryx_guess{spent}");
        let reply = call(router, with_header(peer, &guess)).await;
        if reply.status == StatusCode::TOO_MANY_REQUESTS {
            return spent;
        }
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "guess {spent}");
    }
    panic!("the address was never refused");
}

pub(super) async fn assert_nothing_charged(state: &AppState) {
    let failures = state.auth_failures().expect("the limit is on");
    let key = address_key(IpAddr::from(PEER));
    assert_eq!(failures.wait_time(&key).await, None, "nothing was charged");
}

pub(super) fn assert_refused(reply: &Reply) {
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(reply.error_code(), "rate_limited");
    assert!(reply.header("retry-after").is_some());
    assert_eq!(
        reply.json()["error"]["message"],
        "Too many failed authentication attempts, slow down"
    );
}

#[tokio::test(start_paused = true)]
async fn must_not_let_one_address_try_a_password_on_many_accounts() {
    // One try per account never trips the login guard of the chain, which counts per account.
    let auth = chain();
    let router = router(limited(|_| {}).with_authenticator(auth.clone()));
    for account in 0..10 {
        let reply = wrong(&router, &format!("user{account}"), None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "account {account}");
    }
    assert_refused(&wrong(&router, "user10", None).await);
    assert_eq!(
        passwords_seen(&auth),
        10,
        "the refused password never reached the chain"
    );
    let metrics = get_uri(&router, "/metrics").await.text();
    assert!(
        metrics.contains(r#"http_shed_total{reason="auth_failure_limit"} 1"#),
        "{metrics}"
    );

    // The bucket is the one of the guard: a token in the header is refused as well.
    let guess = call(&router, with_header(PEER, "Bearer ryx_guess")).await;
    assert_eq!(guess.status, StatusCode::TOO_MANY_REQUESTS);
    // Another address has its own budget.
    let other = attempt(Some([198, 51, 100, 8]), "user0", "guess", None);
    assert_eq!(call(&router, other).await.status, StatusCode::UNAUTHORIZED);
    // Ten failures per minute come back.
    tokio::time::advance(Duration::from_secs(6)).await;
    let later = wrong(&router, "user11", None).await;
    assert_eq!(later.status, StatusCode::UNAUTHORIZED, "one regained");
}

#[tokio::test(start_paused = true)]
async fn must_not_let_a_valid_token_in_the_header_lift_the_limit_from_body_passwords() {
    let auth = chain();
    let router = router(limited(|_| {}).with_authenticator(auth.clone()));
    // The token verifies from this address: the guard remembers it and no longer refuses it.
    let known = call(&router, with_header(PEER, GOOD_TOKEN)).await;
    assert_eq!(known.status, StatusCode::OK);
    for account in 0..10 {
        let reply = wrong(&router, &format!("user{account}"), Some(GOOD_TOKEN)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "account {account}");
    }
    assert_refused(&wrong(&router, "user10", Some(GOOD_TOKEN)).await);
    assert_eq!(passwords_seen(&auth), 10);
    // Only the password is refused. The token is still a good credential of this address.
    let token = call(&router, with_header(PEER, GOOD_TOKEN)).await;
    assert_eq!(token.status, StatusCode::OK);
}

/// The guard charges the 401 of a request that carries the header, so the handler must not
/// charge it again: ten such failures fit the budget, not five.
#[tokio::test(start_paused = true)]
async fn a_wrong_body_password_next_to_a_header_credential_costs_one_token() {
    let auth = chain();
    let router = router(limited(|_| {}).with_authenticator(auth.clone()));
    for account in 0..10 {
        let reply = wrong(&router, &format!("user{account}"), Some(GOOD_TOKEN)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "account {account}");
    }
    assert_refused(&wrong(&router, "user10", Some(GOOD_TOKEN)).await);
    assert_eq!(passwords_seen(&auth), 10);
}

#[tokio::test(start_paused = true)]
async fn must_not_charge_an_outage_an_overload_or_a_lockout() {
    for account in ["down", "busy", "blind", "locked"] {
        let auth = chain();
        let router = router(limited(|_| {}).with_authenticator(auth.clone()));
        for _ in 0..15 {
            let reply = wrong(&router, account, None).await;
            let expected = if account == "locked" {
                (StatusCode::TOO_MANY_REQUESTS, "locked_out")
            } else {
                (StatusCode::SERVICE_UNAVAILABLE, reply_code(account))
            };
            assert_eq!((reply.status, reply.error_code().as_str()), expected);
        }
        assert_eq!(
            passwords_seen(&auth),
            15,
            "{account}: none was refused unseen"
        );
        assert_eq!(failures_left(&router, PEER).await, 10, "{account}");
    }
}

pub(super) fn reply_code(account: &str) -> &'static str {
    match account {
        "down" => "identity_provider_unavailable",
        "busy" => "overloaded",
        _ => "login_unavailable",
    }
}

#[tokio::test(start_paused = true)]
async fn must_not_charge_a_password_that_was_never_looked_at() {
    // Plain HTTP while HTTPS is required: the refusal comes first and costs nothing.
    let auth = chain();
    let plain = limited(|settings| settings.require_https = true);
    let router_over_http = router(plain.with_authenticator(auth.clone()));
    for _ in 0..15 {
        let reply = wrong(&router_over_http, "user", None).await;
        assert_eq!(
            (reply.status, reply.error_code().as_str()),
            (StatusCode::FORBIDDEN, "https_required")
        );
    }
    assert_eq!(passwords_seen(&auth), 0);
    assert_eq!(failures_left(&router_over_http, PEER).await, 10);

    // No authenticator: nothing looked at the password.
    let state = limited(|_| {});
    let unwired = router(state.clone());
    for _ in 0..15 {
        let reply = wrong(&unwired, "user", None).await;
        assert_eq!(
            (reply.status, reply.error_code().as_str()),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "authentication_unavailable"
            )
        );
    }
    assert_nothing_charged(&state).await;
}

/// The rule: `verify_body_password` remembers no password as a good one. So once other
/// failures have spent the budget of an address, a correct password from that address is
/// answered 429 until the bucket refills. Before that it works, and it costs nothing.
#[tokio::test(start_paused = true)]
async fn a_correct_password_from_an_address_that_spent_its_budget_waits_for_the_refill() {
    let auth = chain();
    let router = router(limited(|_| {}).with_authenticator(auth.clone()));
    let right = || attempt(Some(PEER), "alice", "right", None);
    for _ in 0..12 {
        let reply = call(&router, right()).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        assert_eq!(reply.text(), "alice");
    }
    for account in 0..10 {
        let reply = wrong(&router, &format!("user{account}"), None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "account {account}");
    }
    assert_refused(&call(&router, right()).await);
    assert_eq!(
        passwords_seen(&auth),
        22,
        "the refused one was not looked at"
    );

    tokio::time::advance(Duration::from_secs(6)).await;
    let reply = call(&router, right()).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
}

#[tokio::test]
async fn without_the_rate_limit_or_a_client_address_no_body_password_is_refused() {
    let off = router(state_with_settings(|_| {}).with_authenticator(chain()));
    for account in 0..30 {
        let reply = wrong(&off, &format!("user{account}"), None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "account {account}");
    }
    // In-process use: without a peer address there is nothing to key a bucket on.
    let on = router(limited(|_| {}).with_authenticator(chain()));
    for account in 0..30 {
        let request = attempt(None, &format!("user{account}"), "guess", None);
        let reply = call(&on, request).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "account {account}");
    }
}
