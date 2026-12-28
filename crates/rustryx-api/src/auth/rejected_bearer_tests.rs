//! The one request on which a bearer the chain refuses is not a 401: the request that signs in
//! with a password in its body. First `resolve` alone, with a predicate that names one request,
//! then the middleware and the guard of failed credentials around it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::routing::put;
use base64::Engine;

use super::*;
use crate::test_support::{
    StubAuth, TestModule, call, get_uri, principal, ready_state, request, state_with_settings,
};
use crate::{
    RateLimitSettings, RegistryBearerTokens, Requires, RouteModule, RouteSet, RouterBuilder,
};

/// The request the predicate of these tests names: `PUT /api/sign-in`.
const SIGN_IN: &str = "/api/sign-in";
const DEAD: &str = "Bearer ryx_dead";
const GOOD: &str = "Bearer ryx_good";
const PEER: [u8; 4] = [198, 51, 100, 7];

fn signs_in(state: AppState) -> AppState {
    state.with_body_sign_in(Arc::new(|parts: &Parts| {
        parts.method == Method::PUT && parts.uri.path() == SIGN_IN
    }))
}

fn head(method: Method, uri: &str, authorization: &[&str]) -> Parts {
    let mut builder = request(method, uri);
    for value in authorization {
        builder = builder.header(AUTHORIZATION, *value);
    }
    builder.body(()).expect("request").into_parts().0
}

fn sign_in_with(authorization: &str) -> Parts {
    head(Method::PUT, SIGN_IN, &[authorization])
}

async fn refusal(state: &AppState, parts: &Parts) -> ApiError {
    match resolve(state, parts).await {
        Ok(resolved) => panic!("the request went on as {}", resolved.principal.username),
        Err(error) => error,
    }
}

/// Every way the chain says that the bearer is no credential.
fn dead_bearer_chains() -> Vec<Arc<StubAuth>> {
    let refusals: [fn() -> AuthError; 5] = [
        || AuthError::InvalidCredentials,
        || AuthError::InvalidToken("unknown"),
        || AuthError::TokenExpired,
        || AuthError::TokenRevoked,
        || AuthError::AccountDisabled,
    ];
    let mut chains: Vec<Arc<StubAuth>> = refusals.into_iter().map(StubAuth::failing).collect();
    // No member of the chain claimed the bearer.
    chains.push(StubAuth::new(|_, _| Ok(None)));
    chains
}

// ---- resolve ------------------------------------------------------------------------------

#[tokio::test]
async fn a_bearer_the_chain_refuses_is_ignored_on_a_request_that_signs_in_with_its_body() {
    for (case, auth) in dead_bearer_chains().into_iter().enumerate() {
        let state = signs_in(ready_state().with_authenticator(auth.clone()));
        let Ok(resolved) = resolve(&state, &sign_in_with(DEAD)).await else {
            panic!("case {case}: the dead bearer ended the request");
        };
        assert!(resolved.principal.is_anonymous(), "case {case}");
        assert!(resolved.rejected_bearer, "case {case}: the route must know");
        assert!(resolved.session.is_none() && resolved.lost.is_none());
        assert_eq!(auth.seen().len(), 1, "case {case}: the chain was asked");
    }
}

#[tokio::test]
async fn must_not_ignore_a_refused_bearer_on_any_other_request() {
    for (case, auth) in dead_bearer_chains().into_iter().enumerate() {
        let state = signs_in(ready_state().with_authenticator(auth.clone()));
        for parts in [
            head(Method::GET, SIGN_IN, &[DEAD]),
            head(Method::DELETE, SIGN_IN, &[DEAD]),
            head(Method::PUT, "/api/sign-in/more", &[DEAD]),
            head(Method::PUT, "/api/whoami", &[DEAD]),
        ] {
            let error = refusal(&state, &parts).await;
            assert_eq!(error.status(), StatusCode::UNAUTHORIZED, "case {case}");
        }
        // No predicate installed: no request signs in with its body.
        let plain = ready_state().with_authenticator(auth);
        let error = refusal(&plain, &sign_in_with(DEAD)).await;
        assert_eq!(error.status(), StatusCode::UNAUTHORIZED, "case {case}");
    }
}

#[tokio::test]
async fn must_not_make_the_caller_anonymous_when_the_chain_could_not_decide() {
    let undecided: [(fn() -> AuthError, StatusCode); 8] = [
        (
            || AuthError::ProviderUnavailable("token store".into()),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (|| AuthError::Overloaded, StatusCode::SERVICE_UNAVAILABLE),
        (
            || AuthError::GuardUnavailable,
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            || AuthError::LockedOut {
                retry_after: Duration::from_secs(60),
            },
            StatusCode::TOO_MANY_REQUESTS,
        ),
        (
            || AuthError::GroupLookupFailed("ldap".into()),
            StatusCode::FORBIDDEN,
        ),
        (|| AuthError::AccessDenied("no role"), StatusCode::FORBIDDEN),
        (|| AuthError::UsernameConflict, StatusCode::CONFLICT),
        (
            || AuthError::Backend {
                context: "token lookup",
                source: "pool".into(),
            },
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ];
    for (make, status) in undecided {
        let state = signs_in(ready_state().with_authenticator(StubAuth::failing(make)));
        let error = refusal(&state, &sign_in_with(DEAD)).await;
        assert_eq!(error.status(), status, "{:?}", make());
    }
}

#[tokio::test]
async fn must_not_ignore_a_basic_header_or_a_header_that_does_not_parse() {
    let auth = StubAuth::failing(|| AuthError::InvalidCredentials);
    let state = signs_in(ready_state().with_authenticator(auth.clone()));
    let basic = format!("Basic {}", LENIENT_BASE64.encode("alice:wrong"));
    let error = refusal(&state, &sign_in_with(&basic)).await;
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(auth.seen().len(), 1, "the chain refused the password");

    let huge = format!("Bearer {}", "a".repeat(17 * 1024));
    for unusable in [
        "Bearer",
        "Bearer has space",
        "Digest x",
        "ryx_dead",
        huge.as_str(),
    ] {
        let error = refusal(&state, &sign_in_with(unusable)).await;
        assert_eq!(error.status(), StatusCode::UNAUTHORIZED, "{unusable:.20}");
    }
    let twice = head(Method::PUT, SIGN_IN, &[DEAD, DEAD]);
    let error = refusal(&state, &twice).await;
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED, "duplicated");
    assert_eq!(auth.seen().len(), 1, "none of these reached the chain");
}

#[tokio::test]
async fn must_not_ignore_a_bearer_while_no_authenticator_is_wired() {
    let state = signs_in(ready_state());
    let error = refusal(&state, &sign_in_with(DEAD)).await;
    assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(error.code(), "authentication_unavailable");
}

#[tokio::test]
async fn a_bearer_that_verifies_and_a_request_without_a_header_are_not_marked() {
    let auth = StubAuth::always(principal("ci-bot", AuthMethod::ApiToken, "r"));
    let state = signs_in(ready_state().with_authenticator(auth));
    let Ok(named) = resolve(&state, &sign_in_with(GOOD)).await else {
        panic!("a valid bearer was refused");
    };
    assert_eq!(named.principal.username, "ci-bot");
    assert!(!named.rejected_bearer);
    let Ok(anonymous) = resolve(&state, &head(Method::PUT, SIGN_IN, &[])).await else {
        panic!("a request without a credential was refused");
    };
    assert!(anonymous.principal.is_anonymous());
    assert!(!anonymous.rejected_bearer);
}

struct NoRegistryToken;

#[async_trait]
impl RegistryBearerTokens for NoRegistryToken {
    async fn accept(&self, _token: &str) -> Result<Option<Principal>, AuthError> {
        Err(AuthError::InvalidToken("not a registry token"))
    }

    fn is_signed(&self, _token: &str) -> bool {
        false
    }
}

/// The registry hook answers for a bearer on `/v2`. Its refusal is final, even if a predicate
/// were to name such a request.
#[tokio::test]
async fn must_not_ignore_a_bearer_the_registry_hook_refuses() {
    let state = ready_state()
        .with_authenticator(StubAuth::new(|_, _| Ok(None)))
        .with_registry_bearer(Arc::new(NoRegistryToken))
        .with_body_sign_in(Arc::new(|_: &Parts| true));
    let error = refusal(&state, &head(Method::PUT, "/v2/token", &[DEAD])).await;
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
}

// ---- through the middleware and the guard ---------------------------------------------------

/// The route of the predicate, as a route that found no password in the body would see the
/// request: who is calling, and whether a bearer was refused. `?refuse` makes it answer 401,
/// which is what such a route owes a marked request. The other queries are answers a login can
/// end in: `?missing` the 404 of a repository that does not exist, `?forbidden` the 403 of a
/// password over plain HTTP or of a user without access, `?locked` the 429 of a locked account
/// and `?outage` the 503 of a chain that could not check the password.
struct SignInRoute;

impl RouteModule for SignInRoute {
    fn name(&self) -> &'static str {
        "sign-in"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        routes.route(SIGN_IN, Requires::Public, put(seen_by_the_route))
    }
}

async fn seen_by_the_route(parts: Parts) -> Result<String, ApiError> {
    match parts.uri.query() {
        Some("refuse") => return Err(ApiError::unauthenticated()),
        Some("missing") => {
            let status = StatusCode::NOT_FOUND;
            return Err(ApiError::new(status, "not_found", "Not found"));
        }
        Some("forbidden") => return Err(ApiError::https_required()),
        Some("locked") => {
            let status = StatusCode::TOO_MANY_REQUESTS;
            return Err(ApiError::new(status, "locked_out", "Locked out"));
        }
        Some("outage") => return Err(ApiError::unavailable("identity_provider_unavailable")),
        _ => {}
    }
    let marked = parts.extensions.get::<RejectedBearer>().is_some();
    let caller = parts
        .extensions
        .get::<Principal>()
        .map_or("nobody", |principal| principal.username.as_str());
    Ok(format!("{caller} marked={marked}"))
}

/// `ryx_good` is the token of `ci-bot`. Every other bearer is unknown.
fn token_chain() -> Arc<StubAuth> {
    StubAuth::new(|credentials, _| match credentials {
        Credentials::Bearer(token) if token.expose() == "ryx_good" => {
            Ok(Some(principal("ci-bot", AuthMethod::ApiToken, "r")))
        }
        _ => Err(AuthError::InvalidToken("unknown")),
    })
}

/// The rate limit is on, far above the test traffic: only the failure limit can refuse.
fn limited_router() -> Router {
    let state = state_with_settings(|settings| {
        settings.rate_limit = Some(RateLimitSettings {
            requests_per_second: 1000,
            burst: 1000,
        });
    });
    RouterBuilder::new(signs_in(state.with_authenticator(token_chain())))
        .module(Arc::new(SignInRoute))
        .module(TestModule::new())
        .build()
}

fn from_peer(method: Method, uri: &str, authorization: Option<&str>) -> http::Request<Body> {
    let mut builder = request(method, uri);
    if let Some(value) = authorization {
        builder = builder.header(AUTHORIZATION, value);
    }
    let mut request = builder.body(Body::empty()).expect("request");
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((PEER, 4000))));
    request
}

/// Ten wrong tokens in the header: the whole budget of the address.
async fn spend_the_budget(router: &Router) {
    for guess in 0..10 {
        let header = format!("Bearer ryx_guess{guess}");
        let request = from_peer(Method::GET, "/api/only-get", Some(&header));
        let reply = call(router, request).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "guess {guess}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_route_learns_that_a_bearer_was_refused_and_the_attempt_is_still_counted() {
    let router = limited_router();
    let dead = call(&router, from_peer(Method::PUT, SIGN_IN, Some(DEAD))).await;
    assert_eq!(dead.status, StatusCode::OK, "{}", dead.text());
    assert_eq!(dead.text(), "anonymous marked=true");
    let good = call(&router, from_peer(Method::PUT, SIGN_IN, Some(GOOD))).await;
    assert_eq!(good.text(), "ci-bot marked=false");
    let none = call(&router, from_peer(Method::PUT, SIGN_IN, None)).await;
    assert_eq!(none.text(), "anonymous marked=false");
    // The same bearer on the same path with another method is a credential that failed.
    let read = call(&router, from_peer(Method::GET, SIGN_IN, Some(DEAD))).await;
    assert_eq!(read.status, StatusCode::UNAUTHORIZED);

    let metrics = get_uri(&router, "/metrics").await.text();
    assert!(
        metrics.contains(r#"auth_attempts_total{method="unknown",result="denied"} 2"#),
        "{metrics}"
    );
}

/// The request of a refused bearer may well end in 200: the password in the body signed the
/// user in. That must not make the bearer a credential the guard lets through from then on.
#[tokio::test(start_paused = true)]
async fn must_not_remember_a_refused_bearer_as_a_good_credential_of_its_address() {
    let router = limited_router();
    let dead = call(&router, from_peer(Method::PUT, SIGN_IN, Some(DEAD))).await;
    assert_eq!(dead.status, StatusCode::OK, "{}", dead.text());
    let good = call(&router, from_peer(Method::PUT, SIGN_IN, Some(GOOD))).await;
    assert_eq!(good.status, StatusCode::OK, "{}", good.text());
    spend_the_budget(&router).await;

    // A known good credential passes the guard, and the chain answers for it.
    let known = call(&router, from_peer(Method::GET, "/api/whoami", Some(GOOD))).await;
    assert_eq!(known.status, StatusCode::OK);
    assert_eq!(known.text(), "ci-bot");
    // The refused bearer does not: the guard answers before the chain is asked again.
    for uri in ["/api/whoami", SIGN_IN] {
        let method = if uri == SIGN_IN {
            Method::PUT
        } else {
            Method::GET
        };
        let reply = call(&router, from_peer(method, uri, Some(DEAD))).await;
        assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{uri}");
        assert_eq!(reply.error_code(), "rate_limited", "{uri}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_refused_bearer_whose_request_ends_in_401_is_charged_to_the_address() {
    let router = limited_router();
    let refuse = format!("{SIGN_IN}?refuse");
    for attempt in 0..10 {
        let reply = call(&router, from_peer(Method::PUT, &refuse, Some(DEAD))).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "attempt {attempt}");
    }
    let reply = call(&router, from_peer(Method::PUT, &refuse, Some(DEAD))).await;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(reply.error_code(), "rate_limited");
}

/// The answer is not 401, and the bearer was a failed credential check all the same. A login
/// path of a repository that does not exist must not be a free way to present tokens. The rule
/// is about the bearer, so it also holds where the password of the body is not charged: over
/// plain HTTP and for a locked account.
#[tokio::test(start_paused = true)]
async fn a_refused_bearer_whose_request_ends_in_another_client_error_is_charged_too() {
    let answers = [
        ("missing", StatusCode::NOT_FOUND, "not_found"),
        ("forbidden", StatusCode::FORBIDDEN, "https_required"),
        ("locked", StatusCode::TOO_MANY_REQUESTS, "locked_out"),
    ];
    for (query, status, code) in answers {
        let router = limited_router();
        let uri = format!("{SIGN_IN}?{query}");
        for attempt in 0..10 {
            let reply = call(&router, from_peer(Method::PUT, &uri, Some(DEAD))).await;
            assert_eq!(reply.status, status, "{query}, attempt {attempt}");
            assert_eq!(reply.error_code(), code, "{query}, attempt {attempt}");
        }
        let reply = call(&router, from_peer(Method::PUT, &uri, Some(DEAD))).await;
        assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{query}");
        assert_eq!(reply.error_code(), "rate_limited", "{query}");
    }

    // A bearer that verified is not charged for the same answer: the 404 is about the route.
    let missing = format!("{SIGN_IN}?missing");
    let router = limited_router();
    for attempt in 0..15 {
        let reply = call(&router, from_peer(Method::PUT, &missing, Some(GOOD))).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "attempt {attempt}");
    }
}

/// A user who signs in again with an old token in the client did nothing wrong, and an outage is
/// not the client guessing.
#[tokio::test(start_paused = true)]
async fn a_refused_bearer_whose_request_signs_in_or_meets_an_outage_costs_nothing() {
    let router = limited_router();
    let outage = format!("{SIGN_IN}?outage");
    for attempt in 0..15 {
        let signed_in = call(&router, from_peer(Method::PUT, SIGN_IN, Some(DEAD))).await;
        assert_eq!(signed_in.status, StatusCode::OK, "attempt {attempt}");
        let down = call(&router, from_peer(Method::PUT, &outage, Some(DEAD))).await;
        assert_eq!(
            down.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "attempt {attempt}"
        );
    }
    // Every failed check the address may have is still there.
    spend_the_budget(&router).await;
}
