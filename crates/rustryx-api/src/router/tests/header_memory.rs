//! Which `Authorization` headers the guard of failed credentials remembers as good for a client
//! address: the ones the middleware verified, and no other, whatever the status of the answer.
//!
//! What is remembered shows only when the address has no failed check left: a remembered header
//! still reaches the chain, any other is answered 429. So every test spends the budget first. The
//! one exception, a bearer the registry signed, is in `signed_bearer`.

use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::extract::Path;
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::{Method, StatusCode};
use rustryx_core::AuthError;
use rustryx_core::identity::{AuthMethod, Credentials, Principal};
use tower::ServiceExt;

use super::body_password::{
    GOOD_TOKEN, PEER, assert_refused, failures_left, from_peer, limited, passwords_seen, verdict,
    with_header,
};
use crate::auth::VerifiedHeader;
use crate::session_support::{Browser, EnvBuilder};
use crate::test_support::{Reply, StubAuth, TestModule, call, principal, request};
use crate::{
    AppState, RateLimitSettings, RegistryBearerTokens, Requires, RouteModule, RouteSet,
    RouterBuilder, SESSION_COOKIE,
};

/// A reverse proxy the node trusts. The client behind it is [`PEER`].
const PROXY: [u8; 4] = [10, 0, 0, 5];

/// `/api/answer/{status}` answers with that status, whoever asks. `/v2/` answers 200.
struct Answers;

impl RouteModule for Answers {
    fn name(&self) -> &'static str {
        "answers"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        routes
            .route("/api/answer/{status}", Requires::Public, get(answer))
            .route("/v2/", Requires::Public, get(|| async { "ok" }))
    }
}

async fn answer(Path(status): Path<u16>) -> StatusCode {
    StatusCode::from_u16(status).expect("a status")
}

/// The chain of `body_password`, and two users whose password is right and who are refused.
fn chain() -> Arc<StubAuth> {
    StubAuth::new(|credentials, _| match credentials {
        Credentials::Basic { username, .. } if username == "no-groups" => {
            Err(AuthError::GroupLookupFailed("ldap".into()))
        }
        Credentials::Basic { username, .. } if username == "no-role" => {
            Err(AuthError::AccessDenied("no role"))
        }
        _ => verdict(credentials),
    })
}

fn router(state: AppState) -> Router {
    RouterBuilder::new(state)
        .module(Arc::new(Answers))
        .module(TestModule::new())
        .build()
}

fn node() -> (Router, Arc<StubAuth>) {
    let auth = chain();
    (
        router(limited(|_| {}).with_authenticator(auth.clone())),
        auth,
    )
}

/// A node that takes a password over HTTPS only, behind [`PROXY`].
fn https_node() -> (Router, Arc<StubAuth>) {
    let auth = chain();
    let state = limited(|settings| {
        settings.require_https = true;
        settings.trusted_proxies = vec!["10.0.0.0/8".parse().expect("cidr")];
    });
    (router(state.with_authenticator(auth.clone())), auth)
}

fn basic(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{username}:{password}"))
    )
}

async fn get_from(router: &Router, uri: &str, authorization: &str) -> Reply {
    let builder = request(Method::GET, uri).header("authorization", authorization);
    let request = builder.body(Body::empty()).expect("request");
    call(router, from_peer(Some(PEER), request)).await
}

/// A request of [`PEER`] that came to the proxy over `scheme`.
async fn via_proxy(router: &Router, scheme: &str, authorization: &str) -> Reply {
    let builder = request(Method::GET, "/api/whoami")
        .header(
            "x-forwarded-for",
            PEER.map(|byte| byte.to_string()).join("."),
        )
        .header("x-forwarded-proto", scheme)
        .header("authorization", authorization);
    let request = builder.body(Body::empty()).expect("request");
    call(router, from_peer(Some(PROXY), request)).await
}

fn assert_https_required(reply: &Reply) {
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.text());
    assert_eq!(reply.error_code(), "https_required");
}

#[tokio::test(start_paused = true)]
async fn must_not_remember_a_password_refused_over_plain_http() {
    let wrong = basic("alice", "wrong");
    // The plain request may come through the proxy or straight to the node: one client address.
    for direct in [false, true] {
        let (router, auth) = https_node();
        let plain = if direct {
            call(&router, with_header(PEER, &wrong)).await
        } else {
            via_proxy(&router, "http", &wrong).await
        };
        assert_https_required(&plain);
        for guess in 0..10 {
            let reply = via_proxy(&router, "https", &basic("alice", &format!("no{guess}"))).await;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "guess {guess}");
        }
        assert_refused(&via_proxy(&router, "https", &wrong).await);
        assert_eq!(passwords_seen(&auth), 10, "direct: {direct}");
    }
}

/// The whole attack: the refusals over plain HTTP are free, so every guess could be made known
/// there first and then be tried over HTTPS without a limit.
#[tokio::test(start_paused = true)]
async fn must_not_let_plain_http_open_the_limit_for_many_guesses() {
    let (router, auth) = https_node();
    let guesses: Vec<String> = (0..30)
        .map(|guess| basic("alice", &format!("guess{guess}")))
        .collect();
    for guess in &guesses {
        assert_https_required(&via_proxy(&router, "http", guess).await);
    }
    assert_eq!(passwords_seen(&auth), 0);
    let mut refused = 0;
    for guess in &guesses {
        let reply = via_proxy(&router, "https", guess).await;
        if reply.status == StatusCode::TOO_MANY_REQUESTS {
            refused += 1;
        } else {
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        }
    }
    assert_eq!((passwords_seen(&auth), refused), (10, 20));
}

/// The answer is about the request. It says nothing about the credential.
#[tokio::test(start_paused = true)]
async fn a_verified_header_is_remembered_whatever_the_handler_answers() {
    let right = basic("alice", "right");
    for header in [GOOD_TOKEN, right.as_str()] {
        for status in [200, 403, 404, 400, 429, 500, 503] {
            let (router, _) = node();
            let reply = get_from(&router, &format!("/api/answer/{status}"), header).await;
            assert_eq!(reply.status.as_u16(), status);
            assert_eq!(failures_left(&router, PEER).await, 10, "{status} is free");
            let known = get_from(&router, "/api/whoami", header).await;
            assert_eq!(known.status, StatusCode::OK, "{status}: {}", known.text());
            assert_eq!(known.text(), "alice", "{status}");
        }
    }
}

/// A 401 is charged and leaves nothing behind, although the header verified.
#[tokio::test(start_paused = true)]
async fn a_verified_header_whose_answer_is_401_is_charged_and_not_remembered() {
    let (router, _) = node();
    let reply = get_from(&router, "/api/answer/401", GOOD_TOKEN).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(failures_left(&router, PEER).await, 9);
    assert_refused(&get_from(&router, "/api/whoami", GOOD_TOKEN).await);
}

/// The chain knows who it is and lets them in nowhere: no guess, and no verified header either.
#[tokio::test(start_paused = true)]
async fn a_403_of_the_chain_is_neither_charged_nor_remembered() {
    for username in ["no-groups", "no-role"] {
        let (router, auth) = node();
        let header = basic(username, "right");
        for _ in 0..3 {
            let reply = get_from(&router, "/api/whoami", &header).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{username}");
        }
        assert_eq!(failures_left(&router, PEER).await, 10, "{username}");
        assert_refused(&get_from(&router, "/api/whoami", &header).await);
        assert_eq!(passwords_seen(&auth), 3, "{username}");
    }
}

struct Registry;

#[async_trait]
impl RegistryBearerTokens for Registry {
    async fn accept(&self, token: &str) -> Result<Option<Principal>, AuthError> {
        match token {
            "reg_good" => Ok(Some(principal("puller", AuthMethod::ApiToken, "r"))),
            "reg_expired" => Err(AuthError::TokenExpired),
            "reg_denied" => Err(AuthError::AccessDenied("no role")),
            _ => Ok(None),
        }
    }

    /// None is, so that only the memory lets a header pass here (see `signed_bearer`).
    fn is_signed(&self, _token: &str) -> bool {
        false
    }
}

#[tokio::test(start_paused = true)]
async fn a_registry_bearer_is_remembered_when_the_registry_accepts_it() {
    for (token, status, left) in [
        ("reg_good", StatusCode::OK, 10),
        ("reg_expired", StatusCode::UNAUTHORIZED, 9),
        ("reg_denied", StatusCode::FORBIDDEN, 10),
    ] {
        let state = limited(|_| {}).with_authenticator(chain());
        let router = router(state.with_registry_bearer(Arc::new(Registry)));
        let header = format!("Bearer {token}");
        let first = get_from(&router, "/v2/", &header).await;
        assert_eq!(first.status, status, "{token}");
        assert_eq!(failures_left(&router, PEER).await, left, "{token}");
        let again = get_from(&router, "/v2/", &header).await;
        if token == "reg_good" {
            assert_eq!(again.status, StatusCode::OK, "{}", again.text());
        } else {
            assert_refused(&again);
        }
    }
}

/// The session token of a cookie is a bearer the chain takes. Its use as a cookie must not make
/// it a header the guard knows.
#[tokio::test(start_paused = true)]
async fn a_cookie_session_leaves_nothing_in_the_memory() {
    let mut builder = EnvBuilder::new();
    builder.settings = Box::new(|settings| {
        settings.rate_limit = Some(RateLimitSettings {
            requests_per_second: 1000,
            burst: 1000,
        });
    });
    let env = builder.build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    let token = browser.cookie(SESSION_COOKIE).expect("a session");
    let by_cookie = || {
        let cookie = format!("{SESSION_COOKIE}={token}");
        let builder = request(Method::GET, "/api/whoami").header("cookie", cookie);
        from_peer(Some(PEER), builder.body(Body::empty()).expect("request"))
    };
    assert_eq!(call(&env.router, by_cookie()).await.text(), "alice");
    assert_eq!(failures_left(&env.router, PEER).await, 10);
    let header = format!("Bearer {token}");
    assert_refused(&get_from(&env.router, "/api/whoami", &header).await);
    // The session itself is not held up.
    assert_eq!(call(&env.router, by_cookie()).await.text(), "alice");

    assert!(!marked(&env.router, by_cookie()).await);
    // The same token as a header is a verified one: the case above is about the cookie.
    let neighbour = with_header([198, 51, 100, 8], &header);
    assert!(marked(&env.router, neighbour).await);
}

/// Whether the middleware told the guard that it verified the header of this request.
async fn marked(router: &Router, request: http::Request<Body>) -> bool {
    let response = router.clone().oneshot(request).await.expect("infallible");
    response.extensions().get::<VerifiedHeader>().is_some()
}

#[tokio::test(start_paused = true)]
async fn only_a_verified_header_marks_the_response() {
    let (router, _) = node();
    assert!(marked(&router, with_header(PEER, GOOD_TOKEN)).await);
    let anonymous = request(Method::GET, "/api/whoami").body(Body::empty());
    let anonymous = from_peer(Some(PEER), anonymous.expect("request"));
    assert!(!marked(&router, anonymous).await);
    for header in [
        basic("alice", "wrong"),
        basic("down", "right"),
        basic("locked", "right"),
        basic("no-groups", "right"),
        "Digest x".to_owned(),
    ] {
        let refused = with_header(PEER, &header);
        assert!(!marked(&router, refused).await, "{header}");
    }
    let (router, _) = https_node();
    let plain = with_header(PEER, &basic("alice", "right"));
    assert!(!marked(&router, plain).await);
}
