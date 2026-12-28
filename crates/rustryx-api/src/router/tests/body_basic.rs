//! A user name and a secret that arrive in a request body and count as a `Basic` header, through
//! the whole stack: the guard around the middleware, and a route that calls `verify_body_basic`
//! as the token endpoint of the registry does.
//!
//! The helpers are the ones of `body_password`. Every request comes from a known address with
//! the rate limit on, unless the test says otherwise: without either the limit is silent, and a
//! test that never meets a 429 proves nothing.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::State;
use axum::routing::post;
use http::StatusCode;
use http::request::Parts;
use rustryx_core::identity::{AuthMethod, Credentials};
use rustryx_core::{AuthError, Secret};

use super::body_password::{
    Document, GOOD_TOKEN, PEER, SignIn, answer, assert_nothing_charged, assert_refused, attempt_at,
    failures_left, limited, passwords_seen, reply_code, verdict, with_header,
};
use crate::test_support::{
    Reply, StubAuth, TestModule, call, get_uri, principal, state_with_settings,
};
use crate::{
    ApiError, ApiJson, AppState, Requires, RouteModule, RouteSet, RouterBuilder, verify_body_basic,
};

const ROUTE: &str = "/api/sign-in-basic";
const NEIGHBOUR: [u8; 4] = [198, 51, 100, 8];
/// Pairs the chain accepts.
const ALICE: (&str, &str) = ("alice", "right");
const BOB: (&str, &str) = ("bob", "right-too");
/// `alice` with her password, as a header.
const ALICE_BASIC: &str = "Basic YWxpY2U6cmlnaHQ=";

struct SignInBasic;

impl RouteModule for SignInBasic {
    fn name(&self) -> &'static str {
        "sign-in-basic"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        routes.route(ROUTE, Requires::Public, post(sign_in))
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

/// The chain of `body_password`, which also takes the token `ryx_good` as the password of any
/// user and knows `bob`. It has no opinion on `nobody`.
fn chain() -> Arc<StubAuth> {
    StubAuth::new(|credentials, _| match credentials {
        Credentials::Basic { username, password } => match (username.as_str(), password.expose()) {
            (_, "ryx_good") => Ok(Some(principal("alice", AuthMethod::ApiToken, "r"))),
            (_, token) if token.starts_with("ryx_") => Err(AuthError::InvalidToken("unknown")),
            BOB => Ok(Some(principal("bob", AuthMethod::BasicLdap, "r"))),
            ("nobody", _) => Ok(None),
            _ => verdict(credentials),
        },
        Credentials::Bearer(_) | Credentials::Anonymous => verdict(credentials),
    })
}

fn router(state: AppState) -> Router {
    RouterBuilder::new(state)
        .module(Arc::new(SignInBasic))
        .module(Arc::new(SignIn))
        .module(TestModule::new())
        .build()
}

fn node() -> (Router, Arc<StubAuth>) {
    let auth = chain();
    let router = router(limited(|_| {}).with_authenticator(auth.clone()));
    (router, auth)
}

async fn send(router: &Router, peer: [u8; 4], pair: (&str, &str), header: Option<&str>) -> Reply {
    call(router, attempt_at(ROUTE, Some(peer), pair, header)).await
}

async fn assert_signed_in(router: &Router, pair: (&str, &str)) {
    let reply = send(router, PEER, pair, None).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
}

/// One wrong password on each of ten accounts: every failed check `peer` has.
async fn spend_the_budget(router: &Router, peer: [u8; 4], header: Option<&str>) {
    for account in 0..10 {
        let name = format!("user{account}");
        let reply = send(router, peer, (&name, "guess"), header).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{name}");
        assert_eq!(reply.error_code(), "invalid_credentials", "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn must_not_let_one_address_try_a_pair_on_many_accounts() {
    let (router, auth) = node();
    spend_the_budget(&router, PEER, None).await;
    assert_refused(&send(&router, PEER, ("user10", "guess"), None).await);
    assert_eq!(passwords_seen(&auth), 10, "the eleventh reached the chain");
    let metrics = get_uri(&router, "/metrics").await.text();
    assert!(
        metrics.contains(r#"http_shed_total{reason="auth_failure_limit"} 1"#),
        "{metrics}"
    );

    let neighbour = send(&router, NEIGHBOUR, ("user10", "guess"), None).await;
    assert_eq!(neighbour.status, StatusCode::UNAUTHORIZED);
    tokio::time::advance(Duration::from_secs(6)).await;
    let later = send(&router, PEER, ("user11", "guess"), None).await;
    assert_eq!(later.status, StatusCode::UNAUTHORIZED, "one regained");
}

#[tokio::test(start_paused = true)]
async fn a_pair_that_verified_from_this_address_passes_with_the_budget_spent() {
    let (router, auth) = node();
    assert_signed_in(&router, ALICE).await;
    spend_the_budget(&router, PEER, None).await;
    let asked = passwords_seen(&auth);
    // A correct pair that was never used from here waits like a wrong one.
    assert_refused(&send(&router, PEER, BOB, None).await);
    assert_eq!(passwords_seen(&auth), asked);
    for _ in 0..3 {
        assert_signed_in(&router, ALICE).await;
    }
    assert_eq!(
        passwords_seen(&auth),
        asked + 3,
        "remembered, and still verified by the chain"
    );
    tokio::time::advance(Duration::from_secs(6)).await;
    assert_signed_in(&router, BOB).await;
}

#[tokio::test(start_paused = true)]
async fn must_not_remember_a_pair_for_another_address_or_another_password() {
    let (router, auth) = node();
    assert_signed_in(&router, ALICE).await;
    spend_the_budget(&router, PEER, None).await;
    spend_the_budget(&router, NEIGHBOUR, None).await;
    let asked = passwords_seen(&auth);
    assert_refused(&send(&router, NEIGHBOUR, ALICE, None).await);
    // The last two are the same text, split at another place.
    for pair in [("alice", "wrong"), ("alicer", "ight"), ("alic", "eright")] {
        assert_refused(&send(&router, PEER, pair, None).await);
    }
    assert_eq!(passwords_seen(&auth), asked);
    assert_signed_in(&router, ALICE).await;
}

#[tokio::test(start_paused = true)]
async fn a_pair_is_forgotten_ten_minutes_after_its_last_use() {
    let (router, _) = node();
    assert_signed_in(&router, ALICE).await;
    // Every use starts the ten minutes again.
    for _ in 0..2 {
        tokio::time::advance(Duration::from_mins(9)).await;
        spend_the_budget(&router, PEER, None).await;
        assert_signed_in(&router, ALICE).await;
    }
    tokio::time::advance(Duration::from_mins(10)).await;
    spend_the_budget(&router, PEER, None).await;
    assert_refused(&send(&router, PEER, ALICE, None).await);
}

/// The memory belongs to this entry point. A login page has none, and a header has its own.
#[tokio::test(start_paused = true)]
async fn must_not_open_the_limit_for_a_password_or_a_header_with_a_remembered_pair() {
    let sign_in = || attempt_at("/api/sign-in", Some(PEER), ALICE, None);
    let (router, _) = node();
    assert_signed_in(&router, ALICE).await;
    spend_the_budget(&router, PEER, None).await;
    assert_refused(&call(&router, sign_in()).await);
    assert_refused(&call(&router, with_header(PEER, ALICE_BASIC)).await);
    assert_signed_in(&router, ALICE).await;

    // Nor the other way round.
    let (router, _) = node();
    assert_eq!(call(&router, sign_in()).await.status, StatusCode::OK);
    let header = call(&router, with_header(PEER, ALICE_BASIC)).await;
    assert_eq!(header.status, StatusCode::OK);
    spend_the_budget(&router, PEER, None).await;
    assert_refused(&send(&router, PEER, ALICE, None).await);
}

#[tokio::test(start_paused = true)]
async fn a_success_costs_nothing() {
    let (router, _) = node();
    for _ in 0..12 {
        assert_signed_in(&router, ALICE).await;
    }
    assert_eq!(failures_left(&router, PEER).await, 10);
}

#[tokio::test(start_paused = true)]
async fn a_remembered_pair_that_the_chain_now_refuses_is_charged() {
    let changed = Arc::new(AtomicBool::new(false));
    let auth = {
        let changed = Arc::clone(&changed);
        StubAuth::new(move |credentials, _| {
            if changed.load(Ordering::SeqCst) {
                Err(AuthError::InvalidCredentials)
            } else {
                verdict(credentials)
            }
        })
    };
    let router = router(limited(|_| {}).with_authenticator(auth));
    assert_signed_in(&router, ALICE).await;
    changed.store(true, Ordering::SeqCst);
    for _ in 0..3 {
        let reply = send(&router, PEER, ALICE, None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(failures_left(&router, PEER).await, 7);
}

/// The guard charges the 401 of a request that carries the header, so the handler must not: ten
/// failures fit the budget, not five. The guard knows the token, and that lifts nothing.
#[tokio::test(start_paused = true)]
async fn a_wrong_pair_next_to_a_good_token_costs_one_check_and_meets_the_limit() {
    let (router, auth) = node();
    let known = call(&router, with_header(PEER, GOOD_TOKEN)).await;
    assert_eq!(known.status, StatusCode::OK);
    spend_the_budget(&router, PEER, Some(GOOD_TOKEN)).await;
    assert_refused(&send(&router, PEER, ("user10", "guess"), Some(GOOD_TOKEN)).await);
    assert_eq!(passwords_seen(&auth), 10);
    let token = call(&router, with_header(PEER, GOOD_TOKEN)).await;
    assert_eq!(token.status, StatusCode::OK, "only the pair is refused");
}

#[tokio::test(start_paused = true)]
async fn a_header_and_a_body_share_one_budget() {
    let (router, _) = node();
    for guess in 0..5 {
        let header = format!("Bearer ryx_wrong{guess}");
        let reply = call(&router, with_header(PEER, &header)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        let reply = send(&router, PEER, ("user", "guess"), None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    assert_refused(&send(&router, PEER, ("user", "guess"), None).await);
    assert_refused(&call(&router, with_header(PEER, "Bearer ryx_wrong")).await);
}

#[tokio::test(start_paused = true)]
async fn must_not_charge_an_outage_an_overload_or_a_lockout() {
    for account in ["down", "busy", "blind", "locked"] {
        let (router, auth) = node();
        for _ in 0..15 {
            let reply = send(&router, PEER, (account, "guess"), None).await;
            let expected = if account == "locked" {
                (StatusCode::TOO_MANY_REQUESTS, "locked_out")
            } else {
                (StatusCode::SERVICE_UNAVAILABLE, reply_code(account))
            };
            assert_eq!((reply.status, reply.error_code().as_str()), expected);
            assert!(reply.header("retry-after").is_some(), "{account}");
        }
        assert_eq!(passwords_seen(&auth), 15, "{account}");
        assert_eq!(failures_left(&router, PEER).await, 10, "{account}");
    }
}

#[tokio::test(start_paused = true)]
async fn must_not_look_at_a_pair_over_plain_http() {
    let auth = chain();
    let state = limited(|settings| settings.require_https = true);
    let router = router(state.with_authenticator(auth.clone()));
    for pair in [ALICE, ("user", "guess"), ("user", ""), ("user", "ryx_good")] {
        for _ in 0..5 {
            let reply = send(&router, PEER, pair, None).await;
            assert_eq!(
                (reply.status, reply.error_code().as_str()),
                (StatusCode::FORBIDDEN, "https_required")
            );
        }
    }
    assert_eq!(passwords_seen(&auth), 0);
    assert_eq!(failures_left(&router, PEER).await, 10);
}

#[tokio::test(start_paused = true)]
async fn without_an_authenticator_the_answer_is_503_and_costs_nothing() {
    let state = limited(|_| {});
    let router = router(state.clone());
    for _ in 0..15 {
        let reply = send(&router, PEER, ALICE, None).await;
        assert_eq!(
            (reply.status, reply.error_code().as_str()),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "authentication_unavailable"
            )
        );
        assert!(reply.header("retry-after").is_some());
    }
    assert_nothing_charged(&state).await;
}

/// The checks a `Basic` header passes before the chain sees it.
#[tokio::test(start_paused = true)]
async fn must_not_show_the_chain_a_pair_that_no_header_could_carry() {
    let long_name = "u".repeat(257);
    let long_password = "p".repeat(4097);
    for pair in [
        ("alice", ""),
        ("alice", " \t "),
        ("alice", "ri\0ght"),
        ("ali\0ce", "right"),
        (long_name.as_str(), "right"),
        ("alice", long_password.as_str()),
    ] {
        let (router, auth) = node();
        let reply = send(&router, PEER, pair, None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{pair:?}");
        assert_eq!(reply.error_code(), "invalid_credentials", "{pair:?}");
        assert_eq!(passwords_seen(&auth), 0, "{pair:?}");
        assert_eq!(failures_left(&router, PEER).await, 9, "{pair:?}");
    }
    // The longest pair that is still one.
    let (router, auth) = node();
    let longest = (&long_name[1..], &long_password[1..]);
    let reply = send(&router, PEER, longest, None).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(passwords_seen(&auth), 1);
}

#[tokio::test(start_paused = true)]
async fn an_api_token_is_accepted_in_place_of_the_password() {
    let (router, _) = node();
    let token = ("anyone", "ryx_good");
    let reply = send(&router, PEER, token, None).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(reply.text(), "alice");

    let wrong = send(&router, PEER, ("alice", "ryx_wrong"), None).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let unclaimed = send(&router, PEER, ("nobody", "guess"), None).await;
    assert_eq!(unclaimed.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unclaimed.error_code(), "invalid_credentials");
    assert_eq!(failures_left(&router, PEER).await, 8);
    assert_signed_in(&router, token).await;
}

#[tokio::test(start_paused = true)]
async fn the_chain_learns_who_asks_and_until_when() {
    let (router, auth) = node();
    let mut request = attempt_at(ROUTE, Some(PEER), ALICE, None);
    let id = "login-request-1".parse().expect("header");
    request.headers_mut().insert("x-request-id", id);
    let before = Instant::now();
    assert_eq!(call(&router, request).await.status, StatusCode::OK);
    let seen = auth.seen();
    let [(_, context)] = seen.as_slice() else {
        panic!("one attempt: {seen:?}");
    };
    assert_eq!(context.client_ip, Some(IpAddr::from(PEER)));
    assert_eq!(context.request_id.as_deref(), Some("login-request-1"));
    let deadline = context.deadline.expect("a deadline");
    let timeout = limited(|_| {}).settings().request_timeout;
    assert!(deadline >= before + timeout && deadline <= Instant::now() + timeout);
}

#[tokio::test(start_paused = true)]
async fn every_try_is_counted_once() {
    let (router, _) = node();
    assert_signed_in(&router, ALICE).await;
    assert_signed_in(&router, BOB).await;
    assert_signed_in(&router, ("alice", "ryx_good")).await;
    // Ten failures: eight the chain refuses, one it does not claim, one it never sees.
    for account in 0..8 {
        let name = format!("user{account}");
        send(&router, PEER, (&name, "guess"), None).await;
    }
    send(&router, PEER, ("nobody", "guess"), None).await;
    send(&router, PEER, ("alice", ""), None).await;
    // No attempt was made, so there is nothing to count.
    assert_refused(&send(&router, PEER, ("user8", "guess"), None).await);

    let metrics = get_uri(&router, "/metrics").await.text();
    let mut attempts: Vec<&str> = metrics
        .lines()
        .filter(|line| line.starts_with("auth_attempts_total{"))
        .collect();
    attempts.sort_unstable();
    assert_eq!(
        attempts,
        [
            r#"auth_attempts_total{method="ldap",result="ok"} 1"#,
            r#"auth_attempts_total{method="local",result="ok"} 1"#,
            r#"auth_attempts_total{method="token",result="ok"} 1"#,
            r#"auth_attempts_total{method="unknown",result="denied"} 10"#,
        ]
    );
}

#[tokio::test]
async fn without_the_rate_limit_or_a_client_address_no_pair_is_refused() {
    let off = router(state_with_settings(|_| {}).with_authenticator(chain()));
    let (on, _) = node();
    for account in 0..30 {
        let name = format!("user{account}");
        let reply = send(&off, PEER, (&name, "guess"), None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{name}");
        let request = attempt_at(ROUTE, None, (&name, "guess"), None);
        let reply = call(&on, request).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{name}");
    }
}
