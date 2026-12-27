//! The failure limit of the client address on `POST /api/v1/auth/login`. The password is in the
//! body, where the guard around the middleware does not look, so the handler counts it.

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use http::{Method, StatusCode};
use rustryx_core::audit::AuditKind;

use crate::session_support::{Env, EnvBuilder, ORIGIN};
use crate::test_support::{Reply, call, request};
use crate::{ApiSettings, RateLimitSettings, SESSION_COOKIE};

/// The address of the client.
const CLIENT: [u8; 4] = [203, 0, 113, 9];
/// A proxy the guarded environment trusts.
const PROXY: [u8; 4] = [10, 1, 2, 3];
const RIGHT: &str = "correct horse";

/// The rate limit is on, far above the test traffic: only the failure limit can refuse.
async fn limited(edit: fn(&mut ApiSettings)) -> Env {
    let mut builder = EnvBuilder::new();
    builder.settings = Box::new(move |settings| {
        settings.rate_limit = Some(RateLimitSettings {
            requests_per_second: 1000,
            burst: 1000,
        });
        edit(settings);
    });
    builder.build().await
}

/// A login as the form of the service posts it, from `peer`, with more headers on top.
fn login(
    peer: [u8; 4],
    username: &str,
    password: &str,
    more: &[(&str, &str)],
) -> http::Request<Body> {
    let mut builder =
        request(Method::POST, "/api/v1/auth/login").header("content-type", "application/json");
    if !more.iter().any(|(name, _)| *name == "origin") {
        builder = builder.header("origin", ORIGIN);
    }
    for (name, value) in more {
        builder = builder.header(*name, *value);
    }
    let body = serde_json::json!({ "username": username, "password": password });
    let mut request = builder.body(Body::from(body.to_string())).expect("request");
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((peer, 4000))));
    request
}

/// One wrong password for each of `accounts` different accounts, each answered 401.
async fn fail_on(env: &Env, accounts: std::ops::Range<u32>, more: &[(&str, &str)]) {
    for account in accounts {
        let name = format!("user{account}");
        let reply = call(&env.router, login(CLIENT, &name, "guess", more)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{name}");
        assert_eq!(reply.error_code(), "invalid_credentials", "{name}");
    }
}

fn assert_refused(reply: &Reply) {
    assert_eq!(
        reply.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        reply.text()
    );
    assert_eq!(reply.error_code(), "rate_limited");
    assert!(reply.header("retry-after").is_some());
    assert!(reply.headers.get_all("set-cookie").iter().next().is_none());
}

#[tokio::test(start_paused = true)]
async fn must_not_let_one_address_try_a_password_on_many_accounts() {
    // One try per account never trips the login guard of the chain, which counts per account.
    let env = limited(|_| {}).await;
    fail_on(&env, 0..10, &[]).await;
    assert_eq!(env.audit.events().len(), 10);

    assert_refused(&call(&env.router, login(CLIENT, "user10", "guess", &[])).await);
    assert_eq!(env.auth.authentications(), 10, "the chain was not asked");
    let events = env.audit.events();
    assert_eq!(events.len(), 10, "no attempt was made, so none is recorded");
    assert!(events.iter().all(|e| e.kind == AuditKind::LoginFailure));

    // The rule: a body has nothing the guard could remember as a good credential, so a correct
    // password from this address waits for the refill as well.
    assert_refused(&call(&env.router, login(CLIENT, "alice", RIGHT, &[])).await);
    assert_eq!(env.auth.authentications(), 10);
    // Another address signs in.
    let elsewhere = call(&env.router, login([203, 0, 113, 10], "alice", RIGHT, &[])).await;
    assert_eq!(elsewhere.status, StatusCode::OK, "{}", elsewhere.text());
    // Ten failures per minute come back.
    tokio::time::advance(std::time::Duration::from_secs(6)).await;
    let later = call(&env.router, login(CLIENT, "alice", RIGHT, &[])).await;
    assert_eq!(later.status, StatusCode::OK, "{}", later.text());
}

#[tokio::test(start_paused = true)]
async fn a_login_with_budget_left_works_and_costs_nothing() {
    let env = limited(|_| {}).await;
    for _ in 0..12 {
        let reply = call(&env.router, login(CLIENT, "alice", RIGHT, &[])).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    }
    // The whole budget is still there.
    fail_on(&env, 0..10, &[]).await;
    assert_refused(&call(&env.router, login(CLIENT, "user10", "guess", &[])).await);
}

/// The request also carries a header credential, so the guard around the middleware charges its
/// 401. The handler must not charge it again: ten such failures fit the budget, not five.
#[tokio::test(start_paused = true)]
async fn a_wrong_password_next_to_a_header_credential_costs_one_token() {
    let env = limited(|_| {}).await;
    // `ryx_alice` is a valid token in the fake chain.
    let token = [("authorization", "Bearer ryx_alice")];
    fail_on(&env, 0..10, &token).await;
    assert_refused(&call(&env.router, login(CLIENT, "user10", "guess", &token)).await);
    assert_eq!(
        env.audit.events().len(),
        10,
        "the refused one is not recorded"
    );
}

#[tokio::test(start_paused = true)]
async fn must_not_charge_a_login_refused_for_its_origin() {
    let env = limited(|_| {}).await;
    for _ in 0..15 {
        let foreign = [("origin", "https://evil.example.test")];
        let reply = call(&env.router, login(CLIENT, "alice", "guess", &foreign)).await;
        assert_eq!(
            (reply.status, reply.error_code().as_str()),
            (StatusCode::FORBIDDEN, "csrf_rejected")
        );
    }
    assert_eq!(env.auth.authentications(), 0);
    fail_on(&env, 0..10, &[]).await;
    assert_refused(&call(&env.router, login(CLIENT, "user10", "guess", &[])).await);
}

#[tokio::test(start_paused = true)]
async fn must_not_charge_a_login_refused_over_plain_http() {
    let env = limited(|settings| {
        settings.require_https = true;
        settings.trusted_proxies = vec!["10.0.0.0/8".parse().expect("cidr")];
    })
    .await;
    for _ in 0..15 {
        let reply = call(&env.router, login(CLIENT, "alice", "guess", &[])).await;
        assert_eq!(
            (reply.status, reply.error_code().as_str()),
            (StatusCode::FORBIDDEN, "https_required")
        );
    }
    assert_eq!(env.auth.authentications(), 0);

    // The same client through the proxy that ends TLS: its budget is whole.
    let through_proxy = [
        ("x-forwarded-proto", "https"),
        ("x-forwarded-for", "203.0.113.9"),
    ];
    for account in 0..10 {
        let name = format!("user{account}");
        let reply = call(&env.router, login(PROXY, &name, "guess", &through_proxy)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{name}");
    }
    assert_refused(&call(&env.router, login(PROXY, "user10", "guess", &through_proxy)).await);
}

#[tokio::test(start_paused = true)]
async fn must_not_charge_a_login_that_failed_for_an_outage() {
    let env = limited(|_| {}).await;
    *env.auth.chain_unavailable.lock().expect("lock") = true;
    for _ in 0..15 {
        let reply = call(&env.router, login(CLIENT, "alice", RIGHT, &[])).await;
        assert_eq!(
            (reply.status, reply.error_code().as_str()),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "identity_provider_unavailable"
            )
        );
    }
    *env.auth.chain_unavailable.lock().expect("lock") = false;
    fail_on(&env, 0..10, &[]).await;
    assert_refused(&call(&env.router, login(CLIENT, "user10", "guess", &[])).await);
}

#[tokio::test]
async fn without_the_rate_limit_no_login_is_refused() {
    let env = EnvBuilder::new().build().await;
    fail_on(&env, 0..30, &[]).await;
    let reply = call(&env.router, login(CLIENT, "alice", RIGHT, &[])).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert!(
        reply
            .headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|cookie| cookie.starts_with(&format!("{SESSION_COOKIE}="))),
        "a session starts"
    );
}
