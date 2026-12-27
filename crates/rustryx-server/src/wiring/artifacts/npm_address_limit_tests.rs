//! The failure limit of a client address on `npm login`. The password is in the body, where the
//! guard around the middleware does not look, so the login step counts it in the same bucket: ten
//! failed credential checks per address, one back every six seconds.
//!
//! The node is the one of `npm_stale_token_tests`, built from the default configuration, which
//! has the rate limit on. The wrong password of these tests is the one its chain refuses without
//! a hash, so that ten failures fit well inside one refill. What needs a clock (the refill, and
//! that a success costs nothing) is tested in `rustryx-api`, where time can stand still.

use std::sync::atomic::Ordering;

use http::StatusCode;

use super::npm_login_tests::{ALICE_PASSWORD, Node, with_action};
use super::npm_stale_token_tests::{
    GUESS, assert_rate_limited, node_with, plain_http, spend_the_budget,
};

/// One wrong password for each of `accounts` different accounts, each answered 401. One try per
/// account never trips the login guard of the chain, which counts per account.
async fn fail_on(node: &Node, accounts: std::ops::Range<u32>, authorization: Option<&str>) {
    for account in accounts {
        let name = format!("user{account}");
        let reply = node.login(&name, GUESS, authorization).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{name}");
        assert_eq!(reply.json()["code"], "unauthenticated", "{name}");
    }
}

#[tokio::test]
async fn must_not_let_one_address_try_a_password_on_many_accounts() {
    let (node, chain) = node_with(plain_http(), false).await;
    fail_on(&node, 0..10, None).await;
    assert_eq!(chain.passwords(), 10);

    assert_rate_limited(&node.login("user10", GUESS, None).await);
    assert_eq!(chain.passwords(), 10, "the chain was not asked");
    let rows = node.rows().await;
    let failures = with_action(&rows, "auth.login");
    assert_eq!(failures.len(), 10, "no attempt, no row: {rows:?}");

    // The rule: a body has nothing the guard could remember as a good credential, so a correct
    // password from this address waits for the refill as well.
    assert_rate_limited(&node.login("alice", ALICE_PASSWORD, None).await);
    assert_eq!(chain.passwords(), 10);
    assert!(node.tokens(&node.alice).await.is_empty());
}

#[tokio::test]
async fn a_correct_password_signs_in_while_the_address_has_failures_left() {
    let (node, _) = node_with(plain_http(), false).await;
    fail_on(&node, 0..9, None).await;
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    assert_eq!(node.whoami(&token).await.json()["username"], "alice");
}

/// The token in the header is valid and the guard knows it as a good credential of the address,
/// so the guard lets every one of these requests through. The passwords in their bodies are
/// counted all the same, and once each: ten failures fit the budget, not five.
#[tokio::test]
async fn must_not_let_a_valid_token_in_the_header_lift_the_limit() {
    let (node, chain) = node_with(plain_http(), false).await;
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    assert_eq!(node.whoami(&token).await.status, StatusCode::OK);
    let bearer = format!("Bearer {token}");
    let asked = chain.passwords();

    fail_on(&node, 0..10, Some(&bearer)).await;
    assert_rate_limited(&node.login("user10", GUESS, Some(&bearer)).await);
    assert_eq!(chain.passwords(), asked + 10);
    // Only the password is refused. The token is still a good credential of this address.
    assert_eq!(node.whoami(&token).await.status, StatusCode::OK);
}

/// The budget is the one of the guard: wrong tokens in the header spend it for the body too.
#[tokio::test]
async fn the_body_and_the_header_share_one_budget() {
    let (node, chain) = node_with(plain_http(), false).await;
    spend_the_budget(&node).await;
    assert_rate_limited(&node.login("alice", ALICE_PASSWORD, None).await);
    assert_eq!(chain.passwords(), 0);
}

#[tokio::test]
async fn must_not_charge_a_login_that_failed_for_an_outage() {
    let (node, chain) = node_with(plain_http(), false).await;
    chain.down.store(true, Ordering::SeqCst);
    for _ in 0..15 {
        let reply = node.login("alice", ALICE_PASSWORD, None).await;
        assert_eq!(
            reply.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            reply.text()
        );
    }
    chain.down.store(false, Ordering::SeqCst);
    // Every failure the address may have is still there.
    fail_on(&node, 0..10, None).await;
    assert_rate_limited(&node.login("user10", GUESS, None).await);
}

#[tokio::test]
async fn must_not_charge_a_login_refused_over_plain_http() {
    let mut config = plain_http();
    config.server.require_https = true;
    let (node, chain) = node_with(config, false).await;
    for _ in 0..15 {
        let reply = node.login("user", GUESS, None).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(reply.json()["error"]["code"], "https_required");
    }
    assert_eq!(chain.passwords(), 0);
    // A bearer may travel over plain HTTP, so wrong ones still count what the address has left.
    spend_the_budget(&node).await;
}

#[tokio::test]
async fn without_the_rate_limit_no_login_is_refused() {
    let mut config = plain_http();
    config.limits.rate_limit.enabled = false;
    let (node, chain) = node_with(config, false).await;
    fail_on(&node, 0..30, None).await;
    assert_eq!(chain.passwords(), 30);
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    assert_eq!(node.whoami(&token).await.status, StatusCode::OK);
}
