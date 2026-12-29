//! The failure limit of a client address on `POST /v2/token`, where the password is in the form:
//! ten failed credential checks per address, one back every six seconds, shared with the header.
//!
//! The node is the one of `registry_node` with the settings of a real one. The wrong password is
//! the one its chain refuses without a hash, so that ten failures fit well inside one refill.
//! What needs a clock is tested in `rustryx-api`, where time can stand still.

use std::sync::Arc;
use std::time::Duration;

use http::StatusCode;
use rustryx_config::AppConfig;
use rustryx_core::Secret;
use rustryx_core::identity::{AuthMethod, Principal, UserSource};
use rustryx_format_oci::TokenRequest;
use rustryx_rbac::{Rbac, RbacConfig};
use time::macros::datetime;

use super::npm_stale_token_tests::{GUESS, plain_http};
use super::registry_bearer_tests::revoke;
use super::registry_node::{Node, PASSWORD, Reply, account, limited_node};
use super::registry_token_tests::basic;
use crate::wiring::formats::token_service;

async fn grant(node: &Node, username: &str, password: &str) -> Reply {
    let form =
        format!("grant_type=password&service=rustryx&username={username}&password={password}");
    node.send("POST", "/v2/token", None, &form).await
}

/// One wrong password on each of ten accounts, each answered 401. One try per account never trips
/// the login guard of the chain, which counts per account.
async fn spend_the_budget(node: &Node) {
    for account in 0..10 {
        let reply = grant(node, &format!("user{account}"), GUESS).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{account}");
        assert_eq!(reply.body["error"]["code"], "invalid_credentials");
        assert!(reply.challenge.is_some());
    }
}

fn assert_rate_limited(reply: &Reply) {
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(reply.body["error"]["code"], "rate_limited");
    assert!(reply.retry_after.is_some());
}

/// No check came back meanwhile: a header nobody signed is still held up.
async fn assert_budget_spent(node: &Node) {
    assert_rate_limited(&node.send("GET", "/v2/", Some("ryx_guess"), "").await);
}

#[tokio::test]
async fn must_not_let_one_address_try_a_password_on_many_accounts() {
    let (node, chain) = limited_node(&plain_http()).await;
    spend_the_budget(&node).await;
    assert_rate_limited(&grant(&node, "user10", GUESS).await);
    assert_eq!(chain.passwords(), 10, "the chain was not asked");
    // The budget is the one of the header.
    let header = node.send("GET", "/v2/", Some("ryx_guess"), "").await;
    assert_rate_limited(&header);
    assert_eq!(
        node.attempts(),
        [r#"auth_attempts_total{method="local",result="denied"} 10"#]
    );
}

/// A build with a wrong password must not stop the logins of its neighbours behind one address.
#[tokio::test]
async fn a_login_that_worked_from_this_address_still_works_with_the_budget_spent() {
    let (node, _) = limited_node(&plain_http()).await;
    account(&node.store, &node.identity, "bob").await;
    node.login(PASSWORD).await;
    spend_the_budget(&node).await;
    assert_rate_limited(&grant(&node, "bob", PASSWORD).await);
    let bearer = node.login(PASSWORD).await;
    let claims = node.bearers.verify(&bearer).expect("claims");
    assert_eq!(claims.subject_id, Some(node.alice.id));
    node.assert_works(&bearer).await;
    assert_budget_spent(&node).await;
}

/// Some registry clients sign in with `GET /v2/token` and take a new bearer for every pull.
#[tokio::test]
async fn a_fresh_bearer_of_a_known_basic_header_works_with_the_budget_spent() {
    let (node, _) = limited_node(&plain_http()).await;
    let alice = basic("alice", PASSWORD);
    let ask = "/v2/token?service=rustryx&scope=repository:images/app:pull,push";
    let first = node.send_as("GET", ask, Some(&alice), "").await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    spend_the_budget(&node).await;
    let second = node.send_as("GET", ask, Some(&alice), "").await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.body);
    let bearer = second.body["token"].as_str().expect("token");
    node.assert_works(bearer).await;
    assert_budget_spent(&node).await;
}

/// A bearer the registry did not sign, or whose time is over, is a guess like any other. The
/// store is down, so an answer that needed it would be 503.
#[tokio::test]
async fn must_not_let_a_bearer_without_a_good_signature_pass_the_spent_budget() {
    let (node, _) = limited_node(&plain_http()).await;
    let good = node.login(PASSWORD).await;
    let (signed, signature) = good.rsplit_once('.').expect("a signature");
    let first = if signature.starts_with('A') { "B" } else { "A" };
    let tampered = format!("{signed}.{first}{}", &signature[1..]);
    let foreign = signed_with_another_key(&node).await;
    spend_the_budget(&node).await;
    node.store.set_unavailable(true);
    for bearer in [&tampered, &foreign] {
        assert_rate_limited(&node.send("GET", "/v2/", Some(bearer), "").await);
    }
    // The good one passes the limit and is then judged as ever, which needs the store.
    let judged = node.send("GET", "/v2/", Some(&good), "").await;
    assert_eq!(judged.status, StatusCode::SERVICE_UNAVAILABLE);
    node.clock.advance(Duration::from_secs(300));
    assert_rate_limited(&node.send("GET", "/v2/", Some(&good), "").await);
}

/// The signature is still good, so the bearer passes the limit. The API token behind it is what
/// refuses it, as on an address with checks left.
#[tokio::test]
async fn a_bearer_of_a_revoked_api_token_is_refused_with_the_budget_spent() {
    let (node, _) = limited_node(&plain_http()).await;
    let token = node.api_token(Duration::from_hours(1)).await;
    let bearer = node.login(token.secret.expose()).await;
    revoke(&node, &token).await;
    spend_the_budget(&node).await;
    assert_budget_spent(&node).await;
    let reply = node.send("GET", "/v2/", Some(&bearer), "").await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.body["error"]["code"], "token_revoked");
    assert!(reply.challenge.is_some());
}

/// A bearer for `alice` from a node with another `auth.cookie_key`.
async fn signed_with_another_key(node: &Node) -> String {
    let store = Arc::new(node.store.clone());
    let rbac = Rbac::new(store.clone(), store.clone(), &RbacConfig::default());
    let key = Secret::new("another-cookie-key");
    let elsewhere = token_service(store, Arc::new(rbac), Arc::new(node.clock.clone()), &key)
        .expect("token service");
    let mut alice = Principal::new("alice", UserSource::Local, AuthMethod::BasicLocal);
    alice.user_id = Some(node.alice.id);
    let issued = elsewhere.issue(&alice, &TokenRequest::default()).await;
    issued.expect("a bearer").token
}

#[tokio::test]
async fn must_not_look_at_a_password_sent_over_plain_http() {
    let (node, chain) = limited_node(&AppConfig::default()).await;
    for _ in 0..15 {
        let reply = grant(&node, "alice", PASSWORD).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(reply.body["error"]["code"], "https_required");
    }
    assert_eq!(chain.passwords(), 0);
    // A bearer may travel over plain HTTP, so wrong ones count what the address has left.
    for guess in 0..10 {
        let bearer = format!("ryx_guess{guess}");
        let reply = node.send("GET", "/v2/", Some(&bearer), "").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{guess}");
    }
    let reply = node.send("GET", "/v2/", Some("ryx_guess"), "").await;
    assert_rate_limited(&reply);
}

#[tokio::test]
async fn another_grant_is_no_attempt() {
    let (node, chain) = limited_node(&plain_http()).await;
    for form in [
        "grant_type=refresh_token&username=alice&password=wrong",
        "username=alice&password=wrong",
        "",
    ] {
        for _ in 0..5 {
            let reply = node.send("POST", "/v2/token", None, form).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{form}");
            assert_eq!(reply.body["error"], "unsupported_grant_type", "{form}");
        }
    }
    assert_eq!(chain.passwords(), 0);
    assert_eq!(node.attempts(), [""; 0]);
    spend_the_budget(&node).await;
    assert_rate_limited(&grant(&node, "user10", GUESS).await);
}

#[tokio::test]
async fn an_api_token_signs_in_as_the_password_and_a_wrong_one_is_charged() {
    let (node, _) = limited_node(&plain_http()).await;
    let token = node.api_token(Duration::from_hours(1)).await;
    let bearer = node.login(token.secret.expose()).await;
    node.assert_works(&bearer).await;
    let claims = node.bearers.verify(&bearer).expect("claims");
    assert_eq!(claims.api_token_id, Some(token.record.id));

    for guess in 0..10 {
        let reply = grant(&node, "alice", &format!("ryx_guess{guess}")).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{guess}");
    }
    assert_rate_limited(&grant(&node, "alice", "ryx_guess10").await);
    node.login(token.secret.expose()).await;
}

/// The token verifies, there is only no whole second left to issue a bearer for.
#[tokio::test]
async fn an_api_token_in_its_last_second_is_no_failed_check() {
    let (node, _) = limited_node(&plain_http()).await;
    let token = node.api_token(Duration::from_secs(120)).await;
    node.clock.set(datetime!(2026-12-01 10:22:30.1 UTC));
    for _ in 0..15 {
        let reply = grant(&node, "alice", token.secret.expose()).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.body["errors"][0]["code"], "UNAUTHORIZED");
    }
    spend_the_budget(&node).await;
    assert_rate_limited(&grant(&node, "user10", GUESS).await);
}
