//! The failure limit of a client address on `POST /v2/token`, where the password is in the form:
//! ten failed credential checks per address, one back every six seconds, shared with the header.
//!
//! The node is the one of `registry_node` with the settings of a real one. The wrong password is
//! the one its chain refuses without a hash, so that ten failures fit well inside one refill.
//! What needs a clock is tested in `rustryx-api`, where time can stand still.

use std::time::Duration;

use http::StatusCode;
use rustryx_config::AppConfig;
use time::macros::datetime;

use super::npm_stale_token_tests::{GUESS, plain_http};
use super::registry_node::{Node, PASSWORD, Reply, account, limited_node};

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
    let (mut node, _) = limited_node(&plain_http()).await;
    account(&node.store, &node.identity, "bob").await;
    node.login(PASSWORD).await;
    spend_the_budget(&node).await;
    assert_rate_limited(&grant(&node, "bob", PASSWORD).await);
    let bearer = node.login(PASSWORD).await;
    let claims = node.bearers.verify(&bearer).expect("claims");
    assert_eq!(claims.subject_id, Some(node.alice.id));
    // The bearer is a header credential nobody has used yet, and the guard of the header judges
    // it by the address. So it is shown from one that has failures left.
    node.peer = ([192, 0, 2, 8], 4000).into();
    node.assert_works(&bearer).await;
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
