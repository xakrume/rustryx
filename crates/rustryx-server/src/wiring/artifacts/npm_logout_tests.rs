//! `npm logout` through the artifact routes, over the node of `npm_login_tests`. The path of the
//! request holds the token, so every test that produces audit rows looks for it in all of them.

use http::StatusCode;
use rustryx_auth::tokens::generate_token_secret;
use rustryx_core::audit::AuditKind;

use super::npm_login_tests::{
    ALICE_BASIC, ALICE_PASSWORD, BOB_PASSWORD, Node, Reply, assert_absent, node, with_action,
};

/// What the engine's rows name in place of the token.
const REDACTED_TARGET: &str = "packages:-/user/token/[redacted]";

async fn logout(node: &Node, token: &str, authorization: Option<&str>) -> Reply {
    let path = format!("packages/-/user/token/{token}");
    node.send("DELETE", &path, authorization, Vec::new()).await
}

#[tokio::test]
async fn a_logout_revokes_the_token_for_the_very_next_request() {
    let node = node().await;
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    assert_eq!(node.whoami(&token).await.status, StatusCode::OK);

    let bearer = format!("Bearer {token}");
    let reply = logout(&node, &token, Some(&bearer)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(node.whoami(&token).await.status, StatusCode::UNAUTHORIZED);

    let stored = &node.tokens(&node.alice).await[0];
    assert!(stored.revoked_at.is_some());
    let rows = node.rows().await;
    let revoked = with_action(&rows, "token.revoke");
    assert_eq!(revoked.len(), 1, "{rows:?}");
    assert_eq!(revoked[0].kind, AuditKind::TokenChange);
    assert_eq!(revoked[0].actor_name, "alice");
    assert_eq!(revoked[0].actor_id, Some(node.alice.id));
    assert_eq!(revoked[0].target, Some(stored.id.to_string()));
    assert_absent(&rows, &token);
    assert_absent(&rows, &stored.token_hash);
}

#[tokio::test]
async fn must_not_tell_the_token_of_another_user_from_an_unknown_string() {
    let node = node().await;
    let alice = node.token_of("alice", ALICE_PASSWORD).await;
    let bob = node.token_of("bob", BOB_PASSWORD).await;
    let unknown = generate_token_secret().expose().to_owned();
    let bearer = format!("Bearer {bob}");

    let foreign = logout(&node, &alice, Some(&bearer)).await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND, "{}", foreign.text());
    for other in [unknown.as_str(), "not-a-token"] {
        let reply = logout(&node, other, Some(&bearer)).await;
        assert_eq!(reply.status, foreign.status, "{other}");
        assert_eq!(reply.body, foreign.body, "{other}");
    }
    for token in [&alice, &bob] {
        assert_eq!(node.whoami(token).await.status, StatusCode::OK);
    }

    let rows = node.rows().await;
    assert!(with_action(&rows, "token.revoke").is_empty());
    let named = rows
        .iter()
        .filter(|row| row.target.as_deref() == Some(REDACTED_TARGET))
        .count();
    assert_eq!(named, 3, "the refusals are still recorded: {rows:?}");
    for secret in [&alice, &bob, &unknown] {
        assert_absent(&rows, secret);
    }
}

/// None of these reaches the handler: no caller, a wrong method, a path that is no route.
#[tokio::test]
async fn must_not_record_the_token_of_a_logout_the_engine_refuses() {
    let node = node().await;
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    let bearer = format!("Bearer {token}");
    let anonymous = logout(&node, &token, None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let read = format!("packages/-/user/token/{token}");
    let read = node.send("GET", &read, Some(&bearer), Vec::new()).await;
    assert_eq!(read.status, StatusCode::METHOD_NOT_ALLOWED);
    let longer = logout(&node, &format!("{token}/more"), Some(&bearer)).await;
    assert_eq!(longer.status, StatusCode::NOT_FOUND);

    let rows = node.rows().await;
    let named = rows
        .iter()
        .filter(|row| row.target.as_deref() == Some(REDACTED_TARGET))
        .count();
    assert_eq!(named, 3, "{rows:?}");
    assert_absent(&rows, &token);
}

#[tokio::test]
async fn logging_out_a_token_that_is_already_revoked_succeeds_and_records_nothing_new() {
    let node = node().await;
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    for _ in 0..2 {
        let reply = logout(&node, &token, Some(ALICE_BASIC)).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    }
    let rows = node.rows().await;
    assert_eq!(with_action(&rows, "token.revoke").len(), 1);
}

#[tokio::test]
async fn a_logout_whose_audit_record_fails_is_an_error_and_the_token_is_still_revoked() {
    let node = node().await;
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    node.break_audit();
    let bearer = format!("Bearer {token}");
    let reply = logout(&node, &token, Some(&bearer)).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!reply.text().contains("pool-detail"), "{}", reply.text());
    assert_eq!(node.whoami(&token).await.status, StatusCode::UNAUTHORIZED);
}
