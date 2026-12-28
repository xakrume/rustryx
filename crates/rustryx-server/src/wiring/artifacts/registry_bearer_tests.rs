//! A bearer of `/v2/token` is good only as long as the API token it was obtained with, and one it
//! is exchanged for lives no longer than the first. Over HTTP, on the node of `registry_node`.

use std::time::Duration;

use http::StatusCode;
use rustryx_auth::tokens::{IssuedToken, TokenSpec, create_token};
use rustryx_config::AppConfig;
use rustryx_core::identity::{AuthMethod, Principal, UserSource};
use rustryx_core::ports::TokenRepo;
use rustryx_format_oci::TokenRequest;
use rustryx_testkit::MemStore;
use time::macros::datetime;

use super::registry_node::{NOW, Node, PASSWORD, UPLOAD, account, node, node_of, nodes};

/// Through the route, with a session of `alice`.
async fn revoke(node: &Node, token: &IssuedToken) {
    let uri = format!("/api/v1/me/tokens/{}/actions/revoke", token.record.id);
    let reply = node.send("POST", &uri, Some(&node.session()), "").await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["state"], "revoked");
}

/// The principal the chain makes of an API token of `alice`.
fn principal(node: &Node, token: Option<&IssuedToken>) -> Principal {
    let mut principal = Principal::new("alice", UserSource::Local, AuthMethod::ApiToken);
    principal.user_id = Some(node.alice.id);
    principal.token_id = token.map(|token| token.record.id);
    principal
}

async fn issue(node: &Node, principal: &Principal) -> String {
    let request = TokenRequest::default();
    let issued = node.bearers.issue(principal, &request).await;
    issued.expect("a bearer").token
}

#[tokio::test]
async fn a_bearer_ends_with_the_revocation_of_its_api_token() {
    for node in nodes().await {
        let token = node.api_token(Duration::from_hours(1)).await;
        let other = node.api_token(Duration::from_hours(1)).await;
        let bearer = node.login(token.secret.expose()).await;
        let bearer_of_the_other = node.login(other.secret.expose()).await;
        // Twice, so whatever is kept of the bearer is warm.
        node.assert_works(&bearer).await;
        node.assert_works(&bearer).await;

        revoke(&node, &token).await;
        node.assert_refused(&bearer, "token_revoked").await;
        node.assert_works(&bearer_of_the_other).await;
    }
}

#[tokio::test]
async fn a_bearer_ends_in_the_second_its_api_token_expires() {
    let node = node().await;
    let token = node.api_token(Duration::from_secs(120)).await;
    let bearer = node.login(token.secret.expose()).await;
    // A bearer counts whole seconds: it ends in the second its API token ends in, never after.
    let end = datetime!(2026-12-01 10:22:30 UTC);
    assert_eq!(
        token.record.expires_at,
        Some(end + time::Duration::microseconds(123_456))
    );
    node.clock.set(end - time::Duration::MICROSECOND);
    node.assert_works(&bearer).await;
    node.clock.set(end);
    node.assert_refused(&bearer, "token_expired").await;
}

/// The acceptor finds no row, while the account is still there.
#[tokio::test]
async fn must_not_accept_a_bearer_whose_api_token_was_deleted() {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let node = node_of(store, MemStore::with_builtin_roles(), &AppConfig::default()).await;
    let token = node.api_token(Duration::from_hours(1)).await;
    let bearer = node.login(token.secret.expose()).await;
    node.assert_refused(&bearer, "invalid_token").await;
}

#[tokio::test]
async fn must_not_accept_a_bearer_that_names_the_api_token_of_another_user() {
    let node = node().await;
    let bob = account(&node.store, &node.identity, "bob").await;
    let of_bob = create_token(&node.store, &node.clock, bob.id, TokenSpec::new("ci"))
        .await
        .expect("API token");
    let bearer = issue(&node, &principal(&node, Some(&of_bob))).await;
    node.assert_refused(&bearer, "invalid_token").await;
}

#[tokio::test]
async fn a_store_that_is_down_is_a_503_and_never_a_pass() {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let node = node_of(store, MemStore::with_builtin_roles(), &AppConfig::default()).await;
    let token = node.api_token(Duration::from_hours(1)).await;
    let bearer = node.login(token.secret.expose()).await;
    // Only the read of the API token fails, then every read.
    for broken in [&node.api_tokens, &node.store] {
        broken.set_unavailable(true);
        for (method, uri) in [("GET", "/v2/"), ("POST", UPLOAD)] {
            let reply = node.send(method, uri, Some(&bearer), "").await;
            assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
            assert_eq!(reply.challenge, None, "{uri}");
        }
    }
}

#[tokio::test]
async fn a_bearer_of_a_password_login_does_not_depend_on_any_api_token() {
    let node = node().await;
    let token = node.api_token(Duration::from_hours(1)).await;
    let bearer = node.login(PASSWORD).await;
    node.assert_works(&bearer).await;
    revoke(&node, &token).await;
    node.assert_works(&bearer).await;
    let claims = node.bearers.verify(&bearer).expect("claims");
    assert_eq!(claims.api_token_id, None);
}

/// A bearer that was issued with an API token before the claim existed lives out its five minutes.
#[tokio::test]
async fn a_bearer_without_the_claim_is_accepted_until_it_expires() {
    let node = node().await;
    let token = node.api_token(Duration::from_hours(1)).await;
    let bearer = issue(&node, &principal(&node, None)).await;
    revoke(&node, &token).await;
    let ping = node.send("GET", "/v2/", Some(&bearer), "").await;
    assert_eq!(ping.status, StatusCode::OK, "{}", ping.body);
    node.clock.advance(Duration::from_secs(300));
    node.assert_refused(&bearer, "token_expired").await;
}

/// A bearer is a credential on `/v2/token` as well. The one it is exchanged for ends with the same
/// API token.
#[tokio::test]
async fn an_exchanged_bearer_still_ends_with_the_api_token() {
    let node = node().await;
    let token = node.api_token(Duration::from_hours(1)).await;
    let first = node.login(token.secret.expose()).await;
    let reply = node.exchange(&first).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let second = reply.body["token"].as_str().expect("token");
    node.assert_works(second).await;
    let claims = node.bearers.verify(second).expect("claims");
    assert_eq!(claims.api_token_id, Some(token.record.id));

    TokenRepo::revoke(&node.store, token.record.id, NOW)
        .await
        .expect("revoked");
    node.assert_refused(second, "token_revoked").await;
}

/// Otherwise a client that keeps exchanging its bearer never has to sign in again.
#[tokio::test]
async fn an_exchanged_bearer_ends_with_the_first_one() {
    let node = node().await;
    let token = node.api_token(Duration::from_hours(1)).await;
    let end = datetime!(2026-12-01 10:25:30 UTC);
    let mut chains = Vec::new();
    for secret in [PASSWORD, token.secret.expose()] {
        chains.push(vec![node.login(secret).await]);
    }
    node.clock.advance(Duration::from_secs(240));
    for chain in &mut chains {
        for _ in 0..2 {
            let reply = node.exchange(chain.last().expect("a bearer")).await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
            assert_eq!(reply.body["expires_in"], 60);
            assert_eq!(reply.body["issued_at"], "2026-12-01T10:24:30Z");
            let next = reply.body["token"].as_str().expect("token");
            let claims = node.bearers.verify(next).expect("claims");
            assert_eq!(claims.expires_at, end);
            chain.push(next.to_owned());
        }
    }
    node.clock.set(end - time::Duration::MICROSECOND);
    for bearer in chains.iter().flatten() {
        node.assert_works(bearer).await;
    }
    node.clock.set(end);
    for bearer in chains.iter().flatten() {
        node.assert_refused(bearer, "token_expired").await;
    }
}

/// The API token is the credential of the login, so its end is the end of the bearer too.
#[tokio::test]
async fn a_bearer_says_it_ends_when_its_api_token_does() {
    let node = node().await;
    let token = node.api_token(Duration::from_secs(120)).await;
    let form = format!(
        "grant_type=password&service=rustryx&username=alice&password={}",
        token.secret.expose()
    );
    let reply = node.send("POST", "/v2/token", None, &form).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["expires_in"], 120);
}
