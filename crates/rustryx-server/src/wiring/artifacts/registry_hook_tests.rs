//! A registry bearer works behind the authentication chain of a node, which refuses every bearer it
//! does not know: with and without an identity provider in it. Over HTTP, on the node of
//! `registry_node`.

use std::time::Duration;

use http::StatusCode;
use rustryx_core::ports::UserRepo;

use super::registry_node::{Node, PASSWORD, nodes};

/// `{"alg":"RS256"}` and the issuer of the identity provider of the node, without a key id.
const OF_THE_IDP: &str =
    "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlL3JlYWxtcy9yIn0.c2ln";
/// An administration route that an API token of an administrator may use.
const EVERY_API_TOKEN: &str = "/api/v1/api-tokens";

async fn status(node: &Node, uri: &str, bearer: &str) -> StatusCode {
    node.send("GET", uri, Some(bearer), "").await.status
}

/// The case every `docker login` depends on.
#[tokio::test]
async fn a_fresh_bearer_of_a_password_login_works() {
    for node in nodes().await {
        let challenged = node.send("GET", "/v2/", None, "").await;
        assert_eq!(challenged.status, StatusCode::UNAUTHORIZED);
        let bearer = node.login(PASSWORD).await;
        node.assert_works(&bearer).await;
        // The login, and two requests with the bearer: one record each.
        let mut attempts = node.attempts();
        attempts.sort_unstable();
        assert_eq!(
            attempts,
            [
                r#"auth_attempts_total{method="local",result="ok"} 1"#,
                r#"auth_attempts_total{method="token",result="ok"} 2"#,
            ]
        );
    }
}

#[tokio::test]
async fn a_bearer_nobody_signed_in_for_works_too() {
    for node in nodes().await {
        let reply = node
            .send("GET", "/v2/token?service=rustryx", None, "")
            .await;
        let bearer = reply.body["token"].as_str().expect("token");
        assert_eq!(status(&node, "/v2/", bearer).await, StatusCode::OK);
    }
}

#[tokio::test]
async fn a_bearer_the_registry_refuses_is_refused_for_good() {
    for node in nodes().await {
        let bearer = node.login(PASSWORD).await;
        let (signed, signature) = bearer.rsplit_once('.').expect("a signature");
        let first = if signature.starts_with('A') { "B" } else { "A" };
        let forged = format!("{signed}.{first}{}", &signature[1..]);
        node.assert_refused(&forged, "invalid_token").await;
        node.assert_works(&bearer).await;

        node.clock.advance(Duration::from_secs(300));
        node.assert_refused(&bearer, "token_expired").await;

        let bearer = node.login(PASSWORD).await;
        UserRepo::set_enabled(&node.store, node.alice.id, false)
            .await
            .expect("disabled");
        // The answer does not tell that the account is disabled.
        node.assert_refused(&bearer, "invalid_credentials").await;
    }
}

/// It names an administrator, and the route takes the API token of one.
#[tokio::test]
async fn must_not_open_the_api_with_a_registry_bearer() {
    for node in nodes().await {
        let bearer = node.login(PASSWORD).await;
        node.assert_works(&bearer).await;
        for uri in [EVERY_API_TOKEN, "/api/v1/me/tokens"] {
            let reply = node.send("GET", uri, Some(&bearer), "").await;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{uri}");
            assert_eq!(reply.body["error"]["code"], "invalid_token", "{uri}");
        }
        let token = node.api_token(Duration::from_hours(1)).await;
        let allowed = status(&node, EVERY_API_TOKEN, token.secret.expose()).await;
        assert_eq!(allowed, StatusCode::OK);
    }
}

#[tokio::test]
async fn the_chain_still_judges_every_other_bearer_on_v2() {
    let [without_idp, with_idp] = nodes().await;
    for node in [&without_idp, &with_idp] {
        let token = node.api_token(Duration::from_hours(1)).await;
        node.assert_works(token.secret.expose()).await;
        node.assert_works(&node.session()).await;
        let unknown = status(node, "/v2/", "ryx_unknown").await;
        assert_eq!(unknown, StatusCode::UNAUTHORIZED);
        assert_eq!(
            status(node, "/v2/", OF_THE_IDP).await,
            StatusCode::UNAUTHORIZED
        );
    }
    // The member that refused the last one, by the name the chain gives it.
    let refused_by_oidc = r#"auth_attempts_total{method="oidc",result="denied"} 1"#.to_owned();
    assert!(!without_idp.attempts().contains(&refused_by_oidc));
    assert!(with_idp.attempts().contains(&refused_by_oidc));
}
