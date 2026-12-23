//! `GET` and `POST /api/v1/me/tokens`. The audit record of the POST has its own tests.

use http::{Method, StatusCode};
use rustryx_core::identity::ApiToken;
use rustryx_core::ids::ApiTokenId;
use rustryx_core::ports::TokenRepo;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};

use super::{Node, node, stamp};

const URI: &str = "/api/v1/me/tokens";

fn item(node: &Node, token: &ApiToken, state: &str) -> Value {
    json!({
        "id": token.id.to_string(),
        "user_id": node.alice.id.to_string(),
        "name": token.name,
        "display_prefix": token.display_prefix,
        "scopes": token.scopes,
        "expires_at": token.expires_at.map(stamp),
        "revoked_at": token.revoked_at.map(stamp),
        "last_used_at": token.last_used_at.map(stamp),
        "created_at": stamp(token.created_at),
        "kind": "personal",
        "state": state,
        "owner": {
            "id": node.alice.id.to_string(),
            "username": "alice",
            "display_name": "alice",
            "source": "local",
        },
        "never_used": token.last_used_at.is_none(),
        "project_id": null,
    })
}

async fn stored(node: &Node) -> Vec<ApiToken> {
    TokenRepo::list_for_user(&node.store, node.alice.id)
        .await
        .expect("tokens")
}

#[tokio::test]
async fn a_token_is_listed_with_its_owner_and_state() {
    let node = node().await;
    let now = OffsetDateTime::now_utc();
    let hour = Duration::hours(1);
    for (name, expires_at, revoked_at, last_used_at) in [
        ("active", Some(now + hour), None, Some(now)),
        ("endless", None, None, None),
        ("expired", Some(now - hour), None, None),
        ("revoked", Some(now - hour), Some(now), None),
    ] {
        let token = ApiToken {
            id: ApiTokenId::generate(),
            user_id: node.alice.id,
            name: name.to_owned(),
            token_hash: format!("hash-{name}"),
            display_prefix: "ryx_AbCd".to_owned(),
            scopes: vec!["repo:raw-files:read".to_owned()],
            expires_at,
            revoked_at,
            last_used_at,
            created_at: now - hour,
        };
        TokenRepo::create(&node.store, &token).await.expect("token");
    }

    let expected: Vec<_> = stored(&node)
        .await
        .iter()
        .map(|token| {
            let state = if token.name == "endless" {
                "active"
            } else {
                &token.name
            };
            item(&node, token, state)
        })
        .collect();
    assert_eq!(expected.len(), 4);
    assert_eq!(
        node.read(URI, "alice").await,
        json!({ "items": expected, "next": null })
    );
}

#[tokio::test]
async fn a_new_token_is_answered_like_a_listed_one_plus_its_secret() {
    let node = node().await;
    let day = Duration::DAY;
    for (days, lifetime) in [
        (Value::Null, day * 90),
        (json!(0), day),
        (json!(30), day * 30),
        (json!(9999), day * 365),
    ] {
        let known: Vec<_> = stored(&node).await.into_iter().map(|t| t.id).collect();
        let body = json!({ "name": "ci", "scopes": ["*", "repo:a:read"], "expires_in_days": days });
        let (status, mut created) = node
            .call(Method::POST, URI, Some("alice"), Some(&body))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let secret = created
            .as_object_mut()
            .and_then(|object| object.remove("secret"))
            .expect("secret");
        assert!(secret.as_str().is_some_and(|text| text.starts_with("ryx_")));
        let token = stored(&node)
            .await
            .into_iter()
            .find(|token| !known.contains(&token.id))
            .expect("stored");
        assert_eq!(created, item(&node, &token, "active"));
        let expires_at = token.expires_at.expect("expiry");
        assert_eq!(expires_at - token.created_at, lifetime, "{days}");
    }
}

#[tokio::test]
async fn a_refused_create_stores_no_token() {
    let node = node().await;
    let good = json!({ "name": "ci" });
    let bad_scope = json!({ "name": "ci", "scopes": ["repo:a:read", "admin"] });
    let bad_name = json!({ "name": "" });
    for (who, body, status, message) in [
        (None, &good, 401, None),
        (Some("reader"), &good, 403, None),
        (Some("admin"), &good, 403, None),
        (
            Some("ghost"),
            &good,
            400,
            Some("The session has no account"),
        ),
        (Some("alice"), &bad_scope, 400, Some("A scope is not valid")),
        (
            Some("alice"),
            &bad_name,
            400,
            Some("The token could not be created"),
        ),
    ] {
        let (answered, answer) = node.call(Method::POST, URI, who, Some(body)).await;
        assert_eq!(answered.as_u16(), status, "{who:?}: {answer}");
        if let Some(message) = message {
            assert_eq!(answer["error"]["code"], "invalid_input");
            assert_eq!(answer["error"]["message"], message);
        }
    }
    assert!(stored(&node).await.is_empty());
}

#[tokio::test]
async fn a_session_without_an_account_has_no_tokens() {
    let page = node().await.read(URI, "ghost").await;
    assert_eq!(page, json!({ "items": [], "next": null }));
}
