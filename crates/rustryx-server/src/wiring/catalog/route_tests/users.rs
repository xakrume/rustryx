//! `GET /api/v1/users`.

use rustryx_core::identity::{User, UserSource};
use rustryx_core::ports::UserRepo;
use rustryx_testkit::fixtures::user;
use serde_json::{Value, json};

use super::{node, stamp};

fn item(user: &User, source: &str) -> Value {
    json!({
        "id": user.id.to_string(),
        "username": user.username,
        "source": source,
        "issuer": user.issuer,
        "subject": user.subject,
        "email": user.email,
        "display_name": user.display_name,
        "enabled": true,
        "created_at": stamp(user.created_at),
        "last_login_at": null,
        "roles": [],
        "groups_seen": null,
        "token_count": 0,
        "tokens_valid_after": null,
        "editable_fields": ["display_name", "email", "enabled", "roles", "password"],
        "read_only_reason": null,
    })
}

#[tokio::test]
async fn an_account_has_exactly_these_fields() {
    let node = node().await;
    for (name, source, label) in [
        ("kc", UserSource::Oidc, "oidc"),
        ("dir", UserSource::Ldap, "ldap"),
    ] {
        let stored = UserRepo::create(&node.store, &user(name, source))
            .await
            .expect("account");
        let page = node.read(&format!("/api/v1/users?q={name}"), "admin").await;
        assert_eq!(
            page,
            json!({ "items": [item(&stored, label)], "next": null })
        );
    }
    // The filter ignores case.
    let page = node.read("/api/v1/users?q=ALI", "admin").await;
    assert_eq!(
        page,
        json!({ "items": [item(&node.alice, "local")], "next": null })
    );
}

/// The page is cut before the filter, so a page can be empty and still have a next one.
#[tokio::test]
async fn the_filter_applies_to_one_page_at_a_time() {
    let node = node().await;
    UserRepo::create(&node.store, &user("bob", UserSource::Local))
        .await
        .expect("account");
    let first = node.read("/api/v1/users?limit=1&q=bob", "admin").await;
    assert_eq!(first["items"], json!([]));
    let next = first["next"].as_str().expect("next");
    let second = node
        .read(
            &format!("/api/v1/users?limit=1&q=bob&after={next}"),
            "admin",
        )
        .await;
    assert_eq!(second["items"][0]["username"], "bob");
    // A limit below one is raised to one.
    let raised = node.read("/api/v1/users?limit=0", "admin").await;
    assert_eq!(raised["items"].as_array().map(Vec::len), Some(1));
}
