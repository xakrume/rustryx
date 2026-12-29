//! Who may delete a file: anyone with the delete right on it. Who may not see the file learns
//! nothing, who sees it and may not delete it is told so.

use http::StatusCode;
use rustryx_core::ids::AssetId;
use rustryx_core::model::Asset;
use rustryx_core::ports::AssetRepo;
use serde_json::Value;

use super::node::{Node, node};

async fn stored(node: &Node, asset: &Asset) -> bool {
    AssetRepo::get(&node.store, asset.id)
        .await
        .expect("read")
        .is_some()
}

/// The error without the id of the request, which differs in every answer.
fn anonymised(mut body: Value) -> Value {
    if let Some(error) = body["error"].as_object_mut() {
        error.remove("request_id");
    }
    body
}

#[tokio::test]
async fn a_maintainer_who_is_shown_the_button_deletes_the_file() {
    let node = node(false).await;
    let asset = node.publish("team-raw", "lib/a.jar", None).await;
    let card = node
        .get("/api/v1/repositories/team-raw", Some("maintainer"))
        .await;
    assert_eq!(card.body["permissions"]["delete"], true, "{}", card.body);
    let reply = node.delete(asset.id, Some("maintainer"), None).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    assert_eq!(reply.body, Value::Null);
    assert!(!stored(&node, &asset).await);
}

#[tokio::test]
async fn must_not_delete_for_a_member_who_only_reads() {
    let node = node(false).await;
    let asset = node.publish("team-raw", "lib/a.jar", None).await;
    let card = node
        .get("/api/v1/repositories/team-raw", Some("guest"))
        .await;
    assert_eq!(card.body["permissions"]["delete"], false, "{}", card.body);
    let reply = node.delete(asset.id, Some("guest"), None).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.body);
    assert_eq!(reply.code(), "forbidden");
    assert!(stored(&node, &asset).await);
}

#[tokio::test]
async fn must_not_delete_for_an_anonymous_caller_who_sees_the_file() {
    let node = node(true).await;
    let asset = node.publish("open-raw", "lib/a.jar", None).await;
    let reply = node.delete(asset.id, None, None).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.body);
    assert!(stored(&node, &asset).await);
}

#[tokio::test]
async fn must_not_tell_a_hidden_file_from_a_missing_one() {
    let node = node(true).await;
    let hidden = node.publish("hidden-raw", "lib/a.jar", None).await;
    for who in [Some("guest"), Some("docs-keeper"), None] {
        let missing = node.delete(AssetId::generate(), who, None).await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND, "{who:?}");
        assert_eq!(missing.code(), "asset_not_found", "{who:?}");
        // A tag of another version must not turn the 404 into a 412 either.
        for tag in [None, Some("\"1\"")] {
            let reply = node.delete(hidden.id, who, tag).await;
            assert_eq!(reply.status, missing.status, "{who:?}");
            assert_eq!(
                anonymised(reply.body),
                anonymised(missing.body.clone()),
                "{who:?}"
            );
        }
    }
    assert!(stored(&node, &hidden).await);
    assert!(
        node.audit.events().is_empty(),
        "nothing names the file: {:?}",
        node.audit.events()
    );
}

#[tokio::test]
async fn a_content_selector_decides_with_the_path_of_the_file() {
    let node = node(false).await;
    let readme = node.publish("hidden-raw", "docs/readme.txt", None).await;
    // Sees the file through its selector, but the grant does not hold `delete`.
    let denied = node.delete(readme.id, Some("docs-only"), None).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.body);
    assert!(stored(&node, &readme).await);
    let reply = node.delete(readme.id, Some("docs-keeper"), None).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    assert!(!stored(&node, &readme).await);
}
