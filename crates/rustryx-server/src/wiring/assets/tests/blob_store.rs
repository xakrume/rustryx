//! Who learns in which blob store a file lies: an administrator and no other caller.

use http::StatusCode;

use super::node::{Node, node, node_without_blob_stores};

/// The addresses of a file an anonymous caller may browse and of one `guest` may browse, each
/// with that caller.
async fn readable(node: &Node) -> [(String, Option<&'static str>); 2] {
    let open = node.publish("open-raw", "a.bin", None).await;
    let team = node.publish("team-raw", "a.bin", None).await;
    [
        (format!("/api/v1/assets/{}", open.id), None),
        (format!("/api/v1/assets/{}", team.id), Some("guest")),
    ]
}

#[tokio::test]
async fn must_not_name_the_blob_store_to_a_caller_who_is_no_administrator() {
    let node = node(true).await;
    for (uri, who) in readable(&node).await {
        let reply = node.get(&uri, who).await;
        assert_eq!(reply.status, StatusCode::OK, "{who:?}: {}", reply.body);
        let blob = reply.body["blob"].as_object().expect("blob");
        assert!(blob.contains_key("id"), "{who:?}: {blob:?}");
        assert!(!blob.contains_key("blob_store"), "{who:?}: {blob:?}");

        let reply = node.get(&uri, Some("admin")).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        assert_eq!(reply.body["blob"]["blob_store"], "default");
    }
}

#[tokio::test]
async fn must_not_look_up_the_blob_store_for_a_caller_who_does_not_get_its_name() {
    let node = node_without_blob_stores().await;
    for (uri, who) in readable(&node).await {
        let reply = node.get(&uri, who).await;
        assert_eq!(reply.status, StatusCode::OK, "{who:?}: {}", reply.body);
        // Only an administrator gets the name, so only an administrator meets the missing row.
        let reply = node.get(&uri, Some("admin")).await;
        assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    }
}
