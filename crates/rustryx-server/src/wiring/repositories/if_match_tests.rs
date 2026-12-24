//! `If-Match` on the blob store routes.

use http::StatusCode;
use rustryx_testkit::MemStore;
use serde_json::json;

use super::tests::router_over;
use crate::wiring::if_match::test_client::send;

const REQUIRED: (StatusCode, &str) = (StatusCode::PRECONDITION_REQUIRED, "precondition_required");
const FAILED: (StatusCode, &str) = (StatusCode::PRECONDITION_FAILED, "precondition_failed");

/// The router, the path of the default store and the tag its GET returned.
async fn node() -> (axum::Router, String, String) {
    let app = router_over(&MemStore::with_builtin_roles().with_default_blob_store());
    let stores = send(&app, "GET", "/api/v1/blob-stores", None, None).await;
    let name = stores.body["items"][0]["name"].as_str().expect("name");
    let uri = format!("/api/v1/blob-stores/{name}");
    let tag = send(&app, "GET", &uri, None, None).await.etag.expect("tag");
    (app, uri, tag)
}

#[tokio::test]
async fn a_change_of_a_blob_store_needs_the_tag_that_was_read() {
    let (app, uri, tag) = node().await;
    let patch = json!({ "quota_bytes": 4096 });

    let missing = send(&app, "PATCH", &uri, None, Some(&patch)).await;
    assert_eq!(missing.refusal(), REQUIRED);
    let bare = tag.trim_matches('"').to_owned();
    for wrong in ["\"1\"", "", "*", &bare, &format!("W/{tag}")] {
        let refused = send(&app, "PATCH", &uri, Some(wrong), Some(&patch)).await;
        assert_eq!(refused.refusal(), FAILED, "{wrong}");
    }
    let untouched = send(&app, "GET", &uri, None, None).await;
    assert_ne!(untouched.body["quota_bytes"], 4096);

    let changed = send(&app, "PATCH", &uri, Some(&tag), Some(&patch)).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["quota_bytes"], 4096);
}

/// The contract makes the header optional on DELETE and binding when it is there.
#[tokio::test]
async fn a_delete_of_a_blob_store_enforces_the_tag_only_when_it_is_sent() {
    let (app, uri, tag) = node().await;
    let bare = tag.trim_matches('"').to_owned();
    for wrong in ["\"1\"", "", "*", &bare, &format!("W/{tag}")] {
        let refused = send(&app, "DELETE", &uri, Some(wrong), None).await;
        assert_eq!(refused.refusal(), FAILED, "{wrong}");
    }
    let deleted = send(&app, "DELETE", &uri, Some(&tag), None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);

    let (app, uri, _) = node().await;
    let unguarded = send(&app, "DELETE", &uri, None, None).await;
    assert_eq!(unguarded.status, StatusCode::NO_CONTENT);
}
