//! Which repositories the summary counts for a caller, asked of the node's own authorizer. The
//! hidden repository differs from the shown one in state, format and type, so each count tells
//! by itself whether it leaked.

mod node;

use http::StatusCode;
use serde_json::{Value, json};

use node::{Node, empty_node, node, node_closed_to_anonymous, node_without_anonymous_access};

/// The `repositories` object of the summary `who` gets.
async fn counts(node: &Node, who: Option<&str>) -> Value {
    let (status, body) = node.summary(who).await;
    assert_eq!(status, StatusCode::OK, "{who:?}: {body}");
    body["repositories"].clone()
}

/// The counts of a caller who sees no repository.
fn nothing() -> Value {
    json!({ "total": 0, "offline": 0, "by_format": {}, "by_type": {} })
}

/// The counts of a caller who sees `shown` and not `hidden`.
fn only_shown() -> Value {
    json!({
        "total": 1,
        "offline": 0,
        "by_format": { "raw": 1 },
        "by_type": { "hosted": 1 }
    })
}

#[tokio::test]
async fn an_administrator_gets_the_counts_of_every_repository() {
    let node = node().await;
    assert_eq!(
        counts(&node, Some("admin")).await,
        json!({
            "total": 2,
            "offline": 1,
            "by_format": { "raw": 1, "maven2": 1 },
            "by_type": { "hosted": 1, "proxy": 1 }
        })
    );
}

#[tokio::test]
async fn must_not_count_a_repository_closed_to_anonymous_callers_for_an_anonymous_caller() {
    let node = node().await;
    assert_eq!(counts(&node, None).await, only_shown());
}

#[tokio::test]
async fn must_not_count_anything_for_an_anonymous_caller_when_no_repository_is_open() {
    let node = node_closed_to_anonymous().await;
    assert_eq!(counts(&node, None).await, nothing());
}

/// `shown` is still open to anonymous callers, but the switch of the node is off.
#[tokio::test]
async fn must_not_count_anything_for_an_anonymous_caller_when_anonymous_access_is_off() {
    let node = node_without_anonymous_access().await;
    assert_eq!(counts(&node, None).await, nothing());
}

#[tokio::test]
async fn must_not_count_a_repository_for_an_account_without_rights() {
    let node = node().await;
    assert_eq!(counts(&node, Some("nobody")).await, nothing());
}

#[tokio::test]
async fn must_not_count_a_repository_the_account_may_not_browse() {
    let node = node().await;
    assert_eq!(counts(&node, Some("whole")).await, only_shown());
}

#[tokio::test]
async fn a_grant_on_one_directory_counts_the_repository() {
    let node = node().await;
    assert_eq!(counts(&node, Some("public-only")).await, only_shown());
}

#[tokio::test]
async fn must_not_count_a_repository_the_account_may_only_read_or_only_write() {
    let node = node().await;
    for who in ["reader", "writer"] {
        assert_eq!(counts(&node, Some(who)).await, nothing(), "{who}");
    }
}

#[tokio::test]
async fn the_repository_step_is_done_once_the_node_has_a_repository() {
    for (node, done) in [(empty_node().await, false), (node().await, true)] {
        let (status, body) = node.summary(Some("admin")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let step = body["setup_checklist"]
            .as_array()
            .expect("checklist")
            .iter()
            .find(|step| step["id"] == "create_repository")
            .expect("step");
        assert_eq!(step["done"], done, "{body}");
    }
}
