//! The tree: a file outside the grant has no entry, makes no folder and stands in front of no
//! other file.

use http::StatusCode;
use serde_json::Value;

use super::super::Limits;
use super::CALLERS;
use super::node::{Account, Grant, NOT_SECRET, Node, PUBLIC, node, node_with};
use crate::wiring::assets::ScanBudget;

const FILES: [&str; 5] = [
    "public/a.bin",
    "public/deep/b.bin",
    "readme.bin",
    "secret/key.bin",
    "secret/deep/plan.bin",
];

const ALL: [&str; 3] = ["/public/", "/secret/", "/readme.bin"];

async fn publish(node: &Node, repository: &str, paths: &[&str]) {
    for path in paths {
        node.publish(repository, path, None).await;
    }
}

async fn plain() -> Node {
    let node = node(&CALLERS).await;
    publish(&node, "first", &FILES).await;
    node
}

#[tokio::test]
async fn must_not_show_a_folder_the_selector_leaves_out() {
    let node = plain().await;
    let root = node.tree("first", "path=/", "not-secret").await;
    assert_eq!(root, ["/public/", "/readme.bin"]);
    for folder in ["/secret/", "/secret/deep/"] {
        let inside = node
            .tree("first", &format!("path={folder}"), "not-secret")
            .await;
        assert!(inside.is_empty(), "{folder}: {inside:?}");
    }
    let found = node.tree("first", "path=/&q=sec", "not-secret").await;
    assert!(found.is_empty(), "{found:?}");
}

#[tokio::test]
async fn a_selector_for_one_folder_opens_the_repository_with_that_folder_alone() {
    let node = plain().await;
    let root = node.tree("first", "path=/", "public-only").await;
    assert_eq!(root, ["/public/"]);
    let inside = node.tree("first", "path=/public/", "public-only").await;
    assert_eq!(inside, ["/public/deep/", "/public/a.bin"]);
    let secret = node.tree("first", "path=/secret/", "public-only").await;
    assert!(secret.is_empty(), "{secret:?}");
}

#[tokio::test]
async fn a_selector_for_one_folder_opens_the_client_setup() {
    let node = plain().await;
    let uri = "/api/v1/client-setup?repository=first";
    let setup = node.read(uri, "public-only").await;
    assert_eq!(setup["repository"]["name"], "first");
    let (status, _) = node.get(uri, "nobody").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

const DROP_BOX: [Account; 1] = [("drop-box", &[Grant::WriteOnly("first")])];

/// The authorizer calls the repository visible to this caller, for the answer of an upload.
/// There is nothing to browse, so the browse routes answer as for a repository that is not
/// there, not with an empty page.
#[tokio::test]
async fn must_not_open_a_repository_to_a_caller_who_may_only_write_to_it() {
    let node = node(&DROP_BOX).await;
    publish(&node, "first", &FILES).await;
    for uri in [
        "/api/v1/repositories/first/tree?path=/",
        "/api/v1/components?repository=first",
        "/api/v1/client-setup?repository=first",
    ] {
        let (status, _) = node.get(uri, "drop-box").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
}

/// `first` is raw, so no path of it can match.
const OTHER_FORMAT: [Account; 1] = [(
    "other-format",
    &[Grant::Part("first", r#"format == "maven2""#)],
)];

/// The selector is false for the format of the repository alone, so the browse routes answer as
/// for a repository that is not there, not with an empty tree.
#[tokio::test]
async fn must_not_open_a_repository_in_which_the_selector_can_match_no_file() {
    let node = node(&OTHER_FORMAT).await;
    publish(&node, "first", &FILES).await;
    for uri in [
        "/api/v1/repositories/first/tree?path=/",
        "/api/v1/components?repository=first",
        "/api/v1/client-setup?repository=first",
    ] {
        let (status, _) = node.get(uri, "other-format").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
}

#[tokio::test]
async fn must_not_open_the_tree_without_a_grant() {
    let node = plain().await;
    let uri = "/api/v1/repositories/first/tree?path=/";
    let (status, _) = node.get(uri, "nobody").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_whole_repository_is_shown_without_a_question_about_a_file() {
    let node = plain().await;
    for who in ["admin", "whole"] {
        assert_eq!(node.tree("first", "path=/", who).await, ALL, "{who}");
    }
    assert_eq!(node.files_asked(), 0);
    node.tree("first", "path=/", "not-secret").await;
    assert_eq!(node.files_asked(), FILES.len(), "the counter counts");
}

#[tokio::test]
async fn must_not_name_a_hidden_entry_when_the_tree_is_paged() {
    let node = plain().await;
    let uri = "/api/v1/repositories/first/tree?path=/&limit=1";
    let page = node.read(uri, "not-secret").await;
    assert_eq!(page["next"], "/public/");
    let page = node
        .read(&format!("{uri}&after=/public/"), "not-secret")
        .await;
    assert_eq!(page["items"][0]["path"], "/readme.bin");
    assert_eq!(page["next"], Value::Null);
    let (status, _) = node
        .get(&format!("{uri}&after=/secret/"), "not-secret")
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

const GROUP_CALLERS: [Account; 5] = [
    (
        "part-of-first",
        &[
            Grant::Whole("both"),
            Grant::Part("first", NOT_SECRET),
            Grant::Whole("second"),
        ],
    ),
    (
        "part-of-group",
        &[
            Grant::Part("both", PUBLIC),
            Grant::Whole("first"),
            Grant::Whole("second"),
        ],
    ),
    (
        "part-of-each",
        &[
            Grant::Part("both", NOT_SECRET),
            Grant::Part("first", PUBLIC),
        ],
    ),
    ("group-alone", &[Grant::Whole("both")]),
    (
        "whole",
        &[
            Grant::Whole("both"),
            Grant::Whole("first"),
            Grant::Whole("second"),
        ],
    ),
];

/// `second` has one file of `first` below `secret/` too, and one file of its own.
async fn grouped() -> Node {
    let node = node(&GROUP_CALLERS).await;
    publish(&node, "first", &FILES).await;
    publish(&node, "second", &["secret/key.bin", "other.bin"]).await;
    node
}

#[tokio::test]
async fn must_not_let_a_hidden_file_shadow_the_same_path_of_a_later_member() {
    let node = grouped().await;
    let uri = "/api/v1/repositories/both/tree?path=/secret/";
    let page = node.read(uri, "part-of-first").await;
    let items = page["items"].as_array().expect("items");
    // `secret/deep/` exists in `first` only, where the caller may not browse it.
    assert_eq!(items.len(), 1, "{page}");
    assert_eq!(items[0]["path"], "/secret/key.bin");
    assert_eq!(items[0]["source_repository"], "second");
    let page = node.read(uri, "whole").await;
    assert_eq!(page["items"][0]["path"], "/secret/deep/");
    assert_eq!(page["items"][1]["source_repository"], "first");
}

#[tokio::test]
async fn must_not_show_in_a_group_tree_a_path_the_group_leaves_out() {
    let node = grouped().await;
    let root = node.tree("both", "path=/", "part-of-group").await;
    assert_eq!(root, ["/public/"]);
    let secret = node.tree("both", "path=/secret/", "part-of-group").await;
    assert!(secret.is_empty(), "{secret:?}");
}

#[tokio::test]
async fn must_not_show_more_of_a_member_than_its_own_grant_covers() {
    let node = grouped().await;
    // `readme.bin` passes in the group and not in `first`; `second` is not granted at all.
    let root = node.tree("both", "path=/", "part-of-each").await;
    assert_eq!(root, ["/public/"]);
    let root = node.tree("both", "path=/", "group-alone").await;
    assert!(root.is_empty(), "{root:?}");
}

#[tokio::test]
async fn a_group_held_as_a_whole_is_shown_without_a_question_about_a_file() {
    let node = grouped().await;
    for who in ["admin", "whole"] {
        assert_eq!(
            node.tree("both", "path=/", who).await,
            ["/public/", "/secret/", "/other.bin", "/readme.bin"],
            "{who}"
        );
    }
    assert_eq!(node.files_asked(), 0);
}

/// Five files make a folder; a narrower grant reads at most three times four rows.
fn small() -> Limits {
    Limits {
        tree_files: 5,
        tree: ScanBudget {
            reads: 3,
            scan_rows: 4,
        },
        ..Limits::default()
    }
}

const EXCEPT_A: &str = r#"!(path =~ "^/a/.*")"#;
const CAPPED: [Account; 1] = [("except-a", &[Grant::Part("first", EXCEPT_A)])];

async fn many(node: &Node, folder: &str, count: usize) {
    for index in 0..count {
        let path = format!("{folder}/{index:02}.bin");
        node.publish("first", &path, None).await;
    }
}

#[tokio::test]
async fn hidden_files_do_not_use_up_the_cap_of_the_tree() {
    let node = node_with(&CAPPED, small()).await;
    // Seven hidden rows are more than the cap and more than one read.
    many(&node, "a", 7).await;
    many(&node, "b", 2).await;
    assert_eq!(node.tree("first", "path=/", "except-a").await, ["/b/"]);
    // The cap itself is the same for everyone.
    assert_eq!(node.tree("first", "path=/", "admin").await, ["/a/"]);
}

#[tokio::test]
async fn the_cap_and_the_read_budget_bound_a_narrower_grant() {
    let node = node_with(&CAPPED, small()).await;
    many(&node, "b", 7).await;
    let shown = node.tree("first", "path=/b/", "except-a").await;
    assert_eq!(shown.len(), 5, "{shown:?}");
    // Twelve hidden rows are all that one request reads.
    many(&node, "a", 12).await;
    let shown = node.tree("first", "path=/", "except-a").await;
    assert!(shown.is_empty(), "{shown:?}");
    let shown = node.tree("first", "path=/b/", "except-a").await;
    assert_eq!(shown.len(), 5, "a folder is read on its own: {shown:?}");
}
