//! What the native search, the compatible search and the compatible component list have in
//! common.

use http::StatusCode;
use serde_json::Value;

use super::node::{Node, node, node_open_to_everybody, node_with};
use super::{CALLERS, few_files, fill, names, texts};

const NATIVE: &str = "/api/v1/search/components";
const COMPAT_SEARCH: &str = "/service/rest/v1/search";
const COMPAT_COMPONENTS: &str = "/service/rest/v1/components?repository=first";

const ROUTES: [&str; 3] = [NATIVE, COMPAT_SEARCH, COMPAT_COMPONENTS];

#[tokio::test]
async fn must_not_find_a_component_none_of_whose_files_may_be_browsed() {
    let node = node(&CALLERS).await;
    fill(&node).await;
    for uri in ROUTES {
        let page = node.read(uri, "not-secret").await;
        assert_eq!(names(&page), ["mixed", "open"], "{uri}");
        let page = node.read(uri, "whole").await;
        let all = ["empty", "hidden", "mixed", "open"];
        assert_eq!(names(&page), all, "{uri}");
    }
}

#[tokio::test]
async fn a_grant_on_one_directory_finds_the_components_with_a_file_in_it() {
    let node = node(&CALLERS).await;
    fill(&node).await;
    for uri in ROUTES {
        let page = node.read(uri, "public-only").await;
        assert_eq!(names(&page), ["mixed"], "{uri}");
    }
}

#[tokio::test]
async fn one_search_covers_a_whole_repository_and_a_part_of_another() {
    let node = node(&CALLERS).await;
    fill(&node).await;
    for uri in [NATIVE, COMPAT_SEARCH] {
        let page = node.read(uri, "both").await;
        assert_eq!(names(&page), ["bare", "mixed", "open", "other"], "{uri}");
    }
}

#[tokio::test]
async fn must_not_find_anything_for_a_caller_without_a_grant() {
    let node = node(&CALLERS).await;
    fill(&node).await;
    for uri in [NATIVE, COMPAT_SEARCH] {
        let page = node.read(uri, "nobody").await;
        assert!(names(&page).is_empty(), "{uri}: {page}");
    }
    must_be_missing(&node, "first", Some("nobody")).await;
}

/// The authorizer calls a repository visible for any action held there. A search asks for
/// browse: a repository the caller may only read takes no part, so it uses up no budget and
/// the components of the others are found.
#[tokio::test]
async fn a_repository_held_without_browse_takes_no_part_in_a_search() {
    let node = node_with(&CALLERS, few_files()).await;
    // More components of `first` than the budget lets one request judge by their files.
    node.listed(5, |_| true).await;
    node.component("second", "later", &["lib/x.bin"]).await;
    for uri in [NATIVE, COMPAT_SEARCH] {
        let page = node.read(uri, "reader").await;
        assert_eq!(names(&page), ["later"], "{uri}");
    }
    must_be_missing(&node, "first", Some("reader")).await;
}

/// A selector for another format gives nothing of `first`. The repository takes no part, so its
/// components use up no budget and naming it answers as for one that does not exist.
#[tokio::test]
async fn must_not_search_a_repository_in_which_the_selector_can_match_no_file() {
    let node = node_with(&CALLERS, few_files()).await;
    // More components of `first` than the budget lets one request judge by their files.
    node.listed(5, |_| true).await;
    for uri in [NATIVE, COMPAT_SEARCH] {
        let page = node.read(uri, "other-format").await;
        assert!(names(&page).is_empty(), "{uri}: {page}");
    }
    must_be_missing(&node, "first", Some("other-format")).await;
}

/// Naming the repository answers as for one that does not exist, in both compatible routes.
async fn must_be_missing(node: &Node, repository: &str, who: Option<&str>) {
    for route in ["search", "components"] {
        let uri = format!("/service/rest/v1/{route}?repository={repository}");
        let (status, body) = node.get(&uri, who).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(body["message"], "Repository not found", "{uri}");
    }
}

#[tokio::test]
async fn must_not_find_for_an_anonymous_caller_a_component_of_a_closed_repository() {
    let node = node_open_to_everybody().await;
    fill(&node).await;
    for uri in [
        NATIVE,
        COMPAT_SEARCH,
        "/service/rest/v1/components?repository=second",
    ] {
        let (status, page) = node.get(uri, None).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {page}");
        assert_eq!(names(&page), ["other"], "{uri}");
    }
    must_be_missing(&node, "first", None).await;
}

/// A route with its page of 100, and the names of its token in the answer and in the query.
const PAGED: [(&str, &str, &str); 3] = [
    ("/api/v1/search/components?limit=100", "next", "after"),
    (
        "/service/rest/v1/search?repository=first",
        "continuationToken",
        "continuationToken",
    ),
    (COMPAT_COMPONENTS, "continuationToken", "continuationToken"),
];

#[tokio::test]
async fn the_next_page_starts_behind_the_last_component_shown() {
    let node = node(&CALLERS).await;
    // Every fifth component is hidden, the first one too: 104 of 130 are shown.
    let shown = node.listed(130, |index| index % 5 != 0).await;
    for (uri, next, after) in PAGED {
        let page = node.read(uri, "not-secret").await;
        assert_eq!(texts(&page["items"], "id"), shown[..100], "{uri}");
        let token = page[next].as_str().expect("more components follow");
        let page = node
            .read(&format!("{uri}&{after}={token}"), "not-secret")
            .await;
        assert_eq!(texts(&page["items"], "id"), shown[100..], "{uri}");
        assert_eq!(page[next], Value::Null, "{uri}");
    }
}

#[tokio::test]
async fn must_not_offer_a_next_page_when_only_hidden_components_follow() {
    let node = node(&CALLERS).await;
    let shown = node.listed(103, |index| index < 100).await;
    for (uri, next, _) in PAGED {
        let page = node.read(uri, "not-secret").await;
        assert_eq!(texts(&page["items"], "id"), shown, "{uri}");
        assert_eq!(page[next], Value::Null, "{uri}");
    }
}
