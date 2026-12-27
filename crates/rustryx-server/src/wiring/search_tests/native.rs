//! `GET /api/v1/search/components`: the counts of a hit, the page token and the budgets.

use http::StatusCode;
use serde_json::Value;

use super::node::{Node, node, node_with, node_without_files};
use super::{CALLERS, few_files, fill, names, small, texts};

const SEARCH: &str = "/api/v1/search/components";

/// `asset_count` and `size_bytes` of the hit with this name.
fn counts(page: &Value, name: &str) -> (u64, u64) {
    let items = page["items"].as_array().expect("items");
    let hit = items
        .iter()
        .find(|item| item["name"] == name)
        .expect("the component is found");
    let number = |field: &str| hit[field].as_u64().expect("number");
    (number("asset_count"), number("size_bytes"))
}

/// What [`counts`] gives for these files: the content of a file is its path.
fn of(files: &[&str]) -> (u64, u64) {
    let size: usize = files.iter().map(|path| path.len()).sum();
    (files.len() as u64, size as u64)
}

#[tokio::test]
async fn must_not_count_in_a_hit_a_file_the_selector_leaves_out() {
    let node = node(&CALLERS).await;
    fill(&node).await;
    let page = node.read(SEARCH, "not-secret").await;
    let visible = ["public/m1.bin", "lib/m2.bin"];
    assert_eq!(counts(&page, "mixed"), of(&visible));
    let page = node.read(SEARCH, "public-only").await;
    assert_eq!(counts(&page, "mixed"), of(&visible[..1]));
}

#[tokio::test]
async fn a_search_over_a_whole_repository_and_a_part_counts_each_by_its_grant() {
    let node = node(&CALLERS).await;
    fill(&node).await;
    let page = node.read(SEARCH, "both").await;
    assert_eq!(counts(&page, "mixed"), of(&["public/m1.bin", "lib/m2.bin"]));
    // `second` is held as a whole: a file below `secret/` counts there.
    assert_eq!(counts(&page, "other"), of(&["secret/x1.bin"]));
    assert_eq!(counts(&page, "bare"), of(&[]));
}

#[tokio::test]
async fn a_search_over_whole_repositories_reads_no_file() {
    let node = node_without_files(&CALLERS).await;
    fill(&node).await;
    let all = ["public/m1.bin", "lib/m2.bin", "secret/m3.bin"];
    let page = node.read(SEARCH, "whole").await;
    assert_eq!(names(&page), ["empty", "hidden", "mixed", "open"]);
    assert_eq!(counts(&page, "mixed"), of(&all));
    let page = node.read(SEARCH, "admin").await;
    assert_eq!(texts(&page["items"], "id").len(), 6);
    assert_eq!(counts(&page, "mixed"), of(&all));
    // A caller judged by files does notice that they cannot be read.
    let (status, _) = node.get(SEARCH, Some("not-secret")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

/// The ids of each page, following `next` to the end.
async fn pages(node: &Node, limit: usize, who: &str) -> Vec<Vec<String>> {
    let mut pages = Vec::new();
    let mut after = String::new();
    loop {
        let uri = format!("{SEARCH}?limit={limit}{after}");
        let page = node.read(&uri, who).await;
        pages.push(texts(&page["items"], "id"));
        let Some(next) = page["next"].as_str() else {
            return pages;
        };
        assert!(pages.len() < 20, "the search ends");
        after = format!("&after={next}");
    }
}

/// The token the store gives an administrator for a page that ends with row `rows`.
async fn token_behind(node: &Node, rows: usize) -> Value {
    let page = node.read(&format!("{SEARCH}?limit={rows}"), "admin").await;
    page["next"].clone()
}

#[tokio::test]
async fn a_page_of_hits_is_filled_past_the_hidden_ones() {
    let node = node_with(&CALLERS, small()).await;
    let shown = node
        .listed(12, |index| [4, 5, 9, 11].contains(&index))
        .await;
    for limit in [1, 2, 3] {
        let expected: Vec<Vec<String>> = shown.chunks(limit).map(<[String]>::to_vec).collect();
        let pages = pages(&node, limit, "not-secret").await;
        assert_eq!(pages, expected, "limit {limit}");
    }
}

#[tokio::test]
async fn must_not_make_a_page_token_of_a_hidden_hit() {
    let node = node_with(&CALLERS, small()).await;
    node.listed(6, |index| [1, 4].contains(&index)).await;
    let page = node.read(&format!("{SEARCH}?limit=1"), "not-secret").await;
    // The second component is the last one shown; hidden ones follow it.
    let token = token_behind(&node, 2).await;
    assert!(token.is_string());
    assert_eq!(page["next"], token);
}

#[tokio::test]
async fn a_search_reads_no_more_files_than_its_budget() {
    let node = node_with(&CALLERS, few_files()).await;
    let shown = node.listed(6, |_| true).await;
    let page = node.read(&format!("{SEARCH}?limit=5"), "not-secret").await;
    // One file of each component is read, so the page ends behind the third.
    assert_eq!(texts(&page["items"], "id"), shown[..3]);
    assert_eq!(page["next"], token_behind(&node, 3).await);
    assert_eq!(pages(&node, 5, "not-secret").await.concat(), shown);
}

#[tokio::test]
async fn a_component_of_a_whole_repository_does_not_use_up_the_file_budget() {
    let node = node_with(&CALLERS, few_files()).await;
    let mut expected = Vec::new();
    for index in 0..6 {
        let name = format!("w{index}");
        let path = format!("lib/{index}.bin");
        node.component("second", &name, &[&path]).await;
        expected.push(name);
    }
    for index in 0..3 {
        let name = format!("x{index}");
        let path = format!("lib/{index}.bin");
        node.component("first", &name, &[&path]).await;
        expected.push(name);
    }
    let page = node.read(SEARCH, "both").await;
    assert_eq!(names(&page), expected);
    assert_eq!(page["next"], Value::Null);
}

#[tokio::test]
async fn must_not_hand_out_a_position_when_too_many_hidden_hits_lie_ahead() {
    let node = node_with(&CALLERS, small()).await;
    // With `limit=1` one request reads two rows and then twice three.
    let shown = node.listed(14, |index| [0, 13].contains(&index)).await;
    let uri = format!("{SEARCH}?limit=1");
    let page = node.read(&uri, "not-secret").await;
    assert_eq!(texts(&page["items"], "id"), shown[..1]);
    assert_eq!(page["next"], token_behind(&node, 1).await);
    let next = page["next"].as_str().expect("the budget ran out");
    let uri = format!("{uri}&after={next}");
    let (status, body) = node.get(&uri, Some("not-secret")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_query");
}

/// A known limit, not a wish. The authorizer says that a caller sees a repository when it holds
/// any action there, so one who may read it and browse nothing of it still has every component
/// judged by its files. Nothing is shown, and where the budget ends the answer is the refusal,
/// while a caller without any grant gets an empty page.
#[tokio::test]
async fn a_repository_held_without_browse_uses_up_the_search_budget() {
    let node = node_with(&CALLERS, few_files()).await;
    node.listed(5, |_| true).await;
    let page = node.read(SEARCH, "nobody").await;
    assert!(names(&page).is_empty());
    let (status, body) = node.get(SEARCH, Some("reader")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_query");
}

#[tokio::test]
async fn a_repository_held_without_browse_shows_nothing_within_the_budget() {
    let node = node(&CALLERS).await;
    fill(&node).await;
    let page = node.read(SEARCH, "reader").await;
    assert!(names(&page).is_empty(), "{page}");
    assert_eq!(page["next"], Value::Null);
}
