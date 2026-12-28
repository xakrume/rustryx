//! The component routes: a component shows through its files, and so do its counts.

use http::StatusCode;
use rustryx_core::ids::ComponentId;
use serde_json::Value;

use super::super::Limits;
use super::super::visible_components::count;
use super::CALLERS;
use super::node::{Node, node, node_with, texts};
use crate::wiring::assets::ScanBudget;

const LIST: &str = "/api/v1/components?repository=first";

struct Content {
    hidden: ComponentId,
    mixed: ComponentId,
    open: ComponentId,
    empty: ComponentId,
}

async fn with_content() -> (Node, Content) {
    let node = node(&CALLERS).await;
    let content = Content {
        hidden: node.component("hidden", &["secret/h1.bin"]).await,
        mixed: node
            .component("mixed", &["public/m1.bin", "lib/m2.bin", "secret/m3.bin"])
            .await,
        open: node.component("open", &["lib/o1.bin"]).await,
        empty: node.component("empty", &[]).await,
    };
    (node, content)
}

fn card(id: ComponentId) -> String {
    format!("/api/v1/components/{id}")
}

/// The names of a page in a fixed order: components made in one millisecond have no order a
/// test should rely on.
fn names(page: &Value) -> Vec<String> {
    let mut names = texts(&page["items"], "name");
    names.sort();
    names
}

fn without_request_id(mut body: Value) -> Value {
    if let Some(error) = body["error"].as_object_mut() {
        error.remove("request_id");
    }
    body
}

#[tokio::test]
async fn must_not_open_a_component_none_of_whose_files_may_be_browsed() {
    let (node, content) = with_content().await;
    let missing = node.get(&card(ComponentId::generate()), "not-secret").await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    let missing = without_request_id(missing.1);
    for (who, id) in [
        ("not-secret", content.hidden),
        ("not-secret", content.empty),
        ("public-only", content.hidden),
        ("public-only", content.open),
        ("nobody", content.open),
    ] {
        let (status, body) = node.get(&card(id), who).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{who}: {body}");
        assert_eq!(without_request_id(body), missing, "{who}");
    }
}

#[tokio::test]
async fn must_not_list_or_count_on_a_card_a_file_the_selector_leaves_out() {
    let (node, content) = with_content().await;
    let expected: [(&str, &[&str]); 2] = [
        ("not-secret", &["lib/m2.bin", "public/m1.bin"]),
        ("public-only", &["public/m1.bin"]),
    ];
    for (who, files) in expected {
        let body = node.read(&card(content.mixed), who).await;
        assert_eq!(texts(&body["assets"], "path"), files, "{who}");
        assert_eq!(body["asset_count"], files.len(), "{who}");
        // The content of a file is its path.
        let size: usize = files.iter().map(|path| path.len()).sum();
        assert_eq!(body["size_bytes"], size, "{who}");
        assert_eq!(body["assets_truncated"], false, "{who}");
    }
}

#[tokio::test]
async fn must_not_tell_through_the_truncation_mark_that_hidden_files_exist() {
    let node = node(&CALLERS).await;
    let id = node.component("large", &["public/a.bin"]).await;
    for index in 0..200 {
        let path = format!("secret/{index:03}.bin");
        node.publish("first", &path, Some(id)).await;
    }
    let body = node.read(&card(id), "not-secret").await;
    assert_eq!(body["assets_truncated"], false);
    assert_eq!(body["asset_count"], 1);
    let body = node.read(&card(id), "admin").await;
    assert_eq!(body["assets_truncated"], true);
    assert_eq!(body["asset_count"], 201);
}

#[tokio::test]
async fn must_not_list_a_component_none_of_whose_files_may_be_browsed() {
    let (node, _) = with_content().await;
    let page = node.read(LIST, "not-secret").await;
    assert_eq!(names(&page), ["mixed", "open"]);
    assert_eq!(page["next"], Value::Null);
    let page = node.read(LIST, "public-only").await;
    assert_eq!(names(&page), ["mixed"]);
    let mixed = &page["items"][0];
    assert_eq!(mixed["asset_count"], 1);
    assert_eq!(mixed["size_bytes"], "public/m1.bin".len());
    let (status, _) = node.get(LIST, "nobody").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_whole_repository_lists_every_component_without_a_question_about_a_file() {
    let (node, content) = with_content().await;
    for who in ["admin", "whole"] {
        let page = node.read(LIST, who).await;
        assert_eq!(names(&page), ["empty", "hidden", "mixed", "open"], "{who}");
        let body = node.read(&card(content.mixed), who).await;
        assert_eq!(body["asset_count"], 3, "{who}");
        let body = node.read(&card(content.empty), who).await;
        assert_eq!(body["asset_count"], 0, "{who}");
    }
    assert_eq!(node.files_asked(), 0);
}

#[tokio::test]
async fn a_blob_two_files_share_is_counted_once() {
    let node = node(&CALLERS).await;
    let file = node.publish("first", "public/a.bin", None).await;
    let counted = count(&[file.clone(), file]);
    assert_eq!(counted.assets, 2);
    assert_eq!(counted.size_bytes, "public/a.bin".len() as u64);
}

/// A page and the two reads behind it, of three components each.
fn small() -> Limits {
    Limits {
        components: ScanBudget {
            reads: 3,
            scan_rows: 3,
        },
        ..Limits::default()
    }
}

/// `count` components in the order of the listing; those at `visible` have a file outside
/// `secret/`. Returns the ids of the visible ones in that order.
async fn listed(node: &Node, count: usize, visible: &[usize]) -> Vec<String> {
    let mut ids = Vec::new();
    for index in 0..count {
        ids.push(node.component(&format!("c{index:02}"), &[]).await);
    }
    // The listing is ordered by id.
    ids.sort_by_key(ToString::to_string);
    for (index, id) in ids.iter().enumerate() {
        let folder = if visible.contains(&index) {
            "lib"
        } else {
            "secret"
        };
        let path = format!("{folder}/{index:02}.bin");
        node.publish("first", &path, Some(*id)).await;
    }
    visible
        .iter()
        .map(|index| ids[*index].to_string())
        .collect()
}

/// The ids of each page, following `next` to the end.
async fn pages(node: &Node, limit: u32, who: &str) -> Vec<Vec<String>> {
    let mut pages = Vec::new();
    let mut after = String::new();
    loop {
        let page = node
            .read(&format!("{LIST}&limit={limit}{after}"), who)
            .await;
        pages.push(texts(&page["items"], "id"));
        let Some(next) = page["next"].as_str() else {
            return pages;
        };
        assert!(pages.len() < 20, "the listing ends");
        after = format!("&after={next}");
    }
}

#[tokio::test]
async fn a_page_of_components_is_filled_past_the_hidden_ones() {
    let node = node_with(&CALLERS, small()).await;
    let shown = listed(&node, 12, &[4, 5, 9, 11]).await;
    for limit in [1_u32, 2, 3] {
        let pages = pages(&node, limit, "not-secret").await;
        let size = usize::try_from(limit).expect("small");
        let expected: Vec<Vec<String>> = shown.chunks(size).map(<[String]>::to_vec).collect();
        assert_eq!(pages, expected, "limit {limit}");
    }
}

/// [`small`] with three files to read for one page.
fn few_files() -> Limits {
    Limits {
        component_files: 3,
        ..small()
    }
}

#[tokio::test]
async fn a_page_of_components_reads_no_more_files_than_its_budget() {
    let node = node_with(&CALLERS, few_files()).await;
    let shown = listed(&node, 6, &[0, 1, 2, 3, 4, 5]).await;
    let page = node.read(&format!("{LIST}&limit=5"), "not-secret").await;
    // One file of each component is read, so the page ends behind the third.
    assert_eq!(texts(&page["items"], "id"), shown[..3]);
    assert_eq!(node.files_asked(), 3);
    assert_eq!(page["next"], token_behind(&node, 3).await);
    let followed = pages(&node, 5, "not-secret").await.concat();
    assert_eq!(followed, shown);
}

/// The token the store gives an administrator for a page that ends with row `rows`.
async fn token_behind(node: &Node, rows: usize) -> Value {
    let page = node.read(&format!("{LIST}&limit={rows}"), "admin").await;
    page["next"].clone()
}

#[tokio::test]
async fn must_not_make_a_page_token_of_a_hidden_component() {
    let node = node_with(&CALLERS, small()).await;
    listed(&node, 6, &[1, 4]).await;
    let page = node.read(&format!("{LIST}&limit=1"), "not-secret").await;
    // The second component is the last one shown; hidden ones follow it.
    let token = token_behind(&node, 2).await;
    assert!(token.is_string());
    assert_eq!(page["next"], token);
}

#[tokio::test]
async fn must_not_offer_a_next_page_when_only_hidden_components_follow() {
    let node = node_with(&CALLERS, small()).await;
    let shown = listed(&node, 5, &[0]).await;
    let page = node.read(&format!("{LIST}&limit=1"), "not-secret").await;
    assert_eq!(texts(&page["items"], "id"), shown);
    assert_eq!(page["next"], Value::Null);
}

#[tokio::test]
async fn must_not_hand_out_a_position_when_too_many_hidden_components_lie_ahead() {
    let node = node_with(&CALLERS, small()).await;
    // With `limit=1` one request reads two rows and then twice three.
    let shown = listed(&node, 14, &[0, 13]).await;
    let uri = format!("{LIST}&limit=1");
    let page = node.read(&uri, "not-secret").await;
    assert_eq!(texts(&page["items"], "id"), shown[..1]);
    assert_eq!(page["next"], token_behind(&node, 1).await);
    let next = page["next"].as_str().expect("the budget ran out");
    let (status, body) = node.get(&format!("{uri}&after={next}"), "not-secret").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_query");
}
