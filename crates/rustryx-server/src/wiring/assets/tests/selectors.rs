//! A content selector grants a part of a repository: every file is judged by its own path, in a
//! listing, in a search and by id.

use http::StatusCode;

use super::{pages, with_files};

const DOCS: &str = "hidden-raw/docs/readme_1.txt";
const LIBS: [&str; 2] = ["hidden-raw/lib/a.jar", "hidden-raw/lib/b.jar"];

#[tokio::test]
async fn a_selector_decides_each_file_of_a_listing_and_of_a_search() {
    let node = with_files(true).await;
    for uri in [
        "/api/v1/assets?repository=hidden-raw",
        "/api/v1/search/assets?repository=hidden-raw",
        "/api/v1/search/assets?format=raw",
    ] {
        // The last search also covers `open-raw`, which every account browses as a whole.
        let seen = |who: &'static str| {
            let node = &node;
            async move {
                let mut files = pages(node, uri, Some(who)).await.concat();
                files.retain(|file| file.starts_with("hidden-raw/"));
                files
            }
        };
        assert_eq!(seen("docs-only").await, [DOCS], "{uri}");
        assert_eq!(seen("no-docs").await, LIBS, "{uri}");
    }
    let jars = node
        .get("/api/v1/search/assets?q=jar", Some("docs-only"))
        .await;
    assert!(jars.files().is_empty(), "{:?}", jars.files());
}

#[tokio::test]
async fn a_page_is_filled_past_the_files_the_selector_leaves_out() {
    let node = with_files(true).await;
    let uri = "/api/v1/assets?repository=hidden-raw&limit=1";
    // The first file by path is one `no-docs` may not see: the page still holds a file.
    assert_eq!(
        pages(&node, uri, Some("no-docs")).await,
        [vec![LIBS[0].to_owned()], vec![LIBS[1].to_owned()]]
    );
}

/// The store token of the in-memory store is the hex of the row it stands for, so the hex of a
/// path shows whether a token names a file below it.
fn names(token: &str, path: &str) -> bool {
    let hex = path
        .bytes()
        .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"));
    token.contains(&hex)
}

#[tokio::test]
async fn must_not_name_a_file_outside_the_grant_in_a_page_token() {
    let node = with_files(true).await;
    node.publish("hidden-raw", "aaa.txt", None).await;
    for index in 0..8 {
        let path = format!("docs/{index:02}.txt");
        node.publish("hidden-raw", &path, None).await;
    }
    // `no-docs` sees `aaa.txt`, then nine files it may not browse, then the two below `lib/`.
    let mut seen = Vec::new();
    let mut after = String::new();
    loop {
        let uri = format!("/api/v1/assets?repository=hidden-raw&limit=2{after}");
        let reply = node.get(&uri, Some("no-docs")).await;
        seen.extend(reply.files());
        let Some(next) = reply.body["next"].as_str() else {
            break;
        };
        assert!(!names(next, "docs/"), "{next}");
        assert!(seen.len() < 4, "the listing ends");
        after = format!("&after={next}");
    }
    let expected = ["hidden-raw/aaa.txt", LIBS[0], LIBS[1]];
    assert_eq!(seen, expected);
}

#[tokio::test]
async fn a_listing_says_so_when_too_many_files_outside_the_grant_lie_ahead() {
    let node = with_files(true).await;
    for index in 0..30 {
        let path = format!("lib/more-{index:02}.jar");
        node.publish("hidden-raw", &path, None).await;
    }
    let uri = "/api/v1/assets?repository=hidden-raw&limit=1";
    let first = node.get(uri, Some("docs-only")).await;
    assert_eq!(first.files(), [DOCS]);
    let next = first.body["next"].as_str().expect("more rows follow");
    assert!(!names(next, "lib/"), "{next}");
    // Nothing the caller may browse follows within what one request reads: the answer says so
    // and hands out no position among those files.
    let stuck = node
        .get(&format!("{uri}&after={next}"), Some("docs-only"))
        .await;
    assert_eq!(stuck.status, StatusCode::BAD_REQUEST);
    assert_eq!(stuck.code(), "invalid_query");
}

#[tokio::test]
async fn must_not_offer_a_next_page_when_only_files_outside_the_grant_follow() {
    let node = with_files(true).await;
    for uri in [
        "/api/v1/assets?repository=hidden-raw&limit=1",
        "/api/v1/search/assets?repository=hidden-raw&limit=1",
    ] {
        // Two files below `lib/` follow the one `docs-only` may browse.
        let page = node.get(uri, Some("docs-only")).await;
        assert_eq!(page.files(), [DOCS], "{uri}");
        assert!(page.body["next"].is_null(), "{uri}: {}", page.body);
    }
}

#[tokio::test]
async fn must_not_tell_an_anonymous_caller_that_a_closed_repository_holds_files() {
    let node = with_files(true).await;
    for index in 0..10 {
        let path = format!("lib/more-{index:02}.jar");
        node.publish("hidden-raw", &path, None).await;
    }
    for uri in [
        "/api/v1/assets?repository=hidden-raw&limit=1",
        "/api/v1/search/assets?repository=hidden-raw&limit=1",
    ] {
        let reply = node.get(uri, None).await;
        assert!(reply.files().is_empty(), "{uri}");
        assert!(reply.body["next"].is_null(), "{uri}: {}", reply.body);
    }
}

#[tokio::test]
async fn a_file_the_selector_leaves_out_answers_by_id_like_a_missing_one() {
    let node = with_files(true).await;
    let doc = node.publish("hidden-raw", "docs/guide.txt", None).await;
    let lib = node.publish("hidden-raw", "lib/c.jar", None).await;
    for (who, shown, hidden) in [("docs-only", doc.id, lib.id), ("no-docs", lib.id, doc.id)] {
        let reply = node
            .get(&format!("/api/v1/assets/{shown}"), Some(who))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{who}");
        let reply = node
            .get(&format!("/api/v1/assets/{hidden}"), Some(who))
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{who}");
        assert_eq!(reply.code(), "asset_not_found", "{who}");
    }
}
