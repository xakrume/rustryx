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

#[tokio::test]
async fn a_listing_ends_when_far_more_files_are_left_out_than_one_request_reads() {
    let node = with_files(true).await;
    for index in 0..30 {
        let path = format!("lib/more-{index:02}.jar");
        node.publish("hidden-raw", &path, None).await;
    }
    let uri = "/api/v1/assets?repository=hidden-raw&limit=1";
    let listed = pages(&node, uri, Some("docs-only")).await;
    assert_eq!(listed.concat(), [DOCS]);
    assert!(listed.iter().all(|page| page.len() <= 1));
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
