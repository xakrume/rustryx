//! Which repositories the lists and the cards show to a caller, native and compatible, and
//! whose numbers. A repository is shown to whoever may browse something in it; its numbers
//! count every file, so a caller from whom a content selector hides some of them gets none.

mod node;

use http::StatusCode;
use serde_json::{Value, json};

use node::{Node, node, node_of_directories, node_without_numbers};

const NATIVE: &str = "/api/v1/repositories";
const COMPAT: &str = "/service/rest/v1/repositories";

fn names(items: &Value) -> Vec<String> {
    items
        .as_array()
        .expect("list")
        .iter()
        .map(|item| item["name"].as_str().expect("name").to_owned())
        .collect()
}

/// Expects both lists to name exactly these repositories.
async fn assert_listed(node: &Node, who: Option<&str>, expected: &[&str]) {
    let (status, page) = node.get(NATIVE, who).await;
    assert_eq!(status, StatusCode::OK, "{who:?}: {page}");
    assert_eq!(names(&page["items"]), expected, "{who:?}: native");
    let (status, list) = node.get(COMPAT, who).await;
    assert_eq!(status, StatusCode::OK, "{who:?}: {list}");
    assert_eq!(names(&list), expected, "{who:?}: compatible");
}

/// Expects both cards of the repository to answer with this status.
async fn assert_cards(node: &Node, who: Option<&str>, name: &str, expected: StatusCode) {
    for list in [NATIVE, COMPAT] {
        let uri = format!("{list}/{name}");
        let (status, body) = node.get(&uri, who).await;
        assert_eq!(status, expected, "{uri} for {who:?}: {body}");
        if expected == StatusCode::OK {
            assert_eq!(body["name"], name, "{uri} for {who:?}");
        }
    }
}

/// The repository in the list with `include=stats` and in the card.
async fn views(node: &Node, who: Option<&str>, name: &str) -> [Value; 2] {
    let (status, page) = node.get(&format!("{NATIVE}?include=stats"), who).await;
    assert_eq!(status, StatusCode::OK, "{who:?}: {page}");
    let listed = page["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["name"] == name)
        .expect("the repository is listed")
        .clone();
    let (status, card) = node.get(&format!("{NATIVE}/{name}"), who).await;
    assert_eq!(status, StatusCode::OK, "{who:?}: {card}");
    [listed, card]
}

/// The keys stay in the answer, as `null`: the contract requires both.
fn assert_without_numbers(view: &Value, context: &str) {
    for key in ["stats", "health"] {
        assert_eq!(view.get(key), Some(&Value::Null), "{context}: {key}");
    }
}

/// The numbers of `first`, and a health that was read.
fn assert_numbers_of_first(view: &Value, context: &str) {
    let bytes = "public/a.bin".len() + "secret/b.bin".len();
    let stats = &view["stats"];
    assert_eq!(stats["component_count"], 1, "{context}: {view}");
    assert_eq!(stats["asset_count"], 2, "{context}: {view}");
    assert_eq!(stats["size_bytes"], json!(bytes), "{context}: {view}");
    assert_eq!(view["health"]["component_count"], 1, "{context}: {view}");
    assert_eq!(view["health"]["scanned"], false, "{context}: {view}");
}

#[tokio::test]
async fn a_grant_on_one_directory_shows_the_repository_in_lists_and_cards() {
    let node = node().await;
    for who in ["public-only", "not-secret", "whole"] {
        assert_listed(&node, Some(who), &["first"]).await;
        assert_cards(&node, Some(who), "first", StatusCode::OK).await;
        assert_cards(&node, Some(who), "second", StatusCode::NOT_FOUND).await;
    }
    assert_listed(&node, Some("admin"), &["first", "second"]).await;
}

#[tokio::test]
async fn must_not_show_a_repository_to_a_caller_who_may_browse_nothing_in_it() {
    let node = node().await;
    // `reader` may download every file and `writer` upload any, which shows the repository to neither.
    for who in ["reader", "writer", "nobody"] {
        assert_listed(&node, Some(who), &[]).await;
        assert_cards(&node, Some(who), "first", StatusCode::NOT_FOUND).await;
    }
}

/// A known limit, not a wish. Whether a selector gives something of a repository is asked
/// without a path, so its expression is not evaluated: one that can match no file here still
/// shows the repository, with no numbers and no file. Before the lists asked the rule of
/// browse, the root was evaluated and such a repository stayed out of them.
#[tokio::test]
async fn a_selector_that_matches_no_file_of_the_repository_still_shows_it() {
    let node = node().await;
    assert_listed(&node, Some("other-format"), &["first"]).await;
    assert_cards(&node, Some("other-format"), "first", StatusCode::OK).await;
    for view in views(&node, Some("other-format"), "first").await {
        assert_without_numbers(&view, "other-format");
    }
}

#[tokio::test]
async fn must_not_show_an_anonymous_caller_a_repository_closed_to_anonymous_callers() {
    let node = node().await;
    assert_listed(&node, None, &["second"]).await;
    assert_cards(&node, None, "first", StatusCode::NOT_FOUND).await;
    assert_cards(&node, None, "second", StatusCode::OK).await;
}

#[tokio::test]
async fn must_not_give_the_numbers_of_a_repository_to_a_caller_who_sees_a_part_of_it() {
    let node = node().await;
    for who in ["public-only", "not-secret"] {
        for view in views(&node, Some(who), "first").await {
            assert_without_numbers(&view, who);
        }
    }
}

/// The built-in anonymous role holds every repository as a whole. That may not be handed to a
/// robot, but it hides no file, so the numbers tell an anonymous caller nothing new.
#[tokio::test]
async fn an_anonymous_caller_gets_the_numbers_of_an_open_repository_it_may_browse_whole() {
    let node = node().await;
    for view in views(&node, None, "second").await {
        assert_eq!(view["stats"]["component_count"], 0, "{view}");
        assert_eq!(view["stats"]["asset_count"], 0, "{view}");
        assert_eq!(view["health"]["scanned"], false, "{view}");
    }
}

#[tokio::test]
async fn a_caller_who_holds_the_whole_repository_gets_its_numbers() {
    let node = node().await;
    for who in ["whole", "admin"] {
        for view in views(&node, Some(who), "first").await {
            assert_numbers_of_first(&view, who);
        }
    }
}

/// A role in the project opens every file of its repositories, so nothing is hidden from a
/// member and the numbers are given. A selector the member also holds takes nothing away.
#[tokio::test]
async fn a_role_in_the_project_gives_the_numbers_of_its_repository() {
    let node = node().await;
    node.private_project_with_first(&["nobody", "public-only"])
        .await;
    for who in ["nobody", "public-only"] {
        assert_listed(&node, Some(who), &["first"]).await;
        for view in views(&node, Some(who), "first").await {
            assert_numbers_of_first(&view, who);
        }
    }
    // The selector alone, outside the project, still hides a part.
    for view in views(&node, Some("not-secret"), "first").await {
        assert_without_numbers(&view, "not-secret");
    }
}

/// `scoped` is the member `nobody` behind a token restricted to another repository.
#[tokio::test]
async fn must_not_show_a_repository_of_the_project_beyond_the_token_scopes() {
    let node = node().await;
    node.private_project_with_first(&["nobody"]).await;
    assert_listed(&node, Some("nobody"), &["first"]).await;
    assert_listed(&node, Some("scoped"), &[]).await;
    assert_cards(&node, Some("scoped"), "first", StatusCode::NOT_FOUND).await;
    // No member, and the project is private.
    assert_listed(&node, Some("reader"), &[]).await;
}

#[tokio::test]
async fn must_not_read_numbers_that_will_not_be_shown() {
    let node = node_without_numbers().await;
    for view in views(&node, Some("public-only"), "first").await {
        assert_without_numbers(&view, "public-only");
    }
    // A caller who gets the numbers does notice that they cannot be read.
    for asked in ["?include=stats", "/first"] {
        let uri = format!("{NATIVE}{asked}");
        let (status, body) = node.get(&uri, Some("whole")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}: {body}");
    }
}

#[tokio::test]
async fn a_grant_on_one_directory_allows_to_browse_in_the_view_and_nothing_else() {
    let node = node().await;
    let expected = json!({
        "browse": true,
        "read": false,
        "write": false,
        "delete": false,
        "admin": false,
    });
    // The other actions are still decided by the root, which the selector does not match.
    for view in views(&node, Some("public-only"), "first").await {
        assert_eq!(view["permissions"], expected);
    }
    for view in views(&node, Some("not-secret"), "first").await {
        assert_eq!(view["permissions"]["browse"], true);
        assert_eq!(view["permissions"]["read"], true);
    }
}

#[tokio::test]
async fn a_public_project_shows_its_repository_and_its_numbers_to_everybody() {
    let node = node().await;
    let project = node.project_with_first().await;
    let uri = format!("/api/v1/projects/{project}/repositories");
    for who in [Some("nobody"), Some("reader"), None] {
        let (status, page) = node.get(&uri, who).await;
        assert_eq!(status, StatusCode::OK, "{who:?}: {page}");
        assert_eq!(names(&page["items"]), ["first"], "{who:?}");
        for view in views(&node, who, "first").await {
            assert_numbers_of_first(&view, &format!("{who:?}"));
            assert_eq!(view["permissions"]["browse"], true, "{who:?}");
        }
    }
}

/// The authorizer of a node lets whoever sees a project browse the root of its repositories, so
/// only another one tells whether this list asks about a part as the others do.
#[tokio::test]
async fn the_list_of_a_project_shows_a_repository_of_which_only_a_directory_may_be_browsed() {
    let node = node_of_directories().await;
    let project = node.project_with_first().await;
    let uri = format!("/api/v1/projects/{project}/repositories");
    let (status, page) = node.get(&uri, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(names(&page["items"]), ["first"]);
    let view = &page["items"][0];
    assert_eq!(view["permissions"]["browse"], true);
    assert_eq!(view["permissions"]["read"], false);
    assert_without_numbers(view, "directory");
}
