//! API-05 over HTTP: one file by id, the listing and the search, and who sees what.

mod blob_store;
mod component_delete;
mod delete;
mod delete_rights;
mod node;
mod npm_component_delete;
mod selectors;

use http::StatusCode;
use rustryx_core::ids::{AssetId, ComponentId};
use rustryx_core::model::DownloadTick;
use rustryx_core::ports::{AssetRepo, BlobKey, BlobStore};
use serde_json::{Value, json};
use time::OffsetDateTime;

use node::{Node, node};

/// The same file in the three repositories, so a leak shows as an extra row.
async fn with_files(anonymous: bool) -> Node {
    let node = node(anonymous).await;
    for repository in ["open-raw", "hidden-raw", "team-raw"] {
        let lib = node.component(repository, "guava").await;
        node.publish(repository, "docs/readme_1.txt", None).await;
        node.publish(repository, "lib/a.jar", Some(lib)).await;
        node.publish(repository, "lib/b.jar", Some(lib)).await;
    }
    node
}

/// Follows `next` to the end and returns the files of each page.
async fn pages(node: &Node, uri: &str, who: Option<&str>) -> Vec<Vec<String>> {
    let mut pages = Vec::new();
    let mut after = String::new();
    loop {
        let reply = node.get(&format!("{uri}{after}"), who).await;
        pages.push(reply.files());
        let Some(next) = reply.body["next"].as_str() else {
            return pages;
        };
        assert!(pages.len() < 20, "the listing ends");
        after = format!("&after={next}");
    }
}

#[tokio::test]
async fn an_asset_opens_by_id_with_every_field_of_the_contract() {
    let node = node(true).await;
    let component = node.component("open-raw", "guava").await;
    let asset = node.publish("open-raw", "lib/a.jar", Some(component)).await;
    let at = OffsetDateTime::now_utc();
    let tick = DownloadTick {
        asset_id: asset.id,
        at,
        count: 3,
    };
    AssetRepo::record_downloads(&node.store, &[tick])
        .await
        .expect("downloads");
    let reply = node
        .get(&format!("/api/v1/assets/{}", asset.id), Some("admin"))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert!(reply.etag.is_some());
    let mut body = reply.body;
    for field in ["created_at", "updated_at", "last_downloaded_at"] {
        let value = body.as_object_mut().expect("object").remove(field);
        assert!(value.is_some_and(|value| value.is_string()), "{field}");
    }
    assert_eq!(
        body,
        json!({
            "id": asset.id,
            "repository_id": asset.repository_id,
            "component_id": component,
            "path": "lib/a.jar",
            "blob_id": asset.blob_id,
            "content_type": "application/octet-stream",
            "size_bytes": 9,
            "checksums": asset.checksums,
            "repository": "open-raw",
            "download_url": "http://localhost/repository/open-raw/lib/a.jar",
            "attributes": {},
            "download_count_30d": 3,
            "uploader": {
                "id": node.guest,
                "username": "guest",
                "display_name": body["uploader"]["display_name"],
                "source": "local",
            },
            "blob": {
                "id": asset.blob_id,
                "blob_store": "default",
                "key": "open-raw-lib/a.jar",
            },
            "blob_state": "unknown",
        })
    );
}

#[tokio::test]
async fn only_an_administrator_reads_the_blob_key_and_no_anonymous_caller_the_uploader() {
    let node = with_files(true).await;
    let team = node.publish("team-raw", "x.bin", None).await;
    let seen = node
        .get(&format!("/api/v1/assets/{}", team.id), Some("guest"))
        .await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.body);
    assert_eq!(seen.body["blob"]["key"], Value::Null);
    assert_eq!(seen.body["uploader"]["username"], "guest");

    let open = node.publish("open-raw", "x.bin", None).await;
    let seen = node.get(&format!("/api/v1/assets/{}", open.id), None).await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.body);
    assert_eq!(seen.body["blob"]["key"], Value::Null);
    assert_eq!(seen.body["uploader"], Value::Null);
}

#[tokio::test]
async fn the_blob_is_checked_only_on_request() {
    let node = node(true).await;
    let asset = node.publish("open-raw", "a.bin", None).await;
    let plain = format!("/api/v1/assets/{}", asset.id);
    let checked = format!("{plain}?check_blob=true");
    let state = async |uri: &str| node.get(uri, Some("admin")).await.body["blob_state"].clone();
    assert_eq!(state(&plain).await, "unknown");
    assert_eq!(state(&checked).await, "ok");

    node.objects.set_unavailable(true);
    assert_eq!(
        state(&checked).await,
        "unknown",
        "a store that does not answer says nothing about the object"
    );
    node.objects.set_unavailable(false);
    node.objects
        .delete(&BlobKey::new("open-raw-a.bin"))
        .await
        .expect("delete");
    assert_eq!(state(&checked).await, "missing");
    assert_eq!(state(&plain).await, "unknown");
}

#[tokio::test]
async fn a_hidden_asset_answers_exactly_like_a_missing_one() {
    let node = with_files(true).await;
    let hidden = node.publish("hidden-raw", "x.bin", None).await;
    let team = node.publish("team-raw", "x.bin", None).await;
    let without_id = |mut body: Value| {
        body["error"]
            .as_object_mut()
            .expect("error")
            .remove("request_id");
        body
    };
    for who in [None, Some("nobody"), Some("guest")] {
        let missing = node
            .get(&format!("/api/v1/assets/{}", AssetId::generate()), who)
            .await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND);
        assert_eq!(missing.code(), "asset_not_found");
        let missing = without_id(missing.body);
        for (id, visible) in [(hidden.id, false), (team.id, who == Some("guest"))] {
            let reply = node.get(&format!("/api/v1/assets/{id}"), who).await;
            if visible {
                assert_eq!(reply.status, StatusCode::OK, "{who:?}");
                continue;
            }
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{who:?}");
            assert_eq!(without_id(reply.body), missing, "{who:?}");
        }
    }
    let malformed = node.get("/api/v1/assets/not-an-id", None).await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    assert_eq!(malformed.code(), "invalid_path");
}

#[tokio::test]
async fn a_repository_is_listed_by_path_across_pages() {
    let node = with_files(true).await;
    let uri = "/api/v1/assets?repository=open-raw&limit=2";
    assert_eq!(
        pages(&node, uri, None).await,
        [
            vec!["open-raw/docs/readme_1.txt", "open-raw/lib/a.jar"],
            vec!["open-raw/lib/b.jar"],
        ]
    );
    let prefixed = node
        .get("/api/v1/assets?repository=open-raw&prefix=lib/", None)
        .await;
    assert_eq!(
        prefixed.files(),
        ["open-raw/lib/a.jar", "open-raw/lib/b.jar"]
    );
}

#[tokio::test]
async fn a_component_is_listed_across_pages_and_only_where_it_is_visible() {
    let node = with_files(true).await;
    let open = node.component("open-raw", "guava").await;
    let uri = format!("/api/v1/assets?component_id={open}&limit=1");
    assert_eq!(
        pages(&node, &uri, None).await,
        [vec!["open-raw/lib/a.jar"], vec!["open-raw/lib/b.jar"]]
    );
    let hidden = node.component("hidden-raw", "guava").await;
    for id in [hidden, ComponentId::generate()] {
        let uri = format!("/api/v1/assets?component_id={id}");
        let reply = node.get(&uri, Some("guest")).await;
        assert!(reply.files().is_empty());
    }
}

#[tokio::test]
async fn a_group_lists_the_members_the_caller_may_browse() {
    let node = with_files(true).await;
    let uri = "/api/v1/assets?repository=all-raw&prefix=lib/a";
    let files = async |who| node.get(uri, who).await.files();
    assert_eq!(files(None).await, ["open-raw/lib/a.jar"]);
    let mut all = files(Some("admin")).await;
    all.sort();
    assert_eq!(
        all,
        [
            "hidden-raw/lib/a.jar",
            "open-raw/lib/a.jar",
            "team-raw/lib/a.jar"
        ]
    );
}

#[tokio::test]
async fn a_checksum_finds_the_file_in_every_visible_repository_and_no_other() {
    let node = with_files(true).await;
    let open = node.repository("open-raw").await;
    let sums = AssetRepo::get_by_path(&node.store, open.id, "lib/a.jar")
        .await
        .expect("read")
        .expect("asset")
        .checksums;
    for sum in [
        format!("sha256={}", sums.sha256),
        format!("sha1={}", sums.sha1),
        format!("md5={}", sums.md5),
    ] {
        for endpoint in ["assets", "search/assets"] {
            let uri = format!("/api/v1/{endpoint}?{sum}");
            assert_eq!(
                node.get(&uri, None).await.files(),
                ["open-raw/lib/a.jar"],
                "{uri}"
            );
            assert_eq!(node.get(&uri, Some("admin")).await.files().len(), 3);
        }
    }
}

#[tokio::test]
async fn a_search_answers_every_caller() {
    let node = with_files(true).await;
    for who in [None, Some("nobody"), Some("guest"), Some("admin")] {
        let reply = node.get("/api/v1/search/assets?q=jar", who).await;
        assert_eq!(reply.status, StatusCode::OK, "{who:?}: {}", reply.body);
    }
}

#[tokio::test]
async fn a_search_finds_by_name_and_by_path() {
    let node = with_files(true).await;
    let jars = ["open-raw/lib/a.jar", "open-raw/lib/b.jar"];
    let readme = ["open-raw/docs/readme_1.txt"];
    for (criteria, expected) in [
        ("q=GUAVA", &jars[..]),
        ("q=guava+a.jar", &jars[..1]),
        ("q=gua*", &jars[..]),
        ("q=ava*", &[][..]),
        ("q=%22guava+1.0%22", &jars[..]),
        ("q=README", &readme[..]),
        ("q=e_1", &readme[..]),
        ("q=a%25j", &[][..]),
        ("name=guava", &jars[..]),
        ("name=gua*", &jars[..]),
        ("name=gua", &[][..]),
        ("group=org.example&version=1.0", &jars[..]),
        ("path=lib/a.jar", &jars[..1]),
        ("path=lib/*", &jars[..]),
        ("path=lib/", &[][..]),
        ("path=docs/readme%25*", &[][..]),
        ("format=raw&path=docs*", &readme[..]),
        ("format=npm&q=jar", &[][..]),
    ] {
        let uri = format!("/api/v1/search/assets?repository=open-raw&{criteria}");
        assert_eq!(node.get(&uri, None).await.files(), expected, "{criteria}");
    }
}

#[tokio::test]
async fn a_search_never_shows_a_repository_the_caller_may_not_browse() {
    let node = with_files(true).await;
    let uri = "/api/v1/search/assets?path=lib/a.jar";
    let mut seen = Vec::new();
    for who in [None, Some("guest"), Some("nobody"), Some("admin")] {
        let mut files = node.get(uri, who).await.files();
        files.sort();
        seen.push(files.join(" "));
        let named = format!("{uri}&repository=hidden-raw");
        let found = node.get(&named, who).await.files().len();
        assert_eq!(found, usize::from(who == Some("admin")), "{who:?}");
    }
    assert_eq!(seen[0], "open-raw/lib/a.jar");
    assert!(seen[1].contains("team-raw") && !seen[1].contains("hidden-raw"));
    assert!(!seen[2].contains("team-raw") && !seen[2].contains("hidden-raw"));
    assert_eq!(
        seen[3],
        "hidden-raw/lib/a.jar open-raw/lib/a.jar team-raw/lib/a.jar"
    );
}

#[tokio::test]
async fn the_same_path_in_two_repositories_is_not_lost_between_pages() {
    let node = with_files(true).await;
    for (sort, first) in [
        ("path", "a.jar"),
        ("-path", "b.jar"),
        ("relevance", "a.jar"),
    ] {
        let uri = format!("/api/v1/search/assets?path=lib/*&limit=1&sort={sort}");
        let pages = pages(&node, &uri, Some("admin")).await;
        let mut files = pages.concat();
        assert!(files[0].ends_with(first), "{sort}: {files:?}");
        assert_eq!(files.len(), 6, "{sort}");
        files.sort();
        files.dedup();
        assert_eq!(files.len(), 6, "{sort}: every file once");
    }
}

#[tokio::test]
async fn an_empty_result_is_a_page_and_not_an_error() {
    let node = with_files(true).await;
    let reply = node
        .get("/api/v1/search/assets?q=nothing-like-this", None)
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.body,
        json!({ "items": [], "next": null, "truncated": false })
    );
    let reply = node.get("/api/v1/assets?repository=no-such", None).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body, json!({ "items": [], "next": null }));
}

#[tokio::test]
async fn a_search_ends_at_a_thousand_hits_and_says_so() {
    let node = node(true).await;
    for index in 0..1001 {
        node.publish("open-raw", &format!("many/{index:04}"), None)
            .await;
    }
    let mut after = String::new();
    let mut total = 0;
    let last = loop {
        let uri = format!("/api/v1/search/assets?path=many/*&limit=150{after}");
        let reply = node.get(&uri, None).await;
        total += reply.files().len();
        let Some(next) = reply.body["next"].as_str() else {
            break reply;
        };
        assert_eq!(reply.body["truncated"], false);
        after = format!("&after={next}");
    };
    assert_eq!((total, &last.body["truncated"]), (1000, &json!(true)));
}

/// The asset routes follow the repository list: with anonymous access off it answers an
/// anonymous caller with an empty page.
#[tokio::test]
async fn an_anonymous_caller_sees_nothing_while_anonymous_access_is_off() {
    let node = with_files(false).await;
    let repositories = node.get("/api/v1/repositories", None).await;
    let asset = node.publish("open-raw", "x.bin", None).await;
    for uri in [
        "/api/v1/assets?repository=open-raw",
        "/api/v1/search/assets?q=jar",
    ] {
        let reply = node.get(uri, None).await;
        assert_eq!(reply.status, repositories.status, "{uri}");
        assert_eq!(
            reply.body["items"], repositories.body["items"],
            "{uri}: {}",
            reply.body
        );
        assert_eq!(reply.body["items"], json!([]), "{uri}");
    }
    let reply = node
        .get(&format!("/api/v1/assets/{}", asset.id), None)
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.code(), "asset_not_found");
}

#[tokio::test]
async fn a_malformed_request_is_refused_with_its_own_code() {
    let node = with_files(true).await;
    let list = "/api/v1/assets?repository=open-raw";
    let search = "/api/v1/search/assets?q=jar";
    for (uri, code) in [
        (format!("{list}&limit=0"), "invalid_query"),
        (format!("{list}&limit=-1"), "invalid_query"),
        (format!("{list}&limit=many"), "invalid_query"),
        (format!("{list}&colour=red"), "invalid_query"),
        (format!("{list}&sha1=ABC"), "invalid_query"),
        (format!("{list}&component_id=7"), "invalid_query"),
        (format!("{list}&prefix=%00"), "invalid_query"),
        (format!("{list}&after=garbage"), "invalid_page_token"),
        (format!("{list}&after=a.0.garbage"), "invalid_page_token"),
        ("/api/v1/assets".to_owned(), "invalid_query"),
        ("/api/v1/assets?prefix=lib".to_owned(), "invalid_query"),
        ("/api/v1/assets?repository=..".to_owned(), "invalid_query"),
        (format!("{search}&limit=0"), "invalid_query"),
        (format!("{search}&label=x"), "invalid_query"),
        (format!("{search}&after=garbage"), "invalid_page_token"),
        (format!("{search}&after=r.0.garbage"), "invalid_page_token"),
        (format!("{search}&sort=size"), "unsupported_sort"),
        ("/api/v1/search/assets".to_owned(), "invalid_query"),
        ("/api/v1/search/assets?limit=5".to_owned(), "invalid_query"),
        ("/api/v1/search/assets?q=".to_owned(), "invalid_query"),
        ("/api/v1/search/assets?q=ja*".to_owned(), "query_too_short"),
        (
            "/api/v1/search/assets?path=l*".to_owned(),
            "query_too_short",
        ),
    ] {
        let reply = node.get(&uri, None).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(reply.code(), code, "{uri}");
        if code == "query_too_short" {
            assert_eq!(reply.body["error"]["details"]["min_prefix"], 3);
        }
    }
    let clamped = node.get(&format!("{search}&limit=100000"), None).await;
    assert_eq!(clamped.status, StatusCode::OK);
}

#[tokio::test]
async fn a_page_token_is_refused_by_another_endpoint_and_another_sort() {
    let node = with_files(true).await;
    let list = "/api/v1/assets?repository=open-raw&limit=1";
    let search = "/api/v1/search/assets?repository=open-raw&limit=1";
    let next = async |uri: &str| {
        let reply = node.get(uri, None).await;
        reply.body["next"].as_str().expect("next").to_owned()
    };
    let listed = next(list).await;
    let found = next(search).await;
    for uri in [
        format!("{search}&after={listed}"),
        format!("{list}&after={found}"),
        format!("{search}&sort=-path&after={found}"),
        format!("{search}&sort=path&after={found}"),
    ] {
        let reply = node.get(&uri, None).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(reply.code(), "invalid_page_token", "{uri}");
    }
}
