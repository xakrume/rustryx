//! `language`, `validate`, `test` and `preview`: they change nothing and are not recorded.

use http::StatusCode;
use rustryx_core::model::{NewAsset, NewComponent, RepoFormat, RepoType, Repository};
use rustryx_core::ports::{AssetRepo, ComponentRepo, RepositoryRepo};
use rustryx_testkit::fixtures::{blob_record, repository};
use serde_json::{Value, json};

use super::{URI, send};
use crate::wiring::catalog::route_tests::{Node, node};

async fn ask(node: &Node, helper: &str, body: &Value) -> Value {
    let answer = send(node, "POST", &format!("{URI}/{helper}"), None, Some(body)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.body
}

/// Status, code and the first named field of a refusal.
async fn refused(node: &Node, helper: &str, body: &Value) -> (StatusCode, String, Value) {
    let answer = send(node, "POST", &format!("{URI}/{helper}"), None, Some(body)).await;
    let (status, code) = answer.refusal();
    let code = code.to_owned();
    let field = answer.body["error"]["details"]["fields"][0]["field"].clone();
    (status, code, field)
}

async fn hosted(node: &Node, name: &str, format: RepoFormat) -> Repository {
    let hosted = repository(name, format, RepoType::Hosted);
    RepositoryRepo::create(&node.store, &hosted)
        .await
        .expect("repository");
    hosted
}

async fn publish(node: &Node, repository: &Repository, path: &str) {
    let new = NewAsset::new(
        repository.id,
        path,
        "application/octet-stream",
        blob_record(&format!("{}-{path}", repository.name), b"x"),
    );
    AssetRepo::publish(&node.store, &new)
        .await
        .expect("publish");
}

fn paths(page: &Value) -> Vec<&str> {
    page["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["path"].as_str().expect("path"))
        .collect()
}

#[tokio::test]
async fn the_language_names_the_variables_the_operators_and_the_limits() {
    let language = node().await.read(&format!("{URI}/language"), "admin").await;
    let variables: Vec<_> = language["variables"]
        .as_array()
        .expect("variables")
        .iter()
        .map(|variable| variable["name"].as_str().expect("name"))
        .collect();
    assert_eq!(
        variables,
        [
            "format",
            "path",
            "repository",
            "coordinate.group",
            "coordinate.name",
            "coordinate.version",
            "coordinate.extension",
            "coordinate.classifier",
        ]
    );
    for list in ["variables", "operators"] {
        for entry in language[list].as_array().expect("list") {
            let keys = super::super::keys(entry);
            let expected: &[&str] = if list == "variables" {
                &["description", "name", "type"]
            } else {
                &["description", "syntax"]
            };
            assert_eq!(keys, expected);
        }
    }
    assert_eq!(
        language["limits"],
        json!({
            "max_expression_bytes": 1024,
            "max_nesting": 32,
            "max_in_items": 64,
            "max_regex_bytes": 512,
            "max_input_bytes": 8192,
            "max_eval_nodes": 4096,
        })
    );
}

#[tokio::test]
async fn validate_answers_a_verdict_with_the_position_of_the_error() {
    let node = node().await;
    let good = json!({ "expression": "path.startsWith(\"/com/\")" });
    assert_eq!(
        ask(&node, "validate", &good).await,
        json!({ "valid": true, "errors": [] })
    );
    for (expression, kind, offset) in [
        // The position counts bytes: the two letters before the error take four.
        ("path == \"\u{e9}\u{e9}\" )".to_owned(), "syntax", json!(15)),
        ("path && true".to_owned(), "type", json!(0)),
        ("path =~ \"(\"".to_owned(), "regex", json!(8)),
        (String::new(), "empty", Value::Null),
        ("a".repeat(1025), "too_long", Value::Null),
        (format!("{}true", "!".repeat(40)), "too_deep", Value::Null),
    ] {
        let verdict = ask(&node, "validate", &json!({ "expression": expression })).await;
        assert_eq!(verdict["valid"], false, "{expression}");
        assert_eq!(verdict["errors"][0]["kind"], kind, "{expression}");
        assert_eq!(verdict["errors"][0]["offset"], offset, "{expression}");
        assert!(verdict["errors"][0]["message"].is_string());
    }
    assert!(node.store.audit_sink().events().is_empty());
}

#[tokio::test]
async fn an_expression_past_the_limit_of_the_request_is_refused() {
    let node = node().await;
    hosted(&node, "raw-hosted", RepoFormat::Raw).await;
    let expression = "a".repeat(4097);
    for (helper, body) in [
        ("validate", json!({ "expression": expression })),
        (
            "test",
            json!({ "expression": expression, "samples": [{ "format": "raw", "path": "/a" }] }),
        ),
        (
            "preview",
            json!({ "expression": expression, "repository": "raw-hosted" }),
        ),
    ] {
        assert_eq!(
            refused(&node, helper, &body).await,
            (
                StatusCode::BAD_REQUEST,
                "invalid_input".to_owned(),
                json!("/expression")
            ),
            "{helper}"
        );
    }
}

#[tokio::test]
async fn test_answers_one_verdict_per_sample() {
    let node = node().await;
    let body = json!({
        "expression": "path.startsWith(\"/com/\") && coordinate.version == \"1.0\"",
        "samples": [
            { "format": "maven2", "path": "/com/a.jar", "coordinate": { "version": "1.0" } },
            { "format": "maven2", "path": "/org/a.jar", "coordinate": { "version": "1.0" } },
            { "format": "maven2", "path": "/com/a.jar", "coordinate": { "version": null } },
            { "format": "maven2", "path": "/com/a.jar" },
            { "format": "maven2", "path": "/com/../a.jar", "coordinate": { "version": "1.0" } },
        ],
    });
    assert_eq!(
        ask(&node, "test", &body).await,
        json!({
            "valid": true,
            "errors": [],
            "results": [
                { "index": 0, "result": "match", "reason": null },
                { "index": 1, "result": "no_match", "reason": null },
                {
                    "index": 2,
                    "result": "unknown",
                    "reason": "coordinate.version is not available for this resource",
                },
                {
                    "index": 3,
                    "result": "unknown",
                    "reason": "coordinate is not available for this resource",
                },
                { "index": 4, "result": "no_match", "reason": "the path is not canonical" },
            ],
        })
    );
    let broken = json!({ "expression": "path ==", "samples": [{ "format": "raw", "path": "/a" }] });
    let verdict = ask(&node, "test", &broken).await;
    assert_eq!(verdict["valid"], false);
    assert_eq!(verdict["errors"][0]["offset"], 7);
    assert_eq!(verdict["results"], json!([]));
}

#[tokio::test]
async fn test_takes_one_to_fifty_samples() {
    let node = node().await;
    let sample = json!({ "format": "raw", "path": "/a" });
    for count in [0, 51] {
        let body = json!({ "expression": "true", "samples": vec![sample.clone(); count] });
        let (status, code, field) = refused(&node, "test", &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{count}");
        assert_eq!((code.as_str(), field), ("invalid_input", json!("/samples")));
    }
}

#[tokio::test]
async fn test_names_the_sample_that_is_past_a_limit() {
    let node = node().await;
    let good = json!({ "format": "raw", "path": "/a" });
    for (bad, field) in [
        (
            json!({ "format": "raw", "path": "a".repeat(8193) }),
            "/samples/1/path",
        ),
        (
            json!({ "format": "raw", "path": "/a", "repository": "r".repeat(129) }),
            "/samples/1/repository",
        ),
    ] {
        let body = json!({ "expression": "true", "samples": [good, bad] });
        assert_eq!(
            refused(&node, "test", &body).await,
            (
                StatusCode::BAD_REQUEST,
                "invalid_input".to_owned(),
                json!(field)
            )
        );
    }
}

#[tokio::test]
async fn preview_lists_the_stored_files_the_expression_matches() {
    let node = node().await;
    let raw = hosted(&node, "raw-hosted", RepoFormat::Raw).await;
    let other = hosted(&node, "raw-other", RepoFormat::Raw).await;
    let component = ComponentRepo::find_or_create(
        &node.store,
        &NewComponent::new(raw.id, RepoFormat::Raw, "docs"),
    )
    .await
    .expect("component");
    let mut linked = NewAsset::new(
        raw.id,
        "docs/a b.txt",
        "text/plain",
        blob_record("linked", b"x"),
    );
    linked.component_id = Some(component.id);
    AssetRepo::publish(&node.store, &linked)
        .await
        .expect("publish");
    publish(&node, &raw, "docs/b.txt").await;
    publish(&node, &raw, "site/c.txt").await;
    publish(&node, &other, "docs/other.txt").await;

    let body = json!({
        "expression": "path.startsWith(\"/docs/\") && repository == \"raw-hosted\"",
        "repository": "raw-hosted",
    });
    let page = ask(&node, "preview", &body).await;
    assert_eq!(paths(&page), ["docs/a b.txt", "docs/b.txt"]);
    assert_eq!(
        (&page["valid"], &page["errors"]),
        (&json!(true), &json!([]))
    );
    assert_eq!(page["truncated"], false);
    assert_eq!(page["items"][0]["component_id"], json!(component.id));
    assert_eq!(page["items"][1]["component_id"], Value::Null);
    assert!(page["items"][0]["asset_id"].is_string());
    assert!(node.store.audit_sink().events().is_empty());
}

/// The coordinate is the one the format gives a download of the file, not a guess of the page.
#[tokio::test]
async fn preview_sees_the_coordinate_a_download_is_authorized_with() {
    let node = node().await;
    let maven = hosted(&node, "maven-releases", RepoFormat::Maven2).await;
    publish(&node, &maven, "com/example/lib/1.0/lib-1.0.jar").await;
    publish(&node, &maven, "com/example/lib/1.0/lib-1.0-sources.jar").await;
    publish(&node, &maven, "com/example/lib/1.0/lib-1.0.pom").await;
    let body = json!({
        "expression": "coordinate.groupId == \"com.example\" && coordinate.extension == \"jar\" \
                       && coordinate.classifier == \"\"",
        "repository": "maven-releases",
    });
    assert_eq!(
        paths(&ask(&node, "preview", &body).await),
        ["com/example/lib/1.0/lib-1.0.jar"]
    );

    let docker = hosted(&node, "images", RepoFormat::Docker).await;
    publish(&node, &docker, "prod/api/manifests/1.4.0").await;
    publish(&node, &docker, "dev/api/manifests/1.4.0").await;
    let body = json!({
        "expression": "coordinate.group == \"prod/api\" && coordinate.version == \"1.4.0\" \
                       && path == \"/prod/api/manifests/1.4.0\"",
        "repository": "images",
    });
    assert_eq!(
        paths(&ask(&node, "preview", &body).await),
        ["prod/api/manifests/1.4.0"]
    );
}

#[tokio::test]
async fn preview_shows_at_most_the_limit_and_says_that_there_is_more() {
    let node = node().await;
    let raw = hosted(&node, "raw-hosted", RepoFormat::Raw).await;
    for index in 0..11 {
        publish(&node, &raw, &format!("f{index:02}")).await;
    }
    for (limit, shown, truncated) in [(Some(3), 3, true), (None, 10, true)] {
        let mut body = json!({ "expression": "true", "repository": "raw-hosted" });
        if let Some(limit) = limit {
            body["limit"] = json!(limit);
        }
        let page = ask(&node, "preview", &body).await;
        assert_eq!(paths(&page).len(), shown);
        assert_eq!(page["truncated"], truncated);
    }
    for limit in [0, 11] {
        let body = json!({ "expression": "true", "repository": "raw-hosted", "limit": limit });
        let (status, code, field) = refused(&node, "preview", &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{limit}");
        assert_eq!((code.as_str(), field), ("invalid_input", json!("/limit")));
    }
}

#[tokio::test]
async fn preview_reports_a_broken_expression_and_a_missing_repository() {
    let node = node().await;
    hosted(&node, "raw-hosted", RepoFormat::Raw).await;
    let broken = json!({ "expression": "path ==", "repository": "raw-hosted" });
    let page = ask(&node, "preview", &broken).await;
    assert_eq!(page["valid"], false);
    assert_eq!(page["errors"][0]["offset"], 7);
    assert_eq!(
        (&page["items"], &page["truncated"]),
        (&json!([]), &json!(false))
    );

    let missing = json!({ "expression": "true", "repository": "nowhere" });
    let (status, code, _) = refused(&node, "preview", &missing).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::NOT_FOUND, "repository_not_found")
    );
}
