//! API-09 over HTTP: the repositories of a project, page by page, only those the caller may
//! browse. Whether the project itself is visible is the rule of `GET /api/v1/projects/{id}`.

use http::StatusCode;
use rustryx_core::ids::ProjectId;
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::RepositoryRepo;
use rustryx_testkit::fixtures::repository;
use serde_json::{Value, json};

use super::node::{Node, call, get, item, listed, node, post, setup};

fn uri(project: &str) -> String {
    format!("/api/v1/projects/{project}/repositories")
}

/// Attaches existing repositories as the administrator.
async fn attach(node: &Node, project: &str, names: &[&str]) {
    for name in names {
        let reply = post(node, &uri(project), Some("admin"), &json!({"name": name})).await;
        assert_eq!(reply.status, StatusCode::OK, "{name}: {}", reply.text());
    }
}

/// Creates hosted raw repositories and attaches them.
async fn attach_new(node: &Node, project: &str, names: &[&str]) {
    for name in names {
        let hosted = repository(name, RepoFormat::Raw, RepoType::Hosted);
        RepositoryRepo::create(&node.store, &hosted)
            .await
            .expect("repository");
    }
    attach(node, project, names).await;
}

#[tokio::test]
async fn a_member_sees_the_repositories_of_the_project() {
    let node = node(true).await;
    let ids = setup(&node).await;
    attach(&node, &ids.secret, &["spare-raw"]).await;
    for who in ["guest", "dev", "maint", "padmin", "admin"] {
        let reply = get(&node, &uri(&ids.secret), Some(who)).await;
        assert_eq!(listed(&reply), ["secret-raw", "spare-raw"], "{who}");
        assert_eq!(reply.json()["next"], Value::Null, "{who}");
    }

    // One repository reads the same here and in the list of all repositories.
    let of_project = get(&node, &uri(&ids.secret), Some("dev")).await.json();
    let everywhere = get(&node, "/api/v1/repositories", Some("dev")).await.json();
    let secret = item(&of_project, "secret-raw");
    assert_eq!(secret, item(&everywhere, "secret-raw"));
    assert_eq!(secret["permissions"]["write"], true);
    assert_eq!(secret["permissions"]["delete"], false);
}

#[tokio::test]
async fn the_repositories_of_a_project_are_paged_by_name() {
    let node = node(true).await;
    let ids = setup(&node).await;
    attach_new(&node, &ids.secret, &["zeta-raw", "alpha-raw", "beta-raw"]).await;
    let list = uri(&ids.secret);

    let first = get(&node, &format!("{list}?limit=2"), Some("dev")).await;
    assert_eq!(listed(&first), ["alpha-raw", "beta-raw"]);
    let next = first.json()["next"].as_str().expect("next").to_owned();

    // The repository the token points at leaves the project: the walk goes on after it.
    let gone = format!("{list}/beta-raw");
    let detached = call(&node, "DELETE", &gone, Some("admin"), &[], Vec::new()).await;
    assert_eq!(detached.status, StatusCode::NO_CONTENT);
    let last = get(&node, &format!("{list}?limit=2&after={next}"), Some("dev")).await;
    assert_eq!(listed(&last), ["secret-raw", "zeta-raw"]);
    assert_eq!(last.json()["next"], Value::Null);

    let clamped = get(&node, &format!("{list}?limit=5000"), Some("dev")).await;
    assert_eq!(
        listed(&clamped).len(),
        3,
        "a limit above the maximum is clamped"
    );
}

#[tokio::test]
async fn a_bad_page_request_is_400() {
    let node = node(true).await;
    let ids = setup(&node).await;
    for (query, code) in [
        ("limit=0", "invalid_query"),
        ("limit=x", "invalid_query"),
        ("sort=name", "invalid_query"),
        ("after=%2Fnot%2Fa%2Ftoken", "invalid_page_token"),
    ] {
        let reply = get(&node, &format!("{}?{query}", uri(&ids.secret)), Some("dev")).await;
        assert_eq!(
            (reply.status, reply.json()["error"]["code"].clone()),
            (StatusCode::BAD_REQUEST, json!(code)),
            "{query}: {}",
            reply.text()
        );
    }
}

#[tokio::test]
async fn a_private_project_without_a_role_answers_like_an_unknown_one() {
    let node = node(true).await;
    let ids = setup(&node).await;
    let unknown = uri(&ProjectId::generate().to_string());
    // `scoped` holds a restricted token, which has no project role.
    for who in [None, Some("nobody"), Some("other"), Some("scoped")] {
        let absent = get(&node, &unknown, who).await;
        let hidden = get(&node, &uri(&ids.secret), who).await;
        let mut bodies = [absent.json(), hidden.json()];
        for body in &mut bodies {
            let error = body["error"].as_object_mut().expect("error envelope");
            error.remove("request_id");
        }
        assert_eq!(absent.status, StatusCode::NOT_FOUND, "{who:?}");
        assert_eq!(bodies[0]["error"]["code"], "project_not_found", "{who:?}");
        assert_eq!(hidden.status, absent.status, "{who:?}");
        assert_eq!(bodies[0], bodies[1], "{who:?}");
    }
    let absent = get(&node, &unknown, Some("admin")).await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND);
    assert_eq!(absent.json()["error"]["code"], "project_not_found");
}

#[tokio::test]
async fn an_anonymous_caller_lists_a_public_project_only_with_anonymous_access() {
    let open = node(true).await;
    let ids = setup(&open).await;
    let seen = get(&open, &uri(&ids.open), None).await;
    assert_eq!(listed(&seen), ["open-raw"]);
    let body = seen.json();
    let permissions = &item(&body, "open-raw")["permissions"];
    assert_eq!(permissions["read"], true);
    assert_eq!(permissions["write"], false);

    let closed = node(false).await;
    let ids = setup(&closed).await;
    for project in [&ids.open, &ids.secret] {
        let refused = get(&closed, &uri(project), None).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{project}");
    }
    let signed_in = get(&closed, &uri(&ids.open), Some("nobody")).await;
    assert_eq!(listed(&signed_in), ["open-raw"]);
}

/// The roles of a project cover every repository in it, so a member never meets a hidden one.
/// A token restricted to one repository does: it sees the public project and one of its two
/// repositories.
#[tokio::test]
async fn a_repository_the_caller_may_not_browse_is_left_out() {
    let node = node(true).await;
    let ids = setup(&node).await;
    attach_new(&node, &ids.open, &["another-raw", "zeta-raw"]).await;
    let all = get(&node, &uri(&ids.open), Some("nobody")).await;
    assert_eq!(listed(&all), ["another-raw", "open-raw", "zeta-raw"]);
    let some = get(
        &node,
        &format!("{}?limit=1", uri(&ids.open)),
        Some("scoped"),
    )
    .await;
    assert_eq!(listed(&some), ["open-raw"]);
    assert_eq!(some.json()["next"], Value::Null, "nothing visible follows");
}

#[tokio::test]
async fn an_empty_project_gives_an_empty_page() {
    let node = node(true).await;
    let made = post(
        &node,
        "/api/v1/projects",
        Some("admin"),
        &json!({"name": "empty"}),
    )
    .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let id = made.json()["id"].as_str().expect("id").to_owned();
    let reply = get(&node, &uri(&id), Some("admin")).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(reply.json(), json!({"items": [], "next": null}));
}
