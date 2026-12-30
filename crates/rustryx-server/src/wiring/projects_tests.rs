//! TEN-01 over HTTP: a project is private or public and shows the caller's role, its kind, its
//! repository count and its size. A private project and its repositories cannot be seen
//! without a role; a public one is pulled anonymously. One router carries the project routes,
//! the repository routes and the artifact routes over the node's own authorizer.

mod audit_failure_tests;
mod node;
mod repositories_tests;
mod repository_edit_tests;
mod repository_settings_tests;

use http::StatusCode;
use rustryx_core::audit::AuditKind;
use rustryx_core::identity::ROLE_NX_ADMIN;
use rustryx_core::ids::ProjectId;
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{ProjectRepo, RepositoryRepo};
use rustryx_core::project::ProjectName;
use rustryx_testkit::fixtures::{principal_with_roles, repository};
use serde_json::{Value, json};

use crate::wiring::if_match::test_client::PEER;
use node::{call, get, item, listed, node, patch, post, setup};

#[tokio::test]
async fn a_private_project_and_its_repositories_are_hidden_without_a_role() {
    let node = node(true).await;
    let ids = setup(&node).await;
    let secret = format!("/api/v1/projects/{}", ids.secret);
    let unknown = format!("/api/v1/projects/{}", ProjectId::generate());
    let absent = get(&node, &unknown, Some("admin")).await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND);
    assert_eq!(absent.json()["error"]["code"], "project_not_found");

    for who in [None, Some("nobody"), Some("other")] {
        let projects = get(&node, "/api/v1/projects", who).await;
        assert_eq!(listed(&projects), ["open"], "{who:?}");
        let hidden = get(&node, &secret, who).await;
        assert_eq!(
            (hidden.status, hidden.json()["error"]["code"].clone()),
            (absent.status, absent.json()["error"]["code"].clone()),
            "{who:?}: a hidden project answers like one that does not exist"
        );
        let repos = get(&node, "/api/v1/repositories", who).await;
        let names: Vec<_> = repos.json()["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|r| r["name"].as_str().unwrap_or_default().to_owned())
            .collect();
        assert!(
            !names.contains(&"secret-raw".to_owned()),
            "{who:?}: {names:?}"
        );
        let described = get(&node, "/api/v1/repositories/secret-raw", who).await;
        assert_eq!(described.status, StatusCode::NOT_FOUND, "{who:?}");
        let pulled = get(&node, "/repository/secret-raw/pkg/x.bin", who).await;
        assert!(
            matches!(
                pulled.status,
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
            ),
            "{who:?}: {}",
            pulled.status
        );
        assert_ne!(pulled.body, b"original", "{who:?}");
    }

    // The least role is enough to see the project, its repository and its content.
    let projects = get(&node, "/api/v1/projects", Some("guest")).await;
    assert_eq!(listed(&projects), ["open", "secret"]);
    let seen = get(&node, &secret, Some("guest")).await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.text());
    assert_eq!(seen.json()["my_role"], "limited-guest");
    let described = get(&node, "/api/v1/repositories/secret-raw", Some("guest")).await;
    assert_eq!(described.status, StatusCode::OK);
    let pulled = get(&node, "/repository/secret-raw/pkg/x.bin", Some("guest")).await;
    assert_eq!(
        (pulled.status, pulled.body.as_slice()),
        (StatusCode::OK, &b"original"[..])
    );

    let everything = get(&node, "/api/v1/projects", Some("admin")).await;
    assert_eq!(listed(&everything), ["mirror", "open", "secret"]);
}

#[tokio::test]
async fn the_view_shows_visibility_role_kind_repository_count_and_size() {
    let node = node(true).await;
    let ids = setup(&node).await;
    let list = get(&node, "/api/v1/projects", Some("padmin")).await.json();
    let secret = item(&list, "secret");
    assert_eq!(secret["id"], ids.secret);
    assert_eq!(secret["visibility"], "private");
    assert_eq!(secret["description"], "secret team");
    assert_eq!(secret["my_role"], "project-admin");
    assert_eq!(secret["kind"], "project");
    assert_eq!(secret["repository_count"], 1);
    assert_eq!(
        secret["member_count"], 5,
        "the creator and the four granted roles"
    );
    assert_eq!(
        secret["size_bytes"], 13,
        "8 + 5 bytes, read without a recount"
    );
    assert_eq!(
        secret["quota"],
        json!({"limit_bytes": 100, "used_bytes": 13, "state": "ok"})
    );
    let open = item(&list, "open");
    assert_eq!(open["visibility"], "public");
    assert_eq!(
        open["my_role"],
        Value::Null,
        "a public project grants no role"
    );
    assert_eq!(open["size_bytes"], 8);
    assert_eq!(open["quota"], Value::Null);

    let mirror = get(
        &node,
        &format!("/api/v1/projects/{}", ids.mirror),
        Some("admin"),
    )
    .await;
    assert_eq!(mirror.status, StatusCode::OK);
    assert_eq!(mirror.json()["kind"], "proxy_cache");

    let single = get(
        &node,
        &format!("/api/v1/projects/{}", ids.secret),
        Some("padmin"),
    )
    .await;
    let mut from_list = secret.clone();
    let mut from_get = single.json();
    for body in [&mut from_list, &mut from_get] {
        body.as_object_mut().expect("object").remove("updated_at");
    }
    assert_eq!(
        from_get, from_list,
        "one project reads the same in the list and alone"
    );
    assert_eq!(single.etag.as_deref(), Some("\"1\""));

    let members_only = get(&node, "/api/v1/projects?member=true", Some("padmin")).await;
    assert_eq!(listed(&members_only), ["secret"]);
    let public_only = get(&node, "/api/v1/projects?visibility=public", Some("padmin")).await;
    assert_eq!(listed(&public_only), ["open"]);
    let searched = get(&node, "/api/v1/projects?q=CRE", Some("padmin")).await;
    assert_eq!(listed(&searched), ["secret"]);
    let sorted = get(&node, "/api/v1/projects?sort=-created_at", Some("padmin")).await;
    assert_eq!(sorted.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_public_project_is_pulled_anonymously_and_never_written() {
    let node = node(true).await;
    let ids = setup(&node).await;
    let pulled = get(&node, "/repository/open-raw/pkg/x.bin", None).await;
    assert_eq!(
        (pulled.status, pulled.body.as_slice()),
        (StatusCode::OK, &b"original"[..])
    );
    let written = call(
        &node,
        "PUT",
        "/repository/open-raw/pkg/z.bin",
        None,
        &[],
        b"anonymous".to_vec(),
    )
    .await;
    assert_eq!(written.status, StatusCode::UNAUTHORIZED);
    let seen = get(&node, &format!("/api/v1/projects/{}", ids.open), None).await;
    assert_eq!(seen.status, StatusCode::OK);
    assert_eq!(seen.json()["my_role"], Value::Null);
    let changed = patch(
        &node,
        &format!("/api/v1/projects/{}", ids.open),
        None,
        "\"1\"",
        &json!({"description": "mine"}),
    )
    .await;
    assert_eq!(changed.status, StatusCode::UNAUTHORIZED);
}

/// The registry protocol reads the same project visibility as the raw routes: an anonymous
/// registry token pulls from a Docker repository of a public project, and the same token
/// flow gets nothing from one of a private project.
#[tokio::test]
async fn an_anonymous_registry_pull_follows_the_project_visibility() {
    let node = node(true).await;
    let ids = setup(&node).await;
    for (repo, project) in [("open-docker", &ids.open), ("secret-docker", &ids.secret)] {
        let mut hosted = repository(repo, RepoFormat::Docker, RepoType::Hosted);
        hosted.allow_anonymous = true;
        RepositoryRepo::create(&node.store, &hosted)
            .await
            .expect("repository");
        let uri = format!("/api/v1/projects/{project}/repositories");
        let attached = post(&node, &uri, Some("admin"), &json!({"name": repo})).await;
        assert_eq!(
            attached.status,
            StatusCode::OK,
            "{repo}: {}",
            attached.text()
        );
    }
    for (repo, expected) in [
        ("open-docker", StatusCode::NOT_FOUND),
        ("secret-docker", StatusCode::UNAUTHORIZED),
    ] {
        let scope = format!("/v2/token?service=rustryx&scope=repository:{repo}/app:pull");
        let issued = get(&node, &scope, None).await;
        assert_eq!(issued.status, StatusCode::OK, "{repo}: {}", issued.text());
        let token = issued.json()["token"].as_str().expect("token").to_owned();
        let manifest = format!("/v2/{repo}/app/manifests/latest");
        let pulled = get(&node, &manifest, Some(&token)).await;
        assert_eq!(
            pulled.status,
            expected,
            "{repo}: a public project's token reads and finds no manifest, a private one's \
             token carries no pull: {}",
            pulled.text()
        );
    }
}

#[tokio::test]
async fn without_anonymous_access_an_anonymous_caller_gets_401() {
    let node = node(false).await;
    let ids = setup(&node).await;
    for uri in [
        "/api/v1/projects".to_owned(),
        format!("/api/v1/projects/{}", ids.open),
        "/repository/open-raw/pkg/x.bin".to_owned(),
    ] {
        let reply = get(&node, &uri, None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{uri}");
    }
    let signed_in = get(&node, "/api/v1/projects", Some("nobody")).await;
    assert_eq!(listed(&signed_in), ["open"]);
}

#[tokio::test]
async fn making_a_project_private_closes_anonymous_pulls_at_once() {
    let node = node(true).await;
    let ids = setup(&node).await;
    let open = format!("/api/v1/projects/{}", ids.open);
    let warm = get(&node, "/repository/open-raw/pkg/x.bin", None).await;
    assert_eq!(warm.status, StatusCode::OK);

    let closed = patch(
        &node,
        &open,
        Some("other"),
        "\"1\"",
        &json!({"visibility": "private"}),
    )
    .await;
    assert_eq!(closed.status, StatusCode::OK, "{}", closed.text());
    assert_eq!(closed.json()["visibility"], "private");
    assert_eq!(closed.etag.as_deref(), Some("\"2\""));
    let pulled = get(&node, "/repository/open-raw/pkg/x.bin", None).await;
    assert_ne!(
        pulled.status,
        StatusCode::OK,
        "the cached public answer is gone"
    );
    assert_eq!(get(&node, &open, None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        listed(&get(&node, "/api/v1/projects", None).await),
        Vec::<String>::new()
    );

    let reopened = patch(
        &node,
        &open,
        Some("other"),
        "\"2\"",
        &json!({"visibility": "public"}),
    )
    .await;
    assert_eq!(reopened.status, StatusCode::OK);
    let pulled = get(&node, "/repository/open-raw/pkg/x.bin", None).await;
    assert_eq!(pulled.status, StatusCode::OK);
}

#[tokio::test]
async fn only_the_admin_of_the_project_or_nx_admin_changes_its_settings() {
    let node = node(true).await;
    let ids = setup(&node).await;
    let secret = format!("/api/v1/projects/{}", ids.secret);
    let body = json!({"description": "changed"});
    for (who, status) in [
        (Some("guest"), StatusCode::FORBIDDEN),
        (Some("dev"), StatusCode::FORBIDDEN),
        (Some("maint"), StatusCode::FORBIDDEN),
        (Some("other"), StatusCode::NOT_FOUND),
        (Some("nobody"), StatusCode::NOT_FOUND),
        (None, StatusCode::NOT_FOUND),
    ] {
        let reply = patch(&node, &secret, who, "\"1\"", &body).await;
        assert_eq!(reply.status, status, "{who:?}: {}", reply.text());
    }
    // The admin of another project cannot change a public project it can see either.
    let open = format!("/api/v1/projects/{}", ids.open);
    let foreign = patch(&node, &open, Some("padmin"), "\"1\"", &body).await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);

    let missing = call(
        &node,
        "PATCH",
        &secret,
        Some("padmin"),
        &[],
        body.to_string().into_bytes(),
    )
    .await;
    assert_eq!(missing.status, StatusCode::PRECONDITION_REQUIRED);
    for wrong in ["\"7\"", "W/\"1\"", "1", "*", "\"+1\""] {
        let stale = patch(&node, &secret, Some("padmin"), wrong, &body).await;
        assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED, "{wrong}");
    }
    let unknown = patch(
        &node,
        &secret,
        Some("padmin"),
        "\"1\"",
        &json!({"name": "x"}),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST, "the name is fixed");

    let changed = patch(&node, &secret, Some("padmin"), "\"0\", \"1\"", &body).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text());
    assert_eq!(changed.json()["description"], "changed");
    let by_admin = patch(
        &node,
        &secret,
        Some("admin"),
        "\"2\"",
        &json!({"visibility": "public"}),
    )
    .await;
    assert_eq!(by_admin.status, StatusCode::OK);
    let read = get(&node, &secret, Some("dev")).await.json();
    assert_eq!(
        (read["description"].clone(), read["visibility"].clone()),
        (json!("changed"), json!("public"))
    );

    let actions: Vec<_> = node
        .audit
        .events()
        .into_iter()
        .filter(|event| event.action == "project.update")
        .map(|event| (event.actor_name, event.target, event.request_id))
        .collect();
    assert!(changed.request_id.is_some());
    assert_eq!(
        actions,
        [
            (
                "padmin".to_owned(),
                Some("secret".to_owned()),
                changed.request_id
            ),
            (
                principal_with_roles(&[ROLE_NX_ADMIN]).username,
                Some("secret".to_owned()),
                by_admin.request_id
            ),
        ]
    );
}

#[tokio::test]
async fn creating_and_attaching_are_for_administrators() {
    let node = node(true).await;
    let ids = setup(&node).await;
    let fresh = json!({"name": "fresh"});
    assert_eq!(
        post(&node, "/api/v1/projects", Some("padmin"), &fresh)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&node, "/api/v1/projects", None, &fresh).await.status,
        StatusCode::UNAUTHORIZED
    );
    let taken = post(
        &node,
        "/api/v1/projects",
        Some("admin"),
        &json!({"name": "open"}),
    )
    .await;
    assert_eq!(
        (taken.status, taken.json()["error"]["code"].clone()),
        (StatusCode::CONFLICT, json!("already_exists"))
    );
    let bad_name = post(
        &node,
        "/api/v1/projects",
        Some("admin"),
        &json!({"name": "API"}),
    )
    .await;
    assert_eq!(bad_name.status, StatusCode::BAD_REQUEST);
    let no_repo = post(
        &node,
        "/api/v1/projects",
        Some("admin"),
        &json!({"name": "fresh", "repository_names": ["no-such-raw"]}),
    )
    .await;
    assert_eq!(no_repo.status, StatusCode::BAD_REQUEST);
    let elsewhere = post(
        &node,
        "/api/v1/projects",
        Some("admin"),
        &json!({"name": "fresh", "repository_names": ["open-raw"]}),
    )
    .await;
    assert_eq!(elsewhere.status, StatusCode::CONFLICT);
    let not_made =
        ProjectRepo::get_by_name(&node.store, &ProjectName::parse("fresh").expect("name"))
            .await
            .expect("read");
    assert!(not_made.is_none(), "a refused create writes nothing");

    let secret_repos = format!("/api/v1/projects/{}/repositories", ids.secret);
    let by_padmin = post(
        &node,
        &secret_repos,
        Some("padmin"),
        &json!({"name": "spare-raw"}),
    )
    .await;
    assert_eq!(
        by_padmin.status,
        StatusCode::FORBIDDEN,
        "attaching widens access to the repository"
    );
    let attached = post(
        &node,
        &secret_repos,
        Some("admin"),
        &json!({"name": "spare-raw"}),
    )
    .await;
    assert_eq!(attached.status, StatusCode::OK, "{}", attached.text());
    assert_eq!(attached.json()["repository_count"], 2);
    let spare =
        RepositoryRepo::get_by_name(&node.store, &RepoName::parse("spare-raw").expect("name"))
            .await
            .expect("read")
            .expect("spare");
    assert!(
        !spare.allow_anonymous,
        "it takes the private visibility of the project"
    );
    let twice = post(
        &node,
        &format!("/api/v1/projects/{}/repositories", ids.open),
        Some("admin"),
        &json!({"name": "spare-raw"}),
    )
    .await;
    assert_eq!(twice.status, StatusCode::CONFLICT);

    let detach_uri = format!("{secret_repos}/spare-raw");
    let by_dev = call(&node, "DELETE", &detach_uri, Some("dev"), &[], Vec::new()).await;
    assert_eq!(by_dev.status, StatusCode::FORBIDDEN);
    let detached = call(&node, "DELETE", &detach_uri, Some("admin"), &[], Vec::new()).await;
    assert_eq!(detached.status, StatusCode::NO_CONTENT);
    let again = call(&node, "DELETE", &detach_uri, Some("admin"), &[], Vec::new()).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    let after = get(
        &node,
        &format!("/api/v1/projects/{}", ids.secret),
        Some("admin"),
    )
    .await;
    assert_eq!(after.json()["repository_count"], 1);

    let events = node.audit.events();
    for event in &events {
        assert_eq!(event.kind, AuditKind::ConfigChange, "{}", event.action);
        assert_eq!(event.client_ip.as_deref(), Some(PEER), "{}", event.action);
        assert!(event.request_id.is_some(), "{}", event.action);
        assert!(event.project_id.is_some(), "{}", event.action);
    }
    let recorded: Vec<_> = events.into_iter().map(|event| event.action).collect();
    for action in [
        "project.create",
        "project.attach_repository",
        "project.detach_repository",
    ] {
        assert!(
            recorded.iter().any(|a| a == action),
            "{action}: {recorded:?}"
        );
    }
}
