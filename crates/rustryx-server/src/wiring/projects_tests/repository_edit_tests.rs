//! Changing and deleting a repository over the authorizer of the node: who may, what the others
//! learn, and that a change counts for the very next request.

use http::StatusCode;
use rustryx_core::identity::Principal;
use rustryx_core::names::RepoName;
use rustryx_core::ports::{ProjectRepo, RepositoryRepo};
use serde_json::{Value, json};

use super::node::{Node, Reply, call, get, node, patch, setup};

const OPEN: &str = "/api/v1/repositories/open-raw";
const SECRET: &str = "/api/v1/repositories/secret-raw";
const SPARE: &str = "/api/v1/repositories/spare-raw";
const UNKNOWN: &str = "/api/v1/repositories/no-such-raw";
const FILE: &str = "/repository/spare-raw/pkg/x.bin";

fn refusal(reply: &Reply) -> (StatusCode, String) {
    let code = reply.json()["error"]["code"].as_str().map(str::to_owned);
    (reply.status, code.unwrap_or_default())
}

async fn delete(node: &Node, uri: &str, who: Option<&str>) -> Reply {
    call(node, "DELETE", uri, who, &[], Vec::new()).await
}

/// PATCH with the current tag, as the administrator.
async fn change(node: &Node, uri: &str, body: &Value) -> Reply {
    let tag = get(node, uri, Some("admin")).await.etag.expect("tag");
    let reply = patch(node, uri, Some("admin"), &tag, body).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    reply
}

/// The rights come before the version and the body: a request with neither gets the same answer.
#[tokio::test]
async fn only_an_administrator_changes_or_deletes_and_a_hidden_repository_stays_hidden() {
    let node = node(true).await;
    setup(&node).await;
    let anonymous = (StatusCode::UNAUTHORIZED, "unauthenticated".to_owned());
    let forbidden = (StatusCode::FORBIDDEN, "forbidden".to_owned());
    let hidden = refusal(&get(&node, UNKNOWN, Some("admin")).await);
    assert_eq!(hidden.0, StatusCode::NOT_FOUND);
    let cases = [
        (OPEN, None, &anonymous),
        (OPEN, Some("nobody"), &forbidden),
        (OPEN, Some("scoped"), &forbidden),
        (OPEN, Some("other"), &forbidden),
        (SECRET, Some("padmin"), &forbidden),
        (SECRET, Some("maint"), &forbidden),
        (SECRET, Some("nobody"), &hidden),
        (SECRET, Some("scoped"), &hidden),
        (SECRET, None, &hidden),
        (UNKNOWN, Some("nobody"), &hidden),
        (UNKNOWN, None, &hidden),
    ];
    for (uri, who, expected) in cases {
        let deleted = delete(&node, uri, who).await;
        assert_eq!(&refusal(&deleted), expected, "DELETE {uri} {who:?}");
        for tag in [&[][..], &[("if-match", "\"99\"")][..]] {
            let patched = call(&node, "PATCH", uri, who, tag, b"{".to_vec()).await;
            assert_eq!(&refusal(&patched), expected, "PATCH {uri} {who:?} {tag:?}");
        }
    }
    let actions: Vec<_> = node.audit.events().into_iter().map(|e| e.action).collect();
    assert!(
        !actions.iter().any(|a| a.starts_with("repository.")),
        "{actions:?}"
    );
}

/// With anonymous access off, an anonymous caller is asked to sign in for every name alike.
#[tokio::test]
async fn an_anonymous_caller_must_sign_in_while_anonymous_access_is_off() {
    let node = node(false).await;
    for uri in [OPEN, UNKNOWN] {
        let deleted = delete(&node, uri, None).await;
        assert_eq!(deleted.status, StatusCode::UNAUTHORIZED, "{uri}");
        let patched = call(&node, "PATCH", uri, None, &[], Vec::new()).await;
        assert_eq!(patched.status, StatusCode::UNAUTHORIZED, "{uri}");
    }
}

/// A token of an administrator that is limited to some scopes is no administrator.
#[tokio::test]
async fn must_not_let_a_scoped_token_of_an_administrator_change_a_repository() {
    use rustryx_core::identity::ROLE_NX_ADMIN;
    use rustryx_testkit::fixtures::principal_with_roles;

    let mut scoped: Principal = principal_with_roles(&[ROLE_NX_ADMIN]);
    scoped.token_scopes = Some(vec!["repo:open-raw:browse".to_owned()]);
    let node = super::node::node_with(true, "limited", scoped).await;
    setup(&node).await;
    let refused = delete(&node, OPEN, Some("limited")).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let refused = delete(&node, SECRET, Some("limited")).await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_change_counts_for_the_next_request() {
    let node = node(true).await;
    let put = call(&node, "PUT", FILE, Some("admin"), &[], b"x".to_vec()).await;
    assert!(put.status.is_success(), "{}", put.status);
    assert_eq!(get(&node, FILE, None).await.status, StatusCode::OK);

    change(&node, SPARE, &json!({"allow_anonymous": false})).await;
    let closed = get(&node, FILE, None).await;
    assert!(!closed.status.is_success(), "{}", closed.status);
    assert_eq!(get(&node, FILE, Some("admin")).await.status, StatusCode::OK);
    change(&node, SPARE, &json!({"allow_anonymous": true})).await;
    assert_eq!(get(&node, FILE, None).await.status, StatusCode::OK);

    change(&node, SPARE, &json!({"online": false})).await;
    let offline = get(&node, FILE, Some("admin")).await;
    assert_eq!(offline.status, StatusCode::SERVICE_UNAVAILABLE);
    change(&node, SPARE, &json!({"online": true})).await;
    assert_eq!(get(&node, FILE, Some("admin")).await.status, StatusCode::OK);

    let uri = format!("{SPARE}?include_content=true");
    let gone = delete(&node, &uri, Some("admin")).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.text());
    let missing = get(&node, FILE, Some("admin")).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

/// The project decides about anonymous access, so the answer shows what is stored, and a request
/// that changed nothing leaves no record.
#[tokio::test]
async fn the_answer_shows_what_the_project_made_of_the_change() {
    let node = node(true).await;
    setup(&node).await;
    let reply = change(&node, OPEN, &json!({"allow_anonymous": false})).await;
    assert_eq!(reply.json()["allow_anonymous"], true);
    let name = RepoName::parse("open-raw").expect("name");
    let stored = RepositoryRepo::get_by_name(&node.store, &name).await;
    let stored = stored.expect("read").expect("repository");
    assert_eq!(reply.etag, Some(format!("\"{}\"", stored.version)));
    let recorded = |action: &str| {
        let events = node.audit.events();
        events
            .into_iter()
            .filter(|e| e.action == action)
            .collect::<Vec<_>>()
    };
    assert!(recorded("repository.update").is_empty());

    change(&node, OPEN, &json!({"online": false})).await;
    let update = recorded("repository.update");
    assert_eq!(update.len(), 1);
    let project = stored.project.expect("project").id;
    assert_eq!(update[0].project_id, Some(project));
    assert!(
        ProjectRepo::get(&node.store, project)
            .await
            .expect("read")
            .is_some()
    );
}
