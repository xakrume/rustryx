//! What a project route leaves behind when its audit record cannot be written, and what the same
//! request answers when it is sent again after the audit log is back.

use rustryx_core::model::Repository;
use rustryx_core::project::Project;

use super::node::{Node, Reply};
use super::*;

fn assert_unrecorded(reply: &Reply) {
    assert_eq!(
        (reply.status, reply.json()["error"]["code"].clone()),
        (StatusCode::SERVICE_UNAVAILABLE, json!("store_unavailable"))
    );
    let message = reply.json()["error"]["message"].clone();
    let message = message.as_str().expect("message");
    assert!(message.starts_with("The change was stored"), "{message}");
}

/// How many records of this action the log holds for this project.
fn recorded(node: &Node, action: &str, project: &str) -> usize {
    let events = node.audit.events();
    events
        .iter()
        .filter(|event| event.action == action && event.target.as_deref() == Some(project))
        .count()
}

async fn project(node: &Node, name: &str) -> Project {
    ProjectRepo::get_by_name(&node.store, &ProjectName::parse(name).expect("name"))
        .await
        .expect("read")
        .expect("the project is stored")
}

async fn stored_repository(node: &Node, name: &str) -> Repository {
    RepositoryRepo::get_by_name(&node.store, &RepoName::parse(name).expect("name"))
        .await
        .expect("read")
        .expect("repository")
}

#[tokio::test]
async fn an_unrecorded_create_is_stored_and_its_repeat_is_409() {
    let node = node(true).await;
    let body = json!({ "name": "fresh", "description": "new" });
    let create = || post(&node, "/api/v1/projects", Some("admin"), &body);

    node.audit.set_broken(true);
    assert_unrecorded(&create().await);
    assert_eq!(project(&node, "fresh").await.description, "new");

    node.audit.set_broken(false);
    let again = create().await;
    assert_eq!(
        (again.status, again.json()["error"]["code"].clone()),
        (StatusCode::CONFLICT, json!("already_exists"))
    );
    assert_eq!(recorded(&node, "project.create", "fresh"), 0);
}

#[tokio::test]
async fn an_unrecorded_update_is_stored_and_its_repeat_is_412() {
    let node = node(true).await;
    let ids = setup(&node).await;
    let uri = format!("/api/v1/projects/{}", ids.secret);
    let body = json!({ "description": "changed" });
    let update = || patch(&node, &uri, Some("admin"), "\"1\"", &body);

    node.audit.set_broken(true);
    assert_unrecorded(&update().await);
    let stored = project(&node, "secret").await;
    assert_eq!(
        (stored.description.as_str(), stored.version),
        ("changed", 2)
    );

    node.audit.set_broken(false);
    let again = update().await;
    assert_eq!(
        (again.status, again.json()["error"]["code"].clone()),
        (
            StatusCode::PRECONDITION_FAILED,
            json!("precondition_failed")
        )
    );
    assert_eq!(recorded(&node, "project.update", "secret"), 0);
}

#[tokio::test]
async fn an_unrecorded_attach_is_stored_and_its_repeat_writes_the_record() {
    let node = node(true).await;
    let ids = setup(&node).await;
    let uri = format!("/api/v1/projects/{}/repositories", ids.secret);
    let body = json!({ "name": "spare-raw" });
    let attach = || post(&node, &uri, Some("admin"), &body);

    node.audit.set_broken(true);
    assert_unrecorded(&attach().await);
    let attached = stored_repository(&node, "spare-raw").await.project;
    assert_eq!(
        attached.map(|project| project.id.to_string()),
        Some(ids.secret.clone())
    );

    node.audit.set_broken(false);
    let again = attach().await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    assert_eq!(again.json()["repository_count"], 2);
    assert_eq!(recorded(&node, "project.attach_repository", "secret"), 1);
}

#[tokio::test]
async fn an_unrecorded_detach_is_stored_and_its_repeat_is_404() {
    let node = node(true).await;
    let ids = setup(&node).await;
    let uri = format!("/api/v1/projects/{}/repositories/secret-raw", ids.secret);
    let detach = || call(&node, "DELETE", &uri, Some("admin"), &[], Vec::new());

    node.audit.set_broken(true);
    assert_unrecorded(&detach().await);
    let detached = stored_repository(&node, "secret-raw").await;
    assert!(detached.project.is_none());

    node.audit.set_broken(false);
    let again = detach().await;
    assert_eq!(
        (again.status, again.json()["error"]["code"].clone()),
        (StatusCode::NOT_FOUND, json!("repository_not_found"))
    );
    assert_eq!(recorded(&node, "project.detach_repository", "secret"), 0);
}
