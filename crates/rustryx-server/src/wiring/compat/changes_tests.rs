//! Creating and deleting through the compatibility API: the rules of the native one, in its words.

use http::StatusCode;
use rustryx_core::model::{GroupConfig, NewComponent, RepoFormat, RepoType};
use rustryx_core::ports::{ComponentRepo, RepositoryRepo};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::repository;

use super::tests::{call, router_over};

const FILES: &str = "/service/rest/v1/repositories/files";

#[tokio::test]
async fn a_repository_goes_with_its_content_and_leaves_a_record() {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let files = repository("files", RepoFormat::Raw, RepoType::Hosted);
    RepositoryRepo::create(&store, &files)
        .await
        .expect("create");
    let new = NewComponent::new(files.id, RepoFormat::Raw, "pkg");
    ComponentRepo::find_or_create(&store, &new)
        .await
        .expect("component");
    let app = router_over(store.clone());
    let (status, _) = call(&app, "DELETE", FILES, None, true).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(&app, "DELETE", FILES, None, true).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let events = store.audit_sink().events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "repository.delete");
    assert_eq!(events[0].actor_name, "admin");
    assert_eq!(events[0].detail["component_count"], 1);
}

#[tokio::test]
async fn must_not_delete_a_member_of_a_group() {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let files = repository("files", RepoFormat::Raw, RepoType::Hosted);
    let mut all = repository("all", RepoFormat::Raw, RepoType::Group);
    all.group = Some(GroupConfig {
        members: vec![files.name.clone()],
    });
    for repository in [&files, &all] {
        RepositoryRepo::create(&store, repository)
            .await
            .expect("create");
    }
    let app = router_over(store.clone());
    let (status, body) = call(&app, "DELETE", FILES, None, true).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["message"], "The repository is a member of a group");
    assert!(store.audit_sink().events().is_empty());
}
