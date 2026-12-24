//! `GET /api/v1/anonymous-access`.

use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::RepositoryRepo;
use rustryx_testkit::builtin_role_id;
use rustryx_testkit::fixtures::repository;
use serde_json::json;

use super::node;

#[tokio::test]
async fn the_document_counts_the_public_repositories() {
    let node = node().await;
    for (name, public) in [("open-raw", true), ("closed-raw", false)] {
        let mut repository = repository(name, RepoFormat::Raw, RepoType::Hosted);
        repository.allow_anonymous = public;
        RepositoryRepo::create(&node.store, &repository)
            .await
            .expect("repository");
    }
    let role = builtin_role_id("nx-anonymous").expect("builtin");
    assert_eq!(
        node.read("/api/v1/anonymous-access", "admin").await,
        json!({
            "global_enabled": true,
            "global_editable": false,
            "anonymous_role": { "id": role.to_string(), "name": "nx-anonymous" },
            "public_repository_count": 1,
            "effective_repository_count": 1,
        })
    );
}
