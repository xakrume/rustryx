//! What a request cannot show: a caller who may not browse, and a repository past the budget.

use std::sync::Arc;

use async_trait::async_trait;
use rustryx_core::error::AuthError;
use rustryx_core::identity::ROLE_NX_ADMIN;
use rustryx_core::model::{NewAsset, RepoType};
use rustryx_core::ports::{AssetRepo, RbacChecker, RepositoryRepo};
use rustryx_rbac::{Rbac, RbacConfig};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{blob_record, principal_with_roles, repository};

use super::*;
use crate::wiring::catalog_search_tests::module;

struct Closed;

#[async_trait]
impl RbacChecker for Closed {
    async fn check(
        &self,
        _: &Principal,
        _: Action,
        _: &ResourceRef,
    ) -> Result<Decision, AuthError> {
        Ok(Decision::Deny)
    }

    async fn is_admin(&self, _: &Principal) -> Result<bool, AuthError> {
        Ok(false)
    }

    async fn can_see_repository(
        &self,
        _: &Principal,
        _: &str,
        _: RepoFormat,
    ) -> Result<bool, AuthError> {
        Ok(false)
    }
}

/// The state of the module over a raw repository with this many files.
async fn api(files: usize) -> (CatalogApi, Repository) {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let raw = repository("raw-hosted", RepoFormat::Raw, RepoType::Hosted);
    RepositoryRepo::create(&store, &raw)
        .await
        .expect("repository");
    for index in 0..files {
        let path = format!("f{index}");
        let blob = blob_record(&path, b"x");
        let new = NewAsset::new(raw.id, path, "text/plain", blob);
        AssetRepo::publish(&store, &new).await.expect("publish");
    }
    let sink = Arc::new(store.audit_sink());
    (module(&store, sink).state, raw)
}

#[tokio::test]
async fn must_not_tell_a_hidden_repository_from_a_missing_one() {
    let (open, raw) = api(0).await;
    let caller = principal_with_roles(&[ROLE_NX_ADMIN]);
    assert!(browsable(&open, &caller, &raw.name).await.is_ok());
    let closed = CatalogApi {
        rbac: Arc::new(Closed),
        ..open.clone()
    };
    let missing = RepoName::parse("nowhere").expect("name");
    let refusals = [
        browsable(&closed, &caller, &raw.name).await,
        browsable(&open, &caller, &missing).await,
    ]
    .map(|answer| {
        let error = answer.expect_err("refused");
        (error.status(), error.code().to_owned(), error.to_string())
    });
    assert_eq!(refusals[0], refusals[1]);
    assert_eq!(refusals[0].0, StatusCode::NOT_FOUND);
    assert_eq!(refusals[0].1, "repository_not_found");
}

/// The route tests use a double: this is the authorizer of a real node.
#[tokio::test]
async fn an_administrator_may_browse_every_repository_for_the_real_authorizer() {
    let store = MemStore::with_builtin_roles();
    let (open, raw) = api(0).await;
    let real = CatalogApi {
        rbac: Arc::new(Rbac::new(
            Arc::new(store.clone()),
            Arc::new(store),
            &RbacConfig::default(),
        )),
        ..open
    };
    let admin = principal_with_roles(&[ROLE_NX_ADMIN]);
    assert!(browsable(&real, &admin, &raw.name).await.is_ok());
    let nobody = principal_with_roles(&[]);
    assert!(browsable(&real, &nobody, &raw.name).await.is_err());
}

/// `classify` normalizes the path, so such a request reaches another file than this one.
#[tokio::test]
async fn must_not_judge_a_file_by_a_request_for_another_path() {
    let (api, _) = api(0).await;
    let maven = repository("maven", RepoFormat::Maven2, RepoType::Hosted);
    let any = expression::compile("true").expect("program");
    let judge = Judge::new(&api.formats, &maven, &any).expect("judge");
    assert!(judge.coordinate("g/a/1/a-1.jar").is_some());
    for stored in ["/g/a/1/a-1.jar", "g/a/1/../1/a-1.jar"] {
        assert_eq!(judge.coordinate(stored), None, "{stored}");
    }
}

#[tokio::test]
async fn a_scan_stops_at_its_budget_and_says_so() {
    let (api, raw) = api(6).await;
    let nothing = expression::compile("path == \"/f5\"").expect("program");
    let judge = Judge::new(&api.formats, &raw, &nothing).expect("judge");
    let short = Budget { page: 2, files: 4 };
    let hits = scan(&api, &judge, 10, short).await.expect("scan");
    assert_eq!((hits.items.len(), hits.truncated), (0, true));

    let enough = Budget { page: 2, files: 6 };
    let hits = scan(&api, &judge, 10, enough).await.expect("scan");
    assert_eq!((hits.items.len(), hits.truncated), (1, false));
}
