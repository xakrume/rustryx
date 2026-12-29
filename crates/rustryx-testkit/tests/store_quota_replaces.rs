//! `WriteOptions::replaces` of `MemStore`: the quota leaves out the asset that the caller deletes
//! after the write. The cases are those of `quota_replaces_tests.rs` in `rustryx-db`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests: a panic is the failure signal"
)]

mod common;

use common::{Env, Ports, asset, env, hosted, project};
use rustryx_core::audit::ActorRef;
use rustryx_core::error::{MutationError, PolicyViolation};
use rustryx_core::ids::{AssetId, RepositoryId};
use rustryx_core::model::{NewAssetLink, WriteOptions};
use rustryx_core::quota::QuotaScope;

/// Two repositories of one project.
struct Setup {
    env: Env,
    repo: RepositoryId,
    sibling: RepositoryId,
    project: QuotaScope,
}

impl Setup {
    async fn new() -> Self {
        let env = env();
        let owner = project(&env.store, "web").await.id;
        let repo = hosted(&env.store, "one").await.id;
        let sibling = hosted(&env.store, "two").await.id;
        for id in [repo, sibling] {
            let projects = env.store.projects();
            projects.attach_repository(owner, id).await.unwrap();
        }
        Self {
            env,
            repo,
            sibling,
            project: QuotaScope::Project(owner),
        }
    }

    fn scopes(&self) -> [QuotaScope; 2] {
        [QuotaScope::Repository(self.repo), self.project]
    }

    async fn limit(&self, scope: QuotaScope, bytes: u64) {
        let (quotas, actor) = (self.env.store.quotas(), ActorRef::system("test"));
        let set = quotas.set_limit(scope, Some(bytes), 80, None, &actor).await;
        set.unwrap();
    }

    async fn used(&self, scope: QuotaScope) -> u64 {
        let usage = self.env.store.quotas().get(scope).await.unwrap();
        usage.unwrap().used_bytes
    }

    async fn write(
        &self,
        repo: RepositoryId,
        path: &str,
        size: usize,
        replaces: Option<AssetId>,
    ) -> Result<AssetId, MutationError> {
        let options = WriteOptions::new().with_replaces(replaces);
        let new = asset(repo, path, &vec![0; size]);
        let done = self.env.store.assets().publish_with(&new, &options).await?;
        Ok(done.asset.id)
    }

    /// Points `path` at the content of `of`.
    async fn link(
        &self,
        path: &str,
        of: AssetId,
        replaces: Option<AssetId>,
    ) -> Result<AssetId, MutationError> {
        let assets = self.env.store.assets();
        let blob = assets.get(of).await.unwrap().unwrap().blob_id;
        let link = NewAssetLink::new(self.repo, path, "text/plain", blob);
        let options = WriteOptions::new().with_replaces(replaces);
        Ok(assets.link(&link, &options).await?.asset.id)
    }

    async fn delete(&self, repo: RepositoryId, path: &str) {
        let assets = self.env.store.assets();
        assets.delete_by_path(repo, path).await.unwrap();
    }
}

/// `(limit, used, requested)` of a refusal by the quota.
fn refused(result: Result<AssetId, MutationError>) -> (u64, u64, u64) {
    match result {
        Err(MutationError::Violation(PolicyViolation::QuotaExceeded(over))) => {
            (over.limit_bytes, over.used_bytes, over.requested_bytes)
        }
        other => panic!("a full quota expected, got {other:?}"),
    }
}

#[tokio::test]
async fn the_replaced_file_makes_the_room_for_its_successor() {
    for pick in 0..2 {
        let s = Setup::new().await;
        let scope = s.scopes()[pick];
        s.write(s.repo, "keep", 60, None).await.unwrap();
        let old = s.write(s.repo, "old", 40, None).await.unwrap();
        s.limit(scope, 100).await;
        assert_eq!(
            refused(s.write(s.repo, "new", 40, None).await),
            (100, 100, 40)
        );
        assert_eq!(
            refused(s.write(s.repo, "new", 41, Some(old)).await),
            (100, 100, 1)
        );
        s.write(s.repo, "new", 40, Some(old)).await.unwrap();
        assert_eq!(s.used(scope).await, 140, "both files count until one goes");
        s.delete(s.repo, "old").await;
        assert_eq!(s.used(scope).await, 100);
    }
}

#[tokio::test]
async fn a_successor_no_larger_than_the_file_passes_a_limit_below_the_usage() {
    for pick in 0..2 {
        let s = Setup::new().await;
        s.write(s.repo, "keep", 60, None).await.unwrap();
        let old = s.write(s.repo, "old", 40, None).await.unwrap();
        s.limit(s.scopes()[pick], 10).await;
        assert_eq!(
            refused(s.write(s.repo, "new", 41, Some(old)).await),
            (10, 100, 1)
        );
        s.write(s.repo, "new", 40, Some(old)).await.unwrap();
    }
}

#[tokio::test]
async fn must_not_credit_an_asset_that_is_not_in_the_repository_of_the_write() {
    for pick in 0..2 {
        let s = Setup::new().await;
        let foreign = s.write(s.sibling, "old", 40, None).await.unwrap();
        let gone = s.write(s.repo, "gone", 40, None).await.unwrap();
        s.delete(s.repo, "gone").await;
        s.write(s.repo, "keep", 60, None).await.unwrap();
        let scope = s.scopes()[pick];
        // The project counts the file of the other repository too.
        let full = if pick == 0 { 60 } else { 100 };
        s.limit(scope, full).await;
        for id in [foreign, gone, AssetId::generate()] {
            let over = refused(s.write(s.repo, "new", 40, Some(id)).await);
            assert_eq!(over, (full, full, 40));
        }
    }
}

#[tokio::test]
async fn must_not_credit_content_that_another_asset_shares() {
    for pick in 0..2 {
        let s = Setup::new().await;
        let old = s.write(s.repo, "old", 40, None).await.unwrap();
        s.link("copy", old, None).await.unwrap();
        s.limit(s.scopes()[pick], 40).await;
        assert_eq!(
            refused(s.write(s.repo, "new", 40, Some(old)).await),
            (40, 40, 40)
        );
    }
}

/// A file at the written path is replaced by the write itself, and that is credited once.
#[tokio::test]
async fn must_not_credit_the_asset_at_the_written_path_twice() {
    for pick in 0..2 {
        let s = Setup::new().await;
        s.write(s.repo, "keep", 60, None).await.unwrap();
        let old = s.write(s.repo, "old", 40, None).await.unwrap();
        s.limit(s.scopes()[pick], 100).await;
        assert_eq!(
            refused(s.write(s.repo, "old", 41, Some(old)).await),
            (100, 100, 1)
        );
        s.write(s.repo, "old", 40, Some(old)).await.unwrap();
    }
}

#[tokio::test]
async fn link_takes_the_option_too() {
    for pick in 0..2 {
        let s = Setup::new().await;
        let old = s.write(s.repo, "old", 40, None).await.unwrap();
        let next = s.write(s.repo, "next", 40, None).await.unwrap();
        let blob = {
            let assets = s.env.store.assets();
            assets.get(next).await.unwrap().unwrap().blob_id
        };
        s.delete(s.repo, "next").await;
        s.limit(s.scopes()[pick], 40).await;
        let assets = s.env.store.assets();
        let link = NewAssetLink::new(s.repo, "new", "text/plain", blob);
        let plain = assets.link(&link, &WriteOptions::new()).await;
        assert_eq!(refused(plain.map(|done| done.asset.id)), (40, 40, 40));
        // The content of the named asset itself adds nothing and frees nothing.
        s.link("same", old, Some(old)).await.unwrap();
        s.delete(s.repo, "same").await;
        let options = WriteOptions::new().with_replaces(Some(old));
        assets.link(&link, &options).await.unwrap();
    }
}

/// The store cannot see whether the named asset goes. A growing write is held by the limit all
/// the same, a write that does not grow is not: this is why one asset is named with one write.
#[tokio::test]
async fn a_file_that_stays_is_credited_to_every_write_that_names_it() {
    let s = Setup::new().await;
    let old = s.write(s.repo, "old", 40, None).await.unwrap();
    s.limit(QuotaScope::Repository(s.repo), 100).await;
    s.write(s.repo, "a", 45, Some(old)).await.unwrap();
    s.write(s.repo, "b", 45, Some(old)).await.unwrap();
    assert_eq!(
        refused(s.write(s.repo, "c", 45, Some(old)).await),
        (100, 130, 5)
    );
    s.write(s.repo, "c", 40, Some(old)).await.unwrap();
}
