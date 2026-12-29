//! `WriteOptions::replaces`: the quota leaves out the asset that the caller deletes after the
//! write. The cases are those of `store_quota_replaces.rs` in `rustryx-testkit`.

use rustryx_core::audit::ActorRef;
use rustryx_core::error::{MutationError, PolicyViolation};
use rustryx_core::ids::{AssetId, BlobStoreId, RepositoryId};
use rustryx_core::model::{BlobRecord, NewAssetLink, WriteOptions};
use rustryx_core::ports::{AssetRepo, BlobRepo, QuotaRepo, RepositoryRepo};
use rustryx_core::quota::QuotaScope;
use rustryx_db::PgStore;
use rustryx_db::repos::quota::PgQuotaRepo;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::fixtures::{blob, hosted_repository, new_asset, seed_repository, unique};
use crate::support::TestDb;

/// Two repositories of one project.
struct Setup {
    store: PgStore,
    blobs: BlobStoreId,
    repo: RepositoryId,
    sibling: RepositoryId,
    project: Uuid,
    _db: TestDb,
}

impl Setup {
    async fn new() -> Self {
        let db = TestDb::new().await;
        let store = db.store().await;
        let (bs, repo) = seed_repository(&store).await;
        let sibling = hosted_repository(&unique("repo"), bs.id);
        store.repositories.create(&sibling).await.unwrap();
        let project = Uuid::now_v7();
        sqlx::query("INSERT INTO projects (id, name) VALUES ($1, 'web')")
            .bind(project)
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("UPDATE repositories SET project_id = $1")
            .bind(project)
            .execute(store.pool())
            .await
            .unwrap();
        Self {
            store,
            blobs: bs.id,
            repo: repo.id,
            sibling: sibling.id,
            project,
            _db: db,
        }
    }

    fn scopes(&self) -> [QuotaScope; 2] {
        [
            QuotaScope::Repository(self.repo),
            QuotaScope::Project(self.project.into()),
        ]
    }

    async fn limit(&self, scope: QuotaScope, bytes: i64) {
        match scope {
            QuotaScope::Repository(id) => {
                sqlx::query("UPDATE repositories SET quota_bytes = $2 WHERE id = $1")
                    .bind(id.as_uuid())
                    .bind(bytes)
                    .execute(self.store.pool())
                    .await
                    .unwrap();
            }
            QuotaScope::Project(_) => {
                let limit = u64::try_from(bytes).unwrap();
                PgQuotaRepo::new(self.store.pool().clone())
                    .set_limit(scope, Some(limit), 80, None, &ActorRef::system("test"))
                    .await
                    .unwrap();
            }
        }
    }

    /// Distinct blob bytes of the two repositories.
    async fn used(&self) -> u64 {
        let mut sum = 0;
        for id in [self.repo, self.sibling] {
            let used = self.store.blobs.used_bytes_by_repository(id).await;
            sum += used.unwrap();
        }
        sum
    }

    /// What the last write to a project with a limit stored.
    async fn counter(&self) -> i64 {
        sqlx::query_scalar("SELECT used_bytes FROM quota_usage WHERE scope_id = $1")
            .bind(self.project)
            .fetch_one(self.store.pool())
            .await
            .unwrap()
    }

    async fn write(
        &self,
        repo: RepositoryId,
        path: &str,
        size: u64,
        replaces: Option<AssetId>,
    ) -> Result<AssetId, MutationError> {
        let options = WriteOptions::new().with_replaces(replaces);
        let new = new_asset(repo, path, blob(self.blobs, size));
        let done = self.store.assets.publish_with(&new, &options).await?;
        Ok(done.asset.id)
    }

    /// A blob that no asset holds yet.
    async fn loose(&self, size: u64) -> BlobRecord {
        let record = blob(self.blobs, size);
        self.store.blobs.insert(&record).await.unwrap();
        record
    }

    async fn link(
        &self,
        path: &str,
        blob: rustryx_core::ids::BlobId,
        replaces: Option<AssetId>,
    ) -> Result<AssetId, MutationError> {
        let link = NewAssetLink::new(self.repo, path, "text/plain", blob);
        let options = WriteOptions::new().with_replaces(replaces);
        Ok(self.store.assets.link(&link, &options).await?.asset.id)
    }

    async fn blob_of(&self, asset: AssetId) -> rustryx_core::ids::BlobId {
        let found = self.store.assets.get(asset).await.unwrap();
        found.unwrap().blob_id
    }

    async fn delete(&self, path: &str) {
        let gone = self.store.assets.delete_by_path(self.repo, path).await;
        gone.unwrap();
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

#[tokio::test(flavor = "multi_thread")]
async fn the_replaced_file_makes_the_room_for_its_successor() {
    for pick in 0..2 {
        let s = Setup::new().await;
        s.write(s.repo, "keep", 60, None).await.unwrap();
        let old = s.write(s.repo, "old", 40, None).await.unwrap();
        s.limit(s.scopes()[pick], 100).await;
        assert_eq!(
            refused(s.write(s.repo, "new", 40, None).await),
            (100, 100, 40)
        );
        assert_eq!(
            refused(s.write(s.repo, "new", 41, Some(old)).await),
            (100, 100, 1)
        );
        s.write(s.repo, "new", 40, Some(old)).await.unwrap();
        assert_eq!(s.used().await, 140, "both files count until one goes");
        if pick == 1 {
            assert_eq!(s.counter().await, 140, "the counter is the real sum");
        }
        s.delete("old").await;
        assert_eq!(s.used().await, 100);
    }
}

#[tokio::test(flavor = "multi_thread")]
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

#[tokio::test(flavor = "multi_thread")]
async fn must_not_credit_an_asset_that_is_not_in_the_repository_of_the_write() {
    for pick in 0..2 {
        let s = Setup::new().await;
        let foreign = s.write(s.sibling, "old", 40, None).await.unwrap();
        let gone = s.write(s.repo, "gone", 40, None).await.unwrap();
        s.delete("gone").await;
        s.write(s.repo, "keep", 60, None).await.unwrap();
        // The project counts the file of the other repository too.
        let full = if pick == 0 { 60 } else { 100 };
        s.limit(s.scopes()[pick], full).await;
        let full = u64::try_from(full).unwrap();
        for id in [foreign, gone, AssetId::generate()] {
            let over = refused(s.write(s.repo, "new", 40, Some(id)).await);
            assert_eq!(over, (full, full, 40));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_credit_content_that_another_asset_shares() {
    for pick in 0..2 {
        let s = Setup::new().await;
        let old = s.write(s.repo, "old", 40, None).await.unwrap();
        s.link("copy", s.blob_of(old).await, None).await.unwrap();
        s.limit(s.scopes()[pick], 40).await;
        assert_eq!(
            refused(s.write(s.repo, "new", 40, Some(old)).await),
            (40, 40, 40)
        );
    }
}

/// A file at the written path is replaced by the write itself, and that is credited once.
#[tokio::test(flavor = "multi_thread")]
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

#[tokio::test(flavor = "multi_thread")]
async fn link_takes_the_option_too() {
    for pick in 0..2 {
        let s = Setup::new().await;
        let old = s.write(s.repo, "old", 40, None).await.unwrap();
        let next = s.loose(40).await.id;
        s.limit(s.scopes()[pick], 40).await;
        assert_eq!(refused(s.link("new", next, None).await), (40, 40, 40));
        // The content of the named asset itself adds nothing and frees nothing.
        let same = s.blob_of(old).await;
        s.link("same", same, Some(old)).await.unwrap();
        s.delete("same").await;
        s.link("new", next, Some(old)).await.unwrap();
    }
}

/// The transaction cannot see whether the named asset goes. A growing write is held by the limit
/// all the same, a write that does not grow is not: this is why one asset is named with one write.
#[tokio::test(flavor = "multi_thread")]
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

/// Writers at the limit that name one file, all larger than it: only as many get through as fit
/// without the file, whatever the order.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_writers_that_name_one_file_share_its_room() {
    for pick in 0..2 {
        for (writers, room, expected) in [(2, 0, 1), (12, 135, 4)] {
            let s = Setup::new().await;
            s.write(s.repo, "keep", 55, None).await.unwrap();
            let old = s.write(s.repo, "old", 40, None).await.unwrap();
            s.limit(s.scopes()[pick], 100 + room).await;
            let mut tasks = JoinSet::new();
            for i in 0..writers {
                let assets = s.store.assets.clone();
                let new = new_asset(s.repo, &format!("p{i}"), blob(s.blobs, 45));
                let options = WriteOptions::new().with_replaces(Some(old));
                tasks.spawn(async move { assets.publish_with(&new, &options).await });
            }
            let mut wins = 0;
            while let Some(done) = tasks.join_next().await {
                match done.unwrap() {
                    Ok(_) => wins += 1,
                    Err(MutationError::Violation(PolicyViolation::QuotaExceeded(_))) => {}
                    Err(other) => panic!("{other:?}"),
                }
            }
            assert_eq!(wins, expected, "{writers} writers");
            let written = 45 * u64::try_from(expected).unwrap();
            assert_eq!(s.used().await, 95 + written);
        }
    }
}

/// The delete of the named asset runs next to the write. Whichever comes first, the room is given
/// once: the sum without the file never passes the limit.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_of_the_named_file_during_the_write_does_not_credit_it_twice() {
    for pick in 0..2 {
        let s = Setup::new().await;
        s.write(s.repo, "keep", 60, None).await.unwrap();
        s.limit(s.scopes()[pick], 100).await;
        for round in 0..20 {
            let path = format!("old{round}");
            let old = s.write(s.repo, &path, 40, None).await.unwrap();
            let (first, second) = tokio::join!(
                s.write(s.repo, "new", 41, Some(old)),
                s.store.assets.delete_by_path(s.repo, &path),
            );
            second.unwrap();
            assert_eq!(refused(first).0, 100);
            assert_eq!(s.used().await, 60);
        }
    }
}
