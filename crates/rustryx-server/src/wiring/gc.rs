//! A blob garbage collection run: count first, then delete only what nothing references.
//!
//! The run has two passes over one cutoff, fixed when the run starts (`started_at` minus the
//! run's minimum age):
//!
//! 1. **Mark.** Pages through the unreferenced blobs of every concrete store with a keyset
//!    cursor, counts candidates and bytes per store, keeps a sample of 1000 and persists the
//!    counts. A dry run ends here: it deletes nothing, and the candidates endpoint shows the
//!    sample.
//! 2. **Sweep** (real runs only). Pages through the same listing again and, for each blob,
//!    calls `BlobRepo::delete_if_unreferenced`, which locks the row, re-checks age and
//!    references and deletes the ROW. Only after it answers `true` is the OBJECT deleted. A
//!    blob that gained a reference after the mark is kept. A failed object delete after the
//!    row commit is an orphan object: counted as failed and as `blob_orphan_leak_total`.
//! 3. **Staging.** After the blob sweep, stale staging files and abandoned resumable
//!    sessions older than the same minimum age are listed and deleted.
//!
//! A stop request and the run lock are checked before every batch of both passes. A run
//! starts through `POST /api/v1/gc/runs` or through the `blob_gc` task handler.

pub(super) mod start;

use std::sync::Arc;

use async_trait::async_trait;
use futures::{StreamExt, stream};
use rustryx_blob::BlobStoreRegistry;
use rustryx_core::error::{BlobError, StoreError};
use rustryx_core::ids::BlobStoreId;
use rustryx_core::lifecycle::{GcCounts, GcRun, GcSample};
use rustryx_core::model::{BlobStoreDef, BlobStoreKind};
use rustryx_core::ports::{
    BlobKey, BlobRepo, BlobStoreRepo, Clock, GcRunRepo, LockGuard, UnreferencedBlob,
    UnreferencedCursor,
};
use rustryx_core::tasks::TaskRunStatus;
use rustryx_observability::MetricsHandle;
use rustryx_observability::names::BLOB_ORPHAN_LEAK_TOTAL;
use serde_json::{Value, json};
use time::OffsetDateTime;

#[cfg(test)]
mod tests;

/// Lock that allows one run at a time across the cluster (a fixed name, never user input).
pub(crate) const LOCK_KEY: &str = "task:blob_gc";
/// Sweeps between two lock renewals inside a batch. At the default 30 s lock and two workers
/// this leaves each delete a quarter of a second against a slow object store.
const RENEW_EVERY: usize = 32;
/// Rows of the dry run report kept per run.
pub(crate) const SAMPLE_LIMIT: usize = 1000;

/// The object side of a sweep: where the bytes of a blob row live.
#[async_trait]
pub trait ObjectStores: Send + Sync {
    /// Whether the store can be opened. Checked before any row of it is deleted, so an
    /// unusable store loses no rows and leaks no objects.
    async fn ready(&self, store: BlobStoreId) -> Result<(), BlobError>;
    /// Deletes one object. Deleting a missing key succeeds.
    async fn delete(&self, store: BlobStoreId, key: &BlobKey) -> Result<(), BlobError>;
    /// Staging files and abandoned resumable sessions older than `min_age`.
    async fn list_stale_staging(
        &self,
        store: BlobStoreId,
        min_age: std::time::Duration,
    ) -> Result<Vec<BlobKey>, BlobError>;
}

#[async_trait]
impl ObjectStores for BlobStoreRegistry {
    async fn ready(&self, store: BlobStoreId) -> Result<(), BlobError> {
        self.store_by_id(store)
            .await
            .map(|_| ())
            .map_err(Into::into)
    }

    async fn delete(&self, store: BlobStoreId, key: &BlobKey) -> Result<(), BlobError> {
        self.store_by_id(store).await?.delete(key).await
    }

    async fn list_stale_staging(
        &self,
        store: BlobStoreId,
        min_age: std::time::Duration,
    ) -> Result<Vec<BlobKey>, BlobError> {
        self.store_by_id(store)
            .await?
            .list_stale_staging(min_age)
            .await
    }
}

/// Executes runs. Shared by every run the node starts.
pub struct GcRunner {
    /// Blob rows.
    pub blobs: Arc<dyn BlobRepo>,
    /// Store definitions: which stores a run covers and their names.
    pub stores: Arc<dyn BlobStoreRepo>,
    /// Object deletes.
    pub objects: Arc<dyn ObjectStores>,
    /// Run history, counters, samples and stop requests.
    pub runs: Arc<dyn GcRunRepo>,
    /// Wall clock for the end time.
    pub clock: Arc<dyn Clock>,
    /// Blobs per batch (`gc.batch_size`).
    pub batch_size: u32,
    /// Where a leaked object is counted.
    pub metrics: MetricsHandle,
}

/// Running totals of one run.
#[derive(Debug, Default)]
struct Tally {
    counts: GcCounts,
    per_store: Vec<StoreTally>,
    samples: Vec<GcSample>,
}

#[derive(Debug)]
struct StoreTally {
    name: String,
    candidates: u64,
    bytes: u64,
}

impl Tally {
    /// The `per_blob_store` array of the API.
    fn per_store_json(&self) -> Value {
        Value::Array(
            self.per_store
                .iter()
                .map(|store| {
                    json!({
                        "blob_store": store.name,
                        "candidates": store.candidates,
                        "bytes": store.bytes,
                    })
                })
                .collect(),
        )
    }

    fn count_candidate(&mut self, run: &GcRun, store: usize, blob: &UnreferencedBlob) {
        let size = blob.record.size_bytes;
        self.counts.examined += 1;
        self.counts.candidates += 1;
        self.counts.bytes_candidates += size;
        let entry = &mut self.per_store[store];
        entry.candidates += 1;
        entry.bytes += size;
        if self.samples.len() < SAMPLE_LIMIT {
            self.samples.push(GcSample {
                run_id: run.id,
                blob_store: entry.name.clone(),
                key: blob.record.key.clone(),
                size_bytes: size,
                orphaned_at: blob.age_start,
            });
        }
    }

    fn count_swept(&mut self, swept: Swept) {
        match swept {
            Swept::Deleted(bytes) => {
                self.counts.deleted += 1;
                self.counts.bytes_deleted += bytes;
            }
            Swept::Kept => {}
            Swept::Failed => self.counts.failed += 1,
        }
    }
}

/// What happened to one candidate in the sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Swept {
    /// Row and object are gone.
    Deleted(u64),
    /// It gained a reference or is no longer old enough: row and object stay.
    Kept,
    /// The row or the object could not be deleted.
    Failed,
}

/// Whether a pass goes on after a checkpoint.
enum Flow {
    Continue,
    Halt(TaskRunStatus),
}

impl GcRunner {
    /// Executes `run` to its end and records how it ended. The run row exists with status
    /// `Running` and `started_at` set; `lease` is the held [`LOCK_KEY`], released at the end.
    pub async fn run(&self, run: GcRun, mut lease: Box<dyn LockGuard>) {
        let status = match self.execute(&run, lease.as_mut()).await {
            Ok(status) => status,
            Err(error) => {
                tracing::error!(run = %run.id.as_uuid(), %error, "gc run failed");
                TaskRunStatus::Failed
            }
        };
        if let Err(error) = self.runs.finish(run.id, status, self.clock.now()).await {
            tracing::error!(run = %run.id.as_uuid(), %error, "could not record the end of a gc run");
        }
        if let Err(error) = lease.release().await {
            tracing::warn!(%error, "releasing the gc lock failed; it expires on its own");
        }
    }

    async fn execute(
        &self,
        run: &GcRun,
        lease: &mut dyn LockGuard,
    ) -> Result<TaskRunStatus, StoreError> {
        let cutoff = cutoff(run, self.clock.now());
        let stores = self.targets(run).await?;
        let mut tally = Tally {
            per_store: stores
                .iter()
                .map(|store| StoreTally {
                    name: store.name.clone(),
                    candidates: 0,
                    bytes: 0,
                })
                .collect(),
            ..Tally::default()
        };
        let marked = self.mark(run, &stores, cutoff, &mut tally, lease).await;
        // The sample is the report of what was counted, also when the mark stopped early.
        self.runs.save_samples(&tally.samples).await?;
        if let Flow::Halt(status) = marked? {
            return Ok(status);
        }
        if run.options.dry_run {
            return Ok(TaskRunStatus::Succeeded);
        }
        if let Flow::Halt(status) = self.sweep(run, &stores, cutoff, &mut tally, lease).await? {
            return Ok(status);
        }
        if let Flow::Halt(status) = self.sweep_staging(run, &stores, lease, &mut tally).await? {
            return Ok(status);
        }
        Ok(if tally.counts.failed > 0 {
            TaskRunStatus::Failed
        } else {
            TaskRunStatus::Succeeded
        })
    }

    /// Concrete stores the run covers. A group holds no rows of its own: every blob row
    /// names the member store that has the bytes.
    async fn targets(&self, run: &GcRun) -> Result<Vec<BlobStoreDef>, StoreError> {
        Ok(self
            .stores
            .list()
            .await?
            .into_iter()
            .filter(|store| store.kind != BlobStoreKind::Group)
            .filter(|store| run.options.blob_store.is_none_or(|only| only == store.id))
            .collect())
    }

    async fn mark(
        &self,
        run: &GcRun,
        stores: &[BlobStoreDef],
        cutoff: OffsetDateTime,
        tally: &mut Tally,
        lease: &mut dyn LockGuard,
    ) -> Result<Flow, StoreError> {
        for (index, store) in stores.iter().enumerate() {
            let mut after = None;
            loop {
                if let Flow::Halt(status) = self.checkpoint(run, lease).await? {
                    return Ok(Flow::Halt(status));
                }
                let page = self.page(store.id, cutoff, after).await?;
                let Some(last) = page.last() else { break };
                after = Some(last.cursor());
                for blob in &page {
                    tally.count_candidate(run, index, blob);
                }
                self.progress(run, tally).await?;
            }
        }
        Ok(Flow::Continue)
    }

    async fn sweep(
        &self,
        run: &GcRun,
        stores: &[BlobStoreDef],
        cutoff: OffsetDateTime,
        tally: &mut Tally,
        lease: &mut dyn LockGuard,
    ) -> Result<Flow, StoreError> {
        let workers = usize::from(run.options.workers.max(1));
        for (index, store) in stores.iter().enumerate() {
            if let Err(error) = self.objects.ready(store.id).await {
                tracing::error!(store = %store.name, %error, "gc skips a store it cannot open; no row of it was deleted");
                tally.counts.failed += tally.per_store[index].candidates;
                self.progress(run, tally).await?;
                continue;
            }
            let mut after = None;
            loop {
                if let Flow::Halt(status) = self.checkpoint(run, lease).await? {
                    return Ok(Flow::Halt(status));
                }
                let page = self.page(store.id, cutoff, after).await?;
                let Some(last) = page.last() else { break };
                after = Some(last.cursor());
                for (number, chunk) in page.chunks(RENEW_EVERY).enumerate() {
                    // A batch against a slow store can outlast the lock: renew inside it too.
                    if number > 0
                        && let Flow::Halt(status) = self.renew(run, lease).await
                    {
                        self.progress(run, tally).await?;
                        return Ok(Flow::Halt(status));
                    }
                    let swept: Vec<Swept> = stream::iter(chunk.iter().cloned())
                        .map(|blob| async move { self.sweep_one(store, &blob, cutoff).await })
                        .buffer_unordered(workers)
                        .collect()
                        .await;
                    for outcome in swept {
                        tally.count_swept(outcome);
                    }
                }
                self.progress(run, tally).await?;
            }
        }
        Ok(Flow::Continue)
    }

    /// Removes staging files and abandoned resumable sessions older than the run's
    /// minimum age. A store that cannot list them returns an empty answer; that is
    /// not treated as "none", and nothing is deleted from such a listing.
    async fn sweep_staging(
        &self,
        run: &GcRun,
        stores: &[BlobStoreDef],
        lease: &mut dyn LockGuard,
        tally: &mut Tally,
    ) -> Result<Flow, StoreError> {
        let min_age = std::time::Duration::from_secs(run.options.min_age_secs);
        for store in stores {
            if let Flow::Halt(status) = self.checkpoint(run, lease).await? {
                return Ok(Flow::Halt(status));
            }
            if let Err(error) = self.objects.ready(store.id).await {
                tracing::error!(store = %store.name, %error, "gc skips staging of a store it cannot open");
                tally.counts.failed += 1;
                continue;
            }
            let stale = match self.objects.list_stale_staging(store.id, min_age).await {
                Ok(keys) => keys,
                Err(error) => {
                    tracing::warn!(store = %store.name, %error, "gc could not list stale staging");
                    tally.counts.failed += 1;
                    continue;
                }
            };
            for key in stale {
                if let Err(error) = self.objects.delete(store.id, &key).await {
                    tracing::warn!(store = %store.name, key = key.as_str(), %error, "gc could not delete stale staging");
                    tally.counts.failed += 1;
                }
            }
        }
        self.progress(run, tally).await?;
        Ok(Flow::Continue)
    }

    /// Row first, object second: the object goes only once the row delete committed.
    async fn sweep_one(
        &self,
        store: &BlobStoreDef,
        blob: &UnreferencedBlob,
        cutoff: OffsetDateTime,
    ) -> Swept {
        let record = &blob.record;
        let key = BlobKey::new(record.key.clone());
        match self.blobs.delete_if_unreferenced(record.id, cutoff).await {
            Ok(false) => Swept::Kept,
            Err(error) => {
                tracing::warn!(blob = %record.id.as_uuid(), %error, "gc could not delete a blob row; it stays");
                Swept::Failed
            }
            Ok(true) => match self.objects.delete(store.id, &key).await {
                Ok(()) => Swept::Deleted(record.size_bytes),
                Err(error) => {
                    self.metrics
                        .counter(BLOB_ORPHAN_LEAK_TOTAL, &[])
                        .increment(1);
                    tracing::error!(store = %store.name, key = key.as_str(), %error, "gc deleted a blob row but not its object; it is now an orphan object");
                    Swept::Failed
                }
            },
        }
    }

    async fn page(
        &self,
        store: BlobStoreId,
        cutoff: OffsetDateTime,
        after: Option<UnreferencedCursor>,
    ) -> Result<Vec<UnreferencedBlob>, StoreError> {
        self.blobs
            .list_unreferenced_page(store, cutoff, after, self.batch_size.max(1))
            .await
    }

    /// Before every batch: a stop request ends the run as cancelled, a lost lock as
    /// abandoned (another node may run now, so this one must stop writing).
    async fn checkpoint(&self, run: &GcRun, lease: &mut dyn LockGuard) -> Result<Flow, StoreError> {
        if self.runs.stop_requested(run.id).await? {
            return Ok(Flow::Halt(TaskRunStatus::Cancelled));
        }
        Ok(self.renew(run, lease).await)
    }

    /// Extends the lock; a lost lock halts the run as abandoned.
    async fn renew(&self, run: &GcRun, lease: &mut dyn LockGuard) -> Flow {
        match lease.renew().await {
            Ok(true) => Flow::Continue,
            Ok(false) => {
                tracing::warn!(run = %run.id.as_uuid(), "gc lost its lock and stops");
                Flow::Halt(TaskRunStatus::Abandoned)
            }
            Err(error) => {
                tracing::warn!(run = %run.id.as_uuid(), %error, "gc could not renew its lock and stops");
                Flow::Halt(TaskRunStatus::Abandoned)
            }
        }
    }

    async fn progress(&self, run: &GcRun, tally: &Tally) -> Result<(), StoreError> {
        self.runs
            .update_progress(run.id, &tally.counts, &tally.per_store_json())
            .await
    }
}

/// The starter the operations routes use, over the node's stores and lock backend.
pub(super) fn starter(
    config: &rustryx_config::AppConfig,
    repos: &super::store::Repos,
    pool: sqlx::PgPool,
    locks: Arc<dyn rustryx_core::ports::LockBackend>,
    registry: Arc<BlobStoreRegistry>,
    metrics: &MetricsHandle,
) -> Arc<start::GcStarter> {
    let runs: Arc<dyn GcRunRepo> = Arc::new(rustryx_db::repos::gc::PgGcRunRepo::new(pool));
    let runner = Arc::new(GcRunner {
        blobs: Arc::clone(&repos.blobs),
        stores: Arc::clone(&repos.blob_stores),
        objects: registry,
        runs: Arc::clone(&runs),
        clock: Arc::clone(&repos.clock),
        batch_size: config.gc.batch_size,
        metrics: metrics.clone(),
    });
    Arc::new(start::GcStarter {
        runner,
        runs,
        locks,
        lock_ttl: config.lock.ttl(),
        audit: Arc::clone(&repos.audit),
        clock: Arc::clone(&repos.clock),
        min_age_secs: config.gc.min_age_secs,
        enabled: config.gc.enabled,
        config: Arc::clone(&repos.config),
    })
}

/// Blobs whose age started before this instant are candidates. It is fixed for the whole run.
fn cutoff(run: &GcRun, now: OffsetDateTime) -> OffsetDateTime {
    let started = run.started_at.unwrap_or(now);
    let min_age = i64::try_from(run.options.min_age_secs).unwrap_or(i64::MAX);
    started
        .checked_sub(time::Duration::seconds(min_age))
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}
