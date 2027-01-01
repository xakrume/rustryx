//! The runner and the starter over the in memory store: what a run counts, what it deletes
//! and in which order.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rustryx_core::error::BlobError;
use rustryx_core::identity::Principal;
use rustryx_core::ids::{BlobId, BlobStoreId, GcRunId};
use rustryx_core::lifecycle::{GcOptions, GcRun};
use rustryx_core::model::{BlobRecord, NewAssetLink, RepoFormat, RepoType, WriteOptions};
use rustryx_core::ports::{
    AssetRepo, BlobKey, BlobRepo, GcRunRepo, LockBackend, PageRequest, RepositoryRepo,
};
use rustryx_core::tasks::{TaskRunStatus, TaskTrigger};
use rustryx_observability::MetricsHandle;
use rustryx_testkit::fixtures;
use rustryx_testkit::{FixedClock, MemAuditSink, MemLockBackend, MemStore};
use serde_json::json;
use time::OffsetDateTime;
use time::macros::datetime;

use super::start::{GcStarter, StartBody};
use super::{GcRunner, LOCK_KEY, ObjectStores};

const NOW: OffsetDateTime = datetime!(2026-10-24 09:00:00 UTC);
const DAY: u64 = 86_400;

/// Records object deletes and checks, at each delete, that the row is already gone and what
/// the run had counted by then.
struct Objects {
    store: Arc<MemStore>,
    runs: Arc<MemStore>,
    ids: Mutex<HashMap<String, BlobId>>,
    deleted: Mutex<Vec<String>>,
    object_before_row: Mutex<Vec<String>>,
    candidates_at_first_delete: Mutex<Option<u64>>,
    run: Mutex<Option<GcRunId>>,
    fail: Mutex<HashSet<String>>,
    stale: Mutex<Vec<String>>,
    link_on_ready: Mutex<Option<NewAssetLink>>,
    expire_on_delete: Mutex<Option<Arc<MemLockBackend>>>,
}

impl Objects {
    fn new(store: &Arc<MemStore>) -> Arc<Self> {
        Arc::new(Self {
            store: Arc::clone(store),
            runs: Arc::clone(store),
            ids: Mutex::new(HashMap::new()),
            deleted: Mutex::new(Vec::new()),
            object_before_row: Mutex::new(Vec::new()),
            candidates_at_first_delete: Mutex::new(None),
            run: Mutex::new(None),
            fail: Mutex::new(HashSet::new()),
            stale: Mutex::new(Vec::new()),
            link_on_ready: Mutex::new(None),
            expire_on_delete: Mutex::new(None),
        })
    }

    fn deleted(&self) -> Vec<String> {
        self.deleted.lock().unwrap().clone()
    }
}

#[async_trait]
impl ObjectStores for Objects {
    /// Called between the mark and the sweep: the place to simulate a link made after the
    /// mark counted the blob.
    async fn ready(&self, _: BlobStoreId) -> Result<(), BlobError> {
        let link = self.link_on_ready.lock().unwrap().take();
        if let Some(link) = link {
            self.store.link(&link, &WriteOptions::new()).await.unwrap();
        }
        Ok(())
    }

    async fn delete(&self, _: BlobStoreId, key: &BlobKey) -> Result<(), BlobError> {
        let key = key.as_str().to_owned();
        if self.stale.lock().unwrap().iter().any(|item| item == &key) {
            if self.fail.lock().unwrap().contains(&key) {
                return Err(BlobError::Unavailable("object store refused".to_owned()));
            }
            self.stale.lock().unwrap().retain(|item| item != &key);
            self.deleted.lock().unwrap().push(key);
            return Ok(());
        }
        let id = self.ids.lock().unwrap().get(&key).copied().unwrap();
        if BlobRepo::get(&*self.store, id).await.unwrap().is_some() {
            self.object_before_row.lock().unwrap().push(key.clone());
        }
        let run = *self.run.lock().unwrap();
        if let Some(run) = run {
            let counted = GcRunRepo::get(&*self.runs, run)
                .await
                .unwrap()
                .unwrap()
                .counts
                .candidates;
            self.candidates_at_first_delete
                .lock()
                .unwrap()
                .get_or_insert(counted);
        }
        if let Some(locks) = self.expire_on_delete.lock().unwrap().take() {
            locks.force_expire(LOCK_KEY);
        }
        if self.fail.lock().unwrap().contains(&key) {
            return Err(BlobError::Unavailable("object store refused".to_owned()));
        }
        self.deleted.lock().unwrap().push(key);
        Ok(())
    }

    async fn list_stale_staging(
        &self,
        _: BlobStoreId,
        _: Duration,
    ) -> Result<Vec<BlobKey>, BlobError> {
        Ok(self
            .stale
            .lock()
            .unwrap()
            .iter()
            .map(BlobKey::new)
            .collect())
    }
}

struct World {
    store: Arc<MemStore>,
    objects: Arc<Objects>,
    runner: Arc<GcRunner>,
    locks: Arc<MemLockBackend>,
    clock: Arc<FixedClock>,
}

fn world(batch_size: u32) -> World {
    let clock = Arc::new(FixedClock::new(NOW));
    let store = Arc::new(
        MemStore::new()
            .with_clock(clock.clone())
            .with_default_blob_store(),
    );
    let objects = Objects::new(&store);
    let runner = Arc::new(GcRunner {
        blobs: store.clone(),
        stores: store.clone(),
        objects: objects.clone(),
        runs: store.clone(),
        clock: clock.clone(),
        batch_size,
        metrics: MetricsHandle::new().expect("metrics"),
    });
    World {
        store,
        objects,
        runner,
        locks: Arc::new(MemLockBackend::new()),
        clock,
    }
}

impl World {
    /// A blob unreferenced since `age_days` days, `size` bytes.
    fn blob(&self, key: &str, size: usize, age_days: i64) -> BlobRecord {
        let record =
            fixtures::blob_record_at(key, &vec![b'x'; size], NOW - time::Duration::days(age_days));
        self.store.insert_blob(record.clone()).unwrap();
        self.objects
            .ids
            .lock()
            .unwrap()
            .insert(key.to_owned(), record.id);
        record
    }

    async fn repository(&self) -> rustryx_core::model::Repository {
        let repository = fixtures::repository("app", RepoFormat::Raw, RepoType::Hosted);
        RepositoryRepo::create(&*self.store, &repository)
            .await
            .unwrap();
        repository
    }

    async fn new_run(&self, dry_run: bool) -> GcRun {
        let mut options = GcOptions::new(DAY);
        options.dry_run = dry_run;
        let mut run = GcRun::new(GcRunId::generate(), TaskTrigger::Manual, options);
        run.status = TaskRunStatus::Running;
        run.started_at = Some(NOW);
        GcRunRepo::create(&*self.store, &run).await.unwrap();
        *self.objects.run.lock().unwrap() = Some(run.id);
        run
    }

    async fn execute(&self, run: &GcRun) -> GcRun {
        let lease = self
            .locks
            .try_acquire(LOCK_KEY, Duration::from_secs(60))
            .await
            .unwrap()
            .unwrap();
        self.runner.run(run.clone(), lease).await;
        assert!(!self.locks.is_held(LOCK_KEY), "the run releases its lock");
        GcRunRepo::get(&*self.store, run.id).await.unwrap().unwrap()
    }

    async fn exists(&self, record: &BlobRecord) -> bool {
        BlobRepo::get(&*self.store, record.id)
            .await
            .unwrap()
            .is_some()
    }

    async fn sample_keys(&self, run: &GcRun) -> Vec<String> {
        self.store
            .list_samples(run.id, &PageRequest::default())
            .await
            .unwrap()
            .items
            .into_iter()
            .map(|sample| sample.key)
            .collect()
    }
}

#[tokio::test]
async fn a_dry_run_counts_every_candidate_across_batches_and_deletes_nothing() {
    let world = world(2);
    let candidates: Vec<_> = (0..5)
        .map(|index| world.blob(&format!("old-{index}"), 10, 3))
        .collect();
    let young = world.blob("young", 7, 0);
    let referenced = world.blob("kept", 9, 3);
    let repository = world.repository().await;
    world
        .store
        .link(
            &NewAssetLink::new(repository.id, "kept", "t", referenced.id),
            &WriteOptions::new(),
        )
        .await
        .unwrap();

    let run = world.new_run(true).await;
    let ended = world.execute(&run).await;

    assert_eq!(ended.status, TaskRunStatus::Succeeded);
    assert_eq!(
        ended.counts.candidates, 5,
        "all five, not just the first page"
    );
    assert_eq!(ended.counts.bytes_candidates, 50);
    assert_eq!(ended.counts.deleted, 0);
    assert_eq!(
        ended.per_store,
        json!([{ "blob_store": "default", "candidates": 5, "bytes": 50 }])
    );
    assert!(world.objects.deleted().is_empty(), "no object deleted");
    for record in candidates.iter().chain([&young, &referenced]) {
        assert!(world.exists(record).await, "no row deleted");
    }
    let mut sampled = world.sample_keys(&run).await;
    sampled.sort();
    assert_eq!(sampled, ["old-0", "old-1", "old-2", "old-3", "old-4"]);
}

#[tokio::test]
async fn a_real_run_counts_first_then_deletes_rows_before_objects_and_only_unreferenced() {
    let world = world(2);
    let candidates: Vec<_> = (0..3)
        .map(|index| world.blob(&format!("old-{index}"), 4, 3))
        .collect();
    let young = world.blob("young", 7, 0);
    let referenced = world.blob("kept", 9, 3);
    let repository = world.repository().await;
    world
        .store
        .link(
            &NewAssetLink::new(repository.id, "kept", "t", referenced.id),
            &WriteOptions::new(),
        )
        .await
        .unwrap();

    let run = world.new_run(false).await;
    let ended = world.execute(&run).await;

    assert_eq!(ended.status, TaskRunStatus::Succeeded);
    assert_eq!(
        *world.objects.candidates_at_first_delete.lock().unwrap(),
        Some(3),
        "the whole count is stored before the first delete"
    );
    assert!(
        world.objects.object_before_row.lock().unwrap().is_empty(),
        "an object is deleted only after its row"
    );
    assert_eq!((ended.counts.candidates, ended.counts.deleted), (3, 3));
    assert_eq!(ended.counts.bytes_deleted, 12);
    for record in &candidates {
        assert!(!world.exists(record).await);
    }
    let mut deleted = world.objects.deleted();
    deleted.sort();
    assert_eq!(deleted, ["old-0", "old-1", "old-2"]);
    assert!(world.exists(&young).await, "too young");
    assert!(world.exists(&referenced).await, "referenced");
}

#[tokio::test]
async fn a_blob_linked_after_the_mark_keeps_its_row_and_its_object() {
    let world = world(10);
    let revived = world.blob("revived", 5, 3);
    let gone = world.blob("gone", 6, 3);
    let repository = world.repository().await;
    *world.objects.link_on_ready.lock().unwrap() =
        Some(NewAssetLink::new(repository.id, "revived", "t", revived.id));

    let run = world.new_run(false).await;
    let ended = world.execute(&run).await;

    assert_eq!(ended.counts.candidates, 2, "the mark counted both");
    assert_eq!(ended.counts.deleted, 1);
    assert_eq!(ended.counts.failed, 0, "kept is not a failure");
    assert!(world.exists(&revived).await);
    assert!(!world.exists(&gone).await);
    assert_eq!(world.objects.deleted(), ["gone"]);
}

#[tokio::test]
async fn a_failed_object_delete_is_counted_and_fails_the_run() {
    let world = world(10);
    world.blob("stuck", 5, 3);
    world.blob("fine", 6, 3);
    world
        .objects
        .fail
        .lock()
        .unwrap()
        .insert("stuck".to_owned());

    let run = world.new_run(false).await;
    let ended = world.execute(&run).await;

    assert_eq!(ended.status, TaskRunStatus::Failed);
    assert_eq!((ended.counts.deleted, ended.counts.failed), (1, 1));
}

#[tokio::test]
async fn a_stop_request_ends_the_run_before_the_next_batch() {
    let world = world(1);
    let first = world.blob("a", 1, 3);
    let second = world.blob("b", 1, 3);
    let run = world.new_run(false).await;
    assert!(world.store.request_stop(run.id).await.unwrap());

    let ended = world.execute(&run).await;

    assert_eq!(ended.status, TaskRunStatus::Cancelled);
    assert!(ended.stop_requested);
    assert!(world.exists(&first).await && world.exists(&second).await);
    assert!(world.objects.deleted().is_empty());
}

#[tokio::test]
async fn a_lost_lock_abandons_the_run() {
    let world = world(1);
    let record = world.blob("a", 1, 3);
    let run = world.new_run(false).await;
    let lease = world
        .locks
        .try_acquire(LOCK_KEY, Duration::from_secs(60))
        .await
        .unwrap()
        .unwrap();
    assert!(world.locks.force_expire(LOCK_KEY));

    world.runner.run(run.clone(), lease).await;

    let ended = GcRunRepo::get(&*world.store, run.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ended.status, TaskRunStatus::Abandoned);
    assert!(world.exists(&record).await);
}

#[tokio::test]
async fn a_lock_lost_inside_a_long_batch_stops_the_sweep_at_the_next_renewal() {
    let world = world(100);
    for index in 0..40 {
        world.blob(&format!("b-{index:02}"), 1, 3);
    }
    *world.objects.expire_on_delete.lock().unwrap() = Some(world.locks.clone());
    let run = world.new_run(false).await;
    let lease = world
        .locks
        .try_acquire(LOCK_KEY, Duration::from_secs(60))
        .await
        .unwrap()
        .unwrap();

    world.runner.run(run.clone(), lease).await;

    let ended = GcRunRepo::get(&*world.store, run.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ended.status, TaskRunStatus::Abandoned);
    assert_eq!(ended.counts.candidates, 40);
    assert_eq!(
        ended.counts.deleted,
        u64::try_from(super::RENEW_EVERY).unwrap(),
        "the first chunk finished, the renewal before the second one failed"
    );
}

// starting a run

fn admin() -> Principal {
    let mut principal = fixtures::principal_with_roles(&["admin"]);
    principal.user_id = Some(rustryx_core::ids::UserId::generate());
    principal
}

fn starter(world: &World, audit: &MemAuditSink) -> GcStarter {
    GcStarter {
        runner: Arc::clone(&world.runner),
        runs: world.store.clone(),
        locks: world.locks.clone(),
        lock_ttl: Duration::from_secs(60),
        audit: Arc::new(audit.clone()),
        clock: world.clock.clone(),
        min_age_secs: DAY,
        enabled: true,
        config: world.store.clone(),
    }
}

fn body(json: serde_json::Value) -> StartBody {
    serde_json::from_value(json).unwrap()
}

async fn finished(world: &World, id: GcRunId) -> GcRun {
    for _ in 0..200 {
        let run = GcRunRepo::get(&*world.store, id).await.unwrap().unwrap();
        if run.finished_at.is_some() {
            return run;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("the run did not finish");
}

#[test]
fn an_empty_body_asks_for_a_dry_run_with_two_workers() {
    let parsed = body(json!({}));
    assert!(parsed.dry_run, "deleting must be asked for");
    assert!(!parsed.delete_untagged);
    assert_eq!(parsed.workers, 2);
    assert!(serde_json::from_value::<StartBody>(json!({ "min_age": 1 })).is_err());
}

#[tokio::test]
async fn an_empty_start_runs_a_dry_run_that_deletes_nothing() {
    let world = world(10);
    let record = world.blob("old", 3, 3);
    let audit = MemAuditSink::new();
    let starter = starter(&world, &audit);

    let run = starter.start(&admin(), &body(json!({}))).await.unwrap();
    let ended = finished(&world, run.id).await;

    assert!(ended.options.dry_run);
    assert_eq!(ended.trigger, TaskTrigger::Manual);
    assert!(ended.requested_by.is_some());
    assert_eq!(ended.counts.candidates, 1);
    assert!(world.exists(&record).await);
    let events = audit.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "gc.start");
}

#[tokio::test]
async fn refused_options_do_not_start_a_run() {
    let world = world(10);
    let audit = MemAuditSink::new();
    let starter = starter(&world, &audit);

    for refused in [
        json!({ "delete_untagged": true }),
        json!({ "workers": 0 }),
        json!({ "workers": 9 }),
    ] {
        let error = starter.start(&admin(), &body(refused)).await.unwrap_err();
        assert_eq!(error.status(), http::StatusCode::BAD_REQUEST);
    }
    assert!(audit.events().is_empty());
    assert!(!world.locks.is_held(LOCK_KEY));
}

#[tokio::test]
async fn one_manual_run_per_minute_and_none_while_another_holds_the_lock() {
    let world = world(10);
    let audit = MemAuditSink::new();
    let starter = starter(&world, &audit);

    let held = world
        .locks
        .try_acquire(LOCK_KEY, Duration::from_secs(60))
        .await
        .unwrap()
        .unwrap();
    let busy = starter.start(&admin(), &body(json!({}))).await.unwrap_err();
    assert_eq!(busy.status(), http::StatusCode::CONFLICT);
    assert_eq!(busy.code(), "run_in_progress");
    held.release().await.unwrap();

    let first = starter.start(&admin(), &body(json!({}))).await.unwrap();
    finished(&world, first.id).await;
    let limited = starter.start(&admin(), &body(json!({}))).await.unwrap_err();
    assert_eq!(limited.status(), http::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.code(), "rate_limited");

    world.clock.advance(Duration::from_secs(61));
    let again = starter.start(&admin(), &body(json!({}))).await.unwrap();
    finished(&world, again.id).await;
}

#[tokio::test]
async fn a_scheduled_run_skips_when_gc_is_disabled() {
    let world = world(10);
    let audit = MemAuditSink::new();
    let mut starter = starter(&world, &audit);
    starter.enabled = false;

    let outcome = starter.run_scheduled(false).await.unwrap();
    assert!(outcome.skipped);
    assert_eq!(outcome.summary["reason"], "gc disabled");
    assert!(audit.events().is_empty());
}

#[tokio::test]
async fn a_real_run_deletes_stale_staging_and_a_dry_run_leaves_it() {
    let world = world(10);
    world
        .objects
        .stale
        .lock()
        .unwrap()
        .push("_staging/uploads/abcd".to_owned());

    let dry = world.new_run(true).await;
    let ended = world.execute(&dry).await;
    assert_eq!(ended.status, TaskRunStatus::Succeeded);
    assert!(world.objects.deleted().is_empty());
    assert_eq!(
        world.objects.stale.lock().unwrap().as_slice(),
        ["_staging/uploads/abcd"]
    );

    let run = world.new_run(false).await;
    let ended = world.execute(&run).await;
    assert_eq!(ended.status, TaskRunStatus::Succeeded);
    assert_eq!(world.objects.deleted(), ["_staging/uploads/abcd"]);
    assert!(world.objects.stale.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_failed_staging_delete_fails_the_run() {
    let world = world(10);
    world
        .objects
        .stale
        .lock()
        .unwrap()
        .push("_staging/uploads/stuck".to_owned());
    world
        .objects
        .fail
        .lock()
        .unwrap()
        .insert("_staging/uploads/stuck".to_owned());

    let run = world.new_run(false).await;
    let ended = world.execute(&run).await;
    assert_eq!(ended.status, TaskRunStatus::Failed);
    assert_eq!(ended.counts.failed, 1);
    assert_eq!(
        world.objects.stale.lock().unwrap().as_slice(),
        ["_staging/uploads/stuck"]
    );
}
