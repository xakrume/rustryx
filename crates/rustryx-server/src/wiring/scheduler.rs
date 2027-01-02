//! The schedule tick.
//!
//! Every few seconds a pass lists definitions whose `next_run_at` has arrived, moves
//! `next_run_at` with compare-and-set, and enqueues one run only when that compare-and-set
//! wins. A second node that loses does not start another copy, even after the first run
//! has already finished. If `advance` wins and `enqueue` then fails, that firing is lost
//! until the next scheduled time: that is the price of winning first. While a run is queued
//! or running, a second enqueue of the same kind and scope is refused, including after a
//! restart puts the same row back in the queue.
//!
//! After the enqueue, the same pass claims queued runs and hands each to its handler. A kind
//! with no handler is logged as an error and finished as `failed` with the reason
//! `no handler`. Five-field cron is parsed in `rustryx-tasks`.

use std::sync::Arc;
use std::time::Duration;

use rustryx_core::error::StoreError;
use rustryx_core::ports::{Clock, SystemConfigRepo, TaskDefinitionRepo, TaskRunRepo};
use rustryx_core::tasks::{NewTaskRun, Schedule, TaskOutcome, TaskRunStatus, TaskTrigger};
use rustryx_observability::{JobMetrics, JobResult, MetricsHandle};
use rustryx_tasks::{Registry, RunContext, next_after};
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;

use super::database::schema_is_serving;
use super::handlers::{self, METRIC_KINDS};
use crate::supervisor::BackgroundTask;

/// Name of the scheduler loop in metrics.
const TASK: &str = "task_scheduler";
/// Pause between passes. Short enough that a one-minute schedule is not late by a minute.
const INTERVAL: Duration = Duration::from_secs(15);
/// How long a claim is held. Heartbeats extend it while a handler runs.
const LEASE: Duration = Duration::from_mins(5);
/// How often a running handler extends its lease.
const HEARTBEAT: Duration = Duration::from_secs(10);
/// Runs recorded in one pass. The next pass continues.
const RECORD_LIMIT: u32 = 32;

/// What the schedule tick needs.
pub struct TaskScheduler {
    /// Used only to see whether `rustryx migrate` has run.
    pub pool: PgPool,
    /// Definitions and their next time.
    pub definitions: Arc<dyn TaskDefinitionRepo>,
    /// Runs.
    pub runs: Arc<dyn TaskRunRepo>,
    /// Wall clock shared with the rest of the node.
    pub clock: Arc<dyn Clock>,
    /// Where the task reports.
    pub metrics: MetricsHandle,
    /// Kind → handler.
    pub handlers: Registry,
    /// `gc.interval_secs`, used when seeding `blob_gc`.
    pub gc_interval_secs: u64,
    /// Claim owner written on runs this process holds.
    pub node_id: String,
    /// `system.read_only`: mutating kinds finish as skipped while this is frozen.
    pub config: Arc<dyn SystemConfigRepo>,
}

impl TaskScheduler {
    /// The supervised task.
    #[must_use]
    pub fn task(self) -> BackgroundTask {
        let scheduler = Arc::new(self);
        BackgroundTask::new(TASK, move |cancel| {
            let scheduler = Arc::clone(&scheduler);
            async move { scheduler.run(&cancel).await }
        })
    }

    async fn run(&self, cancel: &CancellationToken) {
        let job = self.metrics.job(TASK);
        for kind in METRIC_KINDS {
            let _ = self.metrics.job(kind);
        }
        let mut prepared = false;
        loop {
            if schema_is_serving(&self.pool).await {
                if !prepared {
                    if let Err(error) = handlers::seed(
                        self.definitions.as_ref(),
                        self.clock.now(),
                        self.gc_interval_secs,
                    )
                    .await
                    {
                        tracing::warn!(%error, "seeding built-in tasks failed");
                    } else {
                        handlers::report_missing(self.definitions.as_ref(), &self.handlers).await;
                        prepared = true;
                    }
                }
                self.pass(&job, cancel).await;
            }
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(INTERVAL) => {}
            }
        }
    }

    async fn pass(&self, job: &JobMetrics, cancel: &CancellationToken) {
        job.started();
        let now = self.clock.now();
        let result = async {
            fire_due(self.definitions.as_ref(), self.runs.as_ref(), now).await?;
            let catalog = self.definitions.list(None).await?;
            let kinds: Vec<&str> = catalog
                .iter()
                .map(|definition| definition.kind.as_str())
                .collect();
            let frozen = rustryx_api::read_only_state(self.config.as_ref())
                .await?
                .enabled;
            execute_runs(
                Arc::clone(&self.runs),
                &self.node_id,
                &kinds,
                &self.handlers,
                &self.metrics,
                cancel,
                frozen,
            )
            .await
        }
        .await;
        match result {
            Ok(_) => job.finished(JobResult::Ok),
            Err(error) => {
                tracing::warn!(error = %error, "task schedule tick failed");
                job.finished(JobResult::Error);
            }
        }
    }
}

/// Enqueues a run for each due definition that this node wins, then requeues expired leases
/// of known kinds. Returns how many new runs were inserted.
pub(crate) async fn fire_due(
    definitions: &dyn TaskDefinitionRepo,
    runs: &dyn TaskRunRepo,
    now: OffsetDateTime,
) -> Result<u32, StoreError> {
    let due = definitions.due(now, 32).await?;
    let mut started = 0u32;
    for definition in &due {
        if let Schedule::Cron { expr } = &definition.schedule
            && rustryx_tasks::Cron::parse(expr).is_err()
        {
            tracing::error!(
                kind = %definition.kind,
                name = %definition.name,
                "cron expression is not valid"
            );
            definitions
                .advance(definition.id, definition.next_run_at, None)
                .await?;
            continue;
        }
        if fire_one(definitions, runs, now, definition).await? {
            started += 1;
        }
    }
    let catalog = definitions.list(None).await?;
    let kinds: Vec<&str> = catalog
        .iter()
        .map(|definition| definition.kind.as_str())
        .collect();
    runs.reap_expired(now, &kinds).await?;
    Ok(started)
}

/// Wins the due time, then enqueues. A lost compare-and-set starts nothing.
async fn fire_one(
    definitions: &dyn TaskDefinitionRepo,
    runs: &dyn TaskRunRepo,
    now: OffsetDateTime,
    definition: &rustryx_core::tasks::TaskDefinition,
) -> Result<bool, StoreError> {
    let won = definitions
        .advance(
            definition.id,
            definition.next_run_at,
            next_after(&definition.schedule, now),
        )
        .await?;
    if !won {
        return Ok(false);
    }
    let run = NewTaskRun {
        task_id: Some(definition.id),
        kind: definition.kind.clone(),
        scope_key: definition.id.as_uuid().to_string(),
        trigger: TaskTrigger::Schedule,
        dry_run: false,
        params: definition.params.clone(),
    };
    Ok(runs.enqueue(&run).await?.is_some())
}

/// Claims queued runs of `kinds` and runs each handler. A missing handler is `failed`.
/// Returns how many results were written.
pub(crate) async fn execute_runs(
    runs: Arc<dyn TaskRunRepo>,
    node_id: &str,
    kinds: &[&str],
    registry: &Registry,
    metrics: &MetricsHandle,
    cancel: &CancellationToken,
    frozen: bool,
) -> Result<u32, StoreError> {
    if kinds.is_empty() {
        return Ok(0);
    }
    let mut recorded = 0u32;
    while recorded < RECORD_LIMIT {
        let Some(run) = runs.claim(node_id, kinds, LEASE).await? else {
            break;
        };
        let job = metrics.job(&run.kind);
        job.started();
        let outcome = run_one(Arc::clone(&runs), node_id, registry, &run, cancel, frozen).await;
        let result = match outcome.status {
            TaskRunStatus::Succeeded => JobResult::Ok,
            TaskRunStatus::Skipped => JobResult::Skipped,
            _ => JobResult::Error,
        };
        job.finished(result);
        if !runs.finish(run.id, node_id, &outcome).await? {
            break;
        }
        recorded += 1;
    }
    Ok(recorded)
}

async fn run_one(
    runs: Arc<dyn TaskRunRepo>,
    node_id: &str,
    registry: &Registry,
    run: &rustryx_core::tasks::TaskRun,
    cancel: &CancellationToken,
    frozen: bool,
) -> TaskOutcome {
    let Some(handler) = registry.get(&run.kind) else {
        tracing::error!(kind = %run.kind, run = %run.id.as_uuid(), "task kind has no handler");
        return TaskOutcome {
            status: TaskRunStatus::Failed,
            summary: serde_json::json!({"reason": "no handler"}),
            error: Some("no handler".into()),
        };
    };
    if frozen && handler.mutates_content() {
        return TaskOutcome {
            status: TaskRunStatus::Skipped,
            summary: serde_json::json!({ "reason": "read_only" }),
            error: None,
        };
    }
    let work = CancellationToken::new();
    let heartbeat = spawn_heartbeat(Arc::clone(&runs), run.id, node_id.to_owned(), work.clone());
    let cx = RunContext {
        dry_run: run.dry_run,
        params: run.params.clone(),
        cancel: work.clone(),
    };
    let mut run_fut = std::pin::pin!(handler.run(&cx));
    let mut stopping = false;
    let finished = loop {
        tokio::select! {
            result = &mut run_fut => break result,
            () = cancel.cancelled(), if !stopping => {
                stopping = true;
                work.cancel();
            }
            () = work.cancelled(), if !stopping => {
                stopping = true;
            }
        }
    };
    work.cancel();
    heartbeat.abort();
    match finished {
        Ok(success) if success.skipped => TaskOutcome {
            status: TaskRunStatus::Skipped,
            summary: success.summary,
            error: None,
        },
        Ok(success) => TaskOutcome {
            status: TaskRunStatus::Succeeded,
            summary: success.summary,
            error: None,
        },
        Err(error) => {
            let reason = truncate_error(&error.reason);
            TaskOutcome {
                status: TaskRunStatus::Failed,
                summary: serde_json::json!({ "reason": reason }),
                error: Some(reason),
            }
        }
    }
}

fn spawn_heartbeat(
    runs: Arc<dyn TaskRunRepo>,
    id: rustryx_core::ids::TaskRunId,
    node_id: String,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(HEARTBEAT) => {}
            }
            match runs.heartbeat(id, &node_id, LEASE).await {
                Ok(beat) if !beat.owned || beat.stop_requested => {
                    cancel.cancel();
                    return;
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%error, "task heartbeat failed");
                }
            }
        }
    })
}

fn truncate_error(reason: &str) -> String {
    const MAX: usize = 500;
    if reason.chars().count() <= MAX {
        reason.to_owned()
    } else {
        reason.chars().take(MAX).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use rustryx_core::ids::TaskDefinitionId;
    use rustryx_core::ports::{Clock, PageRequest, TaskDefinitionRepo, TaskRunRepo};
    use rustryx_core::tasks::{Schedule, TaskDefinition, TaskRunStatus};
    use rustryx_observability::MetricsHandle;
    use rustryx_tasks::{HandlerError, HandlerSuccess, Registry, RunContext, TaskHandler};
    use rustryx_testkit::{FixedClock, MemStore};
    use tokio_util::sync::CancellationToken;

    use rustryx_tasks::next_after;

    use super::{execute_runs, fire_due, fire_one};

    struct OkHandler;

    #[async_trait]
    impl TaskHandler for OkHandler {
        fn kind(&self) -> &'static str {
            "blob_gc"
        }

        async fn run(&self, _cx: &RunContext) -> Result<HandlerSuccess, HandlerError> {
            Ok(HandlerSuccess::done(serde_json::json!({"ok": true})))
        }
    }

    struct FailHandler;

    #[async_trait]
    impl TaskHandler for FailHandler {
        fn kind(&self) -> &'static str {
            "blob_gc"
        }

        async fn run(&self, _cx: &RunContext) -> Result<HandlerSuccess, HandlerError> {
            Err(HandlerError::new("disk full"))
        }
    }

    fn metrics() -> MetricsHandle {
        MetricsHandle::new().expect("metrics")
    }

    #[tokio::test]
    async fn a_due_interval_starts_once_and_the_next_tick_does_not() {
        let store = Arc::new(MemStore::new());
        let clock = FixedClock::default();
        let now = clock.now();
        let mut definition = TaskDefinition::new(
            TaskDefinitionId::generate(),
            "blob_gc",
            "gc",
            Schedule::Every { secs: 3600 },
            now,
        );
        definition.next_run_at = Some(now);
        store.create(&definition).await.unwrap();

        assert_eq!(
            fire_due(store.as_ref(), store.as_ref(), now).await.unwrap(),
            1
        );
        let stored = TaskDefinitionRepo::get(store.as_ref(), definition.id)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.last_run_id.is_some());
        assert_eq!(
            stored.next_run_at,
            Some(now + time::Duration::seconds(3600))
        );

        assert_eq!(
            fire_due(store.as_ref(), store.as_ref(), now).await.unwrap(),
            0
        );
        let mut registry = Registry::new();
        registry.register(Arc::new(OkHandler));
        let cancel = CancellationToken::new();
        let runs: Arc<dyn TaskRunRepo> = store.clone();
        assert_eq!(
            execute_runs(
                Arc::clone(&runs),
                "node-a",
                &["blob_gc"],
                &registry,
                &metrics(),
                &cancel,
                false,
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(
            execute_runs(
                runs,
                "node-b",
                &["blob_gc"],
                &registry,
                &metrics(),
                &cancel,
                false,
            )
            .await
            .unwrap(),
            0
        );
        let page = TaskRunRepo::list(
            store.as_ref(),
            Some(definition.id),
            &PageRequest {
                limit: 10,
                after: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].status, TaskRunStatus::Succeeded);
        assert_eq!(page.items[0].id, stored.last_run_id.unwrap());
        assert!(page.items[0].finished_at.is_some());
    }

    #[tokio::test]
    async fn a_due_cron_starts_and_gets_the_next_hour() {
        let store = MemStore::new();
        let clock = FixedClock::default();
        let now = clock.now();
        let mut definition = TaskDefinition::new(
            TaskDefinitionId::generate(),
            "audit_rotation",
            "rotation",
            Schedule::Cron {
                expr: "0 * * * *".into(),
            },
            now,
        );
        definition.next_run_at = Some(now);
        store.create(&definition).await.unwrap();

        assert_eq!(fire_due(&store, &store, now).await.unwrap(), 1);
        let stored = TaskDefinitionRepo::get(&store, definition.id)
            .await
            .unwrap()
            .unwrap();
        let next = stored.next_run_at.expect("cron gets a next time");
        assert!(next > now);
        assert_eq!(next.minute(), 0);
        assert_eq!(fire_due(&store, &store, now).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_missing_handler_fails_the_run() {
        let store = Arc::new(MemStore::new());
        let clock = FixedClock::default();
        let now = clock.now();
        let mut definition = TaskDefinition::new(
            TaskDefinitionId::generate(),
            "blob_gc",
            "gc",
            Schedule::Every { secs: 3600 },
            now,
        );
        definition.next_run_at = Some(now);
        store.create(&definition).await.unwrap();
        fire_due(store.as_ref(), store.as_ref(), now).await.unwrap();

        let registry = Registry::new();
        let cancel = CancellationToken::new();
        let runs: Arc<dyn TaskRunRepo> = store.clone();
        assert_eq!(
            execute_runs(
                runs,
                "node-a",
                &["blob_gc"],
                &registry,
                &metrics(),
                &cancel,
                false,
            )
            .await
            .unwrap(),
            1
        );
        let page = TaskRunRepo::list(
            store.as_ref(),
            Some(definition.id),
            &PageRequest {
                limit: 10,
                after: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(page.items[0].status, TaskRunStatus::Failed);
        assert_eq!(page.items[0].error.as_deref(), Some("no handler"));
    }

    #[tokio::test]
    async fn a_failed_handler_writes_failed_and_the_reason() {
        let store = Arc::new(MemStore::new());
        let clock = FixedClock::default();
        let now = clock.now();
        let mut definition = TaskDefinition::new(
            TaskDefinitionId::generate(),
            "blob_gc",
            "gc",
            Schedule::Every { secs: 3600 },
            now,
        );
        definition.next_run_at = Some(now);
        store.create(&definition).await.unwrap();
        fire_due(store.as_ref(), store.as_ref(), now).await.unwrap();

        let mut registry = Registry::new();
        registry.register(Arc::new(FailHandler));
        let cancel = CancellationToken::new();
        let runs: Arc<dyn TaskRunRepo> = store.clone();
        execute_runs(
            runs,
            "node-a",
            &["blob_gc"],
            &registry,
            &metrics(),
            &cancel,
            false,
        )
        .await
        .unwrap();
        let page = TaskRunRepo::list(
            store.as_ref(),
            Some(definition.id),
            &PageRequest {
                limit: 10,
                after: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(page.items[0].status, TaskRunStatus::Failed);
        assert_eq!(page.items[0].error.as_deref(), Some("disk full"));
    }

    #[tokio::test]
    async fn a_second_enqueue_is_refused_while_the_first_is_active() {
        let store = MemStore::new();
        let clock = FixedClock::default();
        let now = clock.now();
        let mut definition = TaskDefinition::new(
            TaskDefinitionId::generate(),
            "blob_gc",
            "gc",
            Schedule::Manual,
            now,
        );
        definition.next_run_at = None;
        store.create(&definition).await.unwrap();
        let run = rustryx_core::tasks::NewTaskRun {
            task_id: Some(definition.id),
            kind: definition.kind.clone(),
            scope_key: definition.id.as_uuid().to_string(),
            trigger: rustryx_core::tasks::TaskTrigger::Manual,
            dry_run: false,
            params: definition.params.clone(),
        };
        assert!(store.enqueue(&run).await.unwrap().is_some());
        assert!(store.enqueue(&run).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_stale_due_list_does_not_start_a_second_run() {
        let store = Arc::new(MemStore::new());
        let clock = FixedClock::default();
        let now = clock.now();
        let mut definition = TaskDefinition::new(
            TaskDefinitionId::generate(),
            "blob_gc",
            "gc",
            Schedule::Every { secs: 3600 },
            now,
        );
        definition.next_run_at = Some(now);
        store.create(&definition).await.unwrap();

        let stale = TaskDefinitionRepo::due(store.as_ref(), now, 32)
            .await
            .unwrap();
        assert_eq!(stale.len(), 1);
        assert_eq!(
            fire_due(store.as_ref(), store.as_ref(), now).await.unwrap(),
            1
        );

        let mut registry = Registry::new();
        registry.register(Arc::new(OkHandler));
        let cancel = CancellationToken::new();
        let runs: Arc<dyn TaskRunRepo> = store.clone();
        execute_runs(
            Arc::clone(&runs),
            "node-a",
            &["blob_gc"],
            &registry,
            &metrics(),
            &cancel,
            false,
        )
        .await
        .unwrap();

        // Node B still holds the list it read before A moved `next_run_at`.
        assert!(
            !fire_one(store.as_ref(), store.as_ref(), now, &stale[0])
                .await
                .unwrap()
        );
        assert_eq!(
            fire_due(store.as_ref(), store.as_ref(), now).await.unwrap(),
            0
        );
        let page = TaskRunRepo::list(
            store.as_ref(),
            Some(definition.id),
            &PageRequest {
                limit: 10,
                after: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].status, TaskRunStatus::Succeeded);
        let stored = TaskDefinitionRepo::get(store.as_ref(), definition.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.next_run_at, next_after(&definition.schedule, now));
    }

    struct MutatingHandler;

    #[async_trait]
    impl TaskHandler for MutatingHandler {
        fn kind(&self) -> &'static str {
            "blob_gc"
        }

        fn mutates_content(&self) -> bool {
            true
        }

        async fn run(&self, _cx: &RunContext) -> Result<HandlerSuccess, HandlerError> {
            panic!("a mutating handler must not run while the registry is frozen");
        }
    }

    #[tokio::test]
    async fn must_not_run_a_mutating_kind_while_read_only_mode_is_on() {
        let store = Arc::new(MemStore::new());
        let clock = FixedClock::default();
        let now = clock.now();
        let mut definition = TaskDefinition::new(
            TaskDefinitionId::generate(),
            "blob_gc",
            "gc",
            Schedule::Every { secs: 3600 },
            now,
        );
        definition.next_run_at = Some(now);
        store.create(&definition).await.unwrap();
        fire_due(store.as_ref(), store.as_ref(), now).await.unwrap();

        let mut registry = Registry::new();
        registry.register(Arc::new(MutatingHandler));
        let cancel = CancellationToken::new();
        let runs: Arc<dyn TaskRunRepo> = store.clone();
        execute_runs(
            runs,
            "node-a",
            &["blob_gc"],
            &registry,
            &metrics(),
            &cancel,
            true,
        )
        .await
        .unwrap();
        let page = TaskRunRepo::list(
            store.as_ref(),
            Some(definition.id),
            &PageRequest {
                limit: 10,
                after: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(page.items[0].status, TaskRunStatus::Skipped);
        assert_eq!(page.items[0].summary["reason"], "read_only");
    }
}
