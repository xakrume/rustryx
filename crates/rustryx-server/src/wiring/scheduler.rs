//! The schedule tick.
//!
//! Every few seconds a pass lists definitions whose `next_run_at` has arrived, enqueues one
//! run, then moves `next_run_at` with compare-and-set. A second node that loses the
//! compare-and-set does not start another copy. While a run is queued or running, a second
//! enqueue of the same kind and scope is refused, including after a restart puts the same
//! row back in the queue.
//!
//! After the enqueue, the same pass claims queued runs of known kinds and records a terminal
//! result. No handler is wired for those kinds yet, so the result is `skipped` with the reason
//! `no handler`. That is the last result of the task. It is not a successful garbage collection.
//!
//! Five-field cron stays due. The parser lives in `rustryx-tasks`, and this crate does not
//! depend on that crate. `Manual`, `Once` and `Every` are decided here.

use std::sync::Arc;
use std::time::Duration;

use rustryx_core::error::StoreError;
use rustryx_core::ports::{Clock, TaskDefinitionRepo, TaskRunRepo};
use rustryx_core::tasks::{NewTaskRun, Schedule, TaskOutcome, TaskRunStatus, TaskTrigger};
use rustryx_observability::{JobMetrics, JobResult, MetricsHandle};
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;

use super::database::schema_is_serving;
use crate::supervisor::BackgroundTask;

/// Name of the task in metrics.
const TASK: &str = "task_scheduler";
/// Pause between passes. Short enough that a one-minute schedule is not late by a minute.
const INTERVAL: Duration = Duration::from_secs(15);
/// Node name stored on a run this process claimed.
const NODE: &str = "task-scheduler";
/// How long a claim is held. The result is written in the same pass, so the lease only covers
/// that write.
const LEASE: Duration = Duration::from_secs(30);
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
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(INTERVAL) => {}
            }
            if !schema_is_serving(&self.pool).await {
                continue;
            }
            self.pass(&job).await;
        }
    }

    async fn pass(&self, job: &JobMetrics) {
        job.started();
        let now = self.clock.now();
        let result = async {
            fire_due(self.definitions.as_ref(), self.runs.as_ref(), now).await?;
            let catalog = self.definitions.list(None).await?;
            let kinds: Vec<&str> = catalog
                .iter()
                .map(|definition| definition.kind.as_str())
                .collect();
            record_without_handler(self.runs.as_ref(), NODE, &kinds).await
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
        if matches!(definition.schedule, Schedule::Cron { .. }) {
            continue;
        }
        let run = NewTaskRun {
            task_id: Some(definition.id),
            kind: definition.kind.clone(),
            scope_key: definition.id.as_uuid().to_string(),
            trigger: TaskTrigger::Schedule,
            dry_run: false,
            params: definition.params.clone(),
        };
        if runs.enqueue(&run).await?.is_some() {
            started += 1;
        }
        definitions
            .advance(
                definition.id,
                definition.next_run_at,
                next_after(&definition.schedule, now),
            )
            .await?;
    }
    let catalog = definitions.list(None).await?;
    let kinds: Vec<&str> = catalog
        .iter()
        .map(|definition| definition.kind.as_str())
        .collect();
    runs.reap_expired(now, &kinds).await?;
    Ok(started)
}

/// Claims queued runs of `kinds` and records each as skipped. A kind with no handler still has
/// a last result. Returns how many results were written.
pub(crate) async fn record_without_handler(
    runs: &dyn TaskRunRepo,
    node_id: &str,
    kinds: &[&str],
) -> Result<u32, StoreError> {
    if kinds.is_empty() {
        return Ok(0);
    }
    let mut recorded = 0u32;
    while recorded < RECORD_LIMIT {
        let Some(run) = runs.claim(node_id, kinds, LEASE).await? else {
            break;
        };
        let outcome = TaskOutcome {
            status: TaskRunStatus::Skipped,
            summary: serde_json::json!({"reason": "no handler"}),
            error: None,
        };
        if !runs.finish(run.id, node_id, &outcome).await? {
            break;
        }
        recorded += 1;
    }
    Ok(recorded)
}

/// The time of the following fire. `Once` and `Manual` have none after they fire. `Cron` is
/// left to the parser.
fn next_after(schedule: &Schedule, now: OffsetDateTime) -> Option<OffsetDateTime> {
    match schedule {
        Schedule::Every { secs } => {
            let step = i64::from((*secs).max(1));
            now.checked_add(time::Duration::seconds(step))
        }
        Schedule::Manual | Schedule::Once { .. } | Schedule::Cron { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use rustryx_core::ids::TaskDefinitionId;
    use rustryx_core::ports::{Clock, PageRequest, TaskDefinitionRepo, TaskRunRepo};
    use rustryx_core::tasks::{Schedule, TaskDefinition, TaskRunStatus};
    use rustryx_testkit::{FixedClock, MemStore};

    use super::{fire_due, record_without_handler};

    #[tokio::test]
    async fn a_due_interval_starts_once_and_the_next_tick_does_not() {
        let store = MemStore::new();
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

        assert_eq!(fire_due(&store, &store, now).await.unwrap(), 1);
        let stored = TaskDefinitionRepo::get(&store, definition.id)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.last_run_id.is_some());
        assert_eq!(
            stored.next_run_at,
            Some(now + time::Duration::seconds(3600))
        );

        assert_eq!(fire_due(&store, &store, now).await.unwrap(), 0);
        assert_eq!(
            record_without_handler(&store, "node-a", &["blob_gc"])
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            record_without_handler(&store, "node-b", &["blob_gc"])
                .await
                .unwrap(),
            0
        );
        let page = TaskRunRepo::list(
            &store,
            Some(definition.id),
            &PageRequest {
                limit: 10,
                after: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].status, TaskRunStatus::Skipped);
        assert_eq!(page.items[0].summary["reason"], "no handler");
        assert_eq!(page.items[0].id, stored.last_run_id.unwrap());
        assert!(page.items[0].finished_at.is_some());
    }
}
