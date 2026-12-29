//! Task definitions and runs on PostgreSQL.
//!
//! A schedule fires once because [`TaskDefinitionRepo::advance`] is a compare-and-set on
//! `next_run_at`. A second run of the same `(kind, scope_key)` does not start: `enqueue`
//! hits the partial unique index `uq_task_runs_active` and returns `None`. After a restart,
//! [`TaskRunRepo::reap_expired`] puts an expired lease back on that same row (or abandons it).
//! It does not insert another active row.

use std::time::Duration;

use async_trait::async_trait;
use rustryx_core::StoreError;
use rustryx_core::audit::ActorRef;
use rustryx_core::events::{EventDraft, EventKind};
use rustryx_core::ids::{TaskDefinitionId, TaskRunId};
use rustryx_core::ports::{Page, PageRequest, TaskDefinitionRepo, TaskRunRepo};
use rustryx_core::tasks::{
    Heartbeat, NewTaskRun, Reaped, Schedule, TaskDefinition, TaskLogLine, TaskNotify, TaskOutcome,
    TaskRun, TaskRunStatus, TaskTrigger,
};
use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::map_err;
use crate::outbox;

const MAX_RUN_ATTEMPTS: i32 = 3;
const MAX_RUN_LOG_LINES: i32 = 5000;
const MAX_RUN_ERROR_CHARS: usize = 500;
const TRUNCATION_LEVEL: i16 = 3;

/// Definitions stored in `task_definitions`.
#[derive(Debug, Clone)]
pub struct PgTaskDefinitionRepo {
    pool: PgPool,
}

impl PgTaskDefinitionRepo {
    /// Creates the accessor over `pool`.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// Runs and logs stored in `task_runs` and `task_run_log`.
#[derive(Debug, Clone)]
pub struct PgTaskRunRepo {
    pool: PgPool,
}

impl PgTaskRunRepo {
    /// Creates the accessor over `pool`.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(Debug, FromRow)]
struct DefinitionRow {
    id: Uuid,
    kind: String,
    name: String,
    params: serde_json::Value,
    schedule: serde_json::Value,
    enabled: bool,
    system: bool,
    notify: serde_json::Value,
    next_run_at: Option<OffsetDateTime>,
    last_run_id: Option<Uuid>,
    version: i64,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl DefinitionRow {
    fn into_definition(self) -> Result<TaskDefinition, StoreError> {
        let schedule: Schedule =
            serde_json::from_value(self.schedule).map_err(|_| StoreError::Backend {
                context: "read task definition",
                source: Box::new(crate::error::DbFault::new(
                    "task schedule could not be read",
                )),
            })?;
        let notify: TaskNotify = serde_json::from_value(self.notify).unwrap_or_default();
        let mut definition = TaskDefinition::new(
            TaskDefinitionId::from_uuid(self.id),
            self.kind,
            self.name,
            schedule,
            self.created_at,
        );
        definition.params = self.params;
        definition.enabled = self.enabled;
        definition.system = self.system;
        definition.notify = notify;
        definition.next_run_at = self.next_run_at;
        definition.last_run_id = self.last_run_id.map(TaskRunId::from_uuid);
        definition.version = self.version;
        definition.updated_at = self.updated_at;
        Ok(definition)
    }
}

#[derive(Debug, FromRow)]
struct RunRow {
    id: Uuid,
    task_id: Option<Uuid>,
    kind: String,
    scope_key: String,
    status: String,
    trigger: String,
    dry_run: bool,
    params: serde_json::Value,
    node_id: Option<String>,
    queued_at: OffsetDateTime,
    started_at: Option<OffsetDateTime>,
    finished_at: Option<OffsetDateTime>,
    summary: serde_json::Value,
    error: Option<String>,
    stop_requested_at: Option<OffsetDateTime>,
}

impl RunRow {
    fn into_run(self) -> Result<TaskRun, StoreError> {
        let mut run = TaskRun::new(
            TaskRunId::from_uuid(self.id),
            self.kind,
            parse_trigger(&self.trigger)?,
            self.queued_at,
        );
        run.task_id = self.task_id.map(TaskDefinitionId::from_uuid);
        run.scope_key = self.scope_key;
        run.status = parse_status(&self.status)?;
        run.dry_run = self.dry_run;
        run.params = self.params;
        run.node_id = self.node_id;
        run.started_at = self.started_at;
        run.finished_at = self.finished_at;
        run.summary = self.summary;
        run.error = self.error;
        run.stop_requested = self.stop_requested_at.is_some();
        Ok(run)
    }
}

fn status_label(status: TaskRunStatus) -> &'static str {
    match status {
        TaskRunStatus::Queued => "queued",
        TaskRunStatus::Running => "running",
        TaskRunStatus::Succeeded => "succeeded",
        TaskRunStatus::Failed => "failed",
        TaskRunStatus::Cancelled => "cancelled",
        TaskRunStatus::Skipped => "skipped",
        // `Abandoned` and any variant added to the non exhaustive enum later: a run the store
        // cannot name is one nobody will finish.
        _ => "abandoned",
    }
}

fn parse_status(label: &str) -> Result<TaskRunStatus, StoreError> {
    match label {
        "queued" => Ok(TaskRunStatus::Queued),
        "running" => Ok(TaskRunStatus::Running),
        "succeeded" => Ok(TaskRunStatus::Succeeded),
        "failed" => Ok(TaskRunStatus::Failed),
        "cancelled" => Ok(TaskRunStatus::Cancelled),
        "skipped" => Ok(TaskRunStatus::Skipped),
        "abandoned" => Ok(TaskRunStatus::Abandoned),
        _ => Err(StoreError::Backend {
            context: "read task run",
            source: Box::new(crate::error::DbFault::new(
                "task run status could not be read",
            )),
        }),
    }
}

fn trigger_label(trigger: TaskTrigger) -> &'static str {
    match trigger {
        TaskTrigger::Schedule => "schedule",
        TaskTrigger::Event => "event",
        TaskTrigger::Startup => "startup",
        // `Manual` and any variant added to the non exhaustive enum later.
        _ => "manual",
    }
}

fn parse_trigger(label: &str) -> Result<TaskTrigger, StoreError> {
    match label {
        "schedule" => Ok(TaskTrigger::Schedule),
        "manual" => Ok(TaskTrigger::Manual),
        "event" => Ok(TaskTrigger::Event),
        "startup" => Ok(TaskTrigger::Startup),
        _ => Err(StoreError::Backend {
            context: "read task run",
            source: Box::new(crate::error::DbFault::new("task trigger could not be read")),
        }),
    }
}

fn json_of(
    value: &impl serde::Serialize,
    context: &'static str,
) -> Result<serde_json::Value, StoreError> {
    serde_json::to_value(value).map_err(|_| StoreError::Invalid(context.to_owned()))
}

fn seconds(duration: Duration) -> f64 {
    duration.as_secs_f64()
}

fn clip_error(error: &Option<String>) -> Option<String> {
    error
        .as_ref()
        .map(|text| text.chars().take(MAX_RUN_ERROR_CHARS).collect())
}

#[async_trait]
impl TaskDefinitionRepo for PgTaskDefinitionRepo {
    async fn create(&self, definition: &TaskDefinition) -> Result<(), StoreError> {
        let schedule = json_of(&definition.schedule, "task schedule is not valid JSON")?;
        let notify = json_of(&definition.notify, "task notify is not valid JSON")?;
        sqlx::query(
            "INSERT INTO task_definitions \
             (id, kind, name, params, schedule, enabled, system, notify, next_run_at, \
              last_run_id, version, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(definition.id.as_uuid())
        .bind(&definition.kind)
        .bind(&definition.name)
        .bind(&definition.params)
        .bind(schedule)
        .bind(definition.enabled)
        .bind(definition.system)
        .bind(notify)
        .bind(definition.next_run_at)
        .bind(definition.last_run_id.map(|id| id.as_uuid()))
        .bind(definition.version)
        .bind(definition.created_at)
        .bind(definition.updated_at)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(|e| map_err("create task", e))
    }

    async fn get(&self, id: TaskDefinitionId) -> Result<Option<TaskDefinition>, StoreError> {
        let row = sqlx::query_as::<_, DefinitionRow>(
            "SELECT id, kind, name, params, schedule, enabled, system, notify, next_run_at, \
             last_run_id, version, created_at, updated_at FROM task_definitions WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_err("read task", e))?;
        row.map(DefinitionRow::into_definition).transpose()
    }

    async fn list(&self, kind: Option<&str>) -> Result<Vec<TaskDefinition>, StoreError> {
        let rows = sqlx::query_as::<_, DefinitionRow>(
            "SELECT id, kind, name, params, schedule, enabled, system, notify, next_run_at, \
             last_run_id, version, created_at, updated_at FROM task_definitions \
             WHERE $1::text IS NULL OR kind = $1 ORDER BY name, id",
        )
        .bind(kind)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_err("list tasks", e))?;
        rows.into_iter()
            .map(DefinitionRow::into_definition)
            .collect()
    }

    async fn update(
        &self,
        definition: &TaskDefinition,
        expected_version: i64,
    ) -> Result<(), StoreError> {
        let schedule = json_of(&definition.schedule, "task schedule is not valid JSON")?;
        let notify = json_of(&definition.notify, "task notify is not valid JSON")?;
        let updated = sqlx::query(
            "UPDATE task_definitions SET \
               name = CASE WHEN system THEN name ELSE $2 END, \
               params = CASE WHEN system THEN params ELSE $3 END, \
               schedule = $4, enabled = $5, notify = $6, \
               version = version + 1, updated_at = now() \
             WHERE id = $1 AND version = $7",
        )
        .bind(definition.id.as_uuid())
        .bind(&definition.name)
        .bind(&definition.params)
        .bind(schedule)
        .bind(definition.enabled)
        .bind(notify)
        .bind(expected_version)
        .execute(&self.pool)
        .await
        .map_err(|e| map_err("update task", e))?;
        if updated.rows_affected() == 0 {
            let exists = self.get(definition.id).await?.is_some();
            return Err(if exists {
                StoreError::Conflict("task version is stale".to_owned())
            } else {
                StoreError::NotFound("task not found".to_owned())
            });
        }
        Ok(())
    }

    async fn delete(&self, id: TaskDefinitionId) -> Result<(), StoreError> {
        let system: Option<bool> =
            sqlx::query_scalar("SELECT system FROM task_definitions WHERE id = $1")
                .bind(id.as_uuid())
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| map_err("read task", e))?;
        match system {
            None => Err(StoreError::NotFound("task not found".to_owned())),
            Some(true) => Err(StoreError::Conflict(
                "a system task cannot be deleted".to_owned(),
            )),
            Some(false) => sqlx::query("DELETE FROM task_definitions WHERE id = $1")
                .bind(id.as_uuid())
                .execute(&self.pool)
                .await
                .map(|_| ())
                .map_err(|e| map_err("delete task", e)),
        }
    }

    async fn seed(&self, definitions: &[TaskDefinition]) -> Result<u64, StoreError> {
        let mut inserted = 0_u64;
        for definition in definitions {
            let schedule = json_of(&definition.schedule, "task schedule is not valid JSON")?;
            let notify = json_of(&definition.notify, "task notify is not valid JSON")?;
            let result = sqlx::query(
                "INSERT INTO task_definitions \
                 (id, kind, name, params, schedule, enabled, system, notify, next_run_at, \
                  last_run_id, version, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
                 ON CONFLICT (name) DO NOTHING",
            )
            .bind(definition.id.as_uuid())
            .bind(&definition.kind)
            .bind(&definition.name)
            .bind(&definition.params)
            .bind(schedule)
            .bind(definition.enabled)
            .bind(definition.system)
            .bind(notify)
            .bind(definition.next_run_at)
            .bind(definition.last_run_id.map(|id| id.as_uuid()))
            .bind(definition.version)
            .bind(definition.created_at)
            .bind(definition.updated_at)
            .execute(&self.pool)
            .await
            .map_err(|e| map_err("seed task", e))?;
            inserted += result.rows_affected();
        }
        Ok(inserted)
    }

    async fn due(
        &self,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<TaskDefinition>, StoreError> {
        let rows = sqlx::query_as::<_, DefinitionRow>(
            "SELECT id, kind, name, params, schedule, enabled, system, notify, next_run_at, \
             last_run_id, version, created_at, updated_at FROM task_definitions \
             WHERE enabled AND next_run_at IS NOT NULL AND next_run_at <= $1 \
             ORDER BY next_run_at, id LIMIT $2",
        )
        .bind(now)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_err("list due tasks", e))?;
        rows.into_iter()
            .map(DefinitionRow::into_definition)
            .collect()
    }

    async fn advance(
        &self,
        id: TaskDefinitionId,
        expected: Option<OffsetDateTime>,
        next: Option<OffsetDateTime>,
    ) -> Result<bool, StoreError> {
        let updated = sqlx::query(
            "UPDATE task_definitions SET next_run_at = $3, updated_at = now() \
             WHERE id = $1 AND next_run_at IS NOT DISTINCT FROM $2",
        )
        .bind(id.as_uuid())
        .bind(expected)
        .bind(next)
        .execute(&self.pool)
        .await
        .map_err(|e| map_err("advance task", e))?;
        Ok(updated.rows_affected() == 1)
    }
}

#[async_trait]
impl TaskRunRepo for PgTaskRunRepo {
    async fn enqueue(&self, run: &NewTaskRun) -> Result<Option<TaskRun>, StoreError> {
        let id = Uuid::now_v7();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_err("enqueue task run", e))?;
        let row = sqlx::query_as::<_, RunRow>(
            "INSERT INTO task_runs (id, task_id, kind, scope_key, status, trigger, dry_run, params) \
             VALUES ($1, $2, $3, $4, 'queued', $5, $6, $7) \
             ON CONFLICT (kind, scope_key) WHERE status IN ('queued', 'running') DO NOTHING \
             RETURNING id, task_id, kind, scope_key, status, trigger, dry_run, params, \
             node_id, queued_at, started_at, finished_at, summary, error, stop_requested_at",
        )
        .bind(id)
        .bind(run.task_id.map(|task| task.as_uuid()))
        .bind(&run.kind)
        .bind(&run.scope_key)
        .bind(trigger_label(run.trigger))
        .bind(run.dry_run)
        .bind(&run.params)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_err("enqueue task run", e))?;
        let Some(row) = row else {
            tx.rollback()
                .await
                .map_err(|e| map_err("enqueue task run", e))?;
            return Ok(None);
        };
        if let Some(task) = run.task_id {
            sqlx::query(
                "UPDATE task_definitions SET last_run_id = $2, updated_at = now() WHERE id = $1",
            )
            .bind(task.as_uuid())
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_err("enqueue task run", e))?;
        }
        tx.commit()
            .await
            .map_err(|e| map_err("enqueue task run", e))?;
        row.into_run().map(Some)
    }

    async fn claim(
        &self,
        node_id: &str,
        kinds: &[&str],
        lease: Duration,
    ) -> Result<Option<TaskRun>, StoreError> {
        if kinds.is_empty() {
            return Ok(None);
        }
        let kinds: Vec<String> = kinds.iter().map(|kind| (*kind).to_owned()).collect();
        let row = sqlx::query_as::<_, RunRow>(
            "UPDATE task_runs SET status = 'running', node_id = $1, started_at = now(), \
                 lease_expires_at = now() + make_interval(secs => $2), \
                 heartbeat_at = now(), attempts = attempts + 1 \
             WHERE id = ( \
                 SELECT id FROM task_runs \
                 WHERE status = 'queued' AND kind = ANY($3) AND queued_at <= now() \
                 ORDER BY queued_at, id \
                 FOR UPDATE SKIP LOCKED LIMIT 1) \
             RETURNING id, task_id, kind, scope_key, status, trigger, dry_run, params, \
             node_id, queued_at, started_at, finished_at, summary, error, stop_requested_at",
        )
        .bind(node_id)
        .bind(seconds(lease))
        .bind(&kinds)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_err("claim task run", e))?;
        row.map(RunRow::into_run).transpose()
    }

    async fn release(
        &self,
        id: TaskRunId,
        node_id: &str,
        delay: Duration,
    ) -> Result<bool, StoreError> {
        let updated = sqlx::query(
            "UPDATE task_runs SET status = 'queued', node_id = NULL, started_at = NULL, \
                 lease_expires_at = NULL, attempts = GREATEST(attempts - 1, 0), \
                 queued_at = now() + make_interval(secs => $3) \
             WHERE id = $1 AND node_id = $2 AND status = 'running'",
        )
        .bind(id.as_uuid())
        .bind(node_id)
        .bind(seconds(delay))
        .execute(&self.pool)
        .await
        .map_err(|e| map_err("release task run", e))?;
        Ok(updated.rows_affected() == 1)
    }

    async fn heartbeat(
        &self,
        id: TaskRunId,
        node_id: &str,
        lease: Duration,
    ) -> Result<Heartbeat, StoreError> {
        let stop: Option<bool> = sqlx::query_scalar(
            "UPDATE task_runs SET lease_expires_at = now() + make_interval(secs => $3), \
                 heartbeat_at = now() \
             WHERE id = $1 AND node_id = $2 AND status = 'running' AND lease_expires_at >= now() \
             RETURNING stop_requested_at IS NOT NULL",
        )
        .bind(id.as_uuid())
        .bind(node_id)
        .bind(seconds(lease))
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_err("renew task lease", e))?;
        Ok(match stop {
            Some(stop_requested) => Heartbeat {
                owned: true,
                stop_requested,
            },
            None => Heartbeat {
                owned: false,
                stop_requested: false,
            },
        })
    }

    async fn finish(
        &self,
        id: TaskRunId,
        node_id: &str,
        outcome: &TaskOutcome,
    ) -> Result<bool, StoreError> {
        if !outcome.status.is_terminal() {
            return Err(StoreError::Invalid(
                "a run finishes with a terminal status".to_owned(),
            ));
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_err("finish task run", e))?;
        let row = sqlx::query_as::<_, RunRow>(
            "UPDATE task_runs SET status = $3, summary = $4, error = $5, finished_at = now(), \
                 lease_expires_at = NULL \
             WHERE id = $1 AND node_id = $2 AND status = 'running' \
             RETURNING id, task_id, kind, scope_key, status, trigger, dry_run, params, \
             node_id, queued_at, started_at, finished_at, summary, error, stop_requested_at",
        )
        .bind(id.as_uuid())
        .bind(node_id)
        .bind(status_label(outcome.status))
        .bind(&outcome.summary)
        .bind(clip_error(&outcome.error))
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_err("finish task run", e))?;
        let Some(row) = row else {
            tx.rollback()
                .await
                .map_err(|e| map_err("finish task run", e))?;
            return Ok(false);
        };
        if let Some(task) = row.task_id {
            let notify: Option<serde_json::Value> =
                sqlx::query_scalar("SELECT notify FROM task_definitions WHERE id = $1")
                    .bind(task)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| map_err("finish task run", e))?;
            let notify: TaskNotify = notify
                .and_then(|value| serde_json::from_value(value).ok())
                .unwrap_or_default();
            let wants = match outcome.status {
                TaskRunStatus::Failed => notify.on_failure,
                TaskRunStatus::Succeeded => notify.on_success,
                _ => false,
            };
            if wants {
                let draft = EventDraft::new(
                    EventKind::TaskFinished,
                    ActorRef::system(format!("task:{}", row.kind)),
                    serde_json::json!({
                        "run_id": row.id,
                        "kind": row.kind,
                        "status": status_label(outcome.status),
                    }),
                );
                outbox::insert_events(&mut tx, &[draft]).await?;
            }
        }
        tx.commit()
            .await
            .map_err(|e| map_err("finish task run", e))?;
        Ok(true)
    }

    async fn request_stop(&self, id: TaskRunId) -> Result<bool, StoreError> {
        let updated = sqlx::query(
            "UPDATE task_runs SET stop_requested_at = now() \
             WHERE id = $1 AND status IN ('queued', 'running')",
        )
        .bind(id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(|e| map_err("stop task run", e))?;
        Ok(updated.rows_affected() == 1)
    }

    async fn get(&self, id: TaskRunId) -> Result<Option<TaskRun>, StoreError> {
        let row = sqlx::query_as::<_, RunRow>(
            "SELECT id, task_id, kind, scope_key, status, trigger, dry_run, params, \
             node_id, queued_at, started_at, finished_at, summary, error, stop_requested_at \
             FROM task_runs WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_err("read task run", e))?;
        row.map(RunRow::into_run).transpose()
    }

    async fn list(
        &self,
        task: Option<TaskDefinitionId>,
        page: &PageRequest,
    ) -> Result<Page<TaskRun>, StoreError> {
        let limit = i64::from(page.limit.clamp(1, 200));
        let after = page
            .after
            .as_deref()
            .and_then(|token| Uuid::parse_str(token).ok());
        let rows = sqlx::query_as::<_, RunRow>(
            "SELECT id, task_id, kind, scope_key, status, trigger, dry_run, params, \
             node_id, queued_at, started_at, finished_at, summary, error, stop_requested_at \
             FROM task_runs \
             WHERE ($1::uuid IS NULL OR task_id = $1) \
               AND ($2::uuid IS NULL OR (queued_at, id) < \
                    (SELECT queued_at, id FROM task_runs WHERE id = $2)) \
             ORDER BY queued_at DESC, id DESC LIMIT $3",
        )
        .bind(task.map(|id| id.as_uuid()))
        .bind(after)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_err("list task runs", e))?;
        let next = usize::try_from(limit)
            .is_ok_and(|limit| rows.len() == limit)
            .then(|| rows.last().map(|row| row.id.to_string()))
            .flatten();
        let items = rows
            .into_iter()
            .map(RunRow::into_run)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Page { items, next })
    }

    async fn failing(&self, since: OffsetDateTime, limit: u32) -> Result<Vec<TaskRun>, StoreError> {
        // The bound sits inside: a run older than `since` is neither returned nor able to hide
        // a newer one, so the sort sees only the runs of the window.
        let rows = sqlx::query_as::<_, RunRow>(
            "SELECT id, task_id, kind, scope_key, status, trigger, dry_run, params, \
             node_id, queued_at, started_at, finished_at, summary, error, stop_requested_at \
             FROM (SELECT DISTINCT ON (kind, scope_key) * FROM task_runs \
                   WHERE status IN ('succeeded', 'failed', 'cancelled', 'abandoned') \
                     AND finished_at >= $1 AND NOT dry_run \
                   ORDER BY kind, scope_key, finished_at DESC, id DESC) AS latest \
             WHERE status IN ('failed', 'abandoned') \
             ORDER BY finished_at DESC, id DESC LIMIT $2",
        )
        .bind(since)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_err("list failing tasks", e))?;
        rows.into_iter().map(RunRow::into_run).collect()
    }

    async fn append_log(&self, id: TaskRunId, lines: &[TaskLogLine]) -> Result<(), StoreError> {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM task_runs WHERE id = $1)")
                .bind(id.as_uuid())
                .fetch_one(&self.pool)
                .await
                .map_err(|e| map_err("write task log", e))?;
        if !exists {
            return Err(StoreError::NotFound("task run not found".to_owned()));
        }
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM task_run_log WHERE run_id = $1")
            .bind(id.as_uuid())
            .fetch_one(&self.pool)
            .await
            .map_err(|e| map_err("write task log", e))?;
        if count >= i64::from(MAX_RUN_LOG_LINES) {
            return Ok(());
        }
        let mut seq = i32::try_from(count).unwrap_or(i32::MAX);
        for line in lines {
            if seq >= MAX_RUN_LOG_LINES {
                break;
            }
            let (level, message) = if seq + 1 == MAX_RUN_LOG_LINES {
                (TRUNCATION_LEVEL, "log truncated".to_owned())
            } else {
                let message: String = line.message.chars().take(1024).collect();
                (i16::from(line.level), message)
            };
            seq += 1;
            sqlx::query(
                "INSERT INTO task_run_log (run_id, seq, at, level, message) \
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
            )
            .bind(id.as_uuid())
            .bind(seq)
            .bind(line.at)
            .bind(level)
            .bind(message)
            .execute(&self.pool)
            .await
            .map_err(|e| map_err("write task log", e))?;
            if level == TRUNCATION_LEVEL && message_is_truncation(seq) {
                break;
            }
        }
        Ok(())
    }

    async fn read_log(
        &self,
        id: TaskRunId,
        after_seq: i32,
        limit: u32,
    ) -> Result<Vec<TaskLogLine>, StoreError> {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM task_runs WHERE id = $1)")
                .bind(id.as_uuid())
                .fetch_one(&self.pool)
                .await
                .map_err(|e| map_err("read task log", e))?;
        if !exists {
            return Err(StoreError::NotFound("task run not found".to_owned()));
        }
        let rows = sqlx::query_as::<_, LogRow>(
            "SELECT seq, at, level, message FROM task_run_log \
             WHERE run_id = $1 AND seq > $2 ORDER BY seq LIMIT $3",
        )
        .bind(id.as_uuid())
        .bind(after_seq)
        .bind(i64::from(limit.clamp(1, 500)))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_err("read task log", e))?;
        Ok(rows
            .into_iter()
            .map(|row| TaskLogLine {
                seq: row.seq,
                at: row.at,
                level: u8::try_from(row.level).unwrap_or(0),
                message: row.message,
            })
            .collect())
    }

    async fn reap_expired(
        &self,
        now: OffsetDateTime,
        resumable_kinds: &[&str],
    ) -> Result<Reaped, StoreError> {
        let kinds: Vec<String> = resumable_kinds
            .iter()
            .map(|kind| (*kind).to_owned())
            .collect();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_err("reap task runs", e))?;
        let requeued = sqlx::query(
            "UPDATE task_runs SET status = 'queued', node_id = NULL, started_at = NULL, \
                 lease_expires_at = NULL, queued_at = $1 \
             WHERE status = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= $1 \
               AND kind = ANY($2) AND attempts < $3",
        )
        .bind(now)
        .bind(&kinds)
        .bind(MAX_RUN_ATTEMPTS)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err("reap task runs", e))?
        .rows_affected();
        let abandoned = sqlx::query(
            "UPDATE task_runs SET status = 'abandoned', node_id = NULL, lease_expires_at = NULL, \
                 finished_at = $1, error = 'lease_expired' \
             WHERE status = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= $1",
        )
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err("reap task runs", e))?
        .rows_affected();
        tx.commit()
            .await
            .map_err(|e| map_err("reap task runs", e))?;
        Ok(Reaped {
            requeued,
            abandoned,
        })
    }

    async fn purge(&self, finished_before: OffsetDateTime) -> Result<u64, StoreError> {
        let deleted = sqlx::query(
            "DELETE FROM task_runs WHERE finished_at IS NOT NULL AND finished_at < $1 \
             AND status IN ('succeeded', 'failed', 'cancelled', 'skipped', 'abandoned')",
        )
        .bind(finished_before)
        .execute(&self.pool)
        .await
        .map_err(|e| map_err("purge task runs", e))?;
        Ok(deleted.rows_affected())
    }
}

fn message_is_truncation(seq: i32) -> bool {
    seq == MAX_RUN_LOG_LINES
}

#[derive(Debug, FromRow)]
struct LogRow {
    seq: i32,
    at: OffsetDateTime,
    level: i16,
    message: String,
}
