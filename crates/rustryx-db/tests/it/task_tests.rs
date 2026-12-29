//! A schedule fires once, and a second run of the same kind and scope does not start.

use std::time::Duration;

use rustryx_core::Secret;
use rustryx_core::ids::{TaskDefinitionId, TaskRunId};
use rustryx_core::ports::{TaskDefinitionRepo, TaskRunRepo};
use rustryx_core::tasks::{NewTaskRun, Schedule, TaskDefinition, TaskRunStatus, TaskTrigger};
use rustryx_db::repos::{PgTaskDefinitionRepo, PgTaskRunRepo};
use sqlx::PgPool;
use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;

use crate::support::TestDb;

#[tokio::test(flavor = "multi_thread")]
async fn a_second_run_does_not_start_and_a_restart_keeps_the_same_row() {
    let owned;
    let pool = if let Ok(url) = std::env::var("RUSTRYX_AGENT_DATABASE_URL") {
        let secret = Secret::new(url);
        rustryx_db::migrate(&secret).await.unwrap();
        let mut config = rustryx_db::PgConfig::new(secret);
        config.max_connections = 4;
        owned = None;
        rustryx_db::connect(&config).await.unwrap()
    } else {
        let db = TestDb::new().await;
        let pool = db.pool().await;
        owned = Some(db);
        pool
    };
    let _owned = owned;
    let definitions = PgTaskDefinitionRepo::new(pool.clone());
    let runs = PgTaskRunRepo::new(pool.clone());
    let now = OffsetDateTime::now_utc();
    let mut definition = TaskDefinition::new(
        TaskDefinitionId::generate(),
        "blob_gc",
        "gc",
        Schedule::Manual,
        now,
    );
    definition.next_run_at = Some(now);
    definitions.create(&definition).await.unwrap();

    let due = definitions.due(now, 10).await.unwrap();
    assert_eq!(due.len(), 1);
    let won = definitions
        .advance(definition.id, Some(now), None)
        .await
        .unwrap();
    assert!(won);
    let lost = definitions
        .advance(definition.id, Some(now), None)
        .await
        .unwrap();
    assert!(!lost, "a second node loses the compare and set");

    let new_run = NewTaskRun {
        task_id: Some(definition.id),
        kind: "blob_gc".to_owned(),
        scope_key: "default".to_owned(),
        trigger: TaskTrigger::Schedule,
        dry_run: false,
        params: serde_json::json!({}),
    };
    let first = runs.enqueue(&new_run).await.unwrap().unwrap();
    assert!(runs.enqueue(&new_run).await.unwrap().is_none());
    let stored = definitions.get(definition.id).await.unwrap().unwrap();
    assert_eq!(stored.last_run_id, Some(first.id));

    let claimed = runs
        .claim("node-a", &["blob_gc"], Duration::from_secs(30))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, first.id);
    assert!(
        runs.claim("node-b", &["blob_gc"], Duration::from_secs(30))
            .await
            .unwrap()
            .is_none()
    );

    sqlx::query(
        "UPDATE task_runs SET lease_expires_at = now() - interval '1 minute' WHERE id = $1",
    )
    .bind(first.id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();
    let reaped = runs
        .reap_expired(OffsetDateTime::now_utc(), &["blob_gc"])
        .await
        .unwrap();
    assert_eq!(reaped.requeued, 1);
    assert_eq!(reaped.abandoned, 0);
    assert!(
        runs.enqueue(&new_run).await.unwrap().is_none(),
        "the requeued row is still the only active run"
    );
}

/// Failures at or after this instant are asked for.
const SINCE: OffsetDateTime = datetime!(2026-12-01 00:00 UTC);

/// Stores a run of `kind` and `scope` in `status`. `finished` is in minutes after [`SINCE`],
/// `None` for a run that has not ended: `finish` stamps the time of the database, so a test
/// that needs an order writes the rows itself.
async fn stored_run(
    pool: &PgPool,
    (kind, scope): (&str, &str),
    status: &str,
    finished: Option<i64>,
) -> TaskRunId {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO task_runs (id, kind, scope_key, status, trigger, finished_at, error) \
         VALUES ($1, $2, $3, $4, 'schedule', $5, CASE WHEN $4 = 'failed' THEN 'boom' END)",
    )
    .bind(id)
    .bind(kind)
    .bind(scope)
    .bind(status)
    .bind(finished.map(|minutes| SINCE + time::Duration::minutes(minutes)))
    .execute(pool)
    .await
    .unwrap();
    TaskRunId::from_uuid(id)
}

/// The ids of the runs that `failing` returns.
async fn failing(pool: &PgPool, limit: u32) -> Vec<TaskRunId> {
    let runs = PgTaskRunRepo::new(pool.clone());
    let found = runs.failing(SINCE, limit).await.unwrap();
    found.iter().map(|run| run.id).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_task_is_its_latest_finished_run_newest_first() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let twice = ("blob_gc", "twice");
    stored_run(&pool, twice, "failed", Some(1)).await;
    let latest = stored_run(&pool, twice, "failed", Some(5)).await;
    // Written after the newer run, so neither the id nor the insertion order decides.
    stored_run(&pool, twice, "failed", Some(3)).await;
    let fixed = ("blob_gc", "fixed");
    stored_run(&pool, fixed, "failed", Some(6)).await;
    stored_run(&pool, fixed, "succeeded", Some(7)).await;
    let stopped = ("blob_gc", "stopped");
    stored_run(&pool, stopped, "failed", Some(6)).await;
    stored_run(&pool, stopped, "cancelled", Some(7)).await;
    let relapsed = ("blob_gc", "relapsed");
    stored_run(&pool, relapsed, "succeeded", Some(1)).await;
    let relapse = stored_run(&pool, relapsed, "failed", Some(2)).await;
    // The same scope under another kind is another task.
    let other_kind = stored_run(&pool, ("cleanup", "fixed"), "failed", Some(9)).await;

    assert_eq!(failing(&pool, 10).await, [other_kind, latest, relapse]);
    assert_eq!(failing(&pool, 2).await, [other_kind, latest]);

    let runs = PgTaskRunRepo::new(pool.clone());
    let first = runs.failing(SINCE, 1).await.unwrap().remove(0);
    assert_eq!(first.status, TaskRunStatus::Failed);
    assert_eq!(first.error.as_deref(), Some("boom"));
    assert_eq!(first.finished_at, Some(SINCE + time::Duration::minutes(9)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failure_before_the_bound_is_not_a_failing_task() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let at_bound = stored_run(&pool, ("blob_gc", "at"), "failed", Some(0)).await;
    stored_run(&pool, ("blob_gc", "before"), "failed", Some(-1)).await;
    assert_eq!(failing(&pool, 10).await, [at_bound]);
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_hide_a_failing_task_behind_a_run_without_a_result() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let mut failures = Vec::new();
    for (minute, (status, finished)) in [("queued", None), ("running", None), ("skipped", Some(20))]
        .into_iter()
        .enumerate()
    {
        let task = ("blob_gc", status);
        let minute = i64::try_from(minute).unwrap();
        failures.push(stored_run(&pool, task, "failed", Some(minute)).await);
        stored_run(&pool, task, status, finished).await;
    }
    failures.reverse();
    assert_eq!(failing(&pool, 10).await, failures);
}

/// The lease ran out and the kind cannot resume: the task did not do its work.
#[tokio::test(flavor = "multi_thread")]
async fn an_abandoned_run_is_a_failing_task_until_the_next_success() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let task = ("blob_gc", "a");
    stored_run(&pool, task, "succeeded", Some(1)).await;
    let lost = stored_run(&pool, task, "abandoned", Some(2)).await;
    assert_eq!(failing(&pool, 10).await, [lost]);
    stored_run(&pool, task, "succeeded", Some(3)).await;
    assert!(failing(&pool, 10).await.is_empty());
}

/// A dry run changes nothing, so it says nothing about the task.
#[tokio::test(flavor = "multi_thread")]
async fn must_not_judge_a_task_by_a_dry_run() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let failed = stored_run(&pool, ("blob_gc", "a"), "failed", Some(1)).await;
    for (scope, status) in [("a", "succeeded"), ("b", "failed")] {
        let dry = stored_run(&pool, ("blob_gc", scope), status, Some(2)).await;
        sqlx::query("UPDATE task_runs SET dry_run = true WHERE id = $1")
            .bind(dry.as_uuid())
            .execute(&pool)
            .await
            .unwrap();
    }
    assert_eq!(failing(&pool, 10).await, [failed]);
}
