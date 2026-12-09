//! A schedule fires once, and a second run of the same kind and scope does not start.

use std::time::Duration;

use rustryx_core::Secret;
use rustryx_core::ids::TaskDefinitionId;
use rustryx_core::ports::{TaskDefinitionRepo, TaskRunRepo};
use rustryx_core::tasks::{NewTaskRun, Schedule, TaskDefinition, TaskTrigger};
use rustryx_db::repos::{PgTaskDefinitionRepo, PgTaskRunRepo};
use time::OffsetDateTime;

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
