//! Built-in task handlers and the system definitions seeded at first start.
//!
//! Kinds match the alert vocabulary: `blob_gc`, `cleanup`, `audit_rotation`. The issue names
//! the same three jobs as blob garbage collection, database housekeeping and dropping old
//! audit partitions.

use std::sync::Arc;

use async_trait::async_trait;
use rustryx_core::ids::TaskDefinitionId;
use rustryx_core::ports::{Clock, RevokedTokenRepo, TaskDefinitionRepo};
use rustryx_core::tasks::{Schedule, TaskDefinition};
use rustryx_db::AuditMaintenance;
use rustryx_tasks::{HandlerError, HandlerSuccess, Registry, RunContext, TaskHandler, first_fire};
use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;

use super::database::schema_is_serving;
use super::gc::start::GcStarter;

/// Kind of blob garbage collection. Also the metrics label and the alert name.
pub const BLOB_GC: &str = "blob_gc";
/// Kind of database housekeeping. Also the metrics label and the alert name.
pub const CLEANUP: &str = "cleanup";
/// Kind that drops expired audit partitions. Also the metrics label and the alert name.
pub const AUDIT_ROTATION: &str = "audit_rotation";

/// Names the alerts and `slo.md` A8 expect on `background_job_*`.
pub const METRIC_KINDS: [&str; 3] = [BLOB_GC, CLEANUP, AUDIT_ROTATION];

/// A login counter this old is dead weight: the longest lockout is 30 minutes.
const LOGIN_COUNTER_MAX_AGE: time::Duration = time::Duration::days(1);

/// Builds the registry of built-in handlers.
#[must_use]
pub fn registry(
    gc: Arc<GcStarter>,
    pool: PgPool,
    revoked: Arc<dyn RevokedTokenRepo>,
    clock: Arc<dyn Clock>,
) -> Registry {
    let mut registry = Registry::new();
    registry.register(Arc::new(BlobGcHandler { gc }));
    registry.register(Arc::new(CleanupHandler {
        pool: pool.clone(),
        revoked,
        clock: Arc::clone(&clock),
    }));
    registry.register(Arc::new(AuditRotationHandler { pool, clock }));
    registry
}

/// System definitions inserted when missing. Existing rows keep an edited schedule.
#[must_use]
pub fn builtin_definitions(now: OffsetDateTime, gc_interval_secs: u64) -> Vec<TaskDefinition> {
    let interval = u32::try_from(gc_interval_secs.max(60)).unwrap_or(3600);
    vec![
        system_definition(
            BLOB_GC,
            "blob garbage collection",
            Schedule::Every { secs: interval },
            now,
        ),
        system_definition(
            CLEANUP,
            "database housekeeping",
            Schedule::Every { secs: 3600 },
            now,
        ),
        system_definition(
            AUDIT_ROTATION,
            "audit partition rotation",
            Schedule::Cron {
                expr: "30 0 * * *".into(),
            },
            now,
        ),
    ]
}

fn system_definition(
    kind: &str,
    name: &str,
    schedule: Schedule,
    now: OffsetDateTime,
) -> TaskDefinition {
    let mut definition =
        TaskDefinition::new(TaskDefinitionId::generate(), kind, name, schedule, now);
    definition.system = true;
    definition.next_run_at = first_fire(&definition.schedule, now);
    definition
}

/// Inserts missing system definitions. Idempotent.
///
/// # Errors
/// The store failed.
pub async fn seed(
    definitions: &dyn TaskDefinitionRepo,
    now: OffsetDateTime,
    gc_interval_secs: u64,
) -> Result<u64, rustryx_core::StoreError> {
    definitions
        .seed(&builtin_definitions(now, gc_interval_secs))
        .await
}

/// Logs an error for every definition whose kind has no handler.
pub async fn report_missing(definitions: &dyn TaskDefinitionRepo, registry: &Registry) {
    let Ok(catalog) = definitions.list(None).await else {
        return;
    };
    for definition in catalog {
        if !registry.contains(&definition.kind) {
            tracing::error!(
                kind = %definition.kind,
                name = %definition.name,
                "task kind has no handler"
            );
        }
    }
}

struct BlobGcHandler {
    gc: Arc<GcStarter>,
}

#[async_trait]
impl TaskHandler for BlobGcHandler {
    fn kind(&self) -> &'static str {
        BLOB_GC
    }

    fn mutates_content(&self) -> bool {
        true
    }

    async fn run(&self, cx: &RunContext) -> Result<HandlerSuccess, HandlerError> {
        if cx.cancel.is_cancelled() {
            return Err(HandlerError::new("cancelled"));
        }
        self.gc
            .run_scheduled(cx.dry_run)
            .await
            .map_err(|error| HandlerError::new(error.to_string()))
    }
}

struct CleanupHandler {
    pool: PgPool,
    revoked: Arc<dyn RevokedTokenRepo>,
    clock: Arc<dyn Clock>,
}

#[async_trait]
impl TaskHandler for CleanupHandler {
    fn kind(&self) -> &'static str {
        CLEANUP
    }

    async fn run(&self, cx: &RunContext) -> Result<HandlerSuccess, HandlerError> {
        if cx.cancel.is_cancelled() {
            return Err(HandlerError::new("cancelled"));
        }
        if !schema_is_serving(&self.pool).await {
            return Ok(HandlerSuccess::skipped("schema not ready"));
        }
        if cx.dry_run {
            return Ok(HandlerSuccess::done(json!({ "dry_run": true })));
        }
        let now = self.clock.now();
        let policy = AuditMaintenance::default();
        let created = rustryx_db::maintenance::ensure_audit_partitions(
            &self.pool,
            now,
            policy.lookahead_months,
        )
        .await
        .map_err(|error| HandlerError::new(error.to_string()))?;
        let revoked = self
            .revoked
            .purge_expired(now)
            .await
            .map_err(|error| HandlerError::new(error.to_string()))?;
        let counters =
            rustryx_db::maintenance::purge_login_attempts(&self.pool, now - LOGIN_COUNTER_MAX_AGE)
                .await
                .map_err(|error| HandlerError::new(error.to_string()))?;
        Ok(HandlerSuccess::done(json!({
            "created_partitions": created,
            "revoked": revoked,
            "login_counters": counters,
        })))
    }
}

struct AuditRotationHandler {
    pool: PgPool,
    clock: Arc<dyn Clock>,
}

#[async_trait]
impl TaskHandler for AuditRotationHandler {
    fn kind(&self) -> &'static str {
        AUDIT_ROTATION
    }

    async fn run(&self, cx: &RunContext) -> Result<HandlerSuccess, HandlerError> {
        if cx.cancel.is_cancelled() {
            return Err(HandlerError::new("cancelled"));
        }
        let policy = AuditMaintenance::default();
        if cx.dry_run {
            return Ok(HandlerSuccess::done(json!({
                "dry_run": true,
                "retention_days": policy.retention_days,
            })));
        }
        if !schema_is_serving(&self.pool).await {
            return Ok(HandlerSuccess::skipped("schema not ready"));
        }
        let now = self.clock.now();
        let created = rustryx_db::maintenance::ensure_audit_partitions(
            &self.pool,
            now,
            policy.lookahead_months,
        )
        .await
        .map_err(|error| HandlerError::new(error.to_string()))?;
        let dropped = rustryx_db::maintenance::drop_expired_audit_partitions(
            &self.pool,
            now,
            policy.retention_days,
        )
        .await
        .map_err(|error| HandlerError::new(error.to_string()))?;
        Ok(HandlerSuccess::done(json!({
            "created_partitions": created,
            "dropped_partitions": dropped,
        })))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustryx_core::ports::{Clock, TaskDefinitionRepo};
    use rustryx_tasks::{RunContext, TaskHandler};
    use rustryx_testkit::{FixedClock, MemStore};
    use serde_json::json;
    use time::OffsetDateTime;
    use tokio_util::sync::CancellationToken;

    use super::{
        AUDIT_ROTATION, AuditRotationHandler, BLOB_GC, CLEANUP, builtin_definitions, seed,
    };

    #[tokio::test]
    async fn seed_inserts_the_three_builtin_kinds_once() {
        let store = MemStore::new();
        let clock = FixedClock::default();
        let now = clock.now();
        assert_eq!(seed(&store, now, 3600).await.unwrap(), 3);
        assert_eq!(seed(&store, now, 3600).await.unwrap(), 0);
        let listed = store.list(None).await.unwrap();
        let mut kinds: Vec<_> = listed.iter().map(|d| d.kind.as_str()).collect();
        kinds.sort_unstable();
        assert_eq!(kinds, [AUDIT_ROTATION, BLOB_GC, CLEANUP]);
        assert!(listed.iter().all(|d| d.system && d.next_run_at.is_some()));
        let rotation = listed.iter().find(|d| d.kind == AUDIT_ROTATION).unwrap();
        assert!(matches!(
            rotation.schedule,
            rustryx_core::tasks::Schedule::Cron { .. }
        ));
        let _ = builtin_definitions(OffsetDateTime::UNIX_EPOCH, 3600);
    }

    #[tokio::test]
    async fn audit_rotation_dry_run_writes_nothing() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://app:pw@127.0.0.1:1/rustryx")
            .expect("lazy pool");
        let handler = AuditRotationHandler {
            pool,
            clock: Arc::new(FixedClock::default()),
        };
        let outcome = handler
            .run(&RunContext {
                dry_run: true,
                params: json!({}),
                cancel: CancellationToken::new(),
            })
            .await
            .expect("dry run");
        assert!(!outcome.skipped);
        assert_eq!(outcome.summary["dry_run"], true);
        assert_eq!(outcome.summary["retention_days"], 90);
    }
}
