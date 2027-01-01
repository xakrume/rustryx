//! `POST /api/v1/gc/runs`: starts a manual run.
//!
//! The body defaults to a dry run, so an empty `{}` never deletes. At most one manual run per
//! minute (429 `rate_limited`); a second run while one holds the cluster lock is 409
//! `run_in_progress`. The lock, not a "running" row, decides: a node that died mid run
//! leaves a row behind but its lock expires. `delete_untagged` is refused until the OCI
//! untagged cleanup exists, rather than reporting success for work that was not done.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::header::LOCATION;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode};
use rustryx_api::{AdminGrant, ApiError, ApiJson, Authorized};
use rustryx_core::audit::{AuditEvent, AuditKind};
use rustryx_core::error::DomainError;
use rustryx_core::identity::Principal;
use rustryx_core::ids::GcRunId;
use rustryx_core::lifecycle::{DEFAULT_GC_WORKERS, GcOptions, GcRun};
use rustryx_core::ports::{AuditSink, Clock, GcRunRepo, LockBackend, SystemConfigRepo};
use rustryx_core::tasks::{TaskRunStatus, TaskTrigger};
use serde::Deserialize;
use serde_json::json;

use super::{GcRunner, LOCK_KEY};

/// Shortest gap between two manual runs.
const MANUAL_GAP: time::Duration = time::Duration::minutes(1);

/// Body of the start request (`GcRunRequest`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartBody {
    /// Mark only. Defaults to `true`: deleting has to be asked for.
    #[serde(default = "dry_run_by_default")]
    pub dry_run: bool,
    /// OCI untagged cleanup first. Not supported yet.
    #[serde(default)]
    pub delete_untagged: bool,
    /// Parallel sweeps.
    #[serde(default = "default_workers")]
    pub workers: u8,
}

const fn dry_run_by_default() -> bool {
    true
}

const fn default_workers() -> u8 {
    DEFAULT_GC_WORKERS
}

/// Starts runs: checks the request, takes the lock, records the row and the audit line, and
/// hands the run to the runner in the background.
pub struct GcStarter {
    /// Executes the run.
    pub runner: Arc<GcRunner>,
    /// Run rows.
    pub runs: Arc<dyn GcRunRepo>,
    /// The one run at a time lock.
    pub locks: Arc<dyn LockBackend>,
    /// Lock lifetime without renewal; the runner renews it before every batch.
    pub lock_ttl: Duration,
    /// The `gc.start` record.
    pub audit: Arc<dyn AuditSink>,
    /// Start time and the per minute limit.
    pub clock: Arc<dyn Clock>,
    /// `gc.min_age_secs`.
    pub min_age_secs: u64,
    /// `gc.enabled`. A scheduled run skips when this is false.
    pub enabled: bool,
    /// `system.read_only`. A real run is refused while this is frozen.
    pub config: Arc<dyn SystemConfigRepo>,
}

impl GcStarter {
    async fn frozen(&self) -> Result<bool, ApiError> {
        Ok(rustryx_api::read_only_state(self.config.as_ref())
            .await?
            .enabled)
    }

    /// Starts a run and returns its row as stored. The run itself continues in a task.
    ///
    /// # Errors
    /// 400 for a refused option, 429 within a minute of the last manual run, 409 while a
    /// run holds the lock, 503 when the lock backend is down, and store errors as mapped.
    pub async fn start(&self, principal: &Principal, body: &StartBody) -> Result<GcRun, ApiError> {
        let options = self.options(body)?;
        if !options.dry_run && self.frozen().await? {
            return Err(ApiError::unavailable("read_only_mode"));
        }
        self.check_rate().await?;
        let lease = match self.locks.try_acquire(LOCK_KEY, self.lock_ttl).await {
            Ok(Some(lease)) => lease,
            Ok(None) => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "run_in_progress",
                    "A garbage collection run is already in progress",
                ));
            }
            Err(error) => {
                tracing::warn!(%error, "gc lock backend unavailable");
                return Err(ApiError::unavailable("lock_unavailable"));
            }
        };
        let run = self.new_run(principal, options);
        if let Err(error) = self.runs.create(&run).await {
            if let Err(release) = lease.release().await {
                tracing::warn!(error = %release, "releasing the gc lock failed; it expires on its own");
            }
            return Err(error.into());
        }
        self.record(principal, &run).await;
        self.spawn(run.clone(), lease);
        Ok(run)
    }

    /// A scheduled or task-driven run. Waits until the collector finishes so the task outcome
    /// matches the garbage collection outcome. Skips the manual rate limit.
    ///
    /// # Errors
    /// The lock backend, the run store, or the collector failed.
    pub async fn run_scheduled(
        &self,
        dry_run: bool,
    ) -> Result<rustryx_tasks::HandlerSuccess, anyhow::Error> {
        if !self.enabled {
            return Ok(rustryx_tasks::HandlerSuccess::skipped("gc disabled"));
        }
        if !dry_run
            && rustryx_api::read_only_state(self.config.as_ref())
                .await
                .map_err(|error| anyhow::anyhow!("read only flag: {error}"))?
                .enabled
        {
            return Ok(rustryx_tasks::HandlerSuccess::skipped("read_only"));
        }
        let lease = match self.locks.try_acquire(LOCK_KEY, self.lock_ttl).await {
            Ok(Some(lease)) => lease,
            Ok(None) => {
                return Ok(rustryx_tasks::HandlerSuccess::skipped("run in progress"));
            }
            Err(error) => {
                return Err(anyhow::anyhow!("gc lock backend unavailable: {error}"));
            }
        };
        let mut options = rustryx_core::lifecycle::GcOptions::new(self.min_age_secs);
        options.dry_run = dry_run;
        let mut run = GcRun::new(
            rustryx_core::ids::GcRunId::generate(),
            TaskTrigger::Schedule,
            options,
        );
        run.status = TaskRunStatus::Running;
        run.started_at = Some(self.clock.now());
        run.per_store = serde_json::json!([]);
        if let Err(error) = self.runs.create(&run).await {
            if let Err(release) = lease.release().await {
                tracing::warn!(error = %release, "releasing the gc lock failed; it expires on its own");
            }
            return Err(anyhow::anyhow!("create gc run: {error}"));
        }
        self.record_scheduled(&run).await;
        self.runner.run(run.clone(), lease).await;
        let finished = self
            .runs
            .get(run.id)
            .await
            .map_err(|error| anyhow::anyhow!("read gc run: {error}"))?
            .ok_or_else(|| anyhow::anyhow!("gc run disappeared"))?;
        match finished.status {
            TaskRunStatus::Succeeded => {
                Ok(rustryx_tasks::HandlerSuccess::done(serde_json::json!({
                    "gc_run_id": finished.id.as_uuid(),
                    "dry_run": dry_run,
                })))
            }
            TaskRunStatus::Skipped => Ok(rustryx_tasks::HandlerSuccess::skipped("gc skipped")),
            other => Err(anyhow::anyhow!("gc run ended as {other:?}")),
        }
    }

    async fn record_scheduled(&self, run: &GcRun) {
        let mut event = AuditEvent::new(AuditKind::ConfigChange, "system", "gc.start", "success");
        event.actor_kind = rustryx_core::audit::ActorKind::System;
        event.target = Some(run.id.as_uuid().to_string());
        event.detail = serde_json::json!({
            "dry_run": run.options.dry_run,
            "workers": run.options.workers,
            "min_age_secs": run.options.min_age_secs,
            "trigger": "schedule",
        });
        if let Err(error) = self.audit.record(event).await {
            tracing::error!(%error, "gc start audit record failed");
        }
    }

    /// Runs in the background. A panic in the run would leave its row `running`; the watcher
    /// records it as failed (the lock was dropped with the task and expires on its own).
    fn spawn(&self, run: GcRun, lease: Box<dyn rustryx_core::ports::LockGuard>) {
        let runner = Arc::clone(&self.runner);
        let runs = Arc::clone(&self.runs);
        let clock = Arc::clone(&self.clock);
        let id = run.id;
        let task = tokio::spawn(async move { runner.run(run, lease).await });
        tokio::spawn(async move {
            let Err(error) = task.await else { return };
            tracing::error!(run = %id.as_uuid(), %error, "gc run panicked");
            if let Err(error) = runs.finish(id, TaskRunStatus::Failed, clock.now()).await {
                tracing::error!(run = %id.as_uuid(), %error, "could not record the end of a gc run");
            }
        });
    }

    fn options(&self, body: &StartBody) -> Result<GcOptions, ApiError> {
        if body.delete_untagged {
            return Err(DomainError::invalid(
                "delete_untagged is not supported yet; start the run without it",
            )
            .into());
        }
        let mut options = GcOptions::new(self.min_age_secs);
        options.dry_run = body.dry_run;
        options.workers = body.workers;
        options.validate(self.min_age_secs)?;
        Ok(options)
    }

    async fn check_rate(&self) -> Result<(), ApiError> {
        let Some(last) = self.runs.last_manual_start().await? else {
            return Ok(());
        };
        let since = self.clock.now() - last;
        if since >= MANUAL_GAP {
            return Ok(());
        }
        let wait = (MANUAL_GAP - since).max(time::Duration::SECOND);
        let wait = Duration::try_from(wait).unwrap_or(Duration::from_secs(60));
        Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Only one manual garbage collection run per minute",
        )
        .with_retry_after(wait))
    }

    /// The row as the views read it: `Manual` and `requested_by` together (the history
    /// derives `trigger` from `requested_by`, the rate limit filters on `trigger`), and
    /// `Running` with `started_at`, which no later call sets.
    fn new_run(&self, principal: &Principal, options: GcOptions) -> GcRun {
        let mut run = GcRun::new(GcRunId::generate(), TaskTrigger::Manual, options);
        run.status = TaskRunStatus::Running;
        run.started_at = Some(self.clock.now());
        run.requested_by = principal.user_id;
        run.per_store = json!([]);
        run
    }

    async fn record(&self, principal: &Principal, run: &GcRun) {
        let mut event = AuditEvent::new(
            AuditKind::ConfigChange,
            principal.username.clone(),
            "gc.start",
            "success",
        );
        event.actor_id = principal.user_id;
        event.actor_kind = principal.actor_kind();
        event.target = Some(run.id.as_uuid().to_string());
        event.detail = json!({
            "dry_run": run.options.dry_run,
            "workers": run.options.workers,
            "min_age_secs": run.options.min_age_secs,
        });
        if let Err(error) = self.audit.record(event).await {
            tracing::error!(%error, "gc start audit record failed");
        }
    }
}

/// The route handler: 202 with the run and its `Location`.
pub(in crate::wiring) async fn start_gc(
    State(starter): State<Arc<GcStarter>>,
    proof: Authorized<AdminGrant>,
    ApiJson(body): ApiJson<StartBody>,
) -> Result<Response, ApiError> {
    let run = starter.start(proof.principal(), &body).await?;
    let view = super::super::ops::gc_view(&run, starter.clock.now());
    let mut response = (StatusCode::ACCEPTED, Json(view)).into_response();
    let location = format!("/api/v1/gc/runs/{}", run.id.as_uuid());
    if let Ok(value) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(LOCATION, value);
    }
    Ok(response)
}
