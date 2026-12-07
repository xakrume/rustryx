//! The audit sink every component is given (REG-03).
//!
//! It wraps the database sink and adds three guarantees no caller has to remember:
//!
//! - **No secret in a row.** Every event passes the log [`Redactor`] before it is stored or
//!   copied: a `detail` field whose name says secret (`password`, `token`, `authorization`, ...)
//!   loses its text value, and every text (actor, action, target, detail strings) is scanned for
//!   secret shapes (`Bearer ...`, `ryx_` tokens, JWTs, URL user-info, `token=` pairs). A field
//!   such as `client_secret_set: true` keeps its value: only text can be a secret.
//! - **A copy that cannot block.** Each event is also handed to a copy receiver (phase 1: a JSON
//!   line on stdout for the log collector, see OPS-11). The hand-over is `try_send` on a bounded
//!   queue drained by one task with a timeout per write. A receiver that is slow, hangs or fails
//!   only loses copies (counted and logged); the database row and the request that caused it
//!   never wait for it. The copy is queued before the database write, so the two can differ:
//!   a copy may exist for an event whose row failed (that is the point of a copy), and a copy
//!   may be missing for a stored row.
//! - **A database write that ends.** The write to the database is bounded by
//!   [`PRIMARY_TIMEOUT`], so a hung database fails the write instead of parking every caller.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use rustryx_core::StoreError;
use rustryx_core::audit::AuditEvent;
use rustryx_core::ports::AuditSink;
use rustryx_observability::Redactor;
use rustryx_observability::redact::REDACTED;
use tokio::sync::mpsc;

use super::store::Repos;

/// Events waiting for the copy receiver before new copies are dropped.
pub const COPY_QUEUE: usize = 4096;
/// Longest one copy write may take before it is abandoned.
pub const COPY_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest database write of one event. A hung database fails the write (the caller logs it
/// or fails its request) instead of parking the caller, and of holding shutdown.
pub const PRIMARY_TIMEOUT: Duration = Duration::from_secs(10);
/// `tracing` target of the stdout copy, for collectors that route audit lines apart.
pub const COPY_TARGET: &str = "rustryx::audit";

/// Where the copy of the audit log goes.
#[async_trait]
pub trait AuditCopy: Send + Sync {
    /// Writes one event. An error loses this copy only.
    async fn write(&self, event: &AuditEvent) -> Result<(), String>;
}

/// The phase 1 copy receiver: one JSON line on stdout, through the non-blocking lossy log writer.
pub struct StdoutCopy;

#[async_trait]
impl AuditCopy for StdoutCopy {
    async fn write(&self, event: &AuditEvent) -> Result<(), String> {
        let line = serde_json::to_string(event).map_err(|error| error.to_string())?;
        tracing::info!(target: COPY_TARGET, audit = %line, "audit event");
        Ok(())
    }
}

/// The guarded sink. See the module text.
pub struct GuardedAuditSink {
    primary: Arc<dyn AuditSink>,
    redactor: Arc<Redactor>,
    queue: mpsc::Sender<AuditEvent>,
    dropped: Arc<AtomicU64>,
    primary_timeout: Duration,
}

impl GuardedAuditSink {
    /// `primary` behind the redactor, with the stdout copy. Must run inside the runtime.
    ///
    /// # Errors
    /// The redactor patterns do not compile (a programming error).
    pub fn new(primary: Arc<dyn AuditSink>) -> anyhow::Result<Self> {
        Self::with_copy(primary, Arc::new(StdoutCopy), COPY_QUEUE, COPY_TIMEOUT)
    }

    /// `primary` with any copy receiver, queue size and write timeout.
    ///
    /// # Errors
    /// The redactor patterns do not compile (a programming error).
    pub fn with_copy(
        primary: Arc<dyn AuditSink>,
        copy: Arc<dyn AuditCopy>,
        capacity: usize,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        let redactor = Arc::new(Redactor::standard().context("audit redactor patterns")?);
        let (queue, receiver) = mpsc::channel(capacity.max(1));
        tokio::spawn(drain_copies(receiver, copy, timeout));
        Ok(Self {
            primary,
            redactor,
            queue,
            dropped: Arc::new(AtomicU64::new(0)),
            primary_timeout: PRIMARY_TIMEOUT,
        })
    }

    /// The same sink with another limit on the database write (tests use a short one).
    #[cfg(test)]
    #[must_use]
    pub fn with_primary_timeout(self, primary_timeout: Duration) -> Self {
        Self {
            primary_timeout,
            ..self
        }
    }

    /// Copies lost because the queue was full or closed. The log line of `enqueue_copy` is what
    /// operators see; this count is for tests.
    #[cfg(test)]
    #[must_use]
    pub fn dropped_copies(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn enqueue_copy(&self, event: AuditEvent) {
        if self.queue.try_send(event).is_err() {
            let previous = self.dropped.fetch_add(1, Ordering::Relaxed);
            // First loss and then every power of two: a stuck receiver must not flood the log.
            if previous == 0 || (previous + 1).is_power_of_two() {
                tracing::warn!(
                    dropped = previous + 1,
                    "audit copy receiver is not keeping up, copies are dropped"
                );
            }
        }
    }
}

impl Repos {
    /// The same ports with the audit sink behind [`GuardedAuditSink`].
    ///
    /// # Errors
    /// The redactor patterns do not compile (a programming error).
    pub fn with_guarded_audit(self) -> anyhow::Result<Self> {
        let audit: Arc<dyn AuditSink> = Arc::new(GuardedAuditSink::new(self.audit.clone())?);
        Ok(Self { audit, ..self })
    }
}

#[async_trait]
impl AuditSink for GuardedAuditSink {
    async fn record(&self, event: AuditEvent) -> Result<(), StoreError> {
        let clean = redact(&self.redactor, event);
        // The copy goes first and never waits: it is the trail that remains when the database
        // is the thing that failed.
        self.enqueue_copy(clean.clone());
        match tokio::time::timeout(self.primary_timeout, self.primary.record(clean)).await {
            Ok(result) => result,
            Err(_) => Err(StoreError::Unavailable("audit write timed out".into())),
        }
    }
}

async fn drain_copies(
    mut receiver: mpsc::Receiver<AuditEvent>,
    copy: Arc<dyn AuditCopy>,
    timeout: Duration,
) {
    while let Some(event) = receiver.recv().await {
        match tokio::time::timeout(timeout, copy.write(&event)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::warn!(%error, action = event.action, "audit copy failed"),
            Err(_) => tracing::warn!(action = event.action, "audit copy timed out"),
        }
    }
}

/// The event with every secret removed. Ids, address, time and kinds are not free text.
fn redact(redactor: &Redactor, event: AuditEvent) -> AuditEvent {
    let scrub = |text: &str| redactor.scrub(text).into_owned();
    let mut clean = event;
    clean.actor_name = scrub(&clean.actor_name);
    clean.action = scrub(&clean.action);
    clean.target = clean.target.as_deref().map(scrub);
    clean.request_id = clean.request_id.as_deref().map(scrub);
    clean.outcome = scrub(&clean.outcome);
    clean.detail = redact_value(redactor, &clean.detail);
    clean
}

fn redact_value(redactor: &Redactor, value: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::String(text) => Value::String(redactor.scrub(text).into_owned()),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_value(redactor, item))
                .collect(),
        ),
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(name, field)| {
                    let clean = if Redactor::is_sensitive_name(name) {
                        redact_secret(field)
                    } else {
                        redact_value(redactor, field)
                    };
                    (redactor.scrub(name).into_owned(), clean)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The value of a field named like a secret. Text is a secret; so is every text or number
/// inside a list or an object under that name. A flag or a count right at the name
/// (`client_secret_set: true`, `token_count: 3`) describes the secret and is kept.
fn redact_secret(value: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::String(_) => Value::String(REDACTED.to_owned()),
        Value::Array(_) | Value::Object(_) => redact_all(value),
        other => other.clone(),
    }
}

fn redact_all(value: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::String(_) | Value::Number(_) => Value::String(REDACTED.to_owned()),
        Value::Array(items) => Value::Array(items.iter().map(redact_all).collect()),
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(name, field)| (name.clone(), redact_all(field)))
                .collect(),
        ),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests;
