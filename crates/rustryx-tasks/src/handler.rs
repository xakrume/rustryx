//! Handler registry: a task kind maps to the code that runs it.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

/// Input of one handler invocation.
#[derive(Debug, Clone)]
pub struct RunContext {
    /// A dry run changes nothing.
    pub dry_run: bool,
    /// Parameters of this run.
    pub params: Value,
    /// Cancelled when the node stops or the lease is lost.
    pub cancel: CancellationToken,
}

/// How a handler finished when it did not fail.
#[derive(Debug, Clone)]
pub struct HandlerSuccess {
    /// Counts and a short text, never secrets.
    pub summary: Value,
    /// True when the handler had nothing to do or another node held the lock.
    pub skipped: bool,
}

impl HandlerSuccess {
    /// A successful run with `summary`.
    #[must_use]
    pub fn done(summary: Value) -> Self {
        Self {
            summary,
            skipped: false,
        }
    }

    /// A run that did no work.
    #[must_use]
    pub fn skipped(reason: impl Into<String>) -> Self {
        Self {
            summary: serde_json::json!({ "reason": reason.into() }),
            skipped: true,
        }
    }
}

/// Why a handler failed. The text is stored on the run, at most 500 characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandlerError {
    /// Short reason, never a secret.
    pub reason: String,
}

impl HandlerError {
    /// A failure with `reason`.
    #[must_use]
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl std::fmt::Display for HandlerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for HandlerError {}

/// Code that runs one task kind.
#[async_trait]
pub trait TaskHandler: Send + Sync {
    /// Kind key, also the metrics label. Lowercase letters, digits and `_`.
    fn kind(&self) -> &'static str;

    /// True when a successful run can change stored content. The runner skips such a kind
    /// while read only mode is on.
    fn mutates_content(&self) -> bool {
        false
    }

    /// Runs until done, skipped or failed.
    ///
    /// # Errors
    /// The work failed; the runner records `failed` and the reason.
    async fn run(&self, cx: &RunContext) -> Result<HandlerSuccess, HandlerError>;
}

/// Kind → handler.
#[derive(Clone, Default)]
pub struct Registry {
    handlers: HashMap<String, Arc<dyn TaskHandler>>,
}

impl Registry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `handler`. A second handler of the same kind replaces the first.
    pub fn register(&mut self, handler: Arc<dyn TaskHandler>) {
        self.handlers.insert(handler.kind().to_owned(), handler);
    }

    /// The handler of `kind`, if any.
    #[must_use]
    pub fn get(&self, kind: &str) -> Option<Arc<dyn TaskHandler>> {
        self.handlers.get(kind).cloned()
    }

    /// Registered kinds.
    #[must_use]
    pub fn kinds(&self) -> Vec<&str> {
        self.handlers.keys().map(String::as_str).collect()
    }

    /// Whether `kind` has a handler.
    #[must_use]
    pub fn contains(&self, kind: &str) -> bool {
        self.handlers.contains_key(kind)
    }
}
