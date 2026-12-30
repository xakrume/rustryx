//! How a blob store is doing: the one answer the home page, the status page
//! and the blob store API share.
//!
//! A probe goes through the open store of the registry ([`BlobStore::health`]) and is bounded in
//! time. Its answer is kept for a short while, because a probe of a local store writes a file and
//! one of an S3 store is a request, and a page that is opened often must not cause either each
//! time. `/readyz` does not come here: a store that is down must not take the node out of the
//! load balancer.
//!
//! [`BlobStore::health`]: rustryx_core::ports::BlobStore::health

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use futures::future::join_all;
use rustryx_blob::{BlobStoreRegistry, RegistryError};
use rustryx_core::ids::BlobStoreId;
use rustryx_core::ports::Clock;
use serde::Serialize;
use time::OffsetDateTime;
use tokio_util::task::AbortOnDropHandle;

#[cfg(test)]
pub(super) mod doubles;
#[cfg(test)]
mod tests;

/// How long a store may take to answer, opening it included.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// How long an answer is served before the store is probed again.
const FRESH_FOR: time::Duration = time::Duration::seconds(30);

/// What a probe that failed says to the client, in the codes of the contract. The cause goes to
/// the log only.
const BLOB_STORE_UNAVAILABLE: &str = "blob_store_unavailable";
const STORE_UNAVAILABLE: &str = "store_unavailable";
const NOT_FOUND: &str = "not_found";
const INTERNAL_ERROR: &str = "internal_error";

/// The state of a store.
///
/// The contract has a fourth state, `degraded`. Nothing here produces it: the product has no
/// notion yet of a store that answers with limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreState {
    /// The store answered its check.
    Ok,
    /// The store answered with an error, did not answer in time or could not be opened.
    Unreachable,
    /// The check could not be made, for a reason that says nothing about the store.
    Unknown,
}

/// The answer for one store, in the `HealthState` shape of the contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StoreReport {
    /// How the store is.
    pub state: StoreState,
    /// When the store was really checked, `None` when it was not.
    #[serde(with = "rustryx_core::rfc3339::option")]
    pub checked_at: Option<OffsetDateTime>,
    /// Why the state is not `ok`.
    pub last_error_code: Option<&'static str>,
}

impl StoreReport {
    /// The answer where nothing checks the stores.
    pub const UNCHECKED: Self = Self {
        state: StoreState::Unknown,
        checked_at: None,
        last_error_code: None,
    };

    fn of(result: Result<(), ProbeFailure>, at: OffsetDateTime) -> Self {
        match result {
            Ok(()) => Self {
                state: StoreState::Ok,
                checked_at: Some(at),
                last_error_code: None,
            },
            Err(ProbeFailure::Unreachable(_)) => Self {
                state: StoreState::Unreachable,
                checked_at: Some(at),
                last_error_code: Some(BLOB_STORE_UNAVAILABLE),
            },
            Err(ProbeFailure::Unchecked { code, .. }) => Self {
                last_error_code: Some(code),
                ..Self::UNCHECKED
            },
        }
    }
}

type Cause = Box<dyn std::error::Error + Send + Sync>;

/// Why a probe did not end with `ok`.
#[derive(Debug)]
pub enum ProbeFailure {
    /// The store is at fault.
    Unreachable(Cause),
    /// The store was not asked.
    Unchecked {
        /// The code for the client.
        code: &'static str,
        /// For the log.
        cause: Cause,
    },
}

impl ProbeFailure {
    fn cause(&self) -> &(dyn std::error::Error + 'static) {
        match self {
            Self::Unreachable(cause) | Self::Unchecked { cause, .. } => cause.as_ref(),
        }
    }
}

/// Asks a store how it is.
#[async_trait]
pub trait StoreProbe: Send + Sync {
    /// One check of the store `id`. The caller bounds its time and may drop it.
    async fn probe(&self, id: BlobStoreId) -> Result<(), ProbeFailure>;

    /// The definition of `id` changed or is gone: the next probe opens the store again.
    fn forget(&self, id: BlobStoreId);
}

#[async_trait]
impl StoreProbe for BlobStoreRegistry {
    async fn probe(&self, id: BlobStoreId) -> Result<(), ProbeFailure> {
        let store = self.store_by_id(id).await?;
        store
            .health()
            .await
            .map_err(|error| ProbeFailure::Unreachable(Box::new(error)))
    }

    fn forget(&self, id: BlobStoreId) {
        self.invalidate(id);
    }
}

impl From<RegistryError> for ProbeFailure {
    fn from(error: RegistryError) -> Self {
        let code = match &error {
            // The definition is wrong or its secret is missing: nobody can use the store.
            RegistryError::Build(_) => return Self::Unreachable(Box::new(error)),
            RegistryError::Repo(_) => STORE_UNAVAILABLE,
            // Deleted since the caller read the list.
            RegistryError::Unknown(_) => NOT_FOUND,
        };
        Self::Unchecked {
            code,
            cause: Box::new(error),
        }
    }
}

/// An answer and when it was obtained.
#[derive(Debug, Clone, Copy)]
struct Answer {
    report: StoreReport,
    at: OffsetDateTime,
}

impl Answer {
    /// An answer from the future is not fresh: the clock was set back, and it would be served
    /// until the clock has caught up.
    fn is_fresh(&self, now: OffsetDateTime) -> bool {
        let age = now - self.at;
        !age.is_negative() && age < FRESH_FOR
    }
}

/// The last answer of one store. Held across the probe of that store, so that callers who come
/// meanwhile wait for its answer instead of probing too.
type Slot = Arc<tokio::sync::Mutex<Option<Answer>>>;

/// Probes stores and remembers their answers. One per node, shared by everything that reports a
/// health.
pub struct StoreHealth {
    probe: Arc<dyn StoreProbe>,
    clock: Arc<dyn Clock>,
    // Held only for the instant of a map operation, never across an await.
    slots: Mutex<HashMap<BlobStoreId, Slot>>,
}

impl StoreHealth {
    /// Answers through `probe`, with the times of `clock`.
    #[must_use]
    pub fn new(probe: Arc<dyn StoreProbe>, clock: Arc<dyn Clock>) -> Self {
        Self {
            probe,
            clock,
            slots: Mutex::new(HashMap::new()),
        }
    }

    /// The answers for `ids`, in their order. The stores are probed at the same time, so one that
    /// does not answer costs its own timeout and delays no other probe.
    pub async fn check_all(&self, ids: impl IntoIterator<Item = BlobStoreId>) -> Vec<StoreReport> {
        join_all(ids.into_iter().map(|id| self.check(id))).await
    }

    /// The answer for `id`: the last one while it is fresh, otherwise that of a new probe.
    pub async fn check(&self, id: BlobStoreId) -> StoreReport {
        let slot = self.slot(id);
        let mut last = slot.lock().await;
        let now = self.clock.now();
        if let Some(answer) = last.filter(|answer| answer.is_fresh(now)) {
            return answer.report;
        }
        let report = self.ask(id, now).await;
        *last = Some(Answer { report, at: now });
        report
    }

    /// Drops what is known about `id`, after its definition was changed or deleted. A probe that
    /// is under way ends in a slot nobody reads any more.
    pub fn forget(&self, id: BlobStoreId) {
        self.probe.forget(id);
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
    }

    fn slot(&self, id: BlobStoreId) -> Slot {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(slots.entry(id).or_default())
    }

    async fn ask(&self, id: BlobStoreId, at: OffsetDateTime) -> StoreReport {
        let result = self.bounded_probe(id).await;
        if let Err(failure) = &result {
            tracing::warn!(
                blob_store = %id,
                error = failure.cause(),
                "a blob store did not pass its health check"
            );
        }
        StoreReport::of(result, at)
    }

    /// One probe under the timeout. It runs as a task of its own, so a panic in a store does not
    /// end the request that asked, and it is aborted when nobody waits for it any more.
    async fn bounded_probe(&self, id: BlobStoreId) -> Result<(), ProbeFailure> {
        let probe = Arc::clone(&self.probe);
        let task = AbortOnDropHandle::new(tokio::spawn(async move { probe.probe(id).await }));
        match tokio::time::timeout(PROBE_TIMEOUT, task).await {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => Err(ProbeFailure::Unchecked {
                code: INTERNAL_ERROR,
                cause: Box::new(error),
            }),
            Err(elapsed) => Err(ProbeFailure::Unreachable(Box::new(elapsed))),
        }
    }
}
