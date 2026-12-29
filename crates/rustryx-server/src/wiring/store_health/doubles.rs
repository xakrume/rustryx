//! A probe that answers what a test tells it to.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rustryx_core::error::BlobError;
use rustryx_core::ids::BlobStoreId;
use rustryx_core::ports::Clock;

use super::{ProbeFailure, StoreHealth, StoreProbe};

/// How a store takes a probe.
#[derive(Debug, Clone, Copy)]
pub(in crate::wiring) enum Behaviour {
    /// Answers ok.
    Answers,
    /// Answers ok after a while.
    AnswersAfter(Duration),
    /// Answers with an error whose text must not reach a client.
    Fails,
    /// Never answers.
    Hangs,
    /// Ends the probing task.
    Panics,
}

/// A store without a behaviour of its own answers ok.
#[derive(Default)]
pub(in crate::wiring) struct FakeProbe {
    behaviours: Mutex<HashMap<BlobStoreId, Behaviour>>,
    probed: Mutex<Vec<BlobStoreId>>,
}

impl FakeProbe {
    pub(in crate::wiring) fn set(&self, id: BlobStoreId, behaviour: Behaviour) {
        self.behaviours.lock().expect("lock").insert(id, behaviour);
    }

    /// How many probes were started.
    pub(in crate::wiring) fn started(&self) -> usize {
        self.probed.lock().expect("lock").len()
    }

    fn start(&self, id: BlobStoreId) -> Behaviour {
        self.probed.lock().expect("lock").push(id);
        let behaviours = self.behaviours.lock().expect("lock");
        behaviours.get(&id).copied().unwrap_or(Behaviour::Answers)
    }
}

#[async_trait]
impl StoreProbe for FakeProbe {
    async fn probe(&self, id: BlobStoreId) -> Result<(), ProbeFailure> {
        match self.start(id) {
            Behaviour::Answers => Ok(()),
            Behaviour::AnswersAfter(delay) => {
                tokio::time::sleep(delay).await;
                Ok(())
            }
            Behaviour::Fails => Err(ProbeFailure::Unreachable(Box::new(BlobError::Unavailable(
                "backend-detail".to_owned(),
            )))),
            Behaviour::Hangs => std::future::pending().await,
            Behaviour::Panics => panic!("the probe of this test panics"),
        }
    }

    fn forget(&self, _: BlobStoreId) {}
}

/// A health in which every store answers ok.
pub(in crate::wiring) fn healthy(clock: Arc<dyn Clock>) -> Arc<StoreHealth> {
    Arc::new(StoreHealth::new(Arc::new(FakeProbe::default()), clock))
}

/// A health in which `id` takes a probe as `behaviour` says and every other store answers ok.
pub(in crate::wiring) fn with_store(
    id: BlobStoreId,
    behaviour: Behaviour,
    clock: Arc<dyn Clock>,
) -> Arc<StoreHealth> {
    let probe = FakeProbe::default();
    probe.set(id, behaviour);
    Arc::new(StoreHealth::new(Arc::new(probe), clock))
}
