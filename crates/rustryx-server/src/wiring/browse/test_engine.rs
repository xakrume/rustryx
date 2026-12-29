//! The format engine of the browse tests.

use std::sync::Arc;

use async_trait::async_trait;
use rustryx_core::error::BlobError;
use rustryx_core::ids::BlobStoreId;
use rustryx_core::ports::{BlobStore, RbacChecker, SystemClock};
use rustryx_format_core::FormatEngine;
use rustryx_format_core::context::{BlobStoreRegistry, Ports};
use rustryx_testkit::{MemAuditSink, MemBlobStore, MemStore};

use crate::wiring::formats;

struct OneStore(Arc<MemBlobStore>);

#[async_trait]
impl BlobStoreRegistry for OneStore {
    async fn store_by_id(&self, _: BlobStoreId) -> Result<Arc<dyn BlobStore>, BlobError> {
        Ok(Arc::clone(&self.0) as Arc<dyn BlobStore>)
    }
}

/// An engine over `store` with every format of the node and an audit nobody reads.
pub(super) fn engine(store: &MemStore, rbac: &Arc<dyn RbacChecker>) -> FormatEngine {
    let ports = Ports::from_store(
        Arc::new(store.clone()),
        Arc::clone(rbac),
        Arc::new(MemAuditSink::new()),
        Arc::new(SystemClock),
        Arc::new(OneStore(Arc::new(MemBlobStore::new()))),
    );
    FormatEngine::builder(ports, formats::registry().expect("formats"))
        .build()
        .expect("engine")
}
