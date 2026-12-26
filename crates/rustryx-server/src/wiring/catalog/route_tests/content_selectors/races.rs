//! Two administrators that read the same selector: the store decides whose write stands.

use std::sync::Arc;

use async_trait::async_trait;
use http::StatusCode;
use rustryx_core::error::StoreError;
use rustryx_core::identity::ContentSelector;
use rustryx_core::ids::ContentSelectorId;
use rustryx_core::ports::{AuditSink, SelectorRepo};
use rustryx_testkit::MemStore;
use time::{Duration, OffsetDateTime};

use super::{created, input, send};
use crate::wiring::catalog::route_tests::{Node, node_of};
use crate::wiring::catalog::{CatalogDeps, CatalogModule};
use crate::wiring::catalog_search_tests::deps;

/// A store in which another administrator changes the selector after a request read it and
/// before the request writes.
struct Raced(MemStore);

impl Raced {
    async fn overtake(&self, id: ContentSelectorId) {
        let read = SelectorRepo::get(&self.0, id).await.expect("read");
        let read = read.expect("stored");
        let theirs = ContentSelector {
            description: "theirs".to_owned(),
            updated_at: read.updated_at + Duration::seconds(1),
            ..read
        };
        SelectorRepo::update(&self.0, &theirs).await.expect("write");
    }
}

#[async_trait]
impl SelectorRepo for Raced {
    async fn get(&self, id: ContentSelectorId) -> Result<Option<ContentSelector>, StoreError> {
        SelectorRepo::get(&self.0, id).await
    }

    async fn list(&self) -> Result<Vec<ContentSelector>, StoreError> {
        SelectorRepo::list(&self.0).await
    }

    async fn create(&self, selector: &ContentSelector) -> Result<(), StoreError> {
        SelectorRepo::create(&self.0, selector).await
    }

    async fn update(&self, selector: &ContentSelector) -> Result<(), StoreError> {
        SelectorRepo::update(&self.0, selector).await
    }

    async fn delete(&self, id: ContentSelectorId) -> Result<(), StoreError> {
        SelectorRepo::delete(&self.0, id).await
    }

    async fn update_seen(
        &self,
        selector: &ContentSelector,
        seen: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        self.overtake(selector.id).await;
        SelectorRepo::update_seen(&self.0, selector, seen).await
    }

    async fn delete_seen(
        &self,
        id: ContentSelectorId,
        seen: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        self.overtake(id).await;
        SelectorRepo::delete_seen(&self.0, id, seen).await
    }
}

fn raced_module(store: &MemStore, audit: Arc<dyn AuditSink>) -> CatalogModule {
    CatalogModule::new(CatalogDeps {
        selectors: Arc::new(Raced(store.clone())),
        ..deps(store, audit)
    })
}

async fn raced() -> Node {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let audit = Arc::new(store.audit_sink());
    node_of(store, audit, raced_module).await
}

const STALE: (StatusCode, &str) = (StatusCode::PRECONDITION_FAILED, "precondition_failed");

#[tokio::test]
async fn must_not_overwrite_a_change_made_after_the_selector_was_read() {
    let node = raced().await;
    let first = created(&node, "releases", "path.startsWith(\"/a/\")").await;
    let mine = input("releases", "true");

    let late = send(&node, "PUT", &first.uri(), Some(first.tag()), Some(&mine)).await;
    assert_eq!(late.refusal(), STALE, "{}", late.body);
    let stored = send(&node, "GET", &first.uri(), None, None).await;
    assert_eq!(stored.body["description"], "theirs");
    assert_eq!(stored.body["expression"], "path.startsWith(\"/a/\")");
    // Only the creation: a refused write is not a change.
    assert_eq!(node.store.audit_sink().events().len(), 1);
}

#[tokio::test]
async fn must_not_delete_a_selector_that_changed_after_it_was_read() {
    let node = raced().await;
    let first = created(&node, "releases", "true").await;

    let late = send(&node, "DELETE", &first.uri(), Some(first.tag()), None).await;
    assert_eq!(late.refusal(), STALE, "{}", late.body);
    let stored = send(&node, "GET", &first.uri(), None, None).await;
    assert_eq!(stored.body["description"], "theirs");
    assert_eq!(node.store.audit_sink().events().len(), 1);

    // Without `If-Match` the caller asked for the selector to go, whatever it holds.
    let blind = send(&node, "DELETE", &first.uri(), None, None).await;
    assert_eq!(blind.status, StatusCode::NO_CONTENT);
}
