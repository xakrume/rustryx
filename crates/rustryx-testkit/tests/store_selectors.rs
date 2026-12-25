//! `MemStore`: a content selector is replaced and deleted only while nobody changed it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration tests: a panic is the failure signal"
)]

use rustryx_core::StoreError;
use rustryx_core::identity::ContentSelector;
use rustryx_core::ids::ContentSelectorId;
use rustryx_core::ports::SelectorRepo;
use rustryx_testkit::MemStore;
use time::{Duration, OffsetDateTime};

fn selector(name: &str) -> ContentSelector {
    ContentSelector {
        id: ContentSelectorId::generate(),
        name: name.to_owned(),
        description: String::new(),
        expression: "true".to_owned(),
        updated_at: OffsetDateTime::UNIX_EPOCH,
    }
}

fn edited(selector: &ContentSelector, expression: &str) -> ContentSelector {
    ContentSelector {
        expression: expression.to_owned(),
        updated_at: selector.updated_at + Duration::seconds(1),
        ..selector.clone()
    }
}

#[tokio::test]
async fn of_two_writers_that_read_the_same_selector_one_is_refused() {
    let store = MemStore::new();
    let selectors: &dyn SelectorRepo = &store;
    let read = selector("releases");
    selectors.create(&read).await.unwrap();

    let first = edited(&read, "path =^ \"/a/\"");
    assert!(
        selectors
            .update_seen(&first, read.updated_at)
            .await
            .unwrap()
    );
    let second = edited(&read, "path =^ \"/b/\"");
    assert!(
        !selectors
            .update_seen(&second, read.updated_at)
            .await
            .unwrap()
    );
    assert!(
        !selectors
            .delete_seen(read.id, read.updated_at)
            .await
            .unwrap()
    );

    let stored = selectors.get(read.id).await.unwrap().unwrap();
    assert_eq!(stored.expression, first.expression);
    assert_eq!(stored.updated_at, first.updated_at);
    assert!(
        selectors
            .delete_seen(read.id, stored.updated_at)
            .await
            .unwrap()
    );
    assert!(selectors.get(read.id).await.unwrap().is_none());
}

#[tokio::test]
async fn a_conditional_write_keeps_the_refusals_of_the_plain_one() {
    let store = MemStore::new();
    let selectors: &dyn SelectorRepo = &store;
    let ghost = selector("ghost");
    assert!(matches!(
        selectors.update_seen(&ghost, ghost.updated_at).await,
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        selectors.delete_seen(ghost.id, ghost.updated_at).await,
        Err(StoreError::NotFound(_))
    ));
    let (first, second) = (selector("first"), selector("second"));
    selectors.create(&first).await.unwrap();
    selectors.create(&second).await.unwrap();
    let clash = ContentSelector {
        name: "first".to_owned(),
        ..second.clone()
    };
    assert!(matches!(
        selectors.update_seen(&clash, second.updated_at).await,
        Err(StoreError::Conflict(_))
    ));
}
