//! `GET /api/v1/content-selectors`.

use rustryx_core::identity::ContentSelector;
use rustryx_core::ids::ContentSelectorId;
use rustryx_core::ports::SelectorRepo;
use serde_json::json;
use time::OffsetDateTime;

use super::node;

#[tokio::test]
async fn a_selector_has_exactly_these_fields() {
    let node = node().await;
    let empty = node.read("/api/v1/content-selectors", "admin").await;
    assert_eq!(empty, json!({ "items": [], "next": null }));

    let selector = ContentSelector {
        id: ContentSelectorId::generate(),
        name: "releases".to_owned(),
        description: "Released files".to_owned(),
        expression: "path.startsWith(\"/releases/\")".to_owned(),
        updated_at: OffsetDateTime::UNIX_EPOCH,
    };
    SelectorRepo::create(&node.store, &selector)
        .await
        .expect("selector");
    let stored = SelectorRepo::get(&node.store, selector.id)
        .await
        .expect("read")
        .expect("stored");
    assert_eq!(
        node.read("/api/v1/content-selectors", "admin").await,
        json!({
            "items": [{
                "id": selector.id.to_string(),
                "name": "releases",
                "description": "Released files",
                "expression": "path.startsWith(\"/releases/\")",
                "updated_at": super::stamp(stored.updated_at),
                "used_by_privileges": [],
            }],
            "next": null,
        })
    );
}
