//! `GET /api/v1/routing-rules`.

use rustryx_core::ids::RoutingRuleId;
use rustryx_core::ports::RoutingRuleRepo;
use rustryx_core::routing::{RoutingMode, RoutingRule};
use serde_json::json;
use time::OffsetDateTime;

use super::{node, stamp};

#[tokio::test]
async fn a_rule_has_exactly_these_fields() {
    let node = node().await;
    let empty = node.read("/api/v1/routing-rules", "admin").await;
    assert_eq!(empty, json!({ "items": [], "next": null }));

    let rule = RoutingRule::new(
        RoutingRuleId::generate(),
        "no-internal",
        RoutingMode::Block,
        vec!["^/internal/".to_owned()],
        OffsetDateTime::UNIX_EPOCH,
    );
    RoutingRuleRepo::create(&node.store, &rule)
        .await
        .expect("rule");
    let stored = RoutingRuleRepo::get(&node.store, rule.id)
        .await
        .expect("read")
        .expect("stored");
    assert_eq!(
        node.read("/api/v1/routing-rules", "admin").await,
        json!({
            "items": [{
                "id": rule.id.to_string(),
                "name": "no-internal",
                "mode": "block",
                "patterns": ["^/internal/"],
                "description": "",
                "version": 1,
                "created_at": stamp(stored.created_at),
                "updated_at": stamp(stored.updated_at),
                "assigned_repositories": [],
            }],
            "next": null,
        })
    );
}
