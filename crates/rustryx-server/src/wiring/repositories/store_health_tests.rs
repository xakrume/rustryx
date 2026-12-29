//! The health in the blob store views.

use std::sync::Arc;

use http::StatusCode;
use rustryx_core::ids::BlobStoreId;
use rustryx_core::ports::{BlobStoreRepo, Clock};
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use rustryx_testkit::fixtures::blob_store_def;
use rustryx_testkit::{FixedClock, MemStore};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;

use super::tests::{Gate, router_over, router_with};
use super::{RepoHttp, RepositoriesModule};
use crate::wiring::if_match::test_client::send;
use crate::wiring::store_health::doubles::{Behaviour, FakeProbe};
use crate::wiring::store_health::{StoreHealth, StoreProbe};

const NOW: OffsetDateTime = datetime!(2026-12-06 06:00 UTC);
const DEFAULT: &str = "/api/v1/blob-stores/default";

/// The blob store routes over two stores, `default` and `lost`, of which `lost` is down.
struct Node {
    app: axum::Router,
    clock: FixedClock,
    probe: Arc<FakeProbe>,
}

async fn node() -> Node {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let mut lost = blob_store_def();
    lost.id = BlobStoreId::generate();
    lost.name = "lost".to_owned();
    BlobStoreRepo::create(&store, &lost).await.expect("store");
    let probe = Arc::new(FakeProbe::default());
    probe.set(lost.id, Behaviour::Fails);
    let clock = FixedClock::new(NOW);
    let shared: Arc<dyn Clock> = Arc::new(clock.clone());
    let health = StoreHealth::new(
        Arc::clone(&probe) as Arc<dyn StoreProbe>,
        Arc::clone(&shared),
    );
    let module = RepositoriesModule::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        Arc::new(Gate),
        Arc::new(store.audit_sink()),
        shared,
        RepoHttp {
            base_url: None,
            require_https: false,
            anonymous_enabled: false,
            upstream: UpstreamUrlPolicy::any_public(),
        },
    )
    .with_store_health(Arc::new(health));
    Node {
        app: router_with(Arc::new(module)),
        clock,
        probe,
    }
}

async fn health(app: &axum::Router, uri: &str) -> Value {
    let answer = send(app, "GET", uri, None, None).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.body["health"].clone()
}

fn ok_at(at: &str) -> Value {
    json!({ "state": "ok", "checked_at": at, "last_error_code": null })
}

#[tokio::test]
async fn the_list_and_the_view_say_which_store_is_down_and_when_it_was_checked() {
    let node = node().await;
    let down = json!({
        "state": "unreachable",
        "checked_at": "2026-12-06T06:00:00Z",
        "last_error_code": "blob_store_unavailable"
    });
    let list = send(&node.app, "GET", "/api/v1/blob-stores", None, None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.body);
    assert_eq!(list.body["items"][0]["name"], "default");
    assert_eq!(
        list.body["items"][0]["health"],
        ok_at("2026-12-06T06:00:00Z")
    );
    assert_eq!(list.body["items"][1]["name"], "lost");
    assert_eq!(list.body["items"][1]["health"], down);

    // Later, but from the same check: the view names the time of the check, not its own.
    node.clock.advance(std::time::Duration::from_secs(10));
    assert_eq!(health(&node.app, "/api/v1/blob-stores/lost").await, down);
    assert_eq!(node.probe.started(), 2);
}

#[tokio::test]
async fn must_not_show_the_health_from_before_an_edit() {
    let node = node().await;
    health(&node.app, DEFAULT).await;
    node.clock.advance(std::time::Duration::from_secs(10));
    let tag = send(&node.app, "GET", DEFAULT, None, None).await.etag;
    let patch = json!({ "quota_bytes": 1 });
    let edited = send(&node.app, "PATCH", DEFAULT, tag.as_deref(), Some(&patch)).await;
    assert_eq!(edited.status, StatusCode::OK, "{}", edited.body);
    assert_eq!(edited.body["health"], ok_at("2026-12-06T06:00:10Z"));
}

/// Never green without a check.
#[tokio::test]
async fn a_node_that_checks_nothing_reports_unknown() {
    let app = router_over(&MemStore::with_builtin_roles().with_default_blob_store());
    assert_eq!(
        health(&app, DEFAULT).await,
        json!({ "state": "unknown", "checked_at": null, "last_error_code": null })
    );
}
