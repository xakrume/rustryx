//! The audit record of `POST /api/v1/repositories`.

use std::sync::Arc;

use http::StatusCode;
use rustryx_core::audit::{ActorKind, AuditKind};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::blob_store_def;
use serde_json::{Value, json};

use super::tests::{router_auditing, router_over};
use crate::wiring::if_match::test_client::{PEER, send};
use crate::wiring::mutation_audit::tests::{BrokenSink, capture_errors, unavailable};

const URI: &str = "/api/v1/repositories";

fn store() -> MemStore {
    MemStore::with_builtin_roles().with_default_blob_store()
}

fn hosted(name: &str) -> Value {
    json!({
        "name": name,
        "format": "raw",
        "repo_type": "hosted",
        "blob_store_id": blob_store_def().id,
        "quota_bytes": 4096,
    })
}

#[tokio::test]
async fn creating_a_repository_is_recorded_with_its_caller_and_request() {
    let store = store();
    let app = router_over(&store);
    let created = send(&app, "POST", URI, None, Some(&hosted("raw-files"))).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let events = store.audit_sink().events();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.kind, AuditKind::ConfigChange);
    assert_eq!(event.action, "repository.create");
    assert_eq!(event.outcome, "success");
    assert_eq!(event.actor_name, "admin");
    assert_eq!(event.actor_kind, ActorKind::User);
    assert_eq!(event.target.as_deref(), Some("raw-files"));
    assert_eq!(event.client_ip.as_deref(), Some(PEER));
    assert!(event.request_id.is_some());
    assert_eq!(event.request_id, created.request_id);
    assert_eq!(
        event.detail,
        json!({
            "format": "raw",
            "repo_type": "hosted",
            "blob_store_id": blob_store_def().id,
            "write_policy": "allow_once",
            "allow_anonymous": false,
            "online": true,
            "quota_bytes": 4096,
            "upstream_host": null,
            "members": null,
        })
    );
}

/// The sink here does not scrub: the handler itself must leave the secrets out.
#[tokio::test]
async fn must_not_record_a_secret_of_the_proxy_configuration() {
    let store = store();
    let app = router_over(&store);
    let proxy = json!({
        "name": "raw-proxy",
        "format": "raw",
        "repo_type": "proxy",
        "blob_store_id": blob_store_def().id,
        "proxy": { "remote_url": "https://upstream.example/marker-path?key=marker-query" },
        "format_config": { "upstream": { "password": "marker-password" } },
    });
    let created = send(&app, "POST", URI, None, Some(&proxy)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let events = store.audit_sink().events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].detail["upstream_host"], "upstream.example");
    let text = serde_json::to_string(&events[0]).expect("json");
    assert!(!text.contains("marker"), "{text}");
}

#[tokio::test]
async fn must_not_record_a_create_that_was_refused() {
    let store = store();
    let app = router_over(&store);
    let first = send(&app, "POST", URI, None, Some(&hosted("raw-files"))).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    let taken = send(&app, "POST", URI, None, Some(&hosted("raw-files"))).await;
    assert_eq!(taken.refusal(), (StatusCode::CONFLICT, "already_exists"));
    assert_eq!(store.audit_sink().events().len(), 1);
}

#[tokio::test]
async fn must_not_answer_201_when_the_record_cannot_be_written() {
    let app = router_auditing(&store(), Arc::new(BrokenSink(unavailable)));
    let created = send(&app, "POST", URI, None, Some(&hosted("raw-files"))).await;
    assert_eq!(
        created.refusal(),
        (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable")
    );
    assert!(!created.body.to_string().contains("pool-detail"));
}

/// One line, with what an operator needs to find the request and the change.
#[tokio::test]
async fn a_failed_record_is_logged_once_with_its_request_and_action() {
    let (logs, _guard) = capture_errors();
    let app = router_auditing(&store(), Arc::new(BrokenSink(unavailable)));
    let created = send(&app, "POST", URI, None, Some(&hosted("raw-files"))).await;

    let lines = logs.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(created.request_id.is_some());
    assert_eq!(
        lines[0]["request_id"].as_str(),
        created.request_id.as_deref()
    );
    let error = lines[0]["error"].as_str().expect("error");
    assert!(error.contains("repository.create"), "{error}");
    assert!(error.contains("pool-detail"), "{error}");
}
