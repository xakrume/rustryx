//! What the summary answers when a port it reads is down.
//!
//! A widget that failed is null like one the caller may not see. `degraded` tells the two
//! apart: a boolean for an administrator, null for everyone else. The home page relies on it.

use std::sync::Arc;

use http::StatusCode;
use rustryx_core::ids::UserId;
use rustryx_testkit::MemStore;
use serde_json::Value;

use super::DashboardDeps;
use super::tests::{ADMIN, READER, deps, serve, stocked, summary};
use crate::wiring::mutation_audit::tests::capture_errors;

/// The widgets a failing port can take down.
const WIDGETS: [&str; 4] = [
    "storage",
    "recent_activity",
    "failed_tasks",
    "setup_checklist",
];

/// A store of its own that answers every call with an outage.
fn down() -> Arc<MemStore> {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    store.set_unavailable(true);
    Arc::new(store)
}

/// Each port behind a widget, taken down alone: its name, the widget, and the ports.
fn outages(store: &MemStore) -> [(&'static str, &'static str, DashboardDeps); 5] {
    [
        (
            "blob stores",
            "storage",
            DashboardDeps {
                blob_stores: down(),
                ..deps(store)
            },
        ),
        (
            "blobs",
            "storage",
            DashboardDeps {
                blobs: down(),
                ..deps(store)
            },
        ),
        (
            "audit log",
            "recent_activity",
            DashboardDeps {
                audit: down(),
                ..deps(store)
            },
        ),
        (
            "task runs",
            "failed_tasks",
            DashboardDeps {
                task_runs: down(),
                ..deps(store)
            },
        ),
        (
            "tokens",
            "setup_checklist",
            DashboardDeps {
                tokens: down(),
                ..deps(store)
            },
        ),
    ]
}

/// The summary as the administrator with an account sees it. The account matters: without one
/// the checklist does not read the tokens.
async fn as_admin(deps: DashboardDeps) -> (StatusCode, Value) {
    summary(&serve(deps, Some(UserId::generate())), Some(ADMIN)).await
}

#[tokio::test]
async fn a_widget_that_fails_is_null_and_leaves_the_others_as_they_were() {
    let store = stocked(&[]).await;
    let (_, healthy) = as_admin(deps(&store)).await;
    for (port, failed, deps) in outages(&store) {
        let (status, body) = as_admin(deps).await;
        assert_eq!(status, StatusCode::OK, "{port}: {body}");
        assert_eq!(body["degraded"], true, "{port}");
        assert_eq!(body["repositories"], healthy["repositories"], "{port}");
        for widget in WIDGETS {
            if widget == failed {
                assert!(body[widget].is_null(), "{port}: {}", body[widget]);
            } else {
                assert!(body[widget].is_array(), "{port}: {widget}");
                assert_eq!(body[widget], healthy[widget], "{port}: {widget}");
            }
        }
    }
}

#[tokio::test]
async fn every_widget_can_fail_at_once() {
    let store = stocked(&[]).await;
    let deps = DashboardDeps {
        blob_stores: down(),
        audit: down(),
        task_runs: down(),
        tokens: down(),
        ..deps(&store)
    };
    let (status, body) = as_admin(deps).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["repositories"]["total"], 1);
    assert_eq!(body["degraded"], true);
    for widget in WIDGETS {
        assert!(body[widget].is_null(), "{widget}");
    }
}

#[tokio::test]
async fn a_node_without_failures_is_not_degraded() {
    let store = stocked(&[]).await;
    let (status, body) = as_admin(deps(&store)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["degraded"], false);
    for widget in WIDGETS {
        assert!(body[widget].is_array(), "{widget}");
    }
}

/// Null, not `true`: an account without the role would read a boolean as widgets that failed.
#[tokio::test]
async fn must_not_tell_a_caller_without_the_role_that_a_widget_failed() {
    let store = stocked(&[]).await;
    for (port, _, deps) in outages(&store) {
        let router = serve(deps, None);
        for who in [Some(READER), None] {
            let (status, body) = summary(&router, who).await;
            assert_eq!(status, StatusCode::OK, "{port}: {body}");
            assert_eq!(body.get("degraded"), Some(&Value::Null), "{port}");
        }
    }
}

/// Without the list there are no counts, and a page of zeros would be a wrong answer.
#[tokio::test]
async fn must_not_answer_without_the_repository_list() {
    let store = stocked(&[]).await;
    let deps = DashboardDeps {
        repositories: down(),
        ..deps(&store)
    };
    let (status, body) = as_admin(deps).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "store_unavailable");
}

#[tokio::test]
async fn a_failed_widget_is_named_in_the_log_with_its_cause() {
    let store = stocked(&[]).await;
    for (port, failed, deps) in outages(&store) {
        let (logs, _guard) = capture_errors();
        as_admin(deps).await;
        let lines = logs.lines();
        assert_eq!(lines.len(), 1, "{port}: {lines:?}");
        assert_eq!(lines[0]["widget"], failed, "{port}");
        let cause = lines[0]["error"].as_str().unwrap_or_default();
        assert!(cause.contains("store unavailable"), "{port}: {lines:?}");
    }
}
