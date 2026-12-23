//! `If-Match` on `PUT` and `DELETE /api/v1/cleanup-policies/{policy_id}`.

use rustryx_core::ports::SystemClock;
use rustryx_testkit::MemStore;

use super::*;
use crate::wiring::if_match::test_client::send;
use crate::wiring::repositories::tests::router_with;

const REQUIRED: (StatusCode, &str) = (StatusCode::PRECONDITION_REQUIRED, "precondition_required");
const FAILED: (StatusCode, &str) = (StatusCode::PRECONDITION_FAILED, "precondition_failed");

/// The policy routes alone: the whole module also needs a garbage collector.
struct Policies(OpsApi);

impl RouteModule for Policies {
    fn name(&self) -> &'static str {
        "policies"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        routes
            .route(
                "/api/v1/cleanup-policies",
                Requires::Admin,
                post(create_policy).with_state(self.0.clone()),
            )
            .route(
                "/api/v1/cleanup-policies/{policy_id}",
                Requires::Admin,
                get(get_policy)
                    .put(update_policy)
                    .delete(delete_policy)
                    .with_state(self.0.clone()),
            )
    }
}

fn app() -> axum::Router {
    let store = MemStore::with_builtin_roles();
    router_with(Arc::new(Policies(OpsApi {
        cleanup: Arc::new(store.clone()),
        runs: Arc::new(store.clone()),
        gc: Arc::new(store.clone()),
        repositories: Arc::new(store),
        clock: Arc::new(SystemClock),
        // Only a DELETE with `force=true` touches the pool. A lazy pool opens no connection.
        pool: sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://app:pw@127.0.0.1:1/rustryx")
            .expect("lazy pool"),
    })))
}

fn policy(name: &str) -> Value {
    json!({ "name": name, "format": "raw", "criteria": { "older_than_days": 30 } })
}

#[tokio::test]
async fn a_change_of_a_cleanup_policy_needs_the_version_that_was_read() {
    let app = app();
    let uri = "/api/v1/cleanup-policies";
    let created = send(&app, "POST", uri, None, Some(&policy("old"))).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let uri = format!("{uri}/{}", created.body["id"].as_str().expect("id"));
    let tag = created.etag.expect("tag");
    let next = policy("new");

    let missing = send(&app, "PUT", &uri, None, Some(&next)).await;
    assert_eq!(missing.refusal(), REQUIRED);
    let bare = tag.trim_matches('"').to_owned();
    for wrong in ["\"99\"", "", "*", &bare, &format!("W/{tag}")] {
        let refused = send(&app, "PUT", &uri, Some(wrong), Some(&next)).await;
        assert_eq!(refused.refusal(), FAILED, "{wrong}");
    }
    let untouched = send(&app, "GET", &uri, None, None).await;
    assert_eq!(untouched.body["name"], "old");

    let changed = send(&app, "PUT", &uri, Some(&tag), Some(&next)).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["name"], "new");
    assert_ne!(changed.etag.as_ref(), Some(&tag), "the version moved");
    let repeated = send(&app, "PUT", &uri, Some(&tag), Some(&next)).await;
    assert_eq!(repeated.refusal(), FAILED);
}

#[tokio::test]
async fn deleting_a_cleanup_policy_checks_the_version_only_when_it_is_sent() {
    let app = app();
    let uri = "/api/v1/cleanup-policies";
    let mut created = Vec::new();
    for name in ["read", "unread"] {
        let policy = send(&app, "POST", uri, None, Some(&policy(name))).await;
        assert_eq!(policy.status, StatusCode::CREATED, "{}", policy.body);
        let id = policy.body["id"].as_str().expect("id");
        created.push((format!("{uri}/{id}"), policy.etag.expect("tag")));
    }
    let (read, tag) = &created[0];

    for wrong in ["\"99\"", "*"] {
        let refused = send(&app, "DELETE", read, Some(wrong), None).await;
        assert_eq!(refused.refusal(), FAILED, "{wrong}");
        // The pool of this test answers nothing: 412 and not 503 shows that a stale tag is
        // refused before `force` detaches the policy from its repositories.
        let forced = format!("{read}?force=true");
        let refused = send(&app, "DELETE", &forced, Some(wrong), None).await;
        assert_eq!(refused.refusal(), FAILED, "{wrong}");
    }
    assert_eq!(
        send(&app, "GET", read, None, None).await.status,
        StatusCode::OK
    );

    let deleted = send(&app, "DELETE", read, Some(tag), None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let again = send(&app, "DELETE", read, Some(tag), None).await;
    assert_eq!(again.refusal(), (StatusCode::NOT_FOUND, "not_found"));
    let unread = send(&app, "DELETE", &created[1].0, None, None).await;
    assert_eq!(unread.status, StatusCode::NO_CONTENT);
}
