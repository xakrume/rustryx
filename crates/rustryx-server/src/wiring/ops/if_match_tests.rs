//! `If-Match` on `PUT` and `DELETE /api/v1/cleanup-policies/{policy_id}`.

use async_trait::async_trait;
use rustryx_core::error::StoreError;
use rustryx_core::ids::RepositoryId;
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
    app_over(&store, Arc::new(store.clone()))
}

fn app_over(store: &MemStore, cleanup: Arc<dyn CleanupPolicyRepo>) -> axum::Router {
    router_with(Arc::new(Policies(OpsApi {
        cleanup,
        runs: Arc::new(store.clone()),
        gc: Arc::new(store.clone()),
        repositories: Arc::new(store.clone()),
        clock: Arc::new(SystemClock),
        // Only a DELETE with `force=true` touches the pool. A lazy pool opens no connection.
        pool: sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://app:pw@127.0.0.1:1/rustryx")
            .expect("lazy pool"),
        definitions: Arc::new(store.clone()),
        task_runs: Arc::new(store.clone()),
        audit: Arc::new(store.audit_sink()),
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

/// A store in which another writer changes the policy between the read and the write of a
/// request. The conflict is reported with the text of the caller's choice.
struct Raced {
    store: MemStore,
    text: &'static str,
}

#[async_trait]
impl CleanupPolicyRepo for Raced {
    async fn create(&self, policy: &CleanupPolicy) -> Result<(), StoreError> {
        CleanupPolicyRepo::create(&self.store, policy).await
    }

    async fn get(&self, id: CleanupPolicyId) -> Result<Option<CleanupPolicy>, StoreError> {
        CleanupPolicyRepo::get(&self.store, id).await
    }

    async fn list(&self) -> Result<Vec<CleanupPolicy>, StoreError> {
        CleanupPolicyRepo::list(&self.store).await
    }

    async fn update(&self, policy: &CleanupPolicy, expected: i64) -> Result<(), StoreError> {
        let mut other = policy.clone();
        other.name = "theirs".to_owned();
        CleanupPolicyRepo::update(&self.store, &other, expected).await?;
        Err(StoreError::Conflict(self.text.to_owned()))
    }

    async fn delete(&self, id: CleanupPolicyId) -> Result<(), StoreError> {
        CleanupPolicyRepo::delete(&self.store, id).await
    }

    async fn repositories_using(
        &self,
        id: CleanupPolicyId,
    ) -> Result<Vec<RepositoryId>, StoreError> {
        self.store.repositories_using(id).await
    }
}

#[tokio::test]
async fn an_update_that_lost_the_race_is_412_whatever_the_store_says() {
    for text in ["it was changed by someone else", "it already moved"] {
        let store = MemStore::with_builtin_roles();
        let cleanup = Raced {
            store: store.clone(),
            text,
        };
        let app = app_over(&store, Arc::new(cleanup));
        let uri = "/api/v1/cleanup-policies";
        let created = send(&app, "POST", uri, None, Some(&policy("old"))).await;
        let uri = format!("{uri}/{}", created.body["id"].as_str().expect("id"));

        let mine = policy("mine");
        let lost = send(&app, "PUT", &uri, created.etag.as_deref(), Some(&mine)).await;
        assert_eq!(lost.refusal(), FAILED, "{text}");
        assert!(!lost.body.to_string().contains(text), "{}", lost.body);
        let kept = send(&app, "GET", &uri, None, None).await;
        assert_eq!(kept.body["name"], "theirs");
    }
}

#[tokio::test]
async fn a_taken_name_is_still_409() {
    let app = app();
    let uri = "/api/v1/cleanup-policies";
    send(&app, "POST", uri, None, Some(&policy("taken"))).await;
    let created = send(&app, "POST", uri, None, Some(&policy("old"))).await;
    let uri = format!("{uri}/{}", created.body["id"].as_str().expect("id"));
    let tag = created.etag.as_deref();
    let refused = send(&app, "PUT", &uri, tag, Some(&policy("taken"))).await;
    assert_eq!(refused.refusal(), (StatusCode::CONFLICT, "already_exists"));
}
