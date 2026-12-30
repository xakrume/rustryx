//! `POST .../actions/set-blocked` and `POST .../actions/invalidate-cache`, as an administrator.
//! Who may call them is tested over the authorizer of the node (`projects_tests`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use axum::Router;
use http::StatusCode;
use rustryx_core::audit::{AuditEvent, AuditKind};
use rustryx_core::error::StoreError;
use rustryx_core::ids::RepositoryId;
use rustryx_core::model::Repository;
use rustryx_core::names::RepoName;
use rustryx_core::ports::{Clock, RepositoryRepo, SystemClock};
use rustryx_core::repository_edit::{
    DeletedRepository, RepositoryDelete, RepositoryDeleteError, RepositoryEditError,
};
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use rustryx_testkit::{FixedClock, MemStore};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::edit_tests::{MIRROR, fields, node, patch, stored};
use super::tests::{Gate, router_auditing, router_with};
use super::{RepoHttp, RepositoriesModule};
use crate::wiring::if_match::test_client::{Answer, send};
use crate::wiring::mutation_audit::tests::{BrokenSink, unavailable};

const BLOCK: &str = "/api/v1/repositories/mirror/actions/set-blocked";
const RESET: &str = "/api/v1/repositories/mirror/actions/invalidate-cache";
const CONFLICT: (StatusCode, &str) = (StatusCode::CONFLICT, "conflict");

async fn block(app: &Router, blocked: bool) -> Answer {
    send(
        app,
        "POST",
        BLOCK,
        None,
        Some(&json!({ "blocked": blocked })),
    )
    .await
}

async fn reset(app: &Router) -> Answer {
    send(app, "POST", RESET, None, None).await
}

fn recorded(store: &MemStore, action: &str) -> Vec<AuditEvent> {
    let events = store.audit_sink().events();
    events.into_iter().filter(|e| e.action == action).collect()
}

fn mark_of(answer: &Answer) -> OffsetDateTime {
    let text = answer.body["invalidated_at"].as_str().expect("time");
    OffsetDateTime::parse(text, &Rfc3339).expect("RFC 3339")
}

#[tokio::test]
async fn a_block_is_stored_shown_and_recorded_once() {
    let (store, app) = node().await;
    let before = send(&app, "GET", MIRROR, None, None).await;
    assert_eq!(before.body["upstream"]["state"], "unknown");

    let blocked = block(&app, true).await;
    assert_eq!(blocked.status, StatusCode::OK, "{}", blocked.body);
    assert_eq!(blocked.etag.as_deref(), Some("\"2\""));
    assert_eq!(blocked.body["name"], "mirror");
    assert_eq!(blocked.body["upstream"]["state"], "blocked");
    assert!(blocked.body["upstream"]["blocked_until"].is_null());
    assert!(stored(&store, "mirror").await.proxy.expect("proxy").blocked);
    let read = send(&app, "GET", MIRROR, None, None).await;
    assert_eq!(read.etag, blocked.etag);
    assert_eq!(read.body["upstream"]["state"], "blocked");

    let again = block(&app, true).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    assert_eq!(again.etag.as_deref(), Some("\"2\""), "nothing changed");
    assert_eq!(again.body["upstream"]["state"], "blocked");

    let lifted = block(&app, false).await;
    assert_eq!(lifted.status, StatusCode::OK, "{}", lifted.body);
    assert_eq!(lifted.etag.as_deref(), Some("\"3\""));
    assert_eq!(lifted.body["upstream"]["state"], "unknown");
    assert!(!stored(&store, "mirror").await.proxy.expect("proxy").blocked);

    let events = recorded(&store, "repository.set_blocked");
    assert_eq!(events.len(), 2, "the repeated request left no record");
    assert_eq!(events[0].kind, AuditKind::ConfigChange);
    assert_eq!(events[0].actor_name, "admin");
    assert_eq!(events[0].target.as_deref(), Some("mirror"));
    assert_eq!(events[0].request_id, blocked.request_id);
    assert_eq!(events[0].detail, json!({ "blocked": true }));
    assert_eq!(events[1].detail, json!({ "blocked": false }));
}

#[tokio::test]
async fn a_cache_reset_is_stored_and_recorded() {
    let (store, app) = node().await;
    let started = OffsetDateTime::now_utc() - time::Duration::SECOND;

    let first = reset(&app).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(first.etag.as_deref(), Some("\"2\""));
    let mark = mark_of(&first);
    assert!(mark >= started, "{mark} is not the time of the request");
    assert_eq!(
        mark.microsecond() * 1000,
        mark.nanosecond(),
        "whole microseconds"
    );
    let proxy = stored(&store, "mirror").await.proxy.expect("proxy");
    assert_eq!(proxy.cache_invalidated_at, Some(mark));
    assert!(!proxy.blocked);

    let second = reset(&app).await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.body);
    let later = mark_of(&second);
    assert!(later >= mark, "the mark never moves back");
    let proxy = stored(&store, "mirror").await.proxy.expect("proxy");
    assert_eq!(proxy.cache_invalidated_at, Some(later));

    let events = recorded(&store, "repository.invalidate_cache");
    assert_eq!(events[0].kind, AuditKind::ConfigChange);
    assert_eq!(events[0].target.as_deref(), Some("mirror"));
    assert_eq!(events[0].request_id, first.request_id);
    let detail = json!({ "invalidated_at": first.body["invalidated_at"] });
    assert_eq!(events[0].detail, detail);
    // One record per mark that was stored: a second request within the same microsecond moves
    // nothing and records nothing.
    let marks = if later > mark { 2 } else { 1 };
    assert_eq!(events.len(), marks);
    let tag = format!("\"{}\"", 1 + marks);
    assert_eq!(second.etag.as_deref(), Some(tag.as_str()));
}

/// Two requests may read the same instant, and the clock of a node may be set back. Neither
/// stores a mark, moves the version or writes a record, and the answer names the mark that holds.
#[tokio::test]
async fn a_reset_at_or_before_the_stored_mark_changes_nothing() {
    let clock = FixedClock::default();
    let (store, app) = node_at(0, Arc::new(clock.clone())).await;
    let first = reset(&app).await;
    let mark = mark_of(&first);
    assert_eq!(mark, clock.now());

    let repeated = reset(&app).await;
    clock.set(mark - time::Duration::HOUR);
    let earlier = reset(&app).await;
    for answer in [&repeated, &earlier] {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(mark_of(answer), mark);
        assert_eq!(answer.etag, first.etag);
    }
    let proxy = stored(&store, "mirror").await.proxy.expect("proxy");
    assert_eq!(proxy.cache_invalidated_at, Some(mark));
    assert_eq!(recorded(&store, "repository.invalidate_cache").len(), 1);

    let next = mark + time::Duration::MICROSECOND;
    clock.set(next);
    let later = reset(&app).await;
    assert_eq!(mark_of(&later), next);
    assert_eq!(later.etag.as_deref(), Some("\"3\""));
    assert_eq!(recorded(&store, "repository.invalidate_cache").len(), 2);
}

#[tokio::test]
async fn a_change_of_the_repository_keeps_the_block_and_the_reset() {
    let (store, app) = node().await;
    assert_eq!(block(&app, true).await.status, StatusCode::OK);
    let mark = mark_of(&reset(&app).await);

    for body in [
        json!({"online": false}),
        json!({"proxy": {"metadata_max_age_secs": 5}}),
        json!({"proxy": {"remote_url": "https://upstream.example/other",
            "auth": {"username": "writer", "password": "another"}}}),
        json!({"proxy": {"auth": null}}),
    ] {
        let changed = patch(&app, MIRROR, body.clone()).await;
        assert_eq!(changed.status, StatusCode::OK, "{body}: {}", changed.body);
        assert_eq!(changed.body["upstream"]["state"], "blocked", "{body}");
        let proxy = stored(&store, "mirror").await.proxy.expect("proxy");
        assert!(proxy.blocked, "{body}");
        assert_eq!(proxy.cache_invalidated_at, Some(mark), "{body}");
    }
    // Neither can be set through PATCH: the two actions are the only way.
    for body in [
        json!({"proxy": {"blocked": false}}),
        json!({"proxy": {"cache_invalidated_at": null}}),
    ] {
        let refused = patch(&app, MIRROR, body.clone()).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{body}");
    }
    assert!(stored(&store, "mirror").await.proxy.expect("proxy").blocked);
}

/// The tag a client read before the action does not fit after it, so its PATCH cannot take the
/// block back by accident.
#[tokio::test]
async fn an_action_moves_the_tag_of_the_repository() {
    let (_, app) = node().await;
    let tag = send(&app, "GET", MIRROR, None, None)
        .await
        .etag
        .expect("tag");
    assert_eq!(block(&app, true).await.status, StatusCode::OK);
    let body = json!({"online": false});
    let stale = send(&app, "PATCH", MIRROR, Some(&tag), Some(&body)).await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);

    let tag = send(&app, "GET", MIRROR, None, None)
        .await
        .etag
        .expect("tag");
    let answered = reset(&app).await;
    assert_ne!(answered.etag.as_deref(), Some(tag.as_str()));
    let stale = send(&app, "PATCH", MIRROR, Some(&tag), Some(&body)).await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    let fresh = answered.etag.expect("tag");
    let fits = send(&app, "PATCH", MIRROR, Some(&fresh), Some(&body)).await;
    assert_eq!(fits.status, StatusCode::OK, "{}", fits.body);
}

#[tokio::test]
async fn only_a_proxy_has_an_upstream_to_block_and_a_cache_to_reset() {
    let (store, app) = node().await;
    for name in ["files", "all"] {
        let uri = format!("/api/v1/repositories/{name}/actions");
        let body = json!({ "blocked": true });
        let blocked = send(
            &app,
            "POST",
            &format!("{uri}/set-blocked"),
            None,
            Some(&body),
        )
        .await;
        assert_eq!(blocked.refusal(), CONFLICT, "{name}");
        let emptied = send(&app, "POST", &format!("{uri}/invalidate-cache"), None, None).await;
        assert_eq!(emptied.refusal(), CONFLICT, "{name}");
        assert_eq!(stored(&store, name).await.version, 1, "{name}");
        let card = send(
            &app,
            "GET",
            &format!("/api/v1/repositories/{name}"),
            None,
            None,
        )
        .await;
        assert!(card.body["upstream"].is_null(), "{name}");
    }
    for uri in [
        "/api/v1/repositories/no-such/actions/set-blocked",
        "/api/v1/repositories/no-such/actions/invalidate-cache",
    ] {
        let unknown = send(&app, "POST", uri, None, Some(&json!({ "blocked": true }))).await;
        assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{uri}");
    }
    assert!(recorded(&store, "repository.set_blocked").is_empty());
    assert!(recorded(&store, "repository.invalidate_cache").is_empty());
}

#[tokio::test]
async fn a_body_that_is_not_the_switch_is_400_and_changes_nothing() {
    let (store, app) = node().await;
    let cases = [
        (json!({}), "/blocked", "required"),
        (json!({"blocked": "yes"}), "/blocked", "invalid_type"),
        (json!({"blocked": null}), "/blocked", "invalid_type"),
        (json!({"blocked": 1}), "/blocked", "invalid_type"),
        (
            json!({"blocked": true, "until": "tomorrow"}),
            "/until",
            "unknown_field",
        ),
        (json!([true]), "", "invalid_type"),
    ];
    for (body, field, code) in cases {
        let refused = send(&app, "POST", BLOCK, None, Some(&body)).await;
        let expected = (StatusCode::BAD_REQUEST, "invalid_input");
        assert_eq!(refused.refusal(), expected, "{body}");
        assert_eq!(fields(&refused), [field], "{body}");
        let found = &refused.body["error"]["details"]["fields"][0]["code"];
        assert_eq!(found, code, "{body}");
    }
    let nothing = send(&app, "POST", BLOCK, None, None).await;
    assert_eq!(nothing.status, StatusCode::BAD_REQUEST);
    // The body is read after the kind of the repository is known to nobody but an administrator,
    // and before the kind decides: a hosted repository with a broken body is 400 too.
    let uri = "/api/v1/repositories/files/actions/set-blocked";
    let hosted = send(&app, "POST", uri, None, Some(&json!({}))).await;
    assert_eq!(hosted.status, StatusCode::BAD_REQUEST);

    assert_eq!(stored(&store, "mirror").await.version, 1);
    assert!(recorded(&store, "repository.set_blocked").is_empty());
}

/// The repositories of the node, where another administrator saves a change between the read
/// and the write of the next `races` writes.
struct Racing {
    inner: MemStore,
    races: AtomicUsize,
}

impl Racing {
    /// What a PATCH of another caller stores: the switch `online`, turned over.
    async fn interfere(&self, id: RepositoryId) {
        let found = RepositoryRepo::get(&self.inner, id).await;
        let mut row = found.expect("read").expect("repository");
        row.online = !row.online;
        let version = row.version;
        let written = RepositoryRepo::update_checked(&self.inner, &row, version).await;
        written.expect("the other change");
    }
}

#[async_trait]
impl RepositoryRepo for Racing {
    async fn create(&self, repository: &Repository) -> Result<(), StoreError> {
        RepositoryRepo::create(&self.inner, repository).await
    }

    async fn get(&self, id: RepositoryId) -> Result<Option<Repository>, StoreError> {
        RepositoryRepo::get(&self.inner, id).await
    }

    async fn get_by_name(&self, name: &RepoName) -> Result<Option<Repository>, StoreError> {
        RepositoryRepo::get_by_name(&self.inner, name).await
    }

    async fn list(&self) -> Result<Vec<Repository>, StoreError> {
        RepositoryRepo::list(&self.inner).await
    }

    async fn update(&self, repository: &Repository) -> Result<(), StoreError> {
        RepositoryRepo::update(&self.inner, repository).await
    }

    async fn replace_format_config(
        &self,
        id: RepositoryId,
        expected: &Value,
        next: &Value,
    ) -> Result<bool, StoreError> {
        RepositoryRepo::replace_format_config(&self.inner, id, expected, next).await
    }

    async fn delete(&self, id: RepositoryId) -> Result<(), StoreError> {
        RepositoryRepo::delete(&self.inner, id).await
    }

    async fn create_checked(
        &self,
        repository: &Repository,
    ) -> Result<Repository, RepositoryEditError> {
        RepositoryRepo::create_checked(&self.inner, repository).await
    }

    async fn update_checked(
        &self,
        repository: &Repository,
        expected_version: i64,
    ) -> Result<Repository, RepositoryEditError> {
        let raced = self
            .races
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            });
        if raced.is_ok() {
            self.interfere(repository.id).await;
        }
        RepositoryRepo::update_checked(&self.inner, repository, expected_version).await
    }

    async fn delete_checked(
        &self,
        id: RepositoryId,
        request: &RepositoryDelete,
    ) -> Result<DeletedRepository, RepositoryDeleteError> {
        RepositoryRepo::delete_checked(&self.inner, id, request).await
    }
}

/// The node of [`node`], whose next `races` writes of a repository each lose a race.
async fn racing_node(races: usize) -> (MemStore, Router) {
    node_at(races, Arc::new(SystemClock)).await
}

/// [`racing_node`] with the clock the handlers read.
async fn node_at(races: usize, clock: Arc<dyn Clock>) -> (MemStore, Router) {
    let (store, _) = node().await;
    let repositories = Racing {
        inner: store.clone(),
        races: AtomicUsize::new(races),
    };
    let module = RepositoriesModule::new(
        Arc::new(repositories),
        Arc::new(store.clone()),
        Arc::new(Gate),
        Arc::new(store.audit_sink()),
        clock,
        RepoHttp {
            base_url: None,
            require_https: false,
            anonymous_enabled: false,
            upstream: UpstreamUrlPolicy::any_public(),
        },
    )
    .with_references(Arc::new(store.clone()), Arc::new(store.clone()))
    .with_components(Arc::new(store.clone()));
    (store, router_with(Arc::new(module)))
}

#[tokio::test]
async fn a_change_saved_in_between_is_kept_and_so_is_the_action() {
    let (store, app) = racing_node(1).await;
    let blocked = block(&app, true).await;
    assert_eq!(blocked.status, StatusCode::OK, "{}", blocked.body);
    assert_eq!(
        blocked.etag.as_deref(),
        Some("\"3\""),
        "two changes were stored"
    );
    assert_eq!(
        blocked.body["online"], false,
        "the change of the other caller"
    );
    assert_eq!(blocked.body["upstream"]["state"], "blocked");
    let row = stored(&store, "mirror").await;
    assert!(!row.online);
    assert!(row.proxy.expect("proxy").blocked);
    assert_eq!(recorded(&store, "repository.set_blocked").len(), 1);

    let (store, app) = racing_node(2).await;
    let answered = reset(&app).await;
    assert_eq!(answered.status, StatusCode::OK, "{}", answered.body);
    assert_eq!(answered.etag.as_deref(), Some("\"4\""));
    let row = stored(&store, "mirror").await;
    assert!(row.online, "turned over twice by the other caller");
    let proxy = row.proxy.expect("proxy");
    assert_eq!(proxy.cache_invalidated_at, Some(mark_of(&answered)));
    assert_eq!(recorded(&store, "repository.invalidate_cache").len(), 1);
}

#[tokio::test]
async fn gives_up_with_409_when_every_write_loses_its_race() {
    let (store, app) = racing_node(usize::MAX).await;
    let lost = block(&app, true).await;
    assert_eq!(lost.refusal(), CONFLICT);
    let row = stored(&store, "mirror").await;
    assert!(!row.proxy.expect("proxy").blocked);
    assert!(
        row.version <= 10,
        "a bounded number of attempts: {}",
        row.version
    );
    assert!(recorded(&store, "repository.set_blocked").is_empty());

    let lost = reset(&app).await;
    assert_eq!(lost.refusal(), CONFLICT);
    assert!(recorded(&store, "repository.invalidate_cache").is_empty());
}

#[tokio::test]
async fn must_not_answer_200_when_the_record_cannot_be_written() {
    let (store, _) = node().await;
    let app = router_auditing(&store, Arc::new(BrokenSink(unavailable)));
    let expected = (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable");
    assert_eq!(block(&app, true).await.refusal(), expected);
    assert_eq!(reset(&app).await.refusal(), expected);
    // Repeating a request that changes nothing needs no record, so it is answered.
    assert_eq!(block(&app, true).await.status, StatusCode::OK);
}
