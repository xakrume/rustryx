//! A file that is published into a component between the check of the rights and the delete.
//!
//! The authorizer of these tests publishes it: it is asked about the files the handler has read,
//! so whatever it adds, the handler has not seen.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use http::{HeaderValue, StatusCode};
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_core::error::AuthError;
use rustryx_core::identity::{Action, AuthContext, AuthMethod, Credentials, Principal, UserSource};
use rustryx_core::ids::{ComponentId, RepositoryId};
use rustryx_core::model::{NewAsset, NewComponent, RepoFormat, RepoType, Repository};
use rustryx_core::ports::{
    AssetRepo, Authenticator, ComponentRepo, Decision, RbacChecker, RepositoryRepo, ResourceRef,
};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{blob_record, repository};
use serde_json::Value;
use tower::ServiceExt;

use super::BrowseModule;
use super::test_engine::engine;

/// Everything may be done with everything but the files below `secret/`, which may only be seen.
struct Publishing {
    store: MemStore,
    repository: RepositoryId,
    component: ComponentId,
    /// The folder the new files go to.
    folder: &'static str,
    /// New files that are still to come.
    left: AtomicUsize,
}

impl Publishing {
    async fn publish_one(&self) {
        let left = self.left.load(Ordering::SeqCst);
        if left == 0 {
            return;
        }
        self.left.store(left - 1, Ordering::SeqCst);
        let path = format!("{}/new-{left}.bin", self.folder);
        publish(&self.store, self.repository, self.component, &path).await;
    }
}

async fn publish(store: &MemStore, repository: RepositoryId, component: ComponentId, path: &str) {
    let blob = blob_record(path, path.as_bytes());
    let mut asset = NewAsset::new(repository, path, "application/octet-stream", blob);
    asset.component_id = Some(component);
    AssetRepo::publish(store, &asset).await.expect("publish");
}

#[async_trait]
impl RbacChecker for Publishing {
    async fn check(
        &self,
        _: &Principal,
        action: Action,
        resource: &ResourceRef,
    ) -> Result<Decision, AuthError> {
        if action != Action::Delete {
            return Ok(Decision::Allow);
        }
        self.publish_one().await;
        Ok(if resource.path.contains("secret/") {
            Decision::Deny
        } else {
            Decision::Allow
        })
    }

    async fn is_admin(&self, _: &Principal) -> Result<bool, AuthError> {
        Ok(false)
    }

    async fn can_see_repository(
        &self,
        _: &Principal,
        _: &str,
        _: RepoFormat,
    ) -> Result<bool, AuthError> {
        Ok(true)
    }
}

struct Anyone;

#[async_trait]
impl Authenticator for Anyone {
    async fn authenticate(
        &self,
        _: &Credentials,
        _: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        let method = AuthMethod::BasicLocal;
        Ok(Some(Principal::new("keeper", UserSource::Local, method)))
    }
}

/// Deletes a component of one file while `count` more arrive in `folder`, one per question about
/// a file. `with_tag` sends the tag of the component from before. Returns the answer and the files
/// that are left, `None` without the component.
async fn deleted_while(
    folder: &'static str,
    count: usize,
    with_tag: bool,
) -> (StatusCode, Value, Option<usize>) {
    let repo = repository("files", RepoFormat::Raw, RepoType::Hosted);
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    deleted_from(&store, &repo, folder, count, with_tag).await
}

async fn deleted_from(
    store: &MemStore,
    repo: &Repository,
    folder: &'static str,
    count: usize,
    with_tag: bool,
) -> (StatusCode, Value, Option<usize>) {
    RepositoryRepo::create(store, repo).await.expect("repo");
    let new = NewComponent::new(repo.id, repo.format, "bundle");
    let created = ComponentRepo::find_or_create(store, &new).await;
    let id = created.expect("component").id;
    publish(store, repo.id, id, "bundle/a.bin").await;
    let rbac: Arc<dyn RbacChecker> = Arc::new(Publishing {
        store: store.clone(),
        repository: repo.id,
        component: id,
        folder,
        left: AtomicUsize::new(count),
    });
    let router = router(store, rbac);
    let tag = if with_tag {
        tag_of(&router, id).await
    } else {
        None
    };
    let (status, body) = delete(router, id, tag).await;
    let found = ComponentRepo::get(store, id).await.expect("read");
    let files = AssetRepo::list_by_component(store, id).await;
    (status, body, found.map(|_| files.expect("read").len()))
}

fn router(store: &MemStore, rbac: Arc<dyn RbacChecker>) -> axum::Router {
    let shared = || Arc::new(store.clone());
    let module = BrowseModule::new(
        shared(),
        shared(),
        shared(),
        Arc::clone(&rbac),
        engine(store, &rbac),
        crate::wiring::client_setup::SetupHttp {
            base_url: None,
            fallback_scheme: "http",
            anonymous_enabled: false,
        },
    );
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Anyone))
        .with_rbac(rbac);
    RouterBuilder::new(state).module(Arc::new(module)).build()
}

fn request(method: &str, id: ComponentId) -> http::request::Builder {
    http::Request::builder()
        .method(method)
        .uri(format!("/api/v1/components/{id}"))
        .header("authorization", "Basic YWRtaW46eA==")
}

async fn tag_of(router: &axum::Router, id: ComponentId) -> Option<HeaderValue> {
    let request = request("GET", id).body(Body::empty()).expect("request");
    let response = router.clone().oneshot(request).await.expect("response");
    response.headers().get(http::header::ETAG).cloned()
}

async fn delete(
    router: axum::Router,
    id: ComponentId,
    tag: Option<HeaderValue>,
) -> (StatusCode, Value) {
    let mut request = request("DELETE", id);
    if let Some(tag) = tag {
        request = request.header(http::header::IF_MATCH, tag);
    }
    let request = request.body(Body::empty()).expect("request");
    let response = router.oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await;
    let body = serde_json::from_slice(&bytes.expect("body")).unwrap_or(Value::Null);
    (status, body)
}

#[tokio::test]
async fn must_not_delete_a_new_file_the_caller_has_no_right_on() {
    let (status, body, left) = deleted_while("secret", 1, false).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(left, Some(2), "both files are still there");
}

#[tokio::test]
async fn a_new_file_the_caller_may_delete_goes_with_the_others() {
    let (status, body, left) = deleted_while("bundle", 1, false).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(left, None);
}

#[tokio::test]
async fn a_component_that_never_stops_changing_is_a_conflict() {
    let (status, body, left) = deleted_while("bundle", 1000, false).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "conflict");
    assert!(left.is_some_and(|files| files > 1), "nothing is deleted");
}

#[tokio::test]
async fn must_not_take_a_new_file_when_the_caller_named_the_version_without_it() {
    let (status, body, left) = deleted_while("bundle", 1, true).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
    assert_eq!(left, Some(2), "nothing is deleted");
}

#[tokio::test]
async fn must_not_keep_files_out_of_a_synchronization_when_nothing_was_deleted() {
    let proxy = repository("rpm-proxy", RepoFormat::Rpm, RepoType::Proxy);
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let (status, body, left) = deleted_from(&store, &proxy, "bundle", 1000, false).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(left.is_some());
    let after = RepositoryRepo::get(&store, proxy.id).await.expect("read");
    let after = after.expect("repository").format_config;
    assert_eq!(after, proxy.format_config);
}
