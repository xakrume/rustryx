//! What a version of a project consists of: every file the format writes about it belongs to its
//! component, so deleting the component leaves nothing of the version behind.

use std::sync::Arc;

use async_trait::async_trait;
use axum_core::body::Body;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use rustryx_core::error::{AuthError, BlobError};
use rustryx_core::identity::{Action, AuthMethod, Principal, UserSource};
use rustryx_core::ids::BlobStoreId;
use rustryx_core::model::{NewComponent, RepoFormat, RepoType, Repository};
use rustryx_core::ports::{
    AssetRepo, BlobStore, ComponentRepo, Decision, PageRequest, RbacChecker, RepositoryRepo,
    ResourceRef, SystemClock,
};
use rustryx_format_core::testing::FakeUpstream;
use rustryx_format_core::{BlobStoreRegistry, FormatEngine, FormatRegistry, Ports, RequestHead};
use rustryx_testkit::{MemAuditSink, MemBlobStore, MemStore, fixtures};

use crate::PypiHandler;
use crate::zipmeta::testing::{Entry, build};

struct AllowAll;

#[async_trait]
impl RbacChecker for AllowAll {
    async fn check(
        &self,
        _: &Principal,
        _: Action,
        _: &ResourceRef,
    ) -> Result<Decision, AuthError> {
        Ok(Decision::Allow)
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

struct OneStore(Arc<dyn BlobStore>);

#[async_trait]
impl BlobStoreRegistry for OneStore {
    async fn store_by_id(&self, _: BlobStoreId) -> Result<Arc<dyn BlobStore>, BlobError> {
        Ok(Arc::clone(&self.0))
    }
}

fn engine(store: &MemStore) -> FormatEngine {
    let mut registry = FormatRegistry::new();
    registry.register(Arc::new(PypiHandler::new())).unwrap();
    let ports = Ports::from_store(
        Arc::new(store.clone()),
        Arc::new(AllowAll),
        Arc::new(MemAuditSink::new()),
        Arc::new(SystemClock),
        Arc::new(OneStore(Arc::new(MemBlobStore::new()))),
    );
    FormatEngine::builder(ports, registry)
        .upstream_client(FakeUpstream::new())
        .build()
        .unwrap()
}

fn head(method: Method, path: &str) -> RequestHead {
    let alice = Principal::new("alice", UserSource::Local, AuthMethod::BasicLocal);
    RequestHead::new(method, path, alice, "https://r.test".parse().unwrap())
}

/// The form of an upload of a wheel of `demo`.
fn upload(version: &str) -> (RequestHead, Body) {
    let metadata = format!("Metadata-Version: 2.1\nName: demo\nVersion: {version}\n");
    let entry = format!("demo-{version}.dist-info/METADATA");
    let wheel = build(&[Entry::stored(&entry, metadata.as_bytes())], b"", false);
    let mut form = Vec::new();
    for (name, value) in [
        (":action", "file_upload"),
        ("name", "demo"),
        ("version", version),
        ("filetype", "bdist_wheel"),
    ] {
        let part =
            format!("--B\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n");
        form.extend_from_slice(part.as_bytes());
    }
    let file = format!("demo-{version}-py3-none-any.whl");
    let part = format!(
        "--B\r\nContent-Disposition: form-data; name=\"content\"; filename=\"{file}\"\r\n\r\n"
    );
    form.extend_from_slice(part.as_bytes());
    form.extend_from_slice(&wheel);
    form.extend_from_slice(b"\r\n--B--\r\n");
    let mut headers = HeaderMap::new();
    let kind = HeaderValue::from_static("multipart/form-data; boundary=B");
    headers.insert(header::CONTENT_TYPE, kind);
    let head = head(Method::POST, "").with_headers(headers);
    (head, Body::from(form))
}

async fn paths(store: &MemStore, repository: &Repository) -> Vec<String> {
    let page = PageRequest {
        limit: 100,
        after: None,
    };
    let found = AssetRepo::list(store, repository.id, "", &page).await;
    let items = found.unwrap().items;
    items.into_iter().map(|asset| asset.path).collect()
}

#[tokio::test]
async fn every_file_of_a_version_goes_with_its_component() {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let engine = engine(&store);
    let hosted = fixtures::repository("pypi", RepoFormat::Pypi, RepoType::Hosted);
    RepositoryRepo::create(&store, &hosted).await.unwrap();
    let repository = Arc::new(hosted);
    for version in ["1.0", "2.0"] {
        let (form, body) = upload(version);
        let stored = engine.serve(Arc::clone(&repository), form, body).await;
        assert_eq!(stored.status(), StatusCode::OK, "{version}");
        let marker = format!("packages/demo/demo-{version}-py3-none-any.whl.yanked");
        let yank = head(Method::PUT, &marker);
        let yanked = engine
            .serve(Arc::clone(&repository), yank, Body::from("broken"))
            .await;
        assert_eq!(yanked.status(), StatusCode::CREATED, "{version}");
    }
    let file = |version: &str, suffix: &str| {
        format!("packages/demo/demo-{version}-py3-none-any.whl{suffix}")
    };
    let of = |version: &str| {
        ["", ".info.json", ".metadata", ".yanked"].map(|suffix| file(version, suffix))
    };
    let all = [of("1.0"), of("2.0")].concat();
    assert_eq!(paths(&store, &repository).await, all);

    let mut key = NewComponent::new(repository.id, RepoFormat::Pypi, "demo");
    key.version = Some("1.0".to_owned());
    let component = ComponentRepo::find(&store, &key).await.unwrap().unwrap();
    let files = AssetRepo::list_by_component(&store, component.id).await;
    let files = files.unwrap();
    let cx = engine.context(Arc::clone(&repository), &head(Method::DELETE, ""));
    let handler = engine.registry().get(RepoFormat::Pypi).unwrap();
    let deleted = handler.delete_component(&cx, &component, &files);
    assert!(deleted.await.unwrap());
    assert_eq!(paths(&store, &repository).await, of("2.0"));
}
