//! `GET /api/v1/search/components` reports what each component holds.

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use http::StatusCode;
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_core::model::{NewAsset, NewComponent, RepoFormat, RepoType};
use rustryx_core::ports::{AssetRepo, ComponentRepo, RepositoryRepo, SystemClock};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{blob_record, repository};
use serde_json::Value;
use tower::ServiceExt;

use super::catalog::{CatalogDeps, CatalogModule};

#[tokio::test]
async fn a_search_hit_carries_its_file_count_and_size() {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let repo = repository("raw-hosted", RepoFormat::Raw, RepoType::Hosted);
    RepositoryRepo::create(&store, &repo).await.expect("repo");
    let component = ComponentRepo::find_or_create(
        &store,
        &NewComponent::new(repo.id, RepoFormat::Raw, "junit"),
    )
    .await
    .expect("component");
    for (path, size) in [("junit/a.jar", 100_usize), ("junit/a.pom", 20)] {
        let mut asset = NewAsset::new(
            repo.id,
            path,
            "application/octet-stream",
            blob_record(&format!("k-{path}"), &vec![0; size]),
        );
        asset.component_id = Some(component.id);
        AssetRepo::publish(&store, &asset).await.expect("publish");
    }
    let module = CatalogModule::new(CatalogDeps {
        users: Arc::new(store.clone()),
        roles: Arc::new(store.clone()),
        privileges: Arc::new(store.clone()),
        selectors: Arc::new(store.clone()),
        tokens: Arc::new(store.clone()),
        mappings: Arc::new(store.clone()),
        repositories: Arc::new(store.clone()),
        routing_rules: Arc::new(store.clone()),
        components: Arc::new(store),
        clock: Arc::new(SystemClock),
        anonymous_enabled: true,
    });
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    settings.anonymous_enabled = true;
    let router = RouterBuilder::new(AppState::unwired().with_settings(settings))
        .module(Arc::new(module))
        .build();
    let response = router
        .oneshot(
            http::Request::builder()
                .uri("/api/v1/search/components?q=junit")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    let page: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(page["items"][0]["name"], "junit");
    assert_eq!(page["items"][0]["asset_count"], 2);
    assert_eq!(page["items"][0]["size_bytes"], 120);
}
