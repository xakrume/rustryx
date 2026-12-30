//! A synchronization and the manual block of the upstream (`ProxyConfig::blocked`).
//!
//! A run asks the upstream for everything it does not hold, so on a blocked proxy it has nothing
//! to do. It must not end as a success either: a run that skipped every cached package and
//! fetched none would read as "the mirror is complete". So a run stops with an error when it
//! finds the block, before the first request and again before every batch of packages.
//!
//! The repository is read anew each time. The run itself works on the settings it started with,
//! and a block that an administrator sets while it runs must stop it too. What is in flight when
//! the block is stored still ends: the index files of the first phase, and one batch of packages.

use rustryx_core::ids::RepositoryId;
use rustryx_core::ports::RepositoryRepo;

/// What a run ends with when the upstream is blocked.
pub(super) const BLOCKED: &str =
    "The upstream of the repository is blocked by an administrator, so nothing was fetched";

/// Stops a run whose repository is blocked now, deleted, or cannot be read.
///
/// # Errors
/// The text the run ends with.
pub(super) async fn refuse_blocked(
    repositories: &dyn RepositoryRepo,
    id: RepositoryId,
) -> Result<(), String> {
    let found = repositories.get(id).await;
    let Ok(found) = found else {
        return Err("The repository could not be read".to_owned());
    };
    let Some(repository) = found else {
        return Err("The repository does not exist any more".to_owned());
    };
    if repository.proxy.is_some_and(|proxy| proxy.blocked) {
        return Err(BLOCKED.to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use axum::Router;
    use http::StatusCode;
    use rustryx_core::error::BlobError;
    use rustryx_core::ids::BlobStoreId;
    use rustryx_core::model::{RepoFormat, RepoType, Repository};
    use rustryx_core::ports::{BlobStore, SystemClock};
    use rustryx_format_core::FormatEngine;
    use rustryx_format_core::context::{BlobStoreRegistry, Ports};
    use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
    use rustryx_format_core::testing::FakeUpstream;
    use rustryx_testkit::fixtures::repository;
    use rustryx_testkit::{MemAuditSink, MemBlobStore, MemStore};
    use serde_json::Value;
    use url::Url;

    use super::*;
    use crate::wiring::formats;
    use crate::wiring::if_match::test_client::send;
    use crate::wiring::repositories::tests::{Gate, router_with};
    use crate::wiring::rpm_sync::RpmSyncModule;

    const SYNC: &str = "/api/v1/repositories/el9/actions/sync";

    struct OneStore(Arc<MemBlobStore>);

    #[async_trait]
    impl BlobStoreRegistry for OneStore {
        async fn store_by_id(&self, _: BlobStoreId) -> Result<Arc<dyn BlobStore>, BlobError> {
            Ok(Arc::clone(&self.0) as Arc<dyn BlobStore>)
        }
    }

    async fn mirror(store: &MemStore, blocked: bool) -> Repository {
        let mut mirror = repository("el9", RepoFormat::Rpm, RepoType::Proxy);
        mirror.proxy.as_mut().expect("proxy").blocked = blocked;
        RepositoryRepo::create(store, &mirror)
            .await
            .expect("create");
        mirror
    }

    /// The sync routes over an engine whose upstream is scripted.
    fn node(store: &MemStore) -> (Router, Arc<FakeUpstream>) {
        let upstream = FakeUpstream::new();
        let ports = Ports::from_store(
            Arc::new(store.clone()),
            Arc::new(Gate),
            Arc::new(MemAuditSink::new()),
            Arc::new(SystemClock),
            Arc::new(OneStore(Arc::new(MemBlobStore::new()))),
        );
        let engine = FormatEngine::builder(ports, formats::registry().expect("formats"))
            .url_policy(UpstreamUrlPolicy::any_public())
            .upstream_client(upstream.clone())
            .build()
            .expect("engine");
        let module = RpmSyncModule::new(
            engine,
            Arc::new(store.clone()),
            Arc::new(store.clone()),
            Arc::new(store.audit_sink()),
            Url::parse("http://node.example.test/").expect("url"),
        );
        (router_with(Arc::new(module)), upstream)
    }

    /// Starts a run and waits until it is over.
    async fn run(app: &Router) -> Value {
        let started = send(app, "POST", SYNC, None, None).await;
        assert_eq!(started.status, StatusCode::ACCEPTED, "{}", started.body);
        for _ in 0..1000 {
            let view = send(app, "GET", SYNC, None, None).await.body;
            if view["status"] != "running" {
                return view;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        panic!("the run did not end");
    }

    #[tokio::test]
    async fn a_run_of_a_blocked_proxy_sends_nothing_and_ends_with_an_error() {
        let store = MemStore::with_builtin_roles().with_default_blob_store();
        mirror(&store, true).await;
        let (app, upstream) = node(&store);

        let view = run(&app).await;
        assert_eq!(view["status"], "failed", "{view}");
        assert_eq!(view["error"], BLOCKED);
        assert_eq!(view["packages_fetched"], 0);
        assert_eq!(upstream.calls(), 0);
        let events = store.audit_sink().events();
        let ended = events.last().expect("record");
        assert_eq!(ended.action, "repository.sync");
        assert_eq!(ended.outcome, "failure");
        assert_eq!(ended.detail["error"], BLOCKED);
    }

    /// The same node without the block: the run goes out to the upstream, which has nothing.
    #[tokio::test]
    async fn a_run_of_an_open_proxy_asks_the_upstream() {
        let store = MemStore::with_builtin_roles().with_default_blob_store();
        mirror(&store, false).await;
        let (app, upstream) = node(&store);

        let view = run(&app).await;
        assert_eq!(view["status"], "failed", "{view}");
        assert_ne!(view["error"], BLOCKED);
        assert!(upstream.calls() >= 1, "the index was asked for");
    }

    #[tokio::test]
    async fn the_block_is_read_anew_and_a_lost_repository_stops_the_run() {
        let store = MemStore::with_builtin_roles().with_default_blob_store();
        let open = mirror(&store, false).await;
        assert_eq!(refuse_blocked(&store, open.id).await, Ok(()));

        let found = RepositoryRepo::get(&store, open.id).await;
        let mut blocked = found.expect("read").expect("repository");
        blocked.proxy.as_mut().expect("proxy").blocked = true;
        RepositoryRepo::update(&store, &blocked)
            .await
            .expect("block");
        let refused = refuse_blocked(&store, open.id).await;
        assert_eq!(refused, Err(BLOCKED.to_owned()));

        RepositoryRepo::delete(&store, open.id)
            .await
            .expect("delete");
        let gone = refuse_blocked(&store, open.id).await;
        assert_ne!(gone, Ok(()));
        assert_ne!(gone, Err(BLOCKED.to_owned()));

        let hosted = repository("files", RepoFormat::Raw, RepoType::Hosted);
        RepositoryRepo::create(&store, &hosted)
            .await
            .expect("create");
        assert_eq!(refuse_blocked(&store, hosted.id).await, Ok(()));
    }
}
