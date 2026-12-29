//! An asset port that runs something else in front of a chosen call.
//!
//! A race between two requests is a question of which store call of the one the other gets in
//! front of. [`Interrupt`] counts the reads, listings and deletes a request makes and runs a
//! whole second request before the one that was asked for, so every order is tried without a
//! sleep. A publish into the store is not a point: the pipeline holds the reservation of the path
//! there, and a second request that waits for the same path would never get it.

use std::sync::{Arc, Mutex, OnceLock};

use async_trait::async_trait;
use futures::future::BoxFuture;
use rustryx_core::error::{MutationError, StoreError};
use rustryx_core::ids::{AssetId, ComponentId, RepositoryId};
use rustryx_core::model::{
    Asset, BlobRecord, DownloadTick, NewAsset, NewAssetLink, PublishOutcome, WriteOptions,
};
use rustryx_core::ports::{AssetRepo, Page, PageRequest};
use rustryx_format_core::Ports;
use time::OffsetDateTime;

/// The calls to let pass, and what runs in front of the next one.
type Armed = Option<(usize, BoxFuture<'static, ()>)>;

#[derive(Default)]
pub struct Interrupt {
    inner: OnceLock<Arc<dyn AssetRepo>>,
    armed: Mutex<Armed>,
}

impl Interrupt {
    /// Puts the double in front of the asset port `ports` already has.
    pub fn install(self: &Arc<Self>, ports: &mut Ports) {
        let _ = self.inner.set(Arc::clone(&ports.assets));
        ports.assets = Arc::clone(self) as Arc<dyn AssetRepo>;
    }

    /// Runs `action` once, after `pass` more calls went through.
    pub fn arm(&self, pass: usize, action: BoxFuture<'static, ()>) {
        *self.armed.lock().unwrap() = Some((pass, action));
    }

    /// Disarms, and says whether the action had run.
    pub fn fired(&self) -> bool {
        self.armed.lock().unwrap().take().is_none()
    }

    async fn point(&self) {
        let action = {
            let mut armed = self.armed.lock().unwrap();
            match armed.take() {
                Some((0, action)) => Some(action),
                Some((pass, action)) => {
                    *armed = Some((pass - 1, action));
                    None
                }
                None => None,
            }
        };
        if let Some(action) = action {
            action.await;
        }
    }

    fn inner(&self) -> &Arc<dyn AssetRepo> {
        self.inner.get().expect("the double was installed")
    }
}

#[async_trait]
impl AssetRepo for Interrupt {
    async fn get_by_path(
        &self,
        repository_id: RepositoryId,
        path: &str,
    ) -> Result<Option<Asset>, StoreError> {
        self.point().await;
        self.inner().get_by_path(repository_id, path).await
    }

    async fn get(&self, id: AssetId) -> Result<Option<Asset>, StoreError> {
        self.inner().get(id).await
    }

    async fn publish_with(
        &self,
        new: &NewAsset,
        options: &WriteOptions,
    ) -> Result<PublishOutcome, MutationError> {
        self.inner().publish_with(new, options).await
    }

    async fn link(
        &self,
        link: &NewAssetLink,
        options: &WriteOptions,
    ) -> Result<PublishOutcome, MutationError> {
        self.inner().link(link, options).await
    }

    async fn list(
        &self,
        repository_id: RepositoryId,
        prefix: &str,
        page: &PageRequest,
    ) -> Result<Page<Asset>, StoreError> {
        self.point().await;
        self.inner().list(repository_id, prefix, page).await
    }

    async fn list_by_component(&self, id: ComponentId) -> Result<Vec<Asset>, StoreError> {
        self.inner().list_by_component(id).await
    }

    async fn delete_by_path(
        &self,
        repository_id: RepositoryId,
        path: &str,
    ) -> Result<Option<BlobRecord>, StoreError> {
        self.inner().delete_by_path(repository_id, path).await
    }

    async fn delete_by_path_checked(
        &self,
        repository_id: RepositoryId,
        path: &str,
        options: &WriteOptions,
    ) -> Result<Option<BlobRecord>, MutationError> {
        // The pipeline read the row a moment ago, and that read was a point. One more here would
        // stand between two statements that the database cannot be asked to run as one.
        self.inner()
            .delete_by_path_checked(repository_id, path, options)
            .await
    }

    async fn touch_downloaded(
        &self,
        batch: &[(AssetId, OffsetDateTime)],
    ) -> Result<(), StoreError> {
        self.inner().touch_downloaded(batch).await
    }

    async fn touch_fresh(&self, id: AssetId, at: OffsetDateTime) -> Result<(), StoreError> {
        self.inner().touch_fresh(id, at).await
    }

    async fn record_downloads(&self, batch: &[DownloadTick]) -> Result<(), StoreError> {
        self.inner().record_downloads(batch).await
    }
}
