//! `DELETE /api/v1/assets/{asset_id}`: one file, by anyone who holds `delete` on it.
//!
//! The file goes through the pipeline of its repository, the way a client's own `DELETE` does:
//! write policy, immutability, holds, read only mode, the audit record and the event happen
//! there, once. A hosted file is deleted, a cached copy of a proxy is evicted.
//!
//! What a client's `DELETE` does beyond the file is not repeated here. A format that keeps
//! something next to the file (a document that lists it, a side file, a tag) refuses the file
//! instead: [`stands_alone`].
//!
//! The file is read by id and deleted by path, in two transactions. A publish between them
//! keeps the id and moves the tag, and the new version is then deleted, also when `If-Match`
//! named the old one. Only a delete with an expected version in the store could close that.

use std::sync::Arc;

use axum::extract::State;
use http::{HeaderMap, StatusCode};
use rustryx_api::{ApiError, ApiPath, RequestClientIp, RequestPrincipal};
use rustryx_core::audit::ActorRef;
use rustryx_core::ids::ComponentId;
use rustryx_core::model::{Asset, RepoFormat, RepoType, Repository, WriteOptions};
use rustryx_core::ports::RepositoryRepo;
use rustryx_format_core::{FormatContext, NormalizedPath};

use super::AssetsApi;
use super::detail::{AssetPath, asset_not_found, etag_of, load_visible};
use crate::wiring::content_delete::{Caller, refusal, require_content, require_delete};
use crate::wiring::if_match;
use crate::wiring::public_url;
use crate::wiring::rpm_sync::remember_sync_exclusions;

pub(super) async fn delete_one(
    State(api): State<AssetsApi>,
    RequestPrincipal(principal): RequestPrincipal,
    RequestClientIp(ip): RequestClientIp,
    ApiPath(path): ApiPath<AssetPath>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let (asset, repository) = load_visible(&api, &principal, path.asset_id).await?;
    let paths = [asset.path.as_str()];
    require_delete(api.0.rbac.as_ref(), &principal, &repository, &paths).await?;
    require_content(&repository)?;
    require_stands_alone(&repository)?;
    if_match::check_if_present(&headers, &etag_of(&asset), "file")?;
    let path = stored_path(&asset)?;
    let scheme = public_url::fallback_scheme(api.0.require_https);
    let base = public_url::base(api.0.base_url.as_ref(), scheme, &headers)?;
    let head = Caller { principal, ip }.request(path.encode(), base, &headers);
    let job = Deletion {
        cx: api.0.engine.context(Arc::new(repository), &head),
        repositories: Arc::clone(&api.0.repositories),
        path,
        component: asset.component_id,
    };
    // The steps after the delete must not be lost with a client that disconnects. The engine's
    // tracker owns the task, so shutdown waits for it.
    api.0
        .engine
        .tasks()
        .spawn(job.run())
        .await
        .map_err(|error| ApiError::internal(format!("the delete of an asset failed: {error}")))??;
    Ok(StatusCode::NO_CONTENT)
}

fn require_stands_alone(repository: &Repository) -> Result<(), ApiError> {
    if repository.repo_type != RepoType::Hosted || stands_alone(repository.format) {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::CONFLICT,
        "unsupported_for_format",
        "Files of this format cannot be deleted one by one: the rest of the package depends on them",
    ))
}

/// Whether a hosted repository of `format` is whole without one of its files: its indexes are
/// computed from the files that are there, or it has none.
///
/// The others are refused. An npm package and a pub version are listed by a stored document that
/// would go on naming the file. A `PyPI` file has side files, one of which marks it yanked. A
/// container manifest carries tags and referrers, and a layer is used by manifests that do not
/// say so in the store. A format this build does not know is refused too.
fn stands_alone(format: RepoFormat) -> bool {
    matches!(
        format,
        RepoFormat::Maven2
            | RepoFormat::Helm
            | RepoFormat::Raw
            | RepoFormat::Rpm
            | RepoFormat::Apt
            | RepoFormat::Apk
    )
}

/// The path of the file as the pipeline takes it. The stored path is decoded already:
/// `NormalizedPath::parse` would decode it again and address another file.
fn stored_path(asset: &Asset) -> Result<NormalizedPath, ApiError> {
    NormalizedPath::from_segments(asset.path.split('/'))
        .map_err(|error| ApiError::internal(format!("the stored path of an asset: {error}")))
}

/// The delete and what follows from it.
struct Deletion {
    cx: FormatContext,
    repositories: Arc<dyn RepositoryRepo>,
    path: NormalizedPath,
    component: Option<ComponentId>,
}

impl Deletion {
    async fn run(self) -> Result<(), ApiError> {
        let proxy = self.cx.repository().repo_type == RepoType::Proxy;
        let deleted = if proxy {
            self.cx.proxy().evict(&self.path).await
        } else {
            self.cx.hosted().delete(&self.path).await
        };
        deleted.map_err(|error| refusal(error, "file", asset_not_found))?;
        // From here on the file is gone. A step that fails is logged: an error would tell the
        // caller that the file is still there.
        if proxy {
            self.exclude_from_sync().await;
        }
        if let Some(component) = self.component {
            self.remove_if_empty(component).await;
        }
        Ok(())
    }

    /// Only after the delete: a refused one must not hide the file from every later
    /// synchronization.
    async fn exclude_from_sync(&self) {
        let id = self.cx.repository().id;
        let paths = [self.path.as_str()];
        let stored = remember_sync_exclusions(self.repositories.as_ref(), id, &paths).await;
        if let Err(error) = stored {
            tracing::error!(%error, "sync exclusion was not stored");
        }
    }

    /// The contract removes a component with its last file.
    async fn remove_if_empty(&self, component: ComponentId) {
        let mut options = WriteOptions::new().with_actor(ActorRef::of(self.cx.principal()));
        if let Some(request_id) = self.cx.request_id() {
            options = options.with_request_id(request_id);
        }
        let components = &self.cx.ports().components;
        if let Err(error) = components.delete_if_only(component, &[], &options).await {
            tracing::error!(%error, %component, "a component without files was not removed");
        }
    }
}
