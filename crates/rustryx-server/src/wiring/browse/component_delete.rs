//! `DELETE /api/v1/components/{component_id}`: a component with all its files, by anyone who
//! holds `delete` on every one of them.
//!
//! The rights are checked on the files as they are read, and the store deletes the component only
//! while it has no other file. A file that is published in between is therefore never deleted
//! unchecked: the component is read again, and the new file is asked about like the others.
//!
//! The handler of the format deletes from a hosted repository, because a format may keep something
//! about a version outside its component, such as the package document of npm, which must stop
//! listing it. A format without a handler has nothing of the kind, and a proxy only drops what it
//! cached.

use std::sync::Arc;

use axum::extract::State;
use http::{HeaderMap, StatusCode};
use rustryx_api::{ApiError, ApiPath, RequestClientIp, RequestPrincipal};
use rustryx_core::model::{Asset, Component, RepoType};
use rustryx_core::ports::RepositoryRepo;
use rustryx_format_core::{FormatContext, FormatError, FormatHandler};

use super::component_routes::open;
use super::{BrowseApi, ComponentPath};
use crate::wiring::content_delete::{Caller, refusal, require_content, require_delete};
use crate::wiring::if_match;
use crate::wiring::public_url;
use crate::wiring::rpm_sync::remember_sync_exclusions;

/// How often the component is read while files keep arriving in it.
const ATTEMPTS: usize = 3;

pub(super) async fn delete_component(
    State(api): State<BrowseApi>,
    RequestPrincipal(principal): RequestPrincipal,
    RequestClientIp(ip): RequestClientIp,
    ApiPath(path): ApiPath<ComponentPath>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let caller = Caller { principal, ip };
    for _ in 0..ATTEMPTS {
        let job = approved(&api, &caller, &path, &headers).await?;
        // A client that disconnects must not leave the exclusions of a deleted component
        // unwritten. The engine's tracker owns the task, so shutdown waits for it.
        let deleted = api.engine.tasks().spawn(job.run()).await.map_err(|error| {
            ApiError::internal(format!("the delete of a component failed: {error}"))
        })?;
        if deleted.map_err(|error| refusal(error, "component", ApiError::route_not_found))? {
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    Err(ApiError::new(
        StatusCode::CONFLICT,
        "conflict",
        "Files are being published into the component. Nothing was deleted, try again",
    ))
}

/// The component as it is now, once the caller may delete it with every file it has.
async fn approved(
    api: &BrowseApi,
    caller: &Caller,
    path: &ComponentPath,
    headers: &HeaderMap,
) -> Result<Deletion, ApiError> {
    let principal = &caller.principal;
    // All of them, not the ones the caller may browse: the delete takes the others too. They are
    // read first, so a file that arrives after them is in the tag or stops the delete.
    let files = api.assets.list_by_component(path.component_id).await?;
    let opened = open(api, principal, path.component_id).await?;
    let mut paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
    if paths.is_empty() {
        // Without a file the right on the repository itself decides.
        paths.push("");
    }
    require_delete(api.rbac.as_ref(), principal, &opened.repository, &paths).await?;
    require_content(&opened.repository)?;
    if_match::check_if_present(headers, &opened.etag(), "component")?;
    let base = public_url::base(
        api.http.base_url.as_ref(),
        api.http.fallback_scheme,
        headers,
    )?;
    let head = caller.request(String::new(), base, headers);
    let handler = api.engine.registry().get(opened.repository.format).cloned();
    Ok(Deletion {
        handler,
        cx: api.engine.context(Arc::new(opened.repository), &head),
        repositories: Arc::clone(&api.repositories),
        component: opened.component,
        files,
    })
}

/// The delete and what follows from it.
struct Deletion {
    /// `None` for a format the node does not serve.
    handler: Option<Arc<dyn FormatHandler>>,
    cx: FormatContext,
    repositories: Arc<dyn RepositoryRepo>,
    component: Component,
    files: Vec<Asset>,
}

impl Deletion {
    /// `false` when the component has a file nobody asked about, or is gone.
    async fn run(self) -> Result<bool, FormatError> {
        let (cx, component, files) = (&self.cx, &self.component, self.files.as_slice());
        let proxy = cx.repository().repo_type == RepoType::Proxy;
        let deleted = match &self.handler {
            _ if proxy => cx.proxy().evict_component(component, files).await?,
            Some(handler) => handler.delete_component(cx, component, files).await?,
            None => cx.hosted().delete_component(component, files).await?,
        };
        if deleted && proxy {
            self.exclude_from_sync().await;
        }
        Ok(deleted)
    }

    /// Only after the delete: a refused one must not hide the files from every later
    /// synchronization. A failure is logged, because the component is gone all the same.
    async fn exclude_from_sync(&self) {
        let id = self.cx.repository().id;
        let paths: Vec<&str> = self.files.iter().map(|file| file.path.as_str()).collect();
        let stored = remember_sync_exclusions(self.repositories.as_ref(), id, &paths).await;
        if let Err(error) = stored {
            tracing::error!(%error, "sync exclusions were not stored");
        }
    }
}
