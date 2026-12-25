//! Reading files: `GET /api/v1/assets`, `GET /api/v1/assets/{asset_id}` and
//! `GET /api/v1/search/assets`.
//!
//! The repositories the caller may browse are found first and the store searches only those, so
//! a file of a hidden repository never enters a page. Where the caller holds less than the whole
//! repository (a content selector, a project role), every file is asked about with its own path
//! and the page is filled from the rows that follow. By id a file the caller may not browse
//! answers exactly like one that does not exist: 404 `asset_not_found`. A filter that names a
//! hidden, an unknown or an empty repository gives an empty page, which says nothing about which
//! of the three it is.
//!
//! `query` reads the parameters and the page tokens, `detail` builds the answer for one file.

mod detail;
mod query;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::routing::get;
use http::HeaderMap;
use rustryx_api::{ApiError, ApiQuery, RequestPrincipal, Requires, RouteModule, RouteSet};
use rustryx_core::identity::Principal;
use rustryx_core::ids::RepositoryId;
use rustryx_core::model::{Asset, RepoFormat, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{
    AssetFilter, AssetRepo, BlobRepo, BlobStoreRepo, DownloadStatsRepo, Page, PageRequest,
    RbacChecker, RepositoryRepo, UserRepo,
};
use rustryx_format_core::context::BlobStoreRegistry;
use serde::Serialize;
use url::Url;

use self::query::{ListQuery, Listing, SearchQuery};
use super::browse::{AssetItem, asset_item};
use super::visibility::{Sight, may_browse_file, sight};

/// Hits of one search a client can reach, whatever the page size.
const MAX_HITS: u32 = 1000;

/// Store reads one request makes at most while it fills a page past the files a narrower grant
/// leaves out. Each read asks for what the page still lacks, so a request reads at most this
/// many times its page size. A page that is still short then carries `next` and may be empty.
const MAX_READS: usize = 8;

/// What the asset routes read.
pub struct AssetsDeps {
    /// Repositories: which ones exist and their names.
    pub repositories: Arc<dyn RepositoryRepo>,
    /// Assets.
    pub assets: Arc<dyn AssetRepo>,
    /// The blob behind an asset.
    pub blobs: Arc<dyn BlobRepo>,
    /// Names of the blob stores.
    pub blob_stores: Arc<dyn BlobStoreRepo>,
    /// Names of the uploaders.
    pub users: Arc<dyn UserRepo>,
    /// Daily download counters.
    pub downloads: Arc<dyn DownloadStatsRepo>,
    /// Decides which repositories the caller may browse.
    pub rbac: Arc<dyn RbacChecker>,
    /// Open blob stores, asked only for `check_blob=true`.
    pub stores: Arc<dyn BlobStoreRegistry>,
    /// `server.base_url`.
    pub base_url: Option<Url>,
    /// Without a base URL, client URLs use this scheme with the request host.
    pub require_https: bool,
}

/// Routes that read assets.
pub struct AssetsModule {
    state: AssetsApi,
}

impl AssetsModule {
    /// Builds the module.
    #[must_use]
    pub fn new(deps: AssetsDeps) -> Self {
        Self {
            state: AssetsApi(Arc::new(deps)),
        }
    }
}

impl RouteModule for AssetsModule {
    fn name(&self) -> &'static str {
        "assets"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        let state = self.state.clone();
        routes
            .route(
                "/api/v1/assets",
                Requires::Public,
                get(list).with_state(state.clone()),
            )
            .route(
                "/api/v1/assets/{asset_id}",
                Requires::Public,
                get(detail::get_one).with_state(state.clone()),
            )
            .route(
                "/api/v1/search/assets",
                Requires::Public,
                get(search).with_state(state),
            )
    }
}

#[derive(Clone)]
struct AssetsApi(Arc<AssetsDeps>);

impl AssetsApi {
    fn origin(&self, headers: &HeaderMap) -> Result<String, ApiError> {
        super::public_url::origin(
            self.0.base_url.as_ref(),
            super::public_url::fallback_scheme(self.0.require_https),
            headers,
        )
    }
}

#[derive(Serialize)]
struct AssetPage {
    items: Vec<AssetItem>,
    next: Option<String>,
}

#[derive(Serialize)]
struct SearchPage {
    items: Vec<AssetItem>,
    next: Option<String>,
    /// True when more files match than a client can reach ([`MAX_HITS`]).
    truncated: bool,
}

async fn list(
    State(api): State<AssetsApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiQuery(query): ApiQuery<ListQuery>,
    headers: HeaderMap,
) -> Result<Json<AssetPage>, ApiError> {
    let origin = api.origin(&headers)?;
    let request = query.read()?;
    let after = Listing::Assets.position(request.after.as_deref())?;
    let scope = Scope::of(&api, &principal, request.repository.as_ref(), None).await?;
    let wanted = Wanted {
        filter: request.filter,
        listing: Listing::Assets,
        limit: request.limit,
    };
    let page = scope.page(&api, &principal, wanted, after.token).await?;
    Ok(Json(AssetPage {
        next: page.next.map(|token| Listing::Assets.token(0, &token)),
        items: scope.items(&origin, page.items),
    }))
}

async fn search(
    State(api): State<AssetsApi>,
    RequestPrincipal(principal): RequestPrincipal,
    ApiQuery(query): ApiQuery<SearchQuery>,
    headers: HeaderMap,
) -> Result<Json<SearchPage>, ApiError> {
    let origin = api.origin(&headers)?;
    let format = query.format;
    let (request, listing) = query.read()?;
    let after = listing.position(request.after.as_deref())?;
    let scope = Scope::of(&api, &principal, request.repository.as_ref(), format).await?;
    // `position` refuses a token at or past the cap, so at least one hit is left.
    let limit = request.limit.min(MAX_HITS.saturating_sub(after.seen));
    let wanted = Wanted {
        filter: request.filter,
        listing,
        limit,
    };
    let page = scope.page(&api, &principal, wanted, after.token).await?;
    let returned = u32::try_from(page.items.len()).unwrap_or(MAX_HITS);
    let seen = after.seen.saturating_add(returned);
    let capped = seen >= MAX_HITS;
    let truncated = capped && page.next.is_some();
    Ok(Json(SearchPage {
        next: page
            .next
            .filter(|_| !capped)
            .map(|token| listing.token(seen, &token)),
        items: scope.items(&origin, page.items),
        truncated,
    }))
}

/// What one page is asked for.
struct Wanted {
    filter: AssetFilter,
    listing: Listing,
    limit: u32,
}

/// The repositories one request searches, each with how much of it the caller may browse.
struct Scope(HashMap<RepositoryId, (Repository, Sight)>);

impl Scope {
    /// The repositories the caller may browse, narrowed to `name` and `format`. A group has no
    /// files of its own: naming one means its members, each only when the caller may browse
    /// that member too.
    async fn of(
        api: &AssetsApi,
        principal: &Principal,
        name: Option<&RepoName>,
        format: Option<RepoFormat>,
    ) -> Result<Self, ApiError> {
        let all = api.0.repositories.list().await?;
        let members: Vec<RepoName> = all
            .iter()
            .filter(|repository| Some(&repository.name) == name)
            .filter_map(|repository| repository.group.as_ref())
            .flat_map(|group| group.members.iter().cloned())
            .collect();
        let rbac = api.0.rbac.as_ref();
        if let Some(named) = all.iter().find(|r| Some(&r.name) == name)
            && sight(rbac, principal, named).await?.is_none()
        {
            return Ok(Self(HashMap::new()));
        }
        let mut browsable = HashMap::new();
        for repository in all {
            let wanted = name
                .is_none_or(|name| &repository.name == name || members.contains(&repository.name))
                && format.is_none_or(|format| repository.format == format);
            if !wanted {
                continue;
            }
            if let Some(sight) = sight(rbac, principal, &repository).await? {
                browsable.insert(repository.id, (repository, sight));
            }
        }
        Ok(Self(browsable))
    }

    /// The files of the page the caller may browse. The store is read again for what a narrower
    /// grant left out, so `next` is always the position after the last row that was read.
    async fn page(
        &self,
        api: &AssetsApi,
        principal: &Principal,
        wanted: Wanted,
        after: Option<String>,
    ) -> Result<Page<Asset>, ApiError> {
        let filter = AssetFilter {
            repositories: self.0.keys().copied().collect(),
            ..wanted.filter
        };
        let order = wanted.listing.order();
        let mut items = Vec::new();
        let mut after = after;
        let mut reads = 0;
        loop {
            let held = u32::try_from(items.len()).unwrap_or(wanted.limit);
            let request = PageRequest {
                limit: wanted.limit.saturating_sub(held).max(1),
                after,
            };
            let page = api.0.assets.search(&filter, order, &request).await?;
            reads += 1;
            for asset in page.items {
                if self.shows(api, principal, &asset).await? {
                    items.push(asset);
                }
            }
            let full = u32::try_from(items.len()).unwrap_or(wanted.limit) >= wanted.limit;
            if full || page.next.is_none() || reads == MAX_READS {
                return Ok(Page {
                    items,
                    next: page.next,
                });
            }
            after = page.next;
        }
    }

    async fn shows(
        &self,
        api: &AssetsApi,
        principal: &Principal,
        asset: &Asset,
    ) -> Result<bool, ApiError> {
        let Some((repository, sight)) = self.0.get(&asset.repository_id) else {
            return Ok(false);
        };
        may_browse_file(
            api.0.rbac.as_ref(),
            principal,
            repository,
            *sight,
            &asset.path,
        )
        .await
    }

    fn items(&self, origin: &str, assets: Vec<Asset>) -> Vec<AssetItem> {
        assets
            .into_iter()
            .filter_map(|asset| {
                let (repository, _) = self.0.get(&asset.repository_id)?;
                Some(asset_item(repository, origin, asset))
            })
            .collect()
    }
}
