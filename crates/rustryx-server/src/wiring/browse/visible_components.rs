//! The components of one repository a caller may browse, and the files of one component.
//!
//! For the whole repository the store answers alone. For a narrower grant every component is
//! judged by its files: rows without a file the caller may browse are passed over and the store
//! is read again, within a budget. The token of such a page stands for its last component. Only
//! the store can make a token, so the page is read once more up to that component; the token
//! never stands for a component the caller may not browse.

use std::collections::HashSet;

use rustryx_api::ApiError;
use rustryx_core::error::StoreError;
use rustryx_core::identity::Principal;
use rustryx_core::ids::ComponentId;
use rustryx_core::model::{Asset, Component, Repository};
use rustryx_core::ports::{ComponentFilter, ContentStats, Page, PageRequest};

use super::BrowseApi;
use crate::wiring::assets::ScanBudget;
use crate::wiring::visibility::{Sight, may_browse_file};

/// Reads that look for the token of a component while others are deleted in front of it.
const TOKEN_READS: usize = 3;

/// A component with the counts of what the caller may browse of it.
pub(super) type Counted = (Component, ContentStats);

/// One repository as one caller sees it.
pub(super) struct VisibleComponents<'a> {
    pub(super) api: &'a BrowseApi,
    pub(super) principal: &'a Principal,
    pub(super) repository: &'a Repository,
    pub(super) sight: Sight,
}

/// Where a component stands in a listing: the last of `rows` rows read behind `after`.
struct Place {
    component: ComponentId,
    after: Option<String>,
    rows: u32,
}

impl VisibleComponents<'_> {
    /// The files of a component the caller may browse and their counts. `None` when a narrower
    /// grant covers none of them, which includes a component without files.
    pub(super) async fn content(
        &self,
        id: ComponentId,
    ) -> Result<Option<(Vec<Asset>, ContentStats)>, ApiError> {
        match self.sight {
            Sight::Whole => {
                let files = self.api.assets.list_by_component(id).await?;
                let counted = self
                    .api
                    .components
                    .component_stats(&[id])
                    .await?
                    .remove(&id)
                    .unwrap_or_default();
                Ok(Some((files, counted)))
            }
            Sight::ByPath => {
                let (files, _) = self.files(id).await?;
                let counted = count(&files);
                Ok((!files.is_empty()).then_some((files, counted)))
            }
        }
    }

    /// One page of the components the caller may browse.
    pub(super) async fn page(
        &self,
        filter: &ComponentFilter,
        request: &PageRequest,
    ) -> Result<Page<Counted>, ApiError> {
        match self.sight {
            Sight::Whole => self.whole_page(filter, request).await,
            Sight::ByPath => self.narrowed_page(filter, request).await,
        }
    }

    /// Every row is the caller's to see: the page of the store is the answer.
    async fn whole_page(
        &self,
        filter: &ComponentFilter,
        request: &PageRequest,
    ) -> Result<Page<Counted>, ApiError> {
        let page = self.api.components.list(filter, request).await?;
        let ids: Vec<ComponentId> = page.items.iter().map(|component| component.id).collect();
        let stats = self.api.components.component_stats(&ids).await?;
        let items = page
            .items
            .into_iter()
            .map(|component| {
                let counted = stats.get(&component.id).copied().unwrap_or_default();
                (component, counted)
            })
            .collect();
        Ok(Page {
            items,
            next: page.next,
        })
    }

    /// The page is filled from the rows that follow, and one component more is looked for:
    /// `next` is offered when a component the caller may browse follows or a budget ran out,
    /// so it does not tell that hidden ones follow. Two budgets end the search: the reads of
    /// the list, and the files read for its components.
    async fn narrowed_page(
        &self,
        filter: &ComponentFilter,
        request: &PageRequest,
    ) -> Result<Page<Counted>, ApiError> {
        let limit = usize::try_from(request.limit).unwrap_or(usize::MAX);
        let budget = self.api.limits.components;
        let mut shown: Vec<Counted> = Vec::new();
        let mut last: Option<Place> = None;
        let mut after = request.after.clone();
        let mut files_left = self.api.limits.component_files;
        for read in 0..budget.reads.max(1) {
            let wanted = read_size(read, request.limit, budget);
            let Page { items, next } = self.read(filter, wanted, after.as_ref()).await?;
            for (rows, component) in (1_u32..).zip(items) {
                if files_left == 0 {
                    return self.continued(filter, shown, last).await;
                }
                let (files, read_files) = self.files(component.id).await?;
                files_left = files_left.saturating_sub(read_files.max(1));
                if files.is_empty() {
                    continue;
                }
                if shown.len() >= limit {
                    return self.continued(filter, shown, last).await;
                }
                last = Some(Place {
                    component: component.id,
                    after: after.clone(),
                    rows,
                });
                shown.push((component, count(&files)));
            }
            if next.is_none() {
                return Ok(Page {
                    items: shown,
                    next: None,
                });
            }
            after = next;
        }
        self.continued(filter, shown, last).await
    }

    /// The page with the token of its last component. Without a component on the page there is
    /// nothing a token could stand for but a hidden one.
    async fn continued(
        &self,
        filter: &ComponentFilter,
        items: Vec<Counted>,
        last: Option<Place>,
    ) -> Result<Page<Counted>, ApiError> {
        let Some(last) = last else {
            return Err(too_far());
        };
        let next = self.token_behind(filter, last).await?;
        Ok(Page { items, next })
    }

    /// The token the store gives for a page that ends with the component at `place`. A read that
    /// ends with another one is not used: that component may be hidden.
    ///
    /// The list can change between the reads. A component that moved towards the front is read
    /// again up to its new row. One that moved back, as when a newer component was published in
    /// front of it, is looked for in a longer read first.
    async fn token_behind(
        &self,
        filter: &ComponentFilter,
        place: Place,
    ) -> Result<Option<String>, ApiError> {
        let step = self.api.limits.components.scan_rows.max(1);
        let mut rows = place.rows;
        for _ in 0..TOKEN_READS {
            let page = self.read(filter, rows, place.after.as_ref()).await?;
            let found = (1_u32..)
                .zip(&page.items)
                .find(|(_, component)| component.id == place.component)
                .map(|(row, _)| row);
            match found {
                Some(_) if page.items.last().map(|last| last.id) == Some(place.component) => {
                    return Ok(page.next);
                }
                Some(row) => rows = row,
                None if page.next.is_some() => rows = rows.saturating_add(step),
                // The list ended without it: the component is gone.
                None => break,
            }
        }
        Err(StoreError::Unavailable(
            "the components changed while a page was read, retry".to_owned(),
        )
        .into())
    }

    async fn read(
        &self,
        filter: &ComponentFilter,
        limit: u32,
        after: Option<&String>,
    ) -> Result<Page<Component>, ApiError> {
        let request = PageRequest {
            limit,
            after: after.cloned(),
        };
        Ok(self.api.components.list(filter, &request).await?)
    }

    /// The files of a component the caller may browse, and how many files were read for it.
    async fn files(&self, id: ComponentId) -> Result<(Vec<Asset>, usize), ApiError> {
        let Self {
            api,
            principal,
            repository,
            sight,
        } = *self;
        let rbac = api.rbac.as_ref();
        let all = api.assets.list_by_component(id).await?;
        let read = all.len();
        let mut shown = Vec::new();
        for asset in all {
            if may_browse_file(rbac, principal, repository, sight, &asset.path).await? {
                shown.push(asset);
            }
        }
        Ok((shown, read))
    }
}

/// Rows of one read of the list: the page and one component more first, a scan step later.
fn read_size(read: usize, limit: u32, budget: ScanBudget) -> u32 {
    if read == 0 {
        limit.saturating_add(1)
    } else {
        budget.scan_rows.max(1)
    }
}

/// Counts like `ComponentRepo::component_stats`: a blob two files share is summed once.
pub(super) fn count(files: &[Asset]) -> ContentStats {
    let mut blobs = HashSet::new();
    let size_bytes = files
        .iter()
        .filter(|file| blobs.insert(file.blob_id))
        .fold(0_u64, |sum, file| sum.saturating_add(file.size_bytes));
    ContentStats {
        components: 0,
        assets: u64::try_from(files.len()).unwrap_or(u64::MAX),
        size_bytes,
    }
}

/// 400 for a listing that would have to hand out the position of a hidden component to go on.
fn too_far() -> ApiError {
    ApiError::bad_request(
        "invalid_query",
        "Too many components outside your access lie ahead in this list; narrow it with a filter",
    )
}
