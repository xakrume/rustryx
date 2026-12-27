//! One page of components as one caller sees them, for the component list of a repository and
//! for the searches over several.
//!
//! Where the caller sees every repository of the listing as a whole, the page of the store is
//! the answer. For a narrower grant every component is judged by its files: rows without a file
//! the caller may browse are passed over and the store is read again, within a budget. The token
//! of such a page stands for its last component. Only the store can make a token, so the page is
//! read once more up to that component; the token never stands for a component the caller may not
//! browse.

use std::collections::{HashMap, HashSet};

use rustryx_api::ApiError;
use rustryx_core::error::StoreError;
use rustryx_core::identity::Principal;
use rustryx_core::ids::{ComponentId, RepositoryId};
use rustryx_core::model::{Asset, Component, Repository};
use rustryx_core::ports::{
    AssetRepo, ComponentFilter, ComponentRepo, ContentStats, Page, PageRequest, RbacChecker,
};

use super::assets::ScanBudget;
use super::visibility::{Sight, may_browse_file};

/// Reads that look for the token of a component while others are deleted in front of it.
const TOKEN_READS: usize = 3;

/// A component with the counts of what the caller may browse of it.
pub(super) type Counted = (Component, ContentStats);

/// A component of a page. The counts are known when its files were read to judge it, and `None`
/// where the caller sees the whole repository: the counts of the store hold there.
pub(super) type Judged = (Component, Option<ContentStats>);

/// How far one request reads while it passes over components a narrower grant leaves out.
#[derive(Debug, Clone, Copy)]
pub(super) struct ComponentBudget {
    /// Reads of the component list. The rows are fewer than for files: the files of every
    /// component are read too.
    pub(super) list: ScanBudget,
    /// Files read for the components of one request, at least one for every component judged by
    /// its files. One component can hold many files, so the reads of the list alone do not
    /// bound the request.
    pub(super) files: usize,
}

impl Default for ComponentBudget {
    fn default() -> Self {
        Self {
            list: ScanBudget {
                scan_rows: 100,
                ..ScanBudget::default()
            },
            files: 10_000,
        }
    }
}

/// The repositories of a listing and how much of each the caller sees.
#[derive(Clone, Copy)]
pub(super) enum Scope<'a> {
    /// One repository. The filter of the listing names it.
    One(&'a Repository, Sight),
    /// A search. The restriction to these repositories is part of the query, so neither the
    /// length of a page nor its token tells how many components of others match.
    Several(&'a [(Repository, Sight)]),
}

impl<'a> Scope<'a> {
    fn is_whole(self) -> bool {
        match self {
            Self::One(_, sight) => sight == Sight::Whole,
            Self::Several(seen) => seen.iter().all(|(_, sight)| *sight == Sight::Whole),
        }
    }

    /// The repository of a component. `None` for one the caller was not found to see.
    fn repository(self, id: RepositoryId) -> Option<(&'a Repository, Sight)> {
        match self {
            Self::One(repository, sight) => Some((repository, sight)),
            Self::Several(seen) => seen
                .iter()
                .find(|(repository, _)| repository.id == id)
                .map(|(repository, sight)| (repository, *sight)),
        }
    }
}

/// Why there is no page.
#[derive(Debug)]
pub(super) enum Unlisted {
    /// The listing would have to hand out the position of a hidden component to go on.
    TooFar,
    /// A store or the authorizer failed.
    Failed(ApiError),
}

impl From<ApiError> for Unlisted {
    fn from(error: ApiError) -> Self {
        Self::Failed(error)
    }
}

impl From<StoreError> for Unlisted {
    fn from(error: StoreError) -> Self {
        Self::Failed(ApiError::from(error))
    }
}

impl From<Unlisted> for ApiError {
    fn from(unlisted: Unlisted) -> Self {
        match unlisted {
            Unlisted::TooFar => Self::bad_request(
                "invalid_query",
                "Too many components outside your access lie ahead in this list; narrow it with \
                 a filter",
            ),
            Unlisted::Failed(error) => error,
        }
    }
}

/// The components of `scope` as one caller sees them.
pub(super) struct ComponentListing<'a> {
    pub(super) components: &'a dyn ComponentRepo,
    pub(super) assets: &'a dyn AssetRepo,
    pub(super) rbac: &'a dyn RbacChecker,
    pub(super) principal: &'a Principal,
    pub(super) scope: Scope<'a>,
    pub(super) budget: ComponentBudget,
}

/// Where a component stands in a listing: the last of `rows` rows read behind `after`.
struct Place {
    component: ComponentId,
    after: Option<String>,
    rows: u32,
}

/// What one component of the list is to the caller.
enum Verdict {
    Shown(Option<ContentStats>),
    Hidden,
    /// Its files have to be read and the budget for files is used up.
    OutOfBudget,
}

impl ComponentListing<'_> {
    /// One page of the components the caller may browse, with the counts of each.
    pub(super) async fn counted_page(
        &self,
        filter: &ComponentFilter,
        request: &PageRequest,
    ) -> Result<Page<Counted>, Unlisted> {
        let Page { items, next } = self.page(filter, request).await?;
        let uncounted: Vec<ComponentId> = items
            .iter()
            .filter(|(_, counted)| counted.is_none())
            .map(|(component, _)| component.id)
            .collect();
        let stats = if uncounted.is_empty() {
            HashMap::new()
        } else {
            self.components.component_stats(&uncounted).await?
        };
        let items = items
            .into_iter()
            .map(|(component, counted)| {
                let counted = counted
                    .or_else(|| stats.get(&component.id).copied())
                    .unwrap_or_default();
                (component, counted)
            })
            .collect();
        Ok(Page { items, next })
    }

    /// One page of the components the caller may browse.
    pub(super) async fn page(
        &self,
        filter: &ComponentFilter,
        request: &PageRequest,
    ) -> Result<Page<Judged>, Unlisted> {
        if !self.scope.is_whole() {
            return self.narrowed_page(filter, request).await;
        }
        // Every row is the caller's to see: the page of the store is the answer.
        let page = self
            .read(filter, request.limit, request.after.as_ref())
            .await?;
        Ok(Page {
            items: page.items.into_iter().map(|row| (row, None)).collect(),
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
    ) -> Result<Page<Judged>, Unlisted> {
        let limit = usize::try_from(request.limit).unwrap_or(usize::MAX);
        let budget = self.budget.list;
        let mut shown: Vec<Judged> = Vec::new();
        let mut last: Option<Place> = None;
        let mut after = request.after.clone();
        let mut files_left = self.budget.files;
        for read in 0..budget.reads.max(1) {
            let wanted = read_size(read, request.limit, budget);
            let Page { items, next } = self.read(filter, wanted, after.as_ref()).await?;
            for (rows, component) in (1_u32..).zip(items) {
                let counted = match self.judge(&component, &mut files_left).await? {
                    Verdict::Shown(counted) => counted,
                    Verdict::Hidden => continue,
                    Verdict::OutOfBudget => return self.continued(filter, shown, last).await,
                };
                if shown.len() >= limit {
                    return self.continued(filter, shown, last).await;
                }
                last = Some(Place {
                    component: component.id,
                    after: after.clone(),
                    rows,
                });
                shown.push((component, counted));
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

    /// A component of a repository the caller sees as a whole costs no file read.
    async fn judge(
        &self,
        component: &Component,
        files_left: &mut usize,
    ) -> Result<Verdict, ApiError> {
        let Some((repository, sight)) = self.scope.repository(component.repository_id) else {
            return Ok(Verdict::Hidden);
        };
        if sight == Sight::Whole {
            return Ok(Verdict::Shown(None));
        }
        if *files_left == 0 {
            return Ok(Verdict::OutOfBudget);
        }
        let (files, read) = self.files(repository, sight, component.id).await?;
        *files_left = files_left.saturating_sub(read.max(1));
        Ok(if files.is_empty() {
            Verdict::Hidden
        } else {
            Verdict::Shown(Some(count(&files)))
        })
    }

    /// The page with the token of its last component. Without a component on the page there is
    /// nothing a token could stand for but a hidden one.
    async fn continued(
        &self,
        filter: &ComponentFilter,
        items: Vec<Judged>,
        last: Option<Place>,
    ) -> Result<Page<Judged>, Unlisted> {
        let Some(last) = last else {
            return Err(Unlisted::TooFar);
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
    ) -> Result<Option<String>, StoreError> {
        let step = self.budget.list.scan_rows.max(1);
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
        ))
    }

    async fn read(
        &self,
        filter: &ComponentFilter,
        limit: u32,
        after: Option<&String>,
    ) -> Result<Page<Component>, StoreError> {
        let request = PageRequest {
            limit,
            after: after.cloned(),
        };
        match self.scope {
            Scope::One(..) => self.components.list(filter, &request).await,
            Scope::Several(seen) => {
                let within: Vec<RepositoryId> =
                    seen.iter().map(|(repository, _)| repository.id).collect();
                self.components.list_within(&within, filter, &request).await
            }
        }
    }

    /// The files of a component the caller may browse, and how many files were read for it.
    pub(super) async fn files(
        &self,
        repository: &Repository,
        sight: Sight,
        id: ComponentId,
    ) -> Result<(Vec<Asset>, usize), ApiError> {
        let all = self.assets.list_by_component(id).await?;
        let read = all.len();
        let mut shown = Vec::new();
        for asset in all {
            if may_browse_file(self.rbac, self.principal, repository, sight, &asset.path).await? {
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
