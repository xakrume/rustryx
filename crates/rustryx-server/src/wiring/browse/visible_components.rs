//! The components of one repository a caller may browse, and the files of one component.
//!
//! `component_listing` fills the page; the searches over several repositories use it too.

use rustryx_api::ApiError;
use rustryx_core::identity::Principal;
use rustryx_core::ids::ComponentId;
use rustryx_core::model::{Asset, Repository};
use rustryx_core::ports::{ComponentFilter, ContentStats, Page, PageRequest};

use super::BrowseApi;
use crate::wiring::component_listing::{ComponentBudget, ComponentListing, Counted, Scope};
use crate::wiring::visibility::Sight;

pub(super) use crate::wiring::component_listing::count;

/// One repository as one caller sees it.
pub(super) struct VisibleComponents<'a> {
    pub(super) api: &'a BrowseApi,
    pub(super) principal: &'a Principal,
    pub(super) repository: &'a Repository,
    pub(super) sight: Sight,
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
                let listing = self.listing();
                let (files, _) = listing.files(self.repository, self.sight, id).await?;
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
        Ok(self.listing().counted_page(filter, request).await?)
    }

    fn listing(&self) -> ComponentListing<'_> {
        ComponentListing {
            components: self.api.components.as_ref(),
            assets: self.api.assets.as_ref(),
            rbac: self.api.rbac.as_ref(),
            principal: self.principal,
            scope: Scope::One(self.repository, self.sight),
            budget: ComponentBudget {
                list: self.api.limits.components,
                files: self.api.limits.component_files,
            },
        }
    }
}
