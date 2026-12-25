//! `AssetRepo::search` of the in-memory store.

use rustryx_core::error::StoreError;
use rustryx_core::model::{Asset, Component};
use rustryx_core::ports::{AssetFilter, AssetOrder, Page, PageRequest, TextMatch};

use super::paging::{encode, paginate_towards};
use super::state::State;

/// The page of the assets that match, by `(path, repository)`.
pub(super) fn search(
    state: &State,
    filter: &AssetFilter,
    order: AssetOrder,
    page: &PageRequest,
) -> Result<Page<Asset>, StoreError> {
    let rows = state
        .assets
        .values()
        .filter(|asset| {
            let component = asset.component_id.and_then(|id| state.components.get(&id));
            asset_matches(asset, filter) && component_matches(asset, component, filter)
        })
        .map(|a| (key(a), a.clone()))
        .collect();
    paginate_towards(rows, page, order == AssetOrder::PathDescending)
}

/// NUL sorts before every character a path can hold, so the joined key keeps the order of the
/// pair.
fn key(asset: &Asset) -> String {
    format!("{}\0{}", asset.path, asset.repository_id)
}

/// The token that continues a search behind `asset`: the one a page ending with it carries.
pub(super) fn position_of(asset: &Asset) -> String {
    encode(&key(asset))
}

fn asset_matches(asset: &Asset, filter: &AssetFilter) -> bool {
    let sums = &asset.checksums;
    let same = |wanted: &Option<String>, sum: &String| wanted.as_ref().is_none_or(|w| w == sum);
    filter.repositories.contains(&asset.repository_id)
        && filter
            .component_id
            .is_none_or(|id| asset.component_id == Some(id))
        && matches(filter.path.as_ref(), Some(&asset.path))
        && same(&filter.sha256, &sums.sha256)
        && same(&filter.sha1, &sums.sha1)
        && same(&filter.md5, &sums.md5)
}

fn component_matches(asset: &Asset, component: Option<&Component>, filter: &AssetFilter) -> bool {
    let group = component.and_then(|c| c.group_id.as_deref());
    let name = component.map(|c| c.name.as_str());
    let version = component.and_then(|c| c.version.as_deref());
    let text = [group, name, version, Some(asset.path.as_str())]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    matches(filter.group.as_ref(), group)
        && matches(filter.name.as_ref(), name)
        && matches(filter.version.as_ref(), version)
        && filter.keywords.iter().all(|term| term.matches(&text))
}

fn matches(wanted: Option<&TextMatch>, value: Option<&str>) -> bool {
    wanted.is_none_or(|wanted| value.is_some_and(|value| wanted.matches(value)))
}
