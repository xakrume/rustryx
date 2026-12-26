//! The files behind one folder of the tree: those of the repository itself, or for a group
//! those of its members the caller may browse.

use std::collections::BTreeMap;
use std::sync::Arc;

use rustryx_api::ApiError;
use rustryx_core::identity::Principal;
use rustryx_core::ids::RepositoryId;
use rustryx_core::model::{Asset, RepoType, Repository};
use rustryx_core::ports::{AssetRepo, PageRequest};

use super::{BrowseApi, Folder};
use crate::wiring::visibility::may_browse;

const ASSET_PAGE: u32 = 500;
const ASSET_CAP: usize = 2_000;

/// The files below `folder`, by path. For a group each file comes with the name of the member
/// it is read from; the first member wins on a path several of them have.
///
/// The files are not asked about one by one: a grant narrowed to some paths decides about the
/// repository as a whole here, for a plain repository and for a group alike. Checking every
/// path is a change of its own that covers both (#46).
pub(super) async fn assets_under(
    api: &BrowseApi,
    principal: &Principal,
    repository: &Repository,
    folder: &Folder,
) -> Result<Vec<(Asset, Option<String>)>, ApiError> {
    let grouped = repository.repo_type == RepoType::Group;
    let sources = if grouped {
        browsable_members(api, principal, repository).await?
    } else {
        vec![repository.clone()]
    };
    let mut seen = BTreeMap::new();
    for source in sources {
        let label = grouped.then(|| source.name.to_string());
        for asset in collect(&api.assets, source.id, &folder.prefix).await? {
            seen.entry(asset.path.clone())
                .or_insert((asset, label.clone()));
        }
    }
    Ok(seen.into_values().collect())
}

/// The members of a group whose own tree the caller could open, in the order of the group. Any
/// other member is left out before its files are read, so nothing tells that it exists.
async fn browsable_members(
    api: &BrowseApi,
    principal: &Principal,
    group: &Repository,
) -> Result<Vec<Repository>, ApiError> {
    let Some(config) = &group.group else {
        return Ok(Vec::new());
    };
    let mut members = Vec::new();
    for name in &config.members {
        let Some(member) = api.repositories.get_by_name(name).await? else {
            continue;
        };
        if may_browse(api.rbac.as_ref(), principal, &member).await? {
            members.push(member);
        }
    }
    Ok(members)
}

async fn collect(
    assets: &Arc<dyn AssetRepo>,
    repository: RepositoryId,
    prefix: &str,
) -> Result<Vec<Asset>, ApiError> {
    let mut after = None;
    let mut collected = Vec::new();
    loop {
        let page = assets
            .list(
                repository,
                prefix,
                &PageRequest {
                    limit: ASSET_PAGE,
                    after: after.clone(),
                },
            )
            .await?;
        let finished = page.next.is_none() || page.items.len() < ASSET_PAGE as usize;
        collected.extend(page.items);
        if finished || collected.len() >= ASSET_CAP {
            collected.truncate(ASSET_CAP);
            return Ok(collected);
        }
        after = page.next;
    }
}
