//! The files behind one folder of the tree: those of the repository itself, or for a group
//! those of its members, each only when the caller may browse it.

use std::collections::BTreeMap;
use std::sync::Arc;

use rustryx_api::ApiError;
use rustryx_core::identity::Principal;
use rustryx_core::ids::RepositoryId;
use rustryx_core::model::{Asset, RepoType, Repository};
use rustryx_core::ports::{AssetRepo, PageRequest};

use super::{BrowseApi, Folder};
use crate::wiring::visibility::{Sight, may_browse_file, sight};

const ASSET_PAGE: u32 = 500;

/// A repository files are read from. A file shows when the caller may browse its path in the
/// repository itself and, for a member, in the group it is read through: a download through a
/// group is authorized for the same two.
struct Source<'a> {
    repository: Repository,
    sight: Sight,
    group: Option<(&'a Repository, Sight)>,
}

impl Source<'_> {
    /// Every file is the caller's to see, so none is asked about.
    fn is_whole(&self) -> bool {
        self.sight == Sight::Whole && self.group.is_none_or(|(_, sight)| sight == Sight::Whole)
    }

    async fn shows(
        &self,
        api: &BrowseApi,
        principal: &Principal,
        path: &str,
    ) -> Result<bool, ApiError> {
        let rbac = api.rbac.as_ref();
        if !may_browse_file(rbac, principal, &self.repository, self.sight, path).await? {
            return Ok(false);
        }
        match self.group {
            Some((group, sight)) => may_browse_file(rbac, principal, group, sight, path).await,
            None => Ok(true),
        }
    }
}

/// The files below `folder` the caller may browse, by path. For a group each file comes with
/// the name of the member it is read from; the first member wins on a path several of them
/// show. A file is judged before it is entered here, so a hidden one makes no folder and does
/// not stand in front of the file of a later member.
pub(super) async fn assets_under(
    api: &BrowseApi,
    principal: &Principal,
    (repository, sight): (&Repository, Sight),
    folder: &Folder,
) -> Result<Vec<(Asset, Option<String>)>, ApiError> {
    let grouped = repository.repo_type == RepoType::Group;
    let sources = if grouped {
        browsable_members(api, principal, (repository, sight)).await?
    } else {
        vec![Source {
            repository: repository.clone(),
            sight,
            group: None,
        }]
    };
    let mut seen = BTreeMap::new();
    for source in sources {
        let label = grouped.then(|| source.repository.name.to_string());
        for asset in files_of(api, principal, &source, &folder.prefix).await? {
            seen.entry(asset.path.clone())
                .or_insert((asset, label.clone()));
        }
    }
    Ok(seen.into_values().collect())
}

/// The members of a group whose own tree the caller could open, in the order of the group. Any
/// other member is left out before its files are read, so nothing tells that it exists.
async fn browsable_members<'a>(
    api: &BrowseApi,
    principal: &Principal,
    group: (&'a Repository, Sight),
) -> Result<Vec<Source<'a>>, ApiError> {
    let Some(config) = &group.0.group else {
        return Ok(Vec::new());
    };
    let mut members = Vec::new();
    for name in &config.members {
        let Some(member) = api.repositories.get_by_name(name).await? else {
            continue;
        };
        if let Some(sight) = sight(api.rbac.as_ref(), principal, &member).await? {
            members.push(Source {
                repository: member,
                sight,
                group: Some(group),
            });
        }
    }
    Ok(members)
}

async fn files_of(
    api: &BrowseApi,
    principal: &Principal,
    source: &Source<'_>,
    prefix: &str,
) -> Result<Vec<Asset>, ApiError> {
    if source.is_whole() {
        let cap = api.limits.tree_files;
        return collect(&api.assets, source.repository.id, prefix, cap).await;
    }
    collect_shown(api, principal, source, prefix).await
}

async fn collect(
    assets: &Arc<dyn AssetRepo>,
    repository: RepositoryId,
    prefix: &str,
    cap: usize,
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
        if finished || collected.len() >= cap {
            collected.truncate(cap);
            return Ok(collected);
        }
        after = page.next;
    }
}

/// [`collect`] for a narrower grant. Only files the caller may browse count towards the cap;
/// the read budget bounds how many others are passed over.
async fn collect_shown(
    api: &BrowseApi,
    principal: &Principal,
    source: &Source<'_>,
    prefix: &str,
) -> Result<Vec<Asset>, ApiError> {
    let budget = api.limits.tree;
    let mut after = None;
    let mut collected = Vec::new();
    for _ in 0..budget.reads.max(1) {
        let request = PageRequest {
            limit: budget.scan_rows.max(1),
            after,
        };
        let page = api
            .assets
            .list(source.repository.id, prefix, &request)
            .await?;
        for asset in page.items {
            if !source.shows(api, principal, &asset.path).await? {
                continue;
            }
            collected.push(asset);
            if collected.len() >= api.limits.tree_files {
                return Ok(collected);
            }
        }
        if page.next.is_none() {
            break;
        }
        after = page.next;
    }
    Ok(collected)
}
