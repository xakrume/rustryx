//! The numbers of the listed repositories: what they hold and the health of it.
//!
//! They count every file, so they are read only for a repository the caller holds as a whole.
//! [`super::RepositoryViews::view`] decides what is shown; this only spares the stores the
//! reads whose result would be dropped.

use std::collections::{HashMap, HashSet};

use rustryx_api::ApiError;
use rustryx_core::ids::RepositoryId;
use rustryx_core::model::{RepoType, Repository};
use rustryx_core::ports::ContentStats;
use rustryx_core::scan::RepositoryHealth;

use super::RepoApi;
use super::view::Numbers;
use crate::wiring::visibility::Sight;

/// What was read for one answer.
#[derive(Default)]
pub(super) struct Counted {
    health: HashMap<RepositoryId, RepositoryHealth>,
    content: HashMap<RepositoryId, ContentStats>,
}

impl Counted {
    /// Reads the numbers of the rows whose numbers the caller may see.
    pub(super) async fn of(api: &RepoApi, rows: &[(Repository, Sight)]) -> Result<Self, ApiError> {
        let ids: Vec<RepositoryId> = rows
            .iter()
            .filter(|(_, sight)| *sight == Sight::Whole)
            .map(|(repository, _)| repository.id)
            .collect();
        if ids.is_empty() {
            return Ok(Self::default());
        }
        Ok(Self {
            health: health_by_id(api).await?,
            content: content_by_id(api, &ids).await?,
        })
    }

    /// The numbers of one repository: zeros and an unscanned health where nothing was counted.
    pub(super) fn numbers(&self, id: RepositoryId) -> Numbers {
        Numbers {
            content: self.content.get(&id).copied().unwrap_or_default(),
            health: self
                .health
                .get(&id)
                .cloned()
                .unwrap_or_else(|| RepositoryHealth::unscanned(id)),
        }
    }
}

async fn health_by_id(api: &RepoApi) -> Result<HashMap<RepositoryId, RepositoryHealth>, ApiError> {
    let Some(scans) = &api.scans else {
        return Ok(HashMap::new());
    };
    let repos = api.repositories.list().await?;
    let ids: Vec<RepositoryId> = repos.iter().map(|repository| repository.id).collect();
    let direct = scans.repository_health(&ids).await?;
    let by_id: HashMap<RepositoryId, RepositoryHealth> = direct
        .into_iter()
        .map(|health| (health.repository_id, health))
        .collect();
    let mut rolled = HashMap::with_capacity(repos.len());
    for repository in &repos {
        rolled.insert(
            repository.id,
            rollup(&repos, repository.id, &by_id, &mut HashSet::new()),
        );
    }
    Ok(rolled)
}

/// The health of a repository; for a group, the sum over its members.
///
/// The sum covers every member, also one the caller may not see: whoever sees the group as a
/// whole gets it. Nothing shows today, because a production build has no scans. Before scanning
/// is wired this must be narrowed (#117), in one of two ways: sum only the members the caller
/// sees as a whole, or give the sum of a group only to an administrator.
fn rollup(
    repos: &[Repository],
    id: RepositoryId,
    direct: &HashMap<RepositoryId, RepositoryHealth>,
    seen: &mut HashSet<RepositoryId>,
) -> RepositoryHealth {
    if !seen.insert(id) {
        return RepositoryHealth::unscanned(id);
    }
    let rolled = match repos.iter().find(|repository| repository.id == id) {
        Some(repository) if repository.repo_type == RepoType::Group => {
            let parts: Vec<RepositoryHealth> = repository
                .group
                .as_ref()
                .map(|group| &group.members)
                .into_iter()
                .flatten()
                .filter_map(|name| repos.iter().find(|member| &member.name == name))
                .map(|member| rollup(repos, member.id, direct, seen))
                .collect();
            RepositoryHealth::sum(id, &parts)
        }
        _ => direct
            .get(&id)
            .cloned()
            .unwrap_or_else(|| RepositoryHealth::unscanned(id)),
    };
    seen.remove(&id);
    rolled
}

/// Counters of these repositories, read in one pass.
async fn content_by_id(
    api: &RepoApi,
    ids: &[RepositoryId],
) -> Result<HashMap<RepositoryId, ContentStats>, ApiError> {
    let Some(components) = api.components.as_ref() else {
        return Ok(HashMap::new());
    };
    Ok(components.repository_stats(ids).await?)
}
