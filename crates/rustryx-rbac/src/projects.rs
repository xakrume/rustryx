//! Roles of a principal in projects (design 3.e rule 6 and `check_project`).
//!
//! Two inputs, both taken from the principal of the request:
//!
//! - **direct** rows of the user id, cached per user (`ProjectAccessRepo::memberships_of_user`);
//! - **group** rows of the provider the principal came from, cached as one index per provider
//!   (`ProjectAccessRepo::group_mappings`). A request does one exact hash lookup per external
//!   group: no trimming, no case folding, no prefix (README 8.5). There is no cache keyed by a
//!   group list, because a list of up to 1000 strings is a bad key and a hash of it could
//!   collide.
//!
//! Freshness follows the rules of `state.rs`: every key carries a version that is bumped
//! before the cache is cleared, so a load that was running when the message arrived stores its
//! result where nothing looks (a revoked membership is never re-inserted by a slow load). The
//! direct cache moves on `User(id)`, `Projects` and `Reset`; the group cache on `Projects` and
//! `Reset`. Both versions are separate from the one of roles and privileges: a membership
//! change says nothing about privileges, and dropping those would only cost reloads. A store
//! error is returned and nothing is cached.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rustryx_core::error::{AuthError, StoreError};
use rustryx_core::identity::{IdpProvider, Principal, UserSource};
use rustryx_core::ids::{ProjectId, UserId};
use rustryx_core::ports::ProjectAccessRepo;
use rustryx_core::project::ProjectRole;

use crate::cache::TtlCache;

/// Most users whose direct memberships are cached at once (design 3.e).
const MAX_DIRECT_ENTRIES: u64 = 10_000;
/// One group index per provider (OIDC and LDAP), with room for indexes of an older version
/// that a slow load stored after an invalidation: they wait for their TTL, and must not crowd
/// the fresh index out of the cache.
const MAX_GROUP_INDEXES: u64 = 8;
/// Most group rows of one provider. More fails closed instead of loading without bound.
const MAX_GROUP_ROWS: u32 = 100_000;

type DirectIndex = Arc<HashMap<ProjectId, Vec<ProjectRole>>>;
type GroupIndex = Arc<HashMap<String, Vec<(ProjectId, ProjectRole)>>>;

/// The provider whose group rows apply to a principal of this source. A local account has no
/// external groups, so it matches no group row at all.
pub(crate) const fn provider_of(source: UserSource) -> Option<IdpProvider> {
    match source {
        UserSource::Oidc => Some(IdpProvider::Oidc),
        UserSource::Ldap => Some(IdpProvider::Ldap),
        UserSource::Local => None,
    }
}

/// What the membership lookup reads from a principal: its user id, and its external groups
/// together with the provider they came from.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Member<'p> {
    user: Option<UserId>,
    provider: Option<IdpProvider>,
    groups: &'p [String],
}

impl<'p> Member<'p> {
    /// The membership inputs of an authenticated principal.
    pub(crate) fn of(principal: &'p Principal) -> Self {
        Self {
            user: principal.user_id,
            provider: provider_of(principal.source),
            groups: &principal.external_groups,
        }
    }

    /// A subject that matches no membership row (an anonymous caller).
    pub(crate) const fn nobody() -> Self {
        Self {
            user: None,
            provider: None,
            groups: &[],
        }
    }
}

fn backend(context: &'static str, source: Arc<StoreError>) -> AuthError {
    AuthError::Backend {
        context,
        source: Box::new(source),
    }
}

/// Cached memberships over a [`ProjectAccessRepo`].
pub(crate) struct ProjectAccess {
    repo: Arc<dyn ProjectAccessRepo>,
    direct_version: AtomicU64,
    group_version: AtomicU64,
    direct: TtlCache<(UserId, u64), DirectIndex>,
    groups: TtlCache<(IdpProvider, u64), GroupIndex>,
}

impl ProjectAccess {
    pub(crate) fn new(repo: Arc<dyn ProjectAccessRepo>, ttl: Duration) -> Self {
        Self {
            repo,
            direct_version: AtomicU64::new(0),
            group_version: AtomicU64::new(0),
            direct: TtlCache::new("project_direct", MAX_DIRECT_ENTRIES, ttl, false),
            groups: TtlCache::new("project_groups", MAX_GROUP_INDEXES, ttl, false),
        }
    }

    /// The roles of `member` in `project`: its direct rows and the rows of its groups. Empty
    /// when it has none; `Err` when a load failed, never an empty answer in its place.
    pub(crate) async fn roles_in(
        &self,
        member: &Member<'_>,
        project: ProjectId,
    ) -> Result<Vec<ProjectRole>, AuthError> {
        let mut roles = Vec::new();
        if let Some(user) = member.user {
            let direct = self.direct_of(user).await?;
            roles.extend(direct.get(&project).into_iter().flatten().copied());
        }
        if let Some(provider) = member.provider
            && !member.groups.is_empty()
        {
            let index = self.group_index(provider).await?;
            roles.extend(
                member
                    .groups
                    .iter()
                    .filter_map(|group| index.get(group))
                    .flatten()
                    .filter(|(row_project, _)| *row_project == project)
                    .map(|(_, role)| *role),
            );
        }
        Ok(roles)
    }

    async fn direct_of(&self, user: UserId) -> Result<DirectIndex, AuthError> {
        self.direct
            .get_or_load(
                (user, self.direct_version.load(Ordering::Acquire)),
                || async {
                    let rows = self.repo.memberships_of_user(user).await?;
                    let mut index: HashMap<ProjectId, Vec<ProjectRole>> = HashMap::new();
                    for (project, role) in rows {
                        index.entry(project).or_default().push(role);
                    }
                    Ok::<_, StoreError>(Arc::new(index))
                },
            )
            .await
            .map_err(|e| backend("rbac project memberships", e))
    }

    async fn group_index(&self, provider: IdpProvider) -> Result<GroupIndex, AuthError> {
        self.groups
            .get_or_load(
                (provider, self.group_version.load(Ordering::Acquire)),
                || async {
                    let rows = self.repo.group_mappings(provider, MAX_GROUP_ROWS).await?;
                    let mut index: HashMap<String, Vec<(ProjectId, ProjectRole)>> = HashMap::new();
                    for (group, project, role) in rows {
                        index.entry(group).or_default().push((project, role));
                    }
                    Ok::<_, StoreError>(Arc::new(index))
                },
            )
            .await
            .map_err(|e| backend("rbac project group mappings", e))
    }

    /// `User(id)`: a direct row changed. The message does not say which rows a load in flight
    /// read, so the direct version moves first and every direct entry goes: a load that started
    /// before stores its answer under the old version, where nothing looks. Membership changes
    /// are rare, and the next request of each user reloads one row set.
    pub(crate) fn drop_direct(&self) {
        self.direct_version.fetch_add(1, Ordering::AcqRel);
        self.direct.invalidate_all();
    }

    /// `Projects` and `Reset`: group rows, memberships or visibility changed. Both versions
    /// move first, so loads that start from now on use fresh keys.
    pub(crate) fn drop_all(&self) {
        self.drop_direct();
        self.group_version.fetch_add(1, Ordering::AcqRel);
        self.groups.invalidate_all();
    }
}
