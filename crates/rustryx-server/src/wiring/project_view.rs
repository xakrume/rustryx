//! The `ProjectView` body of `docs/openapi/rustryx-api-v1.yaml`.
//!
//! Wire spellings differ from the core enums on purpose: roles are kebab case
//! (`project-admin`) as in the `ProjectRole` of the API document, while the core serialises snake case
//! for its own storage.

use rustryx_core::ids::ProjectId;
use rustryx_core::ports::ProjectSummary;
use rustryx_core::project::{ProjectName, ProjectRole, ProjectVisibility};
use rustryx_core::quota::QuotaUsage;
use serde::Serialize;
use time::OffsetDateTime;

/// A project with counts, its kind, its size and the caller's role.
#[derive(Debug, Serialize)]
pub(crate) struct ProjectView {
    pub id: ProjectId,
    pub name: ProjectName,
    pub description: String,
    pub visibility: ProjectVisibility,
    /// `proxy_cache` when the project has repositories and every one of them is a proxy;
    /// otherwise `project`. Parity section 11.11: a proxy cache project is not a separate type
    /// in Rustryx, so the kind is derived from what is attached.
    pub kind: ProjectKind,
    #[serde(with = "rustryx_core::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "rustryx_core::rfc3339")]
    pub updated_at: OffsetDateTime,
    pub repository_count: u64,
    pub member_count: u64,
    /// Distinct blob bytes of the attached repositories.
    pub size_bytes: u64,
    /// Present when the project has a limit.
    pub quota: Option<QuotaView>,
    /// Not computed yet (scanning, OCI-03): always `null`.
    pub vulnerability_summary: Option<()>,
    /// Not computed yet: always `null`.
    pub last_push_at: Option<()>,
    pub my_role: Option<WireRole>,
}

/// See [`ProjectView::kind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProjectKind {
    Project,
    ProxyCache,
}

/// `ProjectRole` as the API spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum WireRole {
    LimitedGuest,
    Guest,
    Developer,
    Maintainer,
    ProjectAdmin,
}

impl From<ProjectRole> for WireRole {
    fn from(role: ProjectRole) -> Self {
        match role {
            ProjectRole::LimitedGuest => Self::LimitedGuest,
            ProjectRole::Guest => Self::Guest,
            ProjectRole::Developer => Self::Developer,
            ProjectRole::Maintainer => Self::Maintainer,
            ProjectRole::ProjectAdmin => Self::ProjectAdmin,
        }
    }
}

/// `QuotaUsage` of the API document: usage against the limit.
#[derive(Debug, Serialize)]
pub(crate) struct QuotaView {
    pub limit_bytes: u64,
    pub used_bytes: u64,
    pub state: QuotaState,
}

/// Where the usage stands against the limit and its warn edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum QuotaState {
    Ok,
    NearLimit,
    Exceeded,
}

fn quota_view(usage: &QuotaUsage, used_bytes: u64) -> Option<QuotaView> {
    let limit = usage.limit_bytes?;
    let warn_at = u128::from(limit) * u128::from(usage.warn_percent) / 100;
    let state = if used_bytes > limit {
        QuotaState::Exceeded
    } else if u128::from(used_bytes) >= warn_at {
        QuotaState::NearLimit
    } else {
        QuotaState::Ok
    };
    Some(QuotaView {
        limit_bytes: limit,
        used_bytes,
        state,
    })
}

fn kind_of(summary: &ProjectSummary) -> ProjectKind {
    if summary.repository_count > 0 && summary.proxy_repository_count == summary.repository_count {
        ProjectKind::ProxyCache
    } else {
        ProjectKind::Project
    }
}

/// The body for one project. The usage shown against a limit is the live size, not the
/// counter, so the two numbers of one answer never disagree.
pub(crate) fn view(
    summary: &ProjectSummary,
    role: Option<ProjectRole>,
    quota: Option<&QuotaUsage>,
) -> ProjectView {
    let project = &summary.project;
    ProjectView {
        id: project.id,
        name: project.name.clone(),
        description: project.description.clone(),
        visibility: project.visibility,
        kind: kind_of(summary),
        created_at: project.created_at,
        updated_at: project.updated_at,
        repository_count: u64::from(summary.repository_count),
        member_count: u64::from(summary.member_count),
        size_bytes: summary.size_bytes,
        quota: quota.and_then(|usage| quota_view(usage, summary.size_bytes)),
        vulnerability_summary: None,
        last_push_at: None,
        my_role: role.map(WireRole::from),
    }
}

#[cfg(test)]
mod tests {
    use rustryx_core::project::Project;
    use rustryx_core::quota::QuotaScope;

    use super::*;

    fn summary(repositories: u32, proxies: u32, size: u64) -> ProjectSummary {
        ProjectSummary {
            project: Project::new(
                ProjectId::generate(),
                ProjectName::parse("team").unwrap(),
                OffsetDateTime::UNIX_EPOCH,
            ),
            repository_count: repositories,
            member_count: 0,
            proxy_repository_count: proxies,
            size_bytes: size,
        }
    }

    fn limit(project: ProjectId, bytes: u64) -> QuotaUsage {
        let mut usage = QuotaUsage::new(QuotaScope::Project(project));
        usage.limit_bytes = Some(bytes);
        usage
    }

    #[test]
    fn a_project_of_proxies_only_is_a_proxy_cache() {
        assert_eq!(kind_of(&summary(0, 0, 0)), ProjectKind::Project);
        assert_eq!(kind_of(&summary(2, 1, 0)), ProjectKind::Project);
        assert_eq!(kind_of(&summary(2, 2, 0)), ProjectKind::ProxyCache);
    }

    #[test]
    fn roles_use_the_api_spelling() {
        let body = serde_json::to_value(WireRole::from(ProjectRole::ProjectAdmin)).unwrap();
        assert_eq!(body, "project-admin");
        let body = serde_json::to_value(WireRole::from(ProjectRole::LimitedGuest)).unwrap();
        assert_eq!(body, "limited-guest");
    }

    #[test]
    fn the_quota_state_follows_the_live_size_and_the_warn_edge() {
        let s = summary(1, 0, 0);
        let id = s.project.id;
        assert!(view(&s, None, None).quota.is_none(), "no limit, no quota");
        assert!(
            view(&s, None, Some(&QuotaUsage::new(QuotaScope::Project(id))))
                .quota
                .is_none(),
            "a counter without a limit is not a quota"
        );
        let state = |size| {
            view(&summary(1, 0, size), None, Some(&limit(id, 100)))
                .quota
                .unwrap()
                .state
        };
        assert_eq!(state(79), QuotaState::Ok);
        assert_eq!(state(80), QuotaState::NearLimit);
        assert_eq!(state(100), QuotaState::NearLimit);
        assert_eq!(state(101), QuotaState::Exceeded);
        let shown = view(&summary(1, 0, 42), None, Some(&limit(id, 100)));
        assert_eq!(shown.quota.unwrap().used_bytes, 42);
    }
}
