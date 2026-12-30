//! How a repository is shown to one caller: the `RepositoryView` of the contract.
//!
//! The list of all repositories and the list of one project use the same [`RepositoryViews`],
//! so a repository reads the same in both. Whether it is shown at all is decided before, by
//! [`sight`](crate::wiring::visibility::sight).
//!
//! The numbers of a repository count every file in it. A caller who may browse only a part does
//! not get them, because they would tell of the files that are hidden from this caller.
//!
//! Only an administrator sees how a repository is configured ([`Settings`]): the upstream of a
//! proxy, the members of a group, the storage, the policies. For any other caller these keys are
//! absent, because their values name hosts, accounts and repositories the caller may not know.

use std::sync::Arc;

use http::HeaderMap;
use rustryx_api::ApiError;
use rustryx_core::identity::{Action, Principal};
use rustryx_core::ids::{BlobStoreId, RepositoryId};
use rustryx_core::model::{
    BlobStoreKind, GroupConfig, ProxyConfig, RepoFormat, RepoType, Repository, WritePolicy,
};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{BlobStoreRepo, Clock, ContentStats, Decision, RbacChecker, ResourceRef};
use rustryx_core::scan::{LicenseBuckets, RepositoryHealth};
use serde::Serialize;
use time::OffsetDateTime;
use url::Url;

use super::upstreams::{UpstreamStatus, Upstreams, status_of};
use crate::wiring::public_url;
use crate::wiring::visibility::Sight;

/// Renders repositories for a caller.
#[derive(Clone)]
pub struct RepositoryViews {
    /// Names and kinds of the blob stores.
    pub blob_stores: Arc<dyn BlobStoreRepo>,
    /// Decisions behind `permissions`, and behind the visibility the lists ask for.
    pub rbac: Arc<dyn RbacChecker>,
    /// Wall clock, for `stats.as_of`.
    pub clock: Arc<dyn Clock>,
    /// `server.base_url`. Without it, client URLs use the request host.
    pub base_url: Option<Url>,
    /// When no base URL is set, client URLs use this scheme with the request host.
    pub fallback_scheme: &'static str,
    /// Global anonymous switch. A repository is anonymously readable only when this is on too.
    pub anonymous_enabled: bool,
    /// What the node knows of the upstreams. Without it only the manual block of a proxy is
    /// known, so the composition root always passes it.
    pub upstreams: Option<Arc<dyn Upstreams>>,
}

impl RepositoryViews {
    /// The public address the client URLs of a view start with.
    ///
    /// # Errors
    /// `400 invalid_host` when no base URL is configured and `Host` is not a bare authority.
    pub(in crate::wiring) fn public_origin(&self, headers: &HeaderMap) -> Result<String, ApiError> {
        public_url::origin(self.base_url.as_ref(), self.fallback_scheme, headers)
    }

    /// The repository as this principal sees it: the settings only for an administrator.
    /// `numbers` fills `stats` and `health`, and only for a caller who sees the whole repository.
    pub(in crate::wiring) async fn view(
        &self,
        principal: &Principal,
        repository: &Repository,
        sight: Sight,
        origin: &str,
        numbers: Option<Numbers>,
    ) -> Result<RepositoryView, ApiError> {
        let numbers = numbers.filter(|_| sight == Sight::Whole);
        let admin = self.admin_of(principal).await?;
        let settings = if admin {
            Some(self.settings_of(repository).await?)
        } else {
            None
        };
        let permissions = self.permissions_of(principal, repository, admin).await?;
        Ok(RepositoryView {
            id: repository.id,
            name: repository.name.clone(),
            format: repository.format,
            repo_type: repository.repo_type,
            write_policy: repository.write_policy,
            allow_anonymous: repository.allow_anonymous,
            online: repository.online,
            created_at: repository.created_at,
            updated_at: repository.updated_at,
            url: format!("{origin}/repository/{}/", repository.name),
            settings,
            stats: numbers.as_ref().map(|shown| Stats {
                component_count: shown.content.components,
                asset_count: shown.content.assets,
                size_bytes: shown.content.size_bytes,
                as_of: self.clock.now(),
            }),
            health: numbers.as_ref().map(|shown| health_view(&shown.health)),
            permissions,
            upstream: self.upstream_of(repository),
            anonymous_effective: repository.allow_anonymous && self.anonymous_enabled,
        })
    }

    /// The status of the upstream of a proxy, and nothing for any other repository.
    fn upstream_of(&self, repository: &Repository) -> Option<UpstreamStatus> {
        let proxy = repository.proxy.as_ref()?;
        if repository.repo_type != RepoType::Proxy {
            return None;
        }
        let known = self.upstreams.as_ref();
        let health = known.and_then(|upstreams| upstreams.health(&proxy.remote_url));
        Some(status_of(proxy, health, self.clock.now()))
    }

    /// The configuration of the repository. The caller has checked that the principal is an
    /// administrator.
    async fn settings_of(&self, repository: &Repository) -> Result<Settings, ApiError> {
        let store = self
            .blob_stores
            .get(repository.blob_store_id)
            .await?
            .ok_or_else(|| ApiError::internal("repository blob store is missing"))?;
        Ok(Settings {
            blob_store_id: repository.blob_store_id,
            quota_bytes: repository.quota_bytes,
            cleanup_policy_ids: repository.cleanup_policy_ids.clone(),
            routing_rule_id: repository.routing_rule_id,
            proxy: repository.proxy.as_ref().map(proxy_view),
            group: repository.group.clone(),
            format_config: repository.format_config.clone(),
            blob_store: StoreRef {
                id: store.id,
                name: store.name,
                kind: store.kind,
            },
            cleanup_policies: Vec::new(),
            routing_rule: None,
        })
    }

    async fn permissions_of(
        &self,
        principal: &Principal,
        repository: &Repository,
        admin: bool,
    ) -> Result<Permissions, ApiError> {
        if admin {
            return Ok(Permissions {
                browse: true,
                read: true,
                write: true,
                delete: true,
                admin: true,
            });
        }
        Ok(Permissions {
            // A repository of which the caller may browse nothing is never shown. The root says
            // less: a selector on one directory does not match it.
            browse: true,
            read: self.allow(principal, repository, Action::Read).await?,
            write: self.allow(principal, repository, Action::Write).await?,
            delete: self.allow(principal, repository, Action::Delete).await?,
            admin: false,
        })
    }

    async fn admin_of(&self, principal: &Principal) -> Result<bool, ApiError> {
        self.rbac.is_admin(principal).await.map_err(ApiError::from)
    }

    async fn allow(
        &self,
        principal: &Principal,
        repository: &Repository,
        action: Action,
    ) -> Result<bool, ApiError> {
        let resource = ResourceRef::for_repository(repository, "");
        match self.rbac.check(principal, action, &resource).await {
            Ok(Decision::Allow) => Ok(true),
            Ok(Decision::Deny) => Ok(false),
            Err(error) => Err(ApiError::from(error)),
        }
    }
}

/// What a repository holds and the health of it, counted over every file.
pub(in crate::wiring) struct Numbers {
    pub(in crate::wiring) content: ContentStats,
    pub(in crate::wiring) health: RepositoryHealth,
}

/// A repository as the contract shows it.
#[derive(Serialize)]
pub(in crate::wiring) struct RepositoryView {
    id: RepositoryId,
    name: RepoName,
    format: RepoFormat,
    repo_type: RepoType,
    write_policy: WritePolicy,
    allow_anonymous: bool,
    online: bool,
    #[serde(with = "rustryx_core::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "rustryx_core::rfc3339")]
    updated_at: OffsetDateTime,
    url: String,
    /// Present only for an administrator. `None` writes no key at all.
    #[serde(flatten)]
    settings: Option<Settings>,
    /// Present when the numbers were asked for and the caller sees the whole repository.
    stats: Option<Stats>,
    /// Present together with `stats`.
    health: Option<HealthView>,
    permissions: Permissions,
    /// The upstream of a proxy as this node knows it. `null` for a hosted or group repository.
    upstream: Option<UpstreamStatus>,
    anonymous_effective: bool,
}

/// How a repository is configured. The keys stand next to those of [`RepositoryView`], all of
/// them or none: within the settings `null` means "not set", never "hidden from you".
#[derive(Serialize)]
struct Settings {
    blob_store_id: BlobStoreId,
    quota_bytes: Option<u64>,
    cleanup_policy_ids: Vec<rustryx_core::ids::CleanupPolicyId>,
    routing_rule_id: Option<rustryx_core::ids::RoutingRuleId>,
    proxy: Option<ProxyView>,
    group: Option<GroupConfig>,
    format_config: serde_json::Value,
    blob_store: StoreRef,
    cleanup_policies: Vec<Named>,
    routing_rule: Option<Named>,
}

#[derive(Serialize)]
struct ProxyView {
    remote_url: String,
    auth: Option<RedactedAuth>,
    content_max_age_secs: u64,
    metadata_max_age_secs: u64,
    negative_cache_ttl_secs: u64,
    max_concurrent_upstream: u32,
    registry_id: Option<rustryx_core::ids::RegistryId>,
    ca_certificate_ids: Vec<rustryx_core::ids::TrustedCertificateId>,
    namespace_allowlist: Vec<String>,
    bandwidth_limit_kbps: Option<u32>,
}

/// Credentials without the secret.
#[derive(Serialize)]
pub(super) struct RedactedAuth {
    username: String,
    password_set: bool,
}

#[derive(Serialize)]
struct StoreRef {
    id: BlobStoreId,
    name: String,
    kind: BlobStoreKind,
}

#[derive(Serialize)]
struct Named {
    id: String,
    name: String,
}

#[derive(Serialize)]
struct Stats {
    component_count: u64,
    asset_count: u64,
    size_bytes: u64,
    #[serde(with = "rustryx_core::rfc3339")]
    as_of: OffsetDateTime,
}

#[derive(Serialize)]
struct HealthView {
    scanned: bool,
    component_count: u64,
    scanned_components: u64,
    critical: u64,
    severe: u64,
    moderate: u64,
    licenses: LicenseBuckets,
    #[serde(with = "rustryx_core::rfc3339::option")]
    scanned_at: Option<OffsetDateTime>,
}

#[derive(Serialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the five flags are the API contract, not a state machine"
)]
struct Permissions {
    browse: bool,
    read: bool,
    write: bool,
    delete: bool,
    admin: bool,
}

fn health_view(health: &RepositoryHealth) -> HealthView {
    HealthView {
        scanned: health.scanned,
        component_count: health.component_count,
        scanned_components: health.scanned_components,
        critical: health.critical,
        severe: health.severe,
        moderate: health.moderate,
        licenses: health.licenses,
        scanned_at: health.scanned_at,
    }
}

fn proxy_view(proxy: &ProxyConfig) -> ProxyView {
    ProxyView {
        remote_url: proxy.remote_url.clone(),
        auth: proxy.auth.as_ref().map(|auth| RedactedAuth {
            username: auth.username.clone(),
            password_set: true,
        }),
        content_max_age_secs: proxy.content_max_age_secs,
        metadata_max_age_secs: proxy.metadata_max_age_secs,
        negative_cache_ttl_secs: proxy.negative_cache_ttl_secs,
        max_concurrent_upstream: proxy.max_concurrent_upstream,
        registry_id: proxy.registry_id,
        ca_certificate_ids: proxy.ca_certificate_ids.clone(),
        namespace_allowlist: proxy.namespace_allowlist.clone(),
        bandwidth_limit_kbps: proxy.bandwidth_limit_kbps,
    }
}
