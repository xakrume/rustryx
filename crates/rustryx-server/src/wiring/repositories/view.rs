//! How a repository is shown to one caller: the `RepositoryView` of the contract and the rule
//! that decides whether a list holds the repository at all.
//!
//! The list of all repositories and the list of one project use the same [`RepositoryViews`],
//! so a repository reads the same in both and is hidden in both.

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

use crate::wiring::public_url;

/// Renders repositories and decides which of them a caller may browse.
#[derive(Clone)]
pub struct RepositoryViews {
    /// Names and kinds of the blob stores.
    pub blob_stores: Arc<dyn BlobStoreRepo>,
    /// Decisions behind `permissions` and the visibility.
    pub rbac: Arc<dyn RbacChecker>,
    /// Wall clock, for `stats.as_of`.
    pub clock: Arc<dyn Clock>,
    /// `server.base_url`. Without it, client URLs use the request host.
    pub base_url: Option<Url>,
    /// When no base URL is set, client URLs use this scheme with the request host.
    pub fallback_scheme: &'static str,
    /// Global anonymous switch. A repository is anonymously readable only when this is on too.
    pub anonymous_enabled: bool,
}

impl RepositoryViews {
    /// The public address the client URLs of a view start with.
    ///
    /// # Errors
    /// `400 invalid_host` when no base URL is configured and `Host` is not a bare authority.
    pub(in crate::wiring) fn public_origin(&self, headers: &HeaderMap) -> Result<String, ApiError> {
        public_url::origin(self.base_url.as_ref(), self.fallback_scheme, headers)
    }

    /// Whether a list may show the repository to the principal. Roles in its project count.
    pub(in crate::wiring) async fn may_browse(
        &self,
        principal: &Principal,
        repository: &Repository,
    ) -> Result<bool, ApiError> {
        if self.admin_of(principal).await? {
            return Ok(true);
        }
        self.allow(principal, repository, Action::Browse).await
    }

    /// The repository as this principal sees it. `with_stats` fills `stats` and `health` from
    /// the values given.
    pub(in crate::wiring) async fn view(
        &self,
        principal: &Principal,
        repository: &Repository,
        origin: &str,
        with_stats: bool,
        health: Option<&RepositoryHealth>,
        content: ContentStats,
    ) -> Result<RepositoryView, ApiError> {
        let store = self
            .blob_stores
            .get(repository.blob_store_id)
            .await?
            .ok_or_else(|| ApiError::internal("repository blob store is missing"))?;
        let admin = self.admin_of(principal).await?;
        let permissions = self.permissions_of(principal, repository, admin).await?;
        Ok(RepositoryView {
            id: repository.id,
            name: repository.name.clone(),
            format: repository.format,
            repo_type: repository.repo_type,
            blob_store_id: repository.blob_store_id,
            write_policy: repository.write_policy,
            allow_anonymous: repository.allow_anonymous,
            online: repository.online,
            quota_bytes: repository.quota_bytes,
            cleanup_policy_ids: repository.cleanup_policy_ids.clone(),
            routing_rule_id: repository.routing_rule_id,
            proxy: repository.proxy.as_ref().map(proxy_view),
            group: repository.group.clone(),
            format_config: repository.format_config.clone(),
            created_at: repository.created_at,
            updated_at: repository.updated_at,
            blob_store: StoreRef {
                id: store.id,
                name: store.name,
                kind: store.kind,
            },
            url: format!("{origin}/repository/{}/", repository.name),
            cleanup_policies: Vec::new(),
            routing_rule: None,
            stats: with_stats.then(|| Stats {
                component_count: content.components,
                asset_count: content.assets,
                size_bytes: content.size_bytes,
                as_of: self.clock.now(),
            }),
            health: with_stats.then(|| {
                health_view(
                    &health
                        .cloned()
                        .unwrap_or_else(|| RepositoryHealth::unscanned(repository.id)),
                )
            }),
            permissions,
            upstream: None,
            anonymous_effective: repository.allow_anonymous && self.anonymous_enabled,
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
            browse: self.allow(principal, repository, Action::Browse).await?,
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

/// A repository as the contract shows it.
#[derive(Serialize)]
pub(in crate::wiring) struct RepositoryView {
    id: RepositoryId,
    name: RepoName,
    format: RepoFormat,
    repo_type: RepoType,
    blob_store_id: BlobStoreId,
    write_policy: WritePolicy,
    allow_anonymous: bool,
    online: bool,
    quota_bytes: Option<u64>,
    cleanup_policy_ids: Vec<rustryx_core::ids::CleanupPolicyId>,
    routing_rule_id: Option<rustryx_core::ids::RoutingRuleId>,
    proxy: Option<ProxyView>,
    group: Option<GroupConfig>,
    format_config: serde_json::Value,
    #[serde(with = "rustryx_core::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "rustryx_core::rfc3339")]
    updated_at: OffsetDateTime,
    blob_store: StoreRef,
    url: String,
    cleanup_policies: Vec<Named>,
    routing_rule: Option<Named>,
    stats: Option<Stats>,
    /// Present when the caller asked for `include=stats`.
    health: Option<HealthView>,
    permissions: Permissions,
    upstream: Option<Quiet>,
    anonymous_effective: bool,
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

/// Placeholder so `upstream` serializes as `null` until proxy health exists.
#[derive(Serialize)]
struct Quiet;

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
