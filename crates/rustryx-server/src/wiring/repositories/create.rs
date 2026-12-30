//! `POST /api/v1/repositories`.

use axum::extract::State;
use axum::http::header::LOCATION;
use axum::response::Response;
use http::{HeaderMap, HeaderValue, StatusCode};
use rustryx_api::{AdminGrant, ApiError, ApiJson, Authorized};
use rustryx_core::ids::{BlobStoreId, CleanupPolicyId, RepositoryId, RoutingRuleId};
use rustryx_core::model::{
    GroupConfig, ProxyConfig, RepoFormat, RepoType, Repository, WritePolicy,
};
use rustryx_core::names::RepoName;
use serde::Deserialize;
use serde_json::Value;

use super::super::mutation_audit::{AuditedCaller, Change};
use super::fields::{Faults, ProxyNumber, auth_of, check_quota, check_upstream, invalid};
use super::{RepoApi, refusal, tagged};

// Neither body is `Debug`: `auth` can hold a password.
#[derive(Deserialize)]
pub(super) struct CreateBody {
    name: RepoName,
    format: RepoFormat,
    repo_type: RepoType,
    blob_store_id: BlobStoreId,
    #[serde(default)]
    write_policy: Option<WritePolicy>,
    #[serde(default)]
    allow_anonymous: bool,
    #[serde(default = "yes")]
    online: bool,
    #[serde(default)]
    quota_bytes: Option<u64>,
    #[serde(default)]
    cleanup_policy_ids: Vec<CleanupPolicyId>,
    #[serde(default)]
    routing_rule_id: Option<RoutingRuleId>,
    #[serde(default)]
    format_config: Value,
    #[serde(default)]
    proxy: Option<ProxyBody>,
    #[serde(default)]
    group: Option<GroupBody>,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
struct ProxyBody {
    remote_url: String,
    #[serde(default)]
    auth: Value,
    #[serde(default)]
    content_max_age_secs: Option<u64>,
    #[serde(default)]
    metadata_max_age_secs: Option<u64>,
    #[serde(default)]
    negative_cache_ttl_secs: Option<u64>,
    #[serde(default)]
    max_concurrent_upstream: Option<u64>,
}

#[derive(Deserialize)]
struct GroupBody {
    members: Vec<RepoName>,
}

pub(super) async fn create(
    State(api): State<RepoApi>,
    _proof: Authorized<AdminGrant>,
    caller: AuditedCaller,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateBody>,
) -> Result<Response, ApiError> {
    // The address is checked before anything is written: an invalid `Host` creates nothing.
    let origin = api.views.public_origin(&headers)?;
    let repository = build(&api, body).await?;
    let stored = api
        .repositories
        .create_checked(&repository)
        .await
        .map_err(refusal::of_edit)?;
    let change = Change::repository_created(&stored);
    caller
        .record(api.audit.as_ref(), api.clock.now(), change)
        .await?;
    // Only an administrator gets here.
    let view = api
        .views
        .view(
            caller.principal(),
            &stored,
            super::Sight::Whole,
            &origin,
            None,
        )
        .await?;
    let mut response = tagged(StatusCode::CREATED, view, stored.version);
    let location = format!("/api/v1/repositories/{}", stored.name);
    if let Ok(value) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(LOCATION, value);
    }
    Ok(response)
}

async fn build(api: &RepoApi, body: CreateBody) -> Result<Repository, ApiError> {
    if !body.format_config.is_object() && !body.format_config.is_null() {
        return Err(invalid("format_config must be an object"));
    }
    if api.blob_stores.get(body.blob_store_id).await?.is_none() {
        return Err(invalid("Unknown blob store"));
    }
    let mut repository = Repository::new(
        RepositoryId::generate(),
        body.name,
        body.format,
        body.repo_type,
        body.blob_store_id,
        api.clock.now(),
    );
    repository.allow_anonymous = body.allow_anonymous;
    repository.online = body.online;
    repository.quota_bytes = body.quota_bytes;
    if body.format_config.is_object() {
        repository.format_config = body.format_config;
    }
    let mut faults = Faults::default();
    check_quota(repository.quota_bytes, &mut faults);
    api.references
        .check_policies(body.format, &body.cleanup_policy_ids, &[], &mut faults)
        .await?;
    if let Some(rule) = body.routing_rule_id {
        api.references
            .check_rule(body.repo_type, rule, &mut faults)
            .await?;
    }
    repository.cleanup_policy_ids = body.cleanup_policy_ids;
    repository.routing_rule_id = body.routing_rule_id;
    repository.write_policy = match body.repo_type {
        RepoType::Hosted => body.write_policy.unwrap_or(WritePolicy::AllowOnce),
        RepoType::Proxy | RepoType::Group => WritePolicy::Deny,
    };
    (repository.proxy, repository.group) =
        settings_of(api, body.repo_type, body.proxy, body.group, &mut faults)?;
    faults.into_result()?;
    Ok(repository)
}

/// The settings that belong to the type, and none of another type.
fn settings_of(
    api: &RepoApi,
    repo_type: RepoType,
    proxy: Option<ProxyBody>,
    group: Option<GroupBody>,
    faults: &mut Faults,
) -> Result<(Option<ProxyConfig>, Option<GroupConfig>), ApiError> {
    let problem = match (repo_type, proxy, group) {
        (RepoType::Hosted, None, None) => return Ok((None, None)),
        (RepoType::Proxy, Some(proxy), None) => {
            check_upstream(&api.upstream, &proxy.remote_url)?;
            return Ok((Some(proxy_of(proxy, faults)), None));
        }
        // The store judges the members, in the transaction that writes them.
        (RepoType::Group, None, Some(GroupBody { members })) if !members.is_empty() => {
            return Ok((None, Some(GroupConfig { members })));
        }
        (RepoType::Hosted, _, _) => "A hosted repository has no proxy or group settings",
        (RepoType::Proxy, _, Some(_)) => "A proxy repository has no group settings",
        (RepoType::Proxy, None, None) => "A proxy repository needs an upstream URL",
        (RepoType::Group, Some(_), _) => "A group repository has no proxy settings",
        (RepoType::Group, None, _) => "A group repository needs members",
    };
    Err(invalid(problem))
}

fn proxy_of(body: ProxyBody, faults: &mut Faults) -> ProxyConfig {
    let mut proxy = ProxyConfig::new(body.remote_url);
    proxy.auth = auth_of("/proxy/auth", &body.auth, None, faults);
    let mut number = |kind: ProxyNumber, given: Option<u64>, default: u64| match given {
        None => default,
        given => kind.checked(given, faults).unwrap_or(default),
    };
    proxy.content_max_age_secs = number(
        ProxyNumber::ContentMaxAge,
        body.content_max_age_secs,
        proxy.content_max_age_secs,
    );
    proxy.metadata_max_age_secs = number(
        ProxyNumber::MetadataMaxAge,
        body.metadata_max_age_secs,
        proxy.metadata_max_age_secs,
    );
    proxy.negative_cache_ttl_secs = number(
        ProxyNumber::NegativeTtl,
        body.negative_cache_ttl_secs,
        proxy.negative_cache_ttl_secs,
    );
    let concurrency = number(
        ProxyNumber::Concurrency,
        body.max_concurrent_upstream,
        proxy.max_concurrent_upstream.into(),
    );
    proxy.max_concurrent_upstream =
        u32::try_from(concurrency).unwrap_or(proxy.max_concurrent_upstream);
    proxy
}
