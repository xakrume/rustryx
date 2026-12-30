//! `POST /api/v1/repositories/{name}/actions/set-blocked` and `.../actions/invalidate-cache`.
//!
//! Both change one setting of a proxy that PATCH cannot reach: the manual block of its upstream
//! and the time its cache was last reset (`ProxyConfig::blocked`, `cache_invalidated_at`). What
//! the two settings do to the traffic is the business of the format engine
//! (`docs/format-core.md`, "Manual block and cache reset").
//!
//! **No `If-Match`.** An action says what the caller wants whatever else changed meanwhile, so it
//! is not refused for a tag that went stale. It still must not undo the change of somebody else:
//! the row is written over the version that was read, and when that version is gone the row is
//! read again and the action applied to it, a few times at most ([`ATTEMPTS`]).
//!
//! **Nothing to do.** Blocking what is blocked, or a reset in the microsecond of the last one,
//! stores nothing: no new version, no audit record, and the answer of a request that did.

use axum::Json;
use axum::extract::{FromRequest, Request, State};
use axum::http::header::ETAG;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode};
use rustryx_api::{ApiError, ApiJson, ApiPath};
use rustryx_core::model::{ProxyConfig, RepoType, Repository};
use rustryx_core::repository_edit::RepositoryEditError;
use rustryx_format_core::proxy::freshness::whole_microseconds;
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;

use super::super::if_match;
use super::super::mutation_audit::AuditedCaller;
use super::fields::Faults;
use super::numbers::Counted;
use super::{NamePath, RepoApi, Sight, changes, load_for_change, refusal, tagged};

/// How often an action is applied anew to a row that changed since it was read.
const ATTEMPTS: usize = 5;

/// The repository as it is stored now, and whether this request changed it.
struct Applied {
    stored: Repository,
    changed: bool,
}

pub(super) async fn set_blocked(
    State(api): State<RepoApi>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<NamePath>,
    request: Request,
) -> Result<Response, ApiError> {
    let origin = api.views.public_origin(request.headers())?;
    // The rights come first, as in PATCH: the body of a stranger is not even read.
    let current = load_for_change(&api, caller.principal(), &path.name).await?;
    let ApiJson(body) = ApiJson::<Value>::from_request(request, &()).await?;
    let blocked = switch_of(&body)?;
    let applied = apply(&api, current, |proxy| {
        (proxy.blocked != blocked).then(|| with_block(proxy, blocked))
    })
    .await?;
    let stored = applied.stored;
    if applied.changed {
        let change = changes::blocked(&stored, blocked);
        caller
            .record(api.audit.as_ref(), api.clock.now(), change)
            .await?;
    }
    let row = (stored, Sight::Whole);
    let counted = Counted::of(&api, std::slice::from_ref(&row)).await?;
    let (stored, sight) = row;
    let numbers = Some(counted.numbers(stored.id));
    let view = api
        .views
        .view(caller.principal(), &stored, sight, &origin, numbers)
        .await?;
    Ok(tagged(StatusCode::OK, view, stored.version))
}

/// `CacheInvalidation` of the contract.
#[derive(Serialize)]
struct CacheInvalidation {
    #[serde(with = "rustryx_core::rfc3339")]
    invalidated_at: OffsetDateTime,
}

pub(super) async fn invalidate_cache(
    State(api): State<RepoApi>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<NamePath>,
) -> Result<Response, ApiError> {
    let current = load_for_change(&api, caller.principal(), &path.name).await?;
    // The store keeps microseconds, and the engine compares the mark with times of that
    // precision: a finer mark would read back as another one.
    let now = whole_microseconds(api.clock.now());
    let applied = apply(&api, current, |proxy| {
        // A clock that went back must not move the mark back: copies written since the last
        // reset would count as stale once more, or a reset would be undone.
        let moved = proxy.cache_invalidated_at.is_none_or(|last| last < now);
        moved.then(|| with_mark(proxy, now))
    })
    .await?;
    let stored = applied.stored;
    let invalidated_at = stored
        .proxy
        .as_ref()
        .and_then(|proxy| proxy.cache_invalidated_at)
        .unwrap_or(now);
    let answer = CacheInvalidation { invalidated_at };
    if applied.changed {
        let change = changes::cache_invalidated(&stored, serde_json::to_value(&answer).ok());
        caller
            .record(api.audit.as_ref(), api.clock.now(), change)
            .await?;
    }
    let mut response = (StatusCode::OK, Json(answer)).into_response();
    // The tag of the repository moved with the mark. A client that goes on to PATCH needs it.
    if let Ok(tag) = HeaderValue::from_str(&if_match::version_tag(stored.version)) {
        response.headers_mut().insert(ETAG, tag);
    }
    Ok(response)
}

/// Stores what `edit` makes of the proxy settings. `edit` answers `None` when they are already
/// as the caller wants them.
///
/// # Errors
/// 409 `conflict` for a repository that is no proxy, and when every attempt met a row that
/// another request had just changed. 404 when the repository was deleted meanwhile.
async fn apply(
    api: &RepoApi,
    mut current: Repository,
    edit: impl Fn(&ProxyConfig) -> Option<ProxyConfig>,
) -> Result<Applied, ApiError> {
    for _ in 0..ATTEMPTS {
        let Some(proxy) = proxy_of(&current) else {
            return Err(refusal::conflict(
                "Only a proxy repository has an upstream and a cache of it",
            ));
        };
        let Some(next) = edit(proxy) else {
            return Ok(Applied {
                stored: current,
                changed: false,
            });
        };
        let next = with_proxy(&current, next, api.clock.now());
        match api
            .repositories
            .update_checked(&next, current.version)
            .await
        {
            Ok(stored) => {
                return Ok(Applied {
                    stored,
                    changed: true,
                });
            }
            // Somebody saved a change since the row was read. By id: a repository that was
            // deleted and made again under the same name is another one.
            Err(RepositoryEditError::Stale) => {
                let found = api.repositories.get(current.id).await?;
                current = found.ok_or_else(ApiError::route_not_found)?;
            }
            Err(other) => return Err(refusal::of_edit(other)),
        }
    }
    Err(refusal::conflict(
        "The repository was changed by other requests at the same time. Repeat the request",
    ))
}

/// The settings with the manual block set or lifted. The model types are open for new fields,
/// so a copy is changed: there is no literal of them outside their crate.
fn with_block(proxy: &ProxyConfig, blocked: bool) -> ProxyConfig {
    let mut next = proxy.clone();
    next.blocked = blocked;
    next
}

fn with_mark(proxy: &ProxyConfig, at: OffsetDateTime) -> ProxyConfig {
    let mut next = proxy.clone();
    next.cache_invalidated_at = Some(at);
    next
}

fn with_proxy(repository: &Repository, proxy: ProxyConfig, at: OffsetDateTime) -> Repository {
    let mut next = repository.clone();
    next.proxy = Some(proxy);
    next.updated_at = at;
    next
}

fn proxy_of(repository: &Repository) -> Option<&ProxyConfig> {
    let proxy = repository.proxy.as_ref()?;
    (repository.repo_type == RepoType::Proxy).then_some(proxy)
}

/// `SetBlockedRequest` of the contract: `blocked`, a boolean, and nothing else.
fn switch_of(body: &Value) -> Result<bool, ApiError> {
    let mut faults = Faults::default();
    let Some(object) = body.as_object() else {
        faults.wrong_type("", "an object");
        return faults.into_result().map(|()| false);
    };
    for key in object.keys().filter(|key| *key != "blocked") {
        faults.unknown(format!("/{key}"));
    }
    let blocked = match object.get("blocked") {
        None => {
            faults.add("/blocked", "required", "Expected true or false");
            None
        }
        Some(value) => {
            let switch = value.as_bool();
            if switch.is_none() {
                faults.wrong_type("/blocked", "true or false");
            }
            switch
        }
    };
    faults.into_result()?;
    Ok(blocked.unwrap_or_default())
}
