//! `POST /api/v1/upstream-checks`: one request to a candidate upstream, before an administrator
//! saves a proxy repository.
//!
//! The route holds the policy and the engine sends the request ([`Upstreams::probe`]): the URL
//! filter, the guarded resolver, the timeouts and the redirect rules of proxy traffic, without
//! its retries and its circuit breaker.
//!
//! **What is asked.** `GET` of the index of the format below `remote_url` ([`target_of`]). The
//! body of the answer is not read.
//!
//! **Credentials** come from the request body only. A check never reads the password of a
//! stored repository or registry, so the form of `UpstreamAuthInput` without a password ("keep
//! the stored one") is refused. The password is sent upstream and goes nowhere else: not into
//! the answer, not into the audit record, not into a log line.
//!
//! **The answer** is 200 whenever the check was made: a refused address, a timeout and an error
//! status are outcomes, not failures of the call. It carries a code and never the text of the
//! upstream. Not answered as a check: a body that is no `UpstreamCheckRequest` (400), a caller
//! over the limit (429) and a node that has every probe slot taken (503).
//!
//! **The record** `repository.upstream_check` names the origin (scheme, host, port) and the
//! outcome. The path and the query of the URL can hold a credential and stay out.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use http::{HeaderMap, Method, StatusCode};
use rustryx_api::{
    AdminGrant, ApiError, ApiJson, Authorized, ClientKey, DEFAULT_RETRY_AFTER, RateLimiter,
};
use rustryx_core::audit::AuditKind;
use rustryx_core::model::{RepoFormat, UpstreamAuth};
use rustryx_format_core::UpstreamError;
use rustryx_format_core::proxy::probe::{ProbeAnswer, UpstreamProbe};
use rustryx_format_oci::{UpstreamChallenge, upstream_challenge};
use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use url::Url;

use super::super::mutation_audit::{AuditedCaller, Change};
use super::RepoApi;
use super::fields::{Faults, MAX_URL_LEN, auth_of, invalid};
use super::upstreams::Upstreams;

/// Checks one administrator may start per minute, and at once. A check makes the node send a
/// request to an address the caller chose, so it is not free to repeat.
const PER_MINUTE: u32 = 12;
const BURST: u32 = 6;

/// The limiter of the checks of one node, by caller.
pub(super) fn limiter() -> Arc<RateLimiter> {
    Arc::new(RateLimiter::per_minute(PER_MINUTE, BURST))
}

/// `UpstreamCheckResult` of the contract.
#[derive(Serialize)]
pub(super) struct CheckResult {
    ok: bool,
    http_status: Option<u16>,
    latency_ms: Option<u64>,
    error_code: Option<&'static str>,
    rule: Option<&'static str>,
}

/// What a request asks to check.
struct Asked {
    format: RepoFormat,
    target: Target,
    auth: Option<UpstreamAuth>,
}

/// Where the index of an upstream is, and how its answer is read.
struct Target {
    url: Url,
    /// A tree of files has no index that must exist: 404 still says the upstream answers.
    tree: bool,
    /// A registry answers the version check with a challenge before any token is asked for.
    registry: bool,
}

pub(super) async fn check(
    State(api): State<RepoApi>,
    _proof: Authorized<AdminGrant>,
    caller: AuditedCaller,
    ApiJson(body): ApiJson<Value>,
) -> Result<Json<CheckResult>, ApiError> {
    let Some(upstreams) = api.upstreams.as_deref() else {
        return Err(ApiError::unavailable("dependency_unavailable"));
    };
    let asked = asked_of(upstreams, &body)?;
    // After the body: a request that asks for nothing sends nothing and costs nothing.
    let key = ClientKey::User(caller.principal().username.as_str().into());
    if let Err(wait) = api.probes.check(key).await {
        let message = "Too many upstream checks. Wait before the next one";
        let refusal = ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", message);
        return Err(refusal.with_retry_after(wait));
    }
    let probe = UpstreamProbe {
        method: Method::GET,
        url: asked.target.url.clone(),
        headers: HeaderMap::new(),
        credentials: asked.auth.clone(),
    };
    let started = Instant::now();
    let answered = upstreams.probe(&probe).await;
    let waited = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let result = match &answered {
        Ok(answer) => of_answer(&asked, answer, waited),
        Err(error) => match of_failure(error) {
            Some((code, rule)) => CheckResult {
                ok: false,
                http_status: None,
                // A refused address was never asked, so there is no time to report.
                latency_ms: rule.is_none().then_some(waited),
                error_code: Some(code),
                rule,
            },
            None => return Err(ApiError::overloaded(DEFAULT_RETRY_AFTER)),
        },
    };
    let change = record_of(&asked, &result);
    let recorded = caller.record(api.audit.as_ref(), api.clock.now(), change);
    recorded.await.map_err(|unwritten| {
        unwritten.answer("The upstream was checked, but the audit record could not be written")
    })?;
    Ok(Json(result))
}

/// Reads `UpstreamCheckRequest`. Field by field: the message of a deserializer repeats a value
/// of the wrong type, and that value can be the password.
fn asked_of(upstreams: &dyn Upstreams, body: &Value) -> Result<Asked, ApiError> {
    let mut faults = Faults::default();
    let Some(object) = body.as_object() else {
        faults.wrong_type("", "an object");
        faults.into_result()?;
        return Err(invalid("The request is not valid"));
    };
    for key in object.keys() {
        if !matches!(key.as_str(), "format" | "remote_url" | "auth") {
            faults.unknown(format!("/{key}"));
        }
    }
    let format = format_of(object, &mut faults);
    let remote = remote_of(object, &mut faults);
    let auth = match object.get("auth") {
        Some(given) => auth_of("/auth", given, None, &mut faults),
        None => None,
    };
    let target = match (format, &remote) {
        (Some(format), Some(remote)) => {
            let target = target_of(format, remote).filter(|_| upstreams.serves(format));
            if target.is_none() {
                let message = "This node has no proxy for the format";
                faults.add("/format", "not_proxied", message);
            }
            target
        }
        _ => None,
    };
    faults.into_result()?;
    // Reading stops only where a fault was added, so both are there.
    let (Some(format), Some(target)) = (format, target) else {
        return Err(invalid("The request is not valid"));
    };
    Ok(Asked {
        format,
        target,
        auth,
    })
}

fn format_of(object: &Map<String, Value>, faults: &mut Faults) -> Option<RepoFormat> {
    let Some(value) = object.get("format") else {
        faults.add("/format", "required", "Expected a repository format");
        return None;
    };
    faults.parse("/format", value, "a repository format")
}

fn remote_of(object: &Map<String, Value>, faults: &mut Faults) -> Option<Url> {
    let Some(value) = object.get("remote_url") else {
        faults.add("/remote_url", "required", "Expected a URL");
        return None;
    };
    let Some(text) = value.as_str() else {
        faults.wrong_type("/remote_url", "a URL");
        return None;
    };
    if text.len() > MAX_URL_LEN {
        faults.add("/remote_url", "too_long", "At most 2048 characters");
        return None;
    }
    let parsed = Url::parse(text).ok();
    if parsed.is_none() {
        faults.add("/remote_url", "invalid_url", "Expected an absolute URL");
    }
    parsed
}

/// The index of an upstream of `format` at `remote`. `None` for a format nothing is known
/// about. The query and the fragment of `remote` are dropped, as proxy traffic drops them.
fn target_of(format: RepoFormat, remote: &Url) -> Option<Target> {
    let (below, tree, registry): (&[&str], bool, bool) = match format {
        RepoFormat::Maven2
        | RepoFormat::Raw
        | RepoFormat::Rpm
        | RepoFormat::Apt
        | RepoFormat::Apk => (&[""], true, false),
        RepoFormat::Npm | RepoFormat::Pub => (&[""], false, false),
        // `remote_url` may already name the simple index, as the proxy accepts it.
        RepoFormat::Pypi if ends_in(remote, "simple") => (&[""], false, false),
        RepoFormat::Pypi => (&["simple", ""], false, false),
        RepoFormat::Docker | RepoFormat::Oci => (&["v2", ""], false, true),
        RepoFormat::Helm => (&["index.yaml"], false, false),
        _ => return None,
    };
    let mut url = remote.clone();
    url.set_query(None);
    url.set_fragment(None);
    // A URL that cannot be a base has no path to extend. The filter refuses its scheme.
    if let Ok(mut segments) = url.path_segments_mut() {
        segments.pop_if_empty().extend(below);
    }
    Some(Target {
        url,
        tree,
        registry,
    })
}

fn ends_in(remote: &Url, name: &str) -> bool {
    let mut segments = remote.path_segments().into_iter().flatten();
    segments.rfind(|segment| !segment.is_empty()) == Some(name)
}

/// How the status of the upstream reads.
fn of_answer(asked: &Asked, answer: &ProbeAnswer, waited: u64) -> CheckResult {
    let status = answer.status.as_u16();
    let error_code = match status {
        200..=299 => None,
        404 if asked.target.tree => None,
        401 if asked.target.registry && asks_as_a_registry(asked, answer) => None,
        401 | 403 => Some("invalid_credentials"),
        _ => Some("upstream_error"),
    };
    CheckResult {
        ok: error_code.is_none(),
        http_status: Some(status),
        latency_ms: Some(waited),
        error_code,
        rule: None,
    }
}

/// A 401 with a challenge is how a registry that works answers before credentials are used:
/// a bearer challenge starts the token flow, where the credentials go, and a Basic one says
/// that credentials are wanted. Only Basic credentials that were sent and refused are wrong.
fn asks_as_a_registry(asked: &Asked, answer: &ProbeAnswer) -> bool {
    match upstream_challenge(&answer.headers) {
        Some(UpstreamChallenge::Bearer) => true,
        Some(UpstreamChallenge::Basic) => asked.auth.is_none(),
        None => false,
    }
}

/// The code of a check that got no answer, and the rule when the URL filter refused an address:
/// the first URL, a redirect, or what a host name resolved to. `None` when the node had no free
/// probe slot, which says nothing about the upstream.
pub(super) fn of_failure(error: &UpstreamError) -> Option<(&'static str, Option<&'static str>)> {
    match error {
        UpstreamError::Overloaded => None,
        UpstreamError::Blocked(rejection) => {
            Some(("upstream_url_rejected", Some(rejection.label())))
        }
        UpstreamError::Timeout(_) => Some(("upstream_timeout", None)),
        _ => Some(("upstream_error", None)),
    }
}

fn record_of(asked: &Asked, result: &CheckResult) -> Change {
    let origin = origin_of(&asked.target.url);
    let detail = json!({
        "format": asked.format,
        "origin": origin,
        "authenticated": asked.auth.is_some(),
        "ok": result.ok,
        "http_status": result.http_status,
        "error_code": result.error_code,
        "rule": result.rule,
    });
    Change::new(AuditKind::ConfigChange, "repository.upstream_check", origin).with_detail(detail)
}

/// Scheme, host and port, and nothing a credential could hide in.
fn origin_of(url: &Url) -> String {
    if url.has_host() {
        url.origin().ascii_serialization()
    } else {
        format!("{}:", url.scheme())
    }
}
