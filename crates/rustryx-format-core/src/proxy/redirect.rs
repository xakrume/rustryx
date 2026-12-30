//! One request with its redirects followed: the rules every outbound request obeys, whether it
//! is proxy traffic ([`super::executor`]) or a probe of a candidate upstream ([`super::probe`]).
//!
//! * every hop is checked against the URL policy before it is requested (scheme, host
//!   allowlist, literal addresses); the name of a new host is resolved behind the guard of the
//!   client;
//! * credentials, the stored Basic ones and whatever the caller put into `Authorization`,
//!   `Cookie` or `Proxy-Authorization`, are sent to the origin of the first URL only;
//! * at most `max_redirects` hops are followed, and a redirect without a usable target is a
//!   broken upstream, not content.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use rustryx_core::model::UpstreamAuth;
use tokio::time::Instant;
use url::Url;

use super::ssrf::UpstreamUrlPolicy;
use super::upstream::{
    TimeoutPhase, UpstreamClient, UpstreamError, UpstreamRequest, UpstreamResponse,
};

/// What is sent, before credentials are added.
pub(super) struct Outbound<'a> {
    pub(super) method: &'a Method,
    pub(super) url: &'a Url,
    /// Request headers without the stored credentials.
    pub(super) headers: &'a HeaderMap,
    /// Basic credentials, sent only to the origin of `url`.
    pub(super) credentials: Option<&'a UpstreamAuth>,
}

/// How long the head of each hop may take.
#[derive(Clone, Copy)]
pub(super) struct HopBudget {
    /// The instant the whole exchange must be over by, when it has a total budget.
    pub(super) deadline: Option<Instant>,
    /// The wait for one response head when there is no deadline.
    pub(super) idle: Duration,
}

/// Sends `outbound` and follows its redirects. The answer is the first one that is no redirect.
///
/// Cancel safe: dropping the future aborts the request in flight.
///
/// # Errors
/// `Blocked` for a hop the policy refuses (it is not requested), `TooManyRedirects`, `Protocol`
/// for a redirect without a target, `Timeout(Headers)` when a head does not arrive in time, and
/// whatever the client reports.
pub(super) async fn send_following_redirects(
    client: &dyn UpstreamClient,
    policy: &UpstreamUrlPolicy,
    outbound: &Outbound<'_>,
    budget: HopBudget,
) -> Result<UpstreamResponse, UpstreamError> {
    let origin = origin_of(outbound.url);
    let mut url = outbound.url.clone();
    for hop in 0..=policy.max_redirects {
        let wait = match budget.deadline {
            Some(at) => at.saturating_duration_since(Instant::now()),
            None => budget.idle,
        };
        let request = UpstreamRequest {
            method: outbound.method.clone(),
            url: url.clone(),
            headers: headers_for(outbound, origin_of(&url) == origin),
        };
        let response = tokio::time::timeout(wait, client.send(request))
            .await
            .map_err(|_| UpstreamError::Timeout(TimeoutPhase::Headers))??;
        if !is_redirect(response.status) {
            return Ok(response);
        }
        let location = target_of(&response, &url)?;
        if hop == policy.max_redirects {
            return Err(UpstreamError::TooManyRedirects);
        }
        // Re-validate the new hop: scheme, host allowlist, literal addresses.
        // Name resolution of the new host is guarded inside the client.
        policy
            .check_url(&location)
            .map_err(UpstreamError::Blocked)?;
        url = location;
    }
    Err(UpstreamError::TooManyRedirects)
}

/// The headers of one hop. Credentials go to the origin the call was made for and nowhere else.
fn headers_for(outbound: &Outbound<'_>, same_origin: bool) -> HeaderMap {
    let mut headers = outbound.headers.clone();
    if same_origin {
        if let Some(credentials) = outbound.credentials
            && let Some(value) = basic_header(credentials)
        {
            headers.insert(header::AUTHORIZATION, value);
        }
    } else {
        // A redirect to another origin must not carry credentials, whether they
        // came from the repository settings or were set by the format (a bearer
        // token for the upstream's own registry, for example).
        headers.remove(header::AUTHORIZATION);
        headers.remove(header::COOKIE);
        headers.remove(header::PROXY_AUTHORIZATION);
    }
    headers
}

/// Where a redirect points, resolved against the address that answered with it.
fn target_of(response: &UpstreamResponse, from: &Url) -> Result<Url, UpstreamError> {
    response
        .headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|text| from.join(text).ok())
        // A redirect without a usable target is a broken upstream, not content.
        .ok_or_else(|| UpstreamError::Protocol("redirect without a valid location".into()))
}

fn origin_of(url: &Url) -> (String, String, u16) {
    (
        url.scheme().to_owned(),
        url.host_str().unwrap_or_default().to_ascii_lowercase(),
        url.port_or_known_default().unwrap_or(0),
    )
}

fn basic_header(credentials: &UpstreamAuth) -> Option<HeaderValue> {
    let raw = format!("{}:{}", credentials.username, credentials.password.expose());
    let mut value = HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(raw))).ok()?;
    value.set_sensitive(true);
    Some(value)
}

fn is_redirect(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}
