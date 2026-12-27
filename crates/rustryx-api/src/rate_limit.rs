//! Per-client rate limiting: a token bucket per user, or per address for
//! anonymous callers.
//!
//! The key is the authenticated username when there is one, otherwise the client
//! address resolved by `client_ip` (which only believes `X-Forwarded-For` from
//! trusted proxies). A client therefore cannot get a fresh bucket by sending a
//! different forwarded address, and one noisy user does not slow the others.
//!
//! Memory is bounded: buckets live in a size-capped cache and idle ones are
//! evicted. Evicting a bucket that has been idle long enough to be full loses
//! nothing, since a missing bucket starts full anyway.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::header::AUTHORIZATION;
use http::request::Parts;
use moka::future::Cache;
use rustryx_core::error::AuthError;
use rustryx_core::identity::Principal;
use rustryx_observability::MetricsHandle;
use tokio::time::Instant;

use crate::auth::RejectedBearer;
use crate::client_ip::ClientIp;
use crate::error::{ApiError, refuses_credential};
use crate::state::AppState;

/// Most distinct clients tracked at once.
const MAX_TRACKED_CLIENTS: u64 = 100_000;
/// Extra idle time before a full bucket is dropped from the cache.
const IDLE_MARGIN: Duration = Duration::from_secs(60);

/// What a bucket is keyed by.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ClientKey {
    /// An authenticated user.
    User(Arc<str>),
    /// An anonymous caller at this address.
    Address(IpAddr),
    /// No peer address is known (in-process use).
    Unknown,
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    updated: Instant,
}

/// Token-bucket limiter with a bounded, self-cleaning key space.
#[derive(Debug)]
pub struct RateLimiter {
    buckets: Cache<ClientKey, Arc<Mutex<Bucket>>>,
    rate: f64,
    burst: f64,
}

impl RateLimiter {
    /// `requests_per_second` sustained, `burst` at once (both at least 1).
    #[must_use]
    pub fn new(requests_per_second: u32, burst: u32) -> Self {
        Self::from_rate(f64::from(requests_per_second.max(1)), burst)
    }

    /// `per_minute` sustained, `burst` at once (both at least 1). For counters that must
    /// refill slowly, such as failed credential checks.
    #[must_use]
    pub fn per_minute(per_minute: u32, burst: u32) -> Self {
        Self::from_rate(f64::from(per_minute.max(1)) / 60.0, burst)
    }

    fn from_rate(rate: f64, burst: u32) -> Self {
        let burst = f64::from(burst.max(1));
        let refill = Duration::from_secs_f64(burst / rate);
        Self {
            buckets: Cache::builder()
                .max_capacity(MAX_TRACKED_CLIENTS)
                .time_to_idle(refill + IDLE_MARGIN)
                .build(),
            rate,
            burst,
        }
    }

    /// How long until `key` has a token again, without taking one. `None` when it has
    /// one now (or was never seen).
    pub async fn wait_time(&self, key: &ClientKey) -> Option<Duration> {
        let bucket = self.buckets.get(key).await?;
        // The guard lives only inside this block and never across an await.
        let mut bucket = bucket.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(bucket.updated).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate).min(self.burst);
        bucket.updated = now;
        (bucket.tokens < 1.0).then(|| Duration::from_secs_f64((1.0 - bucket.tokens) / self.rate))
    }

    /// Takes one token for `key` whether or not one is available, so that an event that
    /// already happened (a failed credential check) is always counted.
    pub async fn charge(&self, key: ClientKey) {
        let burst = self.burst;
        let bucket = self
            .buckets
            .get_with(key, async move {
                Arc::new(Mutex::new(Bucket {
                    tokens: burst,
                    updated: Instant::now(),
                }))
            })
            .await;
        // The guard lives only inside this block and never across an await.
        let mut bucket = bucket.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(bucket.updated).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate).min(self.burst);
        bucket.updated = now;
        // May go negative (down to -burst) on purpose: requests that passed `wait_time`
        // concurrently before any of them failed are all charged, and the debt lengthens
        // the lockout in proportion instead of being forgiven.
        bucket.tokens = (bucket.tokens - 1.0).max(-self.burst);
    }

    /// Takes one token for `key`.
    ///
    /// # Errors
    /// The time to wait until a token is available.
    pub async fn check(&self, key: ClientKey) -> Result<(), Duration> {
        let burst = self.burst;
        let bucket = self
            .buckets
            .get_with(key, async move {
                Arc::new(Mutex::new(Bucket {
                    tokens: burst,
                    updated: Instant::now(),
                }))
            })
            .await;
        // The guard lives only inside this block and never across an await.
        let mut bucket = bucket.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(bucket.updated).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate).min(self.burst);
        bucket.updated = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - bucket.tokens) / self.rate))
        }
    }
}

/// State of the middleware.
#[derive(Clone)]
pub(crate) struct LimitState {
    pub limiter: Arc<RateLimiter>,
    pub metrics: Option<MetricsHandle>,
}

fn key_of(request: &Request) -> ClientKey {
    match request.extensions().get::<Principal>() {
        Some(principal) if !principal.is_anonymous() => {
            ClientKey::User(Arc::from(principal.username.as_str()))
        }
        _ => request
            .extensions()
            .get::<ClientIp>()
            .and_then(|c| c.0)
            .map_or(ClientKey::Unknown, address_key),
    }
}

/// Runs inside authentication, so the principal is known.
pub(crate) async fn rate_limit(
    State(state): State<LimitState>,
    request: Request,
    next: Next,
) -> Response {
    match state.limiter.check(key_of(&request)).await {
        Ok(()) => next.run(request).await,
        Err(wait) => {
            if let Some(metrics) = &state.metrics {
                metrics.record_shed("rate_limit");
            }
            ApiError::new(
                http::StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "Too many requests, slow down",
            )
            .with_retry_after(wait)
            .into_response()
        }
    }
}

/// State of the failed-credential guard.
#[derive(Clone)]
pub(crate) struct FailureGuardState {
    pub limiter: Arc<RateLimiter>,
    pub metrics: Option<MetricsHandle>,
    /// Credentials that recently verified from an address (fingerprint only, never the
    /// secret), so that a shared address whose budget an attacker burned does not lock
    /// out the people who are really logged in behind it.
    known_good: Cache<(ClientKey, u64), ()>,
    fingerprint: RandomState,
}

impl FailureGuardState {
    pub(crate) fn new(limiter: Arc<RateLimiter>, metrics: Option<MetricsHandle>) -> Self {
        Self {
            limiter,
            metrics,
            known_good: Cache::builder()
                .max_capacity(MAX_TRACKED_CLIENTS)
                .time_to_idle(KNOWN_GOOD_TTL)
                .build(),
            // Random per process: a fingerprint cannot be precomputed by a client.
            fingerprint: RandomState::new(),
        }
    }
}

/// Failed credential checks one address may make before it is refused (burst).
pub(crate) const AUTH_FAILURE_BURST: u32 = 10;
/// Failed credential checks per minute an address regains afterwards.
pub(crate) const AUTH_FAILURE_PER_MINUTE: u32 = 10;
/// How long a verified credential stays trusted from an address after its last use.
const KNOWN_GOOD_TTL: Duration = Duration::from_mins(10);

/// Bucket key of a client address. IPv6 clients are keyed on their /64: every host
/// normally owns a whole /64, so keying on the full address would let one machine
/// rotate through billions of addresses and never meet a limit. IPv4-mapped IPv6
/// addresses count as the IPv4 address they carry.
pub(crate) fn address_key(ip: IpAddr) -> ClientKey {
    match ip {
        IpAddr::V4(_) => ClientKey::Address(ip),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                ClientKey::Address(IpAddr::V4(v4))
            } else {
                let prefix = u128::from(v6) & !u128::from(u64::MAX);
                ClientKey::Address(IpAddr::V6(prefix.into()))
            }
        }
    }
}

/// The 429 of an address that has no failed credential check left, counted as shed.
fn too_many_failures(metrics: Option<&MetricsHandle>, wait: Duration) -> ApiError {
    if let Some(metrics) = metrics {
        metrics.record_shed("auth_failure_limit");
    }
    ApiError::new(
        http::StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "Too many failed authentication attempts, slow down",
    )
    .with_retry_after(wait)
}

/// Wraps `authenticate` from the outside, keyed on the client address.
///
/// The per-user limiter inside authentication only sees callers that already proved who
/// they are, so a client guessing tokens or passwords was never counted. This guard
/// charges the address for every request that carried credentials and was answered 401,
/// and refuses further credentialed requests from it with 429 until the bucket refills,
/// except credentials that verified from this address within the last ten minutes.
///
/// The guard reads the `Authorization` header and nothing else. A request without the
/// header is never charged or refused here: clients such as docker, maven and npm first
/// send an anonymous request to learn the challenge. A password that arrives in a request
/// body is therefore counted by the handler that verifies it, in the same bucket
/// ([`BodyPasswordBudget`]), and such a request can be refused with the same 429 with or
/// without the header.
///
/// A response that carries [`RejectedBearer`] never makes its header a known good
/// credential, whatever its status: the middleware let the request pass although the chain
/// refused that bearer, and what answered was the password in the body. The refused bearer
/// was a failed credential check all the same, so such a request is charged for every 4xx
/// answer, not for 401 alone: a login path of a repository that does not exist (404) or a
/// login document that is refused (400) must not be a free way to present tokens. Only a
/// request that then signed in (2xx) or met a failure of the server (5xx) costs nothing.
///
/// Without a known peer address (in-process use) there is nothing to key on and the
/// guard stays out of the way; the server always sets one.
pub(crate) async fn auth_failure_guard(
    State(state): State<FailureGuardState>,
    request: Request,
    next: Next,
) -> Response {
    let Some(credential) = request.headers().get(AUTHORIZATION) else {
        return next.run(request).await;
    };
    let Some(ip) = request.extensions().get::<ClientIp>().and_then(|c| c.0) else {
        return next.run(request).await;
    };
    let key = address_key(ip);
    let fingerprint = state.fingerprint.hash_one(credential.as_bytes());
    let known = state.known_good.contains_key(&(key.clone(), fingerprint));
    if !known && let Some(wait) = state.limiter.wait_time(&key).await {
        return too_many_failures(state.metrics.as_ref(), wait).into_response();
    }
    let response = next.run(request).await;
    let status = response.status();
    let passed = status.is_success()
        || status.is_redirection()
        || status == http::StatusCode::FORBIDDEN
        || status == http::StatusCode::NOT_FOUND;
    // The middleware refused this bearer and let the request pass for the password in its body.
    let rejected = response.extensions().get::<RejectedBearer>().is_some();
    if status == http::StatusCode::UNAUTHORIZED || (rejected && status.is_client_error()) {
        state.limiter.charge(key).await;
    } else if passed && !rejected {
        // Authentication passed (the answer is about what the caller may do).
        state.known_good.insert((key, fingerprint), ()).await;
    }
    response
}

/// The failure budget of a client address, for a password that arrives in a request body.
///
/// `POST /api/v1/auth/login` and the routes that call
/// [`verify_body_password`](crate::verify_body_password) take the password from the body, where
/// [`auth_failure_guard`] does not look. Without this type one address could try one password
/// on any number of accounts and never be refused: the login guard of the chain counts per
/// account, and one or two tries per account do not lock anything.
///
/// The bucket is the one of the guard: ten failed checks at once per address, ten more per
/// minute, shared by header credentials and body passwords. Unlike the guard, there is no
/// memory of good credentials here, because a body has nothing the middleware could
/// fingerprint. So an address that has spent its budget waits for the refill before any
/// password from it is looked at, a correct one included. Sessions that are already open and
/// tokens in the header are not affected: they never come here.
///
/// With the rate limit off, or without a known client address, the budget stays out of the
/// way, like the guard.
pub(crate) struct BodyPasswordBudget {
    /// Where a failure of this request is charged. `None` when nothing is counted, and when
    /// the request carries an `Authorization` header: the guard charges the 401 of such a
    /// request, and one failed request costs one token.
    charge: Option<(Arc<RateLimiter>, ClientKey)>,
}

impl BodyPasswordBudget {
    /// Admits a request to the verification of its password. Call it before the authenticator
    /// sees the password, after the refusals that are not about the password (HTTPS, Origin).
    ///
    /// The check ignores the `Authorization` header and the credentials the guard remembers:
    /// a caller that holds a valid token must not be able to try passwords without a limit by
    /// sending the token along.
    ///
    /// # Errors
    /// 429 `rate_limited` with `Retry-After`, the answer of the guard: the address has no
    /// failed check left, and the password must not be looked at.
    pub(crate) async fn admit(state: &AppState, parts: &Parts) -> Result<Self, ApiError> {
        let unlimited = Self { charge: None };
        let Some(limiter) = state.auth_failure_limiter() else {
            return Ok(unlimited);
        };
        let Some(ip) = parts.extensions.get::<ClientIp>().and_then(|c| c.0) else {
            return Ok(unlimited);
        };
        let key = address_key(ip);
        if let Some(wait) = limiter.wait_time(&key).await {
            return Err(too_many_failures(state.metrics(), wait));
        }
        if parts.headers.contains_key(AUTHORIZATION) {
            return Ok(unlimited);
        }
        Ok(Self {
            charge: Some((Arc::clone(limiter), key)),
        })
    }

    /// Counts the failed sign-in of the admitted request, when `error` refuses the credential:
    /// a wrong password, an unknown user, a disabled account, a token in place of the
    /// password. The caller answers those with 401. A lockout, an outage of a provider or of
    /// the login guard and an overload are not the client guessing, and are not charged.
    pub(crate) async fn failed(&self, error: &AuthError) {
        if let Some((limiter, key)) = &self.charge
            && refuses_credential(error)
        {
            limiter.charge(key.clone()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str) -> ClientKey {
        ClientKey::User(Arc::from(name))
    }

    #[tokio::test(start_paused = true)]
    async fn charge_counts_events_that_already_happened_and_wait_time_peeks() {
        let limiter = RateLimiter::per_minute(60, 2);
        let key = user("a");
        assert_eq!(limiter.wait_time(&key).await, None, "never seen");
        limiter.charge(key.clone()).await;
        assert_eq!(limiter.wait_time(&key).await, None, "one token left");
        limiter.charge(key.clone()).await;
        limiter.charge(key.clone()).await;
        // Two tokens spent plus one overrun: the bucket is one token in debt.
        let wait = limiter.wait_time(&key).await.expect("exhausted");
        assert!(
            wait > Duration::from_secs(1) && wait <= Duration::from_secs(2),
            "{wait:?}"
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(
            limiter.wait_time(&key).await,
            None,
            "one per second refilled"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn overruns_are_a_debt_that_lengthens_the_wait_but_is_capped() {
        // Requests that passed `wait_time` concurrently before any failed are all
        // charged: the debt must delay the next attempt in proportion.
        let limiter = RateLimiter::per_minute(10, 10);
        let key = user("a");
        for _ in 0..15 {
            limiter.charge(key.clone()).await;
        }
        let wait = limiter.wait_time(&key).await.expect("in debt");
        assert!(
            wait > Duration::from_secs(30),
            "five tokens of debt at 6 s each: {wait:?}"
        );
        // The debt is capped at one burst, so a flood cannot lock an address out forever.
        for _ in 0..1000 {
            limiter.charge(key.clone()).await;
        }
        let capped = limiter.wait_time(&key).await.expect("in debt");
        assert!(capped <= Duration::from_secs(66 + 6), "{capped:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_is_allowed_then_requests_wait_for_refill() {
        let limiter = RateLimiter::new(2, 5);
        for _ in 0..5 {
            assert!(limiter.check(user("a")).await.is_ok());
        }
        let wait = limiter.check(user("a")).await.expect_err("burst is spent");
        assert!(
            wait > Duration::ZERO && wait <= Duration::from_millis(500),
            "{wait:?}"
        );

        tokio::time::advance(Duration::from_millis(500)).await;
        assert!(limiter.check(user("a")).await.is_ok(), "one token refilled");
        assert!(limiter.check(user("a")).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn refill_never_exceeds_the_burst() {
        let limiter = RateLimiter::new(10, 3);
        for _ in 0..3 {
            assert!(limiter.check(user("a")).await.is_ok());
        }
        tokio::time::advance(Duration::from_secs(3600)).await;
        for _ in 0..3 {
            assert!(limiter.check(user("a")).await.is_ok());
        }
        assert!(
            limiter.check(user("a")).await.is_err(),
            "an idle hour does not bank more than the burst"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn clients_have_independent_buckets() {
        let limiter = RateLimiter::new(1, 1);
        assert!(limiter.check(user("a")).await.is_ok());
        assert!(limiter.check(user("a")).await.is_err());
        assert!(limiter.check(user("b")).await.is_ok());
        let ip: IpAddr = "192.0.2.1".parse().expect("ip");
        assert!(limiter.check(ClientKey::Address(ip)).await.is_ok());
        assert!(limiter.check(ClientKey::Unknown).await.is_ok());
        assert!(limiter.check(ClientKey::Unknown).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn zero_settings_are_clamped_to_one() {
        let limiter = RateLimiter::new(0, 0);
        assert!(limiter.check(user("a")).await.is_ok());
        assert!(limiter.check(user("a")).await.is_err());
    }
}
