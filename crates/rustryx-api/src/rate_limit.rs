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
use rustryx_core::identity::{Credentials, Principal};
use rustryx_observability::MetricsHandle;
use tokio::time::Instant;

use crate::auth::{RejectedBearer, VerifiedHeader, credentials_from_headers, is_distribution_api};
use crate::client_ip::ClientIp;
use crate::error::{ApiError, refuses_credential};
use crate::state::{AppState, RegistryBearerTokens};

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

/// Failed credential checks one address may make before it is refused (burst).
const AUTH_FAILURE_BURST: u32 = 10;
/// Failed credential checks per minute an address regains afterwards.
const AUTH_FAILURE_PER_MINUTE: u32 = 10;
/// How long a verified credential stays trusted from an address after its last use.
const KNOWN_GOOD_TTL: Duration = Duration::from_mins(10);

/// A credential that verified, as a hash that is keyed per process and never as the secret. The
/// two kinds are two memories: a header does not stand for a pair from a body, nor a pair for a
/// header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Fingerprint {
    /// The whole value of an `Authorization` header.
    Header(u64),
    /// A user name and its secret, from a request body.
    Pair(u64),
}

/// The failed credential checks of every client address, and the credentials that recently
/// verified from one, so that a shared address whose budget an attacker burned does not lock out
/// the people who are really logged in behind it.
///
/// There is one per node ([`AppState::auth_failures`]), shared by [`auth_failure_guard`] and the
/// handlers that verify a credential from a request body ([`BodyPasswordBudget`]).
pub(crate) struct AuthFailures {
    limiter: RateLimiter,
    /// When each credential last verified. The idle time of the cache only bounds the memory;
    /// the instant decides.
    known_good: Cache<(ClientKey, Fingerprint), Instant>,
    /// Random per process: a fingerprint cannot be precomputed by a client.
    hasher: RandomState,
}

impl AuthFailures {
    pub(crate) fn new() -> Self {
        Self {
            limiter: RateLimiter::per_minute(AUTH_FAILURE_PER_MINUTE, AUTH_FAILURE_BURST),
            known_good: Cache::builder()
                .max_capacity(MAX_TRACKED_CLIENTS)
                .time_to_idle(KNOWN_GOOD_TTL)
                .build(),
            hasher: RandomState::new(),
        }
    }

    fn header(&self, value: &[u8]) -> Fingerprint {
        Fingerprint::Header(self.hasher.hash_one(value))
    }

    /// `str` ends its hash with a byte no text contains, so "a" and "bc" are not "ab" and "c".
    fn pair(&self, username: &str, secret: &str) -> Fingerprint {
        Fingerprint::Pair(self.hasher.hash_one((username, secret)))
    }

    /// Whether the credential verified from this address within [`KNOWN_GOOD_TTL`].
    async fn knows(&self, credential: &(ClientKey, Fingerprint)) -> bool {
        let verified = self.known_good.get(credential).await;
        verified.is_some_and(|at| at.elapsed() < KNOWN_GOOD_TTL)
    }

    /// Remembers a credential that has just verified. Its ten minutes start again.
    async fn remember(&self, credential: (ClientKey, Fingerprint)) {
        self.known_good.insert(credential, Instant::now()).await;
    }

    /// How long until the address has a failed check left, `None` when it has one now.
    pub(crate) async fn wait_time(&self, key: &ClientKey) -> Option<Duration> {
        self.limiter.wait_time(key).await
    }

    async fn charge(&self, key: ClientKey) {
        self.limiter.charge(key).await;
    }
}

/// State of the failed-credential guard.
#[derive(Clone)]
pub(crate) struct FailureGuardState {
    pub failures: Arc<AuthFailures>,
    /// Says whether the registry signed a bearer. `None` when the node serves no registry.
    pub registry: Option<Arc<dyn RegistryBearerTokens>>,
    pub metrics: Option<MetricsHandle>,
}

impl FailureGuardState {
    /// Whether the request is a call of the distribution API whose header is exactly one bearer
    /// that the registry of this node signed. It is not a verdict: nothing here knows whether the
    /// account or the API token behind the bearer is still good.
    fn has_signed_bearer(&self, request: &Request) -> bool {
        let Some(registry) = &self.registry else {
            return false;
        };
        if !is_distribution_api(request.uri()) {
            return false;
        }
        match credentials_from_headers(request.headers()) {
            Ok(Credentials::Bearer(token)) => registry.is_signed(token.expose()),
            Ok(Credentials::Basic { .. } | Credentials::Anonymous) | Err(_) => false,
        }
    }
}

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
/// with two exceptions: a header that verified from this address within the last ten minutes, and
/// on `/v2` a bearer that the registry of this node signed and that has not expired.
///
/// The second exists because registry clients take a new bearer for almost every pull, so its
/// first request would wait although the login behind it was let through. It opens no way to
/// guess: a signature cannot be guessed, and the registry issues a bearer only after it judged the
/// login (or to an anonymous caller, for what anyone may read). Being signed only lets the request
/// go on. The middleware decides, a 401 is charged as always (an API token that was revoked, an
/// account that was disabled), and a bearer that verified is remembered like any other header.
/// The signature is looked at only when the request would be refused otherwise.
///
/// The guard reads the `Authorization` header and nothing else. A request without the
/// header is never charged or refused here: clients such as docker, maven and npm first
/// send an anonymous request to learn the challenge. A credential that arrives in a request
/// body is therefore counted by the handler that verifies it, in the same bucket
/// ([`BodyPasswordBudget`]), and such a request can be refused with the same 429 with or
/// without the header. What the guard remembers is the value of the header. It opens nothing
/// for a body, and a pair remembered from a body opens nothing here.
///
/// A header is remembered if and only if the response carries [`VerifiedHeader`], the word of
/// the middleware that the chain or the registry hook returned a principal for it. The status
/// says nothing about the credential: a 403 `https_required` answers a password nobody looked
/// at, and a handler may answer 400 or 500 to a caller who is who they say. So a header that
/// verified is remembered whatever the handler answered, except a 401, which is charged. An
/// error answer of the middleware is never remembered. That includes the 403 of an identity the
/// chain knows and refuses (no group lookup, no access), which is not charged either.
///
/// A response that carries [`RejectedBearer`] does not carry the other mark: the middleware
/// let the request pass although the chain refused that bearer, and what answered was the
/// password in the body. The refused bearer was a failed credential check all the same, so
/// such a request is charged for every 4xx answer, not for 401 alone: a login path of a
/// repository that does not exist (404) or a login document that is refused (400) must not
/// be a free way to present tokens. Only a request that then signed in (2xx) or met a
/// failure of the server (5xx) costs nothing.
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
    let credential = (key.clone(), state.failures.header(credential.as_bytes()));
    let known = state.failures.knows(&credential).await;
    if !known
        && let Some(wait) = state.failures.wait_time(&key).await
        && !state.has_signed_bearer(&request)
    {
        return too_many_failures(state.metrics.as_ref(), wait).into_response();
    }
    let response = next.run(request).await;
    let status = response.status();
    // The middleware refused this bearer and let the request pass for the password in its body.
    let rejected = response.extensions().get::<RejectedBearer>().is_some();
    let verified = response.extensions().get::<VerifiedHeader>().is_some();
    if status == http::StatusCode::UNAUTHORIZED || (rejected && status.is_client_error()) {
        state.failures.charge(key).await;
    } else if verified {
        state.failures.remember(credential).await;
    }
    response
}

/// The failure budget of a client address, for a credential that arrives in a request body.
///
/// `POST /api/v1/auth/login` and the routes that call
/// [`verify_body_password`](crate::verify_body_password) or
/// [`verify_body_basic`](crate::verify_body_basic) take the credential from the body, where
/// [`auth_failure_guard`] does not look. Without this type one address could try one password
/// on any number of accounts and never be refused: the login guard of the chain counts per
/// account, and one or two tries per account do not lock anything.
///
/// The bucket is the one of the guard: ten failed checks at once per address, ten more per
/// minute, shared by header credentials and bodies.
///
/// Whether a good credential is remembered depends on the entry point. [`Self::admit`], for a
/// password, has no memory: an address that has spent its budget waits for the refill before any
/// password from it is looked at, a correct one included. [`Self::admit_pair`], for a pair that
/// stands in for a `Basic` header, has the memory of the guard, with entries of its own: a pair
/// that verified from this address within the last ten minutes is admitted. Sessions that are
/// already open and tokens in the header are not affected: they never come here.
///
/// With the rate limit off, or without a known client address, the budget stays out of the
/// way, like the guard.
pub(crate) struct BodyPasswordBudget(Option<Admitted>);

/// A request whose failure or success counts for its address.
struct Admitted {
    failures: Arc<AuthFailures>,
    key: ClientKey,
    /// The request carries an `Authorization` header: the guard charges the 401 of such a
    /// request, and one failed request costs one token.
    charged_by_guard: bool,
    /// What to remember when the credential verifies. `None` for a password.
    pair: Option<Fingerprint>,
}

impl BodyPasswordBudget {
    /// Admits a request to the verification of its password. Call it before the authenticator
    /// sees the password, after the refusals that are not about the password (HTTPS, Origin).
    ///
    /// The check ignores the `Authorization` header and every credential that is remembered:
    /// a caller that holds a valid token must not be able to try passwords without a limit by
    /// sending the token along.
    ///
    /// # Errors
    /// 429 `rate_limited` with `Retry-After`, the answer of the guard: the address has no
    /// failed check left, and the password must not be looked at.
    pub(crate) async fn admit(state: &AppState, parts: &Parts) -> Result<Self, ApiError> {
        Self::admit_known(state, parts, None).await
    }

    /// [`Self::admit`] for a pair that stands in for a `Basic` header: this very pair is admitted
    /// without a check left when it verified from this address recently. The header is ignored
    /// here too.
    ///
    /// # Errors
    /// As [`Self::admit`].
    pub(crate) async fn admit_pair(
        state: &AppState,
        parts: &Parts,
        username: &str,
        secret: &str,
    ) -> Result<Self, ApiError> {
        Self::admit_known(state, parts, Some((username, secret))).await
    }

    async fn admit_known(
        state: &AppState,
        parts: &Parts,
        pair: Option<(&str, &str)>,
    ) -> Result<Self, ApiError> {
        let Some(failures) = state.auth_failures() else {
            return Ok(Self(None));
        };
        let Some(ip) = parts.extensions.get::<ClientIp>().and_then(|c| c.0) else {
            return Ok(Self(None));
        };
        let key = address_key(ip);
        let pair = pair.map(|(username, secret)| failures.pair(username, secret));
        let known = match pair {
            Some(pair) => failures.knows(&(key.clone(), pair)).await,
            None => false,
        };
        if !known && let Some(wait) = failures.wait_time(&key).await {
            return Err(too_many_failures(state.metrics(), wait));
        }
        Ok(Self(Some(Admitted {
            failures: Arc::clone(failures),
            key,
            charged_by_guard: parts.headers.contains_key(AUTHORIZATION),
            pair,
        })))
    }

    /// Counts the failed sign-in of the admitted request, when `error` refuses the credential:
    /// a wrong password, an unknown user, a disabled account, a token in place of the
    /// password. The caller answers those with 401. A lockout, an outage of a provider or of
    /// the login guard and an overload are not the client guessing, and are not charged.
    pub(crate) async fn failed(&self, error: &AuthError) {
        if let Some(admitted) = &self.0
            && !admitted.charged_by_guard
            && refuses_credential(error)
        {
            admitted.failures.charge(admitted.key.clone()).await;
        }
    }

    /// Remembers the pair of the admitted request, which the chain has verified. Does nothing
    /// for a password.
    pub(crate) async fn verified(&self) {
        if let Some(admitted) = &self.0
            && let Some(pair) = admitted.pair
        {
            let credential = (admitted.key.clone(), pair);
            admitted.failures.remember(credential).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fingerprint_is_of_one_kind_of_credential_and_of_one_split() {
        let failures = AuthFailures::new();
        let pair = failures.pair("a", "bc");
        assert_eq!(pair, failures.pair("a", "bc"));
        for (username, secret) in [("ab", "c"), ("", "abc"), ("abc", ""), ("bc", "a")] {
            assert_ne!(pair, failures.pair(username, secret), "{username}");
        }
        for header in ["abc", "a:bc", "Basic YTpiYw=="] {
            assert_ne!(pair, failures.header(header.as_bytes()), "{header}");
        }
        assert_ne!(pair, AuthFailures::new().pair("a", "bc"), "per process");
    }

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
