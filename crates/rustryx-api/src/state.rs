//! Application state shared by every handler.
//!
//! `AppState` is a bundle of `Arc`s, so cloning it per request costs a handful of
//! reference-count increments. Everything the router needs from outside the crate
//! enters here as a port trait object from `rustryx-core` (or this crate's
//! [`ReadinessProbe`]); fields whose implementation does not exist yet are
//! optional and the router fails closed without them (credentials presented
//! without an authenticator are a 503, never "anonymous").

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use http::request::Parts;
use ipnet::IpNet;
use rustryx_core::Secret;
use rustryx_core::error::AuthError;
use rustryx_core::identity::Principal;
use rustryx_core::ports::{Authenticator, RbacChecker};
use rustryx_observability::MetricsHandle;

use crate::error::Challenge;
use crate::https::OriginPolicy;
use crate::rate_limit::AuthFailures;
use crate::readiness::{NotWiredProbe, ReadinessCache, ReadinessProbe};
use crate::session::SessionManager;

/// Chooses the `WWW-Authenticate` challenge for a request that failed to
/// authenticate. The default is Basic; the composition root installs a selector
/// that answers `Bearer realm="pub"` on pub routes, because which format a
/// request belongs to is only known from the repository registry.
pub type ChallengeSelector = Arc<dyn Fn(&Parts) -> Challenge + Send + Sync>;

/// Judges the bearers of the OCI registry, on `/v2` only.
///
/// The registry token is not an API token, not an internal session JWT and not a token of an
/// identity provider. The authenticator chain does not know it and refuses it, so on `/v2` this
/// hook is asked before the chain. It claims a token by its structure, and what it claims it
/// decides for good: a token it cannot accept is a refusal (`Err`), never an anonymous caller and
/// never a second chance with the chain. Every other bearer it leaves to the chain (`Ok(None)`).
/// The hook is not asked on any other path, so a registry token does not open `/api/v1`.
///
/// It answers a second, smaller question for the guard of failed credentials: did the registry sign
/// this token ([`RegistryBearerTokens::is_signed`]).
#[async_trait]
pub trait RegistryBearerTokens: Send + Sync {
    /// Verifies `token` and returns the principal it names, or `None` when it is not a token of
    /// the registry at all.
    ///
    /// # Errors
    /// It is a token of the registry that is not acceptable, or what it rests on (the account, the
    /// API token) cannot be read.
    async fn accept(&self, token: &str) -> Result<Option<Principal>, AuthError>;

    /// Whether the registry of this node signed `token` and the token is within its lifetime.
    ///
    /// It reads no store and says nothing about the account or the API token behind the token, so
    /// `true` is not a login: only [`Self::accept`] decides. An address that has no failed
    /// credential check left may still present such a token on `/v2`, because a signature is not
    /// something a client can guess.
    fn is_signed(&self, token: &str) -> bool;
}

/// Says whether a request signs in with a password in its body.
///
/// Some package clients send the password of a login in the body and send along, in the
/// `Authorization` header, whatever token they still hold. A token that is no longer valid would
/// end such a request with 401 in the middleware, and its user could never sign in again. For the
/// requests this predicate names the middleware ignores a bearer the chain refuses (see the rules
/// in `auth.rs`). Which requests those are depends on the routes of the package formats, which
/// this crate does not know, so the composition root installs the predicate. It sees the request
/// head only and must be cheap: it runs inside the authentication middleware.
pub type BodySignIn = Arc<dyn Fn(&Parts) -> bool + Send + Sync>;

/// Who may read `/metrics`.
#[derive(Clone)]
pub enum MetricsAccess {
    /// The endpoint answers 404.
    Disabled,
    /// No authentication.
    Public,
    /// `Authorization: Bearer <token>`.
    Bearer(Secret),
}

impl std::fmt::Debug for MetricsAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => f.write_str("Disabled"),
            Self::Public => f.write_str("Public"),
            Self::Bearer(_) => f.write_str("Bearer([REDACTED])"),
        }
    }
}

/// Per-client rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitSettings {
    /// Sustained requests per second per client.
    pub requests_per_second: u32,
    /// Requests allowed at once.
    pub burst: u32,
}

/// Tunables of the HTTP layer. Build with `ApiSettings::default()` and assign the
/// fields that differ; the struct is non-exhaustive so new settings do not break
/// callers.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ApiSettings {
    /// Ceiling for producing a response head.
    pub request_timeout: Duration,
    /// Idle time allowed between body chunks.
    pub body_idle_timeout: Duration,
    /// Largest body on API (metadata) routes, bytes.
    pub max_body_bytes: u64,
    /// Largest body on artifact routes, bytes.
    pub max_blob_bytes: u64,
    /// Requests processed at once before new ones are shed with 503.
    pub max_in_flight: usize,
    /// `Retry-After` of shed requests.
    pub shed_retry_after: Duration,
    /// Exact CORS origins. Empty adds no CORS headers.
    pub cors_allowed_origins: Vec<String>,
    /// Proxies whose `X-Forwarded-For` is trusted.
    pub trusted_proxies: Vec<IpNet>,
    /// Access rule of `/metrics`.
    pub metrics_access: MetricsAccess,
    /// Global anonymous-access switch (a repository must also allow it).
    pub anonymous_enabled: bool,
    /// Per-user (or per-address, when anonymous) rate limit. `None` turns it off.
    pub rate_limit: Option<RateLimitSettings>,
    /// How long a `/readyz` answer is reused.
    pub readiness_cache_ttl: Duration,
    /// Deadline of the readiness probe.
    pub readiness_deadline: Duration,
    /// Refuse HTTP Basic credentials unless the request is HTTPS (directly impossible here,
    /// since TLS ends in front of the node: via a trusted proxy header). On by default; a
    /// development node on plain HTTP turns it off.
    pub require_https: bool,
    /// The public base URL (`server.base_url`). Its origin is the one a cookie session request
    /// may come from (CSRF) and the one the login form may be posted from.
    pub service_origin: Option<String>,
}

impl Default for ApiSettings {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_mins(30),
            body_idle_timeout: Duration::from_secs(60),
            max_body_bytes: 10 * 1024 * 1024,
            max_blob_bytes: 5 * 1024 * 1024 * 1024,
            max_in_flight: 10_000,
            shed_retry_after: crate::error::DEFAULT_RETRY_AFTER,
            cors_allowed_origins: Vec::new(),
            trusted_proxies: Vec::new(),
            metrics_access: MetricsAccess::Disabled,
            anonymous_enabled: false,
            rate_limit: None,
            readiness_cache_ttl: Duration::from_secs(2),
            readiness_deadline: Duration::from_secs(1),
            require_https: true,
            service_origin: None,
        }
    }
}

/// Process lifecycle as seen by `/readyz`.
///
/// The server calls [`mark_listening`](Self::mark_listening) once the socket is
/// bound and [`start_draining`](Self::start_draining) as the first step of
/// shutdown, so that readiness flips before the listener closes.
#[derive(Debug, Clone, Default)]
pub struct Lifecycle {
    listening: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
}

impl Lifecycle {
    /// A lifecycle that is not yet listening and not draining.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The listener is accepting connections.
    pub fn mark_listening(&self) {
        self.listening.store(true, Ordering::Release);
    }

    /// Shutdown began: readiness turns 503, liveness stays 200.
    pub fn start_draining(&self) {
        self.draining.store(true, Ordering::Release);
    }

    /// True once the listener accepts connections.
    #[must_use]
    pub fn is_listening(&self) -> bool {
        self.listening.load(Ordering::Acquire)
    }

    /// True once shutdown began.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }
}

/// Shared handler state. Cheap to clone.
#[derive(Clone)]
pub struct AppState {
    authenticator: Option<Arc<dyn Authenticator>>,
    rbac: Option<Arc<dyn RbacChecker>>,
    readiness: Arc<dyn ReadinessProbe>,
    readiness_cache: Arc<ReadinessCache>,
    metrics: Option<MetricsHandle>,
    lifecycle: Lifecycle,
    settings: Arc<ApiSettings>,
    challenge: ChallengeSelector,
    sessions: Option<Arc<SessionManager>>,
    origins: Arc<OriginPolicy>,
    /// Registry bearers on `/v2`. Absent means the chain judges every bearer there too.
    registry_bearer: Option<Arc<dyn RegistryBearerTokens>>,
    /// Names the requests that sign in with a password in their body. Absent means none does.
    body_sign_in: Option<BodySignIn>,
    /// The failed credential checks of every client address, and the credentials that recently
    /// verified from one (see `rate_limit.rs`). The cell is made once and shared by every clone
    /// and by every state derived from this one, whatever the order of the `with_*` calls: the
    /// guard around the middleware and the handlers that verify a password from a body must
    /// count in the same buckets.
    auth_failures: Arc<OnceLock<Arc<AuthFailures>>>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("authenticator", &self.authenticator.is_some())
            .field("rbac", &self.rbac.is_some())
            .field("metrics", &self.metrics.is_some())
            .field("sessions", &self.sessions.is_some())
            .field("lifecycle", &self.lifecycle)
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl AppState {
    /// State with a readiness probe and nothing else wired.
    #[must_use]
    pub fn new(readiness: Arc<dyn ReadinessProbe>) -> Self {
        let settings = ApiSettings::default();
        Self {
            authenticator: None,
            rbac: None,
            readiness,
            readiness_cache: Arc::new(ReadinessCache::new(
                settings.readiness_cache_ttl,
                settings.readiness_deadline,
            )),
            metrics: None,
            lifecycle: Lifecycle::new(),
            origins: Arc::new(OriginPolicy::new(
                settings.service_origin.as_deref(),
                &settings.cors_allowed_origins,
            )),
            settings: Arc::new(settings),
            challenge: Arc::new(|_| Challenge::default()),
            sessions: None,
            registry_bearer: None,
            body_sign_in: None,
            auth_failures: Arc::new(OnceLock::new()),
        }
    }

    /// State where nothing is wired: `/readyz` reports not ready.
    #[must_use]
    pub fn unwired() -> Self {
        Self::new(Arc::new(NotWiredProbe))
    }

    /// Installs the authenticator chain.
    #[must_use]
    pub fn with_authenticator(mut self, authenticator: Arc<dyn Authenticator>) -> Self {
        self.authenticator = Some(authenticator);
        self
    }

    /// Installs the authorization checker.
    #[must_use]
    pub fn with_rbac(mut self, rbac: Arc<dyn RbacChecker>) -> Self {
        self.rbac = Some(rbac);
        self
    }

    /// Installs the metrics handle served at `/metrics` and fed by the middleware.
    #[must_use]
    pub fn with_metrics(mut self, metrics: MetricsHandle) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Replaces the lifecycle (the server shares one with its shutdown logic).
    #[must_use]
    pub fn with_lifecycle(mut self, lifecycle: Lifecycle) -> Self {
        self.lifecycle = lifecycle;
        self
    }

    /// Replaces the settings. Also rebuilds the readiness cache, whose timings
    /// come from them.
    #[must_use]
    pub fn with_settings(mut self, settings: ApiSettings) -> Self {
        self.readiness_cache = Arc::new(ReadinessCache::new(
            settings.readiness_cache_ttl,
            settings.readiness_deadline,
        ));
        self.origins = Arc::new(OriginPolicy::new(
            settings.service_origin.as_deref(),
            &settings.cors_allowed_origins,
        ));
        self.settings = Arc::new(settings);
        self
    }

    /// Installs the cookie session manager. Without one a session cookie means nothing.
    #[must_use]
    pub fn with_sessions(mut self, sessions: Arc<SessionManager>) -> Self {
        self.sessions = Some(sessions);
        self
    }

    /// Installs the challenge selector for failed authentication.
    #[must_use]
    pub fn with_challenge_selector(mut self, selector: ChallengeSelector) -> Self {
        self.challenge = selector;
        self
    }

    /// Installs the registry-token acceptor, which is asked about a bearer on `/v2` before the
    /// chain.
    #[must_use]
    pub fn with_registry_bearer(mut self, bearer: Arc<dyn RegistryBearerTokens>) -> Self {
        self.registry_bearer = Some(bearer);
        self
    }

    /// Installs the predicate that names the requests which sign in with a password in their
    /// body. Without one no request does, and a refused bearer is a 401 everywhere.
    #[must_use]
    pub fn with_body_sign_in(mut self, predicate: BodySignIn) -> Self {
        self.body_sign_in = Some(predicate);
        self
    }

    /// The authenticator chain, if wired.
    #[must_use]
    pub fn authenticator(&self) -> Option<&Arc<dyn Authenticator>> {
        self.authenticator.as_ref()
    }

    /// The authorization checker, if wired.
    #[must_use]
    pub fn rbac(&self) -> Option<&Arc<dyn RbacChecker>> {
        self.rbac.as_ref()
    }

    /// The cookie session manager, if wired.
    #[must_use]
    pub fn sessions(&self) -> Option<&Arc<SessionManager>> {
        self.sessions.as_ref()
    }

    /// The registry-token acceptor, if wired.
    #[must_use]
    pub fn registry_bearer(&self) -> Option<&Arc<dyn RegistryBearerTokens>> {
        self.registry_bearer.as_ref()
    }

    /// Which `Origin` values count as this service (CSRF and the login form).
    #[must_use]
    pub fn origins(&self) -> &OriginPolicy {
        &self.origins
    }

    /// The metrics handle, if wired.
    #[must_use]
    pub fn metrics(&self) -> Option<&MetricsHandle> {
        self.metrics.as_ref()
    }

    /// The process lifecycle.
    #[must_use]
    pub fn lifecycle(&self) -> &Lifecycle {
        &self.lifecycle
    }

    /// The HTTP settings.
    #[must_use]
    pub fn settings(&self) -> &ApiSettings {
        &self.settings
    }

    pub(crate) fn readiness(&self) -> (&dyn ReadinessProbe, &ReadinessCache) {
        (self.readiness.as_ref(), self.readiness_cache.as_ref())
    }

    pub(crate) fn challenge_for(&self, parts: &Parts) -> Challenge {
        (self.challenge)(parts)
    }

    /// Whether the request signs in with a password in its body ([`BodySignIn`]).
    pub(crate) fn signs_in_with_body(&self, parts: &Parts) -> bool {
        self.body_sign_in
            .as_ref()
            .is_some_and(|signs_in| signs_in(parts))
    }

    /// The failed credential checks per client address, `None` while the rate limit is off (the
    /// two share one switch). There is one object per node: the router hands this very one to the
    /// guard around the middleware.
    pub(crate) fn auth_failures(&self) -> Option<&Arc<AuthFailures>> {
        self.settings.rate_limit.map(|_| {
            self.auth_failures
                .get_or_init(|| Arc::new(AuthFailures::new()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_flags_are_shared_between_clones() {
        let a = Lifecycle::new();
        let b = a.clone();
        assert!(!a.is_listening() && !a.is_draining());
        b.mark_listening();
        assert!(a.is_listening());
        b.start_draining();
        assert!(a.is_draining());
    }

    #[test]
    fn must_not_print_the_metrics_token_in_debug() {
        let access = MetricsAccess::Bearer(Secret::new("metrics-token-canary"));
        assert!(!format!("{access:?}").contains("metrics-token-canary"));
        let settings = ApiSettings {
            metrics_access: access,
            ..ApiSettings::default()
        };
        assert!(!format!("{settings:?}").contains("metrics-token-canary"));
    }

    #[test]
    fn state_debug_does_not_list_secrets() {
        let state = AppState::unwired();
        let text = format!("{state:?}");
        assert!(text.contains("AppState"));
    }

    fn limited() -> ApiSettings {
        ApiSettings {
            rate_limit: Some(RateLimitSettings {
                requests_per_second: 1,
                burst: 1,
            }),
            ..ApiSettings::default()
        }
    }

    #[tokio::test]
    async fn there_is_no_failure_limiter_while_the_rate_limit_is_off() {
        assert!(AppState::unwired().auth_failures().is_none());
        let on = AppState::unwired().with_settings(limited());
        assert!(on.auth_failures().is_some());
        let off_again = on.with_settings(ApiSettings::default());
        assert!(off_again.auth_failures().is_none());
    }

    #[tokio::test]
    async fn must_not_give_the_router_and_a_handler_two_failure_limiters() {
        // A module keeps a clone of the state and the composition root goes on calling `with_*`
        // on its own copy. Whatever the order, both must count in the same buckets.
        let root = AppState::unwired();
        let early_clone = root.clone().with_settings(limited());
        let later = root
            .with_settings(limited())
            .with_lifecycle(Lifecycle::new())
            .with_settings(limited());
        let first = later.auth_failures().expect("limiter");
        let again = later.clone();
        let second = again.auth_failures().expect("limiter");
        let third = early_clone.auth_failures().expect("limiter");
        assert!(Arc::ptr_eq(first, second));
        assert!(Arc::ptr_eq(first, third));
        let other_node = AppState::unwired().with_settings(limited());
        let foreign = other_node.auth_failures().expect("limiter");
        assert!(!Arc::ptr_eq(first, foreign), "one limiter per node");
    }

    #[test]
    fn no_request_signs_in_with_its_body_until_a_predicate_says_so() {
        let (parts, ()) = http::Request::builder()
            .method("PUT")
            .uri("/sign-in")
            .body(())
            .expect("request")
            .into_parts();
        assert!(!AppState::unwired().signs_in_with_body(&parts));
        let state = AppState::unwired()
            .with_body_sign_in(Arc::new(|parts: &Parts| parts.uri.path() == "/sign-in"));
        assert!(state.signs_in_with_body(&parts));
    }

    #[test]
    fn defaults_follow_the_requirements() {
        let s = ApiSettings::default();
        assert_eq!(s.request_timeout, Duration::from_mins(30));
        assert_eq!(s.readiness_deadline, Duration::from_secs(1));
        assert_eq!(s.readiness_cache_ttl, Duration::from_secs(2));
        assert!(!s.anonymous_enabled);
        assert!(matches!(s.metrics_access, MetricsAccess::Disabled));
    }
}
