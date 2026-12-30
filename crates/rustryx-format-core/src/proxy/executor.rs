//! Resilient upstream calls: the layer between the proxy pipeline and an
//! [`UpstreamClient`].
//!
//! Per call it applies, in this order: SSRF check of the URL, the circuit breaker
//! of the upstream host, the per-repository concurrency cap, the request with
//! redirect following (every hop re-validated, credentials never leave the
//! original origin), and retries with jittered backoff for `GET` and `HEAD`.
//!
//! Permit discipline (hard rule, SRE): the concurrency permit is taken right
//! before the request and is released as soon as the response body is finished or
//! dropped. It is *not* held while sleeping between retries, and nothing here holds
//! a lock across an await.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use dashmap::DashMap;
use futures::StreamExt;
use futures::stream::BoxStream;
use http::{HeaderMap, Method, StatusCode, header};
use rustryx_core::ids::RepositoryId;
use rustryx_core::model::{ProxyConfig, Repository, UpstreamAuth};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use url::Url;

use super::breaker::{BreakerConfig, BreakerView, CircuitBreaker};
use super::redirect::{HopBudget, Outbound, send_following_redirects};
use super::ssrf::UpstreamUrlPolicy;
use super::upstream::{TimeoutPhase, UpstreamClient, UpstreamError, UpstreamResponse};
use crate::metrics;
use crate::stream::{IdleError, IdleTimeout};

/// Retry policy for idempotent upstream requests (SRE-24).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts including the first one. README 8.2: at most three.
    pub max_attempts: u32,
    /// Backoff base: the ceiling of the first retry delay.
    pub base_delay: Duration,
    /// Upper bound for any single delay, including a server-sent `Retry-After`.
    pub max_delay: Duration,
    /// Full jitter: sleep a random time in `0..=ceiling` instead of the ceiling.
    pub jitter: bool,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(5),
            jitter: true,
        }
    }
}

impl RetryPolicy {
    /// Delay before the next attempt, given the number (1-based) of the attempt
    /// that just failed and an optional `Retry-After` from the upstream.
    #[must_use]
    pub fn delay_before_retry(
        &self,
        failed_attempt: u32,
        retry_after: Option<Duration>,
    ) -> Duration {
        let exponent = failed_attempt.saturating_sub(1).min(16);
        let ceiling = self
            .base_delay
            .saturating_mul(1u32 << exponent)
            .min(self.max_delay);
        let backoff = if self.jitter {
            let max_ms = u64::try_from(ceiling.as_millis()).unwrap_or(u64::MAX);
            Duration::from_millis(rand::random_range(0..=max_ms))
        } else {
            ceiling
        };
        match retry_after {
            Some(requested) => backoff.max(requested.min(self.max_delay)),
            None => backoff,
        }
    }
}

/// What kind of fetch this is; selects the time budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallClass {
    /// Index or metadata document: the whole fetch has a total budget (30 s).
    Metadata,
    /// Artifact data: bounded by idleness only (60 s without a byte), no total ceiling.
    Data,
}

/// Limits of the executor.
#[derive(Debug, Clone, Copy)]
pub struct ExecutorConfig {
    /// Total budget of a [`CallClass::Metadata`] fetch.
    pub metadata_timeout: Duration,
    /// Idle window for response heads and body chunks.
    pub idle_timeout: Duration,
    /// How long to wait for a concurrency permit before answering 503.
    pub permit_wait: Duration,
    /// Retry policy.
    pub retry: RetryPolicy,
    /// Circuit breaker tuning.
    pub breaker: BreakerConfig,
}

impl Default for ExecutorConfig {
    fn default() -> Self {
        Self {
            metadata_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(60),
            permit_wait: Duration::from_secs(10),
            retry: RetryPolicy::default(),
            breaker: BreakerConfig::default(),
        }
    }
}

/// One logical upstream request of a proxy repository.
///
/// It is built by [`UpstreamCall::new`] only, from the repository and its proxy settings: what
/// the executor must know about the repository (its concurrency cap, its metrics label, and
/// whether an administrator blocked its upstream) cannot be left out by a caller.
#[derive(Debug, Clone)]
pub struct UpstreamCall {
    /// Repository the call is made for (concurrency cap key).
    repository: RepositoryId,
    /// Repository name, used as the metrics label.
    repo_name: String,
    /// Cap of concurrent upstream requests of this repository.
    max_concurrent: u32,
    /// The manual block of the repository: the call is refused before anything is sent.
    blocked: bool,
    /// `GET` or `HEAD`; other methods are sent once, never retried.
    pub method: Method,
    /// Target URL.
    pub url: Url,
    /// Request headers without credentials.
    pub headers: HeaderMap,
    /// Basic credentials, sent only to the origin of `url`. The stored ones of the repository
    /// unless the caller takes them out (a registry token replaces them).
    pub credentials: Option<UpstreamAuth>,
    /// Time budget class.
    pub class: CallClass,
}

impl UpstreamCall {
    /// A call for `repository`, whose proxy settings are `config`, with the stored credentials
    /// and no headers.
    #[must_use]
    pub fn new(
        repository: &Repository,
        config: &ProxyConfig,
        method: Method,
        url: Url,
        class: CallClass,
    ) -> Self {
        Self {
            repository: repository.id,
            repo_name: repository.name.to_string(),
            max_concurrent: config.max_concurrent_upstream,
            blocked: config.blocked,
            method,
            url,
            headers: HeaderMap::new(),
            credentials: config.auth.clone(),
            class,
        }
    }

    /// The same call with these request headers.
    #[must_use]
    pub fn with_headers(self, headers: HeaderMap) -> Self {
        Self { headers, ..self }
    }

    /// The same call without the stored credentials.
    #[must_use]
    pub fn without_credentials(self) -> Self {
        Self {
            credentials: None,
            ..self
        }
    }
}

/// The upstream answer after redirects, with a body that owns the concurrency permit.
pub struct UpstreamResult {
    /// Final status.
    pub status: StatusCode,
    /// Final response headers.
    pub headers: HeaderMap,
    /// Body stream with idle timeout (and deadline for metadata). Dropping it
    /// releases the concurrency permit and the connection.
    pub body: BoxStream<'static, Result<Bytes, UpstreamError>>,
}

impl std::fmt::Debug for UpstreamResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamResult")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Executes upstream calls with the full resilience stack. Shared by all repositories.
pub struct UpstreamExecutor {
    client: Arc<dyn UpstreamClient>,
    policy: Arc<UpstreamUrlPolicy>,
    config: ExecutorConfig,
    breakers: DashMap<String, Arc<CircuitBreaker>>,
    permits: DashMap<RepositoryId, (u32, Arc<Semaphore>)>,
}

impl UpstreamExecutor {
    /// Creates an executor over `client`.
    #[must_use]
    pub fn new(
        client: Arc<dyn UpstreamClient>,
        policy: Arc<UpstreamUrlPolicy>,
        config: ExecutorConfig,
    ) -> Self {
        Self {
            client,
            policy,
            config,
            breakers: DashMap::new(),
            permits: DashMap::new(),
        }
    }

    /// The URL policy (the proxy pipeline validates remote URLs with it too).
    #[must_use]
    pub fn policy(&self) -> &UpstreamUrlPolicy {
        &self.policy
    }

    /// The client, for the probe of a candidate upstream: the same resolver and connect rules.
    pub(super) fn client(&self) -> &dyn UpstreamClient {
        self.client.as_ref()
    }

    /// The circuit breaker of an upstream host, if one was created yet.
    #[must_use]
    pub fn breaker_for_host(&self, host_key: &str) -> Option<Arc<CircuitBreaker>> {
        self.breakers
            .get(host_key)
            .map(|entry| Arc::clone(entry.value()))
    }

    /// What this node knows about the host of `url` from the requests it sent there. `None`
    /// when it sent none.
    #[must_use]
    pub fn health_of(&self, url: &Url) -> Option<BreakerView> {
        self.breaker_for_host(&host_key(url))
            .map(|breaker| breaker.view(Instant::now()))
    }

    fn breaker(&self, call: &UpstreamCall) -> Arc<CircuitBreaker> {
        let key = host_key(&call.url);
        let breaker = Arc::clone(
            self.breakers
                .entry(key)
                .or_insert_with(|| CircuitBreaker::new(self.config.breaker, call.repo_name.clone()))
                .value(),
        );
        // The breaker is per host, the `upstream_circuit_state{repo}` series is per
        // repository: every repository that calls the host must report it.
        breaker.register_repository(&call.repo_name);
        breaker
    }

    fn semaphore(&self, repository: RepositoryId, limit: u32) -> Arc<Semaphore> {
        let limit = limit.max(1);
        let mut entry = self
            .permits
            .entry(repository)
            .or_insert_with(|| (limit, Arc::new(Semaphore::new(limit as usize))));
        if entry.0 != limit {
            // The repository was reconfigured. Permits of the old semaphore drain
            // as their requests finish; new requests count against the new cap.
            *entry = (limit, Arc::new(Semaphore::new(limit as usize)));
        }
        Arc::clone(&entry.1)
    }

    async fn acquire(
        &self,
        semaphore: &Arc<Semaphore>,
    ) -> Result<OwnedSemaphorePermit, UpstreamError> {
        match tokio::time::timeout(
            self.config.permit_wait,
            Arc::clone(semaphore).acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(permit),
            // Closed semaphore (never happens) or no permit in time: both mean "too busy".
            Ok(Err(_)) | Err(_) => Err(UpstreamError::Overloaded),
        }
    }

    /// The refusals that need no request: the manual block first, which is no fault of the
    /// address and is not counted as one, then the URL policy.
    fn allowed(&self, call: &UpstreamCall) -> Result<(), UpstreamError> {
        if call.blocked {
            return Err(UpstreamError::ManualBlock);
        }
        self.policy.check_url(&call.url).map_err(|rejection| {
            metrics::upstream_error(&call.repo_name, "blocked");
            UpstreamError::Blocked(rejection)
        })
    }

    /// Runs the call.
    ///
    /// A call of a repository whose upstream is blocked manually is refused before anything
    /// else: it is not checked against the URL policy (a refusal there is audited as an
    /// attack), creates no breaker, takes no permit, is not counted and is not retried.
    ///
    /// The breaker slot and the concurrency permit are taken per attempt and are
    /// freed on every exit path; the permit of the returned response travels with
    /// its body stream.
    ///
    /// Cancel safe: dropping the future drops the permit and the breaker slot
    /// (an undecided probe frees its slot) and aborts the in-flight request.
    ///
    /// # Errors
    /// [`UpstreamError`] when no response could be obtained. An HTTP error status
    /// is *not* an error here: it is returned for the caller to interpret.
    pub async fn execute(&self, call: UpstreamCall) -> Result<UpstreamResult, UpstreamError> {
        self.allowed(&call)?;
        let started = Instant::now();
        let deadline =
            (call.class == CallClass::Metadata).then(|| started + self.config.metadata_timeout);
        let breaker = self.breaker(&call);
        let semaphore = self.semaphore(call.repository, call.max_concurrent);
        let idempotent = call.method == Method::GET || call.method == Method::HEAD;
        let max_attempts = if idempotent {
            self.config.retry.max_attempts.max(1)
        } else {
            1
        };
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let Some(slot) = breaker.admit(Instant::now()) else {
                metrics::upstream_error(&call.repo_name, "circuit_open");
                return Err(UpstreamError::CircuitOpen);
            };
            let permit = match self.acquire(&semaphore).await {
                Ok(permit) => permit,
                Err(error) => {
                    // Waiting for our own cap says nothing about the upstream's health.
                    drop(slot);
                    metrics::upstream_error(&call.repo_name, "overloaded");
                    return Err(error);
                }
            };
            let began = Instant::now();
            let outcome = self.send_following_redirects(&call, deadline).await;
            let elapsed = began.elapsed();
            let can_retry = attempt < max_attempts;
            match outcome {
                Ok(response) => {
                    metrics::upstream_request(&call.repo_name, response.status.as_str(), elapsed);
                    let healthy = is_healthy(response.status);
                    slot.record(Instant::now(), healthy);
                    if !healthy {
                        metrics::upstream_error(&call.repo_name, "5xx");
                    }
                    if healthy || !can_retry || !is_retryable_status(response.status) {
                        return Ok(self.finish(response, permit, deadline));
                    }
                    let delay = self
                        .config
                        .retry
                        .delay_before_retry(attempt, retry_after(&response.headers));
                    if !fits(deadline, delay) {
                        return Ok(self.finish(response, permit, deadline));
                    }
                    drop(response);
                    drop(permit);
                    tokio::time::sleep(delay).await;
                }
                Err(error) => {
                    metrics::upstream_request(&call.repo_name, "error", elapsed);
                    metrics::upstream_error(&call.repo_name, error.metric_kind());
                    if matches!(error, UpstreamError::Blocked(_)) {
                        // A policy refusal is not an upstream failure; it must not open the breaker.
                        drop(slot);
                    } else {
                        slot.record(Instant::now(), false);
                    }
                    let delay = self.config.retry.delay_before_retry(attempt, None);
                    if error.is_retryable() && can_retry && fits(deadline, delay) {
                        drop(permit);
                        tokio::time::sleep(delay).await;
                    } else {
                        return Err(error);
                    }
                }
            }
        }
    }

    async fn send_following_redirects(
        &self,
        call: &UpstreamCall,
        deadline: Option<Instant>,
    ) -> Result<UpstreamResponse, UpstreamError> {
        let outbound = Outbound {
            method: &call.method,
            url: &call.url,
            headers: &call.headers,
            credentials: call.credentials.as_ref(),
        };
        let budget = HopBudget {
            deadline,
            idle: self.config.idle_timeout,
        };
        send_following_redirects(self.client.as_ref(), &self.policy, &outbound, budget).await
    }

    fn finish(
        &self,
        response: UpstreamResponse,
        permit: OwnedSemaphorePermit,
        deadline: Option<Instant>,
    ) -> UpstreamResult {
        let guarded = IdleTimeout::new(response.body, self.config.idle_timeout, deadline)
            .map(|item| item.map_err(map_idle_error))
            .map(move |item| {
                // The closure owns the permit, so it lives exactly as long as the stream.
                let _held = &permit;
                item
            })
            .boxed();
        UpstreamResult {
            status: response.status,
            headers: response.headers,
            body: guarded,
        }
    }
}

fn map_idle_error(error: IdleError<UpstreamError>) -> UpstreamError {
    match error {
        IdleError::Idle(_) => UpstreamError::Timeout(TimeoutPhase::Idle),
        IdleError::Deadline => UpstreamError::Timeout(TimeoutPhase::Total),
        IdleError::Inner(inner) => inner,
    }
}

/// Key of the breaker map: `host:port`.
#[must_use]
pub fn host_key(url: &Url) -> String {
    format!(
        "{}:{}",
        url.host_str().unwrap_or_default().to_ascii_lowercase(),
        url.port_or_known_default().unwrap_or(0)
    )
}

/// An answer that proves the upstream is alive: anything but 5xx, 429 and 408.
fn is_healthy(status: StatusCode) -> bool {
    !(status.is_server_error() || matches!(status.as_u16(), 429 | 408))
}

fn is_retryable_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 408 | 429 | 500 | 502 | 503 | 504)
}

fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    headers
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
}

/// True when waiting `delay` still leaves room before the metadata deadline.
fn fits(deadline: Option<Instant>, delay: Duration) -> bool {
    deadline.is_none_or(|at| Instant::now() + delay < at)
}

#[cfg(test)]
mod tests;
