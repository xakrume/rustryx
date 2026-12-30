//! A probe of a candidate upstream: one bounded request, for an administrator who is about to
//! save a proxy repository.
//!
//! It is not proxy traffic, so it does not go through [`UpstreamExecutor::execute`]: nothing is
//! retried (the answer must say what one request met), nothing is counted per repository (there
//! is no repository yet, and a made up one would leave a metrics series and a concurrency entry
//! behind for every probe), and the circuit breaker of the host neither refuses the probe nor
//! learns from it (repositories that really use the host share that breaker).
//!
//! What it shares with proxy traffic is everything that makes an outbound request safe: the URL
//! policy on the first URL and on every redirect, the client with its guarded resolver and its
//! connect timeout, and the rule that credentials stay on the origin they were given for
//! ([`super::redirect`]).
//!
//! Probes are few and cheap, and an administrator can start many: a small cap for the whole node
//! and one time budget for the wait for a slot and the request together keep them that way.

use std::time::Duration;

use http::{HeaderMap, Method, StatusCode};
use rustryx_core::model::UpstreamAuth;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use url::Url;

use super::executor::UpstreamExecutor;
use super::redirect::{HopBudget, Outbound, send_following_redirects};
use super::upstream::UpstreamError;

/// Limits of the probes of one node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeConfig {
    /// The time one probe may take in all: the wait for a slot, every redirect, the answer.
    pub total: Duration,
    /// Probes that run at the same time on this node.
    pub max_concurrent: usize,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            total: Duration::from_secs(10),
            max_concurrent: 4,
        }
    }
}

/// The request of a probe.
#[derive(Debug, Clone)]
pub struct UpstreamProbe {
    /// `GET` or `HEAD`.
    pub method: Method,
    /// The address to ask.
    pub url: Url,
    /// Request headers without credentials.
    pub headers: HeaderMap,
    /// Basic credentials, sent only to the origin of `url`. Redacted in `Debug`.
    pub credentials: Option<UpstreamAuth>,
}

/// What the upstream answered, after redirects. The body is not read.
#[derive(Debug, Clone)]
pub struct ProbeAnswer {
    /// Final status.
    pub status: StatusCode,
    /// Final response headers.
    pub headers: HeaderMap,
}

/// Runs probes within the limits of the node.
pub(crate) struct Prober {
    config: ProbeConfig,
    permits: Semaphore,
}

impl Prober {
    pub(crate) fn new(config: ProbeConfig) -> Self {
        Self {
            config,
            permits: Semaphore::new(config.max_concurrent.max(1)),
        }
    }

    /// Sends the probe once through the client and the policy of `executor`.
    ///
    /// Cancel safe: dropping the future frees the slot and aborts the request.
    ///
    /// # Errors
    /// `Blocked` when the policy or the guarded resolver refuses the URL or a redirect,
    /// `Timeout` when the budget ends first, `Overloaded` when no slot came free within it, and
    /// what the client reports otherwise. An HTTP error status is an answer, not an error.
    pub(crate) async fn run(
        &self,
        executor: &UpstreamExecutor,
        probe: &UpstreamProbe,
    ) -> Result<ProbeAnswer, UpstreamError> {
        let policy = executor.policy();
        policy
            .check_url(&probe.url)
            .map_err(UpstreamError::Blocked)?;
        let deadline = Instant::now() + self.config.total;
        let Ok(Ok(_slot)) = tokio::time::timeout_at(deadline, self.permits.acquire()).await else {
            return Err(UpstreamError::Overloaded);
        };
        let outbound = Outbound {
            method: &probe.method,
            url: &probe.url,
            headers: &probe.headers,
            credentials: probe.credentials.as_ref(),
        };
        let budget = HopBudget {
            deadline: Some(deadline),
            idle: self.config.total,
        };
        let response =
            send_following_redirects(executor.client(), policy, &outbound, budget).await?;
        // The body is dropped unread: the status and the headers are the whole answer.
        Ok(ProbeAnswer {
            status: response.status,
            headers: response.headers,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use http::header;
    use rustryx_core::Secret;

    use super::*;
    use crate::proxy::executor::ExecutorConfig;
    use crate::proxy::ssrf::{HostAllowlist, HostPattern, UpstreamUrlPolicy, UrlRejection};
    use crate::proxy::upstream::TimeoutPhase;
    use crate::testing::{FakeUpstream, Reply};

    fn executor(fake: &Arc<FakeUpstream>) -> UpstreamExecutor {
        let policy = UpstreamUrlPolicy {
            hosts: HostAllowlist::Only(vec![
                HostPattern::parse("up.example").unwrap(),
                HostPattern::parse("cdn.example").unwrap(),
            ]),
            ..UpstreamUrlPolicy::default()
        };
        let mut config = ExecutorConfig::default();
        config.breaker.min_requests = 2;
        UpstreamExecutor::new(fake.clone(), Arc::new(policy), config)
    }

    fn prober() -> Prober {
        Prober::new(ProbeConfig {
            total: Duration::from_secs(5),
            max_concurrent: 1,
        })
    }

    fn probe(url: &str) -> UpstreamProbe {
        UpstreamProbe {
            method: Method::GET,
            url: Url::parse(url).unwrap(),
            headers: HeaderMap::new(),
            credentials: None,
        }
    }

    fn with_password(url: &str) -> UpstreamProbe {
        UpstreamProbe {
            credentials: Some(UpstreamAuth {
                username: "svc".into(),
                password: Secret::new("s3cret"),
            }),
            ..probe(url)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_upstream_is_asked_once_and_its_status_is_the_answer() {
        for code in [500_u16, 503, 429, 404, 401] {
            let fake = FakeUpstream::new();
            fake.route("/a", vec![Reply::status(code)]);
            let answer = prober()
                .run(&executor(&fake), &probe("https://up.example/a"))
                .await
                .unwrap();
            assert_eq!(answer.status.as_u16(), code);
            assert_eq!(fake.calls(), 1, "status {code}: no retry");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_connect_failure_is_not_retried() {
        let fake = FakeUpstream::new();
        fake.route(
            "/a",
            vec![Reply::error(UpstreamError::Connect("refused".into()))],
        );
        let error = prober()
            .run(&executor(&fake), &probe("https://up.example/a"))
            .await
            .unwrap_err();
        assert!(matches!(error, UpstreamError::Connect(_)));
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn must_not_send_anything_to_an_address_the_policy_refuses() {
        let fake = FakeUpstream::new();
        let exec = executor(&fake);
        for url in [
            "https://127.0.0.1/a",
            "https://10.0.0.8/a",
            "https://169.254.169.254/latest/meta-data",
            "http://up.example/a",
            "https://evil.example/a",
            "https://user:secret@up.example/a",
        ] {
            let error = prober().run(&exec, &probe(url)).await.unwrap_err();
            assert!(matches!(error, UpstreamError::Blocked(_)), "{url}");
        }
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn must_not_follow_a_redirect_to_a_private_address() {
        let fake = FakeUpstream::new();
        fake.route("/a", vec![Reply::redirect(302, "https://10.0.0.8/x")]);
        // Any public host is allowed here, so the refusal is the address and not the name.
        let policy = Arc::new(UpstreamUrlPolicy::any_public());
        let exec = UpstreamExecutor::new(fake.clone(), policy, ExecutorConfig::default());
        let error = prober()
            .run(&exec, &probe("https://up.example/a"))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            UpstreamError::Blocked(UrlRejection::ForbiddenAddress { .. })
        ));
        assert_eq!(fake.calls(), 1, "the refused hop is not requested");
    }

    #[tokio::test(start_paused = true)]
    async fn must_not_send_the_credentials_to_another_origin() {
        let fake = FakeUpstream::new();
        fake.route("/a", vec![Reply::redirect(302, "https://cdn.example/b")]);
        fake.route("/b", vec![Reply::ok("index")]);
        let answer = prober()
            .run(&executor(&fake), &with_password("https://up.example/a"))
            .await
            .unwrap();
        assert_eq!(answer.status, StatusCode::OK);
        let requests = fake.requests();
        assert!(requests[0].headers.contains_key(header::AUTHORIZATION));
        assert!(!requests[1].headers.contains_key(header::AUTHORIZATION));
    }

    #[tokio::test(start_paused = true)]
    async fn the_whole_probe_ends_with_its_budget() {
        let fake = FakeUpstream::new();
        fake.route("/a", vec![Reply::hang()]);
        let started = Instant::now();
        let error = prober()
            .run(&executor(&fake), &probe("https://up.example/a"))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            UpstreamError::Timeout(TimeoutPhase::Headers)
        ));
        assert_eq!(started.elapsed(), Duration::from_secs(5));
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn must_not_touch_the_breaker_of_the_host() {
        let fake = FakeUpstream::new();
        fake.route("/a", vec![Reply::status(500)]);
        let exec = executor(&fake);
        for _ in 0..10 {
            prober()
                .run(&exec, &probe("https://up.example/a"))
                .await
                .unwrap();
        }
        assert!(
            exec.breaker_for_host("up.example:443").is_none(),
            "ten failed probes created no breaker, so none can open"
        );
        assert_eq!(fake.calls(), 10);
    }

    #[tokio::test(start_paused = true)]
    async fn a_probe_that_gets_no_slot_within_the_budget_is_refused_unsent() {
        let fake = FakeUpstream::new();
        fake.route("/a", vec![Reply::ok("x")]);
        let exec = executor(&fake);
        let prober = prober();
        let held = prober.permits.acquire().await.unwrap();
        let error = prober
            .run(&exec, &probe("https://up.example/a"))
            .await
            .unwrap_err();
        assert!(matches!(error, UpstreamError::Overloaded));
        assert_eq!(fake.calls(), 0);
        drop(held);
        assert!(
            prober
                .run(&exec, &probe("https://up.example/a"))
                .await
                .is_ok()
        );
    }
}
