//! The proxy side of the node, as far as the repository routes need it: what the node knows of
//! an upstream, and one bounded request to a candidate upstream.
//!
//! The routes depend on [`Upstreams`] and not on the format engine: they hold the policy (who
//! may ask, what is answered, what is recorded) and the engine holds the outbound request.
//!
//! [`status_of`] renders `UpstreamStatus` of the contract. It says only what is known. The manual
//! block is stored with the repository, so every node reports it alike. Everything else is the
//! circuit breaker of the upstream host on the node that answers: another node may know more or
//! less, a restart forgets it, and a host this node never asked is `unknown`, not `ok`.

use async_trait::async_trait;
use rustryx_core::model::{ProxyConfig, RepoFormat};
use rustryx_format_core::proxy::breaker::{BreakerState, BreakerView};
use rustryx_format_core::proxy::probe::{ProbeAnswer, UpstreamProbe};
use rustryx_format_core::{FormatEngine, UpstreamError};
use serde::Serialize;
use time::OffsetDateTime;

/// What the repository routes ask of the proxy side of the node.
#[async_trait]
pub trait Upstreams: Send + Sync {
    /// What this node learned about the host of `remote_url` from the requests it sent there.
    /// `None` when it sent none.
    fn health(&self, remote_url: &str) -> Option<BreakerView>;

    /// Whether the node serves proxy repositories of this format.
    fn serves(&self, format: RepoFormat) -> bool;

    /// One request to a candidate upstream, under the rules of proxy traffic and without its
    /// retries and its circuit breaker.
    ///
    /// # Errors
    /// What kept the request from being answered. An HTTP error status is an answer.
    async fn probe(&self, probe: &UpstreamProbe) -> Result<ProbeAnswer, UpstreamError>;
}

#[async_trait]
impl Upstreams for FormatEngine {
    fn health(&self, remote_url: &str) -> Option<BreakerView> {
        self.upstream_health(remote_url)
    }

    fn serves(&self, format: RepoFormat) -> bool {
        self.registry().get(format).is_some()
    }

    async fn probe(&self, probe: &UpstreamProbe) -> Result<ProbeAnswer, UpstreamError> {
        self.probe_upstream(probe).await
    }
}

/// `UpstreamStatus` of the contract. It names no host and repeats no upstream text, so every
/// caller who sees the repository may read it.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(in crate::wiring) struct UpstreamStatus {
    state: &'static str,
    #[serde(with = "rustryx_core::rfc3339::option")]
    blocked_until: Option<OffsetDateTime>,
    /// Always `null`: the breaker counts failures and keeps no code of them.
    last_error_code: Option<&'static str>,
    #[serde(with = "rustryx_core::rfc3339::option")]
    last_checked_at: Option<OffsetDateTime>,
    circuit: &'static str,
}

/// The status of the upstream of a proxy. `health` is what the breaker of its host says now.
pub(super) fn status_of(
    proxy: &ProxyConfig,
    health: Option<BreakerView>,
    now: OffsetDateTime,
) -> UpstreamStatus {
    let circuit = health.map_or(BreakerState::Closed, |view| view.state);
    let last = health.and_then(|view| view.last);
    let state = if proxy.blocked {
        "blocked"
    } else {
        match (circuit, last) {
            (BreakerState::Open, _) => "auto_blocked",
            (BreakerState::HalfOpen, _) | (BreakerState::Closed, Some((_, false))) => "degraded",
            (BreakerState::Closed, Some((_, true))) => "ok",
            (BreakerState::Closed, None) => "unknown",
        }
    };
    // A manual block has no end. While it holds, the pause of the breaker ends nothing either.
    let pause = health
        .and_then(|view| view.open_for)
        .filter(|_| !proxy.blocked);
    UpstreamStatus {
        state,
        blocked_until: pause.map(|left| now + left),
        last_error_code: None,
        last_checked_at: last.map(|(ago, _)| now - ago),
        circuit: match circuit {
            BreakerState::Closed => "closed",
            BreakerState::HalfOpen => "half_open",
            BreakerState::Open => "open",
        },
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use time::macros::datetime;

    use super::*;

    const NOW: OffsetDateTime = datetime!(2026-10-24 10:00:00 UTC);

    fn view(state: BreakerState, open_for: Option<u64>, last: Option<(u64, bool)>) -> BreakerView {
        BreakerView {
            state,
            open_for: open_for.map(Duration::from_secs),
            last: last.map(|(ago, ok)| (Duration::from_secs(ago), ok)),
        }
    }

    fn status(blocked: bool, health: Option<BreakerView>) -> serde_json::Value {
        let mut proxy = ProxyConfig::new("https://upstream.example/");
        proxy.blocked = blocked;
        serde_json::to_value(status_of(&proxy, health, NOW)).expect("json")
    }

    #[test]
    fn says_unknown_and_not_ok_about_a_host_that_was_never_asked() {
        let never = status(false, None);
        let expected = serde_json::json!({
            "state": "unknown",
            "blocked_until": null,
            "last_error_code": null,
            "last_checked_at": null,
            "circuit": "closed",
        });
        assert_eq!(never, expected);
        let untold = status(false, Some(view(BreakerState::Closed, None, None)));
        assert_eq!(untold, expected);
    }

    #[test]
    fn reads_the_state_from_the_breaker_of_the_host() {
        let fine = status(
            false,
            Some(view(BreakerState::Closed, None, Some((5, true)))),
        );
        assert_eq!(fine["state"], "ok");
        assert_eq!(fine["last_checked_at"], "2026-10-24T09:59:55Z");
        assert_eq!(fine["circuit"], "closed");

        let failing = status(
            false,
            Some(view(BreakerState::Closed, None, Some((1, false)))),
        );
        assert_eq!(failing["state"], "degraded");
        assert_eq!(failing["circuit"], "closed");

        let open = view(BreakerState::Open, Some(20), Some((10, false)));
        let refused = status(false, Some(open));
        assert_eq!(refused["state"], "auto_blocked");
        assert_eq!(refused["blocked_until"], "2026-10-24T10:00:20Z");
        assert_eq!(refused["last_checked_at"], "2026-10-24T09:59:50Z");
        assert_eq!(refused["circuit"], "open");

        let probing = view(BreakerState::HalfOpen, None, Some((40, false)));
        let trying = status(false, Some(probing));
        assert_eq!(trying["state"], "degraded");
        assert!(trying["blocked_until"].is_null());
        assert_eq!(trying["circuit"], "half_open");
    }

    #[test]
    fn the_manual_block_wins_and_has_no_end() {
        let open = view(BreakerState::Open, Some(20), Some((10, false)));
        let blocked = status(true, Some(open));
        assert_eq!(blocked["state"], "blocked");
        assert!(blocked["blocked_until"].is_null());
        assert_eq!(
            blocked["circuit"], "open",
            "the breaker is reported as it is"
        );
        assert_eq!(blocked["last_checked_at"], "2026-10-24T09:59:50Z");
        assert_eq!(status(true, None)["state"], "blocked");
        assert!(status(true, None)["last_error_code"].is_null());
    }
}
