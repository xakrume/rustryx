//! Tests of the executor: retries, timeouts, redirects, the concurrency cap, the breaker and
//! the manual block.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::HeaderValue;

use super::*;
use crate::proxy::ssrf::HostAllowlist;
use crate::testing::{FakeUpstream, Reply};
use rustryx_core::Secret;

fn policy() -> Arc<UpstreamUrlPolicy> {
    Arc::new(UpstreamUrlPolicy {
        hosts: HostAllowlist::Only(vec![
            crate::proxy::ssrf::HostPattern::parse("up.example").unwrap(),
            crate::proxy::ssrf::HostPattern::parse("cdn.example").unwrap(),
        ]),
        ..UpstreamUrlPolicy::default()
    })
}

fn config() -> ExecutorConfig {
    ExecutorConfig {
        retry: RetryPolicy {
            max_attempts: 3,
            base_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(100),
            jitter: false,
        },
        permit_wait: Duration::from_millis(200),
        ..ExecutorConfig::default()
    }
}

fn executor(fake: &Arc<FakeUpstream>) -> UpstreamExecutor {
    UpstreamExecutor::new(fake.clone(), policy(), config())
}

fn call(url: &str) -> UpstreamCall {
    UpstreamCall {
        repository: RepositoryId::generate(),
        repo_name: "repo".into(),
        max_concurrent: 4,
        blocked: false,
        method: Method::GET,
        url: Url::parse(url).unwrap(),
        headers: HeaderMap::new(),
        credentials: None,
        class: CallClass::Data,
    }
}

async fn drain(result: UpstreamResult) -> Result<Vec<u8>, UpstreamError> {
    let mut body = result.body;
    let mut out = Vec::new();
    while let Some(chunk) = body.next().await {
        out.extend_from_slice(&chunk?);
    }
    Ok(out)
}

#[tokio::test]
async fn returns_the_body_of_a_successful_call() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::ok("hello")]);
    let result = executor(&fake)
        .execute(call("https://up.example/a"))
        .await
        .unwrap();
    assert_eq!(result.status, StatusCode::OK);
    assert_eq!(drain(result).await.unwrap(), b"hello");
    assert_eq!(fake.calls(), 1);
}

#[tokio::test]
async fn must_not_call_upstream_for_a_blocked_url() {
    let fake = FakeUpstream::new();
    let exec = executor(&fake);
    for url in [
        "https://evil.example/a",
        "http://up.example/a",
        "https://127.0.0.1/a",
        "https://169.254.169.254/latest/meta-data",
    ] {
        let error = exec.execute(call(url)).await.unwrap_err();
        assert!(matches!(error, UpstreamError::Blocked(_)), "{url}");
    }
    assert_eq!(fake.calls(), 0);
}

#[tokio::test]
async fn must_not_send_or_count_anything_for_a_manually_blocked_repository() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::ok("hello")]);
    let exec = executor(&fake);
    // A URL the policy refuses as well: the block is answered first, so the refusal that
    // is audited as an attack is never reached.
    for url in ["https://up.example/a", "https://127.0.0.1/a"] {
        let mut blocked = call(url);
        blocked.blocked = true;
        blocked.max_concurrent = 1;
        let error = exec.execute(blocked).await.unwrap_err();
        assert!(matches!(error, UpstreamError::ManualBlock), "{url}");
    }
    assert_eq!(fake.calls(), 0);
    assert!(
        exec.breaker_for_host("up.example:443").is_none(),
        "a blocked call does not reach the breaker"
    );
    assert!(exec.permits.is_empty(), "nor the concurrency cap");
}

#[test]
fn a_call_takes_the_block_the_cap_and_the_credentials_from_the_repository() {
    use rustryx_core::ids::BlobStoreId;
    use rustryx_core::model::{RepoFormat, RepoType};
    use rustryx_core::names::RepoName;
    let repository = Repository::new(
        RepositoryId::generate(),
        RepoName::parse("mirror").unwrap(),
        RepoFormat::Raw,
        RepoType::Proxy,
        BlobStoreId::generate(),
        time::OffsetDateTime::UNIX_EPOCH,
    );
    let mut config = ProxyConfig::new("https://up.example");
    config.blocked = true;
    config.max_concurrent_upstream = 3;
    config.auth = Some(UpstreamAuth {
        username: "svc".into(),
        password: Secret::new("s3cret"),
    });
    let url = Url::parse("https://up.example/a").unwrap();
    let call = UpstreamCall::new(&repository, &config, Method::GET, url, CallClass::Data);
    assert!(call.blocked);
    assert_eq!(call.max_concurrent, 3);
    assert_eq!(call.repository, repository.id);
    assert_eq!(call.repo_name, "mirror");
    assert!(call.credentials.is_some());
    assert!(call.without_credentials().credentials.is_none());
}

#[tokio::test(start_paused = true)]
async fn retries_idempotent_requests_at_most_three_times() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::status(503)]);
    let result = executor(&fake)
        .execute(call("https://up.example/a"))
        .await
        .unwrap();
    assert_eq!(result.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(fake.calls(), 3, "one try and two retries, never more");
}

#[tokio::test(start_paused = true)]
async fn recovers_when_a_retry_succeeds() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::status(502), Reply::ok("ok")]);
    let result = executor(&fake)
        .execute(call("https://up.example/a"))
        .await
        .unwrap();
    assert_eq!(result.status, StatusCode::OK);
    assert_eq!(fake.calls(), 2);
}

#[tokio::test(start_paused = true)]
async fn retries_connect_errors_and_header_timeouts() {
    let fake = FakeUpstream::new();
    fake.route(
        "/a",
        vec![
            Reply::error(UpstreamError::Connect("refused".into())),
            Reply::error(UpstreamError::Timeout(TimeoutPhase::Headers)),
            Reply::ok("late"),
        ],
    );
    let result = executor(&fake)
        .execute(call("https://up.example/a"))
        .await
        .unwrap();
    assert_eq!(drain(result).await.unwrap(), b"late");
    assert_eq!(fake.calls(), 3);
}

#[tokio::test(start_paused = true)]
async fn must_not_retry_non_idempotent_methods() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::status(503)]);
    let mut post = call("https://up.example/a");
    post.method = Method::POST;
    let result = executor(&fake).execute(post).await.unwrap();
    assert_eq!(result.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(fake.calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn must_not_retry_client_errors_other_than_408_and_429() {
    for (code, calls) in [
        (404u16, 1usize),
        (400, 1),
        (403, 1),
        (401, 1),
        (429, 3),
        (408, 3),
    ] {
        let fake = FakeUpstream::new();
        fake.route("/a", vec![Reply::status(code)]);
        executor(&fake)
            .execute(call("https://up.example/a"))
            .await
            .unwrap();
        assert_eq!(fake.calls(), calls, "status {code}");
    }
}

#[tokio::test(start_paused = true)]
async fn must_not_retry_a_policy_refusal() {
    let fake = FakeUpstream::new();
    fake.route(
        "/a",
        vec![Reply::error(UpstreamError::Blocked(
            crate::proxy::ssrf::UrlRejection::NoHost,
        ))],
    );
    let error = executor(&fake)
        .execute(call("https://up.example/a"))
        .await
        .unwrap_err();
    assert!(matches!(error, UpstreamError::Blocked(_)));
    assert_eq!(fake.calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn honours_retry_after_but_caps_it() {
    let fake = FakeUpstream::new();
    fake.route(
        "/a",
        vec![
            Reply::status(429).header("retry-after", "3600"),
            Reply::ok("x"),
        ],
    );
    let started = Instant::now();
    executor(&fake)
        .execute(call("https://up.example/a"))
        .await
        .unwrap();
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(100),
        "Retry-After raises the delay to the cap"
    );
    assert!(
        waited < Duration::from_secs(1),
        "but never beyond max_delay: {waited:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn times_out_when_headers_never_arrive() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::hang()]);
    let mut cfg = config();
    cfg.retry.max_attempts = 1;
    let exec = UpstreamExecutor::new(fake.clone(), policy(), cfg);
    let error = exec
        .execute(call("https://up.example/a"))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        UpstreamError::Timeout(TimeoutPhase::Headers)
    ));
}

#[tokio::test(start_paused = true)]
async fn metadata_calls_have_a_total_budget_data_calls_only_an_idle_window() {
    let fake = FakeUpstream::new();
    // 10 chunks, 20 s apart: 200 s in total, never idle for more than 20 s.
    fake.route(
        "/slow",
        vec![Reply::ok(vec![b'x'; 10]).chunked(1, Duration::from_secs(20))],
    );
    let data = executor(&fake)
        .execute(call("https://up.example/slow"))
        .await
        .unwrap();
    assert_eq!(
        drain(data).await.unwrap().len(),
        10,
        "a data stream has no total ceiling"
    );

    let mut meta = call("https://up.example/slow");
    meta.class = CallClass::Metadata;
    let result = executor(&fake).execute(meta).await.unwrap();
    let error = drain(result).await.unwrap_err();
    assert!(matches!(error, UpstreamError::Timeout(TimeoutPhase::Total)));
}

#[tokio::test(start_paused = true)]
async fn stalled_data_stream_fails_after_the_idle_window() {
    let fake = FakeUpstream::new();
    fake.route(
        "/stall",
        vec![Reply::ok(vec![b'x'; 4]).chunked(2, Duration::from_secs(61))],
    );
    let result = executor(&fake)
        .execute(call("https://up.example/stall"))
        .await
        .unwrap();
    let error = drain(result).await.unwrap_err();
    assert!(matches!(error, UpstreamError::Timeout(TimeoutPhase::Idle)));
}

#[tokio::test(start_paused = true)]
async fn follows_validated_redirects_and_drops_credentials_across_origins() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::redirect(302, "https://cdn.example/blob")]);
    fake.route("/blob", vec![Reply::ok("data")]);
    let mut with_auth = call("https://up.example/a");
    with_auth.credentials = Some(UpstreamAuth {
        username: "svc".into(),
        password: Secret::new("s3cret"),
    });
    let result = executor(&fake).execute(with_auth).await.unwrap();
    assert_eq!(drain(result).await.unwrap(), b"data");
    let requests = fake.requests();
    assert!(requests[0].headers.contains_key(header::AUTHORIZATION));
    assert!(
        !requests[1].headers.contains_key(header::AUTHORIZATION),
        "must_not_send credentials to another origin"
    );
}

#[tokio::test(start_paused = true)]
async fn must_not_forward_format_set_credentials_to_another_origin() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::redirect(302, "https://cdn.example/blob")]);
    fake.route("/blob", vec![Reply::ok("data")]);
    let mut with_token = call("https://up.example/a");
    with_token.headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer registry-token"),
    );
    with_token
        .headers
        .insert(header::COOKIE, HeaderValue::from_static("s=1"));
    with_token
        .headers
        .insert(header::ACCEPT, HeaderValue::from_static("application/json"));
    executor(&fake).execute(with_token).await.unwrap();
    let requests = fake.requests();
    assert!(requests[0].headers.contains_key(header::AUTHORIZATION));
    assert!(!requests[1].headers.contains_key(header::AUTHORIZATION));
    assert!(!requests[1].headers.contains_key(header::COOKIE));
    assert!(
        requests[1].headers.contains_key(header::ACCEPT),
        "harmless headers are kept"
    );
}

#[tokio::test(start_paused = true)]
async fn keeps_credentials_on_same_origin_redirects() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::redirect(301, "/b")]);
    fake.route("/b", vec![Reply::ok("same")]);
    let mut with_auth = call("https://up.example/a");
    with_auth.credentials = Some(UpstreamAuth {
        username: "svc".into(),
        password: Secret::new("s3cret"),
    });
    executor(&fake).execute(with_auth).await.unwrap();
    let requests = fake.requests();
    let header = requests[1].headers.get(header::AUTHORIZATION).unwrap();
    assert!(header.is_sensitive());
    assert_eq!(
        header.to_str().unwrap(),
        format!("Basic {}", STANDARD.encode("svc:s3cret"))
    );
}

#[tokio::test(start_paused = true)]
async fn must_not_follow_redirects_to_unlisted_hosts_or_internal_addresses() {
    for target in [
        "https://evil.example/x",
        "http://cdn.example/x",
        "https://127.0.0.1/x",
        "https://169.254.169.254/latest",
    ] {
        let fake = FakeUpstream::new();
        fake.route("/a", vec![Reply::redirect(302, target)]);
        let error = executor(&fake)
            .execute(call("https://up.example/a"))
            .await
            .unwrap_err();
        assert!(matches!(error, UpstreamError::Blocked(_)), "{target}");
        assert_eq!(
            fake.calls(),
            1,
            "the blocked hop must not be requested: {target}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn must_not_follow_more_than_three_redirects() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::redirect(302, "/b")]);
    fake.route("/b", vec![Reply::redirect(302, "/c")]);
    fake.route("/c", vec![Reply::redirect(302, "/d")]);
    fake.route("/d", vec![Reply::redirect(302, "/e")]);
    fake.route("/e", vec![Reply::ok("too far")]);
    let error = executor(&fake)
        .execute(call("https://up.example/a"))
        .await
        .unwrap_err();
    assert!(matches!(error, UpstreamError::TooManyRedirects));
    assert_eq!(fake.calls(), 4);
}

#[tokio::test(start_paused = true)]
async fn a_redirect_without_location_is_a_protocol_error() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::status(302)]);
    let error = executor(&fake)
        .execute(call("https://up.example/a"))
        .await
        .unwrap_err();
    assert!(matches!(error, UpstreamError::Protocol(_)));
}

#[tokio::test(start_paused = true)]
async fn the_concurrency_cap_answers_overloaded_instead_of_queueing_forever() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::ok("x")]);
    let exec = executor(&fake);
    let repository = RepositoryId::generate();
    let mut first = call("https://up.example/a");
    first.repository = repository;
    first.max_concurrent = 1;
    let held = exec.execute(first.clone()).await.unwrap();
    let error = exec.execute(first.clone()).await.unwrap_err();
    assert!(matches!(error, UpstreamError::Overloaded));
    // Releasing the body releases the permit.
    drop(held);
    assert!(exec.execute(first).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn must_not_hold_the_permit_while_backing_off() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::status(503), Reply::ok("x")]);
    let mut cfg = config();
    cfg.retry.base_delay = Duration::from_secs(1);
    cfg.retry.max_delay = Duration::from_secs(1);
    let exec = Arc::new(UpstreamExecutor::new(fake.clone(), policy(), cfg));
    let repository = RepositoryId::generate();
    let mut c = call("https://up.example/a");
    c.repository = repository;
    c.max_concurrent = 1;
    let first = tokio::spawn({
        let exec = Arc::clone(&exec);
        let c = c.clone();
        async move { exec.execute(c).await.map(|r| r.status) }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The first call is now sleeping between attempts. Its permit must be free.
    let mut other = c.clone();
    other.url = Url::parse("https://up.example/other").unwrap();
    fake.route("/other", vec![Reply::ok("y")]);
    assert!(exec.execute(other).await.is_ok());
    assert_eq!(first.await.unwrap().unwrap(), StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn breaker_opens_after_repeated_failures_and_stops_calling_upstream() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::status(500)]);
    let mut cfg = config();
    cfg.retry.max_attempts = 1;
    cfg.breaker.min_requests = 4;
    let exec = UpstreamExecutor::new(fake.clone(), policy(), cfg);
    for _ in 0..4 {
        exec.execute(call("https://up.example/a")).await.unwrap();
    }
    let before = fake.calls();
    let error = exec
        .execute(call("https://up.example/a"))
        .await
        .unwrap_err();
    assert!(matches!(error, UpstreamError::CircuitOpen));
    assert_eq!(
        fake.calls(),
        before,
        "an open breaker sends nothing upstream"
    );
    assert!(exec.breaker_for_host("up.example:443").is_some());
    // After the pause one probe goes out and a success closes the breaker.
    tokio::time::sleep(Duration::from_secs(31)).await;
    fake.route("/a", vec![Reply::ok("back")]);
    assert!(exec.execute(call("https://up.example/a")).await.is_ok());
    assert!(exec.execute(call("https://up.example/a")).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn not_found_does_not_count_as_an_upstream_failure() {
    let fake = FakeUpstream::new();
    fake.route("/a", vec![Reply::status(404)]);
    let mut cfg = config();
    cfg.breaker.min_requests = 2;
    let exec = UpstreamExecutor::new(fake.clone(), policy(), cfg);
    for _ in 0..10 {
        assert_eq!(
            exec.execute(call("https://up.example/a"))
                .await
                .unwrap()
                .status,
            404
        );
    }
    assert_eq!(fake.calls(), 10);
}

#[test]
fn backoff_is_exponential_capped_and_jittered_within_bounds() {
    let policy = RetryPolicy {
        max_attempts: 3,
        base_delay: Duration::from_millis(100),
        max_delay: Duration::from_millis(350),
        jitter: false,
    };
    assert_eq!(
        policy.delay_before_retry(1, None),
        Duration::from_millis(100)
    );
    assert_eq!(
        policy.delay_before_retry(2, None),
        Duration::from_millis(200)
    );
    assert_eq!(
        policy.delay_before_retry(3, None),
        Duration::from_millis(350)
    );
    assert_eq!(
        policy.delay_before_retry(30, None),
        Duration::from_millis(350)
    );
    let jittered = RetryPolicy {
        jitter: true,
        ..policy
    };
    for _ in 0..200 {
        assert!(jittered.delay_before_retry(2, None) <= Duration::from_millis(200));
    }
    assert_eq!(
        policy.delay_before_retry(1, Some(Duration::from_secs(1))),
        Duration::from_millis(350)
    );
}

#[test]
fn defaults_match_the_normative_numbers() {
    let c = ExecutorConfig::default();
    assert_eq!(c.metadata_timeout, Duration::from_secs(30));
    assert_eq!(c.idle_timeout, Duration::from_secs(60));
    assert_eq!(c.retry.max_attempts, 3);
}

#[test]
fn host_key_includes_port() {
    assert_eq!(
        host_key(&Url::parse("https://Up.Example/x").unwrap()),
        "up.example:443"
    );
    assert_eq!(
        host_key(&Url::parse("http://up.example:8080/x").unwrap()),
        "up.example:8080"
    );
}
