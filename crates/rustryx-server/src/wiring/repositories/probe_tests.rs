//! `POST /api/v1/upstream-checks` as an administrator, over an engine whose upstream is scripted.
//! Who may call it is tested over the authorizer of the node (`projects_tests`).

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use http::StatusCode;
use rustryx_core::error::BlobError;
use rustryx_core::ids::BlobStoreId;
use rustryx_core::ports::{BlobStore, SystemClock};
use rustryx_format_core::context::{BlobStoreRegistry, Ports};
use rustryx_format_core::proxy::probe::ProbeConfig;
use rustryx_format_core::proxy::ssrf::{HostResolver, UpstreamUrlPolicy};
use rustryx_format_core::proxy::upstream::ReqwestClientConfig;
use rustryx_format_core::testing::{FakeUpstream, Reply};
use rustryx_format_core::{FormatEngine, UpstreamError};
use rustryx_testkit::{MemAuditSink, MemBlobStore, MemStore};
use serde_json::{Value, json};

use super::edit_tests::fields;
use super::tests::{Gate, router_over, router_with};
use super::{RepoHttp, RepositoriesModule};
use crate::wiring::formats;
use crate::wiring::if_match::test_client::{Answer, send};

const URI: &str = "/api/v1/upstream-checks";
const SECRET: &str = "marker-password";
/// `reader:marker-password`.
const BASIC: &str = "Basic cmVhZGVyOm1hcmtlci1wYXNzd29yZA==";
const BUDGET: Duration = Duration::from_secs(5);
const BEARER: &str = r#"Bearer realm="https://auth.example/token",service="registry""#;

struct OneStore(Arc<MemBlobStore>);

#[async_trait]
impl BlobStoreRegistry for OneStore {
    async fn store_by_id(&self, _: BlobStoreId) -> Result<Arc<dyn BlobStore>, BlobError> {
        Ok(Arc::clone(&self.0) as Arc<dyn BlobStore>)
    }
}

struct Node {
    app: Router,
    store: MemStore,
    upstream: Arc<FakeUpstream>,
    engine: FormatEngine,
}

/// A node whose engine sends to a scripted upstream, under the policy of an internet upstream.
fn scripted() -> Node {
    node_with(None)
}

/// With `real`, the engine sends through the real client and that configuration of it.
fn node_with(real: Option<ReqwestClientConfig>) -> Node {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let upstream = FakeUpstream::new();
    let ports = Ports::from_store(
        Arc::new(store.clone()),
        Arc::new(Gate),
        Arc::new(MemAuditSink::new()),
        Arc::new(SystemClock),
        Arc::new(OneStore(Arc::new(MemBlobStore::new()))),
    );
    let limits = ProbeConfig {
        total: BUDGET,
        max_concurrent: 1,
    };
    let engine = FormatEngine::builder(ports, formats::registry().expect("formats"))
        .url_policy(UpstreamUrlPolicy::any_public())
        .probe_config(limits);
    let engine = match real {
        Some(client) => engine.client_config(client),
        None => engine.upstream_client(upstream.clone()),
    };
    let engine = engine.build().expect("engine");
    let module = RepositoriesModule::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        Arc::new(Gate),
        Arc::new(store.audit_sink()),
        Arc::new(SystemClock),
        RepoHttp {
            base_url: None,
            require_https: false,
            anonymous_enabled: false,
            upstream: UpstreamUrlPolicy::any_public(),
        },
    )
    .with_upstreams(Arc::new(engine.clone()));
    Node {
        app: router_with(Arc::new(module)),
        store,
        upstream,
        engine,
    }
}

async fn check(node: &Node, format: &str, remote_url: &str) -> Answer {
    let body = json!({ "format": format, "remote_url": remote_url });
    send(&node.app, "POST", URI, None, Some(&body)).await
}

async fn check_as_reader(node: &Node, format: &str, remote_url: &str) -> Answer {
    let auth = json!({ "username": "reader", "password": SECRET });
    let body = json!({ "format": format, "remote_url": remote_url, "auth": auth });
    send(&node.app, "POST", URI, None, Some(&body)).await
}

/// `ok`, `http_status`, `error_code` and `rule` of a probe that was answered with 200.
fn outcome(answer: &Answer) -> (bool, Value, Value, Value) {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let body = &answer.body;
    let keys: Vec<&String> = body.as_object().expect("object").keys().collect();
    let expected = ["error_code", "http_status", "latency_ms", "ok", "rule"];
    assert_eq!(keys, expected, "{body}");
    (
        body["ok"].as_bool().expect("ok"),
        body["http_status"].clone(),
        body["error_code"].clone(),
        body["rule"].clone(),
    )
}

fn reached(status: u16) -> (bool, Value, Value, Value) {
    (true, json!(status), Value::Null, Value::Null)
}

fn failed(status: Option<u16>, code: &str) -> (bool, Value, Value, Value) {
    (false, json!(status), json!(code), Value::Null)
}

fn rejected(rule: &str) -> (bool, Value, Value, Value) {
    let code = json!("upstream_url_rejected");
    (false, Value::Null, code, json!(rule))
}

#[tokio::test]
async fn asks_once_for_the_index_of_the_format() {
    let cases = [
        ("maven2", "https://up.example/maven2", "/maven2/"),
        ("npm", "https://up.example/npm/", "/npm/"),
        ("pypi", "https://up.example/pypi", "/pypi/simple/"),
        ("pypi", "https://up.example/simple/", "/simple/"),
        ("docker", "https://up.example", "/v2/"),
        ("oci", "https://up.example/mirror/", "/mirror/v2/"),
        ("helm", "https://up.example/charts", "/charts/index.yaml"),
        (
            "raw",
            "https://up.example/files?token=marker#part",
            "/files/",
        ),
        ("rpm", "https://up.example/el9", "/el9/"),
        ("apt", "https://up.example/debian/", "/debian/"),
        ("apk", "https://up.example/alpine", "/alpine/"),
        ("pub", "https://up.example", "/"),
    ];
    for (format, remote, path) in cases {
        let node = scripted();
        node.upstream.route(path, vec![Reply::ok("index")]);
        let answer = check(&node, format, remote).await;
        assert_eq!(outcome(&answer), reached(200), "{format} {remote}");
        assert!(answer.body["latency_ms"].is_u64(), "{}", answer.body);
        let requests = node.upstream.requests();
        assert_eq!(requests.len(), 1, "{format}: one request");
        assert_eq!(requests[0].method, http::Method::GET, "{format}");
        assert_eq!(requests[0].url, format!("https://up.example{path}"));
        assert!(!requests[0].headers.contains_key("authorization"));
    }
}

#[tokio::test]
async fn a_failing_upstream_is_asked_once_and_never_again() {
    for status in [500_u16, 502, 503, 429, 418] {
        let node = scripted();
        node.upstream.route("/", vec![Reply::status(status)]);
        let answer = check(&node, "npm", "https://up.example/").await;
        let expected = failed(Some(status), "upstream_error");
        assert_eq!(outcome(&answer), expected, "{status}");
        assert_eq!(node.upstream.calls(), 1, "{status}: no retry");
    }
    let node = scripted();
    let refused = Reply::error(UpstreamError::Connect("marker-text".to_owned()));
    node.upstream.route("/", vec![refused]);
    let answer = check(&node, "npm", "https://up.example/").await;
    assert_eq!(outcome(&answer), failed(None, "upstream_error"));
    assert!(!answer.body.to_string().contains("marker-text"));
    assert_eq!(node.upstream.calls(), 1);
}

#[tokio::test]
async fn a_missing_index_is_fine_for_a_tree_of_files_only() {
    for format in ["raw", "maven2", "rpm", "apt", "apk"] {
        let node = scripted();
        let answer = check(&node, format, "https://up.example/tree").await;
        assert_eq!(outcome(&answer), reached(404), "{format}");
    }
    for format in ["npm", "pypi", "helm", "pub", "docker"] {
        let node = scripted();
        let answer = check(&node, format, "https://up.example/").await;
        let expected = failed(Some(404), "upstream_error");
        assert_eq!(outcome(&answer), expected, "{format}");
        assert_eq!(node.upstream.calls(), 1, "{format}");
    }
}

#[tokio::test]
async fn refused_credentials_are_reported_as_such() {
    for status in [401_u16, 403] {
        for format in ["npm", "raw", "maven2", "docker"] {
            let node = scripted();
            let path = if format == "docker" { "/v2/" } else { "/" };
            node.upstream.route(path, vec![Reply::status(status)]);
            let expected = failed(Some(status), "invalid_credentials");
            let anonymous = check(&node, format, "https://up.example/").await;
            assert_eq!(outcome(&anonymous), expected, "{format} {status}");
            let signed = check_as_reader(&node, format, "https://up.example/").await;
            assert_eq!(outcome(&signed), expected, "{format} {status}");
            assert_eq!(node.upstream.calls(), 2, "one request per check");
        }
    }
}

/// A registry answers the version check with 401 and says where a token is issued. That is how
/// a registry that works looks before the token flow, so it is no failure.
#[tokio::test]
async fn a_registry_that_asks_for_a_token_is_reachable() {
    let asks = |challenge: &str| Reply::status(401).header("www-authenticate", challenge);
    let node = scripted();
    node.upstream.route("/v2/", vec![asks(BEARER)]);
    for format in ["docker", "oci"] {
        let anonymous = check(&node, format, "https://up.example/").await;
        assert_eq!(outcome(&anonymous), reached(401), "{format}");
        let signed = check_as_reader(&node, format, "https://up.example/").await;
        assert_eq!(outcome(&signed), reached(401), "{format} with credentials");
    }

    // Basic is asked for on the request itself: without credentials the registry is reachable,
    // with credentials they were just refused.
    let node = scripted();
    node.upstream
        .route("/v2/", vec![asks("Basic realm=\"registry\"")]);
    let anonymous = check(&node, "docker", "https://up.example/").await;
    assert_eq!(outcome(&anonymous), reached(401));
    let signed = check_as_reader(&node, "docker", "https://up.example/").await;
    assert_eq!(outcome(&signed), failed(Some(401), "invalid_credentials"));

    let refused = failed(Some(401), "invalid_credentials");
    for useless in [
        "Bearer realm=\"ftp://auth.example/token\"",
        "Bearer",
        "Negotiate",
    ] {
        let node = scripted();
        node.upstream.route("/v2/", vec![asks(useless)]);
        let answer = check(&node, "docker", "https://up.example/").await;
        assert_eq!(outcome(&answer), refused, "{useless}");
    }
    // Only a registry has a token flow.
    let node = scripted();
    node.upstream.route("/", vec![asks(BEARER)]);
    let answer = check(&node, "npm", "https://up.example/").await;
    assert_eq!(outcome(&answer), refused);
}

#[tokio::test]
async fn must_not_send_anything_to_an_address_the_policy_refuses() {
    let cases = [
        ("https://127.0.0.1/", "forbidden_address"),
        ("https://10.0.0.8/x", "forbidden_address"),
        (
            "https://169.254.169.254/latest/meta-data",
            "forbidden_address",
        ),
        ("https://[::1]/", "forbidden_address"),
        ("http://up.example/", "scheme"),
        ("ftp://up.example/", "scheme"),
        ("https://user:marker-password@up.example/", "credentials"),
        ("https://user@up.example/", "credentials"),
    ];
    for (url, rule) in cases {
        let node = scripted();
        let answer = check(&node, "raw", url).await;
        assert_eq!(outcome(&answer), rejected(rule), "{url}");
        assert!(answer.body["latency_ms"].is_null(), "{url}");
        assert_eq!(node.upstream.calls(), 0, "{url}");
    }
}

#[tokio::test]
async fn must_not_follow_a_redirect_to_a_private_address() {
    let node = scripted();
    let inside = Reply::redirect(302, "https://10.0.0.8/v2/");
    node.upstream.route("/v2/", vec![inside]);
    let answer = check_as_reader(&node, "docker", "https://up.example/").await;
    assert_eq!(outcome(&answer), rejected("forbidden_address"));
    assert_eq!(node.upstream.calls(), 1, "the redirect was not followed");
}

struct Inside;

#[async_trait]
impl HostResolver for Inside {
    async fn lookup(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
        Ok(vec![IpAddr::from([10, 0, 0, 8])])
    }
}

/// The real client behind the guarded resolver: the name passes the policy, its address does not.
/// The address is never connected to.
#[tokio::test]
async fn a_name_that_resolves_to_a_private_address_is_a_rejection_and_no_connect_error() {
    let node = node_with(Some(ReqwestClientConfig {
        resolver: Arc::new(Inside),
        ..ReqwestClientConfig::default()
    }));
    let answer = check(&node, "raw", "https://inside.example.test/files").await;
    assert_eq!(outcome(&answer), rejected("forbidden_address"));
}

#[tokio::test]
async fn credentials_come_from_the_body_and_stay_on_their_origin() {
    let node = scripted();
    let elsewhere = Reply::redirect(307, "https://cdn.example/mirror/");
    node.upstream.route("/npm/", vec![elsewhere]);
    node.upstream.route("/mirror/", vec![Reply::ok("index")]);
    let answer = check_as_reader(&node, "npm", "https://up.example/npm").await;
    assert_eq!(outcome(&answer), reached(200));
    let requests = node.upstream.requests();
    assert_eq!(requests.len(), 2);
    let sent = |index: usize| {
        let value = requests[index].headers.get("authorization")?;
        value.to_str().ok().map(str::to_owned)
    };
    assert_eq!(requests[0].url, "https://up.example/npm/");
    assert_eq!(sent(0).as_deref(), Some(BASIC));
    assert_eq!(requests[1].url, "https://cdn.example/mirror/");
    assert_eq!(sent(1), None, "another origin gets no credentials");
}

#[tokio::test(start_paused = true)]
async fn an_upstream_that_does_not_answer_is_a_timeout() {
    let node = scripted();
    node.upstream.route("/", vec![Reply::hang()]);
    let answer = check(&node, "npm", "https://up.example/").await;
    assert_eq!(outcome(&answer), failed(None, "upstream_timeout"));
    let budget = u64::try_from(BUDGET.as_millis()).expect("milliseconds");
    let waited = answer.body["latency_ms"].as_u64().expect("latency");
    assert!((budget..budget + 1000).contains(&waited), "{waited} ms");
    assert_eq!(node.upstream.calls(), 1);
}

/// No free slot within the budget says nothing about the upstream, so it is not answered as a
/// probe. Probes that wait are served in turn and all have the same budget, so this needs a tie
/// that a test cannot arrange through the router: the decision is tested where it is taken.
#[test]
fn a_check_that_found_no_free_slot_is_no_statement_about_the_upstream() {
    assert!(super::probe::of_failure(&UpstreamError::Overloaded).is_none());
    let said = super::probe::of_failure(&UpstreamError::TooManyRedirects);
    assert_eq!(said, Some(("upstream_error", None)));
}

#[tokio::test]
async fn the_password_is_in_no_answer_and_no_record() {
    let node = scripted();
    node.upstream.route("/private-path/", vec![Reply::ok("i")]);
    let remote = "https://up.example:8443/private-path?key=marker-query";
    let reached = check_as_reader(&node, "raw", remote).await;
    assert!(outcome(&reached).0);
    node.upstream
        .route("/private-path/", vec![Reply::status(401)]);
    let refused = check_as_reader(&node, "raw", remote).await;
    let inside = check_as_reader(&node, "raw", "https://10.0.0.8/private-path").await;
    let wrong = json!({ "format": "raw", "remote_url": remote,
        "auth": { "username": "reader", "password": [SECRET] } });
    let invalid = send(&node.app, "POST", URI, None, Some(&wrong)).await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    assert_eq!(fields(&invalid), ["/auth/password"]);
    for answer in [&reached, &refused, &inside, &invalid] {
        let text = answer.body.to_string();
        assert!(!text.contains(SECRET), "{text}");
        assert!(!text.contains("private-path"), "{text}");
    }

    let events = node.store.audit_sink().events();
    // The request that was refused with 400 checked nothing.
    assert_eq!(events.len(), 3);
    for event in &events {
        assert_eq!(event.action, "repository.upstream_check");
        assert_eq!(event.kind, rustryx_core::audit::AuditKind::ConfigChange);
        assert_eq!(event.actor_name, "admin");
        let text = format!("{event:?}");
        for secret in [SECRET, "private-path", "marker-query", "reader"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }
    assert_eq!(events[0].target.as_deref(), Some("https://up.example:8443"));
    assert_eq!(events[0].request_id, reached.request_id);
    let detail = json!({
        "format": "raw",
        "origin": "https://up.example:8443",
        "authenticated": true,
        "ok": true,
        "http_status": 200,
        "error_code": null,
        "rule": null,
    });
    assert_eq!(events[0].detail, detail);
    assert_eq!(events[1].detail["error_code"], "invalid_credentials");
    assert_eq!(events[2].target.as_deref(), Some("https://10.0.0.8"));
    assert_eq!(events[2].detail["rule"], "forbidden_address");
}

/// Bodies that are no check, each with the field the refusal names.
fn not_checks(remote: &str) -> Vec<(Value, &'static str)> {
    let long = format!("https://up.example/{}", "a".repeat(2048));
    vec![
        (json!({ "remote_url": remote }), "/format"),
        (json!({ "format": "raw" }), "/remote_url"),
        (
            json!({ "format": "cargo", "remote_url": remote }),
            "/format",
        ),
        (json!({ "format": 7, "remote_url": remote }), "/format"),
        (
            json!({ "format": "raw", "remote_url": "not a url" }),
            "/remote_url",
        ),
        (
            json!({ "format": "raw", "remote_url": long }),
            "/remote_url",
        ),
        (json!({ "format": "raw", "remote_url": 7 }), "/remote_url"),
        (
            json!({ "format": "raw", "remote_url": remote, "name": "x" }),
            "/name",
        ),
        (
            json!({ "format": "raw", "remote_url": remote, "auth": "reader" }),
            "/auth",
        ),
        // "Keep the stored password" has no meaning here: a check never reads a stored secret.
        (
            json!({ "format": "raw", "remote_url": remote, "auth": { "username": "reader" } }),
            "/auth/password",
        ),
        (
            json!({ "format": "raw", "remote_url": remote, "auth": { "password": "p" } }),
            "/auth/username",
        ),
    ]
}

#[tokio::test]
async fn a_request_that_is_not_a_check_is_400_and_sends_nothing() {
    let node = scripted();
    let remote = "https://up.example/";
    for (body, field) in not_checks(remote) {
        let refused = send(&node.app, "POST", URI, None, Some(&body)).await;
        let expected = (StatusCode::BAD_REQUEST, "invalid_input");
        assert_eq!(refused.refusal(), expected, "{body}");
        assert_eq!(fields(&refused), [field], "{body}");
    }
    let nothing = send(&node.app, "POST", URI, None, None).await;
    assert_eq!(nothing.status, StatusCode::BAD_REQUEST);
    assert_eq!(node.upstream.calls(), 0);
    assert!(node.store.audit_sink().events().is_empty());

    let without = json!({ "format": "raw", "remote_url": remote, "auth": null });
    let answered = send(&node.app, "POST", URI, None, Some(&without)).await;
    assert_eq!(outcome(&answered), reached(404));
}

/// Repositories that use the host share its breaker. A check neither trips it nor is refused
/// by it.
#[tokio::test]
async fn the_breaker_of_the_host_learns_nothing_from_a_check() {
    let node = scripted();
    let down = Reply::error(UpstreamError::Connect("refused".to_owned()));
    node.upstream.route("/", vec![down]);
    for _ in 0..4 {
        let answer = check(&node, "npm", "https://up.example/").await;
        assert_eq!(outcome(&answer), failed(None, "upstream_error"));
    }
    assert_eq!(node.upstream.calls(), 4, "every check was sent");
    assert_eq!(node.engine.upstream_health("https://up.example/"), None);
}

#[tokio::test]
async fn too_many_checks_of_one_caller_are_429() {
    let node = scripted();
    let mut allowed = 0;
    let refused = loop {
        let answer = check(&node, "raw", "https://up.example/").await;
        if answer.status != StatusCode::OK {
            break answer;
        }
        allowed += 1;
        assert!(allowed <= 100, "the limit never came");
    };
    assert!(allowed >= 1);
    let expected = (StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert_eq!(refused.refusal(), expected);
    assert!(refused.retry_after.is_some());
    assert_eq!(
        node.upstream.calls(),
        allowed,
        "a refused check sends nothing"
    );
    assert_eq!(node.store.audit_sink().events().len(), allowed);
}

#[tokio::test]
async fn a_caller_who_is_not_signed_in_checks_nothing() {
    let node = scripted();
    let request = http::Request::builder()
        .method("POST")
        .uri(URI)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({ "format": "raw", "remote_url": "https://up.example/" }).to_string(),
        ))
        .expect("request");
    let response = tower::ServiceExt::oneshot(node.app.clone(), request).await;
    assert_eq!(
        response.expect("response").status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(node.upstream.calls(), 0);
}

/// The module of a node that was built without the engine.
#[tokio::test]
async fn a_node_without_an_engine_says_so() {
    let app = router_over(&MemStore::with_builtin_roles().with_default_blob_store());
    let body = json!({ "format": "raw", "remote_url": "https://up.example/" });
    let answer = send(&app, "POST", URI, None, Some(&body)).await;
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        answer.body
    );
}
