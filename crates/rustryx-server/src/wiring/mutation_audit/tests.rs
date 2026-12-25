use std::io::Write;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rustryx_api::ClientIp;
use rustryx_core::Secret;
use rustryx_core::error::StoreError;
use rustryx_core::identity::ROLE_NX_ADMIN;
use rustryx_core::ids::{ApiTokenId, UserId};
use rustryx_core::model::{ProxyConfig, RepoFormat, RepoType, UpstreamAuth};
use rustryx_observability::{ObservabilityOptions, build_subscriber};
use rustryx_testkit::MemAuditSink;
use rustryx_testkit::fixtures::{principal_with_roles, repository};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::{DefaultGuard, Interest};
use tracing::{Dispatch, Event, Metadata, Subscriber};

use super::*;
use crate::wiring::audit_guard::{GuardedAuditSink, StdoutCopy};

/// A sink that stores nothing and fails with the error it is given.
pub(in crate::wiring) struct BrokenSink(pub(in crate::wiring) fn() -> StoreError);

#[async_trait]
impl AuditSink for BrokenSink {
    async fn record(&self, _event: AuditEvent) -> Result<(), StoreError> {
        Err((self.0)())
    }
}

pub(in crate::wiring) fn unavailable() -> StoreError {
    StoreError::Unavailable("pool-detail".to_owned())
}

/// The error lines of this thread, as the node writes them.
#[derive(Clone, Default)]
pub(in crate::wiring) struct ErrorLog(Arc<Mutex<Vec<u8>>>);

impl Write for ErrorLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl ErrorLog {
    pub(in crate::wiring) fn lines(&self) -> Vec<Value> {
        let bytes = self.0.lock().expect("lock").clone();
        String::from_utf8(bytes)
            .expect("text")
            .lines()
            .map(|line| serde_json::from_str(line).expect("json"))
            .collect()
    }
}

/// A second, permanent dispatcher that is interested in every callsite. Without it the
/// capture lost lines when the whole test binary ran in parallel, including lines of a
/// callsite first reached on the capturing thread. tracing-core computes interest from the
/// current thread's default alone while just one dispatcher is registered
/// (`Dispatchers::has_just_one`); with two it consults every live one and each event is
/// decided per thread.
static INTERESTED: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(Interested));

struct Interested;

impl Subscriber for Interested {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        false
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, _event: &Event<'_>) {}

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

/// Makes `subscriber` the default of this thread until the guard drops. Every test of this crate
/// that reads its own log lines installs its subscriber here, never with `set_default` directly.
pub(in crate::wiring) fn install_subscriber<S>(subscriber: S) -> DefaultGuard
where
    S: Subscriber + Send + Sync + 'static,
{
    LazyLock::force(&INTERESTED);
    tracing::subscriber::set_default(subscriber)
}

/// Collects the error lines of this thread until the guard drops.
pub(in crate::wiring) fn capture_errors() -> (ErrorLog, DefaultGuard) {
    let log = ErrorLog::default();
    let options = ObservabilityOptions {
        log_filter: "error".to_owned(),
        ..ObservabilityOptions::default()
    };
    let writer = log.clone();
    let subscriber = build_subscriber(&options, move || writer.clone(), None).expect("subscriber");
    (log, install_subscriber(subscriber))
}

/// Guards the permanent second dispatcher: without it the first thread to reach a callsite, one
/// with no subscriber here, turns the callsite off for the whole process. Only a run of this
/// test alone (`--exact`) is sure to show the loss: another live capture in the same process
/// hides it.
#[test]
fn an_error_first_hit_on_a_thread_without_a_subscriber_is_still_captured() {
    fn emit() {
        tracing::error!("shared callsite");
    }
    let (logs, _guard) = capture_errors();
    std::thread::spawn(emit).join().expect("the other thread");
    emit();
    let lines = logs.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["msg"], "shared callsite");
}

fn caller() -> AuditedCaller {
    AuditedCaller {
        principal: principal_with_roles(&[ROLE_NX_ADMIN]),
        client_ip: Some(IpAddr::from([192, 0, 2, 7])),
        request_id: Some("req-1".to_owned()),
    }
}

fn token() -> ApiToken {
    ApiToken {
        id: ApiTokenId::generate(),
        user_id: UserId::generate(),
        name: "ci".to_owned(),
        token_hash: "0f1e2d3c4b5a".to_owned(),
        display_prefix: "ryx_AbCd".to_owned(),
        scopes: vec!["repo:raw-files:read".to_owned()],
        expires_at: Some(OffsetDateTime::UNIX_EPOCH),
        revoked_at: None,
        last_used_at: None,
        created_at: OffsetDateTime::UNIX_EPOCH,
    }
}

/// A proxy with a credential in every place that can hold one.
fn proxy_with_secrets() -> Repository {
    let mut proxy = ProxyConfig::new("https://upstream.example/marker-path?key=marker-query");
    proxy.auth = Some(UpstreamAuth {
        username: "marker-user".to_owned(),
        password: Secret::new("marker-password"),
    });
    let mut repository = repository("raw-proxy", RepoFormat::Raw, RepoType::Proxy);
    repository.proxy = Some(proxy);
    repository.format_config = json!({ "note": "marker-config" });
    repository
}

fn parts(principal: Option<Principal>) -> Parts {
    let (mut parts, ()) = http::Request::new(()).into_parts();
    if let Some(principal) = principal {
        parts.extensions.insert(principal);
    }
    parts
}

#[tokio::test]
async fn the_record_carries_the_caller_the_address_and_the_request() {
    let sink = MemAuditSink::new();
    let project = ProjectId::generate();
    let change = Change::new(AuditKind::ConfigChange, "project.update", "payments")
        .in_project(project)
        .with_detail(json!({ "visibility": "private" }));
    let caller = caller();
    caller
        .record(&sink, OffsetDateTime::UNIX_EPOCH, change)
        .await
        .expect("recorded");

    let events = sink.events();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.at, OffsetDateTime::UNIX_EPOCH);
    assert_eq!(event.kind, AuditKind::ConfigChange);
    assert_eq!(event.action, "project.update");
    assert_eq!(event.outcome, "success");
    assert_eq!(event.actor_name, caller.principal().username);
    assert_eq!(event.actor_id, caller.principal().user_id);
    assert_eq!(event.actor_kind, caller.principal().actor_kind());
    assert_eq!(event.client_ip.as_deref(), Some("192.0.2.7"));
    assert_eq!(event.request_id.as_deref(), Some("req-1"));
    assert_eq!(event.target.as_deref(), Some("payments"));
    assert_eq!(event.project_id, Some(project));
    assert_eq!(event.detail, json!({ "visibility": "private" }));
}

#[tokio::test]
async fn the_extractor_reads_what_the_layers_put_into_the_request() {
    let principal = principal_with_roles(&[ROLE_NX_ADMIN]);
    let mut full = parts(Some(principal.clone()));
    let ip = IpAddr::from([192, 0, 2, 7]);
    full.extensions.insert(ClientIp(Some(ip)));
    let caller = AuditedCaller::from_request_parts(&mut full, &())
        .await
        .expect("caller");
    assert_eq!(caller.principal().username, principal.username);
    assert_eq!(caller.client_ip, Some(ip));

    // Without a peer there is no address, and that is no reason to refuse the request.
    let caller = AuditedCaller::from_request_parts(&mut parts(Some(principal)), &())
        .await
        .expect("caller");
    assert_eq!(caller.client_ip, None);
}

#[tokio::test]
async fn must_not_guess_a_caller_the_authentication_layer_did_not_set() {
    let refused = AuditedCaller::from_request_parts(&mut parts(None), &()).await;
    let status = refused.err().map(|error| error.status());
    assert_eq!(status, Some(StatusCode::INTERNAL_SERVER_ERROR));
}

#[tokio::test]
async fn must_not_succeed_when_the_record_cannot_be_written() {
    let failures: [fn() -> StoreError; 3] = [
        unavailable,
        || StoreError::Conflict("append-only".to_owned()),
        || StoreError::Invalid("value".to_owned()),
    ];
    for failure in failures {
        let change = Change::new(AuditKind::ConfigChange, "project.update", "payments");
        let error = caller()
            .record(&BrokenSink(failure), OffsetDateTime::UNIX_EPOCH, change)
            .await
            .expect_err("the sink failed");
        let error = ApiError::from(error);
        assert_eq!(
            (error.status(), error.code()),
            (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable")
        );
        assert_eq!(error.retry_after(), Some(DEFAULT_RETRY_AFTER));
    }
}

#[test]
fn must_not_put_a_secret_of_the_object_into_the_detail() {
    let detail = Change::repository_created(&proxy_with_secrets()).detail;
    assert_eq!(detail["upstream_host"], "upstream.example");
    assert!(!detail.to_string().contains("marker"), "{detail}");

    let token = token();
    let detail = Change::token_created(&token).detail.to_string();
    assert!(!detail.contains(&token.token_hash), "{detail}");
    assert!(!detail.contains(&token.display_prefix), "{detail}");
}

/// The route limits the number of scopes, so the record can name every right of the token. A
/// list cut short could hide the wildcard behind the scopes that are kept.
#[test]
fn the_record_of_a_token_lists_every_scope() {
    let mut token = token();
    token.scopes = (1..64)
        .map(|n| format!("repo:raw-{n}:read"))
        .chain(["*".to_owned()])
        .collect();
    let detail = Change::token_created(&token).detail;
    assert_eq!(detail["scopes"], json!(token.scopes));
    assert!(detail.get("scope_count").is_none(), "{detail}");
}

/// The sink of the composition root scrubs what the helper writes, and keeps the fields the
/// helper itself chose: a name such as `token_name` would arrive as `[REDACTED]`.
#[tokio::test]
async fn the_guarded_sink_scrubs_a_record_and_keeps_the_fields_of_the_helper() {
    let stored = MemAuditSink::new();
    let sink = GuardedAuditSink::with_copy(
        Arc::new(stored.clone()),
        Arc::new(StdoutCopy),
        8,
        Duration::from_secs(1),
    )
    .expect("sink");
    let careless = json!({ "password": "marker", "note": "Bearer marker-abcdefgh" });
    let changes = [
        Change::new(AuditKind::ConfigChange, "blob_store.update", "s3").with_detail(careless),
        Change::repository_created(&proxy_with_secrets()),
        Change::token_created(&token()),
    ];
    let expected = [changes[1].detail.clone(), changes[2].detail.clone()];
    for change in changes {
        caller()
            .record(&sink, OffsetDateTime::UNIX_EPOCH, change)
            .await
            .expect("recorded");
    }

    let events = stored.events();
    let text = events[0].detail.to_string();
    assert!(!text.contains("marker"), "{text}");
    assert_eq!(
        [events[1].detail.clone(), events[2].detail.clone()],
        expected
    );
}
