//! Audit rows of reads and of refused requests (REG-03).
//!
//! [`crate::FormatEngine::serve`] calls [`row`] once per request, after the response is known
//! (or when the client went away first), so the outcome is the real one. What gets a row:
//!
//! - an authorized `GET` of an artifact, successful or not (`content_read`, `asset.read`);
//! - any authorized read that failed, an index or a `HEAD` included;
//! - every request that did not get past the engine's checks, anonymous or not: a refusal by
//!   authorization (`reason: denied`, also the 404 that hides a repository), an offline
//!   repository, a path the format rejects, a write to a proxy. A read is `content_read` with
//!   outcome `failure`, a write or a delete is `security_decision` (`access.denied`);
//! - a read whose client disconnected before the response (`reason: cancelled`).
//!
//! What does not, on purpose:
//!
//! - authorized writes and deletes: the hosted pipeline already writes their rows
//!   (`asset.upload`, `asset.delete`, `asset.rejected`), one per change;
//! - successful reads of index documents (npm packuments, `maven-metadata.xml`, simple
//!   indexes) and successful `HEAD` requests: a build asks for them by the thousand and they
//!   carry no content of their own;
//! - reads the node makes for itself ([`DownloadSource::Internal`]).
//!
//! The row never carries the query string or a header, so a token in a URL or in
//! `Authorization` cannot reach it. A format whose paths can hold a secret replaces it through
//! [`crate::FormatHandler::audit_path`]. The server wraps the sink in a redactor for everything
//! else.

use std::sync::Arc;
use std::time::Duration;

use http::{Method, StatusCode};
use rustryx_core::audit::{AuditEvent, AuditKind};
use rustryx_core::identity::{Action, Principal};
use rustryx_core::model::{DownloadSource, Repository};
use time::OffsetDateTime;

use crate::error::FormatError;
use crate::request::{ArtifactRequest, ClientInfo, ContentKind, RequestHead};

/// Action label of a read row.
pub const READ_ACTION: &str = "asset.read";
/// Action label of a refused write or delete.
pub const DENIED_ACTION: &str = "access.denied";
/// `detail.reason` of a request refused by authorization.
pub const DENIED_REASON: &str = "denied";
/// `detail.reason` of a request whose client went away before the response.
pub const CANCELLED_REASON: &str = "cancelled";
/// Longest audit write the engine waits for in the background. After it the row is given up
/// (and logged), so a hung sink cannot pile up tasks or hold [`crate::FormatEngine::drain`].
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest raw path kept in the target of a request that was never classified: it is
/// attacker supplied text.
const MAX_RAW_PATH_CHARS: usize = 512;
/// The status nginx and others log for a client that closed the connection first.
const CLIENT_CLOSED: u16 = 499;

/// Who asked, kept apart from the request head so a row can still be written after the
/// request future is gone.
#[derive(Debug, Clone)]
pub(crate) struct Caller {
    method: Method,
    principal: Arc<Principal>,
    client: ClientInfo,
}

impl Caller {
    pub(crate) fn of(head: &RequestHead) -> Self {
        Self {
            method: head.method.clone(),
            principal: Arc::clone(&head.principal),
            client: head.client.clone(),
        }
    }
}

/// What the engine learned about a request before handling it.
#[derive(Debug, Clone)]
pub(crate) struct Attempt {
    action: Action,
    kind: ContentKind,
    target: String,
    /// Set once authorization allowed the request.
    pub(crate) authorized: bool,
}

impl Attempt {
    /// The attempt of a classified request, not yet authorized. `path` is the path of the request
    /// as the format lets it be recorded.
    pub(crate) fn of(repository: &Repository, request: &ArtifactRequest, path: &str) -> Self {
        Self {
            action: request.action,
            kind: request.kind,
            target: format!("{}:{path}", repository.name),
            authorized: false,
        }
    }

    /// The attempt of a request the format has not classified yet: the action follows the
    /// method, the target is `path`, capped: the raw path as the format lets it be recorded.
    pub(crate) fn raw(repository: &Repository, head: &RequestHead, path: &str) -> Self {
        let action = if matches!(head.method, Method::GET | Method::HEAD) {
            Action::Read
        } else if head.method == Method::DELETE {
            Action::Delete
        } else {
            Action::Write
        };
        let path: String = path.chars().take(MAX_RAW_PATH_CHARS).collect();
        Self {
            action,
            kind: ContentKind::Artifact,
            target: format!("{}:{path}", repository.name),
            authorized: false,
        }
    }
}

/// How the request ended.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ending {
    status: StatusCode,
    error_code: Option<&'static str>,
    /// The engine refused the caller (401, 403, or the 404 that hides a repository).
    refused: bool,
}

impl Ending {
    /// A response produced by the handler.
    pub(crate) fn served(status: StatusCode) -> Self {
        Self {
            status,
            error_code: None,
            refused: false,
        }
    }

    /// A request that failed with `error`, answered with `status`.
    pub(crate) fn failed(error: &FormatError, status: StatusCode) -> Self {
        Self {
            status,
            error_code: Some(error.code()),
            refused: matches!(
                error,
                FormatError::Unauthenticated | FormatError::Forbidden | FormatError::NotFound
            ),
        }
    }

    /// A request whose client went away before the response.
    pub(crate) fn cancelled() -> Self {
        Self {
            status: StatusCode::from_u16(CLIENT_CLOSED).unwrap_or(StatusCode::BAD_REQUEST),
            error_code: Some(CANCELLED_REASON),
            refused: false,
        }
    }

    fn failed_request(self) -> bool {
        self.error_code.is_some() || self.status.as_u16() >= 400
    }
}

/// The audit row of a request, or `None` when this request gets none (see the module text).
pub(crate) fn row(
    attempt: &Attempt,
    caller: &Caller,
    repository: &Repository,
    ending: Ending,
    at: OffsetDateTime,
) -> Option<AuditEvent> {
    let source = caller.client.download_source;
    if source == Some(DownloadSource::Internal) {
        return None;
    }
    let failed = ending.failed_request();
    let reads = attempt.action == Action::Read;
    let (kind, action, reason) = if attempt.authorized {
        let content_get = attempt.kind == ContentKind::Artifact && caller.method == Method::GET;
        if !reads || !(content_get || failed) {
            return None;
        }
        (AuditKind::ContentRead, READ_ACTION, ending.error_code)
    } else {
        let reason = Some(if ending.refused {
            DENIED_REASON
        } else {
            ending.error_code.unwrap_or(DENIED_REASON)
        });
        if reads {
            (AuditKind::ContentRead, READ_ACTION, reason)
        } else {
            (AuditKind::SecurityDecision, DENIED_ACTION, reason)
        }
    };
    let outcome = if failed || !attempt.authorized {
        "failure"
    } else {
        "success"
    };
    let principal = &caller.principal;
    let mut event = AuditEvent::new(kind, principal.username.clone(), action, outcome);
    event.at = at;
    event.actor_id = principal.user_id;
    event.actor_kind = principal.actor_kind();
    event.client_ip = caller.client.ip.map(|ip| ip.to_string());
    event.request_id.clone_from(&caller.client.request_id);
    event.target = Some(attempt.target.clone());
    event.project_id = repository.project.as_ref().map(|project| project.id);
    event.detail = detail(attempt, ending, reason, source);
    Some(event)
}

fn detail(
    attempt: &Attempt,
    ending: Ending,
    reason: Option<&str>,
    source: Option<DownloadSource>,
) -> serde_json::Value {
    let mut detail = serde_json::Map::new();
    detail.insert("status".into(), ending.status.as_u16().into());
    if let Some(reason) = reason {
        detail.insert("reason".into(), reason.into());
    }
    if attempt.action != Action::Read {
        detail.insert("requested".into(), action_label(attempt.action).into());
    }
    if let Some(source) = source.filter(|source| *source != DownloadSource::Client) {
        detail.insert("source".into(), source_label(source).into());
    }
    serde_json::Value::Object(detail)
}

const fn action_label(action: Action) -> &'static str {
    match action {
        Action::Read => "read",
        Action::Write => "write",
        Action::Delete => "delete",
        Action::Browse => "browse",
    }
}

const fn source_label(source: DownloadSource) -> &'static str {
    match source {
        DownloadSource::Client => "client",
        DownloadSource::Scanner => "scanner",
        DownloadSource::Replication => "replication",
        DownloadSource::Internal => "internal",
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use rustryx_core::audit::ActorKind;
    use rustryx_core::identity::{AuthMethod, Principal, UserSource};
    use rustryx_core::model::{RepoFormat, RepoType};
    use url::Url;

    use super::*;

    fn repository() -> Repository {
        rustryx_testkit::fixtures::repository("libs", RepoFormat::Raw, RepoType::Hosted)
    }

    fn head(method: Method, principal: Principal) -> RequestHead {
        let mut head = RequestHead::new(
            method,
            "a/b.jar",
            principal,
            Url::parse("https://rustryx.test").expect("url"),
        );
        head.query = Some("token=hunter2".into());
        head.client.ip = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)));
        head.client.request_id = Some("req-1".into());
        head
    }

    fn attempt(action: Action, kind: ContentKind, authorized: bool) -> Attempt {
        Attempt {
            action,
            kind,
            target: "libs:a/b.jar".into(),
            authorized,
        }
    }

    fn caller(method: Method, principal: Principal) -> Caller {
        Caller::of(&head(method, principal))
    }

    fn ok() -> Ending {
        Ending::served(StatusCode::OK)
    }

    fn err(status: StatusCode, code: &'static str) -> Ending {
        Ending {
            status,
            error_code: Some(code),
            refused: matches!(code, "unauthenticated" | "forbidden" | "not_found"),
        }
    }

    fn user() -> Principal {
        Principal::new("alice", UserSource::Local, AuthMethod::BasicLocal)
    }

    fn at() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH
    }

    #[test]
    fn records_subject_resource_operation_and_success_of_a_read() {
        let event = row(
            &attempt(Action::Read, ContentKind::Artifact, true),
            &caller(Method::GET, user()),
            &repository(),
            ok(),
            at(),
        )
        .expect("a read is audited");
        assert_eq!(event.kind, AuditKind::ContentRead);
        assert_eq!(event.actor_name, "alice");
        assert_eq!(event.actor_kind, ActorKind::User);
        assert_eq!(event.action, READ_ACTION);
        assert_eq!(event.target.as_deref(), Some("libs:a/b.jar"));
        assert_eq!(event.outcome, "success");
        assert_eq!(event.client_ip.as_deref(), Some("10.0.0.7"));
        assert_eq!(event.request_id.as_deref(), Some("req-1"));
        assert_eq!(event.at, at());
        assert_eq!(event.detail, serde_json::json!({ "status": 200 }));
    }

    #[test]
    fn records_an_anonymous_read() {
        let event = row(
            &attempt(Action::Read, ContentKind::Artifact, true),
            &caller(Method::GET, Principal::anonymous()),
            &repository(),
            ok(),
            at(),
        )
        .expect("an anonymous read is audited");
        assert_eq!(event.actor_kind, ActorKind::Anonymous);
        assert_eq!(event.outcome, "success");
    }

    #[test]
    fn records_a_refused_anonymous_read_as_failure() {
        let event = row(
            &attempt(Action::Read, ContentKind::Index, false),
            &caller(Method::HEAD, Principal::anonymous()),
            &repository(),
            err(StatusCode::UNAUTHORIZED, "unauthenticated"),
            at(),
        )
        .expect("a refusal is audited even for an index HEAD");
        assert_eq!(event.kind, AuditKind::ContentRead);
        assert_eq!(event.outcome, "failure");
        assert_eq!(
            event.detail,
            serde_json::json!({ "status": 401, "reason": DENIED_REASON })
        );
    }

    #[test]
    fn records_a_failed_authorized_read_with_its_error_code() {
        let event = row(
            &attempt(Action::Read, ContentKind::Artifact, true),
            &caller(Method::GET, user()),
            &repository(),
            err(StatusCode::NOT_FOUND, "not_found"),
            at(),
        )
        .expect("a failed read is audited");
        assert_eq!(event.outcome, "failure");
        assert_eq!(
            event.detail,
            serde_json::json!({ "status": 404, "reason": "not_found" })
        );
    }

    #[test]
    fn records_a_refused_write_as_a_security_decision() {
        let event = row(
            &attempt(Action::Write, ContentKind::Artifact, false),
            &caller(Method::PUT, user()),
            &repository(),
            err(StatusCode::FORBIDDEN, "forbidden"),
            at(),
        )
        .expect("a refused write is audited");
        assert_eq!(event.kind, AuditKind::SecurityDecision);
        assert_eq!(event.action, DENIED_ACTION);
        assert_eq!(event.outcome, "failure");
        assert_eq!(event.detail["requested"], "write");
    }

    #[test]
    fn keeps_the_error_of_an_authorizer_that_could_not_decide() {
        let event = row(
            &attempt(Action::Read, ContentKind::Artifact, false),
            &caller(Method::GET, user()),
            &repository(),
            err(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            at(),
        )
        .expect("audited");
        assert_eq!(event.detail["reason"], "unavailable");
    }

    #[test]
    fn skips_what_another_row_or_nobody_needs() {
        let repository = repository();
        let skipped = [
            (
                attempt(Action::Write, ContentKind::Artifact, true),
                Method::PUT,
                None,
            ),
            (
                attempt(Action::Read, ContentKind::Index, true),
                Method::GET,
                None,
            ),
            (
                attempt(Action::Read, ContentKind::Artifact, true),
                Method::HEAD,
                None,
            ),
            (
                attempt(Action::Read, ContentKind::Artifact, true),
                Method::GET,
                Some(DownloadSource::Internal),
            ),
        ];
        for (attempt, method, source) in skipped {
            let mut head = head(method.clone(), user());
            head.client.download_source = source;
            assert!(
                row(&attempt, &Caller::of(&head), &repository, ok(), at()).is_none(),
                "{attempt:?} {method}"
            );
        }
    }

    #[test]
    fn names_a_non_client_source() {
        let mut head = head(Method::GET, user());
        head.client.download_source = Some(DownloadSource::Scanner);
        let event = row(
            &attempt(Action::Read, ContentKind::Artifact, true),
            &Caller::of(&head),
            &repository(),
            ok(),
            at(),
        )
        .expect("audited");
        assert_eq!(event.detail["source"], "scanner");
    }

    #[test]
    fn never_carries_the_query_string() {
        let event = row(
            &attempt(Action::Read, ContentKind::Artifact, true),
            &caller(Method::GET, user()),
            &repository(),
            ok(),
            at(),
        )
        .expect("audited");
        let text = serde_json::to_string(&event).expect("json");
        assert!(!text.contains("hunter2"), "{text}");
    }

    #[test]
    fn records_a_failed_authorized_index_read() {
        let event = row(
            &attempt(Action::Read, ContentKind::Index, true),
            &caller(Method::GET, user()),
            &repository(),
            err(StatusCode::NOT_FOUND, "not_found"),
            at(),
        )
        .expect("a failed index read is audited");
        assert_eq!(event.outcome, "failure");
        assert_eq!(event.detail["reason"], "not_found");
    }

    #[test]
    fn records_a_read_whose_client_went_away() {
        let event = row(
            &attempt(Action::Read, ContentKind::Artifact, true),
            &caller(Method::GET, user()),
            &repository(),
            Ending::cancelled(),
            at(),
        )
        .expect("a cancelled read is audited");
        assert_eq!(event.outcome, "failure");
        assert_eq!(
            event.detail,
            serde_json::json!({ "status": CLIENT_CLOSED, "reason": CANCELLED_REASON })
        );
    }

    #[test]
    fn an_unclassified_request_names_its_raw_path_capped_and_its_error() {
        let mut long = head(Method::GET, Principal::anonymous());
        long.path = format!("..%2f{}", "a".repeat(2000));
        let raw = Attempt::raw(&repository(), &long, &long.path);
        assert_eq!(raw.action, Action::Read);
        assert!(raw.target.chars().count() <= MAX_RAW_PATH_CHARS + "libs:".len());

        let error = FormatError::Unavailable {
            reason: "the repository is offline",
            retry_after: None,
        };
        let event = row(
            &raw,
            &Caller::of(&long),
            &repository(),
            Ending::failed(&error, StatusCode::SERVICE_UNAVAILABLE),
            at(),
        )
        .expect("an offline read is audited");
        assert_eq!(event.outcome, "failure");
        assert_eq!(event.detail["reason"], error.code());

        let put = head(Method::PUT, user());
        let raw = Attempt::raw(&repository(), &put, &put.path);
        assert_eq!(raw.action, Action::Write);
        let delete = head(Method::DELETE, user());
        let raw = Attempt::raw(&repository(), &delete, &delete.path);
        assert_eq!(raw.action, Action::Delete);
    }

    #[test]
    fn a_refusal_is_told_from_the_error_not_from_its_code_text() {
        let refused = Ending::failed(&FormatError::NotFound, StatusCode::NOT_FOUND);
        let event = row(
            &attempt(Action::Read, ContentKind::Artifact, false),
            &caller(Method::GET, user()),
            &repository(),
            refused,
            at(),
        )
        .expect("audited");
        assert_eq!(event.detail["reason"], DENIED_REASON);
    }
}
