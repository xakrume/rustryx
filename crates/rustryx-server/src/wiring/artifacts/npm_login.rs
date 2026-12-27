//! The password of `npm login`, verified before the engine sees the request.
//!
//! The client sends `PUT /repository/<name>/-/user/org.couchdb.user:<user>` with the password in
//! the JSON body and, on a first login, no `Authorization` header. The engine authorizes a request
//! before any handler runs, so without this step such a request is an anonymous one and a closed
//! repository answers 401. The step acts on that one request of an npm repository. Every other
//! request passes with its body unread.
//!
//! The password in the body wins over the `Authorization` header: a client that still has an old
//! token sends it along, and a valid token must not turn a wrong password into a new token.
//!
//! An old token that is no longer valid must not keep its user from signing in again either. The
//! middleware lets such a bearer pass on this one request, as an anonymous caller with a mark
//! (`rustryx_api::RejectedBearer`), and the password decides. [`left_without_a_caller`] is the
//! other half of that rule: a marked request whose password did not verify is answered 401 by
//! `serve_repository`, whatever the repository would have let an anonymous caller do.

use axum::body::{Body, Bytes};
use axum::response::{IntoResponse, Response};
use http::request::Parts;
use rustryx_api::{
    ApiError, AppState, BodyPasswordRefusal, ClientIp, DEFAULT_RETRY_AFTER, RejectedBearer,
    RequestId, current_request_id, verify_body_password,
};
use rustryx_core::Secret;
use rustryx_core::audit::{AuditEvent, AuditKind};
use rustryx_core::error::AuthError;
use rustryx_core::identity::{AuthMethod, Principal};
use rustryx_core::model::{RepoFormat, Repository};
use rustryx_format_core::context::Ports;
use rustryx_format_core::stream::read_bounded;
use rustryx_format_core::{ErrorInfo, FormatError};
use rustryx_format_npm::{MAX_LOGIN_BODY, login_user};
use serde_json::Value;

use super::ArtifactState;

/// The caller to authorize and the body to hand on, or the answer to a login that was refused.
///
/// `rest` is the raw path below the repository, the one the engine gets.
pub(super) async fn sign_in(
    state: &ArtifactState,
    parts: &Parts,
    rest: &str,
    repository: &Repository,
    principal: Principal,
    body: Body,
) -> Result<(Principal, Body), Box<Response>> {
    if repository.format != RepoFormat::Npm {
        return Ok((principal, body));
    }
    let Some(user) = login_user(&parts.method, rest) else {
        return Ok((principal, body));
    };
    if signed_in_as(&principal, &user) {
        // The middleware has verified the password of this user already. One hash is enough.
        return Ok((principal, body));
    }
    let refusal = match read_password(&user, body).await {
        Ok((None, document)) => return Ok((principal, Body::from(document))),
        Ok((Some(password), document)) => {
            match verify(&state.api, state.engine.ports(), parts, &user, password).await {
                Ok(verified) => {
                    tracing::Span::current().record("user", verified.username.as_str());
                    return Ok((verified, Body::from(document)));
                }
                Err(refusal) => refusal,
            }
        }
        Err(error) => Refusal::Format(error),
    };
    Err(Box::new(answer(state, repository, refusal)))
}

/// Whether the request came with a bearer the middleware refused and ignored, and nothing took
/// its place: `caller`, the principal `sign_in` returned, was not verified by a password.
///
/// `sign_in` hands the caller of the middleware on for a repository of another format, for a
/// body without a password and for a body that is not JSON. For a marked request that caller is
/// the anonymous one, and it must not be served.
pub(super) fn left_without_a_caller(parts: &Parts, caller: &Principal) -> bool {
    parts.extensions.get::<RejectedBearer>().is_some() && !with_password(caller)
}

/// The 401 of the repository's format, with its challenge: what a request without a credential
/// gets there.
pub(super) fn unauthenticated(state: &ArtifactState, repository: &Repository) -> Response {
    tracing::info!("refused bearer and no verified password: the request is not served");
    answer(
        state,
        repository,
        Refusal::Format(FormatError::Unauthenticated),
    )
}

/// Why the login ends here.
enum Refusal {
    /// The answer of the HTTP layer: not HTTPS, the client address has spent its failed
    /// credential checks, or nothing can verify a password.
    Http(ApiError),
    /// An error the format renders, so that the client reads the shape it knows.
    Format(FormatError),
}

/// Whether the principal was authenticated with a password.
fn with_password(principal: &Principal) -> bool {
    matches!(
        principal.auth_method,
        AuthMethod::BasicLocal | AuthMethod::BasicLdap
    )
}

fn signed_in_as(principal: &Principal, user: &str) -> bool {
    with_password(principal) && principal.username == user
}

/// The password of the document, if it has one, and the document itself, unchanged.
///
/// A document that is not JSON has no password: the handler refuses it. A document that names
/// another user than the URL is refused here, before its password is tried on the wrong account.
async fn read_password(user: &str, body: Body) -> Result<(Option<Secret>, Bytes), FormatError> {
    let document = read_bounded(body, MAX_LOGIN_BODY)
        .await
        .map_err(|_| FormatError::bad_request("the login document is missing or too large"))?;
    let Ok(value) = serde_json::from_slice::<Value>(&document) else {
        return Ok((None, document));
    };
    let Some(password) = value.get("password").and_then(Value::as_str) else {
        return Ok((None, document));
    };
    let named = value.get("name").and_then(Value::as_str);
    if named.is_some_and(|name| name != user) {
        return Err(FormatError::bad_request(
            "the login document does not describe this user",
        ));
    }
    Ok((Some(Secret::new(password)), document))
}

async fn verify(
    api: &AppState,
    ports: &Ports,
    parts: &Parts,
    user: &str,
    password: Secret,
) -> Result<Principal, Refusal> {
    match verify_body_password(api, parts, user, password).await {
        Ok(principal) => Ok(principal),
        Err(BodyPasswordRefusal::NotAttempted(error)) => Err(Refusal::Http(error)),
        Err(BodyPasswordRefusal::Failed(error)) => {
            record_failure(ports, parts, user).await;
            let refused = refused(&error);
            if refused.is_server_error() {
                tracing::error!(%error, "npm login failed");
            } else {
                tracing::info!(%error, "npm login refused");
            }
            Err(Refusal::Format(refused))
        }
    }
}

/// The same row a refused `POST /api/v1/auth/login` writes. Best effort, as there: the answer is a
/// refusal with or without it. `user` passed the route parser, so it is short and printable.
async fn record_failure(ports: &Ports, parts: &Parts, user: &str) {
    let action = "auth.login";
    let mut event = AuditEvent::new(AuditKind::LoginFailure, user, action, "failure");
    event.at = ports.clock.now();
    event.client_ip = parts
        .extensions
        .get::<ClientIp>()
        .and_then(|client| client.0)
        .map(|ip| ip.to_string());
    event.request_id = current_request_id().map(|id| id.as_str().to_owned());
    if let Err(error) = ports.audit.record(event).await {
        tracing::error!(%error, action, "audit row could not be written");
    }
}

/// The status is the one `ApiError` gives the same failure. A disabled account answers like a wrong
/// password, and so does an unknown user, which the chain does not tell apart in the first place.
fn refused(error: &AuthError) -> FormatError {
    match error {
        AuthError::InvalidCredentials
        | AuthError::AccountDisabled
        | AuthError::InvalidToken(_)
        | AuthError::TokenExpired
        | AuthError::TokenRevoked => FormatError::Unauthenticated,
        AuthError::LockedOut { retry_after } => FormatError::TooManyRequests {
            retry_after: *retry_after,
        },
        AuthError::UsernameConflict => {
            FormatError::conflict("the username is already used by another identity source")
        }
        AuthError::GroupLookupFailed(_) | AuthError::AccessDenied(_) => FormatError::Forbidden,
        AuthError::ProviderUnavailable(_) | AuthError::GuardUnavailable | AuthError::Overloaded => {
            FormatError::Unavailable {
                reason: "sign-in is temporarily unavailable",
                retry_after: Some(DEFAULT_RETRY_AFTER),
            }
        }
        _ => FormatError::internal("the password could not be verified"),
    }
}

fn answer(state: &ArtifactState, repository: &Repository, refusal: Refusal) -> Response {
    let error = match refusal {
        Refusal::Http(error) => return error.into_response(),
        Refusal::Format(error) => error,
    };
    let request_id = current_request_id();
    let request_id = request_id.as_ref().map(RequestId::as_str);
    match state.engine.registry().get(repository.format) {
        Some(handler) => handler.render_error(
            &error,
            &ErrorInfo {
                request_id,
                repository,
                anonymous: true,
            },
        ),
        None => error.to_generic_response(request_id),
    }
}
