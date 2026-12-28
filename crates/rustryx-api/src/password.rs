//! A password that arrives in a request body, for a route outside `/api/v1`.
//!
//! The middleware (`auth.rs`) knows the `Authorization` header and the session cookie only. Some
//! package clients put the password into the body instead. A route module that serves such a client
//! calls [`verify_body_password`], so the rules of a password are written in this crate and not in
//! every module: the ones of `POST /api/v1/auth/login` (`native/login.rs`).
//!
//! One of those rules is the failure limit of the client address. The guard around the middleware
//! (`rate_limit.rs`) reads the `Authorization` header only, so a password in a body is counted
//! here, in the same bucket: an address that has no failed credential check left is answered 429
//! before its password is looked at, and a refused password takes a token. A body has nothing the
//! guard could remember as a good credential, so a correct password from such an address waits for
//! the refill like a wrong one. Sessions that are open and tokens in the header are not affected.

use std::time::Instant;

use http::request::Parts;
use rustryx_core::Secret;
use rustryx_core::error::AuthError;
use rustryx_core::identity::{API_TOKEN_PREFIX, AuthContext, AuthMethod, Credentials, Principal};
use rustryx_core::ports::Authenticator;

use crate::auth::{record_attempt, record_attempt_for};
use crate::client_ip::ClientIp;
use crate::error::ApiError;
use crate::https::is_https;
use crate::rate_limit::BodyPasswordBudget;
use crate::request_id::RequestId;
use crate::state::AppState;

/// Why a password from a body was not accepted.
#[derive(Debug)]
pub enum BodyPasswordRefusal {
    /// The password was not looked at: the request is not HTTPS, the client address has no failed
    /// credential check left (429 `rate_limited`), or nothing here can verify a password. No
    /// attempt was made, so there is no failed sign-in to record.
    NotAttempted(ApiError),
    /// The sign-in failed. The caller writes the audit row and answers in its own protocol. It must
    /// not tell the client an unknown user from a wrong password; the error does not either. A
    /// refused credential (wrong password, unknown user, disabled account) is answered with 401:
    /// when the request carries an `Authorization` header, that status is what makes the guard
    /// around the middleware charge the failure to the client address.
    Failed(AuthError),
}

/// Verifies `username` and `password` with the authenticator chain of the node and returns the
/// principal, which was authenticated with a password.
///
/// The HTTPS rule of HTTP Basic comes first, before any authenticator is called: a password over
/// plain HTTP was already readable on the wire. The failure limit of the client address comes
/// second (see the module text): with or without an `Authorization` header, an address that has
/// spent its budget gets 429 and the authenticator is not called. A password that starts with the
/// API token prefix is refused like a wrong one, because the chain would hand it to the token
/// authenticator and a token is not a password. The attempt is counted in the metrics; the audit
/// row is the caller's.
///
/// A refused credential is charged to the client address, once: here when the request has no
/// `Authorization` header, by the guard around the middleware when it has one. An outage, an
/// overload and a lockout are not charged. That is the rule of the password. A bearer that the
/// middleware refused and ignored on this request is a failed check of its own, and the guard
/// charges it for every 4xx answer, a lockout and the HTTPS refusal included (`rate_limit.rs`).
///
/// Cancel safe. A caller that goes away between the refusal and its charge is not charged, and
/// has not learned the answer either.
///
/// # Errors
/// [`BodyPasswordRefusal`].
pub async fn verify_body_password(
    state: &AppState,
    parts: &Parts,
    username: &str,
    password: Secret,
) -> Result<Principal, BodyPasswordRefusal> {
    let settings = state.settings();
    if settings.require_https && !is_https(parts, &settings.trusted_proxies) {
        tracing::info!("password in a body refused on a request that is not HTTPS");
        record_attempt(state.metrics(), None, Some(&AuthError::InvalidCredentials));
        return Err(BodyPasswordRefusal::NotAttempted(ApiError::https_required()));
    }
    let budget = BodyPasswordBudget::admit(state, parts)
        .await
        .map_err(BodyPasswordRefusal::NotAttempted)?;
    let Some(authenticator) = state.authenticator() else {
        let error = ApiError::unavailable("authentication_unavailable")
            .with_source("a password was presented but no authenticator is wired".into());
        return Err(BodyPasswordRefusal::NotAttempted(error));
    };
    match check(state, parts, authenticator.as_ref(), username, password).await {
        Ok(principal) => Ok(principal),
        Err(error) => {
            budget.failed(&error).await;
            Err(BodyPasswordRefusal::Failed(error))
        }
    }
}

/// Asks the chain, and counts the attempt in the metrics.
async fn check(
    state: &AppState,
    parts: &Parts,
    authenticator: &dyn Authenticator,
    username: &str,
    password: Secret,
) -> Result<Principal, AuthError> {
    if password.expose().starts_with(API_TOKEN_PREFIX) {
        return Err(wrong_password(state));
    }
    let credentials = Credentials::Basic {
        username: username.to_owned(),
        password,
    };
    let context = auth_context(state, parts);
    match authenticator
        .authenticate_detailed(&credentials, &context)
        .await
    {
        Ok(Some(principal))
            if matches!(
                principal.auth_method,
                AuthMethod::BasicLocal | AuthMethod::BasicLdap
            ) =>
        {
            record_attempt(state.metrics(), Some(principal.auth_method), None);
            Ok(principal)
        }
        Ok(_) => Err(wrong_password(state)),
        Err(failure) => {
            record_attempt_for(state.metrics(), failure.method, &failure.error);
            Err(failure.error)
        }
    }
}

fn wrong_password(state: &AppState) -> AuthError {
    let error = AuthError::InvalidCredentials;
    record_attempt(state.metrics(), None, Some(&error));
    error
}

/// What the login guard and the hashing gate need to know about the request.
fn auth_context(state: &AppState, parts: &Parts) -> AuthContext {
    let mut context = AuthContext::new();
    if let Some(ip) = parts.extensions.get::<ClientIp>().and_then(|c| c.0) {
        context = context.with_client_ip(ip);
    }
    if let Some(id) = parts.extensions.get::<RequestId>() {
        context = context.with_request_id(id.as_str());
    }
    context.with_deadline(Instant::now() + state.settings().request_timeout)
}
