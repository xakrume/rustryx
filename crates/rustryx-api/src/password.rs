//! A credential that arrives in a request body, for a route outside `/api/v1`.
//!
//! The middleware (`auth.rs`) knows the `Authorization` header and the session cookie only. Some
//! package clients put the credential into the body instead. A route module that serves such a
//! client calls one of the two functions here, so the rules are written in this crate and not in
//! every module:
//!
//! - [`verify_body_password`] takes a password and nothing else, by the rules of
//!   `POST /api/v1/auth/login` (`native/login.rs`);
//! - [`verify_body_basic`] takes what a `Basic` header takes, by the rules of that header.
//!
//! One rule of both is the failure limit of the client address. The guard around the middleware
//! (`rate_limit.rs`) reads the `Authorization` header only, so a credential in a body is counted
//! here, in the same bucket: an address that has no failed credential check left is answered 429
//! before its credential is looked at, and a refused credential takes a token.
//!
//! The two differ in what they remember. A password is never remembered: a correct one from an
//! address without a check left waits for the refill like a wrong one. A pair that
//! [`verify_body_basic`] verified is remembered for its address, as the guard remembers a header,
//! and passes the limit while it is in use. That memory is its own: it opens nothing for a
//! password or for a header, and theirs opens nothing for it. Sessions that are open and tokens in
//! the header are not affected by either function.

use std::time::Instant;

use http::request::Parts;
use rustryx_core::Secret;
use rustryx_core::error::AuthError;
use rustryx_core::identity::{API_TOKEN_PREFIX, AuthContext, AuthMethod, Credentials, Principal};
use rustryx_core::ports::Authenticator;

use crate::auth::{is_usable_pair, record_attempt, record_attempt_for};
use crate::client_ip::ClientIp;
use crate::error::ApiError;
use crate::https::is_https;
use crate::rate_limit::BodyPasswordBudget;
use crate::request_id::RequestId;
use crate::state::AppState;

/// Why a credential from a body was not accepted.
#[derive(Debug)]
pub enum BodyPasswordRefusal {
    /// The credential was not looked at: the request is not HTTPS, the client address has no failed
    /// credential check left (429 `rate_limited`), or nothing here can verify a password. No
    /// attempt was made, so there is no failed sign-in to record.
    NotAttempted(ApiError),
    /// The sign-in failed. The caller writes the audit row, if its route has one, and answers in
    /// its own protocol. It must not tell the client an unknown user from a wrong password; the
    /// error does not either. A refused credential (wrong password, unknown user, disabled
    /// account) is answered with 401: when the request carries an `Authorization` header, that
    /// status is what makes the guard around the middleware charge the failure to the client
    /// address.
    Failed(AuthError),
}

/// What a body may carry in the place of the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Accepts {
    /// A password.
    Password,
    /// Whatever the chain takes from a `Basic` header.
    Basic,
}

impl Accepts {
    /// Whether the chain may see the pair at all.
    fn presentable(self, username: &str, secret: &str) -> bool {
        match self {
            // The chain would hand a token to the token authenticator.
            Self::Password => !secret.starts_with(API_TOKEN_PREFIX),
            Self::Basic => is_usable_pair(username, secret),
        }
    }

    /// Whether a principal the chain authenticated by `method` is what the route asked for.
    fn verified_by(self, method: AuthMethod) -> bool {
        match self {
            Self::Password => matches!(method, AuthMethod::BasicLocal | AuthMethod::BasicLdap),
            Self::Basic => true,
        }
    }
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
    verify(state, parts, username, password, Accepts::Password).await
}

/// Verifies `username` and `secret` as the same pair in an `Authorization: Basic` header is
/// verified, for a protocol that has a form for it. Whatever principal the chain returns is
/// accepted, so an API token may stand in place of the password.
///
/// HTTPS, the failure limit, the metrics and the charge are the ones of
/// [`verify_body_password`], with two differences:
///
/// - A pair that no header could carry (an empty or blank password, a NUL, a part that is too
///   long) is a refused credential. It is counted and charged, and the chain does not see it.
/// - A pair that verified from this address in the last ten minutes passes the limit although the
///   budget is spent. Some registry clients give up on a 429, so without this one build with a
///   wrong password would stop the logins of everyone behind the same address. The chain verifies
///   the pair again every time, and a refusal is charged like any other.
///
/// Cancel safe, as [`verify_body_password`].
///
/// # Errors
/// [`BodyPasswordRefusal`].
pub async fn verify_body_basic(
    state: &AppState,
    parts: &Parts,
    username: &str,
    secret: Secret,
) -> Result<Principal, BodyPasswordRefusal> {
    verify(state, parts, username, secret, Accepts::Basic).await
}

async fn verify(
    state: &AppState,
    parts: &Parts,
    username: &str,
    secret: Secret,
    accepts: Accepts,
) -> Result<Principal, BodyPasswordRefusal> {
    let settings = state.settings();
    if settings.require_https && !is_https(parts, &settings.trusted_proxies) {
        tracing::info!("password in a body refused on a request that is not HTTPS");
        record_attempt(state.metrics(), None, Some(&AuthError::InvalidCredentials));
        return Err(BodyPasswordRefusal::NotAttempted(ApiError::https_required()));
    }
    let admitted = match accepts {
        Accepts::Password => BodyPasswordBudget::admit(state, parts).await,
        Accepts::Basic => {
            BodyPasswordBudget::admit_pair(state, parts, username, secret.expose()).await
        }
    };
    let budget = admitted.map_err(BodyPasswordRefusal::NotAttempted)?;
    let Some(authenticator) = state.authenticator() else {
        let error = ApiError::unavailable("authentication_unavailable")
            .with_source("a password was presented but no authenticator is wired".into());
        return Err(BodyPasswordRefusal::NotAttempted(error));
    };
    match check(
        state,
        parts,
        authenticator.as_ref(),
        username,
        secret,
        accepts,
    )
    .await
    {
        Ok(principal) => {
            budget.verified().await;
            Ok(principal)
        }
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
    secret: Secret,
    accepts: Accepts,
) -> Result<Principal, AuthError> {
    if !accepts.presentable(username, secret.expose()) {
        return Err(wrong_password(state));
    }
    let credentials = Credentials::Basic {
        username: username.to_owned(),
        password: secret,
    };
    let context = auth_context(state, parts);
    match authenticator
        .authenticate_detailed(&credentials, &context)
        .await
    {
        Ok(Some(principal)) if accepts.verified_by(principal.auth_method) => {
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
