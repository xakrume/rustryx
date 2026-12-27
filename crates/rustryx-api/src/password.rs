//! A password that arrives in a request body, for a route outside `/api/v1`.
//!
//! The middleware (`auth.rs`) knows the `Authorization` header and the session cookie only. Some
//! package clients put the password into the body instead. A route module that serves such a client
//! calls [`verify_body_password`], so the rules of a password are written in this crate and not in
//! every module: the ones of `POST /api/v1/auth/login` (`native/login.rs`).

use std::time::Instant;

use http::request::Parts;
use rustryx_core::Secret;
use rustryx_core::error::AuthError;
use rustryx_core::identity::{API_TOKEN_PREFIX, AuthContext, AuthMethod, Credentials, Principal};

use crate::auth::{record_attempt, record_attempt_for};
use crate::client_ip::ClientIp;
use crate::error::ApiError;
use crate::https::is_https;
use crate::request_id::RequestId;
use crate::state::AppState;

/// Why a password from a body was not accepted.
#[derive(Debug)]
pub enum BodyPasswordRefusal {
    /// The password was not looked at: the request is not HTTPS, or nothing here can verify one.
    /// No attempt was made, so there is no failed sign-in to record.
    NotAttempted(ApiError),
    /// The sign-in failed. The caller writes the audit row and answers in its own protocol. It must
    /// not tell the client an unknown user from a wrong password; the error does not either.
    Failed(AuthError),
}

/// Verifies `username` and `password` with the authenticator chain of the node and returns the
/// principal, which was authenticated with a password.
///
/// The HTTPS rule of HTTP Basic comes first, before any authenticator is called: a password over
/// plain HTTP was already readable on the wire. A password that starts with the API token prefix is
/// refused like a wrong one, because the chain would hand it to the token authenticator and a token
/// is not a password. The attempt is counted in the metrics; the audit row is the caller's.
///
/// Cancel safe.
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
    let Some(authenticator) = state.authenticator() else {
        let error = ApiError::unavailable("authentication_unavailable")
            .with_source("a password was presented but no authenticator is wired".into());
        return Err(BodyPasswordRefusal::NotAttempted(error));
    };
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
            Err(BodyPasswordRefusal::Failed(failure.error))
        }
    }
}

fn wrong_password(state: &AppState) -> BodyPasswordRefusal {
    let error = AuthError::InvalidCredentials;
    record_attempt(state.metrics(), None, Some(&error));
    BodyPasswordRefusal::Failed(error)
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
