//! `PUT /me/password` and `POST /me/actions/sign-out-everywhere`: what a user does to the own
//! account. Both end the sessions of the account on every node, and neither touches an API token.
//!
//! A change that is stored is never reported as one that is not. What can still fail after it (a
//! new session, the audit record) does not take it back, and the cookies of the answer follow the
//! stored state in every case: the old session cookie is worth nothing from that moment on.

use std::time::Instant;

use axum::extract::State;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use rustryx_core::audit::AuditKind;
use rustryx_core::error::AuthError;
use rustryx_core::identity::{AuthMethod, Principal, User, UserSource};
use rustryx_core::secret::Secret;

use super::AuthApi;
use super::audit::Entry;
use super::login::client_ip;
use super::requests::PasswordChangeRequest;
use crate::auth::{ActiveSession, append_cookies};
use crate::authz::{Authorized, InteractiveGrant};
use crate::error::{ApiError, DEFAULT_RETRY_AFTER, ErrorDetails, FieldError};
use crate::extract::ApiJson;
use crate::password::{BodyPasswordRefusal, verify_body_password};
use crate::session::SessionManager;

/// How often the change is tried when the stored hash moves under it. A login stores the same
/// password with newer parameters, and the one that verifies the current password here can be the
/// one that does it. A second loss in a row is somebody else writing.
const ATTEMPTS: usize = 2;

/// `PUT /api/v1/me/password`.
///
/// The order of the checks is the contract: the account must be local before anything of the body
/// is looked at, the policy of the new password comes before the current one is verified. The
/// current password goes through [`verify_body_password`], so a wrong one counts like a failed
/// login, for the account and for the address.
pub(super) async fn change_password(
    State(api): State<AuthApi>,
    proof: Authorized<InteractiveGrant>,
    parts: Parts,
    body: Result<ApiJson<PasswordChangeRequest>, ApiError>,
) -> Result<Response, ApiError> {
    let principal = proof.principal();
    let account = local_account(&api, principal).await?;
    let change = Change::parse(&api, body)?;
    replace_password(&api, principal, &parts, &change).await?;
    let cookies = cookies_after_change(&api, &parts);
    let recorded = api
        .record_change(
            Entry {
                kind: AuditKind::RbacChange,
                action: "user.password_change",
                success: true,
                actor_name: &principal.username,
                actor_id: principal.user_id,
                target: Some(&account.username),
                client_ip: client_ip(&parts),
                detail: serde_json::json!({}),
            },
            "The password was changed, but its audit record could not be written. \
             Do not repeat the request",
        )
        .await;
    Ok(answer(recorded, &cookies))
}

/// `POST /api/v1/me/actions/sign-out-everywhere`.
pub(super) async fn sign_out_everywhere(
    State(api): State<AuthApi>,
    proof: Authorized<InteractiveGrant>,
    parts: Parts,
) -> Result<Response, ApiError> {
    let principal = proof.principal();
    let user_id = principal.user_id.ok_or_else(ApiError::forbidden)?;
    api.accounts.end_sessions(user_id).await?;
    let recorded = api
        .record_change(
            Entry {
                kind: AuditKind::TokenChange,
                action: "session.revoke_all",
                success: true,
                actor_name: &principal.username,
                actor_id: Some(user_id),
                target: Some(&principal.username),
                client_ip: client_ip(&parts),
                detail: serde_json::json!({}),
            },
            "Every session was ended, but the audit record could not be written. \
             Do not repeat the request",
        )
        .await;
    Ok(answer(recorded, &SessionManager::clearing_cookies()))
}

/// 204, or the 503 of a change without its record. The cookies go with both.
fn answer(recorded: Result<(), ApiError>, cookies: &[String]) -> Response {
    let mut response = match recorded {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => error.into_response(),
    };
    append_cookies(&mut response, cookies);
    response
}

/// The account of the caller as it is stored now, hash included. 409 `external_identity` for an
/// account whose password belongs to an identity provider.
async fn local_account(api: &AuthApi, principal: &Principal) -> Result<User, ApiError> {
    let id = principal
        .user_id
        .filter(|_| principal.source == UserSource::Local)
        .ok_or_else(ApiError::external_identity)?;
    let account = api
        .users
        .get(id)
        .await?
        .ok_or(AuthError::InvalidToken("unknown subject"))?;
    if account.source == UserSource::Local {
        Ok(account)
    } else {
        Err(ApiError::external_identity())
    }
}

/// A request that passed every check that needs no password verification.
struct Change {
    current: Secret,
    new: Secret,
}

impl Change {
    fn parse(
        api: &AuthApi,
        body: Result<ApiJson<PasswordChangeRequest>, ApiError>,
    ) -> Result<Self, ApiError> {
        let ApiJson(body) = body.map_err(without_echo)?;
        let current = body
            .current_password
            .filter(|password| !password.is_empty())
            .map(Secret::new)
            .ok_or_else(|| {
                invalid_field(
                    "/current_password",
                    "required",
                    "Enter the current password",
                )
            })?;
        let new = body
            .new_password
            .map(Secret::new)
            .ok_or_else(|| invalid_field("/new_password", "required", "Enter a new password"))?;
        api.accounts
            .check_new_password(&new)
            .map_err(|refusal| invalid_field("/new_password", refusal.code, refusal.message))?;
        Ok(Self { current, new })
    }
}

/// The parser quotes the value that has the wrong type, and here that value can be a password.
fn without_echo(error: ApiError) -> ApiError {
    if error.code() == "invalid_json" {
        ApiError::bad_request(
            "invalid_json",
            "The request body must be an object with the texts current_password and new_password",
        )
    } else {
        error
    }
}

fn invalid_field(path: &'static str, code: &'static str, message: &'static str) -> ApiError {
    ApiError::bad_request("invalid_input", "The request has invalid fields")
        .with_details(ErrorDetails::new().with_fields(vec![FieldError::new(path, code, message)]))
}

/// Verifies the current password and stores the new one, on the hash that was verified.
///
/// The account is read BEFORE the verification. A password that somebody else changes after the
/// read makes the comparison fail, and the next round verifies against theirs.
async fn replace_password(
    api: &AuthApi,
    principal: &Principal,
    parts: &Parts,
    change: &Change,
) -> Result<(), ApiError> {
    let deadline = Instant::now() + api.app.settings().request_timeout;
    for _ in 0..ATTEMPTS {
        let account = local_account(api, principal).await?;
        verify_current(api, parts, &account, &change.current).await?;
        let Some(verified) = &account.password_hash else {
            continue;
        };
        let stored = api
            .accounts
            .change_password(account.id, verified, &change.new, deadline)
            .await?;
        if stored {
            return Ok(());
        }
    }
    tracing::warn!("the stored password moved during every try to change it");
    Err(ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "store_unavailable",
        "The account is being changed by another request, nothing was changed. Try again",
    )
    .with_retry_after(DEFAULT_RETRY_AFTER))
}

/// The current password, for the stored name of the account and never for one from the request.
async fn verify_current(
    api: &AuthApi,
    parts: &Parts,
    account: &User,
    password: &Secret,
) -> Result<(), ApiError> {
    let verified = verify_body_password(&api.app, parts, &account.username, password.clone()).await;
    let error = match verified {
        Ok(principal)
            if principal.auth_method == AuthMethod::BasicLocal
                && principal.user_id == Some(account.id) =>
        {
            return Ok(());
        }
        // Somebody else, or the account in a directory: not the password that is changed here.
        Ok(_) => AuthError::InvalidCredentials,
        Err(BodyPasswordRefusal::NotAttempted(error)) => return Err(error),
        Err(BodyPasswordRefusal::Failed(error)) => error,
    };
    // The row a refused `POST /auth/login` writes: to the counters it was one.
    api.record_best_effort(Entry {
        kind: AuditKind::LoginFailure,
        action: "auth.login",
        success: false,
        actor_name: &account.username,
        actor_id: Some(account.id),
        target: None,
        client_ip: client_ip(parts),
        detail: serde_json::json!({ "operation": "changeMyPassword" }),
    })
    .await;
    Err(error.into())
}

/// A new session in place of the one that ended with the old password. A caller that holds the
/// session token as a bearer has no cookies, and gets none. When no token can be signed the
/// password is changed all the same, so the browser forgets the dead session and signs in again.
fn cookies_after_change(api: &AuthApi, parts: &Parts) -> Vec<String> {
    let session = parts.extensions.get::<ActiveSession>();
    let (Some(sessions), Some(ActiveSession(session))) = (api.app.sessions(), session) else {
        return Vec::new();
    };
    match sessions.reissue(session) {
        Ok(start) => start.cookies,
        Err(error) => {
            tracing::error!(%error, "no new session after a password change");
            SessionManager::clearing_cookies()
        }
    }
}

#[cfg(test)]
mod tests;
