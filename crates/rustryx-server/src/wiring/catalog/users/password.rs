//! `POST /api/v1/users/{user_id}/actions/reset-password`.
//!
//! The new password is hashed by the service a password change uses, under its limits, and the
//! store writes the hash and the cut of the sessions in one statement. The API tokens of the
//! account stay valid: a reset is about who knows the password.
//!
//! The password is held in a [`Secret`](rustryx_core::Secret) from the moment it is read. It is
//! in no answer, no audit record and no log line, and neither is its hash.

use axum::extract::{FromRequest, Request, State};
use http::StatusCode;
use rustryx_api::{AdminGrant, ApiError, ApiJson, ApiPath, Authorized};
use rustryx_core::audit::AuditKind;
use rustryx_core::identity::UserSource;
use rustryx_core::ports::PasswordReset;
use serde_json::{Value, json};

use super::input::new_password;
use super::{UserPath, gone, not_found, record};
use crate::wiring::catalog::CatalogApi;
use crate::wiring::mutation_audit::AuditedCaller;

pub(super) async fn reset(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<UserPath>,
    request: Request,
) -> Result<StatusCode, ApiError> {
    let user = api.users.get(path.user_id).await?.ok_or_else(not_found)?;
    let ApiJson(body) = ApiJson::<Value>::from_request(request, &()).await?;
    let password = new_password(&body, api.accounts.as_ref())?;
    // Before the hash is computed: an account of an identity provider has no password here.
    if user.source != UserSource::Local {
        return Err(ApiError::external_identity());
    }
    let hash = api.accounts.hash(&password).await?;
    let cut = api.accounts.cut();
    let reset = api.users.reset_password(user.id, hash.expose(), cut).await;
    match reset.map_err(gone)? {
        PasswordReset::Reset => {}
        PasswordReset::NotLocal => return Err(ApiError::external_identity()),
    }
    api.accounts.forget(user.id).await;
    let detail = json!({ "id": user.id });
    let kind = AuditKind::RbacChange;
    record(&api, &caller, kind, "user.password_reset", &user, detail).await?;
    Ok(StatusCode::NO_CONTENT)
}
