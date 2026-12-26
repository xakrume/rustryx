//! The caller's own API tokens: `GET` and `POST /api/v1/me/tokens`.

use std::ops::RangeInclusive;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use rustryx_api::{
    ApiError, ApiJson, Authorized, ErrorDetails, FieldError, InteractiveGrant, RequestPrincipal,
};
use rustryx_auth::tokens::{self, DEFAULT_TOKEN_TTL, TokenCreateError, TokenSpec};
use rustryx_core::error::AuthError;
use rustryx_core::identity::{ApiToken, User};
use rustryx_core::names::RepoName;
use rustryx_rbac::{Scope, parse_scope};
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;

use super::{CatalogApi, source_name, stamp};
use crate::wiring::mutation_audit::{AuditedCaller, Change, Unrecorded};

/// `maxItems` of `scopes` in `ApiTokenCreate`. It also bounds the audit record, which lists
/// every scope.
const MAX_TOKEN_SCOPES: usize = 64;

/// `state` of a token that can be used.
const ACTIVE: &str = "active";
/// `minimum` and `maximum` of `expires_in_days` in `ApiTokenCreate`.
const TOKEN_LIFETIME_DAYS: RangeInclusive<u32> = 1..=365;

#[derive(Debug, Deserialize)]
pub(super) struct TokenBody {
    name: String,
    /// Wider than the contract, so that a negative number is refused by name as well.
    #[serde(default)]
    expires_in_days: Option<i64>,
    #[serde(default)]
    scopes: Vec<String>,
}

pub(super) async fn my_tokens(
    _proof: Authorized<InteractiveGrant>,
    State(api): State<CatalogApi>,
    RequestPrincipal(principal): RequestPrincipal,
) -> Result<Json<Value>, ApiError> {
    let Some(user_id) = principal.user_id else {
        return Ok(Json(json!({ "items": [], "next": null })));
    };
    let user = api.users.get(user_id).await?;
    let items = api
        .tokens
        .list_for_user(user_id)
        .await?
        .into_iter()
        .map(|token| token_view(&token, user.as_ref()))
        .collect::<Vec<_>>();
    Ok(Json(json!({ "items": items, "next": null })))
}

/// Everything the answer needs is read before the token is stored: an error after that would leave
/// a usable token whose secret nobody saw. The one step that can still fail then is the audit
/// record, and [`withdraw`] covers it.
pub(super) async fn create_token(
    _proof: Authorized<InteractiveGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    ApiJson(body): ApiJson<TokenBody>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let Some(user_id) = caller.principal().user_id else {
        return Err(no_account());
    };
    if body.scopes.len() > MAX_TOKEN_SCOPES {
        return Err(ApiError::bad_request(
            "invalid_input",
            "A token may hold at most 64 scopes",
        ));
    }
    for scope in &body.scopes {
        if !scope_ok(scope) {
            return Err(ApiError::bad_request(
                "invalid_input",
                "A scope is not valid",
            ));
        }
    }
    let spec = TokenSpec {
        name: body.name,
        scopes: body.scopes,
        ttl: lifetime(body.expires_in_days)?,
    };
    // An account deleted under a live session has no row the token could belong to.
    let user = api.users.get(user_id).await?.ok_or_else(no_account)?;
    let issued = tokens::create_token(api.tokens.as_ref(), api.clock.as_ref(), user_id, spec)
        .await
        .map_err(not_created)?;
    let change = Change::token_created(&issued.record);
    if let Err(unrecorded) = caller.record(&*api.audit, api.clock.now(), change).await {
        return Err(withdraw(&api, &issued.record, unrecorded).await);
    }
    let mut view = token_view(&issued.record, Some(&user));
    view["secret"] = json!(issued.secret.expose());
    Ok((StatusCode::CREATED, Json(view)))
}

fn no_account() -> ApiError {
    ApiError::bad_request("invalid_input", "The session has no account")
}

/// The lifetime of a new token. Only a missing value gets the default.
fn lifetime(days: Option<i64>) -> Result<Duration, ApiError> {
    let Some(days) = days else {
        return Ok(DEFAULT_TOKEN_TTL);
    };
    u32::try_from(days)
        .ok()
        .filter(|days| TOKEN_LIFETIME_DAYS.contains(days))
        .map(|days| Duration::from_secs(u64::from(days) * 24 * 60 * 60))
        .ok_or_else(|| {
            let message = format!(
                "The lifetime must be between {} and {} days",
                TOKEN_LIFETIME_DAYS.start(),
                TOKEN_LIFETIME_DAYS.end()
            );
            let field = FieldError::new("/expires_in_days", "out_of_range", message.as_str());
            ApiError::bad_request("invalid_input", message)
                .with_details(ErrorDetails::new().with_fields(vec![field]))
        })
}

/// The answer to a create that stored no token. The causes go to the log only.
fn not_created(error: TokenCreateError) -> ApiError {
    match error {
        TokenCreateError::InvalidSpec(_) => {
            ApiError::bad_request("invalid_input", "The token could not be created")
        }
        // This is how `rustryx_auth` reports a store that is down. The general conversion would
        // blame the identity provider.
        TokenCreateError::Auth(error @ AuthError::ProviderUnavailable(_)) => {
            ApiError::unavailable("store_unavailable").with_source(Box::new(error))
        }
        // Any other store error is a fault of the node: 500.
        TokenCreateError::Auth(error) => error.into(),
    }
}

/// Makes a token without an audit record unusable, and returns the answer to its request.
///
/// The secret is never shown, so nobody could use or miss the token, and `Retry-After` invites a
/// repeat that would add one more. The port has no delete: revoking is what makes the
/// authenticator refuse the token, and the row stays in the list as `revoked`.
async fn withdraw(api: &CatalogApi, token: &ApiToken, unrecorded: Unrecorded) -> ApiError {
    match api.tokens.revoke(token.id, api.clock.now()).await {
        Ok(()) => unrecorded.answer(
            "The token was not created, because its audit record could not be written. \
             Try again later",
        ),
        Err(error) => {
            tracing::error!(%error, token_id = %token.id, "a token without an audit record could not be revoked");
            unrecorded.into()
        }
    }
}

/// The `state` of a token in the contract. A token is expired from the instant `expires_at`
/// on, the same boundary the authenticator refuses it at.
fn token_state(token: &ApiToken, now: OffsetDateTime) -> &'static str {
    if token.revoked_at.is_some() {
        "revoked"
    } else if token.expires_at.is_some_and(|expires| expires <= now) {
        "expired"
    } else {
        ACTIVE
    }
}

/// True for a token the list shows as `active`: neither revoked nor expired at `now`.
pub(in crate::wiring) fn token_is_active(token: &ApiToken, now: OffsetDateTime) -> bool {
    token_state(token, now) == ACTIVE
}

fn token_view(token: &ApiToken, user: Option<&User>) -> Value {
    json!({
        "id": token.id.to_string(),
        "user_id": token.user_id.to_string(),
        "name": token.name,
        "display_prefix": token.display_prefix,
        "scopes": token.scopes,
        "expires_at": token.expires_at.map(stamp),
        "revoked_at": token.revoked_at.map(stamp),
        "last_used_at": token.last_used_at.map(stamp),
        "created_at": stamp(token.created_at),
        "kind": "personal",
        "state": token_state(token, OffsetDateTime::now_utc()),
        "owner": user.map(|user| json!({
            "id": user.id.to_string(),
            "username": user.username,
            "display_name": user.display_name,
            "source": source_name(user.source)
        })),
        "never_used": token.last_used_at.is_none(),
        "project_id": null
    })
}

/// The grammar of the contract: `*`, or `repo:<repository or *>:<action or *>`. The parser is
/// the one that reads the scopes of a request, so nothing it would ignore is ever stored. It does
/// not look at the repository, and a name that no repository can have is refused here, which
/// also bounds the length of a scope.
fn scope_ok(scope: &str) -> bool {
    match parse_scope(scope) {
        Ok(Scope::Unrestricted) => true,
        Ok(Scope::Repository { repository, .. }) => {
            repository.is_none_or(|name| RepoName::parse(&name).is_ok())
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests;
