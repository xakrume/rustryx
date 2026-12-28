//! Personal API tokens: the caller's own under `/api/v1/me/tokens`, and those of every user under
//! `/api/v1/api-tokens` for administrators.
//!
//! This file holds what concerns one token: create, read, revoke and its view. The lists are in
//! [`listing`]. Robot tokens are another table, and their half of `/api/v1/api-tokens` is in
//! `wiring/robots.rs`.

use std::ops::RangeInclusive;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::header::ETAG;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::{HeaderValue, StatusCode};
use rustryx_api::{
    AdminGrant, ApiError, ApiJson, ApiPath, Authorized, ErrorDetails, FieldError, InteractiveGrant,
    Requires, RouteSet,
};
use rustryx_auth::tokens::{self, DEFAULT_TOKEN_TTL, TokenCreateError, TokenSpec};
use rustryx_core::error::{AuthError, StoreError};
use rustryx_core::identity::ApiToken;
use rustryx_core::ids::ApiTokenId;
use rustryx_core::names::RepoName;
use rustryx_core::ports::{OwnedToken, TokenOwner, TokenState};
use rustryx_rbac::{Scope, parse_scope};
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;

use super::{CatalogApi, source_name, stamp};
use crate::wiring::if_match;
use crate::wiring::mutation_audit::{AuditedCaller, Change, Unrecorded};
use crate::wiring::token_revocation::{RevokeError, revoke_token};

mod listing;

/// `maxItems` of `scopes` in `ApiTokenCreate`. It also bounds the audit record, which lists
/// every scope.
const MAX_TOKEN_SCOPES: usize = 64;

/// `minimum` and `maximum` of `expires_in_days` in `ApiTokenCreate`.
const TOKEN_LIFETIME_DAYS: RangeInclusive<u32> = 1..=365;

#[derive(Debug, Deserialize)]
struct TokenBody {
    name: String,
    /// Wider than the contract, so that a negative number is refused by name as well.
    #[serde(default)]
    expires_in_days: Option<i64>,
    #[serde(default)]
    scopes: Vec<String>,
}

/// Adds the routes of this area.
pub(super) fn mount(routes: RouteSet, state: &CatalogApi) -> RouteSet {
    routes
        .route(
            "/api/v1/me/tokens",
            Requires::Interactive,
            get(listing::my_tokens)
                .post(create_token)
                .with_state(state.clone()),
        )
        .route(
            "/api/v1/me/tokens/{token_id}/actions/revoke",
            Requires::Interactive,
            post(revoke_mine).with_state(state.clone()),
        )
        .route(
            "/api/v1/api-tokens",
            Requires::Admin,
            get(listing::every_token).with_state(state.clone()),
        )
        .route(
            "/api/v1/api-tokens/{token_id}",
            Requires::Admin,
            get(get_one).with_state(state.clone()),
        )
        .route(
            "/api/v1/api-tokens/{token_id}/actions/revoke",
            Requires::Admin,
            post(revoke_any).with_state(state.clone()),
        )
}

#[derive(Debug, Deserialize)]
struct TokenPath {
    token_id: ApiTokenId,
}

/// One answer for an unknown id and for a token of someone else, so that a caller cannot learn
/// which ids exist.
fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "api_token_not_found",
        "The token does not exist",
    )
}

async fn load(api: &CatalogApi, id: ApiTokenId) -> Result<OwnedToken, ApiError> {
    api.tokens.get_owned(id).await?.ok_or_else(not_found)
}

async fn get_one(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    ApiPath(path): ApiPath<TokenPath>,
) -> Result<Response, ApiError> {
    let found = load(&api, path.token_id).await?;
    let view = token_view(&found.token, &found.owner, api.clock.now());
    let mut response = Json(view).into_response();
    if let Ok(value) = HeaderValue::from_str(&tag(&found.token)) {
        response.headers_mut().insert(ETAG, value);
    }
    Ok(response)
}

/// The entity tag: what an edit or a revocation changes. The last use and the derived state move
/// without one, so they are not in it.
fn tag(token: &ApiToken) -> String {
    let writable = json!([
        token.name,
        token.scopes,
        token.expires_at.map(stamp),
        token.revoked_at.map(stamp),
    ]);
    if_match::content_tag(writable.to_string().as_bytes())
}

async fn revoke_mine(
    _proof: Authorized<InteractiveGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<TokenPath>,
) -> Result<Json<Value>, ApiError> {
    let found = load(&api, path.token_id).await?;
    if caller.principal().user_id != Some(found.token.user_id) {
        return Err(not_found());
    }
    revoke(&api, &caller, found).await
}

async fn revoke_any(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<TokenPath>,
) -> Result<Json<Value>, ApiError> {
    let found = load(&api, path.token_id).await?;
    revoke(&api, &caller, found).await
}

/// Revokes a token the caller may revoke. A repeat answers the same.
async fn revoke(
    api: &CatalogApi,
    caller: &AuditedCaller,
    found: OwnedToken,
) -> Result<Json<Value>, ApiError> {
    let OwnedToken { token, owner } = found;
    let now = api.clock.now();
    let revoked = revoke_token(api.tokens.as_ref(), api.audit.as_ref(), now, caller, token)
        .await
        .map_err(|error| match error {
            // The account was deleted with its tokens after the read.
            RevokeError::Store(StoreError::NotFound(_)) => not_found(),
            RevokeError::Store(error) => error.into(),
            RevokeError::Unrecorded(unrecorded) => unrecorded.into(),
        })?;
    Ok(Json(token_view(&revoked, &owner, now)))
}

/// Everything the answer needs is read before the token is stored: an error after that would leave
/// a usable token whose secret nobody saw. The one step that can still fail then is the audit
/// record, and [`withdraw`] covers it.
async fn create_token(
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
    let mut view = token_view(&issued.record, &TokenOwner::from(&user), api.clock.now());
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
        Ok(_) => unrecorded.answer(
            "The token was not created, because its audit record could not be written. \
             Try again later",
        ),
        Err(error) => {
            tracing::error!(%error, token_id = %token.id, "a token without an audit record could not be revoked");
            unrecorded.into()
        }
    }
}

/// True for a token the list shows as `active`: neither revoked nor expired at `now`.
pub(in crate::wiring) fn token_is_active(token: &ApiToken, now: OffsetDateTime) -> bool {
    TokenState::of(token, now) == TokenState::Active
}

fn token_view(token: &ApiToken, owner: &TokenOwner, now: OffsetDateTime) -> Value {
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
        "state": TokenState::of(token, now).as_str(),
        "owner": {
            "id": token.user_id.to_string(),
            "username": owner.username,
            "display_name": owner.display_name,
            "source": source_name(owner.source)
        },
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
