//! Revoking a personal API token and writing its audit record: the one place that does both, for
//! the two routes of `/api/v1` (`catalog/tokens.rs`) and for `npm logout` (`npm_tokens.rs`).
//!
//! Who may revoke the token is decided before: the port takes any id. The token is refused from
//! the next request on, because the authenticator reads it on every request and keeps none.

use rustryx_core::error::StoreError;
use rustryx_core::identity::ApiToken;
use rustryx_core::ports::{AuditSink, TokenRepo};
use time::OffsetDateTime;

use super::mutation_audit::{AuditedCaller, Change, Unrecorded};

/// Why a revocation is not answered as done. The callers answer in the words of their protocol.
#[derive(Debug)]
pub(super) enum RevokeError {
    /// The store refused or failed. The token may still be usable.
    Store(StoreError),
    /// The token is revoked, and its audit record could not be written.
    Unrecorded(Unrecorded),
}

/// Revokes `token` and records it for `caller`. Returns the token as it is stored now.
///
/// A token that is revoked already is returned as it is, without a second record. That holds for
/// two requests at once as well: the store says which of them was the first.
///
/// # Errors
/// [`RevokeError`]. A repeat after [`RevokeError::Unrecorded`] succeeds and writes no record,
/// because it finds a revoked token.
pub(super) async fn revoke_token(
    tokens: &dyn TokenRepo,
    audit: &dyn AuditSink,
    at: OffsetDateTime,
    caller: &AuditedCaller,
    token: ApiToken,
) -> Result<ApiToken, RevokeError> {
    if token.revoked_at.is_some() {
        return Ok(token);
    }
    let revocation = tokens
        .revoke(token.id, at)
        .await
        .map_err(RevokeError::Store)?;
    if revocation.first {
        caller
            .record(audit, at, Change::token_revoked(&token))
            .await
            .map_err(RevokeError::Unrecorded)?;
    }
    Ok(ApiToken {
        revoked_at: Some(revocation.revoked_at),
        ..token
    })
}
