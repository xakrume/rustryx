//! The API tokens `npm login` hands out and `npm logout` takes back.
//!
//! The npm format knows the protocol and has no token repository; this is the other side of its
//! [`TokenIssuer`]. A token made here is an ordinary personal token: the owner sees it in the UI
//! and can revoke it there. The audit records are the ones of `/api/v1/me/tokens`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rustryx_api::DEFAULT_RETRY_AFTER;
use rustryx_auth::tokens::{
    self, DEFAULT_TOKEN_TTL, TokenCreateError, TokenSpec, hash_token, is_well_formed_token,
};
use rustryx_core::Secret;
use rustryx_core::error::AuthError;
use rustryx_core::identity::ApiToken;
use rustryx_core::ports::{AuditSink, Clock, TokenRepo};
use rustryx_format_core::FormatError;
use rustryx_format_npm::{SessionCaller, TokenIssuer};

use super::mutation_audit::{AuditedCaller, Change, Unrecorded};
use super::token_revocation::{RevokeError, revoke_token};

/// The name in the token list. It tells the owner where the token came from.
pub(super) const TOKEN_NAME: &str = "npm login";
/// No scope, which means the rights of the owner. A scope on the one repository would break
/// installs through a group, because a group authorizes each member on its own.
pub(super) const TOKEN_SCOPES: &[&str] = &[];
/// The default of every new token. The client has no way to ask for another lifetime.
pub(super) const TOKEN_LIFETIME: Duration = DEFAULT_TOKEN_TTL;

/// Issues and revokes through the token repository, with an audit record for each.
pub(super) struct NpmTokens {
    tokens: Arc<dyn TokenRepo>,
    audit: Arc<dyn AuditSink>,
    clock: Arc<dyn Clock>,
}

impl NpmTokens {
    /// `audit` is the guarded sink of the composition root.
    pub(super) fn new(
        tokens: Arc<dyn TokenRepo>,
        audit: Arc<dyn AuditSink>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            tokens,
            audit,
            clock,
        }
    }

    /// Makes a token without an audit record unusable. Nobody has seen its secret, so nobody
    /// misses it.
    async fn withdraw(&self, token: &ApiToken) {
        if let Err(error) = self.tokens.revoke(token.id, self.clock.now()).await {
            tracing::error!(
                %error,
                token_id = %token.id,
                "a token without an audit record could not be revoked"
            );
        }
    }
}

#[async_trait]
impl TokenIssuer for NpmTokens {
    async fn issue(&self, caller: SessionCaller<'_>) -> Result<Secret, FormatError> {
        // A principal without an account has no row a token could belong to.
        let owner = caller.principal.user_id.ok_or(FormatError::Forbidden)?;
        let spec = TokenSpec {
            name: TOKEN_NAME.to_owned(),
            scopes: TOKEN_SCOPES.iter().copied().map(str::to_owned).collect(),
            ttl: TOKEN_LIFETIME,
        };
        let issued = tokens::create_token(self.tokens.as_ref(), self.clock.as_ref(), owner, spec)
            .await
            .map_err(not_created)?;
        let change = Change::token_created(&issued.record);
        let recorded = audited(caller)
            .record(self.audit.as_ref(), self.clock.now(), change)
            .await;
        if let Err(unrecorded) = recorded {
            self.withdraw(&issued.record).await;
            return Err(not_recorded(
                &unrecorded,
                "the token was not created, because its audit record could not be written",
            ));
        }
        Ok(issued.secret)
    }

    async fn revoke(&self, caller: SessionCaller<'_>, token: &str) -> Result<(), FormatError> {
        // One answer for a malformed string, an unknown token, a robot token (another table) and a
        // token of someone else: the caller must not learn which strings are tokens.
        if !is_well_formed_token(token) {
            return Err(FormatError::NotFound);
        }
        let found = self.tokens.find_by_hash(&hash_token(token)).await?;
        let own = found.filter(|found| caller.principal.user_id == Some(found.user_id));
        let Some(record) = own else {
            return Err(FormatError::NotFound);
        };
        let revoked = revoke_token(
            self.tokens.as_ref(),
            self.audit.as_ref(),
            self.clock.now(),
            &audited(caller),
            record,
        )
        .await;
        match revoked {
            Ok(_) => Ok(()),
            Err(RevokeError::Store(error)) => Err(error.into()),
            Err(RevokeError::Unrecorded(unrecorded)) => Err(not_recorded(
                &unrecorded,
                "the token was revoked, but its audit record could not be written",
            )),
        }
    }
}

fn audited(caller: SessionCaller<'_>) -> AuditedCaller {
    AuditedCaller::of(
        caller.principal.clone(),
        caller.client_ip,
        caller.request_id.map(str::to_owned),
    )
}

/// The answer to a login that stored no token. The cause goes to the log only.
fn not_created(error: TokenCreateError) -> FormatError {
    match error {
        // This is how `rustryx_auth` reports a store that is down.
        TokenCreateError::Auth(AuthError::ProviderUnavailable(cause)) => {
            tracing::error!(%cause, "npm login could not store a token");
            FormatError::Unavailable {
                reason: "the token could not be created, try again later",
                retry_after: Some(DEFAULT_RETRY_AFTER),
            }
        }
        // The specification is ours, so an invalid one is a fault of the node as well.
        error => FormatError::internal(format!("npm login could not create a token: {error}")),
    }
}

/// 503, as on `/api/v1`: a token change must not pass without its record.
fn not_recorded(unrecorded: &Unrecorded, reason: &'static str) -> FormatError {
    let cause: &(dyn std::error::Error + 'static) = unrecorded;
    tracing::error!(error = cause, "npm session change without an audit record");
    FormatError::Unavailable {
        reason,
        retry_after: Some(DEFAULT_RETRY_AFTER),
    }
}
