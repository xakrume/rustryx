//! The audit record of a mutating operation of `/api/v1`: the one place that writes it
//! (`docs/api-conventions.md`, section 13).
//!
//! A handler takes [`AuditedCaller`] as an extractor in place of `RequestPrincipal` and calls
//! [`AuditedCaller::record`] once, after the change is stored and before it builds its answer.
//! The extractor reads the actor, the client address and the request id, so a handler has no way
//! to leave one of them out. [`Change`] holds the rest: kind and action as the operation's
//! `x-audit` in the contract names them, the target, and the detail.
//!
//! **Secrets.** The scrubber is the one of `audit_guard.rs`: the composition root hands every
//! module the sink that is already behind it, so there is no second one here. It knows secrets by
//! their name and shape only. A detail therefore lists its fields one by one and never takes a
//! request body or a stored object as a whole.
//!
//! **Failure.** A `config_change` or `token_change` must not pass without its record (decision 27
//! of the conventions), so [`AuditedCaller::record`] returns [`Unrecorded`], which `?` turns into
//! the 503 the handler answers with. The ports have no transaction that spans a change and its
//! record: the change stays stored, and the message of the 503 says so. Only token creation takes
//! its change back (`catalog/tokens.rs`, `npm_tokens.rs`), because nobody ever saw the secret of
//! that token.

use std::fmt;
use std::net::IpAddr;

use axum::extract::FromRequestParts;
use http::StatusCode;
use http::request::Parts;
use rustryx_api::{
    ApiError, DEFAULT_RETRY_AFTER, RequestClientIp, RequestPrincipal, current_request_id,
};
use rustryx_core::audit::{AuditEvent, AuditKind};
use rustryx_core::error::StoreError;
use rustryx_core::identity::{ApiToken, Principal};
use rustryx_core::ids::ProjectId;
use rustryx_core::model::Repository;
use rustryx_core::ports::AuditSink;
use serde_json::{Value, json};
use time::OffsetDateTime;
use url::Url;

/// Who sent this request, from where, and under which request id.
pub(super) struct AuditedCaller {
    principal: Principal,
    client_ip: Option<IpAddr>,
    request_id: Option<String>,
}

impl<S: Send + Sync> FromRequestParts<S> for AuditedCaller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let RequestPrincipal(principal) =
            RequestPrincipal::from_request_parts(parts, state).await?;
        let Ok(RequestClientIp(client_ip)) =
            RequestClientIp::from_request_parts(parts, state).await;
        Ok(Self {
            principal,
            client_ip,
            request_id: current_request_id().map(|id| id.to_string()),
        })
    }
}

impl AuditedCaller {
    /// The caller of a route that has no extractor: a package client that signs in or out reaches
    /// the token issuer through the format engine (`npm_tokens.rs`).
    pub(super) fn of(
        principal: Principal,
        client_ip: Option<IpAddr>,
        request_id: Option<String>,
    ) -> Self {
        Self {
            principal,
            client_ip,
            request_id,
        }
    }

    /// The caller, for the decisions of the handler.
    pub(super) fn principal(&self) -> &Principal {
        &self.principal
    }

    /// Writes the record of a change that is already stored. `sink` is the guarded one of the
    /// composition root and `at` the clock of the module.
    ///
    /// # Errors
    /// [`Unrecorded`] for every failure of the sink.
    pub(super) async fn record(
        &self,
        sink: &dyn AuditSink,
        at: OffsetDateTime,
        change: Change,
    ) -> Result<(), Unrecorded> {
        let action = change.action;
        sink.record(self.event(at, change))
            .await
            .map_err(|source| Unrecorded { action, source })
    }

    fn event(&self, at: OffsetDateTime, change: Change) -> AuditEvent {
        let mut event = AuditEvent::new(
            change.kind,
            self.principal.username.clone(),
            change.action,
            "success",
        );
        event.at = at;
        event.actor_id = self.principal.user_id;
        event.actor_kind = self.principal.actor_kind();
        event.client_ip = self.client_ip.map(|ip| ip.to_string());
        event.request_id.clone_from(&self.request_id);
        event.target = Some(change.target);
        event.project_id = change.project;
        event.detail = change.detail;
        event
    }
}

/// The record of a stored change could not be written.
///
/// It is not logged here: it is the source of the 503, and the API boundary logs that once, with
/// the request id. The text names the action for that line.
#[derive(Debug)]
pub(super) struct Unrecorded {
    action: &'static str,
    source: StoreError,
}

impl Unrecorded {
    /// The 503 `store_unavailable` with a message that tells the caller what became of the change.
    pub(super) fn answer(self, message: &'static str) -> ApiError {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            message,
        )
        .with_retry_after(DEFAULT_RETRY_AFTER)
        .with_source(Box::new(self))
    }
}

impl fmt::Display for Unrecorded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the audit record of {} was not written", self.action)
    }
}

impl std::error::Error for Unrecorded {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

impl From<Unrecorded> for ApiError {
    fn from(error: Unrecorded) -> Self {
        error.answer(
            "The change was stored, but its audit record could not be written. \
             Check the current state before you repeat the request",
        )
    }
}

/// What a mutating operation changed.
pub(super) struct Change {
    kind: AuditKind,
    action: &'static str,
    target: String,
    project: Option<ProjectId>,
    detail: Value,
}

impl Change {
    /// `kind` and `action` are the `x-audit` of the operation, `target` the name or id of the
    /// object. The detail is empty until [`Change::with_detail`].
    pub(super) fn new(kind: AuditKind, action: &'static str, target: impl Into<String>) -> Self {
        Self {
            kind,
            action,
            target: target.into(),
            project: None,
            detail: json!({}),
        }
    }

    /// Puts the record into the log of a project.
    pub(super) fn in_project(self, project: ProjectId) -> Self {
        Self {
            project: Some(project),
            ..self
        }
    }

    /// Names of changed fields and values that are not secret. The guarded sink replaces the
    /// text of a field whose name says secret, `token_name` included.
    pub(super) fn with_detail(self, detail: Value) -> Self {
        Self { detail, ..self }
    }

    /// `repository.create`. Of a proxy only the upstream host is recorded: a path or a query can
    /// hold a credential no scrubber recognises. `format_config` is free JSON and stays out.
    pub(super) fn repository_created(repository: &Repository) -> Self {
        let upstream_host = repository
            .proxy
            .as_ref()
            .and_then(|proxy| Url::parse(&proxy.remote_url).ok())
            .and_then(|url| url.host_str().map(str::to_owned));
        let members = repository.group.as_ref().map(|group| &group.members);
        Self::new(
            AuditKind::ConfigChange,
            "repository.create",
            repository.name.as_str(),
        )
        .with_detail(json!({
            "format": repository.format,
            "repo_type": repository.repo_type,
            "blob_store_id": repository.blob_store_id,
            "write_policy": repository.write_policy,
            "allow_anonymous": repository.allow_anonymous,
            "online": repository.online,
            "quota_bytes": repository.quota_bytes,
            "upstream_host": upstream_host,
            "members": members,
        }))
    }

    /// `token.create`. The target is the id, because names are not unique. The hash and the
    /// display prefix (the first characters of the token) stay out.
    ///
    /// Every scope is written: a list cut short could hide a wildcard behind the scopes that are
    /// kept. The route bounds the row by refusing more scopes than the contract allows.
    pub(super) fn token_created(token: &ApiToken) -> Self {
        Self::new(AuditKind::TokenChange, "token.create", token.id.to_string()).with_detail(json!({
            "name": token.name,
            "scopes": token.scopes,
            "expires_at": token.expires_at.map(rfc3339),
        }))
    }

    /// `token.revoke`. The target is the id and the detail the name, for the same reasons as in
    /// [`Change::token_created`].
    pub(super) fn token_revoked(token: &ApiToken) -> Self {
        Self::new(AuditKind::TokenChange, "token.revoke", token.id.to_string())
            .with_detail(json!({ "name": token.name }))
    }
}

fn rfc3339(at: OffsetDateTime) -> Option<String> {
    at.format(&time::format_description::well_known::Rfc3339)
        .ok()
}

#[cfg(test)]
pub(super) mod tests;
