//! `GET` and `PUT /api/v1/system/read-only`: the administrator switches the write freeze.
//!
//! The SQL guard reads the same `system.read_only` row. This route is the only way an
//! operator is meant to write it, and every change is recorded in the audit log.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::header::ETAG;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::{HeaderMap, HeaderValue, StatusCode};
use rustryx_api::{
    AdminGrant, ApiError, ApiJson, Authorized, Requires, RouteModule, RouteSet, read_only_state,
};
use rustryx_core::audit::AuditKind;
use rustryx_core::ports::{AuditSink, Clock, SecretView, SystemConfigRepo};
use rustryx_core::settings::ReadOnlyState;
use serde::Deserialize;
use serde_json::json;

use super::if_match;
use super::mutation_audit::{AuditedCaller, Change};

/// Longest reason an operator may store. The status page and `/api/v1/me` show this text.
const MAX_REASON_CHARS: usize = 500;

/// Ports the freeze route reads and writes.
#[derive(Clone)]
pub struct ReadOnlyDeps {
    /// The `system.read_only` row.
    pub config: Arc<dyn SystemConfigRepo>,
    /// Wall clock for `set_at`.
    pub clock: Arc<dyn Clock>,
    /// The `system.read_only` record.
    pub audit: Arc<dyn AuditSink>,
}

/// The freeze switch of `/api/v1`.
pub struct ReadOnlyModule {
    state: ReadOnlyDeps,
}

impl ReadOnlyModule {
    /// Builds the module.
    #[must_use]
    pub fn new(deps: ReadOnlyDeps) -> Self {
        Self { state: deps }
    }
}

impl RouteModule for ReadOnlyModule {
    fn name(&self) -> &'static str {
        "read-only"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        routes.route(
            "/api/v1/system/read-only",
            Requires::Admin,
            get(read).put(update).with_state(self.state.clone()),
        )
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    enabled: bool,
    reason: String,
}

fn invalid(message: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_input", message)
}

async fn current(config: &dyn SystemConfigRepo) -> Result<(ReadOnlyState, i64), ApiError> {
    let state = read_only_state(config).await?;
    let revision = config
        .get(rustryx_api::READ_ONLY_KEY, SecretView::Mask)
        .await?
        .map_or(0, |entry| entry.revision);
    Ok((state, revision))
}

fn document(state: &ReadOnlyState, revision: i64) -> Response {
    let body = json!({
        "enabled": state.enabled,
        "reason": state.reason,
        "set_by": state.set_by.map(|id| id.to_string()),
        "set_at": state.set_at.map(|at| {
            at.format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default()
        }),
        "revision": revision,
    });
    let mut response = (StatusCode::OK, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&if_match::version_tag(revision)) {
        response.headers_mut().insert(ETAG, value);
    }
    response
}

async fn read(
    _proof: Authorized<AdminGrant>,
    State(api): State<ReadOnlyDeps>,
) -> Result<Response, ApiError> {
    let (state, revision) = current(api.config.as_ref()).await?;
    Ok(document(&state, revision))
}

async fn update(
    _proof: Authorized<AdminGrant>,
    State(api): State<ReadOnlyDeps>,
    caller: AuditedCaller,
    headers: HeaderMap,
    ApiJson(body): ApiJson<Update>,
) -> Result<Response, ApiError> {
    let reason = body.reason.trim();
    if reason.chars().count() > MAX_REASON_CHARS {
        return Err(invalid("The reason is longer than 500 characters"));
    }
    if body.enabled && reason.is_empty() {
        return Err(invalid("A freeze needs a reason"));
    }

    let (_, revision) = current(api.config.as_ref()).await?;
    if_match::require(&headers, &if_match::version_tag(revision), "read only mode")?;

    let now = api.clock.now();
    let state = ReadOnlyState {
        enabled: body.enabled,
        reason: reason.to_owned(),
        set_by: caller.principal().user_id,
        set_at: Some(now),
    };
    let value = serde_json::to_value(&state).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The read only state could not be stored",
        )
    })?;
    let expected = (revision > 0).then_some(revision);
    let stored = api
        .config
        .put(
            rustryx_api::READ_ONLY_KEY,
            &value,
            &[],
            expected,
            caller.principal().user_id,
        )
        .await?;

    caller
        .record(
            api.audit.as_ref(),
            now,
            Change::new(
                AuditKind::SettingsChange,
                "system.read_only",
                "system.read_only",
            )
            .with_detail(json!({
                "enabled": state.enabled,
                "reason": state.reason,
            })),
        )
        .await?;

    Ok(document(&state, stored.revision))
}
