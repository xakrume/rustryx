//! `PATCH /api/v1/repositories/{name}`.

use axum::extract::{FromRequest, Request, State};
use axum::response::Response;
use http::StatusCode;
use rustryx_api::{ApiError, ApiJson, ApiPath};
use serde_json::Value;

use super::super::if_match;
use super::super::mutation_audit::AuditedCaller;
use super::numbers::Counted;
use super::{NamePath, RepoApi, Sight, changes, load_for_change, merge, refusal, tagged};

pub(super) async fn patch(
    State(api): State<RepoApi>,
    caller: AuditedCaller,
    ApiPath(path): ApiPath<NamePath>,
    request: Request,
) -> Result<Response, ApiError> {
    let headers = request.headers().clone();
    let origin = api.views.public_origin(&headers)?;
    // The rights come first, so nothing about the version or the body tells a stranger that the
    // repository exists. That is why the body is no extractor of this handler.
    let current = load_for_change(&api, caller.principal(), &path.name).await?;
    let expected = if_match::require_version(&headers, current.version, refusal::RESOURCE)?;
    let ApiJson(body) = ApiJson::<Value>::from_request(request, &()).await?;
    let mut next = merge::merged(&api, &current, &body).await?;
    let stored = if changes::updated(&current, &next).is_some() {
        next.updated_at = api.clock.now();
        api.repositories
            .update_checked(&next, expected)
            .await
            .map_err(refusal::of_edit)?
    } else {
        current.clone()
    };
    // Compared with what is stored, not with what was asked for: the project of a repository
    // overrules its anonymous access.
    if let Some(change) = changes::updated(&current, &stored) {
        caller
            .record(api.audit.as_ref(), api.clock.now(), change)
            .await?;
    }
    let row = (stored, Sight::Whole);
    let counted = Counted::of(&api, std::slice::from_ref(&row)).await?;
    let (stored, sight) = row;
    let numbers = Some(counted.numbers(stored.id));
    let view = api
        .views
        .view(caller.principal(), &stored, sight, &origin, numbers)
        .await?;
    Ok(tagged(StatusCode::OK, view, stored.version))
}
