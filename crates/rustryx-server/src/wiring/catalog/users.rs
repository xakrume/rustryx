//! Accounts: `GET /api/v1/users`.

use axum::Json;
use axum::extract::State;
use rustryx_api::{AdminGrant, ApiError, ApiQuery, Authorized};
use rustryx_core::identity::User;
use rustryx_core::ports::PageRequest;
use serde_json::{Value, json};

use super::{CatalogApi, ListQuery, source_name, stamp};

pub(super) async fn users(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    ApiQuery(query): ApiQuery<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    let page = api
        .users
        .list(&PageRequest {
            limit: query.limit.unwrap_or(50).clamp(1, 200),
            after: query.after,
        })
        .await?;
    let needle = query.q.map(|value| value.to_ascii_lowercase());
    let items: Vec<Value> = page
        .items
        .into_iter()
        .filter(|user| {
            needle
                .as_ref()
                .is_none_or(|needle| user.username.to_ascii_lowercase().contains(needle))
        })
        .map(|user| user_view(&user))
        .collect();
    Ok(Json(json!({ "items": items, "next": page.next })))
}

fn user_view(user: &User) -> Value {
    json!({
        "id": user.id.to_string(),
        "username": user.username,
        "source": source_name(user.source),
        "issuer": user.issuer,
        "subject": user.subject,
        "email": user.email,
        "display_name": user.display_name,
        "enabled": user.enabled,
        "created_at": stamp(user.created_at),
        "last_login_at": null,
        "roles": [],
        "groups_seen": null,
        "token_count": 0,
        "tokens_valid_after": user.tokens_valid_after.map(stamp),
        "editable_fields": ["display_name", "email", "enabled", "roles", "password"],
        "read_only_reason": null
    })
}
