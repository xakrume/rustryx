//! What an anonymous caller may reach: `GET /api/v1/anonymous-access`.

use axum::Json;
use axum::extract::State;
use rustryx_api::{AdminGrant, ApiError, Authorized};
use serde_json::{Value, json};

use super::CatalogApi;

pub(super) async fn anonymous_access(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
) -> Result<Json<Value>, ApiError> {
    let roles = api.roles.list().await?;
    let anonymous = roles.iter().find(|role| role.name == "nx-anonymous");
    let repos = api.repositories.list().await?;
    let public = repos.iter().filter(|repo| repo.allow_anonymous).count();
    Ok(Json(json!({
        "global_enabled": api.anonymous_enabled,
        "global_editable": false,
        "anonymous_role": {
            "id": anonymous.map(|role| role.id.to_string()).unwrap_or_default(),
            "name": "nx-anonymous"
        },
        "public_repository_count": public,
        "effective_repository_count": if api.anonymous_enabled { public } else { 0 }
    })))
}
