//! Roles and the privileges they carry: `GET /api/v1/roles` and `GET /api/v1/privileges`.

use axum::Json;
use axum::extract::State;
use rustryx_api::{AdminGrant, ApiError, Authorized};
use serde_json::{Value, json};

use super::CatalogApi;

pub(super) async fn roles(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
) -> Result<Json<Value>, ApiError> {
    let items = api
        .roles
        .list()
        .await?
        .into_iter()
        .map(|role| {
            let mut value = serde_json::to_value(&role).unwrap_or(json!({}));
            if let Some(object) = value.as_object_mut() {
                object.insert("privileges".into(), json!([]));
                object.insert("nested_roles".into(), json!([]));
                object.insert("assigned_users".into(), json!(0));
                object.insert("mapped_groups".into(), json!(0));
            }
            value
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({ "items": items, "next": null })))
}

pub(super) async fn privileges(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
) -> Result<Json<Value>, ApiError> {
    let items = api
        .privileges
        .list()
        .await?
        .into_iter()
        .map(|privilege| {
            let mut value = serde_json::to_value(&privilege).unwrap_or(json!({}));
            if let Some(object) = value.as_object_mut() {
                object.insert("roles".into(), json!([]));
                object.insert("selector".into(), Value::Null);
            }
            value
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({ "items": items, "next": null })))
}
