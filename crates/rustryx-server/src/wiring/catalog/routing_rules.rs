//! Routing rules: `GET /api/v1/routing-rules`.

use axum::Json;
use axum::extract::State;
use rustryx_api::{AdminGrant, ApiError, Authorized};
use serde_json::{Value, json};

use super::CatalogApi;

pub(super) async fn routing_rules(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
) -> Result<Json<Value>, ApiError> {
    let items = api
        .routing_rules
        .list()
        .await?
        .into_iter()
        .map(|rule| {
            let mut value = serde_json::to_value(&rule).unwrap_or(json!({}));
            if let Some(object) = value.as_object_mut() {
                object.insert("assigned_repositories".into(), json!([]));
            }
            value
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({ "items": items, "next": null })))
}
