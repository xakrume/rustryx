//! Content selectors: `GET /api/v1/content-selectors`.

use axum::Json;
use axum::extract::State;
use rustryx_api::{AdminGrant, ApiError, Authorized};
use serde_json::{Value, json};

use super::CatalogApi;

pub(super) async fn selectors(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
) -> Result<Json<Value>, ApiError> {
    let items = api
        .selectors
        .list()
        .await?
        .into_iter()
        .map(|selector| {
            let mut value = serde_json::to_value(&selector).unwrap_or(json!({}));
            if let Some(object) = value.as_object_mut() {
                object.insert("used_by_privileges".into(), json!([]));
            }
            value
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({ "items": items, "next": null })))
}
