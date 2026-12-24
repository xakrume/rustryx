//! Groups of an identity provider and the roles they give: `GET /api/v1/idp-group-mappings`.

use axum::Json;
use axum::extract::State;
use rustryx_api::{AdminGrant, ApiError, ApiQuery, Authorized};
use rustryx_core::identity::IdpProvider;
use serde_json::{Value, json};

use super::{CatalogApi, ListQuery};

pub(super) async fn mappings(
    _proof: Authorized<AdminGrant>,
    State(api): State<CatalogApi>,
    ApiQuery(query): ApiQuery<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    let providers = match query.provider.as_deref() {
        Some("ldap") => vec![IdpProvider::Ldap],
        Some("oidc") | None => vec![IdpProvider::Oidc],
        Some(_) => {
            return Err(ApiError::bad_request("invalid_query", "Unknown provider"));
        }
    };
    let mut items = Vec::new();
    for provider in providers {
        items.extend(
            api.mappings
                .list(provider)
                .await?
                .into_iter()
                .map(|mapping| {
                    json!({
                        "id": mapping.id.to_string(),
                        "provider": match mapping.provider {
                            IdpProvider::Oidc => "oidc",
                            IdpProvider::Ldap => "ldap",
                        },
                        "external_group": mapping.external_group,
                        "role_id": mapping.role_id.to_string(),
                        "priority": mapping.priority
                    })
                }),
        );
    }
    Ok(Json(json!({ "items": items, "next": null })))
}
