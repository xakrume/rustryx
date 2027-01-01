//! The six 409 codes of the mutating operations.

use axum::body::to_bytes;
use axum::response::IntoResponse;
use serde_json::{Value, json};

use super::*;

async fn body(error: ApiError) -> Value {
    let response = error.into_response();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("json")
}

#[tokio::test]
async fn conflicts_without_details_render_code_and_message_only() {
    for (error, code, message) in [
        (
            ApiError::last_admin(),
            "last_admin",
            "The change would remove the last administrator",
        ),
        (
            ApiError::builtin_read_only(),
            "builtin_read_only",
            "Built-in objects cannot be edited or deleted",
        ),
        (
            ApiError::role_cycle(),
            "role_cycle",
            "The nesting of roles would form a cycle",
        ),
        (
            ApiError::external_identity(),
            "external_identity",
            "This value is managed by the identity provider and cannot be changed here",
        ),
        (
            ApiError::cannot_modify_self(),
            "cannot_modify_self",
            "You cannot disable, delete or demote the account in use",
        ),
    ] {
        assert_eq!(error.code(), code);
        assert!(error.details().is_none(), "{code}");
        assert_eq!(
            body(error).await,
            json!({ "error": { "code": code, "message": message } })
        );
    }
}

#[tokio::test]
async fn resource_in_use_lists_its_dependents() {
    let error = ApiError::resource_in_use(vec![Dependent::new("repository", "npm-proxy")]);
    assert_eq!(
        body(error).await,
        json!({ "error": {
            "code": "resource_in_use",
            "message": "The object is used by other objects, nothing was changed",
            "details": { "dependents": [{ "kind": "repository", "name": "npm-proxy" }] },
        } })
    );
}

/// The contract promises the key on this code, and a blob store can be held by blob rows alone,
/// with no repository to name.
#[tokio::test]
async fn resource_in_use_keeps_the_key_when_no_dependent_can_be_named() {
    let json = body(ApiError::resource_in_use(Vec::new())).await;
    assert_eq!(json["error"]["details"], json!({ "dependents": [] }));
}
