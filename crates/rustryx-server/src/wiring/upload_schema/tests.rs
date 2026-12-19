use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use http::StatusCode;
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_core::error::AuthError;
use rustryx_core::identity::{AuthContext, AuthMethod, Credentials, Principal, UserSource};
use rustryx_core::model::RepoFormat;
use rustryx_core::ports::Authenticator;
use serde_json::Value;
use tower::ServiceExt;

use super::{UploadSchemaModule, uploadable_in_ui};

const MEMBER: &str = "Basic bWVtYmVyOng=";
const MAX_BLOB: u64 = 5_368_709_120;

/// Any account named in a `Basic` header signs in; there are no roles, because the form is for
/// every signed in account.
struct Anyone;

#[async_trait]
impl Authenticator for Anyone {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        _: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        let Credentials::Basic { username, .. } = credentials else {
            return Ok(None);
        };
        Ok(Some(Principal::new(
            username.clone(),
            UserSource::Local,
            AuthMethod::BasicLocal,
        )))
    }
}

fn app() -> axum::Router {
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Anyone));
    RouterBuilder::new(state)
        .module(Arc::new(UploadSchemaModule::new(MAX_BLOB)))
        .build()
}

async fn schema(format: &str, authorization: Option<&str>) -> (StatusCode, Value) {
    let mut request =
        http::Request::builder().uri(format!("/api/v1/formats/{format}/upload-schema"));
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    let response = app()
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn every_format_has_a_form_description_the_page_can_read() {
    for format in RepoFormat::ALL {
        let (status, body) = schema(format.as_str(), Some(MEMBER)).await;
        assert_eq!(status, StatusCode::OK, "{format}: {body}");
        assert_eq!(body["format"], format.as_str());
        // The contract makes every one of these required, whether or not a form is offered.
        for key in [
            "uploadable",
            "reason",
            "multi_file",
            "min_files",
            "max_files",
            "accepted_extensions",
            "max_file_bytes",
            "fields",
        ] {
            assert!(
                !body[key].is_null() || key == "reason",
                "{format} lacks {key}"
            );
        }
        assert_eq!(body["max_file_bytes"], MAX_BLOB);
    }
}

#[tokio::test]
async fn a_format_that_cannot_be_uploaded_from_the_browser_says_why_and_offers_no_form() {
    let (status, body) = schema("maven2", Some(MEMBER)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["uploadable"], false);
    let reason = body["reason"].as_str().expect("a reason");
    assert!(reason.contains("client"), "{reason}");
    assert_eq!(body["fields"].as_array().map(Vec::len), Some(0));
    assert_eq!(body["multi_file"], false);
    assert_eq!(body["max_files"], 0);

    let (_, docker) = schema("docker", Some(MEMBER)).await;
    assert_eq!(docker["uploadable"], false);
    assert!(
        docker["reason"]
            .as_str()
            .is_some_and(|text| text.contains("docker push"))
    );
}

#[tokio::test]
async fn the_format_list_and_the_form_agree_on_what_the_browser_can_upload() {
    for format in RepoFormat::ALL {
        let (_, body) = schema(format.as_str(), Some(MEMBER)).await;
        assert_eq!(
            body["uploadable"].as_bool(),
            Some(uploadable_in_ui(*format)),
            "{format}"
        );
    }
}

#[tokio::test]
async fn an_unknown_format_is_not_found() {
    let (status, body) = schema("cobol", Some(MEMBER)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "format_not_found");
}

#[tokio::test]
async fn an_anonymous_caller_is_asked_to_sign_in() {
    let (status, _) = schema("raw", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = schema("cobol", None).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "no format is revealed to anonymous callers"
    );
}
