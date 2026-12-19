//! `/api/v1/settings/...`: the settings page.
//!
//! Today every value comes from the configuration file or the environment, so every section is
//! read only: `editable_fields` is empty and a change is refused with 409
//! `setting_managed_by_config`, naming the fields. The change endpoint is still the real one: it
//! checks the version (`If-Match`) and the field names exactly as it will once a field can be
//! edited at run time, so the page behaves the same on both sides of that change.
//!
//! The base URL stays a configuration value (`server.base_url`); this page shows it and says
//! where it comes from.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::header::{ETAG, IF_MATCH};
use http::{HeaderMap, HeaderValue, StatusCode};
use rustryx_api::{
    AdminGrant, ApiError, ApiJson, ApiPath, Authorized, Requires, RouteModule, RouteSet,
};
use rustryx_config::AppConfig;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use sections::Section;

mod sections;

/// The settings page of the API.
pub struct SettingsModule {
    sections: Arc<Vec<Section>>,
}

impl SettingsModule {
    /// Builds the sections from the configuration the node started with.
    #[must_use]
    pub fn new(config: &AppConfig) -> Self {
        Self {
            sections: Arc::new(sections::from_config(config)),
        }
    }
}

impl RouteModule for SettingsModule {
    fn name(&self) -> &'static str {
        "settings"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        let state = Arc::clone(&self.sections);
        routes
            .route(
                "/api/v1/settings/schema",
                Requires::Admin,
                get(schema).with_state(Arc::clone(&state)),
            )
            .route(
                "/api/v1/settings/{section}",
                Requires::Admin,
                get(read).put(update).with_state(state),
            )
    }
}

#[derive(Debug, Deserialize)]
struct SectionPath {
    section: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    values: Map<String, Value>,
}

fn section_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        "No such settings section",
    )
}

fn find<'a>(sections: &'a [Section], name: &str) -> Result<&'a Section, ApiError> {
    sections
        .iter()
        .find(|section| section.name == name)
        .ok_or_else(section_not_found)
}

/// The section as the contract describes it, with its version in `ETag`.
fn versioned(section: &Section) -> Response {
    let body = json!({
        "section": section.name,
        "values": section.values(),
        "sources": section.sources(),
        "editable_fields": [],
        "updated_at": null,
        "updated_by": null,
    });
    let mut response = (StatusCode::OK, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&section.etag()) {
        response.headers_mut().insert(ETAG, value);
    }
    response
}

async fn schema(
    _proof: Authorized<AdminGrant>,
    State(sections): State<Arc<Vec<Section>>>,
) -> Json<Value> {
    let by_name: Map<String, Value> = sections
        .iter()
        .map(|section| (section.name.to_owned(), section.schema()))
        .collect();
    Json(json!({ "sections": by_name }))
}

async fn read(
    _proof: Authorized<AdminGrant>,
    State(sections): State<Arc<Vec<Section>>>,
    ApiPath(path): ApiPath<SectionPath>,
) -> Result<Response, ApiError> {
    Ok(versioned(find(&sections, &path.section)?))
}

/// Checks `If-Match` against the version of `section`. Missing is 428. The comparison is
/// strong (RFC 9110): a weak tag never matches, `*` matches any version, and a list matches
/// when one of its tags does. Anything else, including a malformed header, is 412.
fn check_version(headers: &HeaderMap, section: &Section) -> Result<(), ApiError> {
    if !headers.contains_key(IF_MATCH) {
        return Err(ApiError::new(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "Send If-Match with the ETag you read",
        ));
    }
    let current = section.etag();
    let matches = headers
        .get_all(IF_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .any(|tag| tag == "*" || tag == current);
    if matches {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::PRECONDITION_FAILED,
        "precondition_failed",
        "If-Match does not name the current version of the section. Reload it and try again",
    ))
}

async fn update(
    _proof: Authorized<AdminGrant>,
    State(sections): State<Arc<Vec<Section>>>,
    ApiPath(path): ApiPath<SectionPath>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<Update>,
) -> Result<Response, ApiError> {
    let section = find(&sections, &path.section)?;
    check_version(&headers, section)?;
    let unknown: Vec<&str> = body
        .values
        .keys()
        .map(String::as_str)
        .filter(|key| section.fields.iter().all(|field| field.key != *key))
        .collect();
    if !unknown.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_input",
            format!(
                "The {} section has no setting named {}",
                section.name,
                unknown.join(", ")
            ),
        ));
    }
    if !body.values.is_empty() {
        let named: Vec<&str> = body.values.keys().map(String::as_str).collect();
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "setting_managed_by_config",
            format!(
                "Not editable here; change these in the configuration file or the environment: {}",
                named.join(", ")
            ),
        ));
    }
    Ok(versioned(section))
}

#[cfg(test)]
mod tests;
