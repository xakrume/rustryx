//! `GET /api/v1/formats/{format}/upload-schema`: what the upload page may offer for a format.
//!
//! A format that describes an upload form ([`FormatHandler::upload_form`]) answers
//! `uploadable: true` with that form, and the page submits it to the multipart
//! `POST /api/v1/components` (see `component_upload`). Every other format answers
//! `uploadable: false` with the reason, and the page sends the user to the client setup panel,
//! which shows the commands of the client that publishes to the repository. Either answer
//! carries every field the contract requires, so the page reads it like any other.
//!
//! One file per upload for now: `multi_file: false`, `max_files: 1`.
//!
//! [`uploadable_in_ui`] is the single answer. `GET /api/v1/formats` reports it as
//! `uploadable_in_ui` and this module reports it as `uploadable`, so the two cannot disagree. A
//! test in `component_upload` ties it to the formats that really have a form.
//!
//! [`FormatHandler::upload_form`]: rustryx_format_core::FormatHandler::upload_form

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::routing::get;
use rustryx_api::{ApiError, ApiPath, Requires, RouteModule, RouteSet};
use rustryx_core::model::RepoFormat;
use rustryx_format_core::{FieldKind, FieldScope, FormatRegistry, UploadField, UploadForm};
use serde::Deserialize;
use serde_json::{Value, json};

/// Whether the browser can publish to a repository of `format`.
///
/// The formats whose handler describes an upload form and builds an upload path. When a format
/// gains a form, add it here; the test in `component_upload` fails until it does.
pub(super) const fn uploadable_in_ui(format: RepoFormat) -> bool {
    matches!(format, RepoFormat::Maven2)
}

/// The forms of the formats that have one, read once from the registry.
#[must_use]
pub(super) fn forms(registry: &FormatRegistry) -> HashMap<RepoFormat, UploadForm> {
    RepoFormat::ALL
        .iter()
        .filter_map(|format| {
            let form = registry.get(*format)?.upload_form()?;
            Some((*format, form))
        })
        .collect()
}

/// Why there is no form, in words for the user.
fn reason(format: RepoFormat) -> &'static str {
    match format {
        RepoFormat::Docker | RepoFormat::Oci => {
            "Images are published with docker push or another OCI client. The client setup panel of the repository shows the commands."
        }
        _ => {
            "Files are published with the client of the format; uploading from the browser is not available yet. The client setup panel of the repository shows the commands."
        }
    }
}

/// The upload form descriptions.
pub struct UploadSchemaModule {
    state: SchemaState,
}

#[derive(Clone)]
struct SchemaState {
    max_file_bytes: u64,
    forms: Arc<HashMap<RepoFormat, UploadForm>>,
}

impl UploadSchemaModule {
    /// `max_file_bytes` is the largest single file a repository accepts
    /// (`limits.max_blob_bytes`); `forms` are the formats' own descriptions (see [`forms`]).
    #[must_use]
    pub(super) fn new(max_file_bytes: u64, forms: HashMap<RepoFormat, UploadForm>) -> Self {
        Self {
            state: SchemaState {
                max_file_bytes,
                forms: Arc::new(forms),
            },
        }
    }
}

impl RouteModule for UploadSchemaModule {
    fn name(&self) -> &'static str {
        "upload-schema"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        routes.route(
            "/api/v1/formats/{format}/upload-schema",
            Requires::Authenticated,
            get(schema).with_state(self.state.clone()),
        )
    }
}

#[derive(Debug, Deserialize)]
struct FormatPath {
    format: String,
}

async fn schema(
    axum::extract::State(state): axum::extract::State<SchemaState>,
    ApiPath(path): ApiPath<FormatPath>,
) -> Result<Json<Value>, ApiError> {
    let format = path.format.parse::<RepoFormat>().map_err(|_| {
        ApiError::new(
            http::StatusCode::NOT_FOUND,
            "format_not_found",
            "No such format",
        )
    })?;
    let form = state
        .forms
        .get(&format)
        .filter(|_| uploadable_in_ui(format));
    Ok(Json(match form {
        Some(form) => offered(format, form, state.max_file_bytes),
        None => withheld(format, state.max_file_bytes),
    }))
}

fn offered(format: RepoFormat, form: &UploadForm, max_file_bytes: u64) -> Value {
    json!({
        "format": format.as_str(),
        "uploadable": true,
        "reason": null,
        "multi_file": false,
        "min_files": 1,
        "max_files": 1,
        "accepted_extensions": form.accepted_extensions,
        "max_file_bytes": max_file_bytes,
        "fields": form.fields.iter().map(field).collect::<Vec<_>>(),
    })
}

fn withheld(format: RepoFormat, max_file_bytes: u64) -> Value {
    json!({
        "format": format.as_str(),
        "uploadable": false,
        "reason": reason(format),
        "multi_file": false,
        "min_files": 0,
        "max_files": 0,
        "accepted_extensions": [],
        "max_file_bytes": max_file_bytes,
        "fields": [],
    })
}

fn field(field: &UploadField) -> Value {
    json!({
        "name": field.name,
        "label": field.label,
        "type": match field.kind {
            FieldKind::String => "string",
            FieldKind::Integer => "integer",
            FieldKind::Boolean => "boolean",
            FieldKind::Enum => "enum",
        },
        "required": field.required,
        "scope": match field.scope {
            FieldScope::Component => "component",
            FieldScope::Asset => "asset",
        },
        "description": field.description,
        "pattern": field.pattern,
        "enum_values": field.enum_values,
        "derive_from": field.derive_from,
    })
}

#[cfg(test)]
mod tests;
