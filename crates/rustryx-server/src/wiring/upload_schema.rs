//! `GET /api/v1/formats/{format}/upload-schema`: what the upload page may offer for a format.
//!
//! No format is uploadable from the browser yet: the multipart `POST /api/v1/components` that
//! such a form would submit to does not exist, so a form must not be offered. Each format
//! answers `uploadable: false` with the reason, and the page sends the user to the client setup
//! panel, which shows the commands of the client that publishes to the repository. The answer
//! still carries every field the contract requires, so the page reads it like any other.
//!
//! [`uploadable_in_ui`] is the single answer. `GET /api/v1/formats` reports it as
//! `uploadable_in_ui` and this module reports it as `uploadable`, so the two cannot disagree.

use axum::Json;
use axum::routing::get;
use rustryx_api::{ApiError, ApiPath, Requires, RouteModule, RouteSet};
use rustryx_core::model::RepoFormat;
use serde::Deserialize;
use serde_json::{Value, json};

/// Whether the browser can publish to a repository of `format`.
///
/// False for every format until the multipart publish endpoint exists. When a format gains a
/// form, it is changed here, and the schema and the format list follow.
pub(super) const fn uploadable_in_ui(_format: RepoFormat) -> bool {
    false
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
    max_file_bytes: u64,
}

impl UploadSchemaModule {
    /// `max_file_bytes` is the largest single file a repository accepts (`limits.max_blob_bytes`).
    #[must_use]
    pub fn new(max_file_bytes: u64) -> Self {
        Self { max_file_bytes }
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
            get(schema).with_state(self.max_file_bytes),
        )
    }
}

#[derive(Debug, Deserialize)]
struct FormatPath {
    format: String,
}

async fn schema(
    axum::extract::State(max_file_bytes): axum::extract::State<u64>,
    ApiPath(path): ApiPath<FormatPath>,
) -> Result<Json<Value>, ApiError> {
    let format = path.format.parse::<RepoFormat>().map_err(|_| {
        ApiError::new(
            http::StatusCode::NOT_FOUND,
            "format_not_found",
            "No such format",
        )
    })?;
    let uploadable = uploadable_in_ui(format);
    Ok(Json(json!({
        "format": format.as_str(),
        "uploadable": uploadable,
        "reason": (!uploadable).then(|| reason(format)),
        "multi_file": false,
        "min_files": 0,
        "max_files": 0,
        "accepted_extensions": [],
        "max_file_bytes": max_file_bytes,
        "fields": [],
    })))
}

#[cfg(test)]
mod tests;
