//! The upload form of a format, for the browser.
//!
//! A format knows which coordinates name one of its files and which extensions it takes, so the
//! form description and the path a form names are the format's, not the HTTP layer's. The layer
//! above turns the description into the `UploadSchema` JSON, and the path into a synthetic `PUT`
//! that goes through the same engine as a client's own `PUT`: authorization, write policy, quota,
//! audit and events apply exactly once.

use serde_json::{Map, Value};

/// The JSON type of a form field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// Text.
    String,
    /// A whole number.
    Integer,
    /// A switch.
    Boolean,
    /// One of a fixed list of strings.
    Enum,
}

/// Whether a field is given once per component or once per uploaded file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldScope {
    /// Once.
    Component,
    /// Once per file.
    Asset,
}

/// One input of an upload form.
#[derive(Debug, Clone, PartialEq)]
pub struct UploadField {
    /// The key in the `attributes` of the request.
    pub name: &'static str,
    /// What the form shows.
    pub label: &'static str,
    /// The JSON type.
    pub kind: FieldKind,
    /// The user has to give a value, unless the server derives it.
    pub required: bool,
    /// Component or asset.
    pub scope: FieldScope,
    /// Help text.
    pub description: Option<&'static str>,
    /// A regular expression a value should match (a hint for the form; the server enforces the
    /// real rules).
    pub pattern: Option<&'static str>,
    /// The values of an [`FieldKind::Enum`] field.
    pub enum_values: Option<Vec<&'static str>>,
    /// Only `"filename"` today: the server fills an empty field from the uploaded file's name.
    /// Advertise it only when [`crate::FormatHandler::upload_path`] really does.
    pub derive_from: Option<&'static str>,
}

/// What a browser may upload to a repository of a format.
#[derive(Debug, Clone, PartialEq)]
pub struct UploadForm {
    /// Extensions a file may have, with the leading dot (`.jar`).
    pub accepted_extensions: Vec<&'static str>,
    /// The inputs, component scope first.
    pub fields: Vec<UploadField>,
}

/// The values of a form, for [`crate::FormatHandler::upload_path`].
#[derive(Debug, Clone, Copy)]
pub struct UploadInput<'a> {
    /// Values of the `component` scope fields.
    pub component: &'a Map<String, Value>,
    /// Values of the `asset` scope fields of this file.
    pub asset: &'a Map<String, Value>,
    /// The name the browser gave the file. It names nothing but the extension.
    pub file_name: &'a str,
}

impl<'a> UploadInput<'a> {
    /// A text value of the component or the asset (the asset wins), trimmed. `None` when it is
    /// missing, empty or not text.
    #[must_use]
    pub fn text(&self, name: &str) -> Option<&'a str> {
        [self.asset, self.component]
            .into_iter()
            .find_map(|values| values.get(name))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
    }
}
