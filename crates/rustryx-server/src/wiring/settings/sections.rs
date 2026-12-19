//! The sections of the settings page and the fields they show.
//!
//! Every value here is read from the configuration the node started with, so every field is
//! read only. A value that equals the built in default reports `default` as its source, any
//! other value `config` (the file or the environment): the loaded configuration does not
//! remember which of the two set a value that happens to equal the default.
//!
//! Nothing secret belongs in a section: keys, passwords and tokens are not fields, and not even
//! as "is set" flags.

use rustryx_config::AppConfig;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// The JSON Schema type a form control is built from.
#[derive(Debug, Clone, Copy)]
pub(super) enum Kind {
    Integer,
    Boolean,
    String,
    /// A string that may be unset, which reads as `null`.
    OptionalString,
}

impl Kind {
    fn schema_type(self) -> Value {
        match self {
            Self::Integer => json!("integer"),
            Self::Boolean => json!("boolean"),
            Self::String => json!("string"),
            Self::OptionalString => json!(["string", "null"]),
        }
    }
}

/// One setting.
#[derive(Debug)]
pub(super) struct Field {
    pub key: &'static str,
    kind: Kind,
    title: &'static str,
    description: &'static str,
    pub value: Value,
    pub source: &'static str,
}

impl Field {
    fn new(
        config: &AppConfig,
        defaults: &AppConfig,
        spec: (&'static str, Kind, &'static str, &'static str),
        pick: fn(&AppConfig) -> Value,
    ) -> Self {
        let (key, kind, title, description) = spec;
        let value = pick(config);
        let source = if value == pick(defaults) {
            "default"
        } else {
            "config"
        };
        Self {
            key,
            kind,
            title,
            description,
            value,
            source,
        }
    }

    fn schema(&self) -> Value {
        json!({
            "type": self.kind.schema_type(),
            "title": self.title,
            "description": self.description,
        })
    }
}

/// One section of the page.
#[derive(Debug)]
pub(super) struct Section {
    pub name: &'static str,
    pub fields: Vec<Field>,
}

impl Section {
    /// The JSON Schema of the section, for the form.
    pub fn schema(&self) -> Value {
        let properties: Map<String, Value> = self
            .fields
            .iter()
            .map(|field| (field.key.to_owned(), field.schema()))
            .collect();
        json!({ "type": "object", "properties": properties })
    }

    /// Values by field.
    pub fn values(&self) -> Map<String, Value> {
        self.fields
            .iter()
            .map(|field| (field.key.to_owned(), field.value.clone()))
            .collect()
    }

    /// Source by field.
    pub fn sources(&self) -> Map<String, Value> {
        self.fields
            .iter()
            .map(|field| (field.key.to_owned(), json!(field.source)))
            .collect()
    }

    /// The version of the section: it changes when a value does. The configuration cannot
    /// change while the node runs, so this is stable for the life of the process.
    pub fn etag(&self) -> String {
        let bytes = serde_json::to_vec(&Value::Object(self.values())).unwrap_or_default();
        let hex: String = Sha256::digest(bytes)
            .iter()
            .take(16)
            .flat_map(|byte| [byte >> 4, byte & 0x0f])
            .filter_map(|nibble| char::from_digit(u32::from(nibble), 16))
            .collect();
        format!("\"{hex}\"")
    }
}

/// The sections of this node.
pub(super) fn from_config(config: &AppConfig) -> Vec<Section> {
    let defaults = AppConfig::default();
    let field = |spec, pick| Field::new(config, &defaults, spec, pick);
    vec![
        Section {
            name: "general",
            fields: vec![
                field(
                    (
                        "environment",
                        Kind::String,
                        "Environment",
                        "Production refuses weak or default credentials; development relaxes them for local work.",
                    ),
                    |c| json!(c.environment),
                ),
                field(
                    (
                        "base_url",
                        Kind::OptionalString,
                        "Base URL",
                        "The address users reach the server at. Client snippets and links use it. When it is not set, the address of the request is used.",
                    ),
                    |c| json!(c.server.base_url),
                ),
            ],
        },
        Section {
            name: "security",
            fields: vec![
                field(
                    (
                        "require_https",
                        Kind::Boolean,
                        "Require HTTPS",
                        "Passwords sent over plain HTTP are refused.",
                    ),
                    |c| json!(c.server.require_https),
                ),
                field(
                    (
                        "anonymous_access_enabled",
                        Kind::Boolean,
                        "Anonymous access",
                        "Whether repositories may be read without signing in. A repository still has to allow it too.",
                    ),
                    |c| json!(c.auth.anonymous_enabled),
                ),
                field(
                    (
                        "session_idle_timeout_secs",
                        Kind::Integer,
                        "Session idle timeout (seconds)",
                        "A session ends after this long without activity.",
                    ),
                    |c| json!(c.auth.session.idle_timeout_secs),
                ),
                field(
                    (
                        "session_absolute_timeout_secs",
                        Kind::Integer,
                        "Session absolute lifetime (seconds)",
                        "A session ends this long after sign in, however active it is.",
                    ),
                    |c| json!(c.auth.session.absolute_timeout_secs),
                ),
            ],
        },
        Section {
            name: "storage",
            fields: vec![field(
                (
                    "max_blob_bytes",
                    Kind::Integer,
                    "Largest file (bytes)",
                    "The largest single file a repository accepts.",
                ),
                |c| json!(c.limits.max_blob_bytes),
            )],
        },
    ]
}
