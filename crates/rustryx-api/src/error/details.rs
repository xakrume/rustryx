//! `error.details`: what a client may be told about a refusal beyond its code and message.
//!
//! The types mirror the schemas `ErrorDetails`, `FieldError`, `Dependent` and
//! `SelectorCompileIssue` of the contract.
//! Every key is a field here, so a misspelt or repeated key cannot be written. Everything in
//! them is client-visible. There is deliberately no conversion from an error type and no free
//! JSON value: a handler names each piece it shows, and the text of a backend error (SQL,
//! paths, upstream addresses) has no way in unless a handler puts it there by hand.

use rustryx_core::model::WritePolicy;
use serde::Serialize;
use uuid::Uuid;

use super::clean_message;

/// One field level validation problem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldError {
    field: String,
    code: &'static str,
    message: String,
}

impl FieldError {
    /// `field` is a JSON pointer into the request body (`/proxy/remote_url`) or the name of a
    /// query parameter, `code` the stable code of the violated rule, `message` a text written
    /// for clients.
    #[must_use]
    pub fn new(field: impl Into<String>, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            field: clean_message(&field.into()),
            code,
            message: clean_message(&message.into()),
        }
    }
}

/// An object that blocks a change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dependent {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<Uuid>,
    name: String,
}

impl Dependent {
    /// `kind` is the entity kind (`repository`, `role`), `name` the name a user knows it by.
    /// The caller must be allowed to see the object: its name goes to the client.
    #[must_use]
    pub fn new(kind: &'static str, name: impl Into<String>) -> Self {
        Self {
            kind,
            id: None,
            name: clean_message(&name.into()),
        }
    }

    /// Adds the id of the object.
    #[must_use]
    pub fn with_id(self, id: Uuid) -> Self {
        Self {
            id: Some(id),
            ..self
        }
    }
}

/// One compile error of a content selector expression. The answers of the selector helpers, which
/// report a broken expression as a result and not as an error, carry the same object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompileIssue {
    kind: &'static str,
    message: String,
    offset: Option<usize>,
}

impl CompileIssue {
    /// `kind` is the class of the error, `message` a text written for clients, `offset` the byte
    /// in the expression. Without a position the key is rendered as null.
    #[must_use]
    pub fn new(kind: &'static str, message: impl Into<String>, offset: Option<usize>) -> Self {
        Self {
            kind,
            message: clean_message(&message.into()),
            offset,
        }
    }
}

/// The optional structured part of an error. A key that was not set is absent from the JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ErrorDetails {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fields: Vec<FieldError>,
    // An option and not a bare list: `resource_in_use` promises the key even when the object
    // that holds the resource has no name to show.
    #[serde(skip_serializing_if = "Option::is_none")]
    dependents: Option<Vec<Dependent>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    compile_errors: Vec<CompileIssue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<WritePolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    min_prefix: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_days: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    component_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    used_bytes: Option<u64>,
}

impl ErrorDetails {
    /// Details with nothing set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Field level errors (`invalid_input`, `immutable_field`, `invalid_pattern`,
    /// `invalid_selector`).
    #[must_use]
    pub fn with_fields(self, fields: Vec<FieldError>) -> Self {
        Self { fields, ..self }
    }

    /// The objects that block the change (`resource_in_use`). An empty list renders as `[]`.
    #[must_use]
    pub fn with_dependents(self, dependents: Vec<Dependent>) -> Self {
        Self {
            dependents: Some(dependents),
            ..self
        }
    }

    /// Why a content selector expression does not compile (`invalid_selector`).
    #[must_use]
    pub fn with_compile_errors(self, compile_errors: Vec<CompileIssue>) -> Self {
        Self {
            compile_errors,
            ..self
        }
    }

    /// The write policy that refused a write (`write_policy_violation`).
    #[must_use]
    pub fn with_policy(self, policy: WritePolicy) -> Self {
        Self {
            policy: Some(policy),
            ..self
        }
    }

    /// The name of the SSRF or immutability rule behind the refusal (`upstream_url_rejected`,
    /// `immutable_tag`). The name only, never the address that was refused.
    #[must_use]
    pub fn with_rule(self, rule: impl Into<String>) -> Self {
        Self {
            rule: Some(clean_message(&rule.into())),
            ..self
        }
    }

    /// The minimum search prefix (`query_too_short`).
    #[must_use]
    pub fn with_min_prefix(self, characters: u32) -> Self {
        Self {
            min_prefix: Some(characters),
            ..self
        }
    }

    /// The longest time range the endpoint serves (`range_too_large`).
    #[must_use]
    pub fn with_max_days(self, days: u32) -> Self {
        Self {
            max_days: Some(days),
            ..self
        }
    }

    /// Components still in the repository (`repository_not_empty`).
    #[must_use]
    pub fn with_component_count(self, count: u64) -> Self {
        Self {
            component_count: Some(count),
            ..self
        }
    }

    /// Limit and usage of the quota that would be exceeded (`quota_exceeded`).
    #[must_use]
    pub fn with_quota(self, limit_bytes: u64, used_bytes: u64) -> Self {
        Self {
            limit_bytes: Some(limit_bytes),
            used_bytes: Some(used_bytes),
            ..self
        }
    }

    /// True when no key would be rendered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[cfg(test)]
mod tests;
