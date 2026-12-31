//! The body of a privilege: `PrivilegeInput` of the contract.
//!
//! The grant is read by its `type` and not by the type of the store. The store knows kinds of
//! grants the contract does not let a client create, and the message of a deserializer would
//! name them.

use rustryx_api::ApiError;
use rustryx_core::identity::{Action, PrivilegeGrant};
use rustryx_core::ids::ContentSelectorId;
use rustryx_core::model::RepoFormat;
use rustryx_core::names::RepoName;
use rustryx_core::ports::role_admin::sorted_once;
use serde_json::{Map, Value};

use crate::wiring::catalog::roles::input::name_and_description;
use crate::wiring::catalog::users::input::{Faults, fields, invalid, text};

/// `maxLength` of `repository` in a grant.
const MAX_REPOSITORY_CHARS: usize = 128;
/// The repository of a grant on every repository.
const EVERY_REPOSITORY: &str = "*";
const GRANT: &str = "/grant";
const ACTIONS: &str = "/actions";

/// The fields of a grant. Every one its type does not have is a problem.
fn grant_fields(object: &Map<String, Value>, known: &[&str], faults: &mut Faults) {
    for name in object.keys().filter(|name| !known.contains(&name.as_str())) {
        let field = format!("{GRANT}/{name}");
        faults.add(field, "unknown_field", "The grant has no such field");
    }
}

/// `repository` of a grant: the name of a repository, which need not exist yet, or `*`.
fn repository(object: &Map<String, Value>, faults: &mut Faults) -> Option<String> {
    let field = "/grant/repository";
    let Some(value) = object.get("repository") else {
        faults.add(field, "required", "Name a repository, or * for every one");
        return None;
    };
    let name = text(value, field, faults)?;
    if name.is_empty() {
        faults.add(field, "required", "Name a repository, or * for every one");
    } else if name.chars().count() > MAX_REPOSITORY_CHARS {
        let message = "The repository name may have at most 128 characters";
        faults.add(field, "too_long", message);
    } else if name != EVERY_REPOSITORY && RepoName::parse(name).is_err() {
        let message = "Enter the name of a repository, or * alone for every repository";
        faults.add(field, "invalid", message);
    } else {
        return Some(name.to_owned());
    }
    None
}

/// A field that is not valid. Its problem is among the faults by then.
struct Refused;

/// `format` of a grant on repositories: a format, or null for every one. The field is required,
/// so that a client that forgot it does not grant every format.
fn format(object: &Map<String, Value>, faults: &mut Faults) -> Result<Option<RepoFormat>, Refused> {
    let field = "/grant/format";
    let Some(value) = object.get("format") else {
        let message = "Name a format, or null for every format";
        faults.add(field, "required", message);
        return Err(Refused);
    };
    if value.is_null() {
        return Ok(None);
    }
    let name = text(value, field, faults).ok_or(Refused)?;
    let format = serde_json::from_value::<RepoFormat>(Value::String(name.to_owned()));
    if format.is_err() {
        faults.add(field, "invalid", "There is no such format");
    }
    format.map(Some).map_err(|_| Refused)
}

fn selector(object: &Map<String, Value>, faults: &mut Faults) -> Option<ContentSelectorId> {
    let field = "/grant/selector_id";
    let Some(value) = object.get("selector_id") else {
        faults.add(field, "required", "Name a content selector");
        return None;
    };
    let id = serde_json::from_value::<ContentSelectorId>(value.clone());
    if id.is_err() {
        faults.wrong_type(field, "the id of a content selector");
    }
    id.ok()
}

/// `grant`: one of the two kinds a client may create.
fn grant(fields: &Map<String, Value>, faults: &mut Faults) -> Option<PrivilegeGrant> {
    let Some(value) = fields.get("grant") else {
        faults.add(GRANT, "required", "Say what the privilege applies to");
        return None;
    };
    let Some(object) = value.as_object() else {
        faults.wrong_type(GRANT, "an object");
        return None;
    };
    let field = "/grant/type";
    let Some(kind) = object.get("type") else {
        faults.add(field, "required", "Name the type of the grant");
        return None;
    };
    match text(kind, field, faults)? {
        "repository-view" => {
            grant_fields(object, &["type", "format", "repository"], faults);
            let (format, repository) = (format(object, faults), repository(object, faults));
            Some(PrivilegeGrant::RepositoryView {
                format: format.ok()?,
                repository: repository?,
            })
        }
        "repository-content-selector" => {
            grant_fields(object, &["type", "repository", "selector_id"], faults);
            let (repository, selector) = (repository(object, faults), selector(object, faults));
            Some(PrivilegeGrant::RepositoryContentSelector {
                repository: repository?,
                selector_id: selector?,
            })
        }
        "admin" => {
            let message = "The grant of everything is built in and cannot be created";
            faults.add(field, "not_creatable", message);
            None
        }
        _ => {
            let message = "The type is repository-view or repository-content-selector";
            faults.add(field, "invalid", message);
            None
        }
    }
}

/// `actions`: at least one, each once, in the order of the contract.
fn actions(fields: &Map<String, Value>, faults: &mut Faults) -> Vec<Action> {
    let Some(value) = fields.get("actions") else {
        faults.add(ACTIONS, "required", "Name at least one action");
        return Vec::new();
    };
    let Some(items) = value.as_array() else {
        faults.wrong_type(ACTIONS, "a list of actions");
        return Vec::new();
    };
    if items.is_empty() {
        faults.add(ACTIONS, "required", "Name at least one action");
    }
    let mut actions: Vec<Action> = Vec::with_capacity(items.len().min(4));
    for (index, item) in items.iter().enumerate() {
        let field = format!("{ACTIONS}/{index}");
        if !item.is_string() {
            faults.wrong_type(&field, "the name of an action");
            continue;
        }
        match serde_json::from_value::<Action>(item.clone()) {
            Ok(action) if actions.contains(&action) => {
                faults.add(field, "duplicate", "The action is named twice");
            }
            Ok(action) => actions.push(action),
            Err(_) => {
                let message = "The actions are browse, read, write and delete";
                faults.add(field, "invalid", message);
            }
        }
    }
    sorted_once(actions)
}

/// `PrivilegeInput` of the contract.
pub(super) struct PrivilegeInput {
    pub(super) name: String,
    pub(super) description: String,
    pub(super) grant: PrivilegeGrant,
    pub(super) actions: Vec<Action>,
}

impl PrivilegeInput {
    pub(super) fn parse(body: &Value) -> Result<Self, ApiError> {
        const KNOWN: [&str; 4] = ["name", "description", "grant", "actions"];
        let mut faults = Faults::default();
        let fields = fields(body, &KNOWN, &mut faults)?;
        let (name, description) = name_and_description(fields, &mut faults);
        let grant = grant(fields, &mut faults);
        let actions = actions(fields, &mut faults);
        faults.into_result()?;
        match (name, grant) {
            (Some(name), Some(grant)) => Ok(Self {
                name,
                description,
                grant,
                actions,
            }),
            // Unreachable: a missing one is a fault, and the faults were answered above.
            _ => Err(invalid("The request has invalid fields")),
        }
    }
}
