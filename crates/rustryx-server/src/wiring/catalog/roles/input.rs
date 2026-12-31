//! The body of a role, `RoleInput` of the contract, and the two fields a role and a privilege
//! share: the name and the description.
//!
//! A body is read field by field, as the bodies of the accounts are (`users::input`): every
//! problem is reported at once with a pointer to its field.

use rustryx_api::ApiError;
use rustryx_core::ids::{PrivilegeId, RoleId};
use rustryx_core::ports::role_admin::sorted_once;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::wiring::catalog::users::input::{Faults, checked, fields, invalid};

/// `maxLength` of `name`.
const MAX_NAME_CHARS: usize = 128;
/// `maxLength` of `description`.
const MAX_DESCRIPTION_CHARS: usize = 1024;
/// `maxItems` of `privilege_ids`.
const MAX_PRIVILEGES: usize = 256;
/// `maxItems` of `nested_role_ids`.
const MAX_NESTED_ROLES: usize = 64;

fn name_problem(name: &str) -> Option<(&'static str, &'static str)> {
    if name.trim().is_empty() {
        Some(("required", "Enter a name"))
    } else if name.chars().count() > MAX_NAME_CHARS {
        Some(("too_long", "The name may have at most 128 characters"))
    } else if name.chars().any(char::is_control) {
        Some((
            "invalid_characters",
            "The name must not hold control characters",
        ))
    } else {
        None
    }
}

fn description_problem(text: &str) -> Option<(&'static str, &'static str)> {
    if text.chars().count() > MAX_DESCRIPTION_CHARS {
        Some((
            "too_long",
            "The description may have at most 1024 characters",
        ))
    } else if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        Some((
            "invalid_characters",
            "The description must not hold control characters other than line breaks and tabs",
        ))
    } else {
        None
    }
}

/// `name`, which a body must have, and `description`, which is empty when the body has none.
/// `None` for a name that is missing or not valid: that is a fault by then.
pub(in crate::wiring::catalog) fn name_and_description(
    fields: &Map<String, Value>,
    faults: &mut Faults,
) -> (Option<String>, String) {
    let name = if let Some(value) = fields.get("name") {
        checked(value, "/name", name_problem, faults)
    } else {
        faults.add("/name", "required", "Enter a name");
        None
    };
    let description = fields
        .get("description")
        .and_then(|value| checked(value, "/description", description_problem, faults));
    (name, description.unwrap_or_default())
}

/// A list of at most `max` ids, in the order of the ids and each once: a repeat says nothing
/// more than the first mention does.
fn ids<T: DeserializeOwned + Ord>(
    fields: &Map<String, Value>,
    name: &str,
    max: usize,
    faults: &mut Faults,
) -> Vec<T> {
    let field = format!("/{name}");
    let Some(value) = fields.get(name) else {
        return Vec::new();
    };
    let Some(items) = value.as_array() else {
        faults.wrong_type(&field, "a list of ids");
        return Vec::new();
    };
    if items.len() > max {
        faults.add(field, "too_many", &format!("At most {max} ids"));
        return Vec::new();
    }
    let mut ids = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        match serde_json::from_value::<T>(item.clone()) {
            Ok(id) => ids.push(id),
            Err(_) => faults.wrong_type(&format!("{field}/{index}"), "an id"),
        }
    }
    sorted_once(ids)
}

/// `RoleInput` of the contract.
pub(super) struct RoleInput {
    pub(super) name: String,
    pub(super) description: String,
    pub(super) privilege_ids: Vec<PrivilegeId>,
    pub(super) nested_role_ids: Vec<RoleId>,
}

impl RoleInput {
    pub(super) fn parse(body: &Value) -> Result<Self, ApiError> {
        const KNOWN: [&str; 4] = ["name", "description", "privilege_ids", "nested_role_ids"];
        let mut faults = Faults::default();
        let fields = fields(body, &KNOWN, &mut faults)?;
        let (name, description) = name_and_description(fields, &mut faults);
        let privilege_ids = ids(fields, "privilege_ids", MAX_PRIVILEGES, &mut faults);
        let nested_role_ids = ids(fields, "nested_role_ids", MAX_NESTED_ROLES, &mut faults);
        faults.into_result()?;
        // Unreachable without a name: a missing one is a fault, answered above.
        let name = name.ok_or_else(|| invalid("The request has invalid fields"))?;
        Ok(Self {
            name,
            description,
            privilege_ids,
            nested_role_ids,
        })
    }
}
