//! An answer of the node against what the contract declares for its operation and status.
//!
//! No JSON Schema library is among the dependencies, and the schemas of the answers use a small
//! part of the vocabulary: references, types, required and declared properties, items,
//! enumerations, the formats `uuid` and `date-time`, a minimum, and two compositions: `allOf`
//! of objects (a view that adds fields to an entity) and `oneOf` (a grant by its
//! discriminator, a value or null). This module checks those. Another keyword of composition
//! is reported, not passed, so a schema that starts to use one cannot look checked.
//!
//! It is stricter than the vocabulary in one place: a property the schema does not declare is a
//! problem. An answer shows nothing the contract does not name.

use http::StatusCode;
use serde_json::{Value as Json, json};
use serde_yaml_ng::Value as Yaml;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{CONTRACT, METHODS, repository_file};

const UNCHECKED: [&str; 2] = ["anyOf", "not"];
/// Every keyword of composition. A member of an `allOf` may use none of them.
const COMPOSITIONS: [&str; 4] = ["allOf", "anyOf", "oneOf", "not"];

/// The contract, read once per test.
pub(in crate::wiring) struct Contract {
    spec: Yaml,
}

/// The name the contract has for the type of a value.
fn type_of(value: &Json) -> &'static str {
    match value {
        Json::Null => "null",
        Json::Bool(_) => "boolean",
        Json::Number(number) if number.is_i64() || number.is_u64() => "integer",
        Json::Number(_) => "number",
        Json::String(_) => "string",
        Json::Array(_) => "array",
        Json::Object(_) => "object",
    }
}

/// True when `value` is of a type the schema allows. A schema without `type` allows every one.
fn type_fits(schema: &Yaml, value: &Json) -> bool {
    let found = type_of(value);
    let fits = |name: &str| name == found || (name == "number" && found == "integer");
    match schema.get("type") {
        None => true,
        Some(Yaml::String(name)) => fits(name),
        Some(Yaml::Sequence(names)) => names.iter().filter_map(Yaml::as_str).any(fits),
        Some(_) => false,
    }
}

/// The problem of a text with the `format` of its schema.
fn format_problem(schema: &Yaml, text: &str) -> Option<&'static str> {
    match schema.get("format").and_then(Yaml::as_str)? {
        "uuid" => uuid::Uuid::parse_str(text).is_err().then_some("is no UUID"),
        "date-time" => OffsetDateTime::parse(text, &Rfc3339)
            .is_err()
            .then_some("is no RFC 3339 time"),
        _ => None,
    }
}

impl Contract {
    pub(in crate::wiring) fn load() -> Self {
        let spec = serde_yaml_ng::from_str(&repository_file(CONTRACT)).expect("the contract");
        Self { spec }
    }

    /// The target of a `$ref` inside the document.
    fn resolve(&self, reference: &str) -> Option<&Yaml> {
        let path = reference.strip_prefix("#/")?;
        path.split('/').try_fold(&self.spec, |at, key| at.get(key))
    }

    /// `node`, or what it refers to.
    fn target<'a>(&'a self, node: &'a Yaml) -> Option<&'a Yaml> {
        match node.get("$ref").and_then(Yaml::as_str) {
            Some(reference) => self.resolve(reference),
            None => Some(node),
        }
    }

    fn operation(&self, operation_id: &str) -> Option<&Yaml> {
        let paths = self.spec.get("paths")?.as_mapping()?;
        paths
            .values()
            .flat_map(|item| METHODS.iter().filter_map(|method| item.get(*method)))
            .find(|operation| {
                operation.get("operationId").and_then(Yaml::as_str) == Some(operation_id)
            })
    }

    /// True when the catalogue of codes has `code` with `status`.
    fn knows(&self, code: &str, status: StatusCode) -> bool {
        let known = self.resolve("#/components/schemas/ErrorBody/x-known-codes");
        let known = known.and_then(Yaml::as_sequence);
        known.into_iter().flatten().any(|entry| {
            entry.get("code").and_then(Yaml::as_str) == Some(code)
                && entry.get("status").and_then(Yaml::as_u64) == Some(u64::from(status.as_u16()))
        })
    }

    /// What is wrong with `body` as the answer of `operation_id` with `status`: nothing when
    /// the contract declares the status and the body fits its schema. `None` is an empty body.
    pub(in crate::wiring) fn problems(
        &self,
        operation_id: &str,
        status: StatusCode,
        body: Option<&Json>,
    ) -> Vec<String> {
        let Some(operation) = self.operation(operation_id) else {
            return vec![format!("the contract has no operation {operation_id}")];
        };
        let declared = operation
            .get("responses")
            .and_then(|all| all.get(status.as_str()));
        let Some(response) = declared.and_then(|response| self.target(response)) else {
            return vec![format!(
                "{operation_id} does not declare the status {status}"
            )];
        };
        let schema = response
            .get("content")
            .and_then(|content| content.get("application/json"))
            .and_then(|json| json.get("schema"));
        let mut found = Vec::new();
        match (schema, body) {
            (None, None) => {}
            (None, Some(_)) => found.push("a body where the contract has none".to_owned()),
            (Some(_), None) => found.push("no body where the contract has one".to_owned()),
            (Some(schema), Some(body)) => self.check(schema, body, "", &mut found),
        }
        if status.is_client_error() || status.is_server_error() {
            let code = body.and_then(|body| body["error"]["code"].as_str());
            let code = code.unwrap_or_default();
            if !self.knows(code, status) {
                found.push(format!(
                    "the catalogue of codes has no `{code}` with {status}"
                ));
            }
        }
        found
    }

    fn check(&self, schema: &Yaml, value: &Json, at: &str, found: &mut Vec<String>) {
        if schema.get("$ref").is_some() {
            match self.target(schema) {
                Some(target) => self.check(target, value, at, found),
                None => found.push(format!("{at}: a reference that leads nowhere")),
            }
            return;
        }
        for keyword in UNCHECKED {
            if schema.get(keyword).is_some() {
                found.push(format!("{at}: `{keyword}` is not checked by this test"));
            }
        }
        if let Some(members) = schema.get("oneOf").and_then(Yaml::as_sequence) {
            self.check_one_of(schema, members, value, at, found);
            return;
        }
        if let Some(members) = schema.get("allOf").and_then(Yaml::as_sequence) {
            self.check_all_of(members, value, at, found);
            return;
        }
        if !type_fits(schema, value) {
            let allowed = schema.get("type");
            found.push(format!("{at}: {value} is not of the type {allowed:?}"));
            return;
        }
        if let Some(names) = schema.get("enum").and_then(Yaml::as_sequence) {
            let text = value.as_str();
            if !names
                .iter()
                .any(|name| text.is_some() && name.as_str() == text)
            {
                found.push(format!("{at}: {value} is not in the enumeration"));
            }
        }
        match value {
            Json::Object(fields) => self.check_object(schema, fields, at, found),
            Json::Array(items) => self.check_items(schema, items, at, found),
            Json::String(text) => {
                if let Some(problem) = format_problem(schema, text) {
                    found.push(format!("{at}: {text:?} {problem}"));
                }
            }
            Json::Number(number) => {
                let least = schema.get("minimum").and_then(Yaml::as_f64);
                if least.is_some_and(|least| number.as_f64().is_some_and(|n| n < least)) {
                    found.push(format!("{at}: {number} is below the minimum"));
                }
            }
            Json::Null | Json::Bool(_) => {}
        }
    }

    /// `oneOf`: the member its discriminator names, or without one exactly one member that the
    /// value fits.
    fn check_one_of(
        &self,
        schema: &Yaml,
        members: &[Yaml],
        value: &Json,
        at: &str,
        found: &mut Vec<String>,
    ) {
        if let Some(discriminator) = schema.get("discriminator") {
            let named = || {
                let property = discriminator.get("propertyName")?.as_str()?;
                let tag = value.get(property)?.as_str()?;
                self.resolve(discriminator.get("mapping")?.get(tag)?.as_str()?)
            };
            match named() {
                Some(member) => self.check(member, value, at, found),
                None => found.push(format!("{at}: no member of `oneOf` is named by {value}")),
            }
            return;
        }
        let fitting = members.iter().filter(|member| {
            let mut problems = Vec::new();
            self.check(member, value, at, &mut problems);
            problems.is_empty()
        });
        let fitting = fitting.count();
        if fitting != 1 {
            found.push(format!("{at}: {value} fits {fitting} members of `oneOf`"));
        }
    }

    /// `allOf` of objects: every member's required fields, and the properties of all of them.
    fn check_all_of(&self, members: &[Yaml], value: &Json, at: &str, found: &mut Vec<String>) {
        let members: Vec<&Yaml> = members.iter().filter_map(|m| self.target(m)).collect();
        let Json::Object(fields) = value else {
            found.push(format!("{at}: {value} is no object"));
            return;
        };
        for member in &members {
            for keyword in COMPOSITIONS {
                if member.get(keyword).is_some() {
                    found.push(format!("{at}: `{keyword}` inside `allOf` is not checked"));
                }
            }
            let required = member.get("required").and_then(Yaml::as_sequence);
            for name in required.into_iter().flatten().filter_map(Yaml::as_str) {
                if !fields.contains_key(name) {
                    found.push(format!("{at}/{name}: required and missing"));
                }
            }
        }
        for (name, field) in fields {
            let at = format!("{at}/{name}");
            let declared = members
                .iter()
                .find_map(|member| member.get("properties")?.get(name.as_str()));
            match declared {
                Some(property) => self.check(property, field, &at, found),
                None => found.push(format!("{at}: not a property of the contract")),
            }
        }
    }

    fn check_items(&self, schema: &Yaml, items: &[Json], at: &str, found: &mut Vec<String>) {
        let Some(item) = schema.get("items") else {
            found.push(format!("{at}: the items have no schema"));
            return;
        };
        for (index, value) in items.iter().enumerate() {
            self.check(item, value, &format!("{at}/{index}"), found);
        }
    }

    fn check_object(
        &self,
        schema: &Yaml,
        fields: &serde_json::Map<String, Json>,
        at: &str,
        found: &mut Vec<String>,
    ) {
        let required = schema.get("required").and_then(Yaml::as_sequence);
        for name in required.into_iter().flatten().filter_map(Yaml::as_str) {
            if !fields.contains_key(name) {
                found.push(format!("{at}/{name}: required and missing"));
            }
        }
        let properties = schema.get("properties");
        for (name, value) in fields {
            let at = format!("{at}/{name}");
            match properties.and_then(|properties| properties.get(name.as_str())) {
                Some(property) => self.check(property, value, &at, found),
                None => found.push(format!("{at}: not a property of the contract")),
            }
        }
    }
}

fn account() -> Json {
    json!({
        "id": "0192f6c4-5a1e-7000-8000-000000000005",
        "username": "bob",
        "source": "local",
        "issuer": null,
        "subject": null,
        "email": null,
        "display_name": "Bob",
        "enabled": true,
        "created_at": "2026-10-20T07:02:11Z",
        "last_login_at": null,
        "roles": [{
            "role": { "id": "0192f6c4-5a1e-7000-8000-00000000000b", "name": "nx-developer" },
            "origin": "manual",
            "groups": [],
        }],
        "groups_seen": null,
        "token_count": 0,
        "tokens_valid_after": null,
        "editable_fields": ["enabled", "roles"],
        "read_only_reason": null,
    })
}

fn problems_of(change: impl FnOnce(&mut Json)) -> Vec<String> {
    let mut body = account();
    change(&mut body);
    Contract::load().problems("getUser", StatusCode::OK, Some(&body))
}

/// The check finds what it is there to find: each wrong answer has exactly its problem.
#[test]
fn an_answer_that_differs_from_its_schema_is_found() {
    assert_eq!(problems_of(|_| {}), Vec::<String>::new());
    let found = [
        problems_of(|body| body["password_hash"] = json!("x")),
        problems_of(|body| body["id"] = json!("bob")),
        problems_of(|body| body["created_at"] = json!("yesterday")),
        problems_of(|body| body["enabled"] = json!("yes")),
        problems_of(|body| body["username"] = json!(null)),
        problems_of(|body| body["source"] = json!("github")),
        problems_of(|body| body["token_count"] = json!(-1)),
        problems_of(|body| body["roles"][0]["origin"] = json!("group")),
        problems_of(|body| body["editable_fields"][1] = json!("username")),
        problems_of(|body| {
            body.as_object_mut().expect("object").remove("groups_seen");
        }),
        problems_of(|body| {
            let role = body["roles"][0]["role"].as_object_mut().expect("object");
            role.remove("name");
        }),
    ];
    for (index, found) in found.iter().enumerate() {
        assert_eq!(found.len(), 1, "case {index}: {found:?}");
    }
}

#[test]
fn a_status_or_a_code_the_contract_does_not_have_is_found() {
    let contract = Contract::load();
    let refusal = |code: &str| json!({ "error": { "code": code, "message": "No" } });
    let not_found = refusal("user_not_found");
    let fits = contract.problems("getUser", StatusCode::NOT_FOUND, Some(&not_found));
    assert_eq!(fits, Vec::<String>::new());
    let cases = [
        contract.problems("getUser", StatusCode::IM_A_TEAPOT, Some(&not_found)),
        contract.problems(
            "getUser",
            StatusCode::NOT_FOUND,
            Some(&refusal("no_such_code")),
        ),
        contract.problems(
            "getUser",
            StatusCode::NOT_FOUND,
            Some(&refusal("last_admin")),
        ),
        contract.problems("getUser", StatusCode::NOT_FOUND, None),
        contract.problems("deleteUser", StatusCode::NO_CONTENT, Some(&account())),
        contract.problems("noSuchOperation", StatusCode::OK, None),
    ];
    for (index, found) in cases.iter().enumerate() {
        assert!(!found.is_empty(), "case {index}");
    }
}

fn privilege() -> Json {
    json!({
        "id": "0192f6c4-5a1e-7000-8000-000000000047",
        "name": "docs-read",
        "description": "",
        "builtin": false,
        "grant": {
            "type": "repository-content-selector",
            "repository": "*",
            "selector_id": "0192f6c4-5a1e-7000-8000-000000000031",
        },
        "actions": ["browse", "read"],
        "roles": [{ "id": "0192f6c4-5a1e-7000-8000-00000000000c", "name": "readers" }],
        "selector": { "id": "0192f6c4-5a1e-7000-8000-000000000031", "name": "docs" },
    })
}

fn privilege_problems(change: impl FnOnce(&mut Json)) -> Vec<String> {
    let mut body = privilege();
    change(&mut body);
    Contract::load().problems("getPrivilege", StatusCode::OK, Some(&body))
}

/// The same for the compositions: a view that adds fields to an entity, a grant by its type,
/// and a value that may be null.
#[test]
fn an_answer_that_differs_from_a_composed_schema_is_found() {
    assert_eq!(privilege_problems(|_| {}), Vec::<String>::new());
    let fits = [
        privilege_problems(|body| body["selector"] = Json::Null),
        privilege_problems(|body| {
            body["grant"] = json!({ "type": "repository-view", "format": null, "repository": "*" });
        }),
        privilege_problems(|body| {
            body["grant"] =
                json!({ "type": "repository-view", "format": "raw", "repository": "*" });
        }),
        privilege_problems(|body| body["grant"] = json!({ "type": "admin" })),
    ];
    for (index, found) in fits.iter().enumerate() {
        assert_eq!(found, &Vec::<String>::new(), "case {index}");
    }
    let found = [
        privilege_problems(|body| body["users"] = json!(3)),
        privilege_problems(|body| body["id"] = json!("docs")),
        privilege_problems(|body| body["roles"][0]["id"] = json!(7)),
        privilege_problems(|body| body["selector"] = json!({ "id": "x", "name": "docs" })),
        privilege_problems(|body| body["grant"]["type"] = json!("everything")),
        privilege_problems(|body| body["grant"]["selector_id"] = json!("docs")),
        privilege_problems(|body| body["actions"][0] = json!("own")),
        privilege_problems(|body| {
            body["grant"] =
                json!({ "type": "repository-view", "format": "zip", "repository": "*" });
        }),
        privilege_problems(|body| {
            body.as_object_mut().expect("object").remove("roles");
        }),
        privilege_problems(|body| {
            body.as_object_mut().expect("object").remove("builtin");
        }),
        privilege_problems(|body| {
            body["grant"]
                .as_object_mut()
                .expect("object")
                .remove("repository");
        }),
    ];
    for (index, found) in found.iter().enumerate() {
        assert_eq!(found.len(), 1, "case {index}: {found:?}");
    }
}
