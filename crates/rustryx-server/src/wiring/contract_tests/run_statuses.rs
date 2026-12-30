//! The contract names every status a task run can have, and no other (WEB-09).
//!
//! The web UI takes the words from the contract. When the two differ, a run on a real node shows
//! a word the UI does not know, while the mock, which follows the contract, looks right.

use rustryx_core::tasks::TaskRunStatus;
use serde_yaml_ng::Value;

use super::{CONTRACT, METHODS, repository_file};

/// The words the node answers: the serialised name of every variant.
fn served_names() -> Vec<String> {
    TaskRunStatus::ALL
        .iter()
        .map(|status| match serde_json::to_value(status) {
            Ok(serde_json::Value::String(name)) => name,
            other => panic!("{status:?} is not serialised as a string: {other:?}"),
        })
        .collect()
}

/// The `status` property of a schema of the contract.
fn status_property<'a>(spec: &'a Value, schema: &str) -> Option<&'a Value> {
    spec.get("components")?
        .get("schemas")?
        .get(schema)?
        .get("properties")?
        .get("status")
}

/// The schema of the `status` query parameter of an operation.
fn status_parameter<'a>(spec: &'a Value, operation_id: &str) -> Option<&'a Value> {
    let paths = spec.get("paths")?.as_mapping()?;
    let operation = paths
        .values()
        .flat_map(|item| METHODS.iter().filter_map(|method| item.get(*method)))
        .find(|operation| {
            operation.get("operationId").and_then(Value::as_str) == Some(operation_id)
        })?;
    operation
        .get("parameters")?
        .as_sequence()?
        .iter()
        .find(|parameter| parameter.get("name").and_then(Value::as_str) == Some("status"))?
        .get("schema")
}

/// The words of an `enum`. None when the schema is missing or has no enum of strings.
fn enum_names(schema: Option<&Value>) -> Option<Vec<String>> {
    schema?
        .get("enum")?
        .as_sequence()?
        .iter()
        .map(|name| name.as_str().map(str::to_owned))
        .collect()
}

#[test]
fn the_contract_names_every_status_of_a_run() {
    let spec: Value = serde_yaml_ng::from_str(&repository_file(CONTRACT)).expect("the contract");
    let places = [
        ("TaskRun.status", status_property(&spec, "TaskRun")),
        (
            "listTaskRuns ?status",
            status_parameter(&spec, "listTaskRuns"),
        ),
        (
            "LifecycleRun.status",
            status_property(&spec, "LifecycleRun"),
        ),
        (
            "LifecycleRunSummary.status",
            status_property(&spec, "LifecycleRunSummary"),
        ),
        (
            "listLifecycleRuns ?status",
            status_parameter(&spec, "listLifecycleRuns"),
        ),
    ];
    let served = Some(served_names());
    let wrong: Vec<_> = places
        .into_iter()
        .map(|(place, schema)| (place, enum_names(schema)))
        .filter(|(_, names)| *names != served)
        .collect();
    assert!(
        wrong.is_empty(),
        "{CONTRACT} differs from the statuses the node answers, {served:?}: {wrong:#?}"
    );
}
