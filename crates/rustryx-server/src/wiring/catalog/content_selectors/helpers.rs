//! The helpers of the selector editor that need no store: `language`, `validate` and `test`.
//! They change nothing, so they are not recorded, and a broken expression is a result.

use axum::Json;
use rustryx_api::{AdminGrant, ApiError, ApiJson, Authorized};
use rustryx_core::model::RepoFormat;
use rustryx_core::ports::Coordinate;
use rustryx_rbac::{
    Program, SELECTOR_OPERATORS, SELECTOR_VARIABLES, SelectorEngine, SelectorInput, selector_path,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::expression;

/// `maxItems` of `samples` in `SelectorTestRequest`.
const MAX_SAMPLES: usize = 50;
/// `maxLength` of `path` in `SelectorSample`.
const MAX_PATH_CHARS: usize = 8192;
/// `maxLength` of `repository` in `SelectorSample`.
const MAX_REPOSITORY_CHARS: usize = 128;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ValidateBody {
    expression: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TestBody {
    expression: String,
    samples: Vec<Sample>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    format: RepoFormat,
    path: String,
    #[serde(default)]
    repository: String,
    #[serde(default)]
    coordinate: Option<SampleCoordinate>,
}

/// An absent or null part is unknown, not empty.
#[derive(Debug, Deserialize)]
struct SampleCoordinate {
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    extension: Option<String>,
    #[serde(default)]
    classifier: Option<String>,
}

impl From<SampleCoordinate> for Coordinate {
    fn from(sample: SampleCoordinate) -> Self {
        let mut coordinate = Self::new(sample.group, sample.name, sample.version);
        coordinate.extension = sample.extension;
        coordinate.classifier = sample.classifier;
        coordinate
    }
}

pub(super) async fn language(_proof: Authorized<AdminGrant>) -> Json<Value> {
    let variables: Vec<_> = SELECTOR_VARIABLES
        .iter()
        .map(|variable| {
            json!({
                "name": variable.name,
                "type": "string",
                "description": variable.description,
            })
        })
        .collect();
    let operators: Vec<_> = SELECTOR_OPERATORS
        .iter()
        .map(|operator| json!({ "syntax": operator.syntax, "description": operator.description }))
        .collect();
    let engine = expression::engine();
    let limits = engine.limits();
    Json(json!({
        "variables": variables,
        "operators": operators,
        "limits": {
            "max_expression_bytes": limits.max_expression_bytes,
            "max_nesting": limits.max_depth,
            "max_in_items": limits.max_list_items,
            "max_regex_bytes": limits.max_regex_pattern_bytes,
            "max_input_bytes": limits.max_input_bytes,
            "max_eval_nodes": limits.max_eval_steps,
        },
    }))
}

pub(super) async fn validate(
    _proof: Authorized<AdminGrant>,
    ApiJson(body): ApiJson<ValidateBody>,
) -> Result<Json<Value>, ApiError> {
    expression::check_request(&body.expression)?;
    let errors: Vec<_> = expression::compile(&body.expression)
        .err()
        .iter()
        .map(expression::issue)
        .collect();
    Ok(Json(
        json!({ "valid": errors.is_empty(), "errors": errors }),
    ))
}

pub(super) async fn test(
    _proof: Authorized<AdminGrant>,
    ApiJson(body): ApiJson<TestBody>,
) -> Result<Json<Value>, ApiError> {
    expression::check_request(&body.expression)?;
    check_samples(&body.samples)?;
    let program = match expression::compile(&body.expression) {
        Ok(program) => program,
        Err(error) => {
            return Ok(Json(json!({
                "valid": false,
                "errors": [expression::issue(&error)],
                "results": [],
            })));
        }
    };
    let results: Vec<_> = body
        .samples
        .into_iter()
        .enumerate()
        .map(|(index, sample)| {
            let (result, reason) = verdict(&program, sample);
            json!({ "index": index, "result": result, "reason": reason })
        })
        .collect();
    Ok(Json(
        json!({ "valid": true, "errors": [], "results": results }),
    ))
}

fn check_samples(samples: &[Sample]) -> Result<(), ApiError> {
    if !(1..=MAX_SAMPLES).contains(&samples.len()) {
        return Err(expression::invalid_field(
            "/samples",
            "out_of_range",
            "Send between 1 and 50 samples",
        ));
    }
    for (index, sample) in samples.iter().enumerate() {
        for (name, value, max) in [
            ("path", &sample.path, MAX_PATH_CHARS),
            ("repository", &sample.repository, MAX_REPOSITORY_CHARS),
        ] {
            if value.chars().count() > max {
                return Err(expression::invalid_field(
                    &format!("/samples/{index}/{name}"),
                    "too_long",
                    &format!("The {name} of a sample may have at most {max} characters"),
                ));
            }
        }
    }
    Ok(())
}

/// The decision of the authorizer for this resource, with the reason it keeps to itself.
fn verdict(program: &Program, sample: Sample) -> (&'static str, Option<String>) {
    let Some(path) = selector_path(&sample.path) else {
        return ("no_match", Some("the path is not canonical".to_owned()));
    };
    let coordinate = sample.coordinate.map(Coordinate::from);
    let input = SelectorInput {
        format: sample.format,
        path: &path,
        repository: &sample.repository,
        coordinate: coordinate.as_ref(),
    };
    match expression::engine().evaluate(program, &input) {
        Ok(true) => ("match", None),
        Ok(false) => ("no_match", None),
        Err(error) => ("unknown", Some(error.to_string())),
    }
}
