//! Shape of `error.details`, against the `ErrorDetails` schema of the contract.

use rustryx_core::model::WritePolicy;
use serde_json::{Value, json};
use uuid::Uuid;

use super::*;
use crate::error::MAX_CLIENT_MESSAGE_CHARS;

fn rendered(details: &ErrorDetails) -> Value {
    serde_json::to_value(details).expect("details serialize")
}

#[test]
fn nothing_set_is_empty_and_renders_no_key() {
    let details = ErrorDetails::new();
    assert!(details.is_empty());
    assert_eq!(rendered(&details), json!({}));
}

#[test]
fn field_errors_render_field_code_and_message() {
    let details = ErrorDetails::new().with_fields(vec![
        FieldError::new(
            "/proxy/remote_url",
            "url_not_allowed",
            "The host is not allowed",
        ),
        FieldError::new("limit", "out_of_range", "The limit is out of range"),
    ]);
    assert!(!details.is_empty());
    assert_eq!(
        rendered(&details),
        json!({ "fields": [
            {
                "field": "/proxy/remote_url",
                "code": "url_not_allowed",
                "message": "The host is not allowed",
            },
            {
                "field": "limit",
                "code": "out_of_range",
                "message": "The limit is out of range",
            },
        ] })
    );
}

#[test]
fn dependents_render_kind_name_and_an_id_only_when_known() {
    let id = Uuid::from_u128(0x15);
    let details = ErrorDetails::new().with_dependents(vec![
        Dependent::new("repository", "npm-proxy").with_id(id),
        Dependent::new("role", "deployers"),
    ]);
    assert_eq!(
        rendered(&details),
        json!({ "dependents": [
            { "kind": "repository", "id": id.to_string(), "name": "npm-proxy" },
            { "kind": "role", "name": "deployers" },
        ] })
    );
}

#[test]
fn an_empty_list_of_dependents_is_still_an_answer() {
    let details = ErrorDetails::new().with_dependents(Vec::new());
    assert!(!details.is_empty());
    assert_eq!(rendered(&details), json!({ "dependents": [] }));
}

#[test]
fn compile_errors_render_a_missing_position_as_null() {
    let details = ErrorDetails::new().with_compile_errors(vec![
        CompileIssue::new("syntax", "unexpected ')'", Some(8)),
        CompileIssue::new("empty", "expression is empty", None),
    ]);
    assert!(!details.is_empty());
    assert_eq!(
        rendered(&details),
        json!({ "compile_errors": [
            { "kind": "syntax", "message": "unexpected ')'", "offset": 8 },
            { "kind": "empty", "message": "expression is empty", "offset": null },
        ] })
    );
}

#[test]
fn scalars_render_under_the_keys_of_the_contract() {
    let details = ErrorDetails::new()
        .with_policy(WritePolicy::AllowOnce)
        .with_rule("private_address")
        .with_min_prefix(3)
        .with_max_days(366)
        .with_component_count(12)
        .with_quota(10_737_418_240, 10_700_000_000);
    assert_eq!(
        rendered(&details),
        json!({
            "policy": "allow_once",
            "rule": "private_address",
            "min_prefix": 3,
            "max_days": 366,
            "component_count": 12,
            "limit_bytes": 10_737_418_240_u64,
            "used_bytes": 10_700_000_000_u64,
        })
    );
}

#[test]
fn must_not_pass_control_characters_or_unbounded_text_to_a_client() {
    let nasty = format!("a\r\nb\u{7}{}", "x".repeat(1000));
    let details = ErrorDetails::new()
        .with_fields(vec![FieldError::new(nasty.as_str(), "c", nasty.as_str())])
        .with_dependents(vec![Dependent::new("repository", nasty.as_str())])
        .with_compile_errors(vec![CompileIssue::new("syntax", nasty.as_str(), None)])
        .with_rule(nasty.as_str());
    let json = rendered(&details);
    for text in [
        &json["fields"][0]["field"],
        &json["fields"][0]["message"],
        &json["dependents"][0]["name"],
        &json["compile_errors"][0]["message"],
        &json["rule"],
    ] {
        let text = text.as_str().expect("text");
        assert!(text.starts_with("abx"), "{text}");
        assert!(text.chars().count() <= MAX_CLIENT_MESSAGE_CHARS + 3);
    }
}
