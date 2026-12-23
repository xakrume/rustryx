//! The rule itself. The handler tests of each area show that it is applied.

use http::header::IF_MATCH;
use http::{HeaderMap, HeaderValue, StatusCode};

use super::*;

const CURRENT: &str = "\"7\"";

fn headers(values: &[&[u8]]) -> HeaderMap {
    values
        .iter()
        .map(|value| (IF_MATCH, HeaderValue::from_bytes(value).expect("header")))
        .collect()
}

fn refusal<T: std::fmt::Debug>(result: Result<T, ApiError>) -> (StatusCode, String) {
    let error = result.expect_err("refused");
    (error.status(), error.code().to_owned())
}

/// Everything that is present and does not name version 7.
const MISMATCHES: [&[u8]; 14] = [
    b"",
    b"\"6\"",
    // Weak tags never match: `If-Match` compares strongly.
    b"W/\"7\"",
    b"w/\"7\"",
    b"\"6\", W/\"7\"",
    // The contract does not support `*`.
    b"*",
    b"\"*\"",
    // Not entity tags, although a number could be read out of them.
    b"7",
    b"\"7",
    b"\"07\"",
    b"\"+7\"",
    b"\" 7 \"",
    b"\"\"7\"\"",
    b"\"7\"\xff",
];

#[test]
fn an_absent_header_is_428() {
    let expected = (
        StatusCode::PRECONDITION_REQUIRED,
        "precondition_required".to_owned(),
    );
    let none = HeaderMap::new();
    assert_eq!(refusal(require(&none, CURRENT, "project")), expected);
    assert_eq!(refusal(require_version(&none, 7, "project")), expected);
}

#[test]
fn the_current_tag_passes_alone_or_in_a_list() {
    for value in [
        &b"\"7\""[..],
        b"  \"7\"  ",
        b"\"6\", \"7\"",
        b"\"7\",\"8\"",
        b"W/\"7\", \"7\"",
    ] {
        let headers = headers(&[value]);
        assert!(require(&headers, CURRENT, "project").is_ok(), "{value:?}");
        assert_eq!(
            require_version(&headers, 7, "project").expect("matches"),
            7,
            "{value:?}"
        );
    }
    let repeated = headers(&[b"\"6\"", b"\"7\""]);
    assert!(require(&repeated, CURRENT, "project").is_ok());
}

#[test]
fn must_not_accept_a_header_that_does_not_name_the_current_tag() {
    let expected = (
        StatusCode::PRECONDITION_FAILED,
        "precondition_failed".to_owned(),
    );
    for value in MISMATCHES {
        let headers = headers(&[value]);
        let shown = String::from_utf8_lossy(value);
        assert_eq!(
            refusal(require(&headers, CURRENT, "project")),
            expected,
            "{shown}"
        );
        assert_eq!(
            refusal(require_version(&headers, 7, "project")),
            expected,
            "{shown}"
        );
        assert_eq!(
            refusal(check_if_present(&headers, CURRENT, "project")),
            expected,
            "{shown}"
        );
    }
}

#[test]
fn a_delete_may_leave_the_header_out() {
    assert!(check_if_present(&HeaderMap::new(), CURRENT, "project").is_ok());
    assert!(check_if_present(&headers(&[b"\"7\""]), CURRENT, "project").is_ok());
}

#[test]
fn the_tag_of_a_version_is_strong_and_quoted() {
    assert_eq!(version_tag(7), CURRENT);
}
