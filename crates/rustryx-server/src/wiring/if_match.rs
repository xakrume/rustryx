//! `If-Match` on the mutating routes of `/api/v1`: the one place that reads the header
//! (`docs/api-conventions.md`, section 8).
//!
//! | Header | Answer |
//! |---|---|
//! | absent | 428 `precondition_required`; a DELETE passes ([`check_if_present`]) |
//! | names the current tag, alone or in a list | passes |
//! | anything else: another tag, a weak tag, `*`, an unquoted or malformed value | 412 `precondition_failed` |
//!
//! The comparison is strong (RFC 9110, section 13.1.1): the text of a tag is compared as a
//! whole and no version is ever read out of it, so there is no second parser that could accept
//! more than this one. RFC 9110 lets `*` match any version; the contract does not support it,
//! because an edit that names no version is the lost update the header exists to prevent.
//!
//! The check runs on a row that was read before the write, so alone it does not stop two writers
//! that read the same row. A handler whose port takes an expected version passes it the one
//! [`require_version`] returns, and should answer [`stale`] when the store finds another one.

use http::header::IF_MATCH;
use http::{HeaderMap, StatusCode};
use rustryx_api::ApiError;

/// The entity tag of an object with a version counter. Its GET and its writes send this in
/// `ETag`, and [`require_version`] compares with it.
pub(super) fn version_tag(version: i64) -> String {
    format!("\"{version}\"")
}

/// Requires the header to name `current`, the tag of the object as it is stored now, quotes
/// included. `resource` names the object in the message (`blob store`).
pub(super) fn require(headers: &HeaderMap, current: &str, resource: &str) -> Result<(), ApiError> {
    if !headers.contains_key(IF_MATCH) {
        return Err(ApiError::new(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "Send If-Match with the ETag you read",
        ));
    }
    // No tag of this API holds a comma, so splitting cannot cut one in two.
    let matches = headers
        .get_all(IF_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|tag| tag.trim() == current);
    if matches {
        Ok(())
    } else {
        Err(stale(resource))
    }
}

/// [`require`] for an object with a version counter. Returns the version the caller read, for
/// the `expected_version` of the port. It is always `current`: a list that names other versions
/// too still means this one.
pub(super) fn require_version(
    headers: &HeaderMap,
    current: i64,
    resource: &str,
) -> Result<i64, ApiError> {
    require(headers, &version_tag(current), resource).map(|()| current)
}

/// The rule for DELETE: the contract makes the header optional there (`IfMatchOptional`), and
/// binding when it is sent.
pub(super) fn check_if_present(
    headers: &HeaderMap,
    current: &str,
    resource: &str,
) -> Result<(), ApiError> {
    if headers.contains_key(IF_MATCH) {
        require(headers, current, resource)
    } else {
        Ok(())
    }
}

/// 412: the caller did not name the current version, or the row moved before the write.
pub(super) fn stale(resource: &str) -> ApiError {
    ApiError::new(
        StatusCode::PRECONDITION_FAILED,
        "precondition_failed",
        format!(
            "If-Match does not name the current version of the {resource}. Reload it and try again"
        ),
    )
}

#[cfg(test)]
pub(super) mod test_client;
#[cfg(test)]
mod tests;
