//! `If-Match` on the mutating routes of `/api/v1`: the one place that reads the header
//! (`docs/api-conventions.md`, section 8).
//!
//! | Header | Answer |
//! |---|---|
//! | absent | 428 `precondition_required`; a DELETE passes ([`check_if_present`]) |
//! | only well-formed entity tags, and one of them is the current one | passes |
//! | anything else: other tags, `*`, or any malformed list member | 412 `precondition_failed` |
//!
//! One malformed member or line refuses the whole header, also when another one names the current
//! tag: a caller whose header is broken is not known to mean this version. A weak tag (`W/"7"`)
//! is well-formed, so it may stand in a list, but it never matches.
//! Empty list members are ignored, as RFC 9110 (section 5.6.1.2) tells a recipient to do.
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
use sha2::{Digest, Sha256};

/// The entity tag of an object with a version counter. Its GET and its writes send this in
/// `ETag`, and [`require_version`] compares with it.
pub(super) fn version_tag(version: i64) -> String {
    format!("\"{version}\"")
}

/// The entity tag of an object without a version counter: a hash of its writable state, which the
/// caller renders into `bytes`. Two states with the same content have the same tag.
pub(super) fn content_tag(bytes: &[u8]) -> String {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .take(16)
        .flat_map(|byte| [byte >> 4, byte & 0x0f])
        .filter_map(|nibble| char::from_digit(u32::from(nibble), 16))
        .collect();
    format!("\"{hex}\"")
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
    if names(headers, current) {
        Ok(())
    } else {
        Err(stale(resource))
    }
}

/// True when every member of every line is an entity tag and one of them is `current`.
fn names(headers: &HeaderMap, current: &str) -> bool {
    let mut found = false;
    for value in headers.get_all(IF_MATCH) {
        let Ok(line) = value.to_str() else {
            return false;
        };
        // An entity tag may hold a comma, but no tag of this API does. Splitting cuts such a
        // foreign tag into malformed parts, which refuses the header and never lets it pass.
        for member in line.split(',') {
            let member = member.trim_matches([' ', '\t']);
            // RFC 9110, section 5.6.1.2: a recipient ignores empty list members.
            if member.is_empty() {
                continue;
            }
            if !is_entity_tag(member) {
                return false;
            }
            found |= member == current;
        }
    }
    found
}

/// The syntax of RFC 9110, section 8.8.3, for a value that is known to be ASCII.
fn is_entity_tag(member: &str) -> bool {
    member
        .strip_prefix("W/")
        .unwrap_or(member)
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .is_some_and(|opaque| {
            opaque
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'"')
        })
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
