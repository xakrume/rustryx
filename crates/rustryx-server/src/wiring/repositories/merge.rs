//! The merge patch of a repository (RFC 7396): an absent field keeps its value, `null` clears it
//! where the contract allows that, everything else replaces it.
//!
//! The body is read field by field and not into a struct, for three reasons: absent and `null`
//! differ, all problems are reported at once with a pointer to each, and the error message of a
//! deserializer repeats values, one of which can be a password.

use http::StatusCode;
use rustryx_api::{ApiError, ErrorDetails, FieldError};
use rustryx_core::model::{GroupConfig, ProxyConfig, RepoType, Repository};
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use url::Url;

use super::RepoApi;
use super::changes::same_auth;
use super::fields::{Faults, ProxyNumber, auth_of, check_quota, check_upstream, invalid};

/// `current` with the patch applied. The members of a group are judged by the store, in the
/// transaction that writes them.
pub(super) async fn merged(
    api: &RepoApi,
    current: &Repository,
    body: &Value,
) -> Result<Repository, ApiError> {
    let Some(patch) = body.as_object() else {
        return Err(invalid("The body must be a JSON object"));
    };
    unchanged_identity(current, patch)?;
    let mut faults = Faults::default();
    let mut next = current.clone();
    for (key, value) in patch {
        plain_field(&mut next, key, value, &mut faults);
    }
    if let Some(value) = patch.get("proxy") {
        let stored = current.proxy.as_ref();
        next.proxy = proxy(stored, value, &mut faults).or(next.proxy);
    }
    if patch.contains_key("cleanup_policy_ids") {
        api.references
            .check_policies(
                current.format,
                &next.cleanup_policy_ids,
                &current.cleanup_policy_ids,
                &mut faults,
            )
            .await?;
    }
    if let Some(rule) = next.routing_rule_id
        && patch.contains_key("routing_rule_id")
    {
        api.references
            .check_rule(current.repo_type, rule, &mut faults)
            .await?;
    }
    faults.into_result()?;
    if let (Some(stored), Some(next)) = (&current.proxy, &next.proxy) {
        let new_password = body.pointer("/proxy/auth/password").is_some();
        check_address(&api.upstream, stored, next, new_password)?;
    }
    Ok(next)
}

/// The rules that concern the address and the credentials together, so they are judged on the
/// result of the merge.
fn check_address(
    policy: &UpstreamUrlPolicy,
    stored: &ProxyConfig,
    next: &ProxyConfig,
    new_password: bool,
) -> Result<(), ApiError> {
    if stored.registry_id.is_some() {
        unchanged_registry(stored, next, new_password)?;
    }
    // Only a new address is checked: a form that sends the stored one along with another change
    // does not fail over a policy that became stricter since.
    if next.remote_url == stored.remote_url {
        return Ok(());
    }
    check_upstream(policy, &next.remote_url)?;
    let mut faults = Faults::default();
    // Otherwise an administrator who does not know the password could point the proxy at a host
    // of their own and be sent it.
    if next.auth.is_some() && !new_password && !same_origin(&stored.remote_url, &next.remote_url) {
        let message = "The stored password is not sent to another origin. Enter it again";
        faults.add("/proxy/auth/password", "required", message);
    }
    faults.into_result()
}

/// The next edit of the registry writes the address and the credentials of its proxies again, so
/// a value of their own would be lost without a word.
///
/// A password is refused even when it equals the stored one: otherwise the answer would tell
/// whether a guess is right.
fn unchanged_registry(
    stored: &ProxyConfig,
    next: &ProxyConfig,
    new_password: bool,
) -> Result<(), ApiError> {
    let mut faults = Faults::default();
    let message = "The registry of the repository sets it";
    if next.remote_url != stored.remote_url {
        faults.add("/proxy/remote_url", "set_by_registry", message);
    }
    if new_password || !same_auth(stored.auth.as_ref(), next.auth.as_ref()) {
        faults.add("/proxy/auth", "set_by_registry", message);
    }
    faults.into_result()
}

/// Whether both have the same scheme, host and effective port. An address that is no URL has no
/// origin to share.
fn same_origin(stored: &str, next: &str) -> bool {
    match (Url::parse(stored), Url::parse(next)) {
        (Ok(stored), Ok(next)) => stored.origin() == next.origin(),
        _ => false,
    }
}

/// 400 `immutable_field` when the patch asks for another name, format, type or blob store.
fn unchanged_identity(current: &Repository, patch: &Map<String, Value>) -> Result<(), ApiError> {
    fn differs<T: DeserializeOwned + PartialEq>(value: Option<&Value>, stored: &T) -> bool {
        value.is_some_and(|value| T::deserialize(value).ok().as_ref() != Some(stored))
    }
    let fields = [
        ("name", differs(patch.get("name"), &current.name)),
        ("format", differs(patch.get("format"), &current.format)),
        (
            "repo_type",
            differs(patch.get("repo_type"), &current.repo_type),
        ),
        (
            "blob_store_id",
            differs(patch.get("blob_store_id"), &current.blob_store_id),
        ),
    ];
    let changed: Vec<FieldError> = fields
        .into_iter()
        .filter(|(_, differs)| *differs)
        .map(|(field, _)| {
            let message = "The field cannot change after creation";
            FieldError::new(format!("/{field}"), "immutable_field", message)
        })
        .collect();
    if changed.is_empty() {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::BAD_REQUEST,
        "immutable_field",
        "The request changes a field that cannot change after creation",
    )
    .with_details(ErrorDetails::new().with_fields(changed)))
}

fn plain_field(next: &mut Repository, key: &str, value: &Value, faults: &mut Faults) {
    let pointer = format!("/{key}");
    match key {
        // `unchanged_identity` and `proxy` read these.
        "name" | "format" | "repo_type" | "blob_store_id" | "proxy" => {}
        "write_policy" if next.repo_type != RepoType::Hosted => {
            faults.add(pointer, "not_hosted", "Only a hosted repository has it");
        }
        "write_policy" => {
            let expected = "allow, allow_once or deny";
            next.write_policy = faults
                .parse(pointer, value, expected)
                .unwrap_or(next.write_policy);
        }
        "allow_anonymous" => {
            next.allow_anonymous = faults
                .parse(pointer, value, "true or false")
                .unwrap_or(next.allow_anonymous);
        }
        "online" => {
            next.online = faults
                .parse(pointer, value, "true or false")
                .unwrap_or(next.online);
        }
        "quota_bytes" => {
            let expected = "a whole number of bytes or null";
            next.quota_bytes = faults.parse(pointer, value, expected).unwrap_or_default();
            check_quota(next.quota_bytes, faults);
        }
        "cleanup_policy_ids" => {
            next.cleanup_policy_ids = faults
                .parse(pointer, value, "a list of policy ids")
                .unwrap_or_default();
        }
        "routing_rule_id" => {
            next.routing_rule_id = faults
                .parse(pointer, value, "a rule id or null")
                .unwrap_or_default();
        }
        "group" => next.group = group(next, value, faults),
        "format_config" => match value.as_object() {
            Some(patch) => {
                next.format_config = merge_objects(&next.format_config, patch);
            }
            None => faults.wrong_type(pointer, "an object"),
        },
        _ => faults.unknown(pointer),
    }
}

fn group(current: &Repository, value: &Value, faults: &mut Faults) -> Option<GroupConfig> {
    if current.repo_type != RepoType::Group {
        faults.add("/group", "not_group", "Only a group repository has it");
        return None;
    }
    let Some(patch) = value.as_object() else {
        faults.wrong_type("/group", "an object");
        return None;
    };
    for key in patch.keys().filter(|key| *key != "members") {
        faults.unknown(format!("/group/{key}"));
    }
    let Some(members) = patch.get("members") else {
        return current.group.clone();
    };
    let members: Vec<_> = faults.parse("/group/members", members, "a list of repository names")?;
    if members.is_empty() {
        faults.add("/group/members", "required", "A group needs a member");
    }
    Some(GroupConfig { members })
}

fn proxy(stored: Option<&ProxyConfig>, value: &Value, faults: &mut Faults) -> Option<ProxyConfig> {
    let Some(stored) = stored else {
        faults.add("/proxy", "not_proxy", "Only a proxy repository has it");
        return None;
    };
    let Some(patch) = value.as_object() else {
        faults.wrong_type("/proxy", "an object");
        return None;
    };
    let mut next = stored.clone();
    for (key, value) in patch {
        if let Some(number) = ProxyNumber::named(key) {
            if let Some(value) = number.checked(value.as_u64(), faults) {
                set_number(&mut next, number, value);
            }
            continue;
        }
        match key.as_str() {
            "remote_url" => {
                next.remote_url = faults
                    .parse("/proxy/remote_url", value, "a URL")
                    .unwrap_or(next.remote_url);
            }
            "auth" => next.auth = auth_of("/proxy/auth", value, stored.auth.as_ref(), faults),
            _ => faults.unknown(format!("/proxy/{key}")),
        }
    }
    Some(next)
}

fn set_number(proxy: &mut ProxyConfig, number: ProxyNumber, value: u64) {
    match number {
        ProxyNumber::ContentMaxAge => proxy.content_max_age_secs = value,
        ProxyNumber::MetadataMaxAge => proxy.metadata_max_age_secs = value,
        ProxyNumber::NegativeTtl => proxy.negative_cache_ttl_secs = value,
        // The bounds of the number are far below the limit of the type.
        ProxyNumber::Concurrency => {
            proxy.max_concurrent_upstream =
                u32::try_from(value).unwrap_or(proxy.max_concurrent_upstream);
        }
    }
}

/// The algorithm of RFC 7396, section 2, for a patch that is an object.
fn merge_objects(target: &Value, patch: &Map<String, Value>) -> Value {
    let mut merged = target.as_object().cloned().unwrap_or_default();
    for (key, value) in patch {
        match value {
            Value::Null => {
                merged.remove(key);
            }
            Value::Object(nested) => {
                let old = merged.get(key).unwrap_or(&Value::Null);
                let new = merge_objects(old, nested);
                merged.insert(key.clone(), new);
            }
            other => {
                merged.insert(key.clone(), other.clone());
            }
        }
    }
    Value::Object(merged)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// Cases of RFC 7396, appendix A, whose patch is an object.
    #[test]
    fn the_format_settings_merge_as_the_rfc_says() {
        let cases = [
            (json!({"a":"b"}), json!({"a":"c"}), json!({"a":"c"})),
            (json!({"a":"b"}), json!({"b":"c"}), json!({"a":"b","b":"c"})),
            (json!({"a":"b"}), json!({"a":null}), json!({})),
            (json!({"a":["b"]}), json!({"a":"c"}), json!({"a":"c"})),
            (
                json!({"a":{"b":"c"}}),
                json!({"a":{"b":"d","c":null}}),
                json!({"a":{"b":"d"}}),
            ),
            (
                json!({}),
                json!({"a":{"bb":{"ccc":null}}}),
                json!({"a":{"bb":{}}}),
            ),
            (json!(null), json!({"a":1}), json!({"a":1})),
        ];
        for (target, patch, expected) in cases {
            let patch = patch.as_object().expect("an object");
            assert_eq!(merge_objects(&target, patch), expected);
        }
    }
}
