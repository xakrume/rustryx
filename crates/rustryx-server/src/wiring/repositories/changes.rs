//! The audit records of a changed and of a deleted repository.
//!
//! The detail lists the names of the changed fields and the new values of those that are plain.
//! Of a proxy only the upstream host is recorded, credentials only as the name of the field, and
//! `format_config`, which is free JSON, only as its name.

use rustryx_core::audit::AuditKind;
use rustryx_core::model::{ProxyConfig, Repository, UpstreamAuth};
use rustryx_core::repository_edit::DeletedRepository;
use serde_json::{Map, Value, json};
use url::Url;

use crate::wiring::mutation_audit::Change;

/// `repository.update`, or nothing when both are the same.
pub(super) fn updated(before: &Repository, after: &Repository) -> Option<Change> {
    let mut detail = Map::new();
    let mut changed = Vec::new();
    for ((name, old), (_, new)) in plain(before).into_iter().zip(plain(after)) {
        if old != new {
            changed.push(name);
            detail.insert(name.to_owned(), new);
        }
    }
    if before.format_config != after.format_config {
        changed.push("format_config");
    }
    if let (Some(before), Some(after)) = (&before.proxy, &after.proxy) {
        if before.remote_url != after.remote_url {
            changed.push("remote_url");
            detail.insert("upstream_host".to_owned(), json!(host_of(after)));
        }
        if !same_auth(before.auth.as_ref(), after.auth.as_ref()) {
            changed.push("auth");
        }
    }
    if changed.is_empty() {
        return None;
    }
    detail.insert("changed".to_owned(), json!(changed));
    let change = Change::new(
        AuditKind::ConfigChange,
        "repository.update",
        after.name.as_str(),
    );
    Some(in_its_project(change, after).with_detail(Value::Object(detail)))
}

/// The settings whose values may be recorded, in the same order for every repository. What a
/// repository does not have is null.
fn plain(repository: &Repository) -> [(&'static str, Value); 11] {
    let proxy = repository.proxy.as_ref();
    let members = repository.group.as_ref().map(|group| &group.members);
    [
        ("write_policy", json!(repository.write_policy)),
        ("allow_anonymous", json!(repository.allow_anonymous)),
        ("online", json!(repository.online)),
        ("quota_bytes", json!(repository.quota_bytes)),
        ("cleanup_policy_ids", json!(repository.cleanup_policy_ids)),
        ("routing_rule_id", json!(repository.routing_rule_id)),
        ("members", json!(members)),
        (
            "content_max_age_secs",
            json!(proxy.map(|proxy| proxy.content_max_age_secs)),
        ),
        (
            "metadata_max_age_secs",
            json!(proxy.map(|proxy| proxy.metadata_max_age_secs)),
        ),
        (
            "negative_cache_ttl_secs",
            json!(proxy.map(|proxy| proxy.negative_cache_ttl_secs)),
        ),
        (
            "max_concurrent_upstream",
            json!(proxy.map(|proxy| proxy.max_concurrent_upstream)),
        ),
    ]
}

fn host_of(proxy: &ProxyConfig) -> Option<String> {
    let url = Url::parse(&proxy.remote_url).ok()?;
    url.host_str().map(str::to_owned)
}

pub(super) fn same_auth(before: Option<&UpstreamAuth>, after: Option<&UpstreamAuth>) -> bool {
    match (before, after) {
        (None, None) => true,
        (Some(before), Some(after)) => {
            before.username == after.username && before.password.expose() == after.password.expose()
        }
        _ => false,
    }
}

/// `repository.delete`, for this API and for the compatibility one.
pub(in crate::wiring) fn deleted(repository: &Repository, outcome: DeletedRepository) -> Change {
    let change = Change::new(
        AuditKind::ConfigChange,
        "repository.delete",
        repository.name.as_str(),
    );
    in_its_project(change, repository).with_detail(json!({
        "id": repository.id,
        "format": repository.format,
        "repo_type": repository.repo_type,
        "component_count": outcome.component_count,
    }))
}

/// `repository.set_blocked`: the manual block of the upstream was set or lifted.
pub(super) fn blocked(repository: &Repository, blocked: bool) -> Change {
    let change = Change::new(
        AuditKind::ConfigChange,
        "repository.set_blocked",
        repository.name.as_str(),
    );
    in_its_project(change, repository).with_detail(json!({ "blocked": blocked }))
}

/// `repository.invalidate_cache`. `answer` is what the caller was told: the time of the reset.
pub(super) fn cache_invalidated(repository: &Repository, answer: Option<Value>) -> Change {
    let change = Change::new(
        AuditKind::ConfigChange,
        "repository.invalidate_cache",
        repository.name.as_str(),
    );
    in_its_project(change, repository).with_detail(answer.unwrap_or_else(|| json!({})))
}

fn in_its_project(change: Change, repository: &Repository) -> Change {
    match &repository.project {
        Some(project) => change.in_project(project.id),
        None => change,
    }
}
