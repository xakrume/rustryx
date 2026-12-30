//! `PATCH /api/v1/repositories/{name}` and the checks it shares with create, as an administrator.
//! Who may call it is tested over the authorizer of the node (`projects_tests`).

use std::sync::Arc;

use axum::Router;
use http::StatusCode;
use rustryx_core::ids::{CleanupPolicyId, RoutingRuleId};
use rustryx_core::lifecycle::{CleanupCriteria, CleanupPolicy};
use rustryx_core::model::{RepoFormat, RepoType, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{CleanupPolicyRepo, Clock, RepositoryRepo, RoutingRuleRepo, SystemClock};
use rustryx_core::repository_edit::{MembershipError, RepositoryEditError};
use rustryx_core::routing::{RoutingMode, RoutingRule};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{blob_store_def, repository};
use serde_json::{Value, json};

use super::refusal;
use super::tests::{router_auditing, router_over};
use crate::wiring::if_match::test_client::{Answer, send};
use crate::wiring::mutation_audit::tests::{BrokenSink, unavailable};

const LIST: &str = "/api/v1/repositories";
const FILES: &str = "/api/v1/repositories/files";
pub(super) const MIRROR: &str = "/api/v1/repositories/mirror";
pub(super) const SECRET: &str = "marker-password";

/// The hosted `files`, the proxy `mirror` and the group `all` of both, made through the API.
pub(super) async fn node() -> (MemStore, Router) {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let app = router_over(&store);
    for body in [
        json!({"name": "files", "repo_type": "hosted", "quota_bytes": 4096,
               "format_config": {"keep": 1, "drop": {"a": 1, "b": 2}}}),
        json!({"name": "mirror", "repo_type": "proxy", "proxy": {
            "remote_url": "https://upstream.example/files",
            "auth": {"username": "reader", "password": SECRET}}}),
        json!({"name": "all", "repo_type": "group", "group": {"members": ["files", "mirror"]}}),
    ] {
        let created = create(&app, body).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        assert_eq!(created.etag.as_deref(), Some("\"1\""));
    }
    (store, app)
}

async fn create(app: &Router, mut body: Value) -> Answer {
    if body.get("format").is_none() {
        body["format"] = json!("raw");
    }
    body["blob_store_id"] = json!(blob_store_def().id);
    send(app, "POST", LIST, None, Some(&body)).await
}

/// Sends the patch with the current tag.
pub(super) async fn patch(app: &Router, uri: &str, body: Value) -> Answer {
    let tag = send(app, "GET", uri, None, None).await.etag.expect("tag");
    send(app, "PATCH", uri, Some(&tag), Some(&body)).await
}

pub(super) async fn stored(store: &MemStore, name: &str) -> Repository {
    let name = RepoName::parse(name).expect("name");
    let found = RepositoryRepo::get_by_name(store, &name).await;
    found.expect("read").expect("repository")
}

/// The pointers of `details.fields`.
pub(super) fn fields(answer: &Answer) -> Vec<&str> {
    answer.body["error"]["details"]["fields"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|field| field["field"].as_str())
        .collect()
}

#[tokio::test]
async fn an_absent_field_stays_and_null_clears_one() {
    let (store, app) = node().await;
    let off = patch(&app, FILES, json!({"online": false})).await;
    assert_eq!(off.status, StatusCode::OK, "{}", off.body);
    assert_eq!(off.etag.as_deref(), Some("\"2\""));
    assert_eq!(off.body["online"], false);
    assert_eq!(off.body["quota_bytes"], 4096);
    let read = send(&app, "GET", FILES, None, None).await;
    assert_eq!(read.etag, off.etag);
    assert_eq!(read.body["online"], false);

    let cleared = patch(&app, FILES, json!({"quota_bytes": null})).await;
    assert_eq!(cleared.status, StatusCode::OK, "{}", cleared.body);
    assert_eq!(cleared.body["quota_bytes"], Value::Null);
    let files = stored(&store, "files").await;
    assert!(!files.online);
    assert_eq!(files.format_config["keep"], 1);
}

#[tokio::test]
async fn must_not_change_without_the_current_version() {
    let (store, app) = node().await;
    let body = json!({"online": false});
    let none = send(&app, "PATCH", FILES, None, Some(&body)).await;
    let required = (StatusCode::PRECONDITION_REQUIRED, "precondition_required");
    assert_eq!(none.refusal(), required);
    let first = send(&app, "PATCH", FILES, Some("\"1\""), Some(&body)).await;
    assert_eq!(first.status, StatusCode::OK);
    let body = json!({"quota_bytes": 1});
    let second = send(&app, "PATCH", FILES, Some("\"1\""), Some(&body)).await;
    let stale = (StatusCode::PRECONDITION_FAILED, "precondition_failed");
    assert_eq!(second.refusal(), stale);
    assert_eq!(stored(&store, "files").await.quota_bytes, Some(4096));
    // The writer that passed the check of the handler and lost in the store.
    let raced = refusal::of_edit(RepositoryEditError::Stale);
    assert_eq!((raced.status(), raced.code()), stale);
}

#[tokio::test]
async fn a_patch_that_changes_nothing_keeps_the_version_and_writes_no_record() {
    let (store, app) = node().await;
    let before = store.audit_sink().events().len();
    let body = json!({"name": "files", "format": "raw", "repo_type": "hosted",
        "blob_store_id": blob_store_def().id, "online": true, "routing_rule_id": null});
    let same = patch(&app, FILES, body).await;
    assert_eq!(same.status, StatusCode::OK, "{}", same.body);
    assert_eq!(same.etag.as_deref(), Some("\"1\""));
    assert_eq!(store.audit_sink().events().len(), before);
}

#[tokio::test]
async fn must_not_change_the_identity_of_a_repository() {
    let (_, app) = node().await;
    let body = json!({"name": "other", "format": "npm", "repo_type": "proxy",
        "blob_store_id": CleanupPolicyId::generate(), "online": false});
    let refused = patch(&app, FILES, body).await;
    let expected = (StatusCode::BAD_REQUEST, "immutable_field");
    assert_eq!(refused.refusal(), expected);
    assert_eq!(
        fields(&refused),
        ["/name", "/format", "/repo_type", "/blob_store_id"]
    );
}

/// Sends each patch and expects 400 with exactly the pointer beside it, and no change.
async fn all_refused(name: &str, cases: Vec<(Value, &str)>) {
    let (store, app) = node().await;
    let uri = format!("{LIST}/{name}");
    for (body, pointer) in cases {
        let refused = patch(&app, &uri, body.clone()).await;
        let expected = (StatusCode::BAD_REQUEST, "invalid_input");
        assert_eq!(refused.refusal(), expected, "{body}: {}", refused.body);
        assert_eq!(fields(&refused), [pointer], "{body}");
    }
    assert_eq!(stored(&store, name).await.version, 1);
}

#[tokio::test]
async fn must_not_accept_an_unknown_or_invalid_field_of_a_hosted_repository() {
    let unknown = CleanupPolicyId::generate();
    let too_many: Vec<_> = (0..17).map(|_| CleanupPolicyId::generate()).collect();
    let cases = vec![
        (json!({"colour": "red"}), "/colour"),
        (json!({"online": null}), "/online"),
        (json!({"online": "no"}), "/online"),
        (json!({"allow_anonymous": null}), "/allow_anonymous"),
        (json!({"write_policy": null}), "/write_policy"),
        (json!({"write_policy": "maybe"}), "/write_policy"),
        (json!({"quota_bytes": -1}), "/quota_bytes"),
        (json!({"quota_bytes": u64::MAX}), "/quota_bytes"),
        (json!({"format_config": null}), "/format_config"),
        (json!({"format_config": []}), "/format_config"),
        (json!({"proxy": {}}), "/proxy"),
        (json!({"group": {"members": ["mirror"]}}), "/group"),
        (json!({"cleanup_policy_ids": null}), "/cleanup_policy_ids"),
        (
            json!({"cleanup_policy_ids": too_many}),
            "/cleanup_policy_ids",
        ),
        (
            json!({"cleanup_policy_ids": [unknown]}),
            "/cleanup_policy_ids/0",
        ),
        (json!({"routing_rule_id": unknown}), "/routing_rule_id"),
    ];
    all_refused("files", cases).await;
}

#[tokio::test]
async fn must_not_accept_an_unknown_or_invalid_field_of_a_proxy() {
    let cases = vec![
        (json!({"write_policy": "deny"}), "/write_policy"),
        (
            json!({"routing_rule_id": CleanupPolicyId::generate()}),
            "/routing_rule_id",
        ),
        (json!({"proxy": null}), "/proxy"),
    ];
    all_refused("mirror", cases).await;
    let cases = [
        (json!({"remote_url": null}), "remote_url"),
        (json!({"registry_id": null}), "registry_id"),
        (
            json!({"content_max_age_secs": 31_536_001}),
            "content_max_age_secs",
        ),
        (
            json!({"metadata_max_age_secs": -1}),
            "metadata_max_age_secs",
        ),
        (
            json!({"negative_cache_ttl_secs": 86_401}),
            "negative_cache_ttl_secs",
        ),
        (
            json!({"max_concurrent_upstream": 0}),
            "max_concurrent_upstream",
        ),
        (json!({"auth": "x"}), "auth"),
        (json!({"auth": {}}), "auth/username"),
        (
            json!({"auth": {"username": "u", "password": null}}),
            "auth/password",
        ),
    ];
    let nested = cases.map(|(proxy, field)| (json!({ "proxy": proxy }), format!("/proxy/{field}")));
    let cases = nested.iter().map(|(body, at)| (body.clone(), at.as_str()));
    all_refused("mirror", cases.collect()).await;
}

#[tokio::test]
async fn must_not_accept_an_unknown_or_invalid_field_of_a_group() {
    let cases = vec![
        (json!({"group": null}), "/group"),
        (json!({"group": {"members": []}}), "/group/members"),
        (json!({"group": {"members": ["nope"]}}), "/group/members/0"),
        (
            json!({"group": {"members": ["files", "all"]}}),
            "/group/members/1",
        ),
        (json!({"group": {"members": ["files"], "x": 1}}), "/group/x"),
    ];
    all_refused("all", cases).await;
}

#[tokio::test]
async fn a_body_that_is_not_a_json_object_is_refused() {
    let (_, app) = node().await;
    let list = patch(&app, FILES, json!([1])).await;
    assert_eq!(list.refusal(), (StatusCode::BAD_REQUEST, "invalid_input"));
    let empty = send(&app, "PATCH", FILES, Some("\"1\""), None).await;
    assert_eq!(empty.refusal(), (StatusCode::BAD_REQUEST, "invalid_json"));
}

#[tokio::test]
async fn the_format_settings_merge_key_by_key() {
    let (store, app) = node().await;
    let body = json!({"format_config": {"drop": {"a": null, "c": 3}, "new": true}});
    let merged = patch(&app, FILES, body).await;
    assert_eq!(merged.status, StatusCode::OK, "{}", merged.body);
    let expected = json!({"keep": 1, "drop": {"b": 2, "c": 3}, "new": true});
    assert_eq!(stored(&store, "files").await.format_config, expected);
}

fn routing_rule() -> RoutingRule {
    RoutingRule::new(
        RoutingRuleId::generate(),
        "internal",
        RoutingMode::Block,
        vec!["^/internal/".to_owned()],
        SystemClock.now(),
    )
}

fn cleanup(name: &str, format: Option<RepoFormat>) -> CleanupPolicy {
    let mut criteria = CleanupCriteria::default();
    criteria.max_age_days = Some(30);
    let id = CleanupPolicyId::generate();
    let mut policy = CleanupPolicy::new(id, name, criteria, SystemClock.now());
    policy.format = format;
    policy
}

#[tokio::test]
async fn cleanup_policies_must_exist_and_have_the_format_of_the_repository() {
    let (store, app) = node().await;
    let raw = cleanup("raw", Some(RepoFormat::Raw));
    let any = cleanup("any", None);
    let npm = cleanup("npm", Some(RepoFormat::Npm));
    for policy in [&raw, &any, &npm] {
        CleanupPolicyRepo::create(&store, policy)
            .await
            .expect("policy");
    }
    let ids = |policies: &[&CleanupPolicy]| -> Vec<_> { policies.iter().map(|p| p.id).collect() };
    let good = patch(
        &app,
        FILES,
        json!({"cleanup_policy_ids": ids(&[&raw, &any])}),
    )
    .await;
    assert_eq!(good.status, StatusCode::OK, "{}", good.body);
    let bad = patch(
        &app,
        FILES,
        json!({"cleanup_policy_ids": ids(&[&raw, &npm])}),
    )
    .await;
    assert_eq!(fields(&bad), ["/cleanup_policy_ids/1"]);
}

#[tokio::test]
async fn a_routing_rule_is_attached_and_taken_away() {
    let (store, app) = node().await;
    let rule = routing_rule();
    RoutingRuleRepo::create(&store, &rule).await.expect("rule");
    let ruled = patch(&app, MIRROR, json!({"routing_rule_id": rule.id})).await;
    assert_eq!(ruled.status, StatusCode::OK, "{}", ruled.body);
    assert_eq!(
        stored(&store, "mirror").await.routing_rule_id,
        Some(rule.id)
    );
    let freed = patch(&app, MIRROR, json!({"routing_rule_id": null})).await;
    assert_eq!(freed.status, StatusCode::OK, "{}", freed.body);
    assert_eq!(stored(&store, "mirror").await.routing_rule_id, None);
}

/// Create used to drop both fields without a word.
#[tokio::test]
async fn create_attaches_policies_and_a_rule() {
    let (store, app) = node().await;
    let any = cleanup("any", None);
    CleanupPolicyRepo::create(&store, &any)
        .await
        .expect("policy");
    let rule = routing_rule();
    RoutingRuleRepo::create(&store, &rule).await.expect("rule");
    let created = create(
        &app,
        json!({"name": "second", "repo_type": "proxy", "routing_rule_id": rule.id,
            "cleanup_policy_ids": [any.id], "proxy": {"remote_url": "https://b.example/"}}),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let second = stored(&store, "second").await;
    assert_eq!(second.routing_rule_id, Some(rule.id));
    assert_eq!(second.cleanup_policy_ids, [any.id]);
}

#[tokio::test]
async fn the_stored_password_stays_until_it_is_replaced_or_removed() {
    let (store, app) = node().await;
    let password = |repository: &Repository| {
        let auth = repository.proxy.as_ref().and_then(|p| p.auth.clone());
        auth.map(|auth| (auth.username, auth.password.expose().to_owned()))
    };
    let kept = |username: &str| Some((username.to_owned(), SECRET.to_owned()));
    assert_eq!(password(&stored(&store, "mirror").await), kept("reader"));
    let body = json!({"proxy": {"metadata_max_age_secs": 5}});
    let aged = patch(&app, MIRROR, body).await;
    assert_eq!(aged.status, StatusCode::OK, "{}", aged.body);
    assert_eq!(password(&stored(&store, "mirror").await), kept("reader"));
    let body = json!({"proxy": {"auth": {"username": "writer"}}});
    let renamed = patch(&app, MIRROR, body).await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(password(&stored(&store, "mirror").await), kept("writer"));
    assert_eq!(renamed.body["proxy"]["auth"]["username"], "writer");
    assert_eq!(renamed.body["proxy"]["auth"]["password_set"], true);
    let removed = patch(&app, MIRROR, json!({"proxy": {"auth": null}})).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    assert_eq!(password(&stored(&store, "mirror").await), None);
    let body = json!({"proxy": {"auth": {"username": "writer"}}});
    let nothing_to_keep = patch(&app, MIRROR, body).await;
    assert_eq!(fields(&nothing_to_keep), ["/proxy/auth/password"]);
}

#[tokio::test]
async fn must_not_show_a_password_in_an_answer_or_a_record() {
    let (store, app) = node().await;
    let auth =
        |password: Value| json!({"proxy": {"auth": {"username": "u", "password": password}}});
    let mut seen = vec![patch(&app, MIRROR, auth(json!("marker-new"))).await];
    seen.push(patch(&app, MIRROR, auth(json!(["marker-list"]))).await);
    seen.push(patch(&app, MIRROR, auth(json!("marker-long".repeat(500)))).await);
    seen.push(patch(&app, MIRROR, json!({"proxy": {"auth": "marker-text"}})).await);
    let body = json!({"name": "third", "repo_type": "proxy",
        "proxy": {"remote_url": "https://c.example/", "auth": {"password": "marker-create"}}});
    seen.push(create(&app, body).await);
    seen.push(send(&app, "GET", MIRROR, None, None).await);
    for answer in &seen {
        let text = answer.body.to_string();
        assert!(!text.contains("marker"), "{text}");
    }
    assert_eq!(seen[0].status, StatusCode::OK);
    assert_eq!(seen[4].status, StatusCode::BAD_REQUEST);
    let events = serde_json::to_string(&store.audit_sink().events()).expect("json");
    assert!(!events.contains("marker"), "{events}");
}

#[tokio::test]
async fn must_not_point_a_proxy_at_an_address_the_policy_refuses() {
    let (store, app) = node().await;
    for url in ["http://127.0.0.1/x", "file:///etc/passwd", "no url"] {
        let refused = patch(&app, MIRROR, json!({"proxy": {"remote_url": url}})).await;
        let expected = (StatusCode::BAD_REQUEST, "upstream_url_rejected");
        assert_eq!(refused.refusal(), expected, "{url}");
        assert!(refused.body["error"]["details"]["rule"].is_string());
    }
    let proxy = stored(&store, "mirror").await.proxy.expect("proxy");
    assert_eq!(proxy.remote_url, "https://upstream.example/files");
}

#[tokio::test]
async fn members_change_and_a_cycle_is_a_conflict() {
    let (store, app) = node().await;
    let all = "/api/v1/repositories/all";
    let fewer = patch(&app, all, json!({"group": {"members": ["mirror"]}})).await;
    assert_eq!(fewer.status, StatusCode::OK, "{}", fewer.body);
    assert_eq!(fewer.body["group"]["members"], json!(["mirror"]));
    let body = json!({"name": "outer", "repo_type": "group", "group": {"members": ["all"]}});
    assert_eq!(create(&app, body).await.status, StatusCode::CREATED);
    let cycle = patch(&app, all, json!({"group": {"members": ["outer"]}})).await;
    assert_eq!(cycle.refusal(), (StatusCode::CONFLICT, "conflict"));
    assert_eq!(
        cycle.body["error"]["details"]["dependents"],
        json!([{"kind": "repository", "name": "outer"}])
    );
    assert_eq!(stored(&store, "all").await.version, 2);

    for (name, member) in [("third", "outer"), ("fourth", "third")] {
        let body = json!({"name": name, "repo_type": "group", "group": {"members": [member]}});
        assert_eq!(create(&app, body).await.status, StatusCode::CREATED);
    }
    let body = json!({"name": "fifth", "repo_type": "group", "group": {"members": ["fourth"]}});
    let deep = create(&app, body).await;
    assert_eq!(deep.refusal(), (StatusCode::CONFLICT, "conflict"));
    let raced = refusal::of_edit(RepositoryEditError::Membership(MembershipError::TooDeep));
    assert_eq!(raced.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_change_is_recorded_by_field_name_without_free_text() {
    let (store, app) = node().await;
    let body = json!({"online": false, "format_config": {"token": "marker-config"},
        "proxy": {"remote_url": "https://new.example/marker-path?k=marker-query",
                  "auth": null, "max_concurrent_upstream": 2}});
    let changed = patch(&app, MIRROR, body).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let events = store.audit_sink().events();
    let event = events.last().expect("a record");
    assert_eq!(event.action, "repository.update");
    assert_eq!(event.target.as_deref(), Some("mirror"));
    assert_eq!(
        event.detail,
        json!({
            "changed": ["online", "max_concurrent_upstream", "format_config", "remote_url", "auth"],
            "online": false,
            "upstream_host": "new.example",
            "max_concurrent_upstream": 2,
        })
    );
}

#[tokio::test]
async fn must_not_answer_200_when_the_record_cannot_be_written() {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let files = repository("files", RepoFormat::Raw, RepoType::Hosted);
    RepositoryRepo::create(&store, &files)
        .await
        .expect("create");
    let app = router_auditing(&store, Arc::new(BrokenSink(unavailable)));
    let lost = patch(&app, FILES, json!({"online": false})).await;
    let expected = (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable");
    assert_eq!(lost.refusal(), expected);
}
