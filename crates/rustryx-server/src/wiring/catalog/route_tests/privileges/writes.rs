//! Create and replace.

use http::StatusCode;
use rustryx_core::audit::AuditKind;
use rustryx_core::ids::{ContentSelectorId, PrivilegeId};
use serde_json::{Value, json};

use super::super::roles::{BUILTIN, INVALID, NO_TAG, OLD_TAG, STALE, TAKEN};
use super::{NO_PRIVILEGE, PRIVILEGES, privilege_uri, users};

fn view_of(repository: &str) -> Value {
    json!({ "type": "repository-view", "format": "raw", "repository": repository })
}

/// A grant of `kind` on the repository `raw` with `more` fields.
fn body_grant(kind: &str, more: Value) -> Value {
    let mut grant = json!({ "type": kind, "repository": "raw" });
    for (name, value) in more.as_object().into_iter().flatten() {
        grant[name] = value.clone();
    }
    grant
}

/// A body the contract accepts, with `change` applied to it.
fn body_with(change: impl FnOnce(&mut Value)) -> Value {
    let mut body = json!({
        "name": "raw-read",
        "description": "Read raw",
        "grant": view_of("raw-files"),
        "actions": ["read", "browse"],
    });
    change(&mut body);
    body
}

fn without(field: &str) -> Value {
    body_with(|body| {
        body.as_object_mut().expect("object").remove(field);
    })
}

#[tokio::test]
async fn a_privilege_is_created_with_one_record() {
    let node = users().await;
    let made = node
        .send("POST", PRIVILEGES, None, Some(&body_with(|_| {})))
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text);
    let id: PrivilegeId = serde_json::from_value(made.body["id"].clone()).expect("an id");
    assert_eq!(made.location.as_deref(), Some(privilege_uri(id).as_str()));
    let expected = json!({
        "id": id.to_string(),
        "name": "raw-read",
        "description": "Read raw",
        "builtin": false,
        "grant": view_of("raw-files"),
        "actions": ["browse", "read"],
        "roles": [],
        "selector": null,
    });
    assert_eq!(made.body, expected);
    let read_back = node.read(&privilege_uri(id)).await;
    assert_eq!((read_back.tag(), &read_back.body), (made.tag(), &expected));

    let record = node.record_after(0);
    assert_eq!(record.kind, AuditKind::RbacChange);
    assert_eq!(record.action, "privilege.create");
    assert_eq!(record.outcome, "success");
    assert_eq!(record.target.as_deref(), Some("raw-read"));
    let detail = json!({
        "id": id.to_string(),
        "grant": view_of("raw-files"),
        "actions": ["browse", "read"],
    });
    assert_eq!(record.detail, detail);
}

#[tokio::test]
async fn a_privilege_may_name_any_repository_any_format_and_a_selector() {
    let node = users().await;
    let docs = node.selector("docs").await;
    let any = json!({ "type": "repository-view", "format": null, "repository": "*" });
    let selected = json!({
        "type": "repository-content-selector",
        "repository": "not-created-yet",
        "selector_id": docs.id,
    });
    for (name, grant) in [("any", any), ("selected", selected)] {
        let body = json!({ "name": name, "grant": grant, "actions": ["delete"] });
        let made = node.send("POST", PRIVILEGES, None, Some(&body)).await;
        assert_eq!(made.status, StatusCode::CREATED, "{name}: {}", made.text);
        assert_eq!(made.body["grant"], grant, "{name}");
        assert_eq!(made.body["description"], "");
    }
    let again = json!({ "name": "any", "grant": view_of("raw"), "actions": ["read"] });
    let answer = node.send("POST", PRIVILEGES, None, Some(&again)).await;
    assert_eq!(answer.refusal(), TAKEN);
    assert_eq!(node.events().len(), 2, "a refusal leaves no record");
}

/// Bodies the contract refuses, each with the pointer and the code of its first problem.
fn bodies_with_a_fault() -> Vec<(Value, &'static str, &'static str)> {
    let grant = |grant: Value| body_with(|body| body["grant"] = grant);
    let actions = |actions: Value| body_with(|body| body["actions"] = actions);
    vec![
        (without("name"), "/name", "required"),
        (body_with(|b| b["name"] = json!(" ")), "/name", "required"),
        (
            body_with(|b| b["name"] = json!("x".repeat(129))),
            "/name",
            "too_long",
        ),
        (
            body_with(|b| b["name"] = json!("a\tb")),
            "/name",
            "invalid_characters",
        ),
        (
            body_with(|b| b["description"] = json!("x".repeat(1025))),
            "/description",
            "too_long",
        ),
        (
            body_with(|b| b["builtin"] = json!(true)),
            "/builtin",
            "unknown_field",
        ),
        (without("actions"), "/actions", "required"),
        (actions(json!([])), "/actions", "required"),
        (actions(json!("read")), "/actions", "invalid_type"),
        (actions(json!(["read", "own"])), "/actions/1", "invalid"),
        (actions(json!(["read", "read"])), "/actions/1", "duplicate"),
        (without("grant"), "/grant", "required"),
        (grant(json!("everything")), "/grant", "invalid_type"),
        (
            grant(json!({ "repository": "raw" })),
            "/grant/type",
            "required",
        ),
        (
            grant(json!({ "type": "admin" })),
            "/grant/type",
            "not_creatable",
        ),
        (
            grant(json!({ "type": "application", "area": "users" })),
            "/grant/type",
            "invalid",
        ),
        (
            grant(json!({ "type": "repository-view", "repository": "raw" })),
            "/grant/format",
            "required",
        ),
        (
            grant(json!({ "type": "repository-view", "format": "zip", "repository": "raw" })),
            "/grant/format",
            "invalid",
        ),
        (
            grant(json!({ "type": "repository-view", "format": null })),
            "/grant/repository",
            "required",
        ),
        (grant(view_of("")), "/grant/repository", "required"),
        (
            grant(view_of(&"x".repeat(129))),
            "/grant/repository",
            "too_long",
        ),
        (grant(view_of("raw-*")), "/grant/repository", "invalid"),
        (
            grant(body_grant(
                "repository-view",
                json!({ "format": "raw", "selector_id": "x" }),
            )),
            "/grant/selector_id",
            "unknown_field",
        ),
        (
            grant(json!({ "type": "repository-content-selector", "repository": "raw" })),
            "/grant/selector_id",
            "required",
        ),
        (
            grant(body_grant(
                "repository-content-selector",
                json!({ "selector_id": "docs" }),
            )),
            "/grant/selector_id",
            "invalid_type",
        ),
    ]
}

#[tokio::test]
async fn a_body_that_is_not_valid_is_refused_and_nothing_is_stored() {
    let node = users().await;
    let target = node.privilege("target", "raw").await;
    let uri = privilege_uri(target.id);
    let tag = node.tag_at(&uri).await;
    for (body, field, code) in bodies_with_a_fault() {
        let made = node.send("POST", PRIVILEGES, None, Some(&body)).await;
        assert_eq!(made.fault(), (field, code), "POST {body}");
        let replaced = node.send("PUT", &uri, Some(&tag), Some(&body)).await;
        assert_eq!(replaced.fault(), (field, code), "PUT {body}");
    }
    for body in [json!([]), json!(7)] {
        let made = node.send("POST", PRIVILEGES, None, Some(&body)).await;
        assert_eq!(made.refusal(), INVALID, "{body}");
    }
    assert_eq!(node.privilege_count().await, 4);
    assert_eq!(node.tag_at(&uri).await, tag);
    assert_eq!(node.events().len(), 0);
}

#[tokio::test]
async fn a_selector_that_does_not_exist_is_a_fault_of_its_field() {
    let node = users().await;
    let grant = json!({
        "type": "repository-content-selector",
        "repository": "raw",
        "selector_id": ContentSelectorId::generate(),
    });
    let body = body_with(|body| body["grant"] = grant);
    let made = node.send("POST", PRIVILEGES, None, Some(&body)).await;
    assert_eq!(made.fault(), ("/grant/selector_id", "unknown"));
    assert_eq!((node.privilege_count().await, node.events().len()), (3, 0));
}

#[tokio::test]
async fn a_privilege_is_replaced_only_with_the_tag_that_was_read() {
    let node = users().await;
    let docs = node.selector("docs").await;
    let privilege = node.privilege("raw-read", "raw-files").await;
    let role = node.role("readers", &[privilege.id], &[]).await;
    let uri = privilege_uri(privilege.id);
    let first = node.read(&uri).await;
    let grant = json!({
        "type": "repository-content-selector",
        "repository": "*",
        "selector_id": docs.id,
    });
    let body = json!({ "name": "docs-write", "grant": grant, "actions": ["write", "browse"] });
    assert_eq!(
        node.send("PUT", &uri, None, Some(&body)).await.refusal(),
        NO_TAG
    );
    let stale = node.send("PUT", &uri, Some(OLD_TAG), Some(&body)).await;
    assert_eq!(stale.refusal(), STALE);
    assert_eq!(
        node.read(&uri).await.body,
        first.body,
        "nothing was written"
    );
    assert_eq!((node.events().len(), node.rights_forgotten()), (0, 0));

    let replaced = node.send("PUT", &uri, Some(first.tag()), Some(&body)).await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.text);
    assert_ne!(replaced.tag(), first.tag());
    let expected = json!({
        "id": privilege.id.to_string(),
        "name": "docs-write",
        "description": "",
        "builtin": false,
        "grant": grant,
        "actions": ["browse", "write"],
        "roles": [{ "id": role.id.to_string(), "name": "readers" }],
        "selector": { "id": docs.id.to_string(), "name": "docs" },
    });
    assert_eq!(replaced.body, expected);
    assert_eq!(node.read(&uri).await.tag(), replaced.tag());
    assert_eq!(
        node.rights_forgotten(),
        1,
        "the rights of the holders are resolved anew"
    );

    let record = node.record_after(0);
    let action = (record.kind, record.action.as_str());
    assert_eq!(action, (AuditKind::RbacChange, "privilege.update"));
    assert_eq!(record.target.as_deref(), Some("docs-write"));
    let detail = json!({
        "id": privilege.id.to_string(),
        "changed": ["name", "description", "grant", "actions"],
        "previous_name": "raw-read",
        "grant": grant,
        "previous_grant": view_of("raw-files"),
        "actions": ["browse", "write"],
        "previous_actions": ["browse", "read"],
    });
    assert_eq!(record.detail, detail);
    let late = node.send("PUT", &uri, Some(first.tag()), Some(&body)).await;
    assert_eq!(late.refusal(), STALE);
}

#[tokio::test]
async fn a_replacement_that_changes_nothing_writes_nothing() {
    let node = users().await;
    let privilege = node.privilege("raw-read", "raw-files").await;
    let uri = privilege_uri(privilege.id);
    let first = node.read(&uri).await;
    // The same state with the actions in another order.
    let body = json!({
        "name": "raw-read",
        "description": "about raw-read",
        "grant": view_of("raw-files"),
        "actions": ["read", "browse"],
    });
    let same = node.send("PUT", &uri, Some(first.tag()), Some(&body)).await;
    assert_eq!(same.status, StatusCode::OK, "{}", same.text);
    assert_eq!((same.tag(), &same.body), (first.tag(), &first.body));
    assert_eq!((node.events().len(), node.rights_forgotten()), (0, 0));
    let other = node.privilege("other", "raw").await;
    let taken = body_with(|body| body["name"] = json!("other"));
    let answer = node
        .send("PUT", &uri, Some(first.tag()), Some(&taken))
        .await;
    assert_eq!(answer.refusal(), TAKEN);
    assert!(node.stored_privilege(other.id).await.is_some());
    assert_eq!(node.events().len(), 0);
}

/// 404, then the entity tag, then the body, then the built-in privilege.
#[tokio::test]
async fn the_refusals_of_a_replacement_come_in_the_documented_order() {
    let node = users().await;
    let all = node.admin_privilege().await;
    let uri = privilege_uri(all.id);
    let tag = node.tag_at(&uri).await;
    let before = node.read(&uri).await.body;
    let (bad, good) = (without("actions"), body_with(|_| {}));

    let missing = privilege_uri(PrivilegeId::generate());
    let answer = node.send("PUT", &missing, None, Some(&bad)).await;
    assert_eq!(
        answer.refusal(),
        NO_PRIVILEGE,
        "the privilege is looked up first"
    );
    let answer = node.send("PUT", &uri, None, Some(&bad)).await;
    assert_eq!(answer.refusal(), NO_TAG, "then the entity tag is asked for");
    let answer = node.send("PUT", &uri, Some(OLD_TAG), Some(&bad)).await;
    assert_eq!(answer.refusal(), STALE, "and compared");
    let answer = node.send("PUT", &uri, Some(&tag), Some(&bad)).await;
    assert_eq!(answer.refusal(), INVALID, "then the body is read");
    let answer = node.send("PUT", &uri, Some(&tag), Some(&good)).await;
    assert_eq!(
        answer.refusal(),
        BUILTIN,
        "and a built-in privilege is refused last"
    );
    assert_eq!(node.read(&uri).await.body, before);
    assert_eq!((node.events().len(), node.rights_forgotten()), (0, 0));
}
