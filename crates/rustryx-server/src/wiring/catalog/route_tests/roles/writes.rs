//! Create and replace.

use http::StatusCode;
use rustryx_core::audit::AuditKind;
use rustryx_core::identity::{ROLE_NX_ADMIN, ROLE_NX_ANONYMOUS, ROLE_NX_DEVELOPER};
use rustryx_core::ids::{PrivilegeId, RoleId};
use serde_json::{Value, json};

use super::{
    BUILTIN, CYCLE, INVALID, NO_ROLE, NO_TAG, OLD_TAG, ROLES, STALE, TAKEN, builtin, role_uri,
    sorted, users,
};

#[tokio::test]
async fn a_role_is_created_with_what_it_refers_to_and_one_record() {
    let node = users().await;
    let read = node.privilege("raw-read", "raw-files").await;
    let developer = builtin(ROLE_NX_DEVELOPER);
    let body = json!({
        "name": "raw-readers",
        "description": "Readers of raw",
        "privilege_ids": [read.id, read.id],
        "nested_role_ids": [developer],
    });
    let made = node.send("POST", ROLES, None, Some(&body)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text);
    let id: RoleId = serde_json::from_value(made.body["id"].clone()).expect("an id");
    assert_eq!(made.location.as_deref(), Some(role_uri(id).as_str()));
    let expected = json!({
        "id": id.to_string(),
        "name": "raw-readers",
        "description": "Readers of raw",
        "builtin": false,
        "privilege_ids": [read.id.to_string()],
        "nested_role_ids": [developer.to_string()],
        "privileges": [{ "id": read.id.to_string(), "name": "raw-read", "builtin": false }],
        "nested_roles": [{ "id": developer.to_string(), "name": ROLE_NX_DEVELOPER }],
        "assigned_users": 0,
        "mapped_groups": 0,
    });
    assert_eq!(made.body, expected);
    let read_back = node.read(&role_uri(id)).await;
    assert_eq!((read_back.tag(), &read_back.body), (made.tag(), &expected));

    let record = node.record_after(0);
    assert_eq!(record.kind, AuditKind::RbacChange);
    assert_eq!(record.action, "role.create");
    assert_eq!(record.outcome, "success");
    assert_eq!(record.target.as_deref(), Some("raw-readers"));
    let detail = json!({
        "id": id.to_string(),
        "privileges": ["raw-read"],
        "nested_roles": [ROLE_NX_DEVELOPER],
    });
    assert_eq!(record.detail, detail);
}

#[tokio::test]
async fn a_role_needs_only_a_name() {
    let node = users().await;
    let made = node
        .send("POST", ROLES, None, Some(&json!({ "name": "bare" })))
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text);
    assert_eq!(made.body["description"], "");
    assert_eq!(made.body["privilege_ids"], json!([]));
    assert_eq!(made.body["nested_role_ids"], json!([]));
    assert_eq!(made.body["builtin"], false);
    // A name is compared as it is written: the store keeps both.
    let other = node
        .send("POST", ROLES, None, Some(&json!({ "name": "Bare" })))
        .await;
    assert_eq!(other.status, StatusCode::CREATED);
    let again = node
        .send("POST", ROLES, None, Some(&json!({ "name": "bare" })))
        .await;
    assert_eq!(again.refusal(), TAKEN);
    assert_eq!(node.events().len(), 2, "a refusal leaves no record");
}

/// Bodies the contract refuses, each with the pointer and the code of its first problem.
fn bodies_with_a_fault() -> Vec<(Value, &'static str, &'static str)> {
    let ids = |count: usize| -> Vec<String> {
        let id = || PrivilegeId::generate().to_string();
        std::iter::repeat_with(id).take(count).collect()
    };
    vec![
        (json!({}), "/name", "required"),
        (json!({ "name": "  " }), "/name", "required"),
        (json!({ "name": 7 }), "/name", "invalid_type"),
        (json!({ "name": "x".repeat(129) }), "/name", "too_long"),
        (json!({ "name": "a\nb" }), "/name", "invalid_characters"),
        (
            json!({ "name": "a", "description": "x".repeat(1025) }),
            "/description",
            "too_long",
        ),
        (
            json!({ "name": "a", "description": null }),
            "/description",
            "invalid_type",
        ),
        (
            json!({ "name": "a", "privilege_ids": "all" }),
            "/privilege_ids",
            "invalid_type",
        ),
        (
            json!({ "name": "a", "privilege_ids": ["nx-all"] }),
            "/privilege_ids/0",
            "invalid_type",
        ),
        (
            json!({ "name": "a", "privilege_ids": ids(257) }),
            "/privilege_ids",
            "too_many",
        ),
        (
            json!({ "name": "a", "nested_role_ids": ids(65) }),
            "/nested_role_ids",
            "too_many",
        ),
        (
            json!({ "name": "a", "nested_role_ids": [7] }),
            "/nested_role_ids/0",
            "invalid_type",
        ),
        (
            json!({ "name": "a", "builtin": true }),
            "/builtin",
            "unknown_field",
        ),
        (json!({ "name": "a", "id": "x" }), "/id", "unknown_field"),
    ]
}

#[tokio::test]
async fn a_body_that_is_not_valid_is_refused_and_nothing_is_stored() {
    let node = users().await;
    let target = node.role("target", &[], &[]).await;
    let tag = node.tag_at(&role_uri(target.id)).await;
    for (body, field, code) in bodies_with_a_fault() {
        let made = node.send("POST", ROLES, None, Some(&body)).await;
        assert_eq!(made.fault(), (field, code), "POST {body}");
        let uri = role_uri(target.id);
        let replaced = node.send("PUT", &uri, Some(&tag), Some(&body)).await;
        assert_eq!(replaced.fault(), (field, code), "PUT {body}");
    }
    for body in [json!([]), json!("role"), Value::Null] {
        let made = node.send("POST", ROLES, None, Some(&body)).await;
        assert_eq!(made.refusal(), INVALID, "{body}");
    }
    let broken = node.raw(
        "admin",
        "POST",
        ROLES,
        None,
        "application/json",
        Some("{".into()),
    );
    assert_eq!(broken.await.status, StatusCode::BAD_REQUEST);
    assert_eq!(node.role_names().await.len(), 4);
    assert_eq!(node.tag_at(&role_uri(target.id)).await, tag);
    assert_eq!(node.events().len(), 0);
}

#[tokio::test]
async fn every_problem_of_a_body_is_named_at_once() {
    let node = users().await;
    let body = json!({ "name": "", "description": 3, "privilege_ids": {}, "extra": 1 });
    let made = node.send("POST", ROLES, None, Some(&body)).await;
    assert_eq!(made.refusal(), INVALID);
    let fields = made.body["error"]["details"]["fields"].as_array();
    let mut named: Vec<_> = fields
        .expect("fields")
        .iter()
        .map(|fault| fault["field"].as_str().expect("a pointer"))
        .collect();
    named.sort_unstable();
    assert_eq!(named, ["/description", "/extra", "/name", "/privilege_ids"]);
}

#[tokio::test]
async fn a_role_refers_only_to_what_exists_and_may_be_used() {
    let node = users().await;
    let all = node.admin_privilege().await;
    let target = node.role("target", &[], &[]).await;
    let cases = [
        (
            json!({ "privilege_ids": [PrivilegeId::generate()] }),
            "/privilege_ids",
            "unknown",
        ),
        (
            json!({ "nested_role_ids": [RoleId::generate()] }),
            "/nested_role_ids",
            "unknown",
        ),
        // The privilege of the administrators would give a custom role every action.
        (
            json!({ "privilege_ids": [all.id] }),
            "/privilege_ids",
            "not_attachable",
        ),
        (
            json!({ "nested_role_ids": [builtin(ROLE_NX_ADMIN)] }),
            "/nested_role_ids",
            "not_nestable",
        ),
        (
            json!({ "nested_role_ids": [builtin(ROLE_NX_ANONYMOUS)] }),
            "/nested_role_ids",
            "not_nestable",
        ),
    ];
    for (lists, field, code) in cases {
        let mut body = lists.clone();
        body["name"] = json!("fresh");
        let made = node.send("POST", ROLES, None, Some(&body)).await;
        assert_eq!(made.fault(), (field, code), "POST {lists}");
        let uri = role_uri(target.id);
        let tag = node.tag_at(&uri).await;
        body["name"] = json!("target");
        let replaced = node.send("PUT", &uri, Some(&tag), Some(&body)).await;
        assert_eq!(replaced.fault(), (field, code), "PUT {lists}");
    }
    assert_eq!(node.role_names().await.len(), 4);
    let stored = node.stored_role(target.id).await.expect("stored");
    assert!(stored.privilege_ids.is_empty() && stored.nested_role_ids.is_empty());
    assert_eq!(node.events().len(), 0);
}

#[tokio::test]
async fn a_role_is_replaced_only_with_the_tag_that_was_read() {
    let node = users().await;
    let (read, write) = (
        node.privilege("raw-read", "raw").await,
        node.privilege("raw-write", "raw").await,
    );
    let inner = node.role("inner", &[], &[]).await;
    let role = node.role("team", &[read.id], &[inner.id]).await;
    let uri = role_uri(role.id);
    let first = node.read(&uri).await;
    let body = json!({
        "name": "crew",
        "description": "The crew",
        "privilege_ids": [write.id, read.id],
        "nested_role_ids": [],
    });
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
    assert_eq!(replaced.body["name"], "crew");
    assert_eq!(replaced.body["description"], "The crew");
    assert_eq!(
        replaced.body["privilege_ids"],
        json!(sorted(&[read.id, write.id]))
    );
    assert_eq!(replaced.body["nested_roles"], json!([]));
    let read_back = node.read(&uri).await;
    assert_eq!(
        (read_back.tag(), &read_back.body),
        (replaced.tag(), &replaced.body)
    );
    assert_eq!(
        node.rights_forgotten(),
        1,
        "the rights of the holders are resolved anew"
    );

    let record = node.record_after(0);
    assert_eq!(
        (record.kind, record.action.as_str()),
        (AuditKind::RbacChange, "role.update")
    );
    assert_eq!(record.target.as_deref(), Some("crew"));
    let detail = json!({
        "id": role.id.to_string(),
        "changed": ["name", "description", "privileges", "nested_roles"],
        "previous_name": "team",
        "privileges": ["raw-read", "raw-write"],
        "previous_privileges": ["raw-read"],
        "nested_roles": [],
        "previous_nested_roles": ["inner"],
    });
    assert_eq!(record.detail, detail);
    // The tag of the state before the write names nothing any more.
    let late = node.send("PUT", &uri, Some(first.tag()), Some(&body)).await;
    assert_eq!(late.refusal(), STALE);
}

#[tokio::test]
async fn a_replacement_that_changes_nothing_writes_nothing() {
    let node = users().await;
    let (a, b) = (
        node.privilege("a", "raw").await,
        node.privilege("b", "raw").await,
    );
    let role = node
        .role("team", &[a.id, b.id], &[builtin(ROLE_NX_DEVELOPER)])
        .await;
    let uri = role_uri(role.id);
    let first = node.read(&uri).await;
    // The same state, said in another order and with a repeat.
    let body = json!({
        "name": "team",
        "description": "about team",
        "privilege_ids": [b.id, a.id, b.id],
        "nested_role_ids": [builtin(ROLE_NX_DEVELOPER)],
    });
    let same = node.send("PUT", &uri, Some(first.tag()), Some(&body)).await;
    assert_eq!(same.status, StatusCode::OK, "{}", same.text);
    assert_eq!((same.tag(), &same.body), (first.tag(), &first.body));
    assert_eq!((node.events().len(), node.rights_forgotten()), (0, 0));
}

#[tokio::test]
async fn a_taken_name_and_a_nesting_that_leads_back_are_conflicts() {
    let node = users().await;
    let top = node.role("top", &[], &[]).await;
    let middle = node.role("middle", &[], &[top.id]).await;
    let bottom = node.role("bottom", &[], &[middle.id]).await;
    let put = async |id: RoleId, body: Value| {
        let uri = role_uri(id);
        let tag = node.tag_at(&uri).await;
        node.send("PUT", &uri, Some(&tag), Some(&body)).await
    };
    let own = put(
        top.id,
        json!({ "name": "top", "nested_role_ids": [top.id] }),
    )
    .await;
    assert_eq!(own.refusal(), CYCLE);
    let back = put(
        top.id,
        json!({ "name": "top", "nested_role_ids": [bottom.id] }),
    )
    .await;
    assert_eq!(back.refusal(), CYCLE);
    let taken = put(top.id, json!({ "name": "middle" })).await;
    assert_eq!(taken.refusal(), TAKEN);
    // A name of a built-in role is taken like any other.
    let reserved = node
        .send("POST", ROLES, None, Some(&json!({ "name": ROLE_NX_ADMIN })))
        .await;
    assert_eq!(reserved.refusal(), TAKEN);
    let stored = node.stored_role(top.id).await.expect("stored");
    assert_eq!(
        (stored.name.as_str(), stored.nested_role_ids.len()),
        ("top", 0)
    );
    assert_eq!((node.events().len(), node.rights_forgotten()), (0, 0));
    // A nesting that leads nowhere back is stored.
    let fine = put(
        bottom.id,
        json!({ "name": "bottom", "nested_role_ids": [top.id] }),
    )
    .await;
    assert_eq!(fine.status, StatusCode::OK, "{}", fine.text);
}

/// 404, then the entity tag, then the body, then the built-in role: `catalog/roles.rs`.
#[tokio::test]
async fn the_refusals_of_a_replacement_come_in_the_documented_order() {
    let node = users().await;
    let developer = role_uri(builtin(ROLE_NX_DEVELOPER));
    let tag = node.tag_at(&developer).await;
    let before = node.read(&developer).await.body;
    let (bad, good) = (json!({ "name": "" }), json!({ "name": "mine" }));

    let missing = role_uri(RoleId::generate());
    let answer = node.send("PUT", &missing, None, Some(&bad)).await;
    assert_eq!(answer.refusal(), NO_ROLE, "the role is looked up first");
    let answer = node.send("PUT", &developer, None, Some(&bad)).await;
    assert_eq!(answer.refusal(), NO_TAG, "then the entity tag is asked for");
    let answer = node
        .send("PUT", &developer, Some(OLD_TAG), Some(&bad))
        .await;
    assert_eq!(answer.refusal(), STALE, "and compared");
    let answer = node.send("PUT", &developer, Some(&tag), Some(&bad)).await;
    assert_eq!(answer.refusal(), INVALID, "then the body is read");
    let answer = node.send("PUT", &developer, Some(&tag), Some(&good)).await;
    assert_eq!(
        answer.refusal(),
        BUILTIN,
        "and a built-in role is refused last"
    );

    // Not even the state it already has is written to a built-in role.
    let same = json!({
        "name": before["name"],
        "description": before["description"],
        "privilege_ids": before["privilege_ids"],
    });
    let answer = node.send("PUT", &developer, Some(&tag), Some(&same)).await;
    assert_eq!(answer.refusal(), BUILTIN);
    assert_eq!(node.read(&developer).await.body, before);
    assert_eq!((node.events().len(), node.rights_forgotten()), (0, 0));
}
