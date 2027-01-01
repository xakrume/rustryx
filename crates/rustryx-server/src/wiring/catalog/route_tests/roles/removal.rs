//! The delete: what holds a role, `force`, the built-in roles and the last administrator.

use http::StatusCode;
use rustryx_core::audit::AuditKind;
use rustryx_core::identity::{IdpProvider, ROLE_NX_ADMIN, ROLE_NX_DEVELOPER, RoleOrigin};
use rustryx_core::ids::RoleId;
use rustryx_core::ports::{IdpMappingRepo, UserRepo};
use serde_json::{Value, json};

use super::{BUILTIN, IN_USE, NO_ROLE, OLD_TAG, QUERY, STALE, builtin, role_uri, users};

fn dependents(answer: &super::Answer) -> &Vec<Value> {
    let listed = answer.body["error"]["details"]["dependents"].as_array();
    listed.expect("dependents")
}

#[tokio::test]
async fn a_role_nothing_holds_is_deleted_with_one_record() {
    let node = users().await;
    let read = node.privilege("raw-read", "raw").await;
    let role = node
        .role("team", &[read.id], &[builtin(ROLE_NX_DEVELOPER)])
        .await;
    // A row a group wrote does not hold the role: it goes with it.
    let synced = node.local("carol", &[]).await;
    UserRepo::replace_roles_for_origin(&node.store, synced.id, RoleOrigin::Oidc, &[role.id])
        .await
        .expect("roles");
    let uri = role_uri(role.id);
    let deleted = node.send("DELETE", &uri, None, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text);
    assert_eq!(deleted.text, "");
    assert_eq!(node.send("GET", &uri, None, None).await.refusal(), NO_ROLE);
    assert_eq!(
        node.send("DELETE", &uri, None, None).await.refusal(),
        NO_ROLE
    );
    let left = UserRepo::roles_of(&node.store, synced.id).await;
    assert_eq!(left.expect("roles").len(), 0);
    assert_eq!(node.rights_forgotten(), 1);

    let record = node.record_after(0);
    assert_eq!(
        (record.kind, record.action.as_str()),
        (AuditKind::RbacChange, "role.delete")
    );
    assert_eq!(record.target.as_deref(), Some("team"));
    let detail = json!({
        "id": role.id.to_string(),
        "force": false,
        "removed_from": { "roles": 0, "group_mappings": 0, "users": 0 },
    });
    assert_eq!(record.detail, detail);
}

#[tokio::test]
async fn a_role_in_use_is_kept_and_names_what_holds_it() {
    let node = users().await;
    let role = node.role("team", &[], &[]).await;
    let (zeta, alpha) = (
        node.role("zeta", &[], &[role.id]).await,
        node.role("alpha", &[], &[role.id]).await,
    );
    let mapping = node.mapping("/team/core", role.id).await;
    let (bob, ada) = (
        node.holder("bob", &[role.id]).await,
        node.holder("ada", &[role.id, builtin(ROLE_NX_DEVELOPER)])
            .await,
    );
    let uri = role_uri(role.id);
    let before = node.read(&uri).await.body;

    let refused = node.send("DELETE", &uri, None, None).await;
    assert_eq!(refused.refusal(), IN_USE, "{}", refused.text);
    let expected = json!([
        { "kind": "role", "id": alpha.id.to_string(), "name": "alpha" },
        { "kind": "role", "id": zeta.id.to_string(), "name": "zeta" },
        { "kind": "idp_group_mapping", "id": mapping.id.to_string(), "name": "/team/core" },
        { "kind": "user", "id": ada.id.to_string(), "name": "ada" },
        { "kind": "user", "id": bob.id.to_string(), "name": "bob" },
    ]);
    assert_eq!(json!(dependents(&refused)), expected);
    let explicit = node
        .send("DELETE", &format!("{uri}?force=false"), None, None)
        .await;
    assert_eq!(explicit.refusal(), IN_USE);
    assert_eq!(node.read(&uri).await.body, before, "nothing was removed");
    assert_eq!((node.events().len(), node.rights_forgotten()), (0, 0));
}

#[tokio::test]
async fn a_forced_delete_takes_the_role_from_everything_that_holds_it() {
    let node = users().await;
    let role = node.role("team", &[], &[]).await;
    let other = node.role("other", &[], &[]).await;
    let parent = node.role("parent", &[], &[role.id, other.id]).await;
    node.mapping("/team/core", role.id).await;
    let kept = node.mapping("/team/other", other.id).await;
    let ada = node.holder("ada", &[role.id, other.id]).await;
    let uri = format!("{}?force=true", role_uri(role.id));
    let deleted = node.send("DELETE", &uri, None, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text);

    assert!(node.stored_role(role.id).await.is_none());
    let parent = node.stored_role(parent.id).await.expect("the parent stays");
    assert_eq!(parent.nested_role_ids, [other.id]);
    let held = UserRepo::roles_of(&node.store, ada.id)
        .await
        .expect("roles");
    let held: Vec<_> = held.iter().map(|(role, _)| role.name.as_str()).collect();
    assert_eq!(held, ["other"]);
    let mappings = IdpMappingRepo::list(&node.store, IdpProvider::Oidc).await;
    let mappings: Vec<_> = mappings
        .expect("mappings")
        .into_iter()
        .map(|m| m.id)
        .collect();
    assert_eq!(mappings, [kept.id]);
    assert_eq!(node.rights_forgotten(), 1);

    let record = node.record_after(0);
    assert_eq!(record.action, "role.delete");
    let detail = json!({
        "id": role.id.to_string(),
        "force": true,
        "removed_from": { "roles": 1, "group_mappings": 1, "users": 1 },
    });
    assert_eq!(record.detail, detail);
}

#[tokio::test]
async fn a_refusal_names_at_most_a_hundred_holders_and_the_view_counts_all() {
    let node = users().await;
    let role = node.role("team", &[], &[]).await;
    let parent = node.role("parent", &[], &[role.id]).await;
    for index in 0..120 {
        node.holder(&format!("user-{index:03}"), &[role.id]).await;
    }
    let uri = role_uri(role.id);
    let refused = node.send("DELETE", &uri, None, None).await;
    assert_eq!(refused.refusal(), IN_USE);
    let listed = dependents(&refused);
    assert_eq!(listed.len(), 100);
    assert_eq!(
        listed[0],
        json!({ "kind": "role", "id": parent.id.to_string(), "name": "parent" })
    );
    assert_eq!(listed[1]["name"], "user-000");
    assert_eq!(listed[99]["name"], "user-098");
    assert_eq!(node.read(&uri).await.body["assigned_users"], 120);
}

/// The last administrator cannot be lost through a role: the role that makes one is built in.
#[tokio::test]
async fn a_built_in_role_is_never_deleted_whatever_holds_it() {
    let node = users().await;
    let root = node.root().await;
    for name in [ROLE_NX_ADMIN, ROLE_NX_DEVELOPER, "nx-anonymous"] {
        let uri = role_uri(builtin(name));
        let tag = node.tag_at(&uri).await;
        for (query, tag) in [
            ("", None),
            ("?force=true", None),
            ("?force=true", Some(&tag)),
        ] {
            let target = format!("{uri}{query}");
            let answer = node
                .send_as("root", "DELETE", &target, tag.map(String::as_str), None)
                .await;
            assert_eq!(answer.refusal(), BUILTIN, "{name} {query}");
        }
    }
    assert_eq!(node.role_names().await.len(), 3);
    let held = UserRepo::roles_of(&node.store, root.id)
        .await
        .expect("roles");
    assert_eq!(
        held[0].0.name, ROLE_NX_ADMIN,
        "the only administrator is still one"
    );
    assert_eq!((node.events().len(), node.rights_forgotten()), (0, 0));
}

#[tokio::test]
async fn a_delete_that_names_a_version_deletes_that_version_only() {
    let node = users().await;
    let role = node.role("team", &[], &[]).await;
    let uri = role_uri(role.id);
    let tag = node.tag_at(&uri).await;
    let stale = node.send("DELETE", &uri, Some(OLD_TAG), None).await;
    assert_eq!(stale.refusal(), STALE);
    let forced = node
        .send("DELETE", &format!("{uri}?force=true"), Some(OLD_TAG), None)
        .await;
    assert_eq!(
        forced.refusal(),
        STALE,
        "force does not replace the version"
    );
    assert!(node.stored_role(role.id).await.is_some());
    for query in ["force=perhaps", "force=1", "forced=true"] {
        let answer = node
            .send("DELETE", &format!("{uri}?{query}"), Some(&tag), None)
            .await;
        assert_eq!(answer.refusal(), QUERY, "{query}");
    }
    let missing = role_uri(RoleId::generate());
    let answer = node.send("DELETE", &missing, Some(OLD_TAG), None).await;
    assert_eq!(
        answer.refusal(),
        NO_ROLE,
        "the role is looked up before the tag"
    );

    let deleted = node.send("DELETE", &uri, Some(&tag), None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text);
    assert_eq!(node.events().len(), 1);
}
