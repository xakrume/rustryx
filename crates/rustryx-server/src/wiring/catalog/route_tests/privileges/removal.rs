//! The delete: the roles that hold a privilege, `force` and the built-in privileges.

use http::StatusCode;
use rustryx_core::audit::AuditKind;
use rustryx_core::ids::PrivilegeId;
use serde_json::json;

use super::super::roles::{BUILTIN, IN_USE, OLD_TAG, QUERY, STALE};
use super::{NO_PRIVILEGE, privilege_uri, users};

#[tokio::test]
async fn a_privilege_no_role_holds_is_deleted_with_one_record() {
    let node = users().await;
    let privilege = node.privilege("raw-read", "raw-files").await;
    let uri = privilege_uri(privilege.id);
    let deleted = node.send("DELETE", &uri, None, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text);
    assert_eq!(deleted.text, "");
    assert_eq!(
        node.send("GET", &uri, None, None).await.refusal(),
        NO_PRIVILEGE
    );
    assert_eq!(
        node.send("DELETE", &uri, None, None).await.refusal(),
        NO_PRIVILEGE
    );
    assert_eq!(node.rights_forgotten(), 1);

    let record = node.record_after(0);
    let action = (record.kind, record.action.as_str());
    assert_eq!(action, (AuditKind::RbacChange, "privilege.delete"));
    assert_eq!(record.target.as_deref(), Some("raw-read"));
    let detail = json!({ "id": privilege.id.to_string(), "force": false, "removed_from_roles": 0 });
    assert_eq!(record.detail, detail);
}

#[tokio::test]
async fn a_privilege_a_role_holds_is_deleted_only_with_force() {
    let node = users().await;
    let (privilege, other) = (
        node.privilege("raw-read", "raw-files").await,
        node.privilege("other", "raw-files").await,
    );
    let zeta = node.role("zeta", &[privilege.id, other.id], &[]).await;
    let alpha = node.role("alpha", &[privilege.id], &[]).await;
    let uri = privilege_uri(privilege.id);
    let refused = node.send("DELETE", &uri, None, None).await;
    assert_eq!(refused.refusal(), IN_USE, "{}", refused.text);
    let expected = json!([
        { "kind": "role", "id": alpha.id.to_string(), "name": "alpha" },
        { "kind": "role", "id": zeta.id.to_string(), "name": "zeta" },
    ]);
    assert_eq!(refused.body["error"]["details"]["dependents"], expected);
    assert!(node.stored_privilege(privilege.id).await.is_some());
    assert_eq!((node.events().len(), node.rights_forgotten()), (0, 0));

    let forced = node
        .send("DELETE", &format!("{uri}?force=true"), None, None)
        .await;
    assert_eq!(forced.status, StatusCode::NO_CONTENT, "{}", forced.text);
    assert!(node.stored_privilege(privilege.id).await.is_none());
    let zeta = node.stored_role(zeta.id).await.expect("the role stays");
    assert_eq!(zeta.privilege_ids, [other.id]);
    let alpha = node.stored_role(alpha.id).await.expect("the role stays");
    assert_eq!(alpha.privilege_ids, []);
    assert_eq!(node.rights_forgotten(), 1);
    let record = node.record_after(0);
    let detail = json!({ "id": privilege.id.to_string(), "force": true, "removed_from_roles": 2 });
    assert_eq!(record.detail, detail);
}

#[tokio::test]
async fn a_refusal_names_at_most_a_hundred_roles() {
    let node = users().await;
    let privilege = node.privilege("raw-read", "raw-files").await;
    for index in 0..105 {
        node.role(&format!("role-{index:03}"), &[privilege.id], &[])
            .await;
    }
    let uri = privilege_uri(privilege.id);
    let refused = node.send("DELETE", &uri, None, None).await;
    assert_eq!(refused.refusal(), IN_USE);
    let listed = refused.body["error"]["details"]["dependents"].as_array();
    let listed = listed.expect("dependents");
    assert_eq!(listed.len(), 100);
    assert_eq!(listed[99]["name"], "role-099");
    let shown = node.read(&uri).await;
    assert_eq!(shown.body["roles"].as_array().map(Vec::len), Some(105));
}

#[tokio::test]
async fn a_built_in_privilege_is_never_deleted() {
    let node = users().await;
    let all = node.admin_privilege().await;
    let uri = privilege_uri(all.id);
    let tag = node.tag_at(&uri).await;
    for (query, tag) in [
        ("", None),
        ("?force=true", None),
        ("?force=true", Some(&tag)),
    ] {
        let target = format!("{uri}{query}");
        let answer = node
            .send("DELETE", &target, tag.map(String::as_str), None)
            .await;
        assert_eq!(answer.refusal(), BUILTIN, "{query}");
    }
    assert_eq!(node.privilege_count().await, 3);
    assert_eq!((node.events().len(), node.rights_forgotten()), (0, 0));
}

#[tokio::test]
async fn a_delete_that_names_a_version_deletes_that_version_only() {
    let node = users().await;
    let privilege = node.privilege("raw-read", "raw-files").await;
    let uri = privilege_uri(privilege.id);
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
    let odd = node
        .send("DELETE", &format!("{uri}?force=perhaps"), Some(&tag), None)
        .await;
    assert_eq!(odd.refusal(), QUERY);
    let missing = privilege_uri(PrivilegeId::generate());
    let answer = node.send("DELETE", &missing, Some(OLD_TAG), None).await;
    assert_eq!(
        answer.refusal(),
        NO_PRIVILEGE,
        "the privilege is looked up before the tag"
    );
    assert!(node.stored_privilege(privilege.id).await.is_some());

    let deleted = node.send("DELETE", &uri, Some(&tag), None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.text);
    assert_eq!(node.events().len(), 1);
}
