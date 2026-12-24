//! `GET /api/v1/roles` and `GET /api/v1/privileges`.

use rustryx_core::identity::{Action, Privilege, PrivilegeGrant, Role};
use rustryx_core::ids::{PrivilegeId, RoleId};
use rustryx_core::model::RepoFormat;
use rustryx_core::ports::{PrivilegeRepo, RoleRepo};
use rustryx_testkit::builtin_role_id;
use serde_json::{Value, json};

use super::{named, node};

fn privilege() -> Privilege {
    Privilege {
        id: PrivilegeId::generate(),
        name: "raw-read".to_owned(),
        description: "Read raw".to_owned(),
        builtin: false,
        grant: PrivilegeGrant::RepositoryView {
            format: Some(RepoFormat::Raw),
            repository: "raw-files".to_owned(),
        },
        actions: vec![Action::Browse, Action::Read],
    }
}

#[tokio::test]
async fn a_role_has_exactly_these_fields() {
    let node = node().await;
    let privilege = privilege();
    PrivilegeRepo::create(&node.store, &privilege)
        .await
        .expect("privilege");
    let nested = builtin_role_id("nx-developer").expect("builtin");
    let role = Role {
        id: RoleId::generate(),
        name: "raw-readers".to_owned(),
        description: "Readers".to_owned(),
        builtin: false,
        privilege_ids: vec![privilege.id],
        nested_role_ids: vec![nested],
    };
    RoleRepo::create(&node.store, &role).await.expect("role");

    let page = node.read("/api/v1/roles", "admin").await;
    assert_eq!(page["next"], Value::Null);
    assert_eq!(page["items"].as_array().map(Vec::len), Some(4));
    assert_eq!(
        named(&page, "raw-readers"),
        &json!({
            "id": role.id.to_string(),
            "name": "raw-readers",
            "description": "Readers",
            "builtin": false,
            "privilege_ids": [privilege.id.to_string()],
            "nested_role_ids": [nested.to_string()],
            "privileges": [],
            "nested_roles": [],
            "assigned_users": 0,
            "mapped_groups": 0,
        })
    );
}

#[tokio::test]
async fn a_privilege_has_exactly_these_fields() {
    let node = node().await;
    let privilege = privilege();
    PrivilegeRepo::create(&node.store, &privilege)
        .await
        .expect("privilege");

    let page = node.read("/api/v1/privileges", "admin").await;
    assert_eq!(page["next"], Value::Null);
    assert_eq!(page["items"].as_array().map(Vec::len), Some(4));
    assert_eq!(
        named(&page, "raw-read"),
        &json!({
            "id": privilege.id.to_string(),
            "name": "raw-read",
            "description": "Read raw",
            "builtin": false,
            "grant": {
                "type": "repository-view",
                "format": "raw",
                "repository": "raw-files",
            },
            "actions": ["browse", "read"],
            "roles": [],
            "selector": null,
        })
    );
}
