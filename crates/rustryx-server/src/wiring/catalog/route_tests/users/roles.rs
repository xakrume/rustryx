//! The manual roles of an account.

use http::StatusCode;
use rustryx_core::audit::AuditKind;
use rustryx_core::identity::{
    ROLE_NX_ADMIN, ROLE_NX_ANONYMOUS, ROLE_NX_DEVELOPER, RoleOrigin, UserSource,
};
use rustryx_core::ids::{RoleId, UserId};
use rustryx_core::ports::UserRepo;
use rustryx_testkit::fixtures::user;
use serde_json::json;

use super::writes::{INVALID, LAST, NO_TAG, SELF, STALE, roles_uri};
use super::{role, users};

/// The roles an answer shows: the name and the origin of each.
fn held(view: &serde_json::Value) -> Vec<(String, String)> {
    let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_owned();
    let roles = view["roles"].as_array().expect("roles");
    roles
        .iter()
        .map(|held| (text(&held["role"]["name"]), text(&held["origin"])))
        .collect()
}

fn pair(name: &str, origin: &str) -> (String, String) {
    (name.to_owned(), origin.to_owned())
}

/// What AUTH-30 asks for: the roles an identity provider maps stay, and an administrator adds
/// and removes roles of the account by hand beside them.
#[tokio::test]
async fn an_external_account_gets_manual_roles_beside_its_mapped_ones() {
    let users = users().await;
    for (source, origin, word) in [
        (UserSource::Oidc, RoleOrigin::Oidc, "oidc"),
        (UserSource::Ldap, RoleOrigin::Ldap, "ldap"),
    ] {
        let account = users.account(&user(word, source), &[]).await;
        let mapped = [role(ROLE_NX_ADMIN)];
        UserRepo::replace_roles_for_origin(&users.store, account.id, origin, &mapped)
            .await
            .expect("roles");
        let tag = users.tag(account.id).await;
        let developer = [role(ROLE_NX_DEVELOPER)];
        let set = users.set_roles("admin", account.id, &tag, &developer).await;
        assert_eq!(set.status, StatusCode::OK, "{}", set.body);
        let both = [pair(ROLE_NX_ADMIN, word), pair(ROLE_NX_DEVELOPER, "manual")];
        assert_eq!(held(&set.body), both);
        let cleared = users.set_roles("admin", account.id, set.tag(), &[]).await;
        assert_eq!(cleared.status, StatusCode::OK, "{}", cleared.body);
        assert_eq!(held(&cleared.body), [pair(ROLE_NX_ADMIN, word)]);
    }
    assert_eq!(users.events().len(), 4);
}

#[tokio::test]
async fn the_manual_roles_are_replaced_and_the_mapped_ones_stay() {
    let users = users().await;
    let ada = users.local("ada", &[ROLE_NX_DEVELOPER]).await;
    let mapped = [role(ROLE_NX_DEVELOPER)];
    UserRepo::replace_roles_for_origin(&users.store, ada.id, RoleOrigin::Oidc, &mapped)
        .await
        .expect("roles");
    let tag = users.tag(ada.id).await;
    let none = json!({ "role_ids": [] });
    let no_tag = users
        .send("PUT", &roles_uri(ada.id), None, Some(&none))
        .await;
    assert_eq!(no_tag.refusal(), NO_TAG);
    let stale = users.set_roles("admin", ada.id, "\"0000\"", &[]).await;
    assert_eq!(stale.refusal(), STALE);

    let admin = [role(ROLE_NX_ADMIN), role(ROLE_NX_ADMIN)];
    let set = users.set_roles("admin", ada.id, &tag, &admin).await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    let expected = [
        pair(ROLE_NX_ADMIN, "manual"),
        pair(ROLE_NX_DEVELOPER, "oidc"),
    ];
    assert_eq!(held(&set.body), expected);
    assert_ne!(set.tag(), tag, "the roles are part of the version");
    assert_eq!(users.forgotten(), [ada.id]);
    let record = users.record_after(0);
    assert_eq!(record.kind, AuditKind::RbacChange);
    assert_eq!(record.action, "user.roles_set");
    assert_eq!(record.target.as_deref(), Some("ada"));
    let detail = json!({
        "id": ada.id.to_string(),
        "roles": [ROLE_NX_ADMIN],
        "previous_roles": [ROLE_NX_DEVELOPER],
    });
    assert_eq!(record.detail, detail);

    // A profile read before the roles changed is stale as well.
    let late = users
        .patch("admin", ada.id, &tag, &json!({ "enabled": false }))
        .await;
    assert_eq!(late.refusal(), STALE);
    // The same set again writes nothing.
    let same = users.set_roles("admin", ada.id, set.tag(), &admin).await;
    assert_eq!((same.status, same.tag()), (StatusCode::OK, set.tag()));
    assert_eq!(users.events().len(), 1);
    assert_eq!(users.forgotten(), [ada.id]);
}

#[tokio::test]
async fn a_role_that_cannot_be_assigned_is_refused_and_nothing_is_replaced() {
    let users = users().await;
    let ada = users.local("ada", &[ROLE_NX_DEVELOPER]).await;
    let kc = users.account(&user("kc", UserSource::Oidc), &[]).await;
    let (admin, anonymous) = (role(ROLE_NX_ADMIN), role(ROLE_NX_ANONYMOUS));
    let unknown = RoleId::generate();
    for (id, roles, code) in [
        (ada.id, vec![admin, unknown], "unknown"),
        (ada.id, vec![anonymous], "not_assignable"),
        (kc.id, vec![anonymous], "not_assignable"),
        (
            kc.id,
            vec![role(ROLE_NX_DEVELOPER), admin],
            "not_assignable",
        ),
    ] {
        let before = users.shape(id).await;
        let tag = users.tag(id).await;
        let refused = users.set_roles("admin", id, &tag, &roles).await;
        assert_eq!(refused.refusal(), INVALID, "{}", refused.body);
        assert_eq!(refused.field(), ("/role_ids", code), "{}", refused.body);
        assert_eq!(users.shape(id).await, before);
    }
    let tag = users.tag(ada.id).await;
    for (body, field, code) in [
        (json!({}), "/role_ids", "required"),
        (json!({ "role_ids": null }), "/role_ids", "invalid_type"),
        (json!({ "role_ids": ["x"] }), "/role_ids/0", "invalid_type"),
        (
            json!({ "role_ids": [], "origin": "ldap" }),
            "/origin",
            "unknown_field",
        ),
    ] {
        let refused = users
            .send("PUT", &roles_uri(ada.id), Some(&tag), Some(&body))
            .await;
        assert_eq!(refused.refusal(), INVALID, "{body}");
        assert_eq!(refused.field(), (field, code), "{body}");
    }
    assert_eq!(users.events().len(), 0);

    // Another role is assigned to an external account by hand.
    let tag = users.tag(kc.id).await;
    let set = users
        .set_roles("admin", kc.id, &tag, &[role(ROLE_NX_DEVELOPER)])
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    assert_eq!(set.body["roles"][0]["origin"], "manual");
}

#[tokio::test]
async fn the_administration_is_not_taken_from_the_account_in_use_or_from_the_last_one() {
    let users = users().await;
    let root = users.root().await;
    let developer = [role(ROLE_NX_DEVELOPER)];
    let tag = users.tag(root.id).await;
    let own = users.set_roles("root", root.id, &tag, &developer).await;
    assert_eq!(own.refusal(), SELF, "{}", own.body);
    let last = users.set_roles("admin", root.id, &tag, &developer).await;
    assert_eq!(last.refusal(), LAST, "{}", last.body);
    assert_eq!(users.events().len(), 0);
    assert_eq!(users.forgotten(), Vec::<UserId>::new());

    // What keeps the role is no demotion, for either caller.
    let both = [role(ROLE_NX_ADMIN), role(ROLE_NX_DEVELOPER)];
    let widened = users.set_roles("root", root.id, &tag, &both).await;
    assert_eq!(widened.status, StatusCode::OK, "{}", widened.body);

    users.local("second", &[ROLE_NX_ADMIN]).await;
    let own = users
        .set_roles("root", root.id, widened.tag(), &developer)
        .await;
    assert_eq!(own.refusal(), SELF, "also when another one is left");
    let done = users
        .set_roles("admin", root.id, widened.tag(), &developer)
        .await;
    assert_eq!(done.status, StatusCode::OK);
}
