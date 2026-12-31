//! Create and the merge patch. The manual roles are in [`super::roles`].

use http::StatusCode;
use rustryx_core::audit::AuditKind;
use rustryx_core::identity::{
    ROLE_NX_ADMIN, ROLE_NX_ANONYMOUS, ROLE_NX_DEVELOPER, RoleOrigin, UserSource,
};
use rustryx_core::ids::{RoleId, UserId};
use rustryx_core::ports::UserRepo;
use rustryx_testkit::fixtures::user;
use serde_json::{Value, json};

use super::{Answer, LOCAL_FIELDS, PASSWORD, T0, URI, Users, one, role, users};
use crate::wiring::account_security::doubles::NotedAccounts;
use crate::wiring::catalog::route_tests::stamp;

pub(super) const INVALID: (StatusCode, &str) = (StatusCode::BAD_REQUEST, "invalid_input");
pub(super) const STALE: (StatusCode, &str) =
    (StatusCode::PRECONDITION_FAILED, "precondition_failed");
pub(super) const NO_TAG: (StatusCode, &str) =
    (StatusCode::PRECONDITION_REQUIRED, "precondition_required");
pub(super) const SELF: (StatusCode, &str) = (StatusCode::CONFLICT, "cannot_modify_self");
pub(super) const LAST: (StatusCode, &str) = (StatusCode::CONFLICT, "last_admin");
const EXTERNAL: (StatusCode, &str) = (StatusCode::CONFLICT, "external_identity");

pub(super) fn roles_uri(id: UserId) -> String {
    format!("{}/roles", one(id))
}

impl Users {
    pub(super) async fn patch(&self, who: &str, id: UserId, tag: &str, body: &Value) -> Answer {
        self.send_as(who, "PATCH", &one(id), Some(tag), Some(body))
            .await
    }

    pub(super) async fn set_roles(
        &self,
        who: &str,
        id: UserId,
        tag: &str,
        roles: &[RoleId],
    ) -> Answer {
        let body = json!({ "role_ids": roles });
        self.send_as(who, "PUT", &roles_uri(id), Some(tag), Some(&body))
            .await
    }

    /// The current entity tag of an account.
    pub(super) async fn tag(&self, id: UserId) -> String {
        self.get(id).await.tag().to_owned()
    }
}

/// The whole view of the account the next test creates.
fn created_view(id: UserId) -> Value {
    let held = |name: &str| {
        json!({
            "role": { "id": role(name).to_string(), "name": name },
            "origin": "manual",
            "groups": [],
        })
    };
    json!({
        "id": id.to_string(),
        "username": "Bob.Builder",
        "source": "local",
        "issuer": null,
        "subject": null,
        "email": "bob@example.org",
        "display_name": "Bob Builder",
        "enabled": true,
        "created_at": stamp(T0),
        "last_login_at": null,
        "roles": [held(ROLE_NX_ADMIN), held(ROLE_NX_DEVELOPER)],
        "groups_seen": null,
        "token_count": 0,
        "tokens_valid_after": null,
        "editable_fields": LOCAL_FIELDS,
        "read_only_reason": null,
    })
}

#[tokio::test]
async fn a_local_account_is_created_with_its_roles_and_one_record() {
    let users = users().await;
    let body = json!({
        "username": "Bob.Builder",
        "display_name": "Bob Builder",
        "email": "bob@example.org",
        "password": PASSWORD,
        "role_ids": [role(ROLE_NX_DEVELOPER), role(ROLE_NX_ADMIN), role(ROLE_NX_DEVELOPER)],
    });
    let made = users.send("POST", URI, None, Some(&body)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    let id: UserId = serde_json::from_value(made.body["id"].clone()).expect("an id");
    assert_eq!(made.location.as_deref(), Some(one(id).as_str()));
    let expected = created_view(id);
    assert_eq!(made.body, expected);
    let read = users.get(id).await;
    assert_eq!((read.tag(), &read.body), (made.tag(), &expected));
    // The hash of the service is stored, and the account can be used at once.
    let stored = users.stored(id).await.expect("stored");
    let hash = stored.password_hash.expect("a hash");
    assert_eq!(hash.expose(), NotedAccounts::HASH);

    let record = users.record_after(0);
    assert_eq!(record.kind, AuditKind::RbacChange);
    assert_eq!(record.action, "user.create");
    assert_eq!(record.outcome, "success");
    assert_eq!(record.target.as_deref(), Some("Bob.Builder"));
    assert_eq!(record.actor_name, "fixture-user");
    let detail = json!({
        "id": id.to_string(),
        "source": "local",
        "enabled": true,
        "roles": [ROLE_NX_ADMIN, ROLE_NX_DEVELOPER],
    });
    assert_eq!(record.detail, detail);
}

#[tokio::test]
async fn a_minimal_account_has_neither_name_nor_address_nor_roles() {
    let users = users().await;
    let body = json!({ "username": "bob", "password": PASSWORD, "display_name": "" });
    let made = users.send("POST", URI, None, Some(&body)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    assert_eq!(made.body["display_name"], json!(null));
    assert_eq!(made.body["email"], json!(null));
    assert_eq!(made.body["roles"], json!([]));
}

/// A field of a new account with a value that breaks a rule, and the code of the rule.
type Broken = (&'static str, Value, &'static str);

fn broken_names() -> Vec<Broken> {
    vec![
        ("username", json!(""), "required"),
        ("username", json!(7), "invalid_type"),
        ("username", json!(null), "invalid_type"),
        ("username", json!(".bob"), "invalid_characters"),
        ("username", json!("bob builder"), "invalid_characters"),
        ("username", json!("b".repeat(129)), "too_long"),
        ("display_name", json!("b".repeat(257)), "too_long"),
        ("display_name", json!("a\u{0}"), "invalid_characters"),
        ("display_name", json!(null), "invalid_type"),
        ("email", json!("bob"), "invalid_format"),
        ("email", json!(""), "invalid_format"),
        ("email", json!("bob@"), "invalid_format"),
        (
            "email",
            json!(format!("{}@example.org", "b".repeat(320))),
            "too_long",
        ),
        ("email", json!(null), "invalid_type"),
    ]
}

fn broken_secrets_and_roles() -> Vec<Broken> {
    let many: Vec<_> = (0..65).map(|_| RoleId::generate()).collect();
    vec![
        ("password", json!(123_456_789_012_u64), "invalid_type"),
        ("password", json!("eleven char"), "too_short"),
        ("password", json!("            "), "blank"),
        (
            "password",
            json!("ryx_looks_like_a_token"),
            "reserved_prefix",
        ),
        ("password", json!("x".repeat(1025)), "too_long"),
        ("role_ids", json!("nx-admin"), "invalid_type"),
        ("role_ids", json!(many), "too_many"),
        ("role_ids", json!([RoleId::generate()]), "unknown"),
        (
            "role_ids",
            json!([role(ROLE_NX_ANONYMOUS)]),
            "not_assignable",
        ),
        ("enabled", json!(false), "unknown_field"),
        ("source", json!("ldap"), "unknown_field"),
    ]
}

#[tokio::test]
async fn a_body_that_breaks_a_rule_creates_nothing_and_names_the_field() {
    let users = users().await;
    let good = json!({ "username": "bob", "password": PASSWORD });
    for (field, value, code) in broken_names().into_iter().chain(broken_secrets_and_roles()) {
        let mut body = good.clone();
        body[field] = value;
        let refused = users.send("POST", URI, None, Some(&body)).await;
        let pointer = format!("/{field}");
        assert_eq!(
            refused.fault(),
            (pointer.as_str(), code),
            "{}",
            refused.body
        );
    }
    for (body, field, code) in [
        (json!({ "password": PASSWORD }), "/username", "required"),
        (json!({ "username": "bob" }), "/password", "required"),
        (
            json!({ "username": "bob", "password": PASSWORD, "role_ids": ["x"] }),
            "/role_ids/0",
            "invalid_type",
        ),
    ] {
        let refused = users.send("POST", URI, None, Some(&body)).await;
        assert_eq!(refused.fault(), (field, code), "{}", refused.body);
    }
    // Every problem of one body is reported at once.
    let both = json!({ "username": "", "password": "short" });
    let refused = users.send("POST", URI, None, Some(&both)).await;
    let faults = refused.body["error"]["details"]["fields"].as_array();
    assert_eq!(faults.map(Vec::len), Some(2), "{}", refused.body);
    for body in [json!([]), json!("bob"), json!(null)] {
        let refused = users.send("POST", URI, None, Some(&body)).await;
        assert_eq!(refused.refusal(), INVALID, "{body}");
    }

    let found = UserRepo::find_by_username(&users.store, "bob").await;
    assert!(found.expect("store").is_none());
    assert_eq!(users.events().len(), 0, "a refusal is not a change");
}

#[tokio::test]
async fn a_body_that_is_no_json_is_refused_before_it_is_read() {
    let users = users().await;
    let text = Some("{\"username\": \"bob\", ".to_owned());
    let broken = users
        .raw("admin", "POST", URI, None, "application/json", text)
        .await;
    let invalid_json = (StatusCode::BAD_REQUEST, "invalid_json");
    assert_eq!(broken.refusal(), invalid_json);
    let body = json!({ "username": "bob", "password": PASSWORD }).to_string();
    let typed = users
        .raw("admin", "POST", URI, None, "text/plain", Some(body))
        .await;
    let unsupported = (StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type");
    assert_eq!(typed.refusal(), unsupported);
}

#[tokio::test]
async fn a_taken_name_is_refused_by_the_source_of_its_holder_whatever_the_case() {
    let users = users().await;
    users.local("Ada", &[]).await;
    users.account(&user("Kc", UserSource::Oidc), &[]).await;
    users.account(&user("Dir", UserSource::Ldap), &[]).await;
    for (name, code) in [
        ("Ada", "already_exists"),
        ("ada", "already_exists"),
        ("ADA", "already_exists"),
        ("kc", "username_conflict"),
        ("DIR", "username_conflict"),
    ] {
        let body = json!({ "username": name, "password": PASSWORD });
        let refused = users.send("POST", URI, None, Some(&body)).await;
        let expected = (StatusCode::CONFLICT, code);
        assert_eq!(refused.refusal(), expected, "{name}: {}", refused.body);
    }
    assert_eq!(users.events().len(), 0);
}

#[tokio::test]
async fn a_patch_needs_the_entity_tag_that_was_read() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    let body = json!({ "display_name": "Countess" });
    let none = users.send("PATCH", &one(ada.id), None, Some(&body)).await;
    assert_eq!(none.refusal(), NO_TAG, "{}", none.body);
    for tag in ["\"0000\"", "*", "W/\"0000\"", "nonsense"] {
        let stale = users.patch("admin", ada.id, tag, &body).await;
        assert_eq!(stale.refusal(), STALE, "{tag}: {}", stale.body);
    }
    // The version is asked for before the body is read, and the account before both.
    let odd = json!({ "nonsense": true });
    let none = users.send("PATCH", &one(ada.id), None, Some(&odd)).await;
    assert_eq!(none.refusal(), NO_TAG);
    let missing = users
        .patch("admin", UserId::generate(), "\"0000\"", &body)
        .await;
    let not_found = (StatusCode::NOT_FOUND, "user_not_found");
    assert_eq!(missing.refusal(), not_found);
    assert_eq!(users.events().len(), 0);

    let tag = users.tag(ada.id).await;
    let changed = users.patch("admin", ada.id, &tag, &body).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["display_name"], "Countess");
    assert_ne!(changed.tag(), tag);
    assert_eq!(changed.tag(), users.tag(ada.id).await);
    // The tag that was used is worth nothing now.
    let late = users
        .patch("admin", ada.id, &tag, &json!({ "enabled": false }))
        .await;
    assert_eq!(late.refusal(), STALE);
    assert!(users.stored(ada.id).await.expect("stored").enabled);
}

/// The display name and the address an answer shows.
fn profile(answer: &Answer) -> (Value, Value) {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let body = &answer.body;
    (body["display_name"].clone(), body["email"].clone())
}

#[tokio::test]
async fn a_patch_changes_the_fields_it_names_and_no_other() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    let address = "countess@example.org";
    for (patch, name, email) in [
        (json!({ "email": address }), "ada", address),
        (json!({ "display_name": "Countess" }), "Countess", address),
        (
            json!({ "display_name": "Ada", "email": "a@b.c" }),
            "Ada",
            "a@b.c",
        ),
    ] {
        let tag = users.tag(ada.id).await;
        let changed = users.patch("admin", ada.id, &tag, &patch).await;
        assert_eq!(profile(&changed), (json!(name), json!(email)), "{patch}");
        assert_eq!(changed.body["enabled"], true);
    }
    assert_eq!(users.events().len(), 3);
    let record = users.events().pop().expect("a record");
    assert_eq!(record.action, "user.update");
    assert_eq!(record.target.as_deref(), Some("ada"));
    let detail = json!({
        "id": ada.id.to_string(),
        "changed": ["display_name", "email"],
        "enabled": true,
        "previous_enabled": true,
    });
    assert_eq!(record.detail, detail);
}

#[tokio::test]
async fn a_patch_clears_a_text_with_null_and_a_display_name_with_an_empty_one() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    let address = json!("ada@example.test");
    for (patch, name, email) in [
        (
            json!({ "display_name": null }),
            json!(null),
            address.clone(),
        ),
        (json!({ "email": null }), json!(null), json!(null)),
        (json!({ "display_name": "Ada" }), json!("Ada"), json!(null)),
        (json!({ "display_name": "" }), json!(null), json!(null)),
    ] {
        let tag = users.tag(ada.id).await;
        let changed = users.patch("admin", ada.id, &tag, &patch).await;
        assert_eq!(profile(&changed), (name, email), "{patch}");
    }
    assert_eq!(users.events().len(), 4);
    let stored = users.stored(ada.id).await.expect("stored");
    assert_eq!((stored.display_name, stored.email), (None, None));
}

#[tokio::test]
async fn a_patch_takes_the_media_type_of_a_merge_patch() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    let tag = users.tag(ada.id).await;
    let body = Some(json!({ "display_name": "Countess" }).to_string());
    let merge = "application/merge-patch+json";
    let changed = users
        .raw(
            "admin",
            "PATCH",
            &one(ada.id),
            Some(&tag),
            merge,
            body.clone(),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let typed = users
        .raw(
            "admin",
            "PATCH",
            &one(ada.id),
            Some(changed.tag()),
            "text/plain",
            body,
        )
        .await;
    assert_eq!(typed.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn a_patch_that_breaks_a_rule_changes_nothing() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    let tag = users.tag(ada.id).await;
    let before = users.shape(ada.id).await;
    for (patch, field, code) in [
        (json!({ "email": "" }), "/email", "invalid_format"),
        (json!({ "email": "ada" }), "/email", "invalid_format"),
        (json!({ "email": 7 }), "/email", "invalid_type"),
        (
            json!({ "display_name": "a".repeat(257) }),
            "/display_name",
            "too_long",
        ),
        (
            json!({ "display_name": ["Ada"] }),
            "/display_name",
            "invalid_type",
        ),
        (json!({ "enabled": null }), "/enabled", "invalid_type"),
        (json!({ "enabled": "false" }), "/enabled", "invalid_type"),
        (json!({ "username": "eve" }), "/username", "unknown_field"),
        (
            json!({ "password": PASSWORD }),
            "/password",
            "unknown_field",
        ),
        (json!({ "role_ids": [] }), "/role_ids", "unknown_field"),
        (
            json!({ "enabled": false, "roles": [] }),
            "/roles",
            "unknown_field",
        ),
    ] {
        let refused = users.patch("admin", ada.id, &tag, &patch).await;
        assert_eq!(refused.refusal(), INVALID, "{patch}: {}", refused.body);
        assert_eq!(refused.field(), (field, code), "{patch}");
    }
    let no_object = users.patch("admin", ada.id, &tag, &json!([])).await;
    assert_eq!(no_object.refusal(), INVALID);
    assert_eq!(users.shape(ada.id).await, before);
    assert_eq!(users.events().len(), 0);
    assert_eq!(users.forgotten(), Vec::<UserId>::new());
}

/// Nothing is written: no record, the sessions go on, and the tag stays what it was.
#[tokio::test]
async fn a_patch_that_changes_nothing_writes_nothing() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    let tag = users.tag(ada.id).await;
    for patch in [
        json!({}),
        json!({ "enabled": true }),
        json!({ "display_name": "ada", "email": "ada@example.test" }),
    ] {
        let same = users.patch("admin", ada.id, &tag, &patch).await;
        assert_eq!(same.status, StatusCode::OK, "{patch}: {}", same.body);
        assert_eq!(same.tag(), tag, "{patch}");
    }
    assert_eq!(users.events().len(), 0);
    assert_eq!(users.forgotten(), Vec::<UserId>::new());
    let stored = users.stored(ada.id).await.expect("stored");
    assert!(stored.tokens_valid_after.is_none());
}

#[tokio::test]
async fn disabling_ends_the_sessions_in_the_same_write() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    users.clock.advance(std::time::Duration::from_millis(250));
    let tag = users.tag(ada.id).await;
    let off = users
        .patch("admin", ada.id, &tag, &json!({ "enabled": false }))
        .await;
    assert_eq!(off.status, StatusCode::OK, "{}", off.body);
    assert_eq!(off.body["enabled"], false);
    let cut = T0 + time::Duration::milliseconds(250);
    assert_eq!(off.body["tokens_valid_after"], stamp(cut));
    assert_eq!(users.forgotten(), [ada.id]);
    let record = users.record_after(0);
    assert_eq!(record.action, "user.update");
    let detail = json!({
        "id": ada.id.to_string(),
        "changed": ["enabled"],
        "enabled": false,
        "previous_enabled": true,
    });
    assert_eq!(record.detail, detail);

    // Enabling moves no cut, and the principals are forgotten once more: the rights changed.
    users.clock.advance(std::time::Duration::from_secs(5));
    let on = users
        .patch("admin", ada.id, off.tag(), &json!({ "enabled": true }))
        .await;
    assert_eq!(on.status, StatusCode::OK, "{}", on.body);
    assert_eq!(on.body["tokens_valid_after"], stamp(cut));
    assert_eq!(users.forgotten(), [ada.id, ada.id]);
}

#[tokio::test]
async fn the_profile_of_an_external_account_belongs_to_its_identity_provider() {
    let users = users().await;
    for source in [UserSource::Oidc, UserSource::Ldap] {
        let name = format!("ext-{source:?}").to_lowercase();
        let kc = users.account(&user(&name, source), &[]).await;
        let tag = users.tag(kc.id).await;
        let before = users.shape(kc.id).await;
        for patch in [
            json!({ "display_name": "Eve" }),
            json!({ "email": "eve@example.org" }),
            json!({ "email": null }),
            // The value it has already, and mixed with what may be changed.
            json!({ "display_name": name }),
            json!({ "enabled": false, "display_name": "Eve" }),
        ] {
            let refused = users.patch("admin", kc.id, &tag, &patch).await;
            assert_eq!(refused.refusal(), EXTERNAL, "{patch}: {}", refused.body);
        }
        assert_eq!(users.shape(kc.id).await, before);

        let off = users
            .patch("admin", kc.id, &tag, &json!({ "enabled": false }))
            .await;
        assert_eq!(off.status, StatusCode::OK, "{}", off.body);
        assert_eq!(off.body["enabled"], false);
        assert_eq!(off.body["tokens_valid_after"], stamp(T0));
    }
    assert_eq!(users.events().len(), 2);
}

#[tokio::test]
async fn an_administrator_does_not_disable_the_account_in_use() {
    let users = users().await;
    let root = users.root().await;
    // The only administrator: the rule about the own account is the one that answers.
    let tag = users.tag(root.id).await;
    let off = json!({ "enabled": false });
    let refused = users.patch("root", root.id, &tag, &off).await;
    assert_eq!(refused.refusal(), SELF, "{}", refused.body);
    users.local("second", &[ROLE_NX_ADMIN]).await;
    let refused = users.patch("root", root.id, &tag, &off).await;
    assert_eq!(refused.refusal(), SELF, "also when another one is left");
    assert_eq!(users.events().len(), 0);

    // The own profile is not the own access.
    let renamed = users
        .patch("root", root.id, &tag, &json!({ "display_name": "Root" }))
        .await;
    assert_eq!(renamed.status, StatusCode::OK);
}

#[tokio::test]
async fn the_last_administrator_is_not_disabled() {
    let users = users().await;
    let root = users.root().await;
    // Accounts that hold the role and do not count.
    let off = users.local("off", &[ROLE_NX_ADMIN]).await;
    UserRepo::set_enabled(&users.store, off.id, false)
        .await
        .expect("disabled");
    let mapped = users.local("mapped", &[]).await;
    let by_group = [role(ROLE_NX_ADMIN)];
    UserRepo::replace_roles_for_origin(&users.store, mapped.id, RoleOrigin::Ldap, &by_group)
        .await
        .expect("roles");

    let tag = users.tag(root.id).await;
    let disable = json!({ "enabled": false });
    let refused = users.patch("admin", root.id, &tag, &disable).await;
    assert_eq!(refused.refusal(), LAST, "{}", refused.body);
    assert!(users.stored(root.id).await.expect("stored").enabled);
    assert_eq!(users.events().len(), 0);
    assert_eq!(users.forgotten(), Vec::<UserId>::new());

    // An account that is no administrator in the sense of the rule is never held back by it.
    let tag_of_mapped = users.tag(mapped.id).await;
    let done = users
        .patch("admin", mapped.id, &tag_of_mapped, &disable)
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);

    users.local("second", &[ROLE_NX_ADMIN]).await;
    let done = users.patch("admin", root.id, &tag, &disable).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
}
