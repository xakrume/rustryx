//! The delete, the password reset and the end of the sessions.

use std::time::Duration;

use http::StatusCode;
use rustryx_core::audit::AuditKind;
use rustryx_core::identity::{ROLE_NX_ADMIN, UserSource};
use rustryx_core::ids::{ProjectMemberId, UserId};
use rustryx_core::ports::{ProjectMemberRepo, ProjectRepo, TokenRepo, UserRepo};
use rustryx_core::project::{ProjectMember, ProjectRole, ProjectSubject};
use rustryx_testkit::fixtures::{project, user};
use serde_json::json;

use super::{Answer, PASSWORD, T0, Users, one, token, users};
use crate::wiring::account_security::doubles::NotedAccounts;
use crate::wiring::catalog::route_tests::stamp;

const NOT_FOUND: (StatusCode, &str) = (StatusCode::NOT_FOUND, "user_not_found");
const EXTERNAL: (StatusCode, &str) = (StatusCode::CONFLICT, "external_identity");

impl Users {
    async fn delete(&self, who: &str, id: UserId, tag: Option<&str>) -> Answer {
        self.send_as(who, "DELETE", &one(id), tag, None).await
    }

    async fn reset(&self, id: UserId, body: &serde_json::Value) -> Answer {
        let uri = format!("{}/actions/reset-password", one(id));
        self.send("POST", &uri, None, Some(body)).await
    }

    async fn sign_out(&self, id: UserId) -> Answer {
        let uri = format!("{}/actions/sign-out", one(id));
        self.send("POST", &uri, None, None).await
    }
}

#[tokio::test]
async fn an_account_is_deleted_once_with_its_tokens_and_one_record() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    TokenRepo::create(&users.store, &token(ada.id, false))
        .await
        .expect("token");

    let gone = users.delete("admin", ada.id, None).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.body);
    assert_eq!(gone.text, "");
    assert!(users.stored(ada.id).await.is_none());
    let left = TokenRepo::list_for_user(&users.store, ada.id).await;
    assert_eq!(left.expect("tokens").len(), 0);
    assert_eq!(users.forgotten(), [ada.id]);
    let record = users.record_after(0);
    assert_eq!(record.kind, AuditKind::RbacChange);
    assert_eq!(record.action, "user.delete");
    assert_eq!(record.target.as_deref(), Some("ada"));
    let detail = json!({
        "id": ada.id.to_string(),
        "source": "local",
        "projects_without_admin": [],
    });
    assert_eq!(record.detail, detail);

    let again = users.delete("admin", ada.id, None).await;
    assert_eq!(again.refusal(), NOT_FOUND, "{}", again.body);
    assert_eq!(users.events().len(), 1);
}

#[tokio::test]
async fn a_delete_that_names_a_version_deletes_that_version_only() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    let tag = users.get(ada.id).await.tag().to_owned();
    let stale = users.delete("admin", ada.id, Some("\"0000\"")).await;
    let expected = (StatusCode::PRECONDITION_FAILED, "precondition_failed");
    assert_eq!(stale.refusal(), expected, "{}", stale.body);
    assert!(users.stored(ada.id).await.is_some());
    assert_eq!(users.events().len(), 0);
    let gone = users.delete("admin", ada.id, Some(&tag)).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.body);
}

#[tokio::test]
async fn neither_the_account_in_use_nor_the_last_administrator_is_deleted() {
    let users = users().await;
    let root = users.root().await;
    let own = users.delete("root", root.id, None).await;
    let own_account = (StatusCode::CONFLICT, "cannot_modify_self");
    assert_eq!(own.refusal(), own_account, "{}", own.body);
    let last = users.delete("admin", root.id, None).await;
    assert_eq!(last.refusal(), (StatusCode::CONFLICT, "last_admin"));
    assert!(users.stored(root.id).await.is_some());
    assert_eq!(users.events().len(), 0);
    assert_eq!(users.forgotten(), Vec::<UserId>::new());

    let second = users.local("second", &[ROLE_NX_ADMIN]).await;
    let own = users.delete("root", root.id, None).await;
    assert_eq!(own.refusal(), own_account, "also when another one is left");
    let other = users.delete("root", second.id, None).await;
    assert_eq!(other.status, StatusCode::NO_CONTENT, "{}", other.body);
}

/// The guard of the last project administrator does not keep an account alive: the record names
/// the project that is left without one.
#[tokio::test]
async fn the_last_project_admin_is_deleted_and_the_record_names_the_project() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    let bob = users.local("bob", &[]).await;
    let alone = project("payments");
    ProjectRepo::create(&users.store, &alone, Some(ada.id))
        .await
        .expect("project");
    let shared = project("shared");
    ProjectRepo::create(&users.store, &shared, Some(ada.id))
        .await
        .expect("project");
    let second = ProjectMember::new(
        ProjectMemberId::generate(),
        shared.id,
        ProjectSubject::User { user_id: bob.id },
        ProjectRole::ProjectAdmin,
        T0,
    );
    ProjectMemberRepo::add(&users.store, &second)
        .await
        .expect("member");

    let gone = users.delete("admin", ada.id, None).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.body);
    let record = users.record_after(0);
    assert_eq!(record.detail["projects_without_admin"], json!(["payments"]));
}

#[tokio::test]
async fn a_reset_stores_a_new_hash_and_ends_the_sessions() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    TokenRepo::create(&users.store, &token(ada.id, false))
        .await
        .expect("token");
    users.clock.advance(Duration::from_millis(250));

    let reset = users.reset(ada.id, &json!({ "password": PASSWORD })).await;
    assert_eq!(reset.status, StatusCode::NO_CONTENT, "{}", reset.body);
    assert_eq!(reset.text, "");
    let stored = users.stored(ada.id).await.expect("stored");
    let hash = stored.password_hash.expect("a hash");
    assert_eq!(hash.expose(), NotedAccounts::HASH);
    let cut = T0 + time::Duration::milliseconds(250);
    assert_eq!(stored.tokens_valid_after, Some(cut));
    assert_eq!(users.forgotten(), [ada.id]);
    // The API tokens are not part of a reset.
    assert_eq!(users.get(ada.id).await.body["token_count"], 1);
    let record = users.record_after(0);
    assert_eq!(record.kind, AuditKind::RbacChange);
    assert_eq!(record.action, "user.password_reset");
    assert_eq!(record.target.as_deref(), Some("ada"));
    assert_eq!(record.detail, json!({ "id": ada.id.to_string() }));
}

#[tokio::test]
async fn a_reset_is_refused_for_a_password_that_breaks_a_rule() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    let before = users.shape(ada.id).await;
    let extra = json!({ "password": PASSWORD, "current_password": "x" });
    for (body, field, code) in [
        (json!({}), "/password", "required"),
        (json!({ "password": null }), "/password", "invalid_type"),
        (
            json!({ "password": "eleven char" }),
            "/password",
            "too_short",
        ),
        (json!({ "password": "            " }), "/password", "blank"),
        (
            json!({ "password": "ryx_looks_like_a_token" }),
            "/password",
            "reserved_prefix",
        ),
        (
            json!({ "password": "x".repeat(1025) }),
            "/password",
            "too_long",
        ),
        (extra, "/current_password", "unknown_field"),
    ] {
        let refused = users.reset(ada.id, &body).await;
        assert_eq!(refused.fault(), (field, code), "{}", refused.body);
    }
    assert_eq!(users.shape(ada.id).await, before);
    assert_eq!(users.events().len(), 0);
    assert_eq!(users.forgotten(), Vec::<UserId>::new());
}

#[tokio::test]
async fn a_reset_is_refused_for_an_account_of_an_identity_provider() {
    let users = users().await;
    let password = json!({ "password": PASSWORD });
    for source in [UserSource::Oidc, UserSource::Ldap] {
        let name = format!("ext-{source:?}").to_lowercase();
        let external = users.account(&user(&name, source), &[]).await;
        let before = users.shape(external.id).await;
        let refused = users.reset(external.id, &password).await;
        assert_eq!(refused.refusal(), EXTERNAL, "{}", refused.body);
        // The rules of a password come first: what is refused says nothing about the account.
        let short = users
            .reset(external.id, &json!({ "password": "short" }))
            .await;
        assert_eq!(short.fault(), ("/password", "too_short"));
        assert_eq!(users.shape(external.id).await, before);
    }
    let missing = users.reset(UserId::generate(), &password).await;
    assert_eq!(missing.refusal(), NOT_FOUND);
    assert_eq!(users.events().len(), 0);
    assert_eq!(users.forgotten(), Vec::<UserId>::new());
}

#[tokio::test]
async fn signing_a_user_out_moves_the_cut_and_leaves_the_rest() {
    let users = users().await;
    let ada = users.local("ada", &[]).await;
    let kc = users.account(&user("kc", UserSource::Oidc), &[]).await;
    let tag = users.get(ada.id).await.tag().to_owned();
    users.clock.advance(Duration::from_millis(250));
    let cut = T0 + time::Duration::milliseconds(250);

    for (index, account) in [&ada, &kc].into_iter().enumerate() {
        let done = users.sign_out(account.id).await;
        assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.body);
        let view = users.get(account.id).await.body;
        assert_eq!(view["tokens_valid_after"], stamp(cut));
        assert_eq!(view["enabled"], true);
        let record = users.record_after(index);
        assert_eq!(record.kind, AuditKind::TokenChange);
        assert_eq!(record.action, "session.revoke_all");
        assert_eq!(record.target.as_deref(), Some(account.username.as_str()));
        assert_eq!(record.detail, json!({ "id": account.id.to_string() }));
    }
    assert_eq!(users.forgotten(), [ada.id, kc.id]);
    // The sessions are no part of the writable state.
    assert_eq!(users.get(ada.id).await.tag(), tag);
    let stored = UserRepo::get(&users.store, ada.id).await.expect("store");
    assert!(stored.expect("stored").password_hash.is_none());

    let missing = users.sign_out(UserId::generate()).await;
    assert_eq!(missing.refusal(), NOT_FOUND, "{}", missing.body);
    assert_eq!(users.events().len(), 2);
}
