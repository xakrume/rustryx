//! Another administrator writes after a request read the account and before the request writes:
//! the store decides, and the handler answers what the store found.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use http::StatusCode;
use rustryx_core::error::StoreError;
use rustryx_core::identity::{NewUser, ROLE_NX_ADMIN, RoleOrigin, RoleRef, User};
use rustryx_core::ids::{RoleId, UserId};
use rustryx_core::ports::{
    Page, PageRequest, PasswordReset, UserCreation, UserFilter, UserProfile, UserRemoval, UserRepo,
    UserState, UserWrite,
};
use rustryx_testkit::{FixedClock, MemStore};
use serde_json::json;
use time::OffsetDateTime;

use super::{T0, Users, one, users_of};
use crate::wiring::catalog::CatalogDeps;

/// What the other administrator does.
#[derive(Clone, Copy)]
enum Rival {
    Rename(UserId),
    Disable(UserId),
    Delete(UserId),
}

/// A store in which the rival overtakes the next guarded write, once.
struct Raced {
    store: MemStore,
    rival: Arc<Mutex<Option<Rival>>>,
}

async fn state(store: &MemStore, id: UserId) -> UserState {
    let user = UserRepo::get(store, id).await.expect("read");
    let roles = UserRepo::roles_of(store, id).await.expect("roles");
    let manual = roles
        .into_iter()
        .filter(|(_, origin)| *origin == RoleOrigin::Manual)
        .map(|(role, _)| role.id);
    UserState::of(&user.expect("stored"), manual)
}

impl Raced {
    async fn overtake(&self) {
        let rival = self.rival.lock().expect("lock").take();
        let store = &self.store;
        match rival {
            None => {}
            Some(Rival::Rename(id)) => {
                let seen = state(store, id).await;
                let next = UserProfile {
                    display_name: Some("theirs".to_owned()),
                    ..seen.profile.clone()
                };
                let done = UserRepo::edit_seen(store, id, &seen, &next, T0).await;
                assert_eq!(done.expect("write"), UserWrite::Written);
            }
            Some(Rival::Disable(id)) => {
                let seen = state(store, id).await;
                let next = UserProfile {
                    enabled: false,
                    ..seen.profile.clone()
                };
                let done = UserRepo::edit_seen(store, id, &seen, &next, T0).await;
                assert_eq!(done.expect("write"), UserWrite::Written);
            }
            Some(Rival::Delete(id)) => {
                let done = UserRepo::delete_seen(store, id, None).await;
                assert!(matches!(done, Ok(UserRemoval::Removed { .. })), "{done:?}");
            }
        }
    }
}

#[async_trait]
impl UserRepo for Raced {
    async fn get(&self, id: UserId) -> Result<Option<User>, StoreError> {
        UserRepo::get(&self.store, id).await
    }

    async fn find_by_username(&self, username: &str) -> Result<Option<User>, StoreError> {
        UserRepo::find_by_username(&self.store, username).await
    }

    async fn find_external(
        &self,
        source: rustryx_core::identity::UserSource,
        issuer: Option<&str>,
        subject: Option<&str>,
    ) -> Result<Option<User>, StoreError> {
        UserRepo::find_external(&self.store, source, issuer, subject).await
    }

    async fn create(&self, new: &NewUser) -> Result<User, StoreError> {
        UserRepo::create(&self.store, new).await
    }

    async fn list(&self, page: &PageRequest) -> Result<Page<User>, StoreError> {
        UserRepo::list(&self.store, page).await
    }

    async fn set_password_hash(&self, id: UserId, hash: &str) -> Result<(), StoreError> {
        UserRepo::set_password_hash(&self.store, id, hash).await
    }

    async fn set_password_hash_if(
        &self,
        id: UserId,
        expected: &str,
        hash: &str,
    ) -> Result<bool, StoreError> {
        UserRepo::set_password_hash_if(&self.store, id, expected, hash).await
    }

    async fn change_password_if(
        &self,
        id: UserId,
        expected: &str,
        hash: &str,
        cut: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        UserRepo::change_password_if(&self.store, id, expected, hash, cut).await
    }

    async fn set_enabled(&self, id: UserId, enabled: bool) -> Result<(), StoreError> {
        UserRepo::set_enabled(&self.store, id, enabled).await
    }

    async fn set_tokens_valid_after(
        &self,
        id: UserId,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        UserRepo::set_tokens_valid_after(&self.store, id, at).await
    }

    async fn roles_of(&self, id: UserId) -> Result<Vec<(RoleRef, RoleOrigin)>, StoreError> {
        UserRepo::roles_of(&self.store, id).await
    }

    async fn replace_roles_for_origin(
        &self,
        id: UserId,
        origin: RoleOrigin,
        roles: &[RoleId],
    ) -> Result<(), StoreError> {
        UserRepo::replace_roles_for_origin(&self.store, id, origin, roles).await
    }

    async fn delete(&self, id: UserId) -> Result<(), StoreError> {
        UserRepo::delete(&self.store, id).await
    }

    async fn create_with_roles(
        &self,
        new: &NewUser,
        manual_roles: &[RoleId],
    ) -> Result<UserCreation, StoreError> {
        UserRepo::create_with_roles(&self.store, new, manual_roles).await
    }

    async fn edit_seen(
        &self,
        id: UserId,
        seen: &UserState,
        next: &UserProfile,
        cut: OffsetDateTime,
    ) -> Result<UserWrite, StoreError> {
        self.overtake().await;
        UserRepo::edit_seen(&self.store, id, seen, next, cut).await
    }

    async fn set_manual_roles_seen(
        &self,
        id: UserId,
        seen: &UserState,
        roles: &[RoleId],
    ) -> Result<UserWrite, StoreError> {
        self.overtake().await;
        UserRepo::set_manual_roles_seen(&self.store, id, seen, roles).await
    }

    async fn delete_seen(
        &self,
        id: UserId,
        seen: Option<&UserState>,
    ) -> Result<UserRemoval, StoreError> {
        self.overtake().await;
        UserRepo::delete_seen(&self.store, id, seen).await
    }

    async fn reset_password(
        &self,
        id: UserId,
        new_hash: &str,
        cut: OffsetDateTime,
    ) -> Result<PasswordReset, StoreError> {
        UserRepo::reset_password(&self.store, id, new_hash, cut).await
    }

    async fn list_filtered(
        &self,
        filter: &UserFilter,
        page: &PageRequest,
    ) -> Result<Page<User>, StoreError> {
        UserRepo::list_filtered(&self.store, filter, page).await
    }

    async fn roles_of_many(
        &self,
        ids: &[UserId],
    ) -> Result<HashMap<UserId, Vec<(RoleRef, RoleOrigin)>>, StoreError> {
        UserRepo::roles_of_many(&self.store, ids).await
    }
}

/// The node, and where a test puts the rival of its next write.
async fn raced() -> (Users, Arc<Mutex<Option<Rival>>>) {
    let clock = FixedClock::new(T0);
    let store = MemStore::with_builtin_roles().with_clock(Arc::new(clock.clone()));
    let rival = Arc::new(Mutex::new(None));
    let raced = Raced {
        store: store.clone(),
        rival: Arc::clone(&rival),
    };
    let users = users_of(store, clock, |ports| CatalogDeps {
        users: Arc::new(raced),
        ..ports
    })
    .await;
    (users, rival)
}

const STALE: (StatusCode, &str) = (StatusCode::PRECONDITION_FAILED, "precondition_failed");

#[tokio::test]
async fn must_not_overwrite_a_change_made_after_the_account_was_read() {
    let (users, rival) = raced().await;
    let ada = users.local("ada", &[]).await;
    let tag = users.get(ada.id).await.tag().to_owned();

    *rival.lock().expect("lock") = Some(Rival::Rename(ada.id));
    let mine = json!({ "email": "mine@example.org" });
    let late = users
        .send("PATCH", &one(ada.id), Some(&tag), Some(&mine))
        .await;
    assert_eq!(late.refusal(), STALE, "{}", late.body);
    let stored = users.get(ada.id).await.body;
    assert_eq!(stored["display_name"], "theirs");
    assert_eq!(stored["email"], "ada@example.test");

    *rival.lock().expect("lock") = Some(Rival::Disable(ada.id));
    let tag = users.get(ada.id).await.tag().to_owned();
    let roles = json!({ "role_ids": [super::role(ROLE_NX_ADMIN)] });
    let uri = format!("{}/roles", one(ada.id));
    let late = users.send("PUT", &uri, Some(&tag), Some(&roles)).await;
    assert_eq!(late.refusal(), STALE, "{}", late.body);
    let stored = users.get(ada.id).await.body;
    assert_eq!(
        (&stored["enabled"], &stored["roles"]),
        (&json!(false), &json!([]))
    );
    // A refused write is no change.
    assert_eq!(users.events().len(), 0);
    assert_eq!(users.forgotten(), Vec::<UserId>::new());
}

#[tokio::test]
async fn a_delete_that_named_a_version_does_not_delete_another_one() {
    let (users, rival) = raced().await;
    let ada = users.local("ada", &[]).await;
    let tag = users.get(ada.id).await.tag().to_owned();
    *rival.lock().expect("lock") = Some(Rival::Rename(ada.id));
    let late = users.send("DELETE", &one(ada.id), Some(&tag), None).await;
    assert_eq!(late.refusal(), STALE, "{}", late.body);
    assert!(users.stored(ada.id).await.is_some());
    assert_eq!(users.events().len(), 0);

    // Without a version the account goes, whatever it holds by then.
    *rival.lock().expect("lock") = Some(Rival::Disable(ada.id));
    let gone = users.send("DELETE", &one(ada.id), None, None).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.body);
}

/// Two administrators are left when the request is checked, one when it writes.
#[tokio::test]
async fn must_not_remove_the_administrator_that_became_the_last_one_meanwhile() {
    let last = (StatusCode::CONFLICT, "last_admin");
    for attempt in ["disable", "demote", "delete"] {
        let (users, rival) = raced().await;
        let root = users.local("root", &[ROLE_NX_ADMIN]).await;
        let second = users.local("second", &[ROLE_NX_ADMIN]).await;
        let tag = users.get(root.id).await.tag().to_owned();
        let other = match attempt {
            "delete" => Rival::Delete(second.id),
            _ => Rival::Disable(second.id),
        };
        *rival.lock().expect("lock") = Some(other);
        let roles = format!("{}/roles", one(root.id));
        let (method, uri, tag, body) = match attempt {
            "disable" => (
                "PATCH",
                one(root.id),
                Some(tag.as_str()),
                Some(json!({ "enabled": false })),
            ),
            "demote" => (
                "PUT",
                roles,
                Some(tag.as_str()),
                Some(json!({ "role_ids": [] })),
            ),
            _ => ("DELETE", one(root.id), None, None),
        };
        let refused = users.send(method, &uri, tag, body.as_ref()).await;
        assert_eq!(refused.refusal(), last, "{attempt}: {}", refused.body);
        let stored = users.get(root.id).await.body;
        assert_eq!(stored["enabled"], true, "{attempt}");
        assert_eq!(
            stored["roles"][0]["role"]["name"], ROLE_NX_ADMIN,
            "{attempt}"
        );
        assert_eq!(users.events().len(), 0, "{attempt}");
        assert_eq!(users.forgotten(), Vec::<UserId>::new(), "{attempt}");
    }
}

#[tokio::test]
async fn an_account_that_was_deleted_meanwhile_is_not_found() {
    let not_found = (StatusCode::NOT_FOUND, "user_not_found");
    let (users, rival) = raced().await;
    for (index, method) in ["PATCH", "PUT", "DELETE"].into_iter().enumerate() {
        let ada = users.local(&format!("ada{index}"), &[]).await;
        let tag = users.get(ada.id).await.tag().to_owned();
        *rival.lock().expect("lock") = Some(Rival::Delete(ada.id));
        let (uri, body) = match method {
            "PATCH" => (one(ada.id), Some(json!({ "enabled": false }))),
            "PUT" => {
                let roles = json!({ "role_ids": [super::role(ROLE_NX_ADMIN)] });
                (format!("{}/roles", one(ada.id)), Some(roles))
            }
            _ => (one(ada.id), None),
        };
        let late = users.send(method, &uri, Some(&tag), body.as_ref()).await;
        assert_eq!(late.refusal(), not_found, "{method}: {}", late.body);
    }
    assert_eq!(users.events().len(), 0);
}
