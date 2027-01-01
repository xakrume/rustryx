//! Another administrator writes after a request read the role and before the request writes:
//! the store decides, and the handler answers what the store found.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use http::StatusCode;
use rustryx_core::error::StoreError;
use rustryx_core::identity::{Privilege, Role};
use rustryx_core::ids::{PrivilegeId, RoleId};
use rustryx_core::ports::{
    Page, PageRequest, PrivilegeRemoval, PrivilegeRepo, RoleCreation, RoleFilter, RoleRemoval,
    RoleRepo, RoleState, RoleUsage, RoleWrite,
};
use rustryx_testkit::{FixedClock, MemStore};
use serde_json::json;
use time::macros::datetime;

use super::super::users::{Users, users_of};
use super::{IN_USE, NO_ROLE, STALE, role_uri};
use crate::wiring::catalog::CatalogDeps;

/// What the other administrator does.
#[derive(Clone, Copy)]
enum Rival {
    Describe(RoleId),
    Delete(RoleId),
    Nest(RoleId),
    DropPrivilege(PrivilegeId),
}

/// A store of roles in which the rival overtakes the next guarded write, once.
struct Raced {
    store: MemStore,
    rival: Arc<Mutex<Option<Rival>>>,
}

impl Raced {
    async fn overtake(&self) {
        let rival = self.rival.lock().expect("lock").take();
        let store = &self.store;
        match rival {
            None => {}
            Some(Rival::Describe(id)) => {
                let stored = RoleRepo::get(store, id).await.expect("read");
                let stored = stored.expect("stored");
                let next = Role {
                    description: "theirs".to_owned(),
                    ..stored.clone()
                };
                let seen = RoleState::of(&stored);
                let done = RoleRepo::replace_seen(store, &next, &seen).await;
                assert_eq!(done.expect("write"), RoleWrite::Written);
            }
            Some(Rival::Delete(id)) => {
                let done = RoleRepo::delete_seen(store, id, None, true).await;
                assert!(matches!(done, Ok(RoleRemoval::Removed { .. })), "{done:?}");
            }
            Some(Rival::Nest(id)) => {
                let parent = Role {
                    id: RoleId::generate(),
                    name: "late-parent".to_owned(),
                    description: String::new(),
                    builtin: false,
                    privilege_ids: Vec::new(),
                    nested_role_ids: vec![id],
                };
                let done = RoleRepo::create_checked(store, &parent).await;
                assert_eq!(done.expect("write"), RoleCreation::Created);
            }
            Some(Rival::DropPrivilege(id)) => {
                let done = PrivilegeRepo::delete_seen(store, id, None, true).await;
                assert!(
                    matches!(done, Ok(PrivilegeRemoval::Removed { .. })),
                    "{done:?}"
                );
            }
        }
    }
}

#[async_trait]
impl RoleRepo for Raced {
    async fn get(&self, id: RoleId) -> Result<Option<Role>, StoreError> {
        RoleRepo::get(&self.store, id).await
    }

    async fn get_by_name(&self, name: &str) -> Result<Option<Role>, StoreError> {
        RoleRepo::get_by_name(&self.store, name).await
    }

    async fn list(&self) -> Result<Vec<Role>, StoreError> {
        RoleRepo::list(&self.store).await
    }

    async fn create(&self, role: &Role) -> Result<(), StoreError> {
        RoleRepo::create(&self.store, role).await
    }

    async fn update(&self, role: &Role) -> Result<(), StoreError> {
        RoleRepo::update(&self.store, role).await
    }

    async fn delete(&self, id: RoleId) -> Result<(), StoreError> {
        RoleRepo::delete(&self.store, id).await
    }

    async fn effective_privileges(&self, roles: &[RoleId]) -> Result<Vec<Privilege>, StoreError> {
        RoleRepo::effective_privileges(&self.store, roles).await
    }

    async fn list_filtered(
        &self,
        filter: &RoleFilter,
        page: &PageRequest,
    ) -> Result<Page<Role>, StoreError> {
        RoleRepo::list_filtered(&self.store, filter, page).await
    }

    async fn usage_of_many(
        &self,
        ids: &[RoleId],
    ) -> Result<HashMap<RoleId, RoleUsage>, StoreError> {
        RoleRepo::usage_of_many(&self.store, ids).await
    }

    async fn create_checked(&self, role: &Role) -> Result<RoleCreation, StoreError> {
        self.overtake().await;
        RoleRepo::create_checked(&self.store, role).await
    }

    async fn replace_seen(&self, role: &Role, seen: &RoleState) -> Result<RoleWrite, StoreError> {
        self.overtake().await;
        RoleRepo::replace_seen(&self.store, role, seen).await
    }

    async fn delete_seen(
        &self,
        id: RoleId,
        seen: Option<&RoleState>,
        force: bool,
    ) -> Result<RoleRemoval, StoreError> {
        self.overtake().await;
        RoleRepo::delete_seen(&self.store, id, seen, force).await
    }
}

async fn raced() -> (Users, Arc<Mutex<Option<Rival>>>) {
    let clock = FixedClock::new(datetime!(2026-01-01 10:00:00 UTC));
    let store = MemStore::with_builtin_roles().with_clock(Arc::new(clock.clone()));
    let rival = Arc::new(Mutex::new(None));
    let raced = Raced {
        store: store.clone(),
        rival: Arc::clone(&rival),
    };
    let node = users_of(store, clock, |ports| CatalogDeps {
        roles: Arc::new(raced),
        ..ports
    })
    .await;
    (node, rival)
}

#[tokio::test]
async fn must_not_overwrite_a_change_made_after_the_role_was_read() {
    let (node, rival) = raced().await;
    let role = node.role("team", &[], &[]).await;
    let uri = role_uri(role.id);
    let tag = node.tag_at(&uri).await;
    *rival.lock().expect("lock") = Some(Rival::Describe(role.id));
    let mine = json!({ "name": "mine", "description": "mine" });
    let late = node.send("PUT", &uri, Some(&tag), Some(&mine)).await;
    assert_eq!(late.refusal(), STALE, "{}", late.text);
    let stored = node.stored_role(role.id).await.expect("stored");
    assert_eq!(
        (stored.name.as_str(), stored.description.as_str()),
        ("team", "theirs")
    );
    assert_eq!((node.events().len(), node.rights_forgotten()), (0, 0));
}

#[tokio::test]
async fn a_delete_that_named_a_version_does_not_delete_another_one() {
    let (node, rival) = raced().await;
    let role = node.role("team", &[], &[]).await;
    let uri = role_uri(role.id);
    let tag = node.tag_at(&uri).await;
    *rival.lock().expect("lock") = Some(Rival::Describe(role.id));
    let late = node.send("DELETE", &uri, Some(&tag), None).await;
    assert_eq!(late.refusal(), STALE, "{}", late.text);
    assert!(node.stored_role(role.id).await.is_some());
    assert_eq!(node.events().len(), 0);

    // Without a version the role goes, whatever it says by then.
    *rival.lock().expect("lock") = Some(Rival::Describe(role.id));
    let gone = node.send("DELETE", &uri, None, None).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.text);
    assert!(node.stored_role(role.id).await.is_none());
}

#[tokio::test]
async fn a_role_that_got_a_holder_meanwhile_is_kept() {
    let (node, rival) = raced().await;
    let role = node.role("team", &[], &[]).await;
    *rival.lock().expect("lock") = Some(Rival::Nest(role.id));
    let late = node.send("DELETE", &role_uri(role.id), None, None).await;
    assert_eq!(late.refusal(), IN_USE, "{}", late.text);
    let dependents = &late.body["error"]["details"]["dependents"];
    assert_eq!(dependents[0]["name"], "late-parent");
    assert!(node.stored_role(role.id).await.is_some());
    assert_eq!((node.events().len(), node.rights_forgotten()), (0, 0));
}

#[tokio::test]
async fn a_role_that_was_deleted_meanwhile_is_not_found() {
    let (node, rival) = raced().await;
    for (index, method) in ["PUT", "DELETE"].into_iter().enumerate() {
        let role = node.role(&format!("team-{index}"), &[], &[]).await;
        let uri = role_uri(role.id);
        let tag = node.tag_at(&uri).await;
        *rival.lock().expect("lock") = Some(Rival::Delete(role.id));
        let body = (method == "PUT").then(|| json!({ "name": "mine" }));
        let late = node.send(method, &uri, Some(&tag), body.as_ref()).await;
        assert_eq!(late.refusal(), NO_ROLE, "{method}: {}", late.text);
    }
    assert_eq!(node.events().len(), 0);
}

#[tokio::test]
async fn a_privilege_that_was_deleted_meanwhile_is_unknown() {
    let (node, rival) = raced().await;
    let read = node.privilege("raw-read", "raw").await;
    let role = node.role("team", &[], &[]).await;
    let uri = role_uri(role.id);
    let tag = node.tag_at(&uri).await;
    *rival.lock().expect("lock") = Some(Rival::DropPrivilege(read.id));
    let body = json!({ "name": "team", "description": "about team", "privilege_ids": [read.id] });
    let late = node.send("PUT", &uri, Some(&tag), Some(&body)).await;
    assert_eq!(late.fault(), ("/privilege_ids", "unknown"), "{}", late.text);
    assert_eq!(node.events().len(), 0);
}
