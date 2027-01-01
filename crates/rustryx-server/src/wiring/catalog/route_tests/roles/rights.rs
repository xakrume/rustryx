//! The rights a node keeps, through the authorizer a node really runs: after a role or a
//! privilege changes, the next decision for whoever holds it is made from what is stored.
//!
//! The authorizer of this node has NO listener on the bus here. Nothing but the write itself
//! can make it forget, so a decision that follows the change at once shows that the handler
//! dropped what the node had resolved, and not that a message happened to arrive in time. A
//! second authorizer, with a listener, stands for another node: it learns of the change from
//! the message the store publishes with it.

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use http::StatusCode;
use rustryx_config::AppConfig;
use rustryx_core::identity::{Action, Principal, Privilege, Role, RoleRef};
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::{Decision, InvalidationBus, InvalidationEvent, RbacChecker, ResourceRef};
use rustryx_rbac::{Rbac, RbacConfig};
use rustryx_testkit::fixtures::{principal_with_roles, repository};
use rustryx_testkit::{FixedClock, MemInvalidationBus, MemStore};
use serde_json::{Value, json};
use time::macros::datetime;
use tokio_util::sync::CancellationToken;

use super::super::privileges::privilege_uri;
use super::super::users::{Users, users_of};
use super::role_uri;
use crate::wiring::account_security::{CachedPrincipals, KeptAccounts, ResolvedRights};
use crate::wiring::catalog::CatalogDeps;
use crate::wiring::identity;
use crate::wiring::store::Repos;

/// A node whose keeper of accounts is the real one, over the real authorizer.
struct Rights {
    node: Users,
    /// The authorizer of the node. No listener feeds it.
    rbac: Arc<Rbac>,
    bus: MemInvalidationBus,
}

fn authorizer(store: &MemStore) -> Rbac {
    Rbac::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        &RbacConfig::default(),
    )
}

async fn rights() -> Rights {
    let clock = FixedClock::new(datetime!(2026-01-01 10:00:00 UTC));
    let bus = MemInvalidationBus::new();
    let store = MemStore::with_builtin_roles()
        .with_clock(Arc::new(clock.clone()))
        .with_invalidation_bus(bus.clone());
    let rbac = Arc::new(authorizer(&store));
    let mut repos = Repos::from_mem(&store);
    repos.clock = Arc::new(clock.clone());
    let config = AppConfig::default();
    let key = identity::cookie_key(&config);
    let identity = identity::build(&config, &repos, &key).await;
    let identity = identity.expect("identity");
    // The principals are forgotten over a bus nobody listens to: the bus of the store is the
    // one the other node hears.
    let silent: Arc<dyn InvalidationBus> = Arc::new(MemInvalidationBus::new());
    let accounts = KeptAccounts::new(
        Arc::clone(&identity.passwords),
        Arc::new(clock.clone()),
        CachedPrincipals::new(Arc::clone(&identity.service), silent),
        Arc::clone(&rbac) as Arc<dyn ResolvedRights>,
        Duration::from_secs(30),
    );
    let node = users_of(store, clock, move |ports| CatalogDeps {
        accounts: Arc::new(accounts),
        ..ports
    })
    .await;
    Rights { node, rbac, bus }
}

/// A caller that holds `role`. It is one principal for the whole test: the rights are kept by
/// account and roles, and another account would never meet what was kept for this one.
fn holder_of(role: &Role) -> Principal {
    let mut principal = principal_with_roles(&[]);
    principal.roles.push(RoleRef {
        id: role.id,
        name: role.name.clone(),
    });
    principal
}

async fn decision(rbac: &Rbac, who: &Principal, repository_name: &str) -> Decision {
    let target = repository(repository_name, RepoFormat::Raw, RepoType::Hosted);
    let resource = ResourceRef::for_repository(&target, "docs/a.txt");
    let decided = rbac.check(who, Action::Read, &resource).await;
    decided.expect("a decision")
}

impl Rights {
    /// What the node decides right now for a download from `repository_name`.
    async fn reads(&self, who: &Principal, repository_name: &str) -> Decision {
        decision(&self.rbac, who, repository_name).await
    }

    /// A write of the administrator that must succeed.
    async fn write(&self, method: &str, uri: &str, body: Option<&Value>) {
        let tag = match method {
            "PUT" => Some(self.node.tag_at(uri.split('?').next().unwrap_or(uri)).await),
            _ => None,
        };
        let answer = self.node.send(method, uri, tag.as_deref(), body).await;
        assert!(
            answer.status.is_success(),
            "{method} {uri}: {}",
            answer.text
        );
    }
}

fn role_body(role: &Role, privileges: &[&Privilege], nested: &[&Role]) -> Value {
    let privileges: Vec<_> = privileges.iter().map(|privilege| privilege.id).collect();
    let nested: Vec<_> = nested.iter().map(|role| role.id).collect();
    json!({
        "name": role.name,
        "description": role.description,
        "privilege_ids": privileges,
        "nested_role_ids": nested,
    })
}

/// The privilege `raw-read` of these tests, on another repository or with other actions.
fn privilege_body(repository_name: &str, actions: &[&str]) -> Value {
    json!({
        "name": "raw-read",
        "grant": { "type": "repository-view", "format": "raw", "repository": repository_name },
        "actions": actions,
    })
}

#[tokio::test]
async fn a_role_that_loses_a_privilege_takes_it_from_its_holders_at_once() {
    let at = rights().await;
    let read = at.node.privilege("raw-read", "raw-hosted").await;
    let role = at.node.role("readers", &[read.id], &[]).await;
    let who = holder_of(&role);
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Allow);

    let uri = role_uri(role.id);
    at.write("PUT", &uri, Some(&role_body(&role, &[], &[])))
        .await;
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Deny);
    // And the other way: what is granted holds for the next request too.
    at.write("PUT", &uri, Some(&role_body(&role, &[&read], &[])))
        .await;
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Allow);
}

#[tokio::test]
async fn a_role_that_is_deleted_takes_its_rights_from_its_holders_at_once() {
    let at = rights().await;
    let read = at.node.privilege("raw-read", "raw-hosted").await;
    let role = at.node.role("readers", &[read.id], &[]).await;
    at.node.holder("ada", &[role.id]).await;
    // The caller still names the role: its session was opened before the delete.
    let who = holder_of(&role);
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Allow);
    at.write("DELETE", &format!("{}?force=true", role_uri(role.id)), None)
        .await;
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Deny);
}

#[tokio::test]
async fn a_privilege_that_changes_decides_the_next_request_of_its_holders() {
    let at = rights().await;
    let read = at.node.privilege("raw-read", "raw-hosted").await;
    let role = at.node.role("readers", &[read.id], &[]).await;
    let who = holder_of(&role);
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Allow);
    assert_eq!(at.reads(&who, "raw-other").await, Decision::Deny);

    let uri = privilege_uri(read.id);
    let moved = privilege_body("raw-other", &["browse", "read"]);
    at.write("PUT", &uri, Some(&moved)).await;
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Deny);
    assert_eq!(at.reads(&who, "raw-other").await, Decision::Allow);

    let narrowed = privilege_body("raw-other", &["browse"]);
    at.write("PUT", &uri, Some(&narrowed)).await;
    assert_eq!(at.reads(&who, "raw-other").await, Decision::Deny);

    let back = privilege_body("raw-hosted", &["read"]);
    at.write("PUT", &uri, Some(&back)).await;
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Allow);
    at.write("DELETE", &format!("{uri}?force=true"), None).await;
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Deny);
}

#[tokio::test]
async fn a_change_below_a_nested_role_reaches_the_holders_of_the_outer_one() {
    let at = rights().await;
    let read = at.node.privilege("raw-read", "raw-hosted").await;
    let inner = at.node.role("inner", &[read.id], &[]).await;
    let outer = at.node.role("outer", &[], &[inner.id]).await;
    let who = holder_of(&outer);
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Allow);

    let (inner_uri, outer_uri) = (role_uri(inner.id), role_uri(outer.id));
    at.write("PUT", &inner_uri, Some(&role_body(&inner, &[], &[])))
        .await;
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Deny);
    at.write("PUT", &inner_uri, Some(&role_body(&inner, &[&read], &[])))
        .await;
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Allow);

    at.write("PUT", &outer_uri, Some(&role_body(&outer, &[], &[])))
        .await;
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Deny);
    at.write("PUT", &outer_uri, Some(&role_body(&outer, &[], &[&inner])))
        .await;
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Allow);

    // The nested role goes with force: the outer one stays and grants nothing through it.
    at.write("DELETE", &format!("{inner_uri}?force=true"), None)
        .await;
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Deny);
}

/// Waits until `rbac` decides `expected`. The message of a change reaches a listener through a
/// task, far sooner than the 60 seconds after which what a node keeps expires.
async fn becomes(rbac: &Rbac, who: &Principal, expected: Decision) {
    let decided = async {
        while decision(rbac, who, "raw-hosted").await != expected {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let in_time = tokio::time::timeout(Duration::from_secs(5), decided).await;
    assert!(in_time.is_ok(), "the other node never decided {expected:?}");
}

#[tokio::test]
async fn another_node_learns_of_every_change_from_the_message_of_the_store() {
    let at = rights().await;
    let other = authorizer(&at.node.store);
    let stop = CancellationToken::new();
    // Detached: it ends with the token.
    drop(other.spawn_invalidation_listener(&at.bus, stop.clone()));
    let read = at.node.privilege("raw-read", "raw-hosted").await;
    let role = at.node.role("readers", &[read.id], &[]).await;
    let who = holder_of(&role);
    becomes(&other, &who, Decision::Allow).await;

    let mut heard = at.bus.subscribe();
    let role_at = role_uri(role.id);
    at.write("PUT", &role_at, Some(&role_body(&role, &[], &[])))
        .await;
    assert_eq!(heard.next().await, Some(InvalidationEvent::Rbac));
    becomes(&other, &who, Decision::Deny).await;

    at.write("PUT", &role_at, Some(&role_body(&role, &[&read], &[])))
        .await;
    assert_eq!(heard.next().await, Some(InvalidationEvent::Rbac));
    becomes(&other, &who, Decision::Allow).await;
    let narrowed = privilege_body("raw-hosted", &["browse"]);
    at.write("PUT", &privilege_uri(read.id), Some(&narrowed))
        .await;
    assert_eq!(heard.next().await, Some(InvalidationEvent::Rbac));
    becomes(&other, &who, Decision::Deny).await;

    let forced = format!("{}?force=true", privilege_uri(read.id));
    at.write("DELETE", &forced, None).await;
    assert_eq!(heard.next().await, Some(InvalidationEvent::Rbac));
    at.write("DELETE", &role_at, None).await;
    assert_eq!(heard.next().await, Some(InvalidationEvent::Rbac));
    stop.cancel();
}

#[tokio::test]
async fn a_write_that_is_refused_changes_no_decision() {
    let at = rights().await;
    let read = at.node.privilege("raw-read", "raw-hosted").await;
    let role = at.node.role("readers", &[read.id], &[]).await;
    at.node.role("parent", &[], &[role.id]).await;
    let who = holder_of(&role);
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Allow);
    let refused = at.node.send("DELETE", &role_uri(role.id), None, None).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.text);
    let refused = at
        .node
        .send("DELETE", &privilege_uri(read.id), None, None)
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(at.reads(&who, "raw-hosted").await, Decision::Allow);
}
