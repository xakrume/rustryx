//! Repository edits of `MemStore` answer like the ones of PostgreSQL
//! (`rustryx-db/tests/it/repository_version_tests.rs` and `repository_edit_tests.rs`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests: a panic is the failure signal"
)]

mod common;

use common::{Ports, asset, env, hosted, project, public_project};
use rustryx_core::audit::ActorRef;
use rustryx_core::error::PolicyViolation;
use rustryx_core::ids::{LabelId, LifecycleHoldId, PromotionId, RoutingRuleId, UserId};
use rustryx_core::lifecycle::{HoldKind, HoldTarget, LifecycleHold};
use rustryx_core::model::{GroupConfig, NewComponent, RepoFormat, RepoType, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::project::ProjectVisibility;
use rustryx_core::promotion::{PromotionMode, PromotionRequest, PromotionSelector};
use rustryx_core::quota::QuotaScope;
use rustryx_core::repository_edit::{
    MemberFault, MembershipError, RepositoryDelete, RepositoryDeleteError, RepositoryEditError,
};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::repository;

const WITH_CONTENT: RepositoryDelete = RepositoryDelete {
    expected_version: None,
    include_content: true,
};
const ONLY_EMPTY: RepositoryDelete = RepositoryDelete {
    expected_version: None,
    include_content: false,
};

fn group(name: &str, members: &[&str]) -> Repository {
    let mut group = repository(name, RepoFormat::Raw, RepoType::Group);
    group.group = Some(GroupConfig {
        members: members
            .iter()
            .map(|m| RepoName::parse(m).unwrap())
            .collect(),
    });
    group
}

async fn version(store: &MemStore, repository: &Repository) -> i64 {
    let stored = store.repos().get(repository.id).await.unwrap().unwrap();
    stored.version
}

#[tokio::test]
async fn every_change_moves_the_version_and_an_equal_write_does_not() {
    let env = env();
    let store = &env.store;
    let mut files = hosted(store, "files").await;
    files.version = 70;
    store.repos().update(&files).await.unwrap();
    assert_eq!(version(store, &files).await, 1, "a supplied version");
    files.updated_at += time::Duration::hours(1);
    store.repos().update(&files).await.unwrap();
    assert_eq!(version(store, &files).await, 1, "only a new time");
    files.online = false;
    store.repos().update(&files).await.unwrap();
    assert_eq!(version(store, &files).await, 2);
    let next = serde_json::json!({ "layout": "strict" });
    let replaced = store
        .repos()
        .replace_format_config(files.id, &files.format_config, &next)
        .await;
    assert!(replaced.unwrap());
    assert_eq!(version(store, &files).await, 3);
    let scope = QuotaScope::Repository(files.id);
    let actor = ActorRef::system("test");
    store
        .quotas()
        .set_limit(scope, Some(5), 80, None, &actor)
        .await
        .unwrap();
    assert_eq!(version(store, &files).await, 4);
}

#[tokio::test]
async fn joining_a_project_and_its_visibility_move_the_version() {
    let env = env();
    let store = &env.store;
    let files = hosted(store, "files").await;
    let mut team = project(store, "team").await;
    let projects = store.projects();
    projects.attach_repository(team.id, files.id).await.unwrap();
    assert_eq!(version(store, &files).await, 2);
    let mut open = files.clone();
    open.allow_anonymous = true;
    store.repos().update(&open).await.unwrap();
    assert_eq!(version(store, &files).await, 2, "the project decides");
    team.visibility = ProjectVisibility::Public;
    projects.update(&team, team.version).await.unwrap();
    assert_eq!(version(store, &files).await, 3);
    projects.detach_repository(files.id).await.unwrap();
    assert_eq!(version(store, &files).await, 4);
}

#[tokio::test]
async fn a_checked_update_refuses_by_type_and_returns_what_is_stored() {
    let env = env();
    let store = &env.store;
    let repos = store.repos();
    let shared = public_project(store, "shared").await;
    let files = hosted(store, "files").await;
    store
        .projects()
        .attach_repository(shared.id, files.id)
        .await
        .unwrap();
    let stored = repos.get(files.id).await.unwrap().unwrap();

    let mut closed = stored.clone();
    closed.allow_anonymous = false;
    closed.quota_bytes = Some(5);
    let after = repos.update_checked(&closed, 2).await.unwrap();
    assert!(after.allow_anonymous, "the project decides");
    assert_eq!((after.quota_bytes, after.version), (Some(5), 3));

    let stale = repos.update_checked(&closed, 2).await;
    assert!(matches!(stale, Err(RepositoryEditError::Stale)));
    let mut other = after.clone();
    other.format = RepoFormat::Npm;
    let refused = repos.update_checked(&other, 3).await;
    assert!(matches!(refused, Err(RepositoryEditError::Identity)));
    let mut ruled = after;
    ruled.routing_rule_id = Some(RoutingRuleId::generate());
    let refused = repos.update_checked(&ruled, 3).await;
    assert!(matches!(
        refused,
        Err(RepositoryEditError::UnknownReference)
    ));
    let gone = repository("gone", RepoFormat::Raw, RepoType::Hosted);
    let refused = repos.update_checked(&gone, 1).await;
    assert!(matches!(refused, Err(RepositoryEditError::Missing)));
    let taken = repository("files", RepoFormat::Raw, RepoType::Hosted);
    let refused = repos.create_checked(&taken).await;
    assert!(matches!(refused, Err(RepositoryEditError::NameTaken)));
}

#[tokio::test]
async fn members_are_judged_when_they_change() {
    let env = env();
    let repos = env.store.repos();
    hosted(&env.store, "files").await;
    let wrong = repos.create_checked(&group("g1", &["files", "nope"])).await;
    let Err(RepositoryEditError::Membership(problem)) = wrong else {
        panic!("{wrong:?}");
    };
    let unknown = MembershipError::Members(vec![(1, MemberFault::Unknown)]);
    assert_eq!(problem, unknown);
    let mut g1 = repos
        .create_checked(&group("g1", &["files"]))
        .await
        .unwrap();
    repos.create_checked(&group("g2", &["g1"])).await.unwrap();
    g1.group = group("g1", &["g2"]).group;
    let cycle = repos.update_checked(&g1, 1).await;
    assert!(
        matches!(
            cycle,
            Err(RepositoryEditError::Membership(MembershipError::Cycle(_)))
        ),
        "{cycle:?}"
    );

    let mut orphaned = group("orphaned", &["gone"]);
    repos.create(&orphaned).await.unwrap();
    orphaned.online = false;
    assert!(repos.update_checked(&orphaned, 1).await.is_ok());
}

#[tokio::test]
async fn a_checked_deletion_refuses_a_member_of_a_group_and_content() {
    let env = env();
    let store = &env.store;
    let repos = store.repos();
    let files = hosted(store, "files").await;
    let all = group("all", &["files"]);
    repos.create(&all).await.unwrap();
    let held = repos.delete_checked(files.id, &WITH_CONTENT).await;
    let Err(RepositoryDeleteError::HeldByGroups(groups)) = held else {
        panic!("{held:?}");
    };
    assert_eq!(groups, [(all.id, all.name.clone())]);
    repos.delete_checked(all.id, &ONLY_EMPTY).await.unwrap();

    store
        .assets()
        .publish(&asset(files.id, "loose", b"x"))
        .await
        .unwrap();
    let full = repos.delete_checked(files.id, &ONLY_EMPTY).await;
    assert!(matches!(
        full,
        Err(RepositoryDeleteError::NotEmpty { component_count: 0 })
    ));
}

#[tokio::test]
async fn a_checked_deletion_refuses_what_a_hold_or_a_promotion_keeps() {
    let env = env();
    let store = &env.store;
    let repos = store.repos();
    let files = hosted(store, "files").await;
    let hold = LifecycleHold::new(
        LifecycleHoldId::generate(),
        HoldKind::Legal,
        HoldTarget::Repository(files.id),
        "litigation",
        common::T0,
    );
    store.holds().create(&hold).await.unwrap();
    let kept = repos.delete_checked(files.id, &WITH_CONTENT).await;
    assert!(matches!(
        kept,
        Err(RepositoryDeleteError::Violation(
            PolicyViolation::Held { .. }
        ))
    ));
    store
        .holds()
        .release(hold.id, None, common::T0)
        .await
        .unwrap();

    let target = hosted(store, "releases").await;
    let request = PromotionRequest::new(
        PromotionId::generate(),
        PromotionMode::Copy,
        files.id,
        target.id,
        PromotionSelector::Label {
            label_id: LabelId::generate(),
        },
        UserId::generate(),
        common::T0,
    );
    store.promotions().create(&request, &[], &[]).await.unwrap();
    let named = repos.delete_checked(target.id, &WITH_CONTENT).await;
    assert!(matches!(named, Err(RepositoryDeleteError::Referenced)));
}

#[tokio::test]
async fn a_checked_deletion_binds_the_version_and_counts_components() {
    let env = env();
    let store = &env.store;
    let repos = store.repos();
    let files = hosted(store, "files").await;
    for name in ["one", "two"] {
        let new = NewComponent::new(files.id, RepoFormat::Raw, name);
        store.components().find_or_create(&new).await.unwrap();
    }
    let request = |version| RepositoryDelete {
        expected_version: Some(version),
        include_content: true,
    };
    let stale = repos.delete_checked(files.id, &request(9)).await;
    assert!(matches!(stale, Err(RepositoryDeleteError::Stale)));
    let deleted = repos.delete_checked(files.id, &request(1)).await.unwrap();
    assert_eq!(deleted.component_count, 2);
    let again = repos.delete_checked(files.id, &request(1)).await;
    assert!(matches!(again, Err(RepositoryDeleteError::Missing)));
}
