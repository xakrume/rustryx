//! The checked create, update and delete of a repository: typed refusals, and what two callers
//! at the same time get.

use std::time::Duration;

use rustryx_core::error::PolicyViolation;
use rustryx_core::ids::{
    BlobStoreId, ImmutabilityRuleId, LabelId, LifecycleHoldId, PromotionId, RepositoryId,
    RoutingRuleId, UserId,
};
use rustryx_core::lifecycle::{
    HoldKind, HoldTarget, ImmutabilityRule, ItemKind, LifecycleHold, NameSelector, PolicyScope,
};
use rustryx_core::model::{GroupConfig, RepoFormat, RepoType, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{
    AssetRepo, ComponentRepo, ImmutabilityRepo, LifecycleHoldRepo, PromotionRepo, RepositoryRepo,
};
use rustryx_core::promotion::{PromotionMode, PromotionRequest, PromotionSelector};
use rustryx_core::repository_edit::{
    MemberFault, MembershipError, RepositoryDelete, RepositoryDeleteError, RepositoryEditError,
};
use rustryx_db::repos::PgPromotionRepo;
use rustryx_db::repos::lifecycle_hold::PgLifecycleHoldRepo;
use rustryx_db::{PgImmutabilityRepo, PgStore};

use crate::fixtures::{
    blob, blob_store, hosted_repository, new_asset, new_component, now, publish, seed_repository,
    unique,
};
use crate::support::TestDb;

const WAIT: Duration = Duration::from_secs(10);
const WITH_CONTENT: RepositoryDelete = RepositoryDelete {
    expected_version: None,
    include_content: true,
};
const ONLY_EMPTY: RepositoryDelete = RepositoryDelete {
    expected_version: None,
    include_content: false,
};

fn name(raw: &str) -> RepoName {
    RepoName::parse(raw).unwrap()
}

fn group(raw: &str, store: BlobStoreId, members: &[&str]) -> Repository {
    let mut group = hosted_repository(raw, store);
    group.repo_type = RepoType::Group;
    group.group = Some(GroupConfig {
        members: members.iter().map(|member| name(member)).collect(),
    });
    group
}

fn with_members(group: &Repository, members: &[&str]) -> Repository {
    let mut next = group.clone();
    next.group = Some(GroupConfig {
        members: members.iter().map(|member| name(member)).collect(),
    });
    next
}

/// A hosted repository `files` and its blob store.
async fn files(store: &PgStore) -> (BlobStoreId, Repository) {
    let (def, _) = seed_repository(store).await;
    let files = hosted_repository("files", def.id);
    let files = store.repositories.create_checked(&files).await.unwrap();
    (def.id, files)
}

/// Returns once a session of this database waits for a lock.
async fn somebody_waits(store: &PgStore) {
    tokio::time::timeout(WAIT, async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_one(store.pool())
            .await
            .unwrap();
            if waiting > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("somebody waits for a lock");
}

async fn exists(store: &PgStore, id: RepositoryId) -> bool {
    store.repositories.get(id).await.unwrap().is_some()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_create_tells_a_taken_name_from_a_missing_reference() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, _) = files(&store).await;
    let twin = hosted_repository("files", bs);
    let taken = store.repositories.create_checked(&twin).await;
    assert!(matches!(taken, Err(RepositoryEditError::NameTaken)));

    let mut ruled = hosted_repository("ruled", bs);
    ruled.routing_rule_id = Some(RoutingRuleId::generate());
    let refused = store.repositories.create_checked(&ruled).await;
    assert!(matches!(
        refused,
        Err(RepositoryEditError::UnknownReference)
    ));
    let homeless = hosted_repository("homeless", blob_store("nowhere").id);
    let refused = store.repositories.create_checked(&homeless).await;
    assert!(matches!(
        refused,
        Err(RepositoryEditError::UnknownReference)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_update_refuses_a_stale_version_another_identity_and_a_missing_row() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (_, files) = files(&store).await;
    let mut next = files.clone();
    next.online = false;
    let stored = store.repositories.update_checked(&next, 1).await.unwrap();
    assert!(!stored.online);
    assert_eq!(stored.version, 2);

    next.quota_bytes = Some(5);
    let stale = store.repositories.update_checked(&next, 1).await;
    assert!(matches!(stale, Err(RepositoryEditError::Stale)));
    let kept = store.repositories.get(files.id).await.unwrap().unwrap();
    assert_eq!(kept.quota_bytes, None);

    let mut other = stored.clone();
    other.format = RepoFormat::Npm;
    let refused = store.repositories.update_checked(&other, 2).await;
    assert!(matches!(refused, Err(RepositoryEditError::Identity)));
    other = stored;
    other.id = RepositoryId::generate();
    let refused = store.repositories.update_checked(&other, 2).await;
    assert!(matches!(refused, Err(RepositoryEditError::Missing)));
}

/// Both read version 1. The second waits for the row and then finds that it moved.
#[tokio::test(flavor = "multi_thread")]
async fn must_not_let_two_edits_of_one_version_both_win() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (_, files) = files(&store).await;
    let mut offline = files.clone();
    offline.online = false;
    let mut limited = files.clone();
    limited.quota_bytes = Some(5);
    let (first, second) = tokio::join!(
        store.repositories.update_checked(&offline, 1),
        store.repositories.update_checked(&limited, 1),
    );
    let won = usize::from(first.is_ok()) + usize::from(second.is_ok());
    assert_eq!(won, 1, "{first:?} {second:?}");
    let lost = first.err().or(second.err()).unwrap();
    assert!(matches!(lost, RepositoryEditError::Stale), "{lost:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn members_are_judged_when_they_change() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, _) = files(&store).await;
    let repositories = &store.repositories;
    let mut npm = hosted_repository("npm", bs);
    npm.format = RepoFormat::Npm;
    repositories.create_checked(&npm).await.unwrap();
    let wrong = repositories
        .create_checked(&group("g1", bs, &["files", "nope", "npm"]))
        .await;
    let Err(RepositoryEditError::Membership(MembershipError::Members(faults))) = wrong else {
        panic!("{wrong:?}");
    };
    assert_eq!(
        faults,
        [(1, MemberFault::Unknown), (2, MemberFault::OtherFormat)]
    );

    let g1 = repositories
        .create_checked(&group("g1", bs, &["files"]))
        .await
        .unwrap();
    repositories
        .create_checked(&group("g2", bs, &["g1"]))
        .await
        .unwrap();
    let cycle = repositories
        .update_checked(&with_members(&g1, &["g2"]), g1.version)
        .await;
    assert!(
        matches!(&cycle, Err(RepositoryEditError::Membership(MembershipError::Cycle(m))) if m == &[name("g2")]),
        "{cycle:?}"
    );
    for (outer, inner) in [("g3", "g2"), ("g4", "g3")] {
        let nested = group(outer, bs, &[inner]);
        repositories.create_checked(&nested).await.unwrap();
    }
    let deep = repositories.create_checked(&group("g5", bs, &["g4"])).await;
    assert!(
        matches!(
            deep,
            Err(RepositoryEditError::Membership(MembershipError::TooDeep))
        ),
        "{deep:?}"
    );
}

/// The lowest of four nested groups cannot take a group in, although it encloses none yet.
#[tokio::test(flavor = "multi_thread")]
async fn the_groups_above_the_edited_one_count_as_depth() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, _) = files(&store).await;
    let repositories = &store.repositories;
    let mut lowest = None;
    for (outer, inner) in [("g1", "files"), ("g2", "g1"), ("g3", "g2"), ("g4", "g3")] {
        let nested = group(outer, bs, &[inner]);
        let stored = repositories.create_checked(&nested).await.unwrap();
        lowest.get_or_insert(stored);
    }
    let lowest = lowest.unwrap();
    let side = group("side", bs, &["files"]);
    repositories.create_checked(&side).await.unwrap();
    let deep = repositories
        .update_checked(&with_members(&lowest, &["side"]), lowest.version)
        .await;
    let too_deep = RepositoryEditError::Membership(MembershipError::TooDeep);
    assert_eq!(deep.unwrap_err().to_string(), too_deep.to_string());
}

/// An older release deletes a member without asking. The group can still be edited.
#[tokio::test(flavor = "multi_thread")]
async fn a_group_that_lost_a_member_can_still_be_edited() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, _) = files(&store).await;
    let repositories = &store.repositories;
    let orphaned = repositories
        .create_checked(&group("orphaned", bs, &["npm-old", "files"]))
        .await;
    assert!(orphaned.is_err());
    let mut plain = group("orphaned", bs, &["npm-old", "files"]);
    repositories.create(&plain).await.unwrap();
    plain.online = false;
    assert!(!repositories.update_checked(&plain, 1).await.unwrap().online);
}

/// Each edit alone is fine, both together close a cycle.
#[tokio::test(flavor = "multi_thread")]
async fn must_not_let_two_edits_close_a_cycle_together() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, _) = files(&store).await;
    let repositories = &store.repositories;
    for round in 0..5 {
        let (a, b) = (format!("a{round}"), format!("b{round}"));
        let left = repositories
            .create_checked(&group(&a, bs, &["files"]))
            .await
            .unwrap();
        let right = repositories
            .create_checked(&group(&b, bs, &["files"]))
            .await
            .unwrap();
        let (to_right, to_left) = (with_members(&left, &[&b]), with_members(&right, &[&a]));
        let (first, second) = tokio::join!(
            repositories.update_checked(&to_right, 1),
            repositories.update_checked(&to_left, 1),
        );
        let won = usize::from(first.is_ok()) + usize::from(second.is_ok());
        assert_eq!(won, 1, "{first:?} {second:?}");
        let lost = first.err().or(second.err()).unwrap();
        assert!(
            matches!(
                lost,
                RepositoryEditError::Membership(MembershipError::Cycle(_))
            ),
            "{lost:?}"
        );
    }
}

/// The test holds the lock a running edit of a group holds, so the order is certain: the edit
/// that adds the member commits first and the deletion sees it.
#[tokio::test(flavor = "multi_thread")]
async fn must_not_delete_a_repository_that_a_group_is_taking_in() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, files) = files(&store).await;
    let mut edit = store.pool().begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('rustryx.repository_members', 0))")
        .execute(&mut *edit)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO repositories (id, name, format, repo_type, blob_store_id, write_policy, \
         group_config) VALUES ($1, 'all', 'maven2', 'group', $2, 'deny', $3)",
    )
    .bind(RepositoryId::generate().as_uuid())
    .bind(bs.as_uuid())
    .bind(serde_json::json!({ "members": ["files"] }))
    .execute(&mut *edit)
    .await
    .unwrap();
    let deleting = tokio::spawn({
        let repositories = store.repositories.clone();
        async move { repositories.delete_checked(files.id, &WITH_CONTENT).await }
    });
    somebody_waits(&store).await;
    edit.commit().await.unwrap();
    let refused = deleting.await.unwrap();
    let Err(RepositoryDeleteError::HeldByGroups(groups)) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].1, name("all"));
    assert!(exists(&store, files.id).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_counts_components_and_stops_at_uploads_without_one() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, files) = files(&store).await;
    let repositories = &store.repositories;
    publish(&store, files.id, bs, "loose/file").await;
    let refused = repositories.delete_checked(files.id, &ONLY_EMPTY).await;
    assert!(
        matches!(
            refused,
            Err(RepositoryDeleteError::NotEmpty { component_count: 0 })
        ),
        "{refused:?}"
    );
    let new = new_component(files.id, None, "app", Some("1"));
    let component = store.components.find_or_create(&new).await.unwrap();
    let mut jar = new_asset(files.id, "app-1.jar", blob(bs, 1));
    jar.component_id = Some(component.id);
    store.assets.publish(&jar).await.unwrap();
    let refused = repositories.delete_checked(files.id, &ONLY_EMPTY).await;
    assert!(
        matches!(
            refused,
            Err(RepositoryDeleteError::NotEmpty { component_count: 1 })
        ),
        "{refused:?}"
    );

    let stale = RepositoryDelete {
        expected_version: Some(9),
        include_content: true,
    };
    let refused = repositories.delete_checked(files.id, &stale).await;
    assert!(matches!(refused, Err(RepositoryDeleteError::Stale)));
    let deleted = repositories.delete_checked(files.id, &WITH_CONTENT).await;
    assert_eq!(deleted.unwrap().component_count, 1);
    assert!(!exists(&store, files.id).await);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM assets WHERE repository_id = $1")
        .bind(files.id.as_uuid())
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(left, 0);
    let again = repositories.delete_checked(files.id, &WITH_CONTENT).await;
    assert!(matches!(again, Err(RepositoryDeleteError::Missing)));
}

/// What a proxy keeps without a component is a copy of the upstream, for example an index.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_with_nothing_but_cached_indexes_counts_as_empty() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (def, _) = seed_repository(&store).await;
    let mut proxy = hosted_repository("mirror", def.id);
    proxy.repo_type = RepoType::Proxy;
    proxy.proxy = Some(rustryx_core::model::ProxyConfig::new(
        "https://repo.example.org",
    ));
    store.repositories.create_checked(&proxy).await.unwrap();
    publish(&store, proxy.id, def.id, "index.json").await;
    let deleted = store
        .repositories
        .delete_checked(proxy.id, &ONLY_EMPTY)
        .await;
    assert_eq!(deleted.unwrap().component_count, 0);
}

/// A publish locks the repository row in share mode and commits later. The deletion waits for it
/// and then counts what it published.
#[tokio::test(flavor = "multi_thread")]
async fn must_not_delete_under_a_publish_that_is_under_way() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (_, files) = files(&store).await;
    let mut publish = store.pool().begin().await.unwrap();
    // The foreign key of the component takes the lock on the repository row.
    sqlx::query(
        "INSERT INTO components (id, repository_id, format, name, version) \
         VALUES ($1, $2, 'maven2', 'app', '1')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(files.id.as_uuid())
    .execute(&mut *publish)
    .await
    .unwrap();
    let deleting = tokio::spawn({
        let repositories = store.repositories.clone();
        async move { repositories.delete_checked(files.id, &ONLY_EMPTY).await }
    });
    somebody_waits(&store).await;
    publish.commit().await.unwrap();
    let refused = deleting.await.unwrap();
    assert!(
        matches!(
            refused,
            Err(RepositoryDeleteError::NotEmpty { component_count: 1 })
        ),
        "{refused:?}"
    );
    assert!(exists(&store, files.id).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_delete_what_a_legal_hold_keeps() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, files) = files(&store).await;
    let holds = PgLifecycleHoldRepo::new(store.pool().clone());
    let hold = LifecycleHold::new(
        LifecycleHoldId::generate(),
        HoldKind::Legal,
        HoldTarget::Repository(files.id),
        "litigation",
        now(),
    );
    holds.create(&hold).await.unwrap();
    for with_file in [false, true] {
        if with_file {
            publish(&store, files.id, bs, "loose/file").await;
        }
        let refused = store
            .repositories
            .delete_checked(files.id, &WITH_CONTENT)
            .await;
        assert!(
            matches!(
                refused,
                Err(RepositoryDeleteError::Violation(PolicyViolation::Held { hold: by })) if by == hold.id
            ),
            "{refused:?}"
        );
    }
    assert!(exists(&store, files.id).await);
    holds.release(hold.id, None, now()).await.unwrap();
    let deleted = store
        .repositories
        .delete_checked(files.id, &WITH_CONTENT)
        .await;
    assert!(deleted.is_ok(), "{deleted:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_delete_an_immutable_version_with_its_repository() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (_, files) = files(&store).await;
    let new = new_component(files.id, None, "app", Some("1.0"));
    store.components.find_or_create(&new).await.unwrap();
    let rule = ImmutabilityRule::new(
        ImmutabilityRuleId::generate(),
        PolicyScope::Repository(files.id),
        "releases",
        ItemKind::Version,
        NameSelector::matching(vec!["1.*".to_owned()]).unwrap(),
        now(),
    );
    let rules = PgImmutabilityRepo::new(store.pool().clone());
    rules.create(&rule).await.unwrap();
    let refused = store
        .repositories
        .delete_checked(files.id, &WITH_CONTENT)
        .await;
    assert!(
        matches!(
            refused,
            Err(RepositoryDeleteError::Violation(PolicyViolation::Immutable { rule: by })) if by == rule.id
        ),
        "{refused:?}"
    );
    assert!(exists(&store, files.id).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_delete_a_repository_a_promotion_names() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, files) = files(&store).await;
    let target = hosted_repository(&unique("releases"), bs);
    store.repositories.create_checked(&target).await.unwrap();
    let request = PromotionRequest::new(
        PromotionId::generate(),
        PromotionMode::Copy,
        files.id,
        target.id,
        PromotionSelector::Label {
            label_id: LabelId::generate(),
        },
        UserId::generate(),
        now(),
    );
    PgPromotionRepo::new(store.pool().clone())
        .create(&request, &[], &[])
        .await
        .unwrap();
    for id in [files.id, target.id] {
        let refused = store.repositories.delete_checked(id, &WITH_CONTENT).await;
        assert!(
            matches!(refused, Err(RepositoryDeleteError::Referenced)),
            "{refused:?}"
        );
        assert!(exists(&store, id).await);
    }
}
