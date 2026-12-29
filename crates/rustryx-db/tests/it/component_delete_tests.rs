//! `ComponentRepo::delete_if_only`: a component goes only while it has no asset but the ones the
//! caller names, also when a publish into it is under way.

use std::time::Duration;

use rustryx_core::StoreError;
use rustryx_core::audit::ActorRef;
use rustryx_core::error::MutationError;
use rustryx_core::events::{EventDraft, EventKind};
use rustryx_core::ids::ComponentId;
use rustryx_core::model::WriteOptions;
use rustryx_core::ports::{AssetRepo, ComponentRepo};
use rustryx_db::PgStore;

use crate::fixtures::{blob, new_asset, new_component, publish, seed_repository};
use crate::support::TestDb;

const WAIT: Duration = Duration::from_secs(10);

fn announced() -> WriteOptions {
    WriteOptions::new().with_event(EventDraft::new(
        EventKind::Delete,
        ActorRef::system("test"),
        serde_json::json!({"c": "app"}),
    ))
}

async fn events(store: &PgStore) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM event_outbox")
        .fetch_one(store.pool())
        .await
        .unwrap()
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
    .expect("the delete waits for the open publish");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_component_goes_with_its_event_and_a_missing_one_is_no_error() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (_, repo) = seed_repository(&store).await;
    let new = new_component(repo.id, None, "app", Some("1"));
    let component = store.components.find_or_create(&new).await.unwrap();
    let components = &store.components;
    let removed = components
        .delete_if_only(component.id, &[], &announced())
        .await;
    assert!(removed.unwrap());
    assert!(components.get(component.id).await.unwrap().is_none());
    assert_eq!(events(&store).await, 1);

    let again = components
        .delete_if_only(component.id, &[], &announced())
        .await;
    assert!(!again.unwrap());
    let never = components
        .delete_if_only(ComponentId::generate(), &[], &announced())
        .await;
    assert!(!never.unwrap());
    assert_eq!(events(&store).await, 1, "nothing deleted, nothing said");
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_delete_a_component_that_has_a_file() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, repo) = seed_repository(&store).await;
    let new = new_component(repo.id, None, "app", Some("1"));
    let component = store.components.find_or_create(&new).await.unwrap();
    let mut asset = new_asset(repo.id, "app-1.jar", blob(bs.id, 1));
    asset.component_id = Some(component.id);
    store.assets.publish(&asset).await.unwrap();
    let removed = store
        .components
        .delete_if_only(component.id, &[], &announced())
        .await;
    assert!(!removed.unwrap());
    let kept = store.assets.get_by_path(repo.id, "app-1.jar").await;
    assert_eq!(kept.unwrap().unwrap().component_id, Some(component.id));
    assert_eq!(events(&store).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_component_goes_with_the_named_files_and_not_with_another_one() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, repo) = seed_repository(&store).await;
    let new = new_component(repo.id, None, "app", Some("1"));
    let component = store.components.find_or_create(&new).await.unwrap();
    let mut ids = Vec::new();
    for (path, seed) in [("app-1.jar", 1), ("app-1.pom", 2), ("app-1.zip", 3)] {
        let mut asset = new_asset(repo.id, path, blob(bs.id, seed));
        asset.component_id = Some(component.id);
        ids.push(store.assets.publish(&asset).await.unwrap().asset.id);
    }
    let components = &store.components;
    for named in 1..=2 {
        let some = components
            .delete_if_only(component.id, &ids[..named], &announced())
            .await;
        assert!(!some.unwrap(), "{named} of three files are named");
        let files = store.assets.list_by_component(component.id).await;
        assert_eq!(files.unwrap().len(), 3, "nothing cascades");
    }
    assert_eq!(events(&store).await, 0);
    let all = components
        .delete_if_only(component.id, &ids, &announced())
        .await;
    assert!(all.unwrap());
    assert!(store.assets.get(ids[0]).await.unwrap().is_none());
    assert_eq!(events(&store).await, 1);
}

/// The file enters the component in a transaction that is still open when the delete starts. One
/// statement with `NOT EXISTS` would keep the snapshot it took before it waited, miss the file and
/// cascade it away.
#[tokio::test(flavor = "multi_thread")]
async fn must_not_take_a_file_that_is_being_published_into_the_component() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, repo) = seed_repository(&store).await;
    let new = new_component(repo.id, None, "app", Some("1"));
    let component = store.components.find_or_create(&new).await.unwrap();
    let asset = publish(&store, repo.id, bs.id, "app-1.jar").await;

    // The foreign key check takes the same key share lock on the component as a publish.
    let mut tx = store.pool().begin().await.unwrap();
    sqlx::query("UPDATE assets SET component_id = $1 WHERE id = $2")
        .bind(component.id.as_uuid())
        .bind(asset.as_uuid())
        .execute(&mut *tx)
        .await
        .unwrap();
    let delete = tokio::spawn({
        let components = store.components.clone();
        async move {
            components
                .delete_if_only(component.id, &[], &announced())
                .await
        }
    });
    somebody_waits(&store).await;
    tx.commit().await.unwrap();

    let removed = tokio::time::timeout(WAIT, delete).await.unwrap().unwrap();
    assert!(!removed.unwrap());
    assert!(store.assets.get(asset).await.unwrap().is_some());
    let kept = store.components.get(component.id).await.unwrap();
    assert!(kept.is_some());
}

/// The other order: the component went first. The publisher is told, no file is lost silently.
#[tokio::test(flavor = "multi_thread")]
async fn a_publish_into_a_component_that_is_gone_is_a_conflict() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, repo) = seed_repository(&store).await;
    let new = new_component(repo.id, None, "app", Some("1"));
    let component = store.components.find_or_create(&new).await.unwrap();
    let removed = store
        .components
        .delete_if_only(component.id, &[], &WriteOptions::new())
        .await;
    assert!(removed.unwrap());
    let mut asset = new_asset(repo.id, "app-1.jar", blob(bs.id, 1));
    asset.component_id = Some(component.id);
    let refused = store
        .assets
        .publish_with(&asset, &WriteOptions::new())
        .await;
    assert!(
        matches!(refused, Err(MutationError::Store(StoreError::Conflict(_)))),
        "{refused:?}"
    );
    let path = store.assets.get_by_path(repo.id, "app-1.jar").await;
    assert!(path.unwrap().is_none());
}
