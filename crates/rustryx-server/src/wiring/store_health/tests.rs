use std::path::Path;

use rustryx_blob::EnvSecretResolver;
use rustryx_core::model::{BlobStoreDef, BlobStoreKind};
use rustryx_core::ports::BlobStoreRepo;
use rustryx_testkit::{FixedClock, MemStore};
use serde_json::{Value, json};
use time::macros::datetime;
use tokio::time::Instant;

use super::doubles::{Behaviour, FakeProbe};
use super::*;

const NOW: OffsetDateTime = datetime!(2026-12-06 06:00 UTC);

/// A health over a probe and a clock that the test drives.
struct Node {
    health: StoreHealth,
    probe: Arc<FakeProbe>,
    clock: FixedClock,
    id: BlobStoreId,
}

/// A node whose store `id` takes a probe as `behaviour` says.
fn node(behaviour: Behaviour) -> Node {
    let probe = Arc::new(FakeProbe::default());
    let clock = FixedClock::new(NOW);
    let id = BlobStoreId::generate();
    probe.set(id, behaviour);
    Node {
        health: StoreHealth::new(
            Arc::clone(&probe) as Arc<dyn StoreProbe>,
            Arc::new(clock.clone()),
        ),
        probe,
        clock,
        id,
    }
}

fn ok_at(at: OffsetDateTime) -> StoreReport {
    StoreReport {
        state: StoreState::Ok,
        checked_at: Some(at),
        last_error_code: None,
    }
}

fn unreachable_at(at: OffsetDateTime) -> StoreReport {
    StoreReport {
        state: StoreState::Unreachable,
        checked_at: Some(at),
        last_error_code: Some("blob_store_unavailable"),
    }
}

fn unknown(code: &'static str) -> StoreReport {
    StoreReport {
        state: StoreState::Unknown,
        checked_at: None,
        last_error_code: Some(code),
    }
}

#[tokio::test]
async fn a_store_that_answers_is_ok_and_one_that_fails_is_unreachable() {
    let up = node(Behaviour::Answers);
    assert_eq!(up.health.check(up.id).await, ok_at(NOW));
    let down = node(Behaviour::Fails);
    assert_eq!(down.health.check(down.id).await, unreachable_at(NOW));
}

#[tokio::test(start_paused = true)]
async fn a_store_that_never_answers_is_unreachable_after_the_timeout() {
    let node = node(Behaviour::Hangs);
    let started = Instant::now();
    assert_eq!(node.health.check(node.id).await, unreachable_at(NOW));
    assert_eq!(started.elapsed(), PROBE_TIMEOUT);
}

#[tokio::test]
async fn a_probe_that_panics_leaves_the_state_unknown() {
    let node = node(Behaviour::Panics);
    assert_eq!(node.health.check(node.id).await, unknown("internal_error"));
}

#[tokio::test]
async fn an_answer_is_kept_with_its_time_until_it_is_thirty_seconds_old() {
    let node = node(Behaviour::Answers);
    node.health.check(node.id).await;
    node.probe.set(node.id, Behaviour::Fails);

    node.clock.advance(Duration::from_secs(29));
    assert_eq!(node.health.check(node.id).await, ok_at(NOW));
    assert_eq!(node.probe.started(), 1);

    node.clock.advance(Duration::from_secs(1));
    let again = NOW + time::Duration::seconds(30);
    assert_eq!(node.health.check(node.id).await, unreachable_at(again));
    assert_eq!(node.probe.started(), 2);
}

#[tokio::test]
async fn must_not_keep_an_answer_from_the_future_when_the_clock_is_set_back() {
    let node = node(Behaviour::Answers);
    node.health.check(node.id).await;
    let earlier = NOW - time::Duration::hours(1);
    node.clock.set(earlier);
    assert_eq!(node.health.check(node.id).await, ok_at(earlier));
}

#[tokio::test]
async fn a_forgotten_store_is_probed_again_at_once() {
    let node = node(Behaviour::Answers);
    node.health.check(node.id).await;
    node.probe.set(node.id, Behaviour::Fails);
    node.health.forget(node.id);
    assert_eq!(node.health.check(node.id).await, unreachable_at(NOW));
}

#[tokio::test(start_paused = true)]
async fn stores_are_probed_at_the_same_time_and_answered_in_order() {
    let node = node(Behaviour::Hangs);
    let (up, hung) = (BlobStoreId::generate(), BlobStoreId::generate());
    node.probe.set(hung, Behaviour::Hangs);
    let started = Instant::now();
    let reports = node.health.check_all([node.id, up, hung]).await;
    assert_eq!(
        reports,
        [unreachable_at(NOW), ok_at(NOW), unreachable_at(NOW)]
    );
    assert_eq!(started.elapsed(), PROBE_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn must_not_start_a_second_probe_while_one_is_under_way() {
    let node = node(Behaviour::AnswersAfter(Duration::from_secs(1)));
    let reports = node.health.check_all([node.id, node.id, node.id]).await;
    assert_eq!(reports, [ok_at(NOW); 3]);
    assert_eq!(node.probe.started(), 1);
}

#[tokio::test(start_paused = true)]
async fn must_not_keep_the_answer_of_a_probe_that_was_under_way_when_the_store_changed() {
    let node = node(Behaviour::AnswersAfter(Duration::from_secs(1)));
    let change = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        node.probe.set(node.id, Behaviour::Fails);
        node.health.forget(node.id);
    };
    let (before, ()) = tokio::join!(node.health.check(node.id), change);
    assert_eq!(before, ok_at(NOW));
    assert_eq!(node.health.check(node.id).await, unreachable_at(NOW));
}

#[test]
fn a_report_is_written_in_the_shape_of_the_contract() {
    assert_eq!(
        json!([unreachable_at(NOW), StoreReport::UNCHECKED]),
        json!([
            {
                "state": "unreachable",
                "checked_at": "2026-12-06T06:00:00Z",
                "last_error_code": "blob_store_unavailable"
            },
            { "state": "unknown", "checked_at": null, "last_error_code": null }
        ])
    );
}

/// The report of the store `kind` with `config`, probed through the registry the node uses. The
/// second value is the store with the definitions.
async fn through_the_registry(kind: BlobStoreKind, config: Value) -> (StoreHealth, BlobStoreDef) {
    let definitions = MemStore::new();
    let def = BlobStoreDef::new(BlobStoreId::generate(), "main", kind, config, NOW);
    BlobStoreRepo::create(&definitions, &def)
        .await
        .expect("definition");
    let registry = BlobStoreRegistry::new(Arc::new(definitions), Arc::new(EnvSecretResolver));
    let clock = Arc::new(FixedClock::new(NOW));
    (StoreHealth::new(Arc::new(registry), clock), def)
}

fn local(path: &Path) -> Value {
    json!({ "path": path })
}

#[tokio::test]
async fn a_local_store_is_ok_until_its_directory_is_gone() {
    let dir = tempfile::tempdir().expect("directory");
    let root = dir.path().join("blobs");
    let (health, def) = through_the_registry(BlobStoreKind::Local, local(&root)).await;
    assert_eq!(health.check(def.id).await, ok_at(NOW));

    std::fs::remove_dir_all(&root).expect("remove");
    // The definition is unchanged, so only the answer is dropped, not the open store.
    health.slots.lock().expect("lock").clear();
    assert_eq!(health.check(def.id).await, unreachable_at(NOW));
}

#[tokio::test]
async fn a_store_that_cannot_be_opened_is_unreachable() {
    let dir = tempfile::tempdir().expect("directory");
    let file = dir.path().join("file");
    std::fs::write(&file, b"x").expect("write");
    let without_secret = json!({
        "bucket": "b",
        "region": "r",
        "access_key_id_ref": "RUSTRYX_TEST_NO_SUCH_KEY",
        "secret_access_key_ref": "RUSTRYX_TEST_NO_SUCH_SECRET"
    });
    for (kind, config) in [
        (BlobStoreKind::Local, local(&file.join("below"))),
        (BlobStoreKind::Local, json!({})),
        (BlobStoreKind::S3, without_secret),
        (BlobStoreKind::Azure, json!({})),
    ] {
        let context = format!("{kind:?} {config}");
        let (health, def) = through_the_registry(kind, config).await;
        assert_eq!(health.check(def.id).await, unreachable_at(NOW), "{context}");
    }
}

#[tokio::test]
async fn a_definition_that_cannot_be_read_says_nothing_about_the_store() {
    let definitions = MemStore::new();
    let registry =
        BlobStoreRegistry::new(Arc::new(definitions.clone()), Arc::new(EnvSecretResolver));
    let health = StoreHealth::new(Arc::new(registry), Arc::new(FixedClock::new(NOW)));
    let missing = health.check(BlobStoreId::generate()).await;
    assert_eq!(missing, unknown("not_found"));
    definitions.set_unavailable(true);
    let unread = health.check(BlobStoreId::generate()).await;
    assert_eq!(unread, unknown("store_unavailable"));
}

/// The registry holds the store it opened. Without dropping it, the new definition would be
/// answered with the health of the old one.
#[tokio::test]
async fn must_not_probe_the_old_configuration_of_a_forgotten_store() {
    let dir = tempfile::tempdir().expect("directory");
    let file = dir.path().join("file");
    std::fs::write(&file, b"x").expect("write");
    let definitions = MemStore::new();
    let mut def = BlobStoreDef::new(
        BlobStoreId::generate(),
        "main",
        BlobStoreKind::Local,
        local(&dir.path().join("blobs")),
        NOW,
    );
    BlobStoreRepo::create(&definitions, &def)
        .await
        .expect("create");
    let registry =
        BlobStoreRegistry::new(Arc::new(definitions.clone()), Arc::new(EnvSecretResolver));
    let health = StoreHealth::new(Arc::new(registry), Arc::new(FixedClock::new(NOW)));
    assert_eq!(health.check(def.id).await, ok_at(NOW));

    def.config = local(&file.join("below"));
    BlobStoreRepo::update(&definitions, &def, def.version)
        .await
        .expect("update");
    health.forget(def.id);
    assert_eq!(health.check(def.id).await, unreachable_at(NOW));
}
