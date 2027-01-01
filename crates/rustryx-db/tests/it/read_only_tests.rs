//! STO-02: the migration installs `RX007`. These tests do not create the trigger.

use rustryx_core::StoreError;
use rustryx_core::error::{MutationError, PolicyViolation};
use rustryx_core::model::WriteOptions;
use rustryx_core::ports::{AssetRepo, ComponentRepo, SystemConfigRepo};
use rustryx_core::settings::ReadOnlyState;
use serde_json::json;

use crate::fixtures::{blob, new_asset, new_component, publish, seed_repository};
use crate::support::{TestDb, sqlstate};

async fn freeze(store: &rustryx_db::PgStore, value: serde_json::Value) {
    store
        .system_config
        .put("system.read_only", &value, &[], None, None)
        .await
        .unwrap();
}

fn typed(err: MutationError) -> PolicyViolation {
    match err {
        MutationError::Violation(violation) => violation,
        other => panic!("expected a violation, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_write_assets_or_components_when_the_migrated_guard_sees_read_only() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, repo) = seed_repository(&store).await;
    publish(&store, repo.id, bs.id, "kept").await;
    let component = store
        .components
        .find_or_create(&new_component(repo.id, None, "lib", Some("1")))
        .await
        .unwrap();

    freeze(
        &store,
        json!({"enabled": true, "reason": "backup", "set_by": null, "set_at": null}),
    )
    .await;

    let publish_err = store
        .assets
        .publish_with(
            &new_asset(repo.id, "brand-new", blob(bs.id, 4)),
            &WriteOptions::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(typed(publish_err), PolicyViolation::ReadOnly);

    let overwrite = store
        .assets
        .publish_with(
            &new_asset(repo.id, "kept", blob(bs.id, 8)),
            &WriteOptions::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(typed(overwrite), PolicyViolation::ReadOnly);

    let delete = store
        .assets
        .delete_by_path_checked(repo.id, "kept", &WriteOptions::new())
        .await
        .unwrap_err();
    assert_eq!(typed(delete), PolicyViolation::ReadOnly);

    let created = store
        .components
        .find_or_create(&new_component(repo.id, None, "other", Some("2")))
        .await
        .unwrap_err();
    assert!(
        matches!(&created, StoreError::Conflict(text) if text == "read only mode"),
        "{created:?}"
    );

    let delete_component = store
        .components
        .delete_checked(component.id, &WriteOptions::new())
        .await
        .unwrap_err();
    assert_eq!(typed(delete_component), PolicyViolation::ReadOnly);

    assert!(
        store
            .assets
            .get_by_path(repo.id, "kept")
            .await
            .unwrap()
            .is_some(),
        "a refused write must leave the stored file"
    );

    freeze(
        &store,
        json!({"enabled": false, "reason": "", "set_by": null, "set_at": null}),
    )
    .await;
    store
        .assets
        .publish_with(
            &new_asset(repo.id, "brand-new", blob(bs.id, 4)),
            &WriteOptions::new(),
        )
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_let_raw_sql_bypass_the_read_only_guard() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, repo) = seed_repository(&store).await;
    publish(&store, repo.id, bs.id, "kept").await;
    freeze(
        &store,
        json!({"enabled": true, "reason": "backup", "set_by": null, "set_at": null}),
    )
    .await;

    let pool = db.pool().await;
    let insert = sqlx::query(
        "INSERT INTO assets (id, repository_id, path, blob_id, content_type) \
         SELECT gen_random_uuid(), $1, 'raw-sql', blob_id, 'text/plain' \
           FROM assets WHERE repository_id = $1 AND path = 'kept'",
    )
    .bind(repo.id.as_uuid())
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&insert), "RX007");

    let kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM assets WHERE repository_id = $1 AND path = 'kept'",
    )
    .bind(repo.id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(kept, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unparsable_read_only_flag_counts_as_frozen() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, repo) = seed_repository(&store).await;
    freeze(&store, json!("no")).await;

    let err = store
        .assets
        .publish_with(
            &new_asset(repo.id, "x", blob(bs.id, 1)),
            &WriteOptions::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(typed(err), PolicyViolation::ReadOnly);

    freeze(
        &store,
        json!({"enabled": false, "reason": "", "set_by": null, "set_at": "2020-01-01"}),
    )
    .await;
    let date_only = store
        .assets
        .publish_with(
            &new_asset(repo.id, "y", blob(bs.id, 1)),
            &WriteOptions::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(typed(date_only), PolicyViolation::ReadOnly);
}

/// SQL must freeze every value that `ReadOnlyState` refuses. The reverse, SQL
/// freezing a value Rust accepts, stays allowed: it refuses a write the API
/// would still show as open.
#[tokio::test(flavor = "multi_thread")]
async fn sql_frozen_matches_read_only_state_on_a_table_of_values() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let pool = db.pool().await;
    let values = [
        json!({}),
        json!({"enabled": false}),
        json!({"enabled": true, "reason": "backup", "set_by": null, "set_at": null}),
        json!({"enabled": false, "reason": "", "set_by": null, "set_at": null}),
        json!({"enabled": false, "set_at": "2020-01-01T00:00:00Z"}),
        json!({"enabled": false, "set_at": "2020-01-01T23:59:59Z"}),
        json!({"enabled": false, "set_at": "2020-01-01T12:30:00.123Z"}),
        json!({"enabled": false, "set_at": "2020-01-01T12:30:00+00:00"}),
        json!({"enabled": false, "set_at": "2020-01-01T12:30:00+05:30"}),
        json!({"enabled": false, "set_at": "2020-01-01T12:30:00-08:00"}),
        json!({"enabled": true, "set_at": "2020-01-01T12:30:00Z"}),
        json!({"enabled": false, "set_by": "550e8400-e29b-41d4-a716-446655440000"}),
        json!("no"),
        json!([]),
        json!(true),
        json!({"enabled": "false"}),
        json!({"enabled": false, "extra": 1}),
        json!({"enabled": false, "reason": 1}),
        json!({"enabled": false, "set_by": "not-a-uuid"}),
        json!({"enabled": false, "set_at": "2020-01-01"}),
        json!({"enabled": false, "set_at": "2020-01-01T24:00:00Z"}),
        json!({"enabled": false, "set_at": "2020-01-01T12:30:60Z"}),
        json!({"enabled": false, "set_at": "2020-01-01T12:60:00Z"}),
        json!({"enabled": false, "set_at": "2020-13-01T12:00:00Z"}),
        json!({"enabled": false, "set_at": "yesterday"}),
        json!({"enabled": false, "set_at": 1}),
        json!({"enabled": false, "set_at": "2020-01-01T12:30:00+24:00"}),
        json!({"enabled": false, "set_at": "2020-01-01T12:30:00+00:60"}),
        json!({"enabled": false, "set_by": "550e8400e29b41d4a716446655440000"}),
        json!({"enabled": false, "set_at": "2020-01-01t12:30:00Z"}),
        json!({"enabled": false, "set_at": "2020-01-01T12:30:00z"}),
        json!({"enabled": false, "set_by": "{550e8400-e29b-41d4-a716-446655440000}"}),
    ];

    for value in values {
        freeze(&store, value.clone()).await;
        let sql: bool = sqlx::query_scalar("SELECT rx_read_only_frozen()")
            .fetch_one(&pool)
            .await
            .unwrap();
        let parsed = serde_json::from_value::<ReadOnlyState>(value.clone());
        let rust_frozen = parsed.as_ref().map(|state| state.enabled).unwrap_or(true);
        assert!(
            sql || !rust_frozen,
            "{value}: SQL returned false while ReadOnlyState treats the flag as frozen"
        );
        if value == json!({"enabled": false, "set_at": "2020-01-01T24:00:00Z"})
            || value == json!({"enabled": false, "set_at": "2020-01-01T12:30:60Z"})
        {
            assert!(
                parsed.is_err(),
                "{value}: ReadOnlyState must refuse this timestamp"
            );
            assert!(sql, "{value}: SQL must freeze this timestamp");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn reads_and_download_stamps_keep_working_in_read_only_mode() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (bs, repo) = seed_repository(&store).await;
    let asset_id = publish(&store, repo.id, bs.id, "kept").await;
    freeze(
        &store,
        json!({"enabled": true, "reason": "backup", "set_by": null, "set_at": null}),
    )
    .await;

    let stored = store
        .assets
        .get_by_path(repo.id, "kept")
        .await
        .unwrap()
        .expect("stored");
    assert_eq!(stored.id, asset_id);

    sqlx::query("UPDATE assets SET last_downloaded_at = now() WHERE id = $1")
        .bind(asset_id.as_uuid())
        .execute(&db.pool().await)
        .await
        .unwrap();
}
