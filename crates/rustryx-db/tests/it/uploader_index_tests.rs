//! Deleting an account clears `created_by` of everything it uploaded: the foreign keys of
//! `components` and `assets` do it with one `UPDATE` each. Migration 0038 gives those updates
//! an index, so the delete does not read both tables from end to end.

use rustryx_core::model::WriteOptions;
use rustryx_core::ports::{AssetRepo, ComponentRepo, UserRemoval, UserRepo};
use sqlx::PgPool;

use crate::fixtures::{blob, new_asset, new_component, seed_repository, user};
use crate::support::TestDb;

/// The plan of the statement `ON DELETE SET NULL` runs for `table`, as the server runs it: a
/// prepared statement with a parameter and a plan that does not know its value. A partial index
/// is only of use when such a plan can take it. Sequential scans are priced out, so the size of
/// the table does not matter: without an index the plan is a sequential scan all the same.
async fn plan_of_the_foreign_key(pool: &PgPool, table: &str) -> String {
    let mut conn = pool.acquire().await.unwrap();
    for statement in [
        "SET enable_seqscan = off".to_owned(),
        "SET plan_cache_mode = force_generic_plan".to_owned(),
        format!(
            "PREPARE clear_{table}(uuid) AS UPDATE ONLY {table} SET created_by = NULL \
             WHERE $1 OPERATOR(pg_catalog.=) created_by"
        ),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
            .execute(&mut *conn)
            .await
            .unwrap();
    }
    let explain = format!("EXPLAIN EXECUTE clear_{table}('00000000-0000-0000-0000-000000000000')");
    let lines: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(explain))
        .persistent(false)
        .fetch_all(&mut *conn)
        .await
        .unwrap();
    // The settings above belong to this session: it does not go back to the pool.
    conn.close().await.unwrap();
    lines.join("\n")
}

#[tokio::test(flavor = "multi_thread")]
async fn clearing_the_uploader_of_a_deleted_account_goes_through_an_index() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    for (table, index) in [
        ("components", "ix_components_created_by"),
        ("assets", "ix_assets_created_by"),
    ] {
        let plan = plan_of_the_foreign_key(&pool, table).await;
        assert!(plan.contains(index), "{table}: {plan}");
        assert!(!plan.contains("Seq Scan"), "{table}: {plan}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_account_leaves_its_uploads_without_an_uploader() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (stored_in, repo) = seed_repository(&store).await;
    let leaves = user(&store).await;
    let stays = user(&store).await;
    for (name, uploader) in [("gone", leaves), ("kept", stays)] {
        let mut component = new_component(repo.id, None, name, Some("1"));
        component.created_by = Some(uploader);
        store.components.find_or_create(&component).await.unwrap();
        let mut asset = new_asset(repo.id, name, blob(stored_in.id, 10));
        asset.created_by = Some(uploader);
        let options = WriteOptions::new();
        store.assets.publish_with(&asset, &options).await.unwrap();
    }

    let removed = store.users.delete_seen(leaves, None).await.unwrap();
    assert!(matches!(removed, UserRemoval::Removed { .. }));

    for (name, uploader) in [("gone", None), ("kept", Some(stays))] {
        let component = new_component(repo.id, None, name, Some("1"));
        let component = store.components.find(&component).await.unwrap();
        assert_eq!(component.expect("the component stays").created_by, uploader);
        let asset = store.assets.get_by_path(repo.id, name).await.unwrap();
        assert_eq!(asset.expect("the file stays").created_by, uploader);
    }
}
