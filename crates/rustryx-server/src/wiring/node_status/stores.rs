//! The blob stores on the node status page: whether they answer, and what they hold.

use rustryx_core::ports::BlobStoreRepo;
use serde_json::Value;
use sqlx::{PgPool, Row};

use super::{check, nonneg};
use crate::wiring::store_health::{StoreHealth, StoreReport, StoreState};

const STORES_PAGE: Option<&str> = Some("/admin/blob-stores");

/// One configured blob store, as far as the status page needs it.
#[derive(Debug, Clone)]
pub struct StoreFacts {
    /// Store name.
    pub name: String,
    /// What the store answered to its check.
    pub health: StoreReport,
    /// Hard quota, when one is set.
    pub quota_bytes: Option<u64>,
    /// Blobs in the metadata catalog. `None` when the count could not be read.
    pub blob_count: Option<u64>,
    /// Sum of catalogued blob sizes. `None` when the sum could not be read.
    pub used_bytes: Option<u64>,
}

/// The configured stores with their health and their catalogued size. `None` when the list
/// could not be read.
pub async fn read_stores(
    definitions: &dyn BlobStoreRepo,
    health: &StoreHealth,
    pool: &PgPool,
) -> Option<Vec<StoreFacts>> {
    let definitions = definitions.list().await.ok()?;
    let reports = health
        .check_all(definitions.iter().map(|store| store.id))
        .await;
    let mut stores: Vec<_> = definitions
        .into_iter()
        .zip(reports)
        .map(|(store, health)| StoreFacts {
            name: store.name,
            health,
            quota_bytes: store.quota_bytes,
            blob_count: None,
            used_bytes: None,
        })
        .collect();
    measure(pool, &mut stores).await;
    Some(stores)
}

/// Whether there is a store and every one of them passed its check.
pub(super) fn all_ok(stores: Option<&[StoreFacts]>) -> bool {
    stores.is_some_and(|stores| {
        !stores.is_empty()
            && stores
                .iter()
                .all(|store| store.health.state == StoreState::Ok)
    })
}

/// Whether the stores answer. The cause of a failure is in the log of the node, not here.
pub(super) fn health(stores: Option<&[StoreFacts]>) -> Value {
    let (status, severity, message, fix_hint) = match stores {
        None => (
            "unknown",
            "warning",
            "Blob stores could not be listed.".to_owned(),
            None,
        ),
        Some([]) => (
            "warning",
            "warning",
            "No blob store is configured.".to_owned(),
            Some("Create a blob store."),
        ),
        Some(stores) => measured_health(stores),
    };
    check(
        "blob_store_health",
        "Blob stores",
        status,
        severity,
        message,
        fix_hint,
        STORES_PAGE,
    )
}

type Verdict = (&'static str, &'static str, String, Option<&'static str>);

fn measured_health(stores: &[StoreFacts]) -> Verdict {
    let unreachable = names_in(stores, StoreState::Unreachable);
    let unknown = names_in(stores, StoreState::Unknown);
    let unchecked = format!("Could not be checked: {unknown}.");
    if !unreachable.is_empty() {
        let mut message = format!("Did not pass the health check: {unreachable}.");
        if !unknown.is_empty() {
            message = format!("{message} {unchecked}");
        }
        return (
            "error",
            "critical",
            message,
            Some("Check the directory or the bucket of the store and its credentials."),
        );
    }
    if !unknown.is_empty() {
        return ("unknown", "warning", unchecked, None);
    }
    let message = match stores {
        [store] => format!("{} passed its health check.", store.name),
        _ => format!("{} blob stores passed their health check.", stores.len()),
    };
    ("ok", "info", message, None)
}

fn names_in(stores: &[StoreFacts], state: StoreState) -> String {
    stores
        .iter()
        .filter(|store| store.health.state == state)
        .map(|store| store.name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Catalogued bytes against the hard quotas.
pub(super) fn quota(stores: Option<&[StoreFacts]>) -> Value {
    let Some(stores) = stores else {
        return check(
            "blob_store_quota",
            "Blob store quota",
            "unknown",
            "warning",
            "Quota could not be read.",
            None,
            STORES_PAGE,
        );
    };
    if stores.is_empty() {
        return check(
            "blob_store_quota",
            "Blob store quota",
            "ok",
            "info",
            "No blob store has a hard quota.",
            None,
            STORES_PAGE,
        );
    }
    let unmeasured = stores.iter().any(|store| store.used_bytes.is_none());
    if unmeasured {
        let limited = stores
            .iter()
            .filter(|store| store.quota_bytes.is_some())
            .count();
        let (status, message) = if limited == 0 {
            let message = match stores {
                [store] => format!("{} has no hard quota.", store.name),
                _ => "No blob store has a hard quota.".to_owned(),
            };
            ("ok", message)
        } else if limited == 1 {
            let name = stores
                .iter()
                .find(|store| store.quota_bytes.is_some())
                .map_or("A store", |store| store.name.as_str());
            (
                "unknown",
                format!("{name} has a hard quota. Usage has not been measured."),
            )
        } else {
            (
                "unknown",
                format!("{limited} stores have a hard quota. Usage has not been measured."),
            )
        };
        return check(
            "blob_store_quota",
            "Blob store quota",
            status,
            "info",
            message,
            None,
            STORES_PAGE,
        );
    }
    // At the limit the store already refuses every write, so that is not healthy either.
    let full = stores.iter().any(|store| {
        matches!((store.used_bytes, store.quota_bytes), (Some(used), Some(limit)) if used >= limit)
    });
    let message = stores.iter().map(quota_line).collect::<Vec<_>>().join(" ");
    check(
        "blob_store_quota",
        "Blob store quota",
        if full { "warning" } else { "ok" },
        if full { "warning" } else { "info" },
        message,
        full.then_some(
            "A store has reached its quota. Writes to it are refused, reads are still served.",
        ),
        STORES_PAGE,
    )
}

fn quota_line(store: &StoreFacts) -> String {
    let blobs = store.blob_count.unwrap_or(0);
    let used = store.used_bytes.unwrap_or(0);
    match store.quota_bytes {
        Some(limit) => {
            let free = limit.saturating_sub(used);
            format!(
                "{name}: {blobs} blobs, {used} bytes used, {free} bytes free of {limit}.",
                name = store.name
            )
        }
        None => format!(
            "{name}: {blobs} blobs, {used} bytes used. No hard quota.",
            name = store.name
        ),
    }
}

/// Fills blob counts from the catalog. A failed query leaves the counts unset.
async fn measure(pool: &PgPool, stores: &mut [StoreFacts]) {
    let rows = sqlx::query(
        "SELECT s.name, count(b.id) AS blobs, COALESCE(SUM(b.size_bytes), 0)::bigint AS used \
         FROM blob_stores s \
         LEFT JOIN blobs b ON b.blob_store_id = s.id \
         GROUP BY s.name",
    )
    .fetch_all(pool)
    .await;
    let Ok(rows) = rows else {
        return;
    };
    for row in rows {
        let Ok(name) = row.try_get::<String, _>("name") else {
            continue;
        };
        let Some(blobs) = nonneg(&row, "blobs") else {
            continue;
        };
        let Some(used) = nonneg(&row, "used") else {
            continue;
        };
        if let Some(store) = stores.iter_mut().find(|store| store.name == name) {
            store.blob_count = Some(blobs);
            store.used_bytes = Some(used);
        }
    }
}
