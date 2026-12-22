//! The runtime write freeze, `system.read_only`.
//!
//! The store already refuses writes while the flag is on. Callers that tell an operator
//! whether the registry accepts writes read the same row, so the status cannot stay "writes
//! are open" after the freeze.

use rustryx_core::StoreError;
use rustryx_core::ports::{SecretView, SystemConfigRepo};
use rustryx_core::settings::ReadOnlyState;

/// The `system_config` key the guards and the status page share.
pub const READ_ONLY_KEY: &str = "system.read_only";

/// The current write freeze.
///
/// A missing row means writes are open. A value that does not parse is reported as frozen:
/// an unreadable flag must not be shown as "writes are open".
///
/// # Errors
/// Returns the store error when the row cannot be read.
pub async fn read_only_state(config: &dyn SystemConfigRepo) -> Result<ReadOnlyState, StoreError> {
    let Some(entry) = config.get(READ_ONLY_KEY, SecretView::Mask).await? else {
        return Ok(ReadOnlyState::default());
    };
    Ok(
        serde_json::from_value(entry.value).unwrap_or(ReadOnlyState {
            enabled: true,
            reason: "The read only flag could not be read.".to_owned(),
            ..ReadOnlyState::default()
        }),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustryx_core::ports::{SecretView, SystemConfigRepo};
    use rustryx_testkit::MemStore;

    use super::{READ_ONLY_KEY, read_only_state};

    #[tokio::test]
    async fn a_missing_row_means_writes_are_open() {
        let store = MemStore::new();
        let state = read_only_state(&store).await.expect("read");
        assert!(!state.enabled);
        assert!(state.reason.is_empty());
    }

    #[tokio::test]
    async fn the_flag_the_store_guards_use_is_the_flag_the_status_reads() {
        let store = MemStore::new();
        store.set_read_only(true, "backup").expect("freeze");
        let state = read_only_state(&store).await.expect("read");
        assert!(state.enabled);
        assert_eq!(state.reason, "backup");
    }

    #[tokio::test]
    async fn an_unreadable_flag_is_reported_as_frozen() {
        let store = MemStore::new();
        let config: Arc<dyn SystemConfigRepo> = Arc::new(store.clone());
        config
            .put(READ_ONLY_KEY, &serde_json::json!("no"), &[], None, None)
            .await
            .expect("write");
        let state = read_only_state(config.as_ref()).await.expect("read");
        assert!(state.enabled);
        let stored = config
            .get(READ_ONLY_KEY, SecretView::Mask)
            .await
            .expect("read back")
            .expect("row");
        assert_eq!(stored.value, serde_json::json!("no"));
    }
}
