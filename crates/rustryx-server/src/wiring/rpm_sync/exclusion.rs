//! Writes the filter of a synchronization: the lists an administrator saves, and what a delete
//! leaves there, the path of the deleted package, so the next run does not fetch it again.
//!
//! Everyone with the delete right reaches the second, the first belongs to administrators. So a
//! delete adds the paths of packages only, and changes nothing else of the repository.

use rustryx_core::error::StoreError;
use rustryx_core::ids::RepositoryId;
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::RepositoryRepo;

use super::{PATTERN_LEN, glob_match, pattern_lists, syncable, write_patterns};

/// How often the configuration is read while others change it.
const ATTEMPTS: usize = 5;

/// After cached files are deleted, keep their paths out of the next synchronization.
/// A repository that is not an RPM, APT, or APK proxy is left unchanged.
pub(in crate::wiring) async fn remember_sync_exclusions(
    repositories: &dyn RepositoryRepo,
    id: RepositoryId,
    paths: &[&str],
) -> Result<(), StoreError> {
    edit_filter(repositories, id, |format, config| {
        for path in paths {
            if !is_index(format, path) {
                push_exclusion(config, path);
            }
        }
    })
    .await
    .map(|_| ())
}

/// Replaces both lists of the filter. `false` when the repository is gone.
pub(super) async fn replace_filter(
    repositories: &dyn RepositoryRepo,
    id: RepositoryId,
    include: &[String],
    exclude: &[String],
) -> Result<bool, StoreError> {
    edit_filter(repositories, id, |_, config| {
        write_patterns(config, include, exclude);
    })
    .await
}

/// Applies `edit` to the configuration of the format. `false` when there is no such repository,
/// or it has no filter.
///
/// Only that configuration is written, and only over the one that was read: an administrator who
/// saves the repository at the same time loses nothing.
async fn edit_filter(
    repositories: &dyn RepositoryRepo,
    id: RepositoryId,
    edit: impl Fn(RepoFormat, &mut serde_json::Value) + Send + Sync,
) -> Result<bool, StoreError> {
    for _ in 0..ATTEMPTS {
        let Some(repository) = repositories.get(id).await? else {
            return Ok(false);
        };
        if repository.repo_type != RepoType::Proxy || !syncable(repository.format) {
            return Ok(false);
        }
        let current = repository.format_config;
        let mut next = current.clone();
        edit(repository.format, &mut next);
        if next == current
            || repositories
                .replace_format_config(id, &current, &next)
                .await?
        {
            return Ok(true);
        }
    }
    Err(StoreError::Conflict(
        "the configuration of the repository keeps changing".to_owned(),
    ))
}

/// The files a synchronization reads to learn which packages there are. A run fails when one of
/// them is excluded, so a deleted copy is simply fetched again.
fn is_index(format: RepoFormat, path: &str) -> bool {
    let path = path.trim_start_matches('/');
    match format {
        RepoFormat::Rpm => path.split('/').any(|segment| segment == "repodata"),
        RepoFormat::Apt => path.starts_with("dists/"),
        RepoFormat::Apk => path.rsplit('/').next() == Some("APKINDEX.tar.gz"),
        _ => false,
    }
}

/// A path already covered by a pattern is not repeated. The patterns have no escape, so a `*` in
/// the name of a file is stored as `?`: any one character, not any number of them.
fn push_exclusion(config: &mut serde_json::Value, path: &str) {
    let path = path.trim().trim_start_matches('/');
    if path.is_empty() || path.len() > PATTERN_LEN || path.chars().any(char::is_control) {
        return;
    }
    let (include, mut exclude) = pattern_lists(config);
    if exclude.iter().any(|pattern| glob_match(pattern, path)) {
        return;
    }
    exclude.push(path.replace('*', "?"));
    write_patterns(config, &include, &exclude);
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use rustryx_core::model::Repository;
    use rustryx_core::names::RepoName;
    use rustryx_testkit::MemStore;
    use rustryx_testkit::fixtures::repository;
    use serde_json::{Value, json};

    use super::*;

    /// Another writer changes the repository right after every read, `left` times.
    struct Busy {
        store: MemStore,
        left: std::sync::Mutex<usize>,
    }

    #[async_trait]
    impl RepositoryRepo for Busy {
        async fn create(&self, repository: &Repository) -> Result<(), StoreError> {
            RepositoryRepo::create(&self.store, repository).await
        }
        async fn get(&self, id: RepositoryId) -> Result<Option<Repository>, StoreError> {
            let read = RepositoryRepo::get(&self.store, id).await?;
            let turn = {
                let mut left = self.left.lock().expect("lock");
                let turn = *left;
                *left = turn.saturating_sub(1);
                turn
            };
            if turn > 0
                && let Some(mut other) = read.clone()
            {
                other.online = false;
                other.format_config["turn"] = json!(turn);
                RepositoryRepo::update(&self.store, &other).await?;
            }
            Ok(read)
        }
        async fn get_by_name(&self, name: &RepoName) -> Result<Option<Repository>, StoreError> {
            RepositoryRepo::get_by_name(&self.store, name).await
        }
        async fn list(&self) -> Result<Vec<Repository>, StoreError> {
            RepositoryRepo::list(&self.store).await
        }
        async fn update(&self, repository: &Repository) -> Result<(), StoreError> {
            RepositoryRepo::update(&self.store, repository).await
        }
        async fn replace_format_config(
            &self,
            id: RepositoryId,
            expected: &Value,
            next: &Value,
        ) -> Result<bool, StoreError> {
            RepositoryRepo::replace_format_config(&self.store, id, expected, next).await
        }
        async fn delete(&self, id: RepositoryId) -> Result<(), StoreError> {
            RepositoryRepo::delete(&self.store, id).await
        }
    }

    async fn busy_proxy(turns: usize) -> (Busy, RepositoryId) {
        let store = MemStore::with_builtin_roles().with_default_blob_store();
        let proxy = repository("rpm-proxy", RepoFormat::Rpm, RepoType::Proxy);
        RepositoryRepo::create(&store, &proxy)
            .await
            .expect("create");
        let left = std::sync::Mutex::new(turns);
        (Busy { store, left }, proxy.id)
    }

    async fn stored(busy: &Busy, id: RepositoryId) -> Repository {
        let after = RepositoryRepo::get(&busy.store, id).await.expect("read");
        after.expect("repository")
    }

    async fn excluded_while_busy(turns: usize) -> (Result<(), StoreError>, Repository) {
        let (busy, id) = busy_proxy(turns).await;
        let done = remember_sync_exclusions(&busy, id, &["pool/a.rpm", "pool/b.rpm"]).await;
        (done, stored(&busy, id).await)
    }

    #[tokio::test]
    async fn must_not_undo_a_change_of_the_settings_when_the_filter_is_saved() {
        let (busy, id) = busy_proxy(1).await;
        let (include, exclude) = (["*.rpm".to_owned()], ["*debug*".to_owned()]);
        let done = replace_filter(&busy, id, &include, &exclude).await;
        assert!(done.expect("stored"));
        let after = stored(&busy, id).await;
        assert!(!after.online, "the change of the settings stays");
        assert_eq!(
            after.format_config,
            json!({"turn": 1, "sync_include": ["*.rpm"], "sync_exclude": ["*debug*"]})
        );
        let gone = replace_filter(&busy, RepositoryId::generate(), &include, &exclude).await;
        assert!(!gone.expect("answer"));
    }

    #[tokio::test]
    async fn must_not_undo_a_change_an_administrator_saves_at_the_same_time() {
        let (done, after) = excluded_while_busy(2).await;
        done.expect("stored");
        assert!(!after.online, "the change of the administrator stays");
        assert_eq!(after.format_config["turn"], 1);
        let exclude = &after.format_config["sync_exclude"];
        assert_eq!(*exclude, json!(["pool/a.rpm", "pool/b.rpm"]));
    }

    #[tokio::test]
    async fn a_configuration_that_never_rests_is_an_error() {
        let (done, after) = excluded_while_busy(1000).await;
        assert!(matches!(done, Err(StoreError::Conflict(_))), "{done:?}");
        assert!(after.format_config.get("sync_exclude").is_none());
    }

    #[test]
    fn a_deleted_path_is_stored_once_and_a_covered_path_is_not_repeated() {
        let mut config = json!({ "distribution": "stable" });
        push_exclusion(&mut config, "/x86_64/foo.rpm");
        push_exclusion(&mut config, "x86_64/foo.rpm");
        push_exclusion(&mut config, "x86_64/bar.rpm");
        assert_eq!(
            config["sync_exclude"],
            json!(["x86_64/foo.rpm", "x86_64/bar.rpm"])
        );
        assert_eq!(config["distribution"], "stable");
        let mut covered = json!({ "sync_exclude": ["*.rpm"] });
        push_exclusion(&mut covered, "a/b.rpm");
        assert_eq!(covered["sync_exclude"], json!(["*.rpm"]));
    }

    #[test]
    fn must_not_turn_the_name_of_a_file_into_a_wide_pattern() {
        let mut config = json!({});
        push_exclusion(&mut config, "pool/**");
        let (_, exclude) = pattern_lists(&config);
        assert!(glob_match(&exclude[0], "pool/**"), "the file itself");
        assert!(!glob_match(&exclude[0], "pool/other.rpm"));
    }

    #[test]
    fn an_index_is_told_from_a_package() {
        for (format, index, package) in [
            (RepoFormat::Rpm, "repodata/repomd.xml", "pool/a.rpm"),
            (RepoFormat::Rpm, "9/os/repodata/x.xml.gz", "repodata-1.rpm"),
            (RepoFormat::Apt, "dists/stable/Release", "pool/dists/a.deb"),
            (
                RepoFormat::Apk,
                "x86_64/APKINDEX.tar.gz",
                "x86_64/curl-8.apk",
            ),
        ] {
            assert!(is_index(format, index), "{index}");
            assert!(!is_index(format, package), "{package}");
        }
    }
}
