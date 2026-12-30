//! The version of a repository row: who moves it, and who cannot.

use rustryx_core::Secret;
use rustryx_core::audit::ActorRef;
use rustryx_core::ids::{ProjectId, RepositoryId};
use rustryx_core::model::{ProxyConfig, RepoType, Repository, UpstreamAuth};
use rustryx_core::ports::{ProjectRepo, QuotaRepo, RepositoryRepo};
use rustryx_core::quota::QuotaScope;
use rustryx_db::PgStore;
use rustryx_db::repos::PgProjectRepo;
use rustryx_db::repos::quota::PgQuotaRepo;

use crate::fixtures::{hosted_repository, now, seed_repository, unique};
use crate::support::TestDb;

async fn version(store: &PgStore, id: RepositoryId) -> i64 {
    let repository = store.repositories.get(id).await.unwrap().unwrap();
    repository.version
}

async fn execute(store: &PgStore, sql: &'static str, id: RepositoryId) {
    sqlx::query(sql)
        .bind(id.as_uuid())
        .execute(store.pool())
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn every_change_of_the_row_moves_the_version_and_an_equal_write_does_not() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (_, mut repo) = seed_repository(&store).await;
    assert_eq!(version(&store, repo.id).await, 1, "a new row");

    repo.online = false;
    store.repositories.update(&repo).await.unwrap();
    assert_eq!(version(&store, repo.id).await, 2);

    repo.updated_at = now() + time::Duration::hours(1);
    store.repositories.update(&repo).await.unwrap();
    let same = store.repositories.get(repo.id).await.unwrap().unwrap();
    assert_eq!(same.version, 2, "only the time of the write differs");
    assert_eq!(same.updated_at, repo.updated_at, "which is still stored");

    let next = serde_json::json!({ "layout": "strict" });
    let replaced = store
        .repositories
        .replace_format_config(repo.id, &repo.format_config, &next);
    assert!(replaced.await.unwrap());
    assert_eq!(version(&store, repo.id).await, 3);

    PgQuotaRepo::new(store.pool().clone())
        .set_limit(
            QuotaScope::Repository(repo.id),
            Some(10),
            80,
            None,
            &ActorRef::system("test"),
        )
        .await
        .unwrap();
    assert_eq!(version(&store, repo.id).await, 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_take_a_version_from_a_writer() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (_, repo) = seed_repository(&store).await;
    let forged = "UPDATE repositories SET version = 70 WHERE id = $1";
    execute(&store, forged, repo.id).await;
    assert_eq!(version(&store, repo.id).await, 1);
    let forged = "UPDATE repositories SET version = 70, online = false WHERE id = $1";
    execute(&store, forged, repo.id).await;
    assert_eq!(version(&store, repo.id).await, 2);
}

/// The trigger runs after `repositories_project_sync`: what that one overrules is no change, and
/// what it changes is one.
#[tokio::test(flavor = "multi_thread")]
async fn joining_a_project_and_its_visibility_move_the_version() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (_, repo) = seed_repository(&store).await;
    let project = ProjectId::generate();
    sqlx::query("INSERT INTO projects (id, name, visibility) VALUES ($1, $2, 'private')")
        .bind(project.as_uuid())
        .bind(unique("team"))
        .execute(store.pool())
        .await
        .unwrap();
    let projects = PgProjectRepo::new(store.pool().clone());
    projects.attach_repository(project, repo.id).await.unwrap();
    assert_eq!(version(&store, repo.id).await, 2);

    let overruled = "UPDATE repositories SET allow_anonymous = true WHERE id = $1";
    execute(&store, overruled, repo.id).await;
    assert_eq!(version(&store, repo.id).await, 2, "the project decides");

    sqlx::query("UPDATE projects SET visibility = 'public' WHERE id = $1")
        .bind(project.as_uuid())
        .execute(store.pool())
        .await
        .unwrap();
    let shared = store.repositories.get(repo.id).await.unwrap().unwrap();
    assert!(shared.allow_anonymous);
    assert_eq!(shared.version, 3);

    projects.detach_repository(repo.id).await.unwrap();
    assert_eq!(version(&store, repo.id).await, 4);
}

fn auth(username: &str, password: &str) -> Option<UpstreamAuth> {
    Some(UpstreamAuth {
        username: username.to_owned(),
        password: Secret::new(password),
    })
}

fn with_auth(repository: &Repository, auth: Option<UpstreamAuth>) -> Repository {
    let mut next = repository.clone();
    if let Some(proxy) = next.proxy.as_mut() {
        proxy.auth = auth;
    }
    next
}

/// Sealing gives another text each time. A checked update that leaves the password alone keeps
/// the stored one, so it is no change; the older update seals again and is one.
#[tokio::test(flavor = "multi_thread")]
async fn a_checked_update_with_the_same_password_changes_nothing() {
    let db = TestDb::new().await;
    let store = db.store().await;
    let (blob_store, _) = seed_repository(&store).await;
    let mut proxy = hosted_repository(&unique("proxy"), blob_store.id);
    proxy.repo_type = RepoType::Proxy;
    let mut config = ProxyConfig::new("https://repo.example.org/maven2");
    config.auth = auth("svc", "upstream-password");
    config.bandwidth_limit_kbps = Some(100);
    config.namespace_allowlist = vec!["library/*".to_owned()];
    config.registry_id = Some(rustryx_core::ids::RegistryId::generate());
    config.ca_certificate_ids = vec![rustryx_core::ids::TrustedCertificateId::generate()];
    proxy.proxy = Some(config.clone());
    let created = store.repositories.create_checked(&proxy).await.unwrap();
    assert_eq!(created.version, 1);

    let same = store
        .repositories
        .update_checked(&created, 1)
        .await
        .unwrap();
    assert_eq!(same.version, 1);

    let renamed = with_auth(&same, auth("other", "upstream-password"));
    let renamed = store
        .repositories
        .update_checked(&renamed, 1)
        .await
        .unwrap();
    assert_eq!(renamed.version, 2);
    let kept = renamed.proxy.clone().unwrap();
    let kept_auth = kept.auth.unwrap();
    assert_eq!(kept_auth.username, "other");
    assert_eq!(kept_auth.password.expose(), "upstream-password");
    assert_eq!(kept.registry_id, config.registry_id);
    assert_eq!(kept.ca_certificate_ids, config.ca_certificate_ids);
    assert_eq!(kept.namespace_allowlist, config.namespace_allowlist);
    assert_eq!(kept.bandwidth_limit_kbps, Some(100));

    let other = with_auth(&renamed, auth("other", "new-password"));
    let other = store.repositories.update_checked(&other, 2).await.unwrap();
    assert_eq!(other.version, 3);
    let password = other.proxy.unwrap().auth.unwrap().password;
    assert_eq!(password.expose(), "new-password");
}
