//! Projects: create, visibility filter, counts and size, the visibility sync of attached
//! repositories, attach and detach, delete, and the quota set when a project is created.

use rustryx_core::StoreError;
use rustryx_core::audit::ActorRef;
use rustryx_core::identity::IdpProvider;
use rustryx_core::ids::{ProjectId, ProjectMemberId, RepositoryId, UserId};
use rustryx_core::ports::{
    PageRequest, ProjectMemberRepo, ProjectRepo, ProjectSummary, ProjectVisibilityFilter, QuotaRepo,
};
use rustryx_core::project::{
    Project, ProjectMember, ProjectName, ProjectRole, ProjectSubject, ProjectVisibility,
};
use rustryx_core::quota::QuotaScope;
use rustryx_db::repos::project::PgProjectRepo;
use rustryx_db::repos::project_member::PgProjectMemberRepo;
use rustryx_db::repos::quota::PgQuotaRepo;
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::support::TestDb;

fn page(limit: u32) -> PageRequest {
    PageRequest { limit, after: None }
}

fn project(name: &str, visibility: ProjectVisibility) -> Project {
    let mut project = Project::new(
        ProjectId::generate(),
        ProjectName::parse(name).unwrap(),
        OffsetDateTime::now_utc(),
    );
    project.visibility = visibility;
    project
}

async fn insert_user(pool: &PgPool, username: &str) -> UserId {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO users (id, username, source) VALUES ($1, $2, 'local')")
        .bind(id)
        .bind(username)
        .execute(pool)
        .await
        .unwrap();
    UserId::from_uuid(id)
}

async fn insert_store(pool: &PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO blob_stores (id, name, kind, config) VALUES ($1, 'p', 'local', '{}')")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    id
}

async fn insert_repository(pool: &PgPool, store: Uuid, name: &str, repo_type: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO repositories (id, name, format, repo_type, blob_store_id, write_policy, \
         allow_anonymous, format_config, proxy_config) \
         VALUES ($1, $2, 'raw', $3, $4, 'allow', true, '{}', $5)",
    )
    .bind(id)
    .bind(name)
    .bind(repo_type)
    .bind(store)
    .bind((repo_type == "proxy").then(|| serde_json::json!({"remote_url": "https://example.org/"})))
    .execute(pool)
    .await
    .unwrap();
    id
}

/// One component and one asset pointing at a blob of `size` bytes (a new blob unless given).
async fn insert_asset(
    pool: &PgPool,
    store: Uuid,
    repository: Uuid,
    path: &str,
    blob: Option<Uuid>,
    size: i64,
) -> Uuid {
    let blob = if let Some(blob) = blob {
        blob
    } else {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO blobs (id, blob_store_id, key, size_bytes, sha1, sha256, md5) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(store)
        .bind(id.to_string())
        .bind(size)
        .bind("0".repeat(40))
        .bind("0".repeat(64))
        .bind("0".repeat(32))
        .execute(pool)
        .await
        .unwrap();
        id
    };
    let component = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO components (id, repository_id, format, name, version) \
         VALUES ($1, $2, 'raw', $3, '1')",
    )
    .bind(component)
    .bind(repository)
    .bind(path)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO assets (id, repository_id, component_id, path, blob_id, content_type) \
         VALUES ($1, $2, $3, $4, $5, 'application/octet-stream')",
    )
    .bind(Uuid::now_v7())
    .bind(repository)
    .bind(component)
    .bind(path)
    .bind(blob)
    .execute(pool)
    .await
    .unwrap();
    blob
}

async fn allow_anonymous(pool: &PgPool, repository: Uuid) -> bool {
    sqlx::query_scalar("SELECT allow_anonymous FROM repositories WHERE id = $1")
        .bind(repository)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn names(items: &[ProjectSummary]) -> Vec<&str> {
    items.iter().map(|s| s.project.name.as_str()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn create_reads_back_and_refuses_a_taken_name() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let ada = insert_user(&pool, "ada").await;
    let repo = PgProjectRepo::new(pool.clone());
    let mut created = project("payments", ProjectVisibility::Public);
    created.description = "Payments team".to_owned();
    created.created_by = Some(ada);
    repo.create(&created, Some(ada)).await.unwrap();

    let read = repo.get(created.id).await.unwrap().expect("by id");
    assert_eq!(read.name.as_str(), "payments");
    assert_eq!(read.description, "Payments team");
    assert_eq!(read.visibility, ProjectVisibility::Public);
    assert_eq!(read.created_by, Some(ada));
    assert_eq!(read.version, 1);
    let by_name = repo
        .get_by_name(&ProjectName::parse("payments").unwrap())
        .await
        .unwrap()
        .expect("by name");
    assert_eq!(by_name.id, created.id);

    let members = PgProjectMemberRepo::new(pool)
        .list(created.id, &page(10))
        .await
        .unwrap();
    assert_eq!(members.items.len(), 1, "the first admin is added with it");
    assert_eq!(members.items[0].role, ProjectRole::ProjectAdmin);

    let clash = repo
        .create(&project("payments", ProjectVisibility::Private), None)
        .await
        .unwrap_err();
    assert!(matches!(clash, StoreError::Conflict(_)), "{clash}");
}

#[tokio::test(flavor = "multi_thread")]
async fn list_shows_public_projects_and_those_with_a_role() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let ada = insert_user(&pool, "ada").await;
    let bob = insert_user(&pool, "bob").await;
    let repo = PgProjectRepo::new(pool.clone());
    let members = PgProjectMemberRepo::new(pool);
    let open = project("open", ProjectVisibility::Public);
    let direct = project("direct", ProjectVisibility::Private);
    let grouped = project("grouped", ProjectVisibility::Private);
    let hidden = project("hidden", ProjectVisibility::Private);
    for p in [&open, &direct, &grouped, &hidden] {
        repo.create(p, None).await.unwrap();
    }
    members
        .add(&ProjectMember::new(
            ProjectMemberId::generate(),
            direct.id,
            ProjectSubject::User { user_id: ada },
            ProjectRole::Guest,
            OffsetDateTime::now_utc(),
        ))
        .await
        .unwrap();
    members
        .add(&ProjectMember::new(
            ProjectMemberId::generate(),
            grouped.id,
            ProjectSubject::Group {
                provider: IdpProvider::Oidc,
                external_group: "/teams/ops".to_owned(),
            },
            ProjectRole::Developer,
            OffsetDateTime::now_utc(),
        ))
        .await
        .unwrap();

    let all = repo
        .list_visible(&ProjectVisibilityFilter::All, None, &page(10))
        .await
        .unwrap();
    assert_eq!(names(&all.items), ["direct", "grouped", "hidden", "open"]);
    let public = repo
        .list_visible(&ProjectVisibilityFilter::PublicOnly, None, &page(10))
        .await
        .unwrap();
    assert_eq!(names(&public.items), ["open"]);
    let ada_sees = repo
        .list_visible(
            &ProjectVisibilityFilter::Member {
                user_id: Some(ada),
                provider: None,
                groups: vec!["/teams/ops".to_owned()],
            },
            None,
            &page(10),
        )
        .await
        .unwrap();
    assert_eq!(
        names(&ada_sees.items),
        ["direct", "open"],
        "groups without their provider do not count"
    );
    let bob_sees = repo
        .list_visible(
            &ProjectVisibilityFilter::Member {
                user_id: Some(bob),
                provider: Some(IdpProvider::Oidc),
                groups: vec!["/teams/ops".to_owned()],
            },
            None,
            &page(10),
        )
        .await
        .unwrap();
    assert_eq!(names(&bob_sees.items), ["grouped", "open"]);
    let ldap = repo
        .list_visible(
            &ProjectVisibilityFilter::Member {
                user_id: Some(bob),
                provider: Some(IdpProvider::Ldap),
                groups: vec!["/teams/ops".to_owned()],
            },
            None,
            &page(10),
        )
        .await
        .unwrap();
    assert_eq!(names(&ldap.items), ["open"], "the provider must match too");

    let searched = repo
        .list_visible(&ProjectVisibilityFilter::All, Some("ROUP"), &page(10))
        .await
        .unwrap();
    assert_eq!(names(&searched.items), ["grouped"]);
    let wildcard = repo
        .list_visible(&ProjectVisibilityFilter::All, Some("%"), &page(10))
        .await
        .unwrap();
    assert!(wildcard.items.is_empty(), "the term is matched literally");

    let first = repo
        .list_visible(&ProjectVisibilityFilter::All, None, &page(3))
        .await
        .unwrap();
    assert_eq!(names(&first.items), ["direct", "grouped", "hidden"]);
    let next = PageRequest {
        limit: 3,
        after: first.next.clone(),
    };
    let second = repo
        .list_visible(&ProjectVisibilityFilter::All, None, &next)
        .await
        .unwrap();
    assert_eq!(names(&second.items), ["open"]);
    assert!(second.next.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_summary_counts_repositories_members_and_distinct_bytes_without_a_quota() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let ada = insert_user(&pool, "ada").await;
    let store = insert_store(&pool).await;
    let repo = PgProjectRepo::new(pool.clone());
    let libs = project("libs", ProjectVisibility::Private);
    repo.create(&libs, Some(ada)).await.unwrap();
    let hosted = insert_repository(&pool, store, "libs-hosted", "hosted").await;
    let proxy = insert_repository(&pool, store, "libs-proxy", "proxy").await;
    let outside = insert_repository(&pool, store, "outside", "hosted").await;
    for id in [hosted, proxy] {
        repo.attach_repository(libs.id, RepositoryId::from_uuid(id))
            .await
            .unwrap();
    }
    let shared = insert_asset(&pool, store, hosted, "a", None, 40).await;
    insert_asset(&pool, store, proxy, "b", Some(shared), 40).await;
    insert_asset(&pool, store, proxy, "c", None, 2).await;
    insert_asset(&pool, store, outside, "d", None, 1000).await;

    let listed = repo
        .list_visible(&ProjectVisibilityFilter::All, None, &page(10))
        .await
        .unwrap();
    let summary = &listed.items[0];
    assert_eq!(summary.repository_count, 2);
    assert_eq!(summary.proxy_repository_count, 1);
    assert_eq!(summary.member_count, 1);
    assert_eq!(
        summary.size_bytes, 42,
        "a blob shared by two assets counts once"
    );
    let single = repo.summary(libs.id).await.unwrap().expect("one project");
    assert_eq!(
        (
            single.repository_count,
            single.proxy_repository_count,
            single.member_count,
            single.size_bytes
        ),
        (2, 1, 1, 42),
        "one project reads the same as in the list"
    );
    assert!(repo.summary(ProjectId::generate()).await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn visibility_follows_the_project_and_a_detached_repository_is_closed() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let store = insert_store(&pool).await;
    let repo = PgProjectRepo::new(pool.clone());
    let mut team = project("team", ProjectVisibility::Private);
    repo.create(&team, None).await.unwrap();
    let files = insert_repository(&pool, store, "team-files", "hosted").await;
    assert!(allow_anonymous(&pool, files).await, "open before it joins");

    repo.attach_repository(team.id, RepositoryId::from_uuid(files))
        .await
        .unwrap();
    assert!(
        !allow_anonymous(&pool, files).await,
        "a private project closes it"
    );

    team.visibility = ProjectVisibility::Public;
    repo.update(&team, 1).await.unwrap();
    assert!(allow_anonymous(&pool, files).await, "public opens it");
    let stale = repo.update(&team, 1).await.unwrap_err();
    assert!(matches!(stale, StoreError::Conflict(_)), "{stale}");
    let read = repo.get(team.id).await.unwrap().unwrap();
    assert_eq!(read.version, 2);
    assert_eq!(read.visibility, ProjectVisibility::Public);

    let other = project("other", ProjectVisibility::Private);
    repo.create(&other, None).await.unwrap();
    let taken = repo
        .attach_repository(other.id, RepositoryId::from_uuid(files))
        .await
        .unwrap_err();
    assert!(matches!(taken, StoreError::Conflict(_)), "{taken}");

    repo.detach_repository(RepositoryId::from_uuid(files))
        .await
        .unwrap();
    assert!(
        !allow_anonymous(&pool, files).await,
        "never public by accident"
    );
    let missing = repo
        .update(&project("ghost", ProjectVisibility::Public), 1)
        .await
        .unwrap_err();
    assert!(matches!(missing, StoreError::NotFound(_)), "{missing}");
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_is_refused_while_repositories_are_attached() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let store = insert_store(&pool).await;
    let repo = PgProjectRepo::new(pool.clone());
    let team = project("team", ProjectVisibility::Private);
    repo.create(&team, None).await.unwrap();
    let files = insert_repository(&pool, store, "team-files", "hosted").await;
    repo.attach_repository(team.id, RepositoryId::from_uuid(files))
        .await
        .unwrap();

    let refused = repo.delete(team.id).await.unwrap_err();
    assert!(matches!(refused, StoreError::Conflict(_)), "{refused}");
    let dependents = repo.dependents(team.id).await.unwrap();
    assert_eq!(dependents.repositories, [RepositoryId::from_uuid(files)]);

    repo.detach_repository(RepositoryId::from_uuid(files))
        .await
        .unwrap();
    repo.delete(team.id).await.unwrap();
    assert!(repo.get(team.id).await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_project_takes_a_quota_and_a_second_one_needs_the_version() {
    let db = TestDb::new().await;
    let pool = db.pool().await;
    let projects = PgProjectRepo::new(pool.clone());
    let quotas = PgQuotaRepo::new(pool);
    let created = project("quoted", ProjectVisibility::Private);
    projects.create(&created, None).await.unwrap();
    let scope = QuotaScope::Project(created.id);
    assert!(
        quotas.get(scope).await.unwrap().is_none(),
        "no row before a limit"
    );

    let actor = ActorRef::system("test");
    quotas
        .set_limit(scope, Some(1_000), 80, None, &actor)
        .await
        .unwrap();
    let usage = quotas.get(scope).await.unwrap().expect("the limit row");
    assert_eq!(usage.limit_bytes, Some(1_000));
    assert_eq!(usage.warn_percent, 80);
    assert_eq!(usage.used_bytes, 0);

    let again = quotas
        .set_limit(scope, Some(2_000), 80, None, &actor)
        .await
        .unwrap_err();
    assert!(matches!(again, StoreError::Conflict(_)), "{again}");
    let summary = projects
        .summary(created.id)
        .await
        .unwrap()
        .expect("summary");
    assert_eq!(summary.size_bytes, 0);
}
