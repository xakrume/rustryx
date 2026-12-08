//! [`ProjectRepo`] on PostgreSQL.
//!
//! The visibility invariant lives in the schema (`repositories_project_sync` and
//! `projects_visibility_sync`, migration 7): `allow_anonymous` of a repository in a project
//! follows the project, for every writer. This file only has to write the project and its
//! links; each method is one transaction that also sends the `Projects` invalidation, delivered
//! after commit.

use async_trait::async_trait;
use rustryx_core::StoreError;
use rustryx_core::identity::IdpProvider;
use rustryx_core::ids::{ProjectId, RepositoryId, UserId};
use rustryx_core::ports::{
    InvalidationEvent, Page, PageRequest, ProjectDependents, ProjectRepo, ProjectSummary,
    ProjectVisibilityFilter,
};
use rustryx_core::project::{Project, ProjectName, ProjectRole, ProjectVisibility};
use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::common::{corrupt, escape_like, notify, to_u64};
use crate::cursor;
use crate::error::map_err;

const KIND: &str = "project";

/// Projects.
#[derive(Debug, Clone)]
pub struct PgProjectRepo {
    pool: PgPool,
}

impl PgProjectRepo {
    /// Creates the repository over `pool`.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

const fn visibility_label(visibility: ProjectVisibility) -> &'static str {
    match visibility {
        ProjectVisibility::Private => "private",
        ProjectVisibility::Public => "public",
    }
}

fn parse_visibility(label: &str) -> Result<ProjectVisibility, StoreError> {
    match label {
        "private" => Ok(ProjectVisibility::Private),
        "public" => Ok(ProjectVisibility::Public),
        _ => Err(corrupt("project visibility")),
    }
}

const fn provider_label(provider: IdpProvider) -> &'static str {
    match provider {
        IdpProvider::Oidc => "oidc",
        IdpProvider::Ldap => "ldap",
    }
}

#[derive(FromRow)]
struct Row {
    id: Uuid,
    name: String,
    description: String,
    visibility: String,
    created_by: Option<Uuid>,
    version: i64,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl Row {
    fn into_project(self) -> Result<Project, StoreError> {
        let name = ProjectName::parse(&self.name).map_err(|_| corrupt("project name"))?;
        let mut project = Project::new(ProjectId::from_uuid(self.id), name, self.created_at);
        project.description = self.description;
        project.visibility = parse_visibility(&self.visibility)?;
        project.created_by = self.created_by.map(UserId::from_uuid);
        project.version = self.version;
        project.updated_at = self.updated_at;
        Ok(project)
    }
}

#[derive(FromRow)]
struct SummaryRow {
    #[sqlx(flatten)]
    project: Row,
    repository_count: i64,
    proxy_repository_count: i64,
    member_count: i64,
    size_bytes: i64,
}

fn count(value: i64) -> Result<u32, StoreError> {
    u32::try_from(value).map_err(|_| corrupt("project counts"))
}

impl SummaryRow {
    fn into_summary(self) -> Result<ProjectSummary, StoreError> {
        Ok(ProjectSummary {
            project: self.project.into_project()?,
            repository_count: count(self.repository_count)?,
            member_count: count(self.member_count)?,
            proxy_repository_count: count(self.proxy_repository_count)?,
            size_bytes: to_u64(self.size_bytes, "project size")?,
        })
    }
}

/// Columns of a project row plus the counts of a list view. The size is the distinct blobs of
/// every attached repository, the same sum the project quota uses, but read whether or not a
/// quota exists (the `quota_usage` counter is only kept for projects with a limit).
macro_rules! summary_select {
    ($tail:literal) => {
        concat!(
            "SELECT p.id, p.name, p.description, p.visibility, p.created_by, \
         p.version, p.created_at, p.updated_at, \
         (SELECT count(*) FROM repositories r WHERE r.project_id = p.id) AS repository_count, \
         (SELECT count(*) FROM repositories r WHERE r.project_id = p.id AND r.repo_type = 'proxy') \
            AS proxy_repository_count, \
         (SELECT count(*) FROM project_members m WHERE m.project_id = p.id) AS member_count, \
         (SELECT COALESCE(SUM(b.size_bytes), 0)::bigint FROM blobs b WHERE b.id IN ( \
             SELECT a.blob_id FROM assets a JOIN repositories r ON r.id = a.repository_id \
             WHERE r.project_id = p.id)) AS size_bytes \
         FROM projects p ",
            $tail
        )
    };
}

/// The filter as SQL parameters. A filter this build does not know sees the least.
struct FilterParams {
    all: bool,
    user_id: Option<Uuid>,
    provider: Option<&'static str>,
    groups: Vec<String>,
}

fn filter_params(filter: &ProjectVisibilityFilter) -> FilterParams {
    match filter {
        ProjectVisibilityFilter::All => FilterParams {
            all: true,
            user_id: None,
            provider: None,
            groups: Vec::new(),
        },
        ProjectVisibilityFilter::Member {
            user_id,
            provider,
            groups,
        } => FilterParams {
            all: false,
            user_id: user_id.map(|id| id.as_uuid()),
            provider: provider.map(provider_label),
            // Groups only count with the provider they came from.
            groups: if provider.is_some() {
                groups.clone()
            } else {
                Vec::new()
            },
        },
        _ => FilterParams {
            all: false,
            user_id: None,
            provider: None,
            groups: Vec::new(),
        },
    }
}

async fn insert_first_admin(
    conn: &mut PgConnection,
    project: &Project,
    user: UserId,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO project_members (id, project_id, subject_kind, user_id, role, added_by, \
         created_at) VALUES ($1, $2, 'user', $3, $4, $5, $6)",
    )
    .bind(Uuid::now_v7())
    .bind(project.id.as_uuid())
    .bind(user.as_uuid())
    .bind(ProjectRole::ProjectAdmin.as_str())
    .bind(project.created_by.map(|id| id.as_uuid()))
    .bind(project.created_at)
    .execute(&mut *conn)
    .await
    .map_err(|e| map_err("add first project admin", e))?;
    Ok(())
}

async fn project_exists(conn: &mut PgConnection, id: ProjectId) -> Result<bool, StoreError> {
    sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1)")
        .bind(id.as_uuid())
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| map_err("read project", e))
}

fn not_found(what: &str) -> StoreError {
    StoreError::NotFound(format!("{what} not found"))
}

#[async_trait]
impl ProjectRepo for PgProjectRepo {
    async fn create(
        &self,
        project: &Project,
        first_admin: Option<UserId>,
    ) -> Result<(), StoreError> {
        project
            .validate()
            .map_err(|error| StoreError::Invalid(error.to_string()))?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_err("create project", e))?;
        let inserted = sqlx::query(
            "INSERT INTO projects (id, name, description, visibility, created_by, version, \
             created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT DO NOTHING",
        )
        .bind(project.id.as_uuid())
        .bind(project.name.as_str())
        .bind(&project.description)
        .bind(visibility_label(project.visibility))
        .bind(project.created_by.map(|id| id.as_uuid()))
        .bind(project.version)
        .bind(project.created_at)
        .bind(project.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err("create project", e))?;
        if inserted.rows_affected() == 0 {
            return Err(StoreError::Conflict(format!(
                "project {} already exists",
                project.name
            )));
        }
        if let Some(user) = first_admin {
            insert_first_admin(&mut tx, project, user).await?;
            notify(&mut tx, &InvalidationEvent::User(user.as_uuid())).await?;
        }
        tx.commit().await.map_err(|e| map_err("create project", e))
    }

    async fn get(&self, id: ProjectId) -> Result<Option<Project>, StoreError> {
        sqlx::query_as::<_, Row>(
            "SELECT id, name, description, visibility, created_by, version, created_at, \
             updated_at FROM projects WHERE id = $1",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_err("read project", e))?
        .map(Row::into_project)
        .transpose()
    }

    async fn get_by_name(&self, name: &ProjectName) -> Result<Option<Project>, StoreError> {
        sqlx::query_as::<_, Row>(
            "SELECT id, name, description, visibility, created_by, version, created_at, \
             updated_at FROM projects WHERE name = $1",
        )
        .bind(name.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_err("read project", e))?
        .map(Row::into_project)
        .transpose()
    }

    async fn summary(&self, id: ProjectId) -> Result<Option<ProjectSummary>, StoreError> {
        sqlx::query_as::<_, SummaryRow>(summary_select!("WHERE p.id = $1"))
            .bind(id.as_uuid())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_err("read project", e))?
            .map(SummaryRow::into_summary)
            .transpose()
    }

    async fn list_visible(
        &self,
        filter: &ProjectVisibilityFilter,
        query: Option<&str>,
        page: &PageRequest,
    ) -> Result<Page<ProjectSummary>, StoreError> {
        let (limit, fetch) = cursor::fetch_limit(page);
        let after = page
            .after
            .as_deref()
            .map(|token| cursor::decode(KIND, token))
            .transpose()?;
        let params = filter_params(filter);
        let term = query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(|q| format!("%{}%", escape_like(&q.to_lowercase())));
        let sql = summary_select!(
            "WHERE ($1 OR p.visibility = 'public' OR EXISTS ( \
                 SELECT 1 FROM project_members m WHERE m.project_id = p.id AND ( \
                     (m.subject_kind = 'user' AND m.user_id = $2) OR \
                     (m.subject_kind = 'group' AND m.provider = $3 \
                      AND m.external_group = ANY($4))))) \
             AND ($5::text IS NULL OR p.name LIKE $5 ESCAPE '\\') \
             AND ($6::text IS NULL OR p.name > $6) \
             ORDER BY p.name LIMIT $7"
        );
        let rows = sqlx::query_as::<_, SummaryRow>(sql)
            .bind(params.all)
            .bind(params.user_id)
            .bind(params.provider)
            .bind(&params.groups)
            .bind(term)
            .bind(after)
            .bind(fetch)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_err("list projects", e))?;
        let items = rows
            .into_iter()
            .map(SummaryRow::into_summary)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(cursor::finish(items, limit, KIND, |summary| {
            summary.project.name.as_str().to_owned()
        }))
    }

    async fn update(&self, project: &Project, expected_version: i64) -> Result<(), StoreError> {
        project
            .validate()
            .map_err(|error| StoreError::Invalid(error.to_string()))?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_err("update project", e))?;
        // Only description and visibility change: the name is the URL and the OCI prefix.
        // A visibility change fires `projects_visibility_sync`, which rewrites the repositories.
        let updated = sqlx::query(
            "UPDATE projects SET description = $2, visibility = $3, version = version + 1, \
             updated_at = now() WHERE id = $1 AND version = $4",
        )
        .bind(project.id.as_uuid())
        .bind(&project.description)
        .bind(visibility_label(project.visibility))
        .bind(expected_version)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err("update project", e))?;
        if updated.rows_affected() == 0 {
            return Err(if project_exists(&mut tx, project.id).await? {
                StoreError::Conflict("project was changed by someone else".to_owned())
            } else {
                not_found("project")
            });
        }
        notify(&mut tx, &InvalidationEvent::Projects).await?;
        tx.commit().await.map_err(|e| map_err("update project", e))
    }

    async fn delete(&self, id: ProjectId) -> Result<(), StoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_err("delete project", e))?;
        if !project_exists(&mut tx, id).await? {
            return Err(not_found("project"));
        }
        let attached: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM repositories WHERE project_id = $1)")
                .bind(id.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_err("delete project", e))?;
        if attached {
            return Err(StoreError::Conflict(
                "project still has repositories".to_owned(),
            ));
        }
        // Robots reference the project with RESTRICT; the port says they go with it.
        sqlx::query("DELETE FROM robot_tokens WHERE project_id = $1")
            .bind(id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_err("delete project robots", e))?;
        sqlx::query("DELETE FROM projects WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_err("delete project", e))?;
        notify(&mut tx, &InvalidationEvent::Projects).await?;
        tx.commit().await.map_err(|e| map_err("delete project", e))
    }

    async fn dependents(&self, id: ProjectId) -> Result<ProjectDependents, StoreError> {
        let repositories: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM repositories WHERE project_id = $1 ORDER BY id")
                .bind(id.as_uuid())
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_err("read project dependents", e))?;
        let (robots, webhooks): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM robot_tokens WHERE project_id = $1), \
                    (SELECT count(*) FROM webhooks WHERE project_id = $1)",
        )
        .bind(id.as_uuid())
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_err("read project dependents", e))?;
        Ok(ProjectDependents {
            repositories: repositories
                .into_iter()
                .map(RepositoryId::from_uuid)
                .collect(),
            robots: count(robots)?,
            webhooks: count(webhooks)?,
        })
    }

    async fn attach_repository(
        &self,
        project: ProjectId,
        repository: RepositoryId,
    ) -> Result<(), StoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_err("attach repository", e))?;
        if !project_exists(&mut tx, project).await? {
            return Err(not_found("project"));
        }
        let current: Option<Option<Uuid>> =
            sqlx::query_scalar("SELECT project_id FROM repositories WHERE id = $1 FOR UPDATE")
                .bind(repository.as_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_err("attach repository", e))?;
        match current {
            None => return Err(not_found("repository")),
            Some(Some(other)) if other != project.as_uuid() => {
                return Err(StoreError::Conflict(
                    "repository is attached to another project".to_owned(),
                ));
            }
            Some(_) => {}
        }
        // `repositories_project_sync` sets allow_anonymous from the project in the same row.
        sqlx::query("UPDATE repositories SET project_id = $1 WHERE id = $2")
            .bind(project.as_uuid())
            .bind(repository.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_err("attach repository", e))?;
        // A project label may only sit on components of its own project.
        sqlx::query(
            "DELETE FROM component_labels cl USING labels l, components c \
             WHERE cl.label_id = l.id AND cl.component_id = c.id AND c.repository_id = $1 \
             AND l.project_id IS NOT NULL AND l.project_id <> $2",
        )
        .bind(repository.as_uuid())
        .bind(project.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err("attach repository", e))?;
        notify(&mut tx, &InvalidationEvent::Projects).await?;
        tx.commit()
            .await
            .map_err(|e| map_err("attach repository", e))
    }

    async fn detach_repository(&self, repository: RepositoryId) -> Result<(), StoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_err("detach repository", e))?;
        // Fail safe: a repository that leaves its project is never public by accident.
        let updated = sqlx::query(
            "UPDATE repositories SET project_id = NULL, allow_anonymous = false WHERE id = $1",
        )
        .bind(repository.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err("detach repository", e))?;
        if updated.rows_affected() == 0 {
            return Err(not_found("repository"));
        }
        notify(&mut tx, &InvalidationEvent::Projects).await?;
        tx.commit()
            .await
            .map_err(|e| map_err("detach repository", e))
    }
}
