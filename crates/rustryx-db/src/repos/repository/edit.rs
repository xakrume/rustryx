//! Create, update and delete with typed refusals.
//!
//! Lock order of the three: the membership lock (only when members are read or written), then the
//! repository row. No writer takes them the other way round, so they cannot deadlock.

use rustryx_core::StoreError;
use rustryx_core::error::PolicyViolation;
use rustryx_core::ids::{LifecycleHoldId, RepositoryId};
use rustryx_core::model::{GroupConfig, RepoFormat, RepoType, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::repository_edit::{
    DeletedRepository, GroupNode, RepositoryDelete, RepositoryDeleteError, RepositoryEditError,
    check_members,
};
use sqlx::PgConnection;
use uuid::Uuid;

use super::super::common::{corrupt, to_u64};
use super::{PgRepositoryRepo, Prepared, Row, insert_row, open_proxy, update_row};
use crate::error::{map_err, map_mutation_err};
use crate::sealer::SecretSealer;

const CREATE: &str = "create repository";
const UPDATE: &str = "update repository";
const DELETE: &str = "delete repository";

/// Serialises everything that writes the members of a group or relies on them for the rest of
/// the transaction. The rules hold for the graph of all groups, so a lock on the rows an edit
/// touches is not enough: two edits of different groups can close a cycle together, and a
/// deletion must not miss a group that is adding the repository right now.
async fn lock_members(conn: &mut PgConnection, context: &'static str) -> Result<(), StoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('rustryx.repository_members', 0))")
        .execute(conn)
        .await
        .map_err(|e| map_err(context, e))?;
    Ok(())
}

async fn group_nodes(
    conn: &mut PgConnection,
    context: &'static str,
) -> Result<Vec<GroupNode>, StoreError> {
    let rows: Vec<(String, String, Option<serde_json::Value>)> =
        sqlx::query_as("SELECT name, format, group_config FROM repositories")
            .fetch_all(conn)
            .await
            .map_err(|e| map_err(context, e))?;
    rows.into_iter()
        .map(|(name, format, group)| {
            Ok(GroupNode {
                name: RepoName::parse(&name).map_err(|_| corrupt(context))?,
                format: format.parse::<RepoFormat>().map_err(|_| corrupt(context))?,
                members: group.map(|group| members_of(group, context)).transpose()?,
            })
        })
        .collect()
}

fn members_of(
    group: serde_json::Value,
    context: &'static str,
) -> Result<Vec<RepoName>, StoreError> {
    serde_json::from_value::<GroupConfig>(group)
        .map(|group| group.members)
        .map_err(|_| corrupt(context))
}

/// The refusals of a constraint. Which one it was comes from the class of the error, the text
/// of the database stays in the store.
fn edit_error(context: &'static str, error: sqlx::Error) -> RepositoryEditError {
    match error.as_database_error() {
        Some(db) if db.is_unique_violation() => RepositoryEditError::NameTaken,
        Some(db) if db.is_foreign_key_violation() => RepositoryEditError::UnknownReference,
        _ => map_err(context, error).into(),
    }
}

/// Sealing the same password again gives another text, which would move the version of a row
/// nobody changed. So the stored text stays while the password does.
fn keep_sealed_password(
    sealer: &dyn SecretSealer,
    repository: &Repository,
    stored: Option<serde_json::Value>,
    prepared: Prepared,
) -> Result<Prepared, StoreError> {
    let (Some(stored), Some(mut next)) = (stored, prepared.proxy.clone()) else {
        return Ok(prepared);
    };
    let before = open_proxy(sealer, repository.id, stored.clone())?.auth;
    let after = repository.proxy.as_ref().and_then(|p| p.auth.as_ref());
    let same = before
        .as_ref()
        .zip(after)
        .is_some_and(|(before, after)| before.password.expose() == after.password.expose());
    if !same {
        return Ok(prepared);
    }
    next["auth"]["password_sealed"] = stored["auth"]["password_sealed"].clone();
    Ok(Prepared {
        proxy: Some(next),
        ..prepared
    })
}

#[derive(sqlx::FromRow)]
struct Locked {
    name: String,
    format: String,
    repo_type: String,
    blob_store_id: Uuid,
    proxy_config: Option<serde_json::Value>,
    group_config: Option<serde_json::Value>,
    version: i64,
}

impl Locked {
    async fn read(
        conn: &mut PgConnection,
        id: RepositoryId,
        context: &'static str,
    ) -> Result<Option<Self>, StoreError> {
        sqlx::query_as(
            "SELECT name, format, repo_type, blob_store_id, proxy_config, group_config, version \
             FROM repositories WHERE id = $1 FOR UPDATE",
        )
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await
        .map_err(|e| map_err(context, e))
    }

    fn is(&self, repository: &Repository) -> bool {
        self.name == repository.name.as_str()
            && self.format == repository.format.as_str()
            && self.repo_type == repository.repo_type.as_str()
            && self.blob_store_id == repository.blob_store_id.as_uuid()
    }
}

impl PgRepositoryRepo {
    async fn stored(
        &self,
        conn: &mut PgConnection,
        id: RepositoryId,
        context: &'static str,
    ) -> Result<Repository, RepositoryEditError> {
        let row = sqlx::query_as::<_, Row>(select!("WHERE r.id = $1"))
            .bind(id.as_uuid())
            .fetch_one(conn)
            .await
            .map_err(|e| map_err(context, e))?;
        Ok(row.into_repository(self.sealer.as_ref())?)
    }

    pub(super) async fn create_with_checks(
        &self,
        repository: &Repository,
    ) -> Result<Repository, RepositoryEditError> {
        let prepared = self.prepare(repository)?;
        let mut tx = self.pool.begin().await.map_err(|e| map_err(CREATE, e))?;
        if repository.group.is_some() {
            lock_members(&mut tx, CREATE).await?;
            let all = group_nodes(&mut tx, CREATE).await?;
            check_members(&GroupNode::from(repository), &all)?;
        }
        insert_row(&mut tx, repository, &prepared)
            .await
            .map_err(|e| edit_error(CREATE, e))?;
        let stored = self.stored(&mut tx, repository.id, CREATE).await?;
        tx.commit().await.map_err(|e| map_err(CREATE, e))?;
        Ok(stored)
    }

    pub(super) async fn update_with_checks(
        &self,
        repository: &Repository,
        expected_version: i64,
    ) -> Result<Repository, RepositoryEditError> {
        let prepared = self.prepare(repository)?;
        let mut tx = self.pool.begin().await.map_err(|e| map_err(UPDATE, e))?;
        if repository.group.is_some() {
            lock_members(&mut tx, UPDATE).await?;
        }
        let locked = Locked::read(&mut tx, repository.id, UPDATE)
            .await?
            .ok_or(RepositoryEditError::Missing)?;
        if locked.version != expected_version {
            return Err(RepositoryEditError::Stale);
        }
        if !locked.is(repository) {
            return Err(RepositoryEditError::Identity);
        }
        let stored_members = locked
            .group_config
            .map(|group| members_of(group, UPDATE))
            .transpose()?;
        let edited = GroupNode::from(repository);
        if edited.members != stored_members {
            check_members(&edited, &group_nodes(&mut tx, UPDATE).await?)?;
        }
        let prepared = keep_sealed_password(
            self.sealer.as_ref(),
            repository,
            locked.proxy_config,
            prepared,
        )?;
        update_row(&mut tx, repository, &prepared)
            .await
            .map_err(|e| edit_error(UPDATE, e))?;
        let stored = self.stored(&mut tx, repository.id, UPDATE).await?;
        tx.commit().await.map_err(|e| map_err(UPDATE, e))?;
        Ok(stored)
    }

    pub(super) async fn delete_with_checks(
        &self,
        id: RepositoryId,
        request: &RepositoryDelete,
    ) -> Result<DeletedRepository, RepositoryDeleteError> {
        let mut tx = self.pool.begin().await.map_err(|e| map_err(DELETE, e))?;
        lock_members(&mut tx, DELETE).await?;
        // A publish holds the row in share mode until it commits. The questions below are
        // statements of their own, so they see what it wrote.
        let locked = Locked::read(&mut tx, id, DELETE)
            .await?
            .ok_or(RepositoryDeleteError::Missing)?;
        if request
            .expected_version
            .is_some_and(|expected| expected != locked.version)
        {
            return Err(RepositoryDeleteError::Stale);
        }
        let groups = groups_with(&mut tx, &locked.name).await?;
        if !groups.is_empty() {
            return Err(RepositoryDeleteError::HeldByGroups(groups));
        }
        let component_count = component_count(&mut tx, id).await?;
        if !request.include_content
            && (component_count > 0 || holds_uploads(&mut tx, id, &locked.repo_type).await?)
        {
            return Err(RepositoryDeleteError::NotEmpty { component_count });
        }
        if is_referenced(&mut tx, id).await? {
            return Err(RepositoryDeleteError::Referenced);
        }
        remove(&mut tx, id).await?;
        tx.commit().await.map_err(|e| map_err(DELETE, e))?;
        Ok(DeletedRepository { component_count })
    }
}

async fn groups_with(
    conn: &mut PgConnection,
    name: &str,
) -> Result<Vec<(RepositoryId, RepoName)>, StoreError> {
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, name FROM repositories WHERE group_config -> 'members' ? $1 ORDER BY name",
    )
    .bind(name)
    .fetch_all(conn)
    .await
    .map_err(|e| map_err(DELETE, e))?;
    rows.into_iter()
        .map(|(id, name)| {
            let name = RepoName::parse(&name).map_err(|_| corrupt(DELETE))?;
            Ok((RepositoryId::from_uuid(id), name))
        })
        .collect()
}

async fn component_count(conn: &mut PgConnection, id: RepositoryId) -> Result<u64, StoreError> {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM components WHERE repository_id = $1")
        .bind(id.as_uuid())
        .fetch_one(conn)
        .await
        .map_err(|e| map_err(DELETE, e))?;
    to_u64(count, DELETE)
}

/// A client can upload files that belong to no component, for example the layers of an image
/// whose manifest never came. A proxy only keeps copies, which it can fetch again.
async fn holds_uploads(
    conn: &mut PgConnection,
    id: RepositoryId,
    repo_type: &str,
) -> Result<bool, StoreError> {
    if repo_type != RepoType::Hosted.as_str() {
        return Ok(false);
    }
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM assets WHERE repository_id = $1)")
        .bind(id.as_uuid())
        .fetch_one(conn)
        .await
        .map_err(|e| map_err(DELETE, e))
}

/// The rows that keep a repository or a component by `ON DELETE RESTRICT`.
async fn is_referenced(conn: &mut PgConnection, id: RepositoryId) -> Result<bool, StoreError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM promotion_requests \
                         WHERE source_repository_id = $1 OR target_repository_id = $1) \
             OR EXISTS (SELECT 1 FROM promotion_items i JOIN components c ON c.id = i.component_id \
                         WHERE c.repository_id = $1)",
    )
    .bind(id.as_uuid())
    .fetch_one(conn)
    .await
    .map_err(|e| map_err(DELETE, e))
}

/// Deletes the content before the repository. The guards of assets and components look the
/// repository up to find holds and immutability rules; in a cascade it is gone by then, and
/// they would let everything pass.
async fn remove(conn: &mut PgConnection, id: RepositoryId) -> Result<(), RepositoryDeleteError> {
    let hold: Option<Uuid> = sqlx::query_scalar("SELECT rx_active_legal_hold($1, NULL)")
        .bind(id.as_uuid())
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| map_err(DELETE, e))?;
    if let Some(hold) = hold {
        let hold = LifecycleHoldId::from_uuid(hold);
        return Err(PolicyViolation::Held { hold }.into());
    }
    for statement in [
        "DELETE FROM assets WHERE repository_id = $1",
        "DELETE FROM components WHERE repository_id = $1",
        "DELETE FROM quota_usage WHERE scope_kind = 'repository' AND scope_id = $1",
        "DELETE FROM repositories WHERE id = $1",
    ] {
        sqlx::query(statement)
            .bind(id.as_uuid())
            .execute(&mut *conn)
            .await
            .map_err(delete_error)?;
    }
    Ok(())
}

fn delete_error(error: sqlx::Error) -> RepositoryDeleteError {
    match error.as_database_error() {
        Some(db) if db.is_foreign_key_violation() => RepositoryDeleteError::Referenced,
        _ => map_mutation_err(DELETE, error).into(),
    }
}
