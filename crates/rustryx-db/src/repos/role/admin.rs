//! The guarded writes of a role: create, replace and delete with typed refusals.
//!
//! Every function follows the lock order the parent module documents: the lock of the role
//! graph, then the row of the role, then the rows it refers to, then the link rows.

use rustryx_core::StoreError;
use rustryx_core::identity::{IdpProvider, Role, RoleRef};
use rustryx_core::ids::{IdpGroupMappingId, PrivilegeId, RoleId, UserId};
use rustryx_core::ports::role_admin::MAX_LISTED_HOLDERS;
use rustryx_core::ports::{
    InvalidationEvent, RoleCreation, RoleHolders, RoleMapping, RoleRemoval, RoleState, RoleUser,
    RoleWrite,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::{Row, distinct, lock_role_graph, write_members};
use crate::error::map_err;
use crate::repos::common::{corrupt, notify, to_u64};

/// Why a role cannot be written as asked.
enum Fault {
    NameTaken,
    Cycle,
    UnknownPrivilege(PrivilegeId),
    UnknownRole(RoleId),
}

/// The first id of `wanted` that is not among `found`.
fn missing(wanted: &[Uuid], found: &[Uuid]) -> Option<Uuid> {
    wanted.iter().find(|id| !found.contains(id)).copied()
}

/// The ids of `wanted` that exist in `table`. Their rows stay locked against a delete until
/// the transaction ends, so the link row that is inserted next cannot lose its target.
async fn lock_existing(
    conn: &mut PgConnection,
    statement: &'static str,
    wanted: &[Uuid],
    context: &'static str,
) -> Result<Vec<Uuid>, StoreError> {
    sqlx::query_scalar(statement)
        .bind(wanted)
        .fetch_all(conn)
        .await
        .map_err(|e| map_err(context, e))
}

/// Whether nesting `nested` into the role `id` leads back to it. The walk goes down from the
/// roles to nest, so the stored nesting of `id` itself, which the write replaces, is not used.
async fn closes_a_cycle(
    conn: &mut PgConnection,
    id: Uuid,
    nested: &[Uuid],
    context: &'static str,
) -> Result<bool, StoreError> {
    sqlx::query_scalar(
        "WITH RECURSIVE reach(id) AS ( \
             SELECT unnest($2::uuid[]) \
             UNION \
             SELECT rr.child_role_id FROM role_roles rr JOIN reach ON rr.parent_role_id = reach.id \
         ) SELECT EXISTS (SELECT 1 FROM reach WHERE id = $1)",
    )
    .bind(id)
    .bind(nested)
    .fetch_one(conn)
    .await
    .map_err(|e| map_err(context, e))
}

/// The first reason `role` cannot be written, in the order every store checks them. The lock
/// of the role graph is held, so no other write of a role changes the answers before the
/// transaction ends.
async fn fault_of(
    conn: &mut PgConnection,
    role: &Role,
    context: &'static str,
) -> Result<Option<Fault>, StoreError> {
    let id = role.id.as_uuid();
    let taken: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM roles WHERE name = $1 AND id <> $2)")
            .bind(&role.name)
            .bind(id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| map_err(context, e))?;
    if taken {
        return Ok(Some(Fault::NameTaken));
    }
    let nested = distinct(&role.nested_role_ids, |r| r.as_uuid());
    if closes_a_cycle(conn, id, &nested, context).await? {
        return Ok(Some(Fault::Cycle));
    }
    let privileges = distinct(&role.privilege_ids, |p| p.as_uuid());
    let found = lock_existing(
        conn,
        "SELECT id FROM privileges WHERE id = ANY($1) ORDER BY id FOR KEY SHARE",
        &privileges,
        context,
    )
    .await?;
    if let Some(unknown) = missing(&privileges, &found) {
        let unknown = PrivilegeId::from_uuid(unknown);
        return Ok(Some(Fault::UnknownPrivilege(unknown)));
    }
    let found = lock_existing(
        conn,
        "SELECT id FROM roles WHERE id = ANY($1) ORDER BY id FOR KEY SHARE",
        &nested,
        context,
    )
    .await?;
    let unknown = missing(&nested, &found).map(RoleId::from_uuid);
    Ok(unknown.map(Fault::UnknownRole))
}

pub(super) async fn create_checked(pool: &PgPool, role: &Role) -> Result<RoleCreation, StoreError> {
    let context = "create role";
    let mut tx = pool.begin().await.map_err(|e| map_err(context, e))?;
    lock_role_graph(&mut tx, context).await?;
    if let Some(fault) = fault_of(&mut tx, role, context).await? {
        return Ok(match fault {
            Fault::NameTaken => RoleCreation::NameTaken,
            Fault::Cycle => RoleCreation::Cycle,
            Fault::UnknownPrivilege(id) => RoleCreation::UnknownPrivilege(id),
            Fault::UnknownRole(id) => RoleCreation::UnknownRole(id),
        });
    }
    sqlx::query("INSERT INTO roles (id, name, description, builtin) VALUES ($1, $2, $3, false)")
        .bind(role.id.as_uuid())
        .bind(&role.name)
        .bind(&role.description)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err(context, e))?;
    write_members(&mut tx, role, context).await?;
    notify(&mut tx, &InvalidationEvent::Rbac).await?;
    tx.commit().await.map_err(|e| map_err(context, e))?;
    Ok(RoleCreation::Created)
}

/// Reads a role to replace it: the lock an `UPDATE` that leaves the name alone takes.
const LOCK_TO_REPLACE: &str = select!("WHERE r.id = $1 FOR NO KEY UPDATE OF r");
/// Reads a role to delete it: the lock of the delete itself.
const LOCK_TO_DELETE: &str = select!("WHERE r.id = $1 FOR UPDATE OF r");

/// The stored role with its row locked by `statement`, read after the lock of the role graph:
/// every write of its privileges and of its nesting holds that lock, so the lists are current.
async fn lock_role(
    conn: &mut PgConnection,
    id: RoleId,
    statement: &'static str,
    context: &'static str,
) -> Result<Role, StoreError> {
    let row = sqlx::query_as::<_, Row>(statement)
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await
        .map_err(|e| map_err(context, e))?;
    row.map(Role::from)
        .ok_or_else(|| StoreError::NotFound("role".to_owned()))
}

pub(super) async fn replace_seen(
    pool: &PgPool,
    role: &Role,
    seen: &RoleState,
) -> Result<RoleWrite, StoreError> {
    let context = "replace role";
    let mut tx = pool.begin().await.map_err(|e| map_err(context, e))?;
    lock_role_graph(&mut tx, context).await?;
    let stored = lock_role(&mut tx, role.id, LOCK_TO_REPLACE, context).await?;
    if stored.builtin {
        return Ok(RoleWrite::Builtin);
    }
    if RoleState::of(&stored) != *seen {
        return Ok(RoleWrite::Stale);
    }
    if let Some(fault) = fault_of(&mut tx, role, context).await? {
        return Ok(match fault {
            Fault::NameTaken => RoleWrite::NameTaken,
            Fault::Cycle => RoleWrite::Cycle,
            Fault::UnknownPrivilege(id) => RoleWrite::UnknownPrivilege(id),
            Fault::UnknownRole(id) => RoleWrite::UnknownRole(id),
        });
    }
    sqlx::query("UPDATE roles SET description = $2, updated_at = now() WHERE id = $1")
        .bind(role.id.as_uuid())
        .bind(&role.description)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err(context, e))?;
    if stored.name != role.name {
        // Only a real rename touches `name`: see the note in `PgRoleRepo::update`.
        sqlx::query("UPDATE roles SET name = $2 WHERE id = $1")
            .bind(role.id.as_uuid())
            .bind(&role.name)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_err(context, e))?;
    }
    write_members(&mut tx, role, context).await?;
    notify(&mut tx, &InvalidationEvent::Rbac).await?;
    tx.commit().await.map_err(|e| map_err(context, e))?;
    Ok(RoleWrite::Written)
}

/// The total a window function counted over the rows of a list; none when the list is empty.
fn total_of<T>(rows: &[T], total: impl Fn(&T) -> i64) -> Result<u64, StoreError> {
    rows.first()
        .map_or(Ok(0), |row| to_u64(total(row), "count role holders"))
}

fn limit() -> i64 {
    i64::try_from(MAX_LISTED_HOLDERS).unwrap_or(i64::MAX)
}

async fn parents_of(
    conn: &mut PgConnection,
    id: Uuid,
    context: &'static str,
) -> Result<(Vec<RoleRef>, u64), StoreError> {
    let rows: Vec<(Uuid, String, i64)> = sqlx::query_as(
        "SELECT p.id, p.name, count(*) OVER () FROM role_roles rr \
         JOIN roles p ON p.id = rr.parent_role_id WHERE rr.child_role_id = $1 \
         ORDER BY p.name COLLATE \"C\" LIMIT $2",
    )
    .bind(id)
    .bind(limit())
    .fetch_all(conn)
    .await
    .map_err(|e| map_err(context, e))?;
    let total = total_of(&rows, |row| row.2)?;
    let parents = rows.into_iter().map(|(id, name, _)| RoleRef {
        id: RoleId::from_uuid(id),
        name,
    });
    Ok((parents.collect(), total))
}

async fn mappings_of(
    conn: &mut PgConnection,
    id: Uuid,
    context: &'static str,
) -> Result<(Vec<RoleMapping>, u64), StoreError> {
    let rows: Vec<(Uuid, String, String, i64)> = sqlx::query_as(
        "SELECT id, provider, external_group, count(*) OVER () FROM idp_group_mappings \
         WHERE role_id = $1 ORDER BY external_group COLLATE \"C\", id LIMIT $2",
    )
    .bind(id)
    .bind(limit())
    .fetch_all(conn)
    .await
    .map_err(|e| map_err(context, e))?;
    let total = total_of(&rows, |row| row.3)?;
    let mappings = rows.into_iter().map(|(id, provider, external_group, _)| {
        let provider = match provider.as_str() {
            "oidc" => IdpProvider::Oidc,
            "ldap" => IdpProvider::Ldap,
            _ => return Err(corrupt("read group mapping")),
        };
        Ok(RoleMapping {
            id: IdpGroupMappingId::from_uuid(id),
            provider,
            external_group,
        })
    });
    Ok((mappings.collect::<Result<_, _>>()?, total))
}

/// The accounts that hold the role through a row of origin `manual`. The rows a group mapping
/// wrote are no holders of their own: they go with the role.
async fn users_of(
    conn: &mut PgConnection,
    id: Uuid,
    context: &'static str,
) -> Result<(Vec<RoleUser>, u64), StoreError> {
    let rows: Vec<(Uuid, String, i64)> = sqlx::query_as(
        "SELECT u.id, u.username, count(*) OVER () FROM user_roles ur \
         JOIN users u ON u.id = ur.user_id WHERE ur.role_id = $1 AND ur.origin = 'manual' \
         ORDER BY lower(u.username) COLLATE \"C\" LIMIT $2",
    )
    .bind(id)
    .bind(limit())
    .fetch_all(conn)
    .await
    .map_err(|e| map_err(context, e))?;
    let total = total_of(&rows, |row| row.2)?;
    let users = rows.into_iter().map(|(id, username, _)| RoleUser {
        id: UserId::from_uuid(id),
        username,
    });
    Ok((users.collect(), total))
}

/// What holds the role. It is read after the row of the role is locked: an assignment that
/// locked the row first has committed by then and is counted, and one that comes later waits
/// for this transaction and finds the role gone.
async fn holders_of(
    conn: &mut PgConnection,
    id: Uuid,
    context: &'static str,
) -> Result<RoleHolders, StoreError> {
    let (parents, parents_total) = parents_of(conn, id, context).await?;
    let (mappings, mappings_total) = mappings_of(conn, id, context).await?;
    let (users, users_total) = users_of(conn, id, context).await?;
    Ok(RoleHolders {
        parents,
        parents_total,
        mappings,
        mappings_total,
        users,
        users_total,
    })
}

pub(super) async fn delete_seen(
    pool: &PgPool,
    id: RoleId,
    seen: Option<&RoleState>,
    force: bool,
) -> Result<RoleRemoval, StoreError> {
    let context = "delete role";
    let mut tx = pool.begin().await.map_err(|e| map_err(context, e))?;
    lock_role_graph(&mut tx, context).await?;
    // FOR UPDATE, the lock of the delete itself, already here: it waits for every writer that
    // holds the row FOR KEY SHARE to point a new row at the role, and stops the ones after it.
    let stored = lock_role(&mut tx, id, LOCK_TO_DELETE, context).await?;
    if stored.builtin {
        return Ok(RoleRemoval::Builtin);
    }
    if seen.is_some_and(|seen| RoleState::of(&stored) != *seen) {
        return Ok(RoleRemoval::Stale);
    }
    let holders = holders_of(&mut tx, id.as_uuid(), context).await?;
    if !force && !holders.is_empty() {
        return Ok(RoleRemoval::InUse(holders));
    }
    // The foreign key of a mapping restricts, so its rows go first. The ones of the accounts,
    // of the nesting and of the privileges cascade with the role.
    sqlx::query("DELETE FROM idp_group_mappings WHERE role_id = $1")
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err(context, e))?;
    sqlx::query("DELETE FROM roles WHERE id = $1")
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err(context, e))?;
    notify(&mut tx, &InvalidationEvent::Rbac).await?;
    tx.commit().await.map_err(|e| map_err(context, e))?;
    Ok(RoleRemoval::Removed { holders })
}
