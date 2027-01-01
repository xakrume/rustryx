//! The guarded writes of a privilege, the filtered list and the roles that hold a privilege.
//!
//! The writes follow the lock order `repos::role` documents: the lock of the role graph, then
//! the row of the privilege, then the selector it grants through, then the link rows. The lock
//! of the role graph is what keeps a delete here from meeting the replacement of a role that
//! holds the privilege: each of the two would wait for a row the other one holds.

use std::collections::HashMap;

use rustryx_core::StoreError;
use rustryx_core::identity::{Privilege, RoleRef};
use rustryx_core::ids::{PrivilegeId, RoleId};
use rustryx_core::ports::role_admin::{MAX_LISTED_HOLDERS, selector_of};
use rustryx_core::ports::{
    InvalidationEvent, Page, PageRequest, PrivilegeCreation, PrivilegeFilter, PrivilegeHolders,
    PrivilegeRemoval, PrivilegeState, PrivilegeWrite,
};
use sqlx::{PgConnection, PgPool, Postgres, QueryBuilder};
use uuid::Uuid;

use super::{GrantColumns, PrivilegeRow, action_labels, grant_columns};
use crate::cursor;
use crate::error::map_err;
use crate::repos::common::{escape_like, notify, to_u64};
use crate::repos::role::lock_role_graph;

const KIND: &str = "privileges";

/// Why a privilege cannot be written as asked.
enum Fault {
    NameTaken,
    UnknownSelector,
}

/// The first reason `privilege` cannot be written. The selector it grants through stays locked
/// against a delete until the transaction ends.
async fn fault_of(
    conn: &mut PgConnection,
    privilege: &Privilege,
    context: &'static str,
) -> Result<Option<Fault>, StoreError> {
    let taken: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM privileges WHERE name = $1 AND id <> $2)")
            .bind(&privilege.name)
            .bind(privilege.id.as_uuid())
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| map_err(context, e))?;
    if taken {
        return Ok(Some(Fault::NameTaken));
    }
    let Some(selector) = selector_of(&privilege.grant) else {
        return Ok(None);
    };
    let found: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM content_selectors WHERE id = $1 FOR KEY SHARE")
            .bind(selector.as_uuid())
            .fetch_optional(conn)
            .await
            .map_err(|e| map_err(context, e))?;
    Ok(found.is_none().then_some(Fault::UnknownSelector))
}

pub(super) async fn create_checked(
    pool: &PgPool,
    privilege: &Privilege,
) -> Result<PrivilegeCreation, StoreError> {
    let context = "create privilege";
    let g = grant_columns(&privilege.grant)?;
    let mut tx = pool.begin().await.map_err(|e| map_err(context, e))?;
    lock_role_graph(&mut tx, context).await?;
    if let Some(fault) = fault_of(&mut tx, privilege, context).await? {
        return Ok(match fault {
            Fault::NameTaken => PrivilegeCreation::NameTaken,
            Fault::UnknownSelector => PrivilegeCreation::UnknownSelector,
        });
    }
    sqlx::query(
        "INSERT INTO privileges (id, name, description, builtin, grant_kind, grant_format, \
         grant_repository, grant_selector_id, actions) \
         VALUES ($1, $2, $3, false, $4, $5, $6, $7, $8)",
    )
    .bind(privilege.id.as_uuid())
    .bind(&privilege.name)
    .bind(&privilege.description)
    .bind(g.kind)
    .bind(g.format)
    .bind(&g.repository)
    .bind(g.selector_id)
    .bind(action_labels(privilege))
    .execute(&mut *tx)
    .await
    .map_err(|e| map_err(context, e))?;
    notify(&mut tx, &InvalidationEvent::Rbac).await?;
    tx.commit().await.map_err(|e| map_err(context, e))?;
    Ok(PrivilegeCreation::Created)
}

/// Reads a privilege to replace it: the lock an `UPDATE` that leaves the name alone takes.
const LOCK_TO_REPLACE: &str = privilege_select!("WHERE id = $1 FOR NO KEY UPDATE");
/// Reads a privilege to delete it: the lock of the delete itself.
const LOCK_TO_DELETE: &str = privilege_select!("WHERE id = $1 FOR UPDATE");

/// The stored privilege with its row locked by `statement`.
async fn lock_privilege(
    conn: &mut PgConnection,
    id: PrivilegeId,
    statement: &'static str,
    context: &'static str,
) -> Result<Privilege, StoreError> {
    let row = sqlx::query_as::<_, PrivilegeRow>(statement)
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await
        .map_err(|e| map_err(context, e))?;
    row.ok_or_else(|| StoreError::NotFound("privilege".to_owned()))?
        .into_privilege()
}

async fn write_row(
    conn: &mut PgConnection,
    privilege: &Privilege,
    g: &GrantColumns,
    context: &'static str,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE privileges SET description = $2, grant_kind = $3, grant_format = $4, \
         grant_repository = $5, grant_selector_id = $6, actions = $7, updated_at = now() \
         WHERE id = $1",
    )
    .bind(privilege.id.as_uuid())
    .bind(&privilege.description)
    .bind(g.kind)
    .bind(g.format)
    .bind(&g.repository)
    .bind(g.selector_id)
    .bind(action_labels(privilege))
    .execute(conn)
    .await
    .map_err(|e| map_err(context, e))?;
    Ok(())
}

pub(super) async fn replace_seen(
    pool: &PgPool,
    privilege: &Privilege,
    seen: &PrivilegeState,
) -> Result<PrivilegeWrite, StoreError> {
    let context = "replace privilege";
    let g = grant_columns(&privilege.grant)?;
    let mut tx = pool.begin().await.map_err(|e| map_err(context, e))?;
    lock_role_graph(&mut tx, context).await?;
    let stored = lock_privilege(&mut tx, privilege.id, LOCK_TO_REPLACE, context).await?;
    if stored.builtin {
        return Ok(PrivilegeWrite::Builtin);
    }
    if PrivilegeState::of(&stored) != *seen {
        return Ok(PrivilegeWrite::Stale);
    }
    if let Some(fault) = fault_of(&mut tx, privilege, context).await? {
        return Ok(match fault {
            Fault::NameTaken => PrivilegeWrite::NameTaken,
            Fault::UnknownSelector => PrivilegeWrite::UnknownSelector,
        });
    }
    write_row(&mut tx, privilege, &g, context).await?;
    if stored.name != privilege.name {
        // Only a real rename touches `name`: see the note in `PgPrivilegeRepo::update`.
        sqlx::query("UPDATE privileges SET name = $2 WHERE id = $1")
            .bind(privilege.id.as_uuid())
            .bind(&privilege.name)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_err(context, e))?;
    }
    notify(&mut tx, &InvalidationEvent::Rbac).await?;
    tx.commit().await.map_err(|e| map_err(context, e))?;
    Ok(PrivilegeWrite::Written)
}

/// The roles that hold the privilege, by name, and how many there are.
async fn holders_of(
    conn: &mut PgConnection,
    id: Uuid,
    context: &'static str,
) -> Result<PrivilegeHolders, StoreError> {
    let rows: Vec<(Uuid, String, i64)> = sqlx::query_as(
        "SELECT r.id, r.name, count(*) OVER () FROM role_privileges rp \
         JOIN roles r ON r.id = rp.role_id WHERE rp.privilege_id = $1 \
         ORDER BY r.name COLLATE \"C\" LIMIT $2",
    )
    .bind(id)
    .bind(i64::try_from(MAX_LISTED_HOLDERS).unwrap_or(i64::MAX))
    .fetch_all(conn)
    .await
    .map_err(|e| map_err(context, e))?;
    let total = rows.first().map_or(Ok(0), |row| to_u64(row.2, context))?;
    let roles = rows.into_iter().map(|(id, name, _)| RoleRef {
        id: RoleId::from_uuid(id),
        name,
    });
    Ok(PrivilegeHolders {
        roles: roles.collect(),
        total,
    })
}

pub(super) async fn delete_seen(
    pool: &PgPool,
    id: PrivilegeId,
    seen: Option<&PrivilegeState>,
    force: bool,
) -> Result<PrivilegeRemoval, StoreError> {
    let context = "delete privilege";
    let mut tx = pool.begin().await.map_err(|e| map_err(context, e))?;
    lock_role_graph(&mut tx, context).await?;
    let stored = lock_privilege(&mut tx, id, LOCK_TO_DELETE, context).await?;
    if stored.builtin {
        return Ok(PrivilegeRemoval::Builtin);
    }
    if seen.is_some_and(|seen| PrivilegeState::of(&stored) != *seen) {
        return Ok(PrivilegeRemoval::Stale);
    }
    // Every write of `role_privileges` holds the lock of the role graph, so this is all of them.
    let holders = holders_of(&mut tx, id.as_uuid(), context).await?;
    if !force && holders.total > 0 {
        return Ok(PrivilegeRemoval::InUse(holders));
    }
    sqlx::query("DELETE FROM privileges WHERE id = $1")
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err(context, e))?;
    notify(&mut tx, &InvalidationEvent::Rbac).await?;
    tx.commit().await.map_err(|e| map_err(context, e))?;
    Ok(PrivilegeRemoval::Removed { holders })
}

/// The filter is part of the statement, so a page is cut from the privileges that match. The
/// order is a keyset over the name, which is unique, in the "C" collation.
pub(super) async fn list_filtered(
    pool: &PgPool,
    filter: &PrivilegeFilter,
    page: &PageRequest,
) -> Result<Page<Privilege>, StoreError> {
    let (limit, fetch) = cursor::fetch_limit(page);
    let mut builder = QueryBuilder::<Postgres>::new(privilege_select!("WHERE true"));
    if let Some(prefix) = &filter.prefix {
        let pattern = format!("{}%", escape_like(&prefix.to_lowercase()));
        builder.push(" AND lower(name) LIKE ").push_bind(pattern);
        builder.push(" ESCAPE '\\'");
    }
    if let Some(builtin) = filter.builtin {
        builder.push(" AND builtin = ").push_bind(builtin);
    }
    if let Some(kind) = filter.kind {
        builder.push(" AND grant_kind = ").push_bind(kind.as_str());
    }
    if let Some(repository) = &filter.repository {
        // The column holds something else for the other kinds of grant.
        builder.push(" AND grant_kind IN ('repository-view', 'repository-content-selector')");
        builder.push(" AND grant_repository = ");
        builder.push_bind(repository.clone());
    }
    if let Some(token) = page.after.as_deref() {
        let after = cursor::decode(KIND, token)?;
        builder.push(" AND name COLLATE \"C\" > ").push_bind(after);
    }
    builder.push(" ORDER BY name COLLATE \"C\" LIMIT ");
    builder.push_bind(fetch);
    let rows = builder
        .build_query_as::<PrivilegeRow>()
        .fetch_all(pool)
        .await
        .map_err(|e| map_err("list privileges filtered", e))?;
    let items = rows
        .into_iter()
        .map(PrivilegeRow::into_privilege)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(cursor::finish(
        items,
        limit,
        KIND,
        |privilege: &Privilege| privilege.name.clone(),
    ))
}

/// One statement for the roles of a whole page. A privilege no role holds has no entry.
pub(super) async fn roles_of_many(
    pool: &PgPool,
    ids: &[PrivilegeId],
) -> Result<HashMap<PrivilegeId, Vec<RoleRef>>, StoreError> {
    let ids: Vec<Uuid> = ids.iter().map(PrivilegeId::as_uuid).collect();
    let rows: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT rp.privilege_id, r.id, r.name FROM role_privileges rp \
         JOIN roles r ON r.id = rp.role_id WHERE rp.privilege_id = ANY($1) \
         ORDER BY r.name COLLATE \"C\"",
    )
    .bind(&ids)
    .fetch_all(pool)
    .await
    .map_err(|e| map_err("read roles of privileges", e))?;
    let mut roles: HashMap<PrivilegeId, Vec<RoleRef>> = HashMap::new();
    for (privilege, id, name) in rows {
        let id = RoleId::from_uuid(id);
        let entry = roles.entry(PrivilegeId::from_uuid(privilege)).or_default();
        entry.push(RoleRef { id, name });
    }
    Ok(roles)
}
