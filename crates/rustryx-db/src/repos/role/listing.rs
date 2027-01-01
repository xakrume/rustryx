//! The filtered list of roles and what a page of it shows.
//!
//! The filter is part of the statement, so a page is cut from the roles that match. The order
//! is a keyset over the name, which is unique, compared in the "C" collation so that it does
//! not depend on the locale the database was created with.

use std::collections::HashMap;

use rustryx_core::StoreError;
use rustryx_core::identity::{Role, RoleRef};
use rustryx_core::ids::{PrivilegeId, RoleId};
use rustryx_core::ports::{Page, PageRequest, PrivilegeRef, RoleFilter, RoleUsage};
use sqlx::{PgPool, Postgres, QueryBuilder};
use uuid::Uuid;

use super::Row;
use crate::cursor;
use crate::error::map_err;
use crate::repos::common::{escape_like, to_u64};

const KIND: &str = "roles";

pub(super) async fn list_filtered(
    pool: &PgPool,
    filter: &RoleFilter,
    page: &PageRequest,
) -> Result<Page<Role>, StoreError> {
    let (limit, fetch) = cursor::fetch_limit(page);
    let mut builder = QueryBuilder::<Postgres>::new(select!("WHERE true"));
    if let Some(prefix) = &filter.prefix {
        let pattern = format!("{}%", escape_like(&prefix.to_lowercase()));
        builder.push(" AND lower(r.name) LIKE ").push_bind(pattern);
        builder.push(" ESCAPE '\\'");
    }
    if let Some(builtin) = filter.builtin {
        builder.push(" AND r.builtin = ").push_bind(builtin);
    }
    if let Some(token) = page.after.as_deref() {
        let after = cursor::decode(KIND, token)?;
        builder
            .push(" AND r.name COLLATE \"C\" > ")
            .push_bind(after);
    }
    builder.push(" ORDER BY r.name COLLATE \"C\" LIMIT ");
    builder.push_bind(fetch);
    let rows = builder
        .build_query_as::<Row>()
        .fetch_all(pool)
        .await
        .map_err(|e| map_err("list roles filtered", e))?;
    let items = rows.into_iter().map(Role::from).collect();
    Ok(cursor::finish(items, limit, KIND, |role: &Role| {
        role.name.clone()
    }))
}

async fn counts(
    pool: &PgPool,
    statement: &'static str,
    ids: &[Uuid],
) -> Result<Vec<(Uuid, i64)>, StoreError> {
    sqlx::query_as(statement)
        .bind(ids)
        .fetch_all(pool)
        .await
        .map_err(|e| map_err("count role holders", e))
}

/// The privileges attached to `ids` themselves, each with its role, by name.
async fn attached(
    pool: &PgPool,
    ids: &[Uuid],
) -> Result<Vec<(Uuid, Uuid, String, bool)>, StoreError> {
    sqlx::query_as(
        "SELECT rp.role_id, p.id, p.name, p.builtin FROM role_privileges rp \
         JOIN privileges p ON p.id = rp.privilege_id WHERE rp.role_id = ANY($1) \
         ORDER BY p.name COLLATE \"C\"",
    )
    .bind(ids)
    .fetch_all(pool)
    .await
    .map_err(|e| map_err("read usage of roles", e))
}

/// The roles nested in `ids`, each with the role that nests it, by name.
async fn nested_in(pool: &PgPool, ids: &[Uuid]) -> Result<Vec<(Uuid, Uuid, String)>, StoreError> {
    sqlx::query_as(
        "SELECT rr.parent_role_id, c.id, c.name FROM role_roles rr \
         JOIN roles c ON c.id = rr.child_role_id WHERE rr.parent_role_id = ANY($1) \
         ORDER BY c.name COLLATE \"C\"",
    )
    .bind(ids)
    .fetch_all(pool)
    .await
    .map_err(|e| map_err("read usage of roles", e))
}

/// A fixed number of statements for the roles of a whole page. A role that is not stored has
/// no entry.
pub(super) async fn usage_of_many(
    pool: &PgPool,
    ids: &[RoleId],
) -> Result<HashMap<RoleId, RoleUsage>, StoreError> {
    let context = "read usage of roles";
    let ids: Vec<Uuid> = ids.iter().map(RoleId::as_uuid).collect();
    let stored: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM roles WHERE id = ANY($1)")
        .bind(&ids)
        .fetch_all(pool)
        .await
        .map_err(|e| map_err(context, e))?;
    let mut usage: HashMap<RoleId, RoleUsage> = stored
        .into_iter()
        .map(|id| (RoleId::from_uuid(id), RoleUsage::default()))
        .collect();
    for (role, id, name, builtin) in attached(pool, &ids).await? {
        let id = PrivilegeId::from_uuid(id);
        let entry = usage.entry(RoleId::from_uuid(role)).or_default();
        entry.privileges.push(PrivilegeRef { id, name, builtin });
    }
    for (role, id, name) in nested_in(pool, &ids).await? {
        let id = RoleId::from_uuid(id);
        let entry = usage.entry(RoleId::from_uuid(role)).or_default();
        entry.nested_roles.push(RoleRef { id, name });
    }
    let assigned = "SELECT role_id, count(*) FROM user_roles \
                    WHERE role_id = ANY($1) AND origin = 'manual' GROUP BY role_id";
    for (role, count) in counts(pool, assigned, &ids).await? {
        let entry = usage.entry(RoleId::from_uuid(role)).or_default();
        entry.assigned_users = to_u64(count, context)?;
    }
    let mapped = "SELECT role_id, count(*) FROM idp_group_mappings \
                  WHERE role_id = ANY($1) GROUP BY role_id";
    for (role, count) in counts(pool, mapped, &ids).await? {
        let entry = usage.entry(RoleId::from_uuid(role)).or_default();
        entry.mapped_groups = to_u64(count, context)?;
    }
    Ok(usage)
}
