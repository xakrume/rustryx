//! The filtered list of accounts and what a page of it shows.
//!
//! Every filter is part of the statement, so a page is cut from the accounts that match and
//! never filtered afterwards. The order is a keyset over a unique key: the name without case
//! (the unique index of `users` is on `lower(username)`), or the creation time with the id as
//! the tie break. Names are compared in the "C" collation, so the order does not depend on the
//! locale the database was created with.

use std::collections::HashMap;

use rustryx_core::StoreError;
use rustryx_core::identity::{RoleOrigin, RoleRef, User};
use rustryx_core::ids::{RoleId, UserId};
use rustryx_core::ports::{Page, PageRequest, UserFilter, UserSort};
use sqlx::{PgPool, Postgres, QueryBuilder};
use uuid::Uuid;

use super::{Row, parse_origin, source_label};
use crate::cursor::{self, TimePosition};
use crate::error::map_err;
use crate::repos::common::escape_like;

const NAME_KEY: &str = "lower(username) COLLATE \"C\"";

/// The kind of a page token. It names the order, so a token of one order is refused by every
/// other: its position means nothing there.
fn kind(sort: UserSort) -> String {
    format!("users.{}", sort.as_str())
}

/// The position of a row in the order `sort`, as its page token carries it: the creation time
/// with the id, or the name as it is stored.
fn key_of(user: &User, sort: UserSort) -> String {
    if sort.by_creation() {
        TimePosition {
            at: user.created_at,
            id: user.id.as_uuid(),
        }
        .encode()
    } else {
        user.username.clone()
    }
}

fn push_filter(builder: &mut QueryBuilder<Postgres>, filter: &UserFilter) {
    if let Some(prefix) = &filter.prefix {
        let pattern = format!("{}%", escape_like(&prefix.to_lowercase()));
        for (column, opening) in [
            ("username", " AND ("),
            ("email", " OR "),
            ("display_name", " OR "),
        ] {
            builder.push(opening).push("lower(").push(column);
            builder.push(") LIKE ").push_bind(pattern.clone());
            builder.push(" ESCAPE '\\'");
        }
        builder.push(")");
    }
    if let Some(source) = filter.source {
        builder
            .push(" AND source = ")
            .push_bind(source_label(source));
    }
    if let Some(enabled) = filter.enabled {
        builder.push(" AND enabled = ").push_bind(enabled);
    }
    if let Some(role) = &filter.role {
        builder.push(
            " AND EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id \
             WHERE ur.user_id = users.id AND r.name = ",
        );
        builder.push_bind(role.clone()).push(")");
    }
}

/// The rows after the position of `token`, in the order `sort`.
fn push_position(
    builder: &mut QueryBuilder<Postgres>,
    sort: UserSort,
    token: Option<&str>,
) -> Result<(), StoreError> {
    let beyond = if sort.descending() { " < " } else { " > " };
    let direction = if sort.descending() { " DESC" } else { "" };
    let position = token
        .map(|token| cursor::decode(&kind(sort), token))
        .transpose()?;
    if sort.by_creation() {
        if let Some(key) = position {
            let position = TimePosition::decode(&key)?;
            builder.push(" AND (created_at, id)").push(beyond).push("(");
            builder.push_bind(position.at).push(", ");
            builder.push_bind(position.id).push(")");
        }
        builder.push(" ORDER BY created_at").push(direction);
        builder.push(", id").push(direction);
    } else {
        if let Some(key) = position {
            // The database folds the case of both sides, so they cannot disagree.
            builder.push(" AND ").push(NAME_KEY).push(beyond);
            builder.push("lower(").push_bind(key).push(")");
        }
        builder.push(" ORDER BY ").push(NAME_KEY).push(direction);
    }
    Ok(())
}

pub(super) async fn list_filtered(
    pool: &PgPool,
    filter: &UserFilter,
    page: &PageRequest,
) -> Result<Page<User>, StoreError> {
    let (limit, fetch) = cursor::fetch_limit(page);
    let mut builder = QueryBuilder::<Postgres>::new(select!("WHERE true"));
    push_filter(&mut builder, filter);
    push_position(&mut builder, filter.sort, page.after.as_deref())?;
    builder.push(" LIMIT ").push_bind(fetch);
    let rows = builder
        .build_query_as::<Row>()
        .fetch_all(pool)
        .await
        .map_err(|e| map_err("list users filtered", e))?;
    let items = rows
        .into_iter()
        .map(Row::into_user)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(cursor::finish(items, limit, &kind(filter.sort), |user| {
        key_of(user, filter.sort)
    }))
}

/// One statement for the roles of a whole page. An account without a role has no entry.
pub(super) async fn roles_of_many(
    pool: &PgPool,
    ids: &[UserId],
) -> Result<HashMap<UserId, Vec<(RoleRef, RoleOrigin)>>, StoreError> {
    let ids: Vec<Uuid> = ids.iter().map(UserId::as_uuid).collect();
    let rows: Vec<(Uuid, Uuid, String, String)> = sqlx::query_as(
        "SELECT ur.user_id, r.id, r.name, ur.origin FROM user_roles ur \
         JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ANY($1) \
         ORDER BY r.name, ur.origin",
    )
    .bind(&ids)
    .fetch_all(pool)
    .await
    .map_err(|e| map_err("read roles of users", e))?;
    let mut roles: HashMap<UserId, Vec<(RoleRef, RoleOrigin)>> = HashMap::new();
    for (user, id, name, origin) in rows {
        let role = RoleRef {
            id: RoleId::from_uuid(id),
            name,
        };
        roles
            .entry(UserId::from_uuid(user))
            .or_default()
            .push((role, parse_origin(&origin)?));
    }
    Ok(roles)
}
