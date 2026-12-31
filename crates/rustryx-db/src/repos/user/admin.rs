//! The administration of accounts: the guarded writes of `rustryx_core::ports::user_admin`.
//!
//! **Locks, always in this order.** First the advisory transaction lock of the administrators
//! ([`lock_administrators`]), then the row of the account `FOR UPDATE`, then the rows of the
//! roles that are assigned (`FOR KEY SHARE`), and last, inside the trigger of a cascading
//! delete, the advisory lock of each project. An edit, a role set and a delete all start with
//! the first one, so the count of the administrators and the write that follows it are never
//! interleaved with another such write: of two requests that each remove one of the last two
//! administrators the second counts after the first has committed.
//!
//! The row lock is what the expected state is compared under. `replace_roles_for_origin` takes
//! the same row lock, so a synchronisation of group roles and an edit run one after the other.

use rustryx_core::identity::{NewUser, ROLE_NX_ADMIN, User};
use rustryx_core::ids::{RoleId, UserId};
use rustryx_core::ports::user_admin::{counts_as_administrator, sorted_roles};
use rustryx_core::ports::{
    InvalidationEvent, PasswordReset, UserCreation, UserProfile, UserRemoval, UserState, UserWrite,
};
use rustryx_core::{Secret, StoreError};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{Row, parse_source, source_label};
use crate::error::map_err;
use crate::repos::common::notify;

/// How often an insert is tried again when the holder of the name is gone by the time its
/// source is read.
const NAME_ATTEMPTS: usize = 3;

/// Serialises the writes that can take the administration from an account. Held until the
/// transaction ends.
async fn lock_administrators(
    tx: &mut PgConnection,
    context: &'static str,
) -> Result<(), StoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('rustryx.last_admin', 0))")
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err(context, e))?;
    Ok(())
}

/// An account whose row this transaction holds.
struct Locked {
    user: User,
    state: UserState,
    /// It holds `nx-admin` through a row of origin `manual`.
    manual_admin: bool,
}

impl Locked {
    fn is_administrator(&self) -> bool {
        counts_as_administrator(&self.user, self.manual_admin)
    }
}

/// Locks the row of the account and reads its writable state. `NotFound` when it is absent.
async fn lock_account(
    tx: &mut PgConnection,
    id: UserId,
    context: &'static str,
) -> Result<Locked, StoreError> {
    let row = sqlx::query_as::<_, Row>(select!("WHERE id = $1 FOR UPDATE"))
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_err(context, e))?
        .ok_or_else(|| StoreError::NotFound("user".to_owned()))?;
    let user = row.into_user()?;
    let manual: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT r.id, r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id \
         WHERE ur.user_id = $1 AND ur.origin = 'manual'",
    )
    .bind(id.as_uuid())
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| map_err(context, e))?;
    let manual_admin = manual.iter().any(|(_, name)| name == ROLE_NX_ADMIN);
    let roles = manual.into_iter().map(|(role, _)| RoleId::from_uuid(role));
    Ok(Locked {
        state: UserState::of(&user, roles),
        user,
        manual_admin,
    })
}

/// True when another account than `id` is an administrator. Read under the advisory lock, so
/// the answer holds until this transaction ends.
async fn has_other_administrator(
    tx: &mut PgConnection,
    id: UserId,
    context: &'static str,
) -> Result<bool, StoreError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users u \
         JOIN user_roles ur ON ur.user_id = u.id AND ur.origin = 'manual' \
         JOIN roles r ON r.id = ur.role_id AND r.name = $1 \
         WHERE u.source = 'local' AND u.enabled AND u.id <> $2)",
    )
    .bind(ROLE_NX_ADMIN)
    .bind(id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| map_err(context, e))
}

/// The roles of `wanted` that exist, with their names. Their rows stay locked against a delete
/// until the transaction ends, so a row that is inserted for one of them cannot lose its role
/// in between.
async fn lock_roles(
    tx: &mut PgConnection,
    wanted: &[Uuid],
    context: &'static str,
) -> Result<Vec<(Uuid, String)>, StoreError> {
    sqlx::query_as("SELECT id, name FROM roles WHERE id = ANY($1) ORDER BY id FOR KEY SHARE")
        .bind(wanted)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_err(context, e))
}

/// The first role of `wanted` that is not among `found`.
fn unknown_role(wanted: &[RoleId], found: &[(Uuid, String)]) -> Option<RoleId> {
    wanted
        .iter()
        .find(|role| !found.iter().any(|(id, _)| *id == role.as_uuid()))
        .copied()
}

fn uuids(roles: &[RoleId]) -> Vec<Uuid> {
    roles.iter().map(RoleId::as_uuid).collect()
}

async fn insert_manual_roles(
    tx: &mut PgConnection,
    id: Uuid,
    roles: &[Uuid],
    context: &'static str,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO user_roles (user_id, role_id, origin) \
         SELECT $1, r, 'manual' FROM unnest($2::uuid[]) AS r ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(roles)
    .execute(&mut *tx)
    .await
    .map_err(|e| map_err(context, e))?;
    Ok(())
}

/// Inserts the account unless its name is taken. The unique index on `lower(username)` decides,
/// so of two requests for one name, in whatever case, one gets `None`.
async fn insert_account(
    tx: &mut PgConnection,
    new: &NewUser,
    context: &'static str,
) -> Result<Option<User>, StoreError> {
    sqlx::query_as::<_, Row>(
        "INSERT INTO users (id, username, source, issuer, subject, email, display_name, \
         password_hash) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         ON CONFLICT (lower(username)) DO NOTHING \
         RETURNING id, username, source, issuer, subject, email, display_name, enabled, \
         password_hash, tokens_valid_after, created_at",
    )
    .bind(UserId::generate().as_uuid())
    .bind(&new.username)
    .bind(source_label(new.source))
    .bind(&new.issuer)
    .bind(&new.subject)
    .bind(&new.email)
    .bind(&new.display_name)
    .bind(new.password_hash.as_ref().map(Secret::expose))
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| map_err(context, e))?
    .map(Row::into_user)
    .transpose()
}

pub(super) async fn create_with_roles(
    pool: &PgPool,
    new: &NewUser,
    manual_roles: &[RoleId],
) -> Result<UserCreation, StoreError> {
    let context = "create user with roles";
    let wanted = sorted_roles(manual_roles.iter().copied());
    for _ in 0..NAME_ATTEMPTS {
        let mut tx = pool.begin().await.map_err(|e| map_err(context, e))?;
        let Some(user) = insert_account(&mut tx, new, context).await? else {
            let holder: Option<String> =
                sqlx::query_scalar("SELECT source FROM users WHERE lower(username) = lower($1)")
                    .bind(&new.username)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| map_err(context, e))?;
            match holder {
                Some(source) => return Ok(UserCreation::NameTaken(parse_source(&source)?)),
                // The holder was deleted since the insert met it: the name may be free now.
                None => continue,
            }
        };
        let found = lock_roles(&mut tx, &uuids(&wanted), context).await?;
        if let Some(unknown) = unknown_role(&wanted, &found) {
            // The transaction is dropped, and the account with it.
            return Ok(UserCreation::UnknownRole(unknown));
        }
        insert_manual_roles(&mut tx, user.id.as_uuid(), &uuids(&wanted), context).await?;
        notify(&mut tx, &InvalidationEvent::User(user.id.as_uuid())).await?;
        tx.commit().await.map_err(|e| map_err(context, e))?;
        return Ok(UserCreation::Created(user));
    }
    Err(StoreError::Conflict("username already exists".to_owned()))
}

pub(super) async fn edit_seen(
    pool: &PgPool,
    id: UserId,
    seen: &UserState,
    next: &UserProfile,
    cut: OffsetDateTime,
) -> Result<UserWrite, StoreError> {
    let context = "edit user";
    let mut tx = pool.begin().await.map_err(|e| map_err(context, e))?;
    lock_administrators(&mut tx, context).await?;
    let current = lock_account(&mut tx, id, context).await?;
    if current.state != *seen {
        return Ok(UserWrite::Stale);
    }
    if !next.enabled
        && current.is_administrator()
        && !has_other_administrator(&mut tx, id, context).await?
    {
        return Ok(UserWrite::LastAdmin);
    }
    // The cut moves only when the account is switched off, and in the statement that does it:
    // a disabled account with sessions that go on living cannot exist. `GREATEST` ignores a
    // NULL and never moves a later cut back.
    sqlx::query(
        "UPDATE users SET display_name = $2, email = $3, enabled = $4, \
         tokens_valid_after = CASE WHEN enabled AND NOT $4 \
             THEN GREATEST(tokens_valid_after, $5) ELSE tokens_valid_after END \
         WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(&next.display_name)
    .bind(&next.email)
    .bind(next.enabled)
    .bind(cut)
    .execute(&mut *tx)
    .await
    .map_err(|e| map_err(context, e))?;
    notify(&mut tx, &InvalidationEvent::User(id.as_uuid())).await?;
    tx.commit().await.map_err(|e| map_err(context, e))?;
    Ok(UserWrite::Written)
}

pub(super) async fn set_manual_roles_seen(
    pool: &PgPool,
    id: UserId,
    seen: &UserState,
    roles: &[RoleId],
) -> Result<UserWrite, StoreError> {
    let context = "set manual user roles";
    let wanted = sorted_roles(roles.iter().copied());
    let mut tx = pool.begin().await.map_err(|e| map_err(context, e))?;
    lock_administrators(&mut tx, context).await?;
    let current = lock_account(&mut tx, id, context).await?;
    if current.state != *seen {
        return Ok(UserWrite::Stale);
    }
    let found = lock_roles(&mut tx, &uuids(&wanted), context).await?;
    if let Some(unknown) = unknown_role(&wanted, &found) {
        return Ok(UserWrite::UnknownRole(unknown));
    }
    let keeps_admin = found.iter().any(|(_, name)| name == ROLE_NX_ADMIN);
    if !keeps_admin
        && current.is_administrator()
        && !has_other_administrator(&mut tx, id, context).await?
    {
        return Ok(UserWrite::LastAdmin);
    }
    sqlx::query(
        "DELETE FROM user_roles \
         WHERE user_id = $1 AND origin = 'manual' AND role_id <> ALL($2::uuid[])",
    )
    .bind(id.as_uuid())
    .bind(uuids(&wanted))
    .execute(&mut *tx)
    .await
    .map_err(|e| map_err(context, e))?;
    insert_manual_roles(&mut tx, id.as_uuid(), &uuids(&wanted), context).await?;
    notify(&mut tx, &InvalidationEvent::User(id.as_uuid())).await?;
    tx.commit().await.map_err(|e| map_err(context, e))?;
    Ok(UserWrite::Written)
}

/// Deletes the account, also when it is the last project administrator of a project: the
/// guard of `project_members` is lifted for this transaction, because an account that is gone
/// cannot administer anything, and the projects it leaves without one are reported.
///
/// What refers to the account goes with it or forgets it, by the foreign keys of the schema.
/// Its role rows, its personal tokens and its own project memberships are deleted. Robot
/// accounts it created stay usable with an empty `created_by`, and so do the projects,
/// components, assets and labels that name it as their author.
pub(super) async fn delete_seen(
    pool: &PgPool,
    id: UserId,
    seen: Option<&UserState>,
) -> Result<UserRemoval, StoreError> {
    let context = "delete user";
    let mut tx = pool.begin().await.map_err(|e| map_err(context, e))?;
    lock_administrators(&mut tx, context).await?;
    let current = lock_account(&mut tx, id, context).await?;
    if seen.is_some_and(|seen| current.state != *seen) {
        return Ok(UserRemoval::Stale);
    }
    if current.is_administrator() && !has_other_administrator(&mut tx, id, context).await? {
        return Ok(UserRemoval::LastAdmin);
    }
    let administered: Vec<Uuid> = sqlx::query_scalar(
        "SELECT project_id FROM project_members \
         WHERE subject_kind = 'user' AND user_id = $1 AND role = 'project_admin'",
    )
    .bind(id.as_uuid())
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| map_err(context, e))?;
    let _: String = sqlx::query_scalar("SELECT set_config('rustryx.allow_last_admin', 'on', true)")
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_err(context, e))?;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_err(context, e))?;
    // Read after the delete: its trigger holds the lock of each of these projects by now, so
    // no other administrator of one of them can leave or join before this commits.
    let projects_without_admin: Vec<String> = sqlx::query_scalar(
        "SELECT p.name FROM projects p WHERE p.id = ANY($1) AND NOT EXISTS \
         (SELECT 1 FROM project_members m WHERE m.project_id = p.id AND m.role = 'project_admin') \
         ORDER BY p.name",
    )
    .bind(&administered)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| map_err(context, e))?;
    notify(&mut tx, &InvalidationEvent::User(id.as_uuid())).await?;
    tx.commit().await.map_err(|e| map_err(context, e))?;
    Ok(UserRemoval::Removed {
        projects_without_admin,
    })
}

/// One statement for the hash and the cut, as in a password change, without a comparison: an
/// administrator replaces whatever is stored. The `users` constraints refuse a text that is no
/// password hash.
pub(super) async fn reset_password(
    pool: &PgPool,
    id: UserId,
    new_hash: &str,
    cut: OffsetDateTime,
) -> Result<PasswordReset, StoreError> {
    let context = "reset password";
    let mut tx = pool.begin().await.map_err(|e| map_err(context, e))?;
    let result = sqlx::query(
        "UPDATE users SET password_hash = $2, \
         tokens_valid_after = GREATEST(tokens_valid_after, $3) \
         WHERE id = $1 AND source = 'local'",
    )
    .bind(id.as_uuid())
    .bind(new_hash)
    .bind(cut)
    .execute(&mut *tx)
    .await
    .map_err(|e| map_err(context, e))?;
    if result.rows_affected() == 1 {
        notify(&mut tx, &InvalidationEvent::User(id.as_uuid())).await?;
        tx.commit().await.map_err(|e| map_err(context, e))?;
        return Ok(PasswordReset::Reset);
    }
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)")
        .bind(id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_err(context, e))?;
    if exists {
        Ok(PasswordReset::NotLocal)
    } else {
        Err(StoreError::NotFound("user".to_owned()))
    }
}
