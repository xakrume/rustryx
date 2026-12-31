//! [`TokenRepo`] on `PostgreSQL`.

use std::collections::HashMap;

use async_trait::async_trait;
use rustryx_core::StoreError;
use rustryx_core::identity::ApiToken;
use rustryx_core::ids::{ApiTokenId, UserId};
use rustryx_core::ports::{
    InvalidationEvent, OwnedToken, Page, PageRequest, Revocation, TokenFilter, TokenOwner,
    TokenRepo, TokenState,
};
use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use super::common::{notify, to_u64};
use super::user::parse_source;
use crate::cursor::{self, TimePosition};
use crate::error::map_err;

const PAGE: &str = "token";

macro_rules! select {
    ($($tail:literal),*) => {
        concat!(
            "SELECT id, user_id, name, token_hash, display_prefix, scopes, expires_at, revoked_at, \
             last_used_at, created_at FROM user_tokens ",
            $($tail),*
        )
    };
}

/// The columns of [`select`] and those of the owner. The names of `t` keep the row type usable for
/// both.
macro_rules! select_owned {
    ($($tail:literal),*) => {
        concat!(
            "SELECT t.id, t.user_id, t.name, t.token_hash, t.display_prefix, t.scopes, \
             t.expires_at, t.revoked_at, t.last_used_at, t.created_at, \
             u.username AS owner_username, u.display_name AS owner_display_name, \
             u.source AS owner_source \
             FROM user_tokens t JOIN users u ON u.id = t.user_id ",
            $($tail),*
        )
    };
}

/// A write of `last_used_at` is skipped when the stored value is this recent: the column is
/// for humans (stale token audits), and one `UPDATE` per request would make every
/// authenticated request a write.
const LAST_USED_COALESCE_SECS: f64 = 60.0;

/// API tokens (hashes only).
#[derive(Debug, Clone)]
pub struct PgTokenRepo {
    pool: PgPool,
}

impl PgTokenRepo {
    /// Creates the repository over `pool`.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(Debug, FromRow)]
struct Row {
    id: Uuid,
    user_id: Uuid,
    name: String,
    token_hash: String,
    display_prefix: String,
    scopes: Vec<String>,
    expires_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
    last_used_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
}

impl From<Row> for ApiToken {
    fn from(row: Row) -> Self {
        Self {
            id: ApiTokenId::from_uuid(row.id),
            user_id: UserId::from_uuid(row.user_id),
            name: row.name,
            token_hash: row.token_hash,
            display_prefix: row.display_prefix,
            scopes: row.scopes,
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
            last_used_at: row.last_used_at,
            created_at: row.created_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct OwnedRow {
    #[sqlx(flatten)]
    token: Row,
    owner_username: String,
    owner_display_name: Option<String>,
    owner_source: String,
}

impl OwnedRow {
    fn into_owned_token(self) -> Result<OwnedToken, StoreError> {
        Ok(OwnedToken {
            token: self.token.into(),
            owner: TokenOwner {
                username: self.owner_username,
                display_name: self.owner_display_name,
                source: parse_source(&self.owner_source)?,
            },
        })
    }
}

#[async_trait]
impl TokenRepo for PgTokenRepo {
    /// `Conflict` for a duplicate hash and for a hash that is not 64 lowercase hex
    /// characters (check constraint): a malformed value would never match a lookup.
    async fn create(&self, token: &ApiToken) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO user_tokens (id, user_id, name, token_hash, display_prefix, scopes, \
             expires_at, revoked_at, last_used_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(token.id.as_uuid())
        .bind(token.user_id.as_uuid())
        .bind(&token.name)
        .bind(&token.token_hash)
        .bind(&token.display_prefix)
        .bind(&token.scopes)
        .bind(token.expires_at)
        .bind(token.revoked_at)
        .bind(token.last_used_at)
        .bind(token.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_err("create token", e))?;
        Ok(())
    }

    /// Returns the record whatever its state; expiry and revocation are the caller's checks
    /// (the caller maps them to distinct, logged reasons).
    async fn find_by_hash(&self, token_hash: &str) -> Result<Option<ApiToken>, StoreError> {
        Ok(sqlx::query_as::<_, Row>(select!("WHERE token_hash = $1"))
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_err("read token", e))?
            .map(ApiToken::from))
    }

    async fn list_for_user(&self, user_id: UserId) -> Result<Vec<ApiToken>, StoreError> {
        Ok(
            sqlx::query_as::<_, Row>(select!("WHERE user_id = $1 ORDER BY created_at, id"))
                .bind(user_id.as_uuid())
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_err("list tokens", e))?
                .into_iter()
                .map(ApiToken::from)
                .collect(),
        )
    }

    async fn get_owned(&self, id: ApiTokenId) -> Result<Option<OwnedToken>, StoreError> {
        sqlx::query_as::<_, OwnedRow>(select_owned!("WHERE t.id = $1"))
            .bind(id.as_uuid())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_err("read token by id", e))?
            .map(OwnedRow::into_owned_token)
            .transpose()
    }

    /// The state is derived in the query the way [`TokenState::of`] derives it, from the `now` of
    /// the caller and not from the clock of the database. The type keeps microseconds and cuts
    /// the rest of `now` off, which moves no token over the boundary: a stored expiry has no such
    /// rest either.
    async fn list_owned(
        &self,
        filter: &TokenFilter,
        now: OffsetDateTime,
        page: &PageRequest,
    ) -> Result<Page<OwnedToken>, StoreError> {
        let (limit, fetch) = cursor::fetch_limit(page);
        let after = page
            .after
            .as_deref()
            .map(|token| cursor::decode(PAGE, token).and_then(|key| TimePosition::decode(&key)))
            .transpose()?;
        let rows = sqlx::query_as::<_, OwnedRow>(select_owned!(
            "WHERE ($1::uuid IS NULL OR t.user_id = $1) \
             AND ($2::text IS NULL OR $2 = CASE WHEN t.revoked_at IS NOT NULL THEN 'revoked' \
                  WHEN t.expires_at <= $3 THEN 'expired' ELSE 'active' END) \
             AND ($4::bool = false OR t.last_used_at IS NULL) \
             AND ($5::timestamptz IS NULL OR t.expires_at < $5) \
             AND ($6::timestamptz IS NULL OR (t.created_at, t.id) < ($6, $7::uuid)) \
             ORDER BY t.created_at DESC, t.id DESC LIMIT $8"
        ))
        .bind(filter.owner.map(|id| id.as_uuid()))
        .bind(filter.state.map(TokenState::as_str))
        .bind(now)
        .bind(filter.never_used)
        .bind(filter.expiring_before)
        .bind(after.map(|position| position.at))
        .bind(after.map(|position| position.id))
        .bind(fetch)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_err("list tokens with owners", e))?;
        let items = rows
            .into_iter()
            .map(OwnedRow::into_owned_token)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(cursor::finish(items, limit, PAGE, |item| {
            TimePosition {
                at: item.token.created_at,
                id: item.token.id.as_uuid(),
            }
            .encode()
        }))
    }

    /// One statement for the owners of a whole page. Active as [`TokenState::of`] reads it.
    async fn count_active(
        &self,
        owners: &[UserId],
        now: OffsetDateTime,
    ) -> Result<HashMap<UserId, u64>, StoreError> {
        let owners: Vec<Uuid> = owners.iter().map(UserId::as_uuid).collect();
        let rows: Vec<(Uuid, i64)> = sqlx::query_as(
            "SELECT user_id, count(*) FROM user_tokens WHERE user_id = ANY($1) \
             AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $2) \
             GROUP BY user_id",
        )
        .bind(&owners)
        .bind(now)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_err("count active tokens", e))?;
        rows.into_iter()
            .map(|(owner, count)| Ok((UserId::from_uuid(owner), to_u64(count, "count tokens")?)))
            .collect()
    }

    /// Keeps the first revocation time if the token is already revoked, and announces the
    /// change so other nodes drop a principal cached for this token.
    ///
    /// Of two calls at once the second waits for the row, finds it revoked and reads the time the
    /// first one stored: only one of them reports `first`.
    async fn revoke(&self, id: ApiTokenId, at: OffsetDateTime) -> Result<Revocation, StoreError> {
        let context = "revoke token";
        let mut tx = self.pool.begin().await.map_err(|e| map_err(context, e))?;
        let revoked: Option<(Uuid, OffsetDateTime)> = sqlx::query_as(
            "UPDATE user_tokens SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL \
             RETURNING user_id, revoked_at",
        )
        .bind(id.as_uuid())
        .bind(at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_err(context, e))?;
        let first = revoked.is_some();
        let found = match revoked {
            Some(row) => Some(row),
            None => sqlx::query_as(
                "SELECT user_id, revoked_at FROM user_tokens \
                 WHERE id = $1 AND revoked_at IS NOT NULL",
            )
            .bind(id.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_err(context, e))?,
        };
        let Some((owner, revoked_at)) = found else {
            return Err(StoreError::NotFound("token".to_owned()));
        };
        notify(&mut tx, &InvalidationEvent::User(owner)).await?;
        tx.commit().await.map_err(|e| map_err(context, e))?;
        Ok(Revocation { revoked_at, first })
    }

    /// Coalesced: no write when the stored time is within a minute of `at` (or newer). An
    /// unknown id is not an error either, the call is a hint, not a state change.
    async fn touch_last_used(&self, id: ApiTokenId, at: OffsetDateTime) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE user_tokens SET last_used_at = $2 WHERE id = $1 \
             AND (last_used_at IS NULL OR last_used_at < $2 - make_interval(secs => $3))",
        )
        .bind(id.as_uuid())
        .bind(at)
        .bind(LAST_USED_COALESCE_SECS)
        .execute(&self.pool)
        .await
        .map_err(|e| map_err("touch token", e))?;
        Ok(())
    }
}
