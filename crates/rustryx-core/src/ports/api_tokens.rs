//! What the personal tokens of a listing may be narrowed by, and what a read of them and a
//! revocation answer ([`TokenRepo`](super::TokenRepo)).
//!
//! The rules live here as plain functions, so the in-memory double applies the same ones the SQL
//! of `rustryx-db` states, and the state a caller is shown is the one it filtered by.

use time::OffsetDateTime;

use crate::identity::{ApiToken, User, UserSource};
use crate::ids::UserId;

/// Derived state of a personal token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenState {
    /// Usable now.
    Active,
    /// Past its expiry.
    Expired,
    /// Revoked, whatever its expiry.
    Revoked,
}

impl TokenState {
    /// The state of `token` at `now`. It is expired from the instant `expires_at` on, the same
    /// boundary the authenticator refuses it at.
    #[must_use]
    pub fn of(token: &ApiToken, now: OffsetDateTime) -> Self {
        if token.revoked_at.is_some() {
            Self::Revoked
        } else if token.expires_at.is_some_and(|expires| expires <= now) {
            Self::Expired
        } else {
            Self::Active
        }
    }

    /// The name of the state in the API and in the query of `rustryx-db`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }
}

/// Filter of the token listing. The parts combine with AND; the default selects every token.
#[derive(Debug, Clone, Default)]
pub struct TokenFilter {
    /// Only the tokens of this user.
    pub owner: Option<UserId>,
    /// Only tokens in this state.
    pub state: Option<TokenState>,
    /// Only tokens that were never used.
    pub never_used: bool,
    /// Only tokens that expire before this instant. One without an expiry never does.
    pub expiring_before: Option<OffsetDateTime>,
}

impl TokenFilter {
    /// True when `token` is selected at `now`.
    #[must_use]
    pub fn matches(&self, token: &ApiToken, now: OffsetDateTime) -> bool {
        self.owner.is_none_or(|owner| token.user_id == owner)
            && self
                .state
                .is_none_or(|state| TokenState::of(token, now) == state)
            && (!self.never_used || token.last_used_at.is_none())
            && self
                .expiring_before
                .is_none_or(|before| token.expires_at.is_some_and(|expires| expires < before))
    }
}

/// The part of an account that is shown next to its token. It leaves the password hash of the
/// account out of every token listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenOwner {
    /// Login name.
    pub username: String,
    /// Display name.
    pub display_name: Option<String>,
    /// Where the account comes from.
    pub source: UserSource,
}

impl From<&User> for TokenOwner {
    fn from(user: &User) -> Self {
        Self {
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            source: user.source,
        }
    }
}

/// A token with the account it belongs to, whose id is `token.user_id`.
#[derive(Debug, Clone)]
pub struct OwnedToken {
    /// The record.
    pub token: ApiToken,
    /// Its owner.
    pub owner: TokenOwner,
}

/// What [`TokenRepo::revoke`](super::TokenRepo::revoke) found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revocation {
    /// The stored time of the first revocation.
    pub revoked_at: OffsetDateTime,
    /// True when this call revoked the token, false when it was revoked before. Of several calls
    /// at once exactly one gets true, so exactly one writes the audit record.
    pub first: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::ApiTokenId;
    use crate::testing::at;
    use time::Duration;

    fn token(expires_at: Option<OffsetDateTime>, revoked_at: Option<OffsetDateTime>) -> ApiToken {
        ApiToken {
            id: ApiTokenId::generate(),
            user_id: UserId::generate(),
            name: "ci".to_owned(),
            token_hash: "hash".to_owned(),
            display_prefix: "ryx_ab".to_owned(),
            scopes: Vec::new(),
            expires_at,
            revoked_at,
            last_used_at: None,
            created_at: at(),
        }
    }

    #[test]
    fn a_token_expires_at_its_instant_and_a_revoked_one_stays_revoked() {
        let now = at();
        let tick = Duration::NANOSECOND;
        for (expires_at, revoked_at, state) in [
            (None, None, TokenState::Active),
            (Some(now + tick), None, TokenState::Active),
            (Some(now), None, TokenState::Expired),
            (Some(now - tick), None, TokenState::Expired),
            (Some(now - tick), Some(now), TokenState::Revoked),
            (None, Some(now), TokenState::Revoked),
        ] {
            let token = token(expires_at, revoked_at);
            assert_eq!(TokenState::of(&token, now), state, "{token:?}");
        }
    }

    #[test]
    fn every_part_of_a_filter_has_to_match() {
        let now = at();
        let token = token(Some(now + Duration::DAY), None);
        let all = TokenFilter {
            owner: Some(token.user_id),
            state: Some(TokenState::Active),
            never_used: true,
            expiring_before: Some(now + Duration::DAY * 2),
        };
        assert!(TokenFilter::default().matches(&token, now));
        assert!(all.matches(&token, now));
        for other in [
            TokenFilter {
                owner: Some(UserId::generate()),
                ..all.clone()
            },
            TokenFilter {
                state: Some(TokenState::Expired),
                ..all.clone()
            },
            TokenFilter {
                expiring_before: token.expires_at,
                ..all.clone()
            },
        ] {
            assert!(!other.matches(&token, now), "{other:?}");
        }
        let used = ApiToken {
            last_used_at: Some(now),
            ..token.clone()
        };
        assert!(!all.matches(&used, now));
        let endless = ApiToken {
            expires_at: None,
            ..token
        };
        assert!(!all.matches(&endless, now));
    }
}
