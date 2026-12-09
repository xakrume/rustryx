//! Robot tokens: the second lookup for a well-formed `ryx_` secret.
//!
//! Personal tokens are claimed first. A hash that table does not know is not a refusal,
//! so this authenticator can find the same secret in `robot_tokens`. A disabled, revoked
//! or expired robot is refused. An expiry at or before now is `AuthError::TokenExpired`,
//! which the HTTP layer answers with 401.

#![allow(clippy::missing_errors_doc)]

use std::sync::Arc;

use async_trait::async_trait;
use rustryx_core::Secret;
use rustryx_core::error::AuthError;
use rustryx_core::identity::{
    API_TOKEN_PREFIX, AuthContext, AuthMethod, Credentials, Principal, UserSource,
};
use rustryx_core::ids::RobotTokenId;
use rustryx_core::ports::{Authenticator, Clock, RobotTokenRepo};
use rustryx_core::project::ProjectName;
use rustryx_core::robot::{NewRobotToken, RobotToken};
use subtle::ConstantTimeEq;

use crate::passwords::errmap::store_failure;
use crate::tokens::{generate_token_secret, hash_token, is_well_formed_token};

/// A robot that was just created. The secret is only in this value: the stored row keeps the hash.
#[derive(Debug)]
pub struct IssuedRobot {
    /// The token to show once.
    pub secret: Secret,
    /// The stored row.
    pub record: RobotToken,
}

/// Creates a robot, stores the hash, and returns the secret once.
///
/// `prefix` is the installation's robot prefix (`robot` in the documented name
/// `robot+<project>+<short name>`).
///
/// # Errors
/// The short name or the full name breaks the stored constraints, or the store write fails.
pub async fn issue_robot(
    repo: &dyn RobotTokenRepo,
    clock: &dyn Clock,
    prefix: &str,
    project: Option<&ProjectName>,
    request: NewRobotToken,
) -> Result<IssuedRobot, AuthError> {
    RobotToken::validate_short_name(&request.short_name)
        .map_err(|_| AuthError::InvalidToken("invalid robot name"))?;
    let name = RobotToken::full_name(prefix, project, &request.short_name);
    RobotToken::validate_name(&name).map_err(|_| AuthError::InvalidToken("invalid robot name"))?;
    let secret = generate_token_secret();
    let shown: String = secret
        .expose()
        .chars()
        .take(API_TOKEN_PREFIX.len() + 4)
        .collect();
    let record = request.into_token(
        RobotTokenId::generate(),
        name,
        hash_token(secret.expose()),
        shown,
        clock.now(),
    );
    repo.create(&record)
        .await
        .map_err(|error| store_failure("robot create", error))?;
    Ok(IssuedRobot { secret, record })
}

/// Authenticates project and system robots.
pub struct RobotAuthenticator {
    robots: Arc<dyn RobotTokenRepo>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for RobotAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RobotAuthenticator").finish_non_exhaustive()
    }
}

impl RobotAuthenticator {
    /// Creates the authenticator.
    #[must_use]
    pub fn new(robots: Arc<dyn RobotTokenRepo>, clock: Arc<dyn Clock>) -> Self {
        Self { robots, clock }
    }

    fn candidate(credentials: &Credentials) -> Option<(&str, bool)> {
        match credentials {
            Credentials::Bearer(secret) if secret.expose().starts_with(API_TOKEN_PREFIX) => {
                Some((secret.expose(), false))
            }
            Credentials::Basic { password, .. }
                if password.expose().starts_with(API_TOKEN_PREFIX) =>
            {
                Some((password.expose(), true))
            }
            _ => None,
        }
    }

    fn reject(via_basic: bool) -> AuthError {
        if via_basic {
            AuthError::InvalidCredentials
        } else {
            AuthError::InvalidToken("unknown API token")
        }
    }

    fn principal(token: &RobotToken) -> Principal {
        let mut principal = Principal::new(
            token.name.clone(),
            UserSource::Local,
            AuthMethod::RobotToken,
        );
        principal.token_scopes = Some(token.scopes.clone());
        principal.expires_at = token.expires_at;
        principal
    }
}

#[async_trait]
impl Authenticator for RobotAuthenticator {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        _context: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        let Some((token, via_basic)) = Self::candidate(credentials) else {
            return Ok(None);
        };
        if !is_well_formed_token(token) {
            return Ok(None);
        }
        let hash = hash_token(token);
        let Some(record) = self
            .robots
            .find_by_hash(&hash)
            .await
            .map_err(|error| store_failure("robot lookup", error))?
        else {
            return Err(Self::reject(via_basic));
        };
        let equal: bool = record.token_hash.as_bytes().ct_eq(hash.as_bytes()).into();
        if !equal {
            return Err(Self::reject(via_basic));
        }
        let now = self.clock.now();
        if record.revoked_at.is_some() {
            return Err(AuthError::TokenRevoked);
        }
        if record.expires_at.is_some_and(|expires| expires <= now) {
            return Err(AuthError::TokenExpired);
        }
        if record.disabled_at.is_some() {
            return Err(AuthError::AccountDisabled);
        }
        let _ = self.robots.touch_last_used(record.id, now).await;
        Ok(Some(Self::principal(&record)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use rustryx_core::error::AuthError;
    use rustryx_core::identity::{AuthContext, AuthMethod, Credentials};
    use rustryx_core::ports::{Authenticator, Clock, RobotTokenRepo};
    use rustryx_core::project::ProjectName;
    use rustryx_core::robot::{NewRobotToken, RobotScopeSet};
    use rustryx_testkit::{FixedClock, MemStore};

    use super::{RobotAuthenticator, issue_robot};

    async fn issued(store: &MemStore, clock: &FixedClock) -> rustryx_core::Secret {
        let scopes = RobotScopeSet::parse(&[
            "repo:*:browse".to_owned(),
            "repo:*:read".to_owned(),
            "repo:*:write".to_owned(),
        ])
        .unwrap();
        let mut request = NewRobotToken::new("ci", scopes);
        request.expires_at = Some(clock.now() + time::Duration::hours(1));
        let project = ProjectName::parse("payments").unwrap();
        let issued = issue_robot(store, clock, "robot", Some(&project), request)
            .await
            .unwrap();
        assert_eq!(issued.record.name, "robot+payments+ci");
        assert!(!issued.record.token_hash.contains(issued.secret.expose()));
        issued.secret
    }

    #[tokio::test]
    async fn an_expired_robot_is_refused_and_a_live_one_carries_its_scopes() {
        let store = MemStore::new();
        let clock = FixedClock::default();
        let secret = issued(&store, &clock).await;
        let auth = RobotAuthenticator::new(Arc::new(store.clone()), Arc::new(clock.clone()));
        let ctx = AuthContext::new();
        let bearer = Credentials::Bearer(secret.clone());
        let principal = auth.authenticate(&bearer, &ctx).await.unwrap().unwrap();
        assert_eq!(principal.auth_method, AuthMethod::RobotToken);
        assert_eq!(principal.username, "robot+payments+ci");
        assert_eq!(
            principal.token_scopes.as_deref(),
            Some(
                [
                    "repo:*:browse".to_owned(),
                    "repo:*:read".to_owned(),
                    "repo:*:write".to_owned()
                ]
                .as_slice()
            )
        );

        let scopes = RobotScopeSet::parse(&["repo:*:browse".to_owned()]).unwrap();
        let lasting = issue_robot(
            &store,
            &clock,
            "robot",
            Some(&ProjectName::parse("payments").unwrap()),
            NewRobotToken::new("nightly", scopes),
        )
        .await
        .unwrap();
        RobotTokenRepo::set_disabled(&store, lasting.record.id, true, clock.now(), 1)
            .await
            .unwrap();
        let disabled = auth
            .authenticate(&Credentials::Bearer(lasting.secret), &ctx)
            .await
            .unwrap_err();
        assert!(
            matches!(disabled, AuthError::AccountDisabled),
            "{disabled:?}"
        );

        clock.advance(Duration::from_secs(3601));
        let error = auth.authenticate(&bearer, &ctx).await.unwrap_err();
        assert!(matches!(error, AuthError::TokenExpired), "{error:?}");
    }
}
