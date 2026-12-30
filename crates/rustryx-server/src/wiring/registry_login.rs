//! Turns a verified registry bearer into a principal for `/v2`.
//!
//! The token can only narrow what the account may do. The `/v2` handler checks the repository
//! grant on the addressed image. The principal keeps the scopes of the API token the caller
//! signed in with, or no token scopes after a password login, so a group can still apply those
//! scopes to each member. A grant names the repository the client addressed, not the members.
//!
//! A bearer obtained with an API token is good only while that token is: the token is read on
//! every request, so a revocation holds from the next one on. Nothing between the bearer and this
//! read is cached.
//!
//! Whether the registry signed a bearer is also asked alone, by the guard of failed credentials,
//! for an address that has no failed check left. That answer reads no store and accepts nobody.

use std::sync::Arc;

use async_trait::async_trait;
use rustryx_api::RegistryBearerTokens;
use rustryx_core::error::{AuthError, StoreError};
use rustryx_core::identity::{AuthMethod, Principal, User};
use rustryx_core::ids::{ApiTokenId, UserId};
use rustryx_core::ports::{Clock, TokenRepo, TokenState, UserRepo};
#[cfg(test)]
use rustryx_format_oci::{Action, GrantResource};
use rustryx_format_oci::{OciTokenService, RegistryTokenClaims, TokenError};

/// Verifies registry bearers and loads the account they name.
pub struct RegistryLogin {
    bearers: OciTokenService,
    users: Arc<dyn UserRepo>,
    api_tokens: Arc<dyn TokenRepo>,
    clock: Arc<dyn Clock>,
}

impl RegistryLogin {
    /// Builds the acceptor over the service that issues the bearers, the stores of the accounts
    /// and of their API tokens, and the clock that decides whether an API token has expired.
    #[must_use]
    pub fn new(
        bearers: OciTokenService,
        users: Arc<dyn UserRepo>,
        api_tokens: Arc<dyn TokenRepo>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            bearers,
            users,
            api_tokens,
            clock,
        }
    }

    /// The acceptor of a test node whose stores are all `store`.
    #[cfg(test)]
    pub fn in_memory(bearers: &OciTokenService, store: &rustryx_testkit::MemStore) -> Self {
        Self::new(
            bearers.clone(),
            Arc::new(store.clone()),
            Arc::new(store.clone()),
            Arc::new(rustryx_core::ports::SystemClock),
        )
    }

    async fn principal(&self, claims: RegistryTokenClaims) -> Result<Principal, AuthError> {
        if claims.subject == "anonymous"
            && claims.subject_id.is_none()
            && claims.api_token_id.is_none()
        {
            let mut principal = Principal::anonymous();
            principal.expires_at = Some(claims.expires_at);
            return Ok(principal);
        }
        let Some(user_id) = claims.subject_id else {
            return Err(AuthError::InvalidToken("registry token has no account"));
        };
        let user = self.account(user_id, &claims).await?;
        let token_scopes = if let Some(id) = claims.api_token_id {
            Some(self.api_token_scopes(id, user.id).await?)
        } else {
            None
        };
        let roles = self
            .users
            .roles_of(user.id)
            .await
            .map_err(|error| store_failure("read account roles", error))?;
        let mut principal = Principal::new(user.username, user.source, AuthMethod::ApiToken);
        principal.user_id = Some(user.id);
        principal.issuer = user.issuer;
        principal.subject = user.subject;
        principal.email = user.email;
        principal.display_name = user.display_name;
        principal.roles = roles.into_iter().map(|(role, _)| role).collect();
        principal.token_scopes = token_scopes;
        // The API token the caller signed in with, as on a request that presents it directly. Not
        // the id of the bearer, which is not an API token.
        principal.token_id = claims.api_token_id;
        principal.expires_at = Some(claims.expires_at);
        Ok(principal)
    }

    /// The account of the bearer, when it may still sign in.
    async fn account(&self, id: UserId, claims: &RegistryTokenClaims) -> Result<User, AuthError> {
        let user = self
            .users
            .get(id)
            .await
            .map_err(|error| store_failure("read account", error))?
            .ok_or(AuthError::InvalidToken("registry token account is gone"))?;
        if !user.enabled {
            return Err(AuthError::AccountDisabled);
        }
        if user
            .tokens_valid_after
            .is_some_and(|at| claims.issued_at < at)
        {
            return Err(AuthError::TokenRevoked);
        }
        Ok(user)
    }

    /// The scopes of the API token, unless it is gone, belongs to someone else, or cannot be used now.
    async fn api_token_scopes(
        &self,
        id: ApiTokenId,
        owner: UserId,
    ) -> Result<Vec<String>, AuthError> {
        let found = self
            .api_tokens
            .get_owned(id)
            .await
            .map_err(|error| store_failure("read API token", error))?
            .ok_or(AuthError::InvalidToken("API token is gone"))?;
        if found.token.user_id != owner {
            return Err(AuthError::InvalidToken("API token of another account"));
        }
        match TokenState::of(&found.token, self.clock.now()) {
            TokenState::Active => Ok(found.token.scopes),
            TokenState::Expired => Err(AuthError::TokenExpired),
            TokenState::Revoked => Err(AuthError::TokenRevoked),
        }
    }
}

/// A store that cannot be reached is a 503 the client retries, like in the authentication chain.
/// Anything else is a fault of the node. Neither lets the bearer pass.
fn store_failure(context: &'static str, error: StoreError) -> AuthError {
    match error {
        StoreError::Unavailable(detail) => {
            tracing::warn!(context, %detail, "metadata store unavailable");
            AuthError::ProviderUnavailable(format!("metadata store unavailable during {context}"))
        }
        other => AuthError::Backend {
            context,
            source: Box::new(other),
        },
    }
}

#[async_trait]
impl RegistryBearerTokens for RegistryLogin {
    async fn accept(&self, token: &str) -> Result<Option<Principal>, AuthError> {
        if !self.bearers.recognizes(token) {
            return Ok(None);
        }
        // From here on the answer is final: the chain never sees a token of the registry.
        let claims = self.bearers.verify(token).map_err(token_error)?;
        self.principal(claims).await.map(Some)
    }

    fn is_signed(&self, token: &str) -> bool {
        self.bearers.verify(token).is_ok()
    }
}

fn token_error(error: TokenError) -> AuthError {
    match error {
        TokenError::Expired => AuthError::TokenExpired,
        TokenError::NotYetValid => AuthError::InvalidToken("registry token is not valid yet"),
        _ => AuthError::InvalidToken("registry token was rejected"),
    }
}

/// `repo:<repository>:<action>` for every repository grant. Pull also grants browse.
#[cfg(test)]
fn repo_scopes(claims: &RegistryTokenClaims) -> Vec<String> {
    let mut scopes = Vec::new();
    for grant in &claims.access {
        let GrantResource::Repository(name) = &grant.resource else {
            continue;
        };
        let Some(repository) = name.split('/').next().filter(|part| !part.is_empty()) else {
            continue;
        };
        for action in &grant.actions {
            let label = match action {
                Action::Pull => "read",
                Action::Push => "write",
                Action::Delete => "delete",
            };
            scopes.push(format!("repo:{repository}:{label}"));
            if *action == Action::Pull {
                scopes.push(format!("repo:{repository}:browse"));
            }
        }
    }
    if scopes.is_empty() {
        scopes.push("oci:none".to_owned());
    }
    scopes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wiring::formats::token_service;
    use rustryx_auth::tokens::{TokenSpec, create_token};
    use rustryx_core::Secret;
    use rustryx_core::identity::UserSource;
    use rustryx_core::ports::SystemClock;
    use rustryx_format_oci::{AccessGrant, Action, GrantResource, TokenRequest};
    use rustryx_rbac::{Rbac, RbacConfig};
    use rustryx_testkit::MemStore;
    use rustryx_testkit::fixtures::user;

    fn claims(access: Vec<AccessGrant>) -> RegistryTokenClaims {
        let now = time::OffsetDateTime::UNIX_EPOCH;
        RegistryTokenClaims {
            issuer: "rustryx-registry".into(),
            subject: "anonymous".into(),
            subject_id: None,
            audience: "rustryx".into(),
            issued_at: now,
            not_before: now,
            expires_at: now,
            token_id: "t".into(),
            api_token_id: None,
            access,
        }
    }

    #[test]
    fn a_pull_grant_is_read_and_browse_on_the_repository_only() {
        let scopes = repo_scopes(&claims(vec![AccessGrant {
            resource: GrantResource::Repository("library/alpine".into()),
            actions: vec![Action::Pull],
        }]));
        assert_eq!(
            scopes,
            vec![
                "repo:library:read".to_owned(),
                "repo:library:browse".to_owned()
            ]
        );
    }

    #[tokio::test]
    async fn the_principal_names_the_api_token_of_the_login_and_no_other() {
        let store = MemStore::with_builtin_roles();
        let alice = UserRepo::create(&store, &user("alice", UserSource::Local))
            .await
            .expect("account");
        let token = create_token(&store, &SystemClock, alice.id, TokenSpec::new("ci"))
            .await
            .expect("API token");
        let shared = Arc::new(store.clone());
        let rbac = Rbac::new(shared.clone(), shared.clone(), &RbacConfig::default());
        let key = Secret::new("test-cookie-key");
        let bearers = token_service(shared, Arc::new(rbac), Arc::new(SystemClock), &key)
            .expect("token service");
        let login = RegistryLogin::in_memory(&bearers, &store);
        for signed_in_with in [Some(token.record.id), None] {
            let mut caller = Principal::new("alice", UserSource::Local, AuthMethod::BasicLocal);
            caller.user_id = Some(alice.id);
            caller.token_id = signed_in_with;
            let issued = bearers.issue(&caller, &TokenRequest::default()).await;
            let accepted = login.accept(&issued.expect("a bearer").token).await;
            let principal = accepted.expect("accepted").expect("a registry token");
            assert_eq!(principal.user_id, Some(alice.id));
            assert_eq!(principal.token_id, signed_in_with);
            assert_eq!(principal.token_scopes, signed_in_with.map(|_| Vec::new()));
        }
    }

    #[tokio::test]
    async fn a_registry_bearer_keeps_the_scopes_of_the_api_token() {
        let store = MemStore::with_builtin_roles();
        let alice = UserRepo::create(&store, &user("alice", UserSource::Local))
            .await
            .expect("account");
        let mut spec = TokenSpec::new("ci");
        spec.scopes = vec!["repo:all:read".into(), "repo:first:read".into()];
        let token = create_token(&store, &SystemClock, alice.id, spec)
            .await
            .expect("API token");
        let shared = Arc::new(store.clone());
        let rbac = Rbac::new(shared.clone(), shared.clone(), &RbacConfig::default());
        let key = Secret::new("test-cookie-key");
        let bearers = token_service(shared, Arc::new(rbac), Arc::new(SystemClock), &key)
            .expect("token service");
        let login = RegistryLogin::in_memory(&bearers, &store);
        let mut caller = Principal::new("alice", UserSource::Local, AuthMethod::ApiToken);
        caller.user_id = Some(alice.id);
        caller.token_id = Some(token.record.id);
        caller.token_scopes = Some(token.record.scopes.clone());
        let issued = bearers.issue(&caller, &TokenRequest::default()).await;
        let accepted = login.accept(&issued.expect("a bearer").token).await;
        let principal = accepted.expect("accepted").expect("a registry token");
        assert_eq!(
            principal.token_scopes.as_deref(),
            Some(["repo:all:read".to_owned(), "repo:first:read".to_owned()].as_slice())
        );
    }

    #[test]
    fn no_repository_grant_does_not_become_an_empty_scope_list() {
        let scopes = repo_scopes(&claims(Vec::new()));
        assert_eq!(scopes, vec!["oci:none".to_owned()]);
    }
}
