//! The password of a local account and the end of every session: the adapter between the native
//! endpoints ([`AccountSecurity`]) and `rustryx-auth`.
//!
//! Both operations move `users.tokens_valid_after`, the cut every internal JWT is compared with.
//! It is stored in whole microseconds, the precision a token carries its issue time with, so a
//! session issued after the write is never older than the cut, and one issued before it always is.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rustryx_api::{AccountSecurity, PasswordRefusal};
use rustryx_auth::chain::AuthService;
use rustryx_auth::internal_jwt::whole_microseconds;
use rustryx_auth::passwords::{PasswordPolicyError, Passwords, validate_new_password};
use rustryx_core::Secret;
use rustryx_core::error::DomainError;
use rustryx_core::ids::UserId;
use rustryx_core::ports::{Clock, InvalidationBus, InvalidationEvent, UserRepo};
use time::OffsetDateTime;

/// The principals of one account that the nodes remember.
///
/// The chain keeps a verified principal for up to five minutes and does not read the store while
/// it does. Whoever ends a session or changes a credential forgets them here, after the write.
pub struct CachedPrincipals {
    chain: Arc<AuthService>,
    bus: Arc<dyn InvalidationBus>,
}

impl CachedPrincipals {
    /// Over the chain of this node and the bus to the others.
    #[must_use]
    pub fn new(chain: Arc<AuthService>, bus: Arc<dyn InvalidationBus>) -> Self {
        Self { chain, bus }
    }

    /// Forgets the account on this node at once, and tells the others.
    ///
    /// A bus that is down fails nothing: the write is stored, and another node refuses the old
    /// credential when its cached principal expires, five minutes later at most.
    pub async fn forget(&self, user_id: UserId) {
        // This node first, so the change holds here even if the bus is down.
        self.chain.invalidate_user(user_id);
        let event = InvalidationEvent::User(user_id.as_uuid());
        if let Err(error) = self.bus.publish(event).await {
            tracing::warn!(%error, "could not tell the other nodes to forget the sessions of a user");
        }
    }

    /// Forgets every account on this node at once. The other nodes are told by the store, which
    /// publishes the change of a role or a privilege with its write.
    fn forget_all(&self) {
        self.chain.invalidate_all();
    }
}

/// The rights this node resolved from roles and privileges and keeps for a while.
///
/// The store publishes every change of a role or a privilege, and the listener of the node
/// drops what it kept when the message arrives, which is after the answer to the write. Whoever
/// writes one drops it here before answering, so the next request on this node is decided by
/// what is stored.
pub trait ResolvedRights: Send + Sync {
    /// Drops every resolved right of this node.
    fn drop_all(&self);
}

impl ResolvedRights for rustryx_rbac::Rbac {
    fn drop_all(&self) {
        self.invalidate(&InvalidationEvent::Rbac);
    }
}

/// What the administration of accounts (`catalog/users`) asks of the authentication of the node:
/// the rules and the hash of a password an administrator sets, the cut that ends sessions, and
/// the principals to forget after a write.
#[async_trait]
pub trait AccountKeeper: Send + Sync {
    /// Checks a password against the rules of a password change.
    ///
    /// # Errors
    /// The rule that is broken.
    fn check_new_password(&self, password: &Secret) -> Result<(), PasswordRefusal>;

    /// The hash to store for `password`, computed under the limits of the hashing service.
    ///
    /// # Errors
    /// The service is busy past the time a request may take, or it failed.
    async fn hash(&self, password: &Secret) -> Result<Secret, DomainError>;

    /// The cut that ends every session issued until now. Read right before it is written.
    fn cut(&self) -> OffsetDateTime;

    /// Forgets the principals of the account on every node. Called after the write.
    async fn forget(&self, user_id: UserId);

    /// Forgets what this node resolved from roles and privileges: the rights of every caller
    /// and the principals that name their roles. Called after the write of a role or of a
    /// privilege and before its answer. The other nodes follow the message of the store.
    fn forget_rights(&self);
}

/// The [`AccountKeeper`] of the node.
pub struct KeptAccounts {
    passwords: Arc<Passwords>,
    clock: Arc<dyn Clock>,
    cached: CachedPrincipals,
    rights: Arc<dyn ResolvedRights>,
    /// How long a request may wait for the hashing service: the time a request may take.
    hash_within: Duration,
}

impl KeptAccounts {
    /// Over the hashing service. `clock` is the one the token service issues with: the cut and
    /// the issue times are compared with each other. `rights` is the authorizer of the node; it
    /// is an argument and no setter, so a node cannot be built that keeps rights nobody drops.
    #[must_use]
    pub fn new(
        passwords: Arc<Passwords>,
        clock: Arc<dyn Clock>,
        cached: CachedPrincipals,
        rights: Arc<dyn ResolvedRights>,
        hash_within: Duration,
    ) -> Self {
        Self {
            passwords,
            clock,
            cached,
            rights,
            hash_within,
        }
    }
}

#[async_trait]
impl AccountKeeper for KeptAccounts {
    fn check_new_password(&self, password: &Secret) -> Result<(), PasswordRefusal> {
        validate_new_password(password.expose()).map_err(refusal)
    }

    async fn hash(&self, password: &Secret) -> Result<Secret, DomainError> {
        let deadline = Instant::now() + self.hash_within;
        Ok(self.passwords.hash_before(password, Some(deadline)).await?)
    }

    fn cut(&self) -> OffsetDateTime {
        whole_microseconds(self.clock.now())
    }

    async fn forget(&self, user_id: UserId) {
        self.cached.forget(user_id).await;
    }

    fn forget_rights(&self) {
        self.rights.drop_all();
        self.cached.forget_all();
    }
}

/// The [`AccountSecurity`] of the node.
pub struct StoredAccounts {
    passwords: Arc<Passwords>,
    users: Arc<dyn UserRepo>,
    clock: Arc<dyn Clock>,
    cached: CachedPrincipals,
}

impl StoredAccounts {
    /// Over the hashing service and the accounts. `clock` is the one the token service issues
    /// with: the cut and the issue times are compared with each other.
    #[must_use]
    pub fn new(
        passwords: Arc<Passwords>,
        users: Arc<dyn UserRepo>,
        clock: Arc<dyn Clock>,
        cached: CachedPrincipals,
    ) -> Self {
        Self {
            passwords,
            users,
            clock,
            cached,
        }
    }

    /// The cut that ends every session issued until now. Read right before it is written.
    fn cut(&self) -> OffsetDateTime {
        whole_microseconds(self.clock.now())
    }
}

/// The field error of a broken rule. The texts are for the user, the ones of the error type for
/// the log.
fn refusal(error: PasswordPolicyError) -> PasswordRefusal {
    match error {
        PasswordPolicyError::Blank => {
            PasswordRefusal::new("blank", "The password must not be blank")
        }
        PasswordPolicyError::TooShort => {
            PasswordRefusal::new("too_short", "The password must have at least 12 characters")
        }
        PasswordPolicyError::TooLong => PasswordRefusal::new(
            "too_long",
            "The password must not be longer than 1024 bytes",
        ),
        PasswordPolicyError::ReservedPrefix => PasswordRefusal::new(
            "reserved_prefix",
            "A password must not start with ryx_, the prefix of API tokens",
        ),
    }
}

#[async_trait]
impl AccountSecurity for StoredAccounts {
    fn check_new_password(&self, password: &Secret) -> Result<(), PasswordRefusal> {
        validate_new_password(password.expose()).map_err(refusal)
    }

    async fn change_password(
        &self,
        user_id: UserId,
        verified_hash: &Secret,
        new_password: &Secret,
        deadline: Instant,
    ) -> Result<bool, DomainError> {
        let hash = self
            .passwords
            .hash_before(new_password, Some(deadline))
            .await?;
        let stored = self
            .users
            .change_password_if(user_id, verified_hash.expose(), hash.expose(), self.cut())
            .await?;
        if stored {
            self.cached.forget(user_id).await;
        }
        Ok(stored)
    }

    async fn end_sessions(&self, user_id: UserId) -> Result<(), DomainError> {
        self.users
            .set_tokens_valid_after(user_id, self.cut())
            .await?;
        self.cached.forget(user_id).await;
        Ok(())
    }
}

/// Stand-ins for tests that have no chain.
#[cfg(test)]
pub(super) mod doubles {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rustryx_core::ports::SystemClock;

    use super::*;

    /// An [`AccountKeeper`] that applies the real rules to a password, answers with a hash that
    /// says nothing about it, and notes which accounts it was told to forget and how often it
    /// was told to forget the rights.
    pub struct NotedAccounts {
        clock: Arc<dyn Clock>,
        forgotten: Mutex<Vec<UserId>>,
        rights_forgotten: AtomicUsize,
    }

    impl NotedAccounts {
        /// What every password is hashed to.
        pub const HASH: &'static str = "$argon2id$v=19$m=8,t=1,p=1$bm90ZWRzYWx0$bm90ZWRoYXNo";

        pub fn new(clock: Arc<dyn Clock>) -> Self {
            Self {
                clock,
                forgotten: Mutex::new(Vec::new()),
                rights_forgotten: AtomicUsize::new(0),
            }
        }

        /// How often the rights were forgotten.
        pub fn rights_forgotten(&self) -> usize {
            self.rights_forgotten.load(Ordering::SeqCst)
        }

        /// The accounts that were forgotten, in the order of the calls.
        pub fn forgotten(&self) -> Vec<UserId> {
            self.forgotten.lock().expect("lock").clone()
        }
    }

    impl Default for NotedAccounts {
        fn default() -> Self {
            Self::new(Arc::new(SystemClock))
        }
    }

    #[async_trait]
    impl AccountKeeper for NotedAccounts {
        fn check_new_password(&self, password: &Secret) -> Result<(), PasswordRefusal> {
            validate_new_password(password.expose()).map_err(refusal)
        }

        async fn hash(&self, _: &Secret) -> Result<Secret, DomainError> {
            Ok(Secret::new(Self::HASH))
        }

        fn cut(&self) -> OffsetDateTime {
            whole_microseconds(self.clock.now())
        }

        async fn forget(&self, user_id: UserId) {
            self.forgotten.lock().expect("lock").push(user_id);
        }

        fn forget_rights(&self) {
            self.rights_forgotten.fetch_add(1, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use rustryx_auth::passwords::{MAX_PASSWORD_BYTES, MIN_PASSWORD_CHARS};

    use super::*;

    #[test]
    fn every_rule_has_its_own_code_and_the_text_names_the_real_limit() {
        let code = |password: &str| {
            let error = validate_new_password(password).expect_err("refused");
            refusal(error)
        };
        assert_eq!(code("            ").code, "blank");
        let short = code("eleven char");
        assert_eq!(short.code, "too_short");
        assert!(short.message.contains(&MIN_PASSWORD_CHARS.to_string()));
        let long = code(&"x".repeat(MAX_PASSWORD_BYTES + 1));
        assert_eq!(long.code, "too_long");
        assert!(long.message.contains(&MAX_PASSWORD_BYTES.to_string()));
        assert_eq!(code("ryx_looks_like_a_token").code, "reserved_prefix");
    }
}
