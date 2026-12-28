//! The fake behind the password change and the sign-out from every session.
//!
//! The stored hash lives in the [`MemStore`], as it does on a node, and the fake chain of
//! [`FakeAuth`] learns the new password and the cut. A test can put a change of someone else
//! between the moment the handler read the hash and the moment it is compared.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use async_trait::async_trait;
use rustryx_core::error::{DomainError, StoreError};
use rustryx_core::ids::UserId;
use rustryx_core::ports::{Clock, UserRepo};
use rustryx_core::secret::Secret;
use rustryx_testkit::{FixedClock, MemStore};

use super::FakeAuth;
use crate::ports::{AccountSecurity, PasswordRefusal};

/// What the store holds for `password`. Not a hash, and easy to find in a log that leaks it.
pub(crate) fn fake_hash(password: &str) -> String {
    format!("hash-of-{password}")
}

/// A write that reaches the store just before the password change does.
#[derive(Debug, Clone)]
pub(crate) enum Interference {
    /// A login stored the same password with other parameters.
    Rehash,
    /// Someone else changed the password to this one.
    Password(&'static str),
}

pub(crate) struct FakeAccounts {
    clock: FixedClock,
    store: Arc<MemStore>,
    auth: Arc<FakeAuth>,
    interference: Mutex<VecDeque<Interference>>,
    pub(crate) unavailable: Mutex<bool>,
    changes: AtomicU64,
}

impl FakeAccounts {
    pub(crate) fn new(clock: FixedClock, store: Arc<MemStore>, auth: Arc<FakeAuth>) -> Arc<Self> {
        Arc::new(Self {
            clock,
            store,
            auth,
            interference: Mutex::new(VecDeque::new()),
            unavailable: Mutex::new(false),
            changes: AtomicU64::new(0),
        })
    }

    /// One entry for each of the next calls of `change_password`.
    pub(crate) fn interfere(&self, with: &[Interference]) {
        self.interference
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(with.iter().cloned());
    }

    /// How often a change was asked for, stored or not.
    pub(crate) fn changes(&self) -> u64 {
        self.changes.load(Ordering::SeqCst)
    }

    pub(crate) fn set_unavailable(&self, unavailable: bool) {
        *self
            .unavailable
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = unavailable;
    }

    fn check_available(&self) -> Result<(), StoreError> {
        let down = *self
            .unavailable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if down {
            return Err(StoreError::Unavailable("database".into()));
        }
        Ok(())
    }

    async fn stored_hash(&self, user_id: UserId) -> String {
        UserRepo::get(self.store.as_ref(), user_id)
            .await
            .expect("store")
            .and_then(|user| user.password_hash)
            .map(|hash| hash.expose().to_owned())
            .unwrap_or_default()
    }

    async fn apply_interference(&self, user_id: UserId) {
        let next = self
            .interference
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front();
        let hash = match next {
            None => return,
            Some(Interference::Rehash) => format!("{}+", self.stored_hash(user_id).await),
            Some(Interference::Password(password)) => {
                self.auth.set_password(user_id, password);
                fake_hash(password)
            }
        };
        UserRepo::set_password_hash(self.store.as_ref(), user_id, &hash)
            .await
            .expect("store");
    }
}

#[async_trait]
impl AccountSecurity for FakeAccounts {
    fn check_new_password(&self, password: &Secret) -> Result<(), PasswordRefusal> {
        if password.expose().chars().count() < 12 {
            return Err(PasswordRefusal::new("too_short", "Too short"));
        }
        Ok(())
    }

    async fn change_password(
        &self,
        user_id: UserId,
        verified_hash: &Secret,
        new_password: &Secret,
        _deadline: Instant,
    ) -> Result<bool, DomainError> {
        self.changes.fetch_add(1, Ordering::SeqCst);
        self.check_available()?;
        self.apply_interference(user_id).await;
        let new = new_password.expose();
        let cut = self.clock.now();
        let stored = self
            .store
            .change_password_if(user_id, verified_hash.expose(), &fake_hash(new), cut)
            .await
            .expect("store");
        if stored {
            self.auth.set_password(user_id, new);
            self.auth.end_sessions_at(user_id, cut);
        }
        Ok(stored)
    }

    async fn end_sessions(&self, user_id: UserId) -> Result<(), DomainError> {
        self.check_available()?;
        self.auth.end_sessions_at(user_id, self.clock.now());
        Ok(())
    }
}
