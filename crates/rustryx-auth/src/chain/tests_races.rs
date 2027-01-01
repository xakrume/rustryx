//! A change that lands while a request is being authenticated.
//!
//! The request reads the account, the change is written and the caches are told to forget, and
//! only then does the request finish. What it read is out of date by that time, so nothing of
//! it may be remembered: the next request must be decided by what is stored.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use rustryx_core::Secret;
use rustryx_core::error::AuthError;
use rustryx_core::identity::{AuthContext, Credentials, Principal};
use rustryx_core::ports::{Authenticator, UserRepo};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use super::testing::{Harness, deps_for, harness};
use super::{AuthService, AuthServiceConfig, AuthServiceDeps};
use crate::internal_jwt::InternalJwtAuthenticator;

/// The real session authenticator, whose first answer waits until the test lets it go.
struct HeldAuthenticator {
    inner: InternalJwtAuthenticator,
    armed: AtomicBool,
    verified: Notify,
    release: Notify,
}

#[async_trait]
impl Authenticator for HeldAuthenticator {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        context: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        let answer = self.inner.authenticate(credentials, context).await;
        if self.armed.swap(false, Ordering::SeqCst) {
            self.verified.notify_one();
            self.release.notified().await;
        }
        answer
    }
}

struct Race {
    service: Arc<AuthService>,
    held: Arc<HeldAuthenticator>,
}

type Outcome = Result<Option<Principal>, AuthError>;

impl Race {
    fn over(h: &Harness) -> Self {
        let held = Arc::new(HeldAuthenticator {
            inner: InternalJwtAuthenticator::new(Arc::clone(&h.jwt)),
            armed: AtomicBool::new(true),
            verified: Notify::new(),
            release: Notify::new(),
        });
        let deps = AuthServiceDeps {
            internal_jwt: held.clone(),
            ..deps_for(h)
        };
        Self {
            service: Arc::new(AuthService::new(deps, AuthServiceConfig::default())),
            held,
        }
    }

    /// Starts a request and returns once its session was verified and it waits.
    async fn start(&self, token: &str) -> JoinHandle<Outcome> {
        let service = Arc::clone(&self.service);
        let credentials = Credentials::Bearer(Secret::new(token));
        let request = tokio::spawn(async move {
            service
                .authenticate(&credentials, &AuthContext::new())
                .await
        });
        self.held.verified.notified().await;
        request
    }

    async fn finish(&self, request: JoinHandle<Outcome>) -> Outcome {
        self.held.release.notify_one();
        request.await.unwrap()
    }

    async fn bearer(&self, token: &str) -> Outcome {
        self.service
            .authenticate(
                &Credentials::Bearer(Secret::new(token)),
                &AuthContext::new(),
            )
            .await
    }
}

#[tokio::test]
async fn must_not_remember_a_session_verified_before_its_account_was_disabled() {
    let h = harness();
    let alice = h.add_local_user("alice", "correct horse").await;
    let token = h.issue_jwt(&alice, Duration::from_mins(10));
    let race = Race::over(&h);

    let request = race.start(&token).await;
    UserRepo::set_enabled(&h.store, alice.id, false)
        .await
        .unwrap();
    race.service.invalidate_user(alice.id);
    race.finish(request)
        .await
        .expect("the request was verified before the change");

    let next = race.bearer(&token).await;
    assert!(matches!(next, Err(AuthError::AccountDisabled)), "{next:?}");
}

#[tokio::test]
async fn must_not_remember_a_session_verified_before_everything_was_forgotten() {
    let h = harness();
    let alice = h.add_local_user("alice", "correct horse").await;
    let token = h.issue_jwt(&alice, Duration::from_mins(10));
    let race = Race::over(&h);

    let request = race.start(&token).await;
    UserRepo::set_enabled(&h.store, alice.id, false)
        .await
        .unwrap();
    race.service.invalidate_all();
    race.finish(request)
        .await
        .expect("the request was verified before the change");

    let next = race.bearer(&token).await;
    assert!(matches!(next, Err(AuthError::AccountDisabled)), "{next:?}");
}

#[tokio::test]
async fn a_change_of_another_account_does_not_cost_a_session_its_entry() {
    let h = harness();
    let alice = h.add_local_user("alice", "correct horse").await;
    let bob = h.add_local_user("bob", "correct horse").await;
    let token = h.issue_jwt(&alice, Duration::from_mins(10));
    let race = Race::over(&h);

    let request = race.start(&token).await;
    race.service.invalidate_user(bob.id);
    race.finish(request).await.unwrap();

    // Disabled without telling the cache: only a remembered principal still answers.
    UserRepo::set_enabled(&h.store, alice.id, false)
        .await
        .unwrap();
    race.bearer(&token)
        .await
        .expect("the session was remembered");
}
