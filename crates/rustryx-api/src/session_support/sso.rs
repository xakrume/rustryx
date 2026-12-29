//! The fakes of the SSO login: the interactive flow and the session refresh.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use rustryx_core::error::AuthError;
use rustryx_core::ids::UserId;
use rustryx_core::ports::Clock;
use rustryx_testkit::FixedClock;

use crate::ports::{
    GroupSnapshot, OidcCallback, OidcCompletion, OidcLogin, OidcLoginPort, OidcStart,
    SsoRefreshRequest, SsoRefreshed, SsoSessionRefresher,
};

/// What the SSO adapter saw of a callback: code, state, error and the cookie header.
pub(crate) type CallbackSeen = (Option<String>, Option<String>, Option<String>, String);

/// What happens on the node while the adapter talks to the provider.
type DuringComplete = Box<dyn Fn() + Send>;

/// An SSO adapter that logs `sso-user` in with fixed groups, and records what it was asked.
pub(crate) struct FakeOidc {
    pub clock: FixedClock,
    pub user_id: UserId,
    pub groups: Vec<String>,
    pub available: Mutex<bool>,
    pub next_error: Mutex<Option<fn() -> AuthError>>,
    pub return_to: Mutex<String>,
    pub carrier: Option<String>,
    pub seen: Mutex<Vec<CallbackSeen>>,
    during_complete: Mutex<Option<DuringComplete>>,
}

impl FakeOidc {
    pub(crate) fn new(clock: FixedClock, user_id: UserId, groups: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            clock,
            user_id,
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            available: Mutex::new(true),
            next_error: Mutex::new(None),
            return_to: Mutex::new("/".to_owned()),
            carrier: None,
            seen: Mutex::new(Vec::new()),
            during_complete: Mutex::new(None),
        })
    }

    /// Runs `event` in every callback that succeeds, before its outcome is returned.
    pub(crate) fn during_complete(&self, event: Option<DuringComplete>) {
        *self
            .during_complete
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = event;
    }
}

#[async_trait]
impl OidcLoginPort for FakeOidc {
    fn available(&self) -> bool {
        *self
            .available
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn start(&self, return_to: &str) -> Result<OidcStart, AuthError> {
        if !self.available() {
            return Err(AuthError::ProviderUnavailable("keycloak".into()));
        }
        *self
            .return_to
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = return_to.to_owned();
        Ok(OidcStart::new(
            "https://sso.example.test/auth?state=abc".to_owned(),
            vec!["rustryx_oidc_flow=sealed; Max-Age=600; Path=/api/v1/auth/oidc/callback; HttpOnly; Secure; SameSite=Lax".to_owned()],
        ))
    }

    async fn complete(&self, callback: &OidcCallback<'_>) -> Result<OidcCompletion, AuthError> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((
                callback.code.map(str::to_owned),
                callback.state.map(str::to_owned),
                callback.error.map(str::to_owned),
                callback.cookie_header.to_owned(),
            ));
        let next = self
            .next_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(make) = next {
            return Err(make());
        }
        if let Some(event) = self
            .during_complete
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            event();
        }
        let snapshot = GroupSnapshot {
            groups: self.groups.clone(),
            confirmed_at: self.clock.now(),
        };
        let mut login = OidcLogin::new(self.user_id, snapshot);
        if let Some(carrier) = &self.carrier {
            login = login.with_carrier(carrier.clone());
        }
        Ok(OidcCompletion::new(
            login,
            self.return_to
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            self.clear_cookies(),
        ))
    }

    fn clear_cookies(&self) -> Vec<String> {
        vec!["rustryx_oidc_flow=; Max-Age=0; Path=/api/v1/auth/oidc/callback; HttpOnly; Secure; SameSite=Lax".to_owned()]
    }
}

/// A refresher that answers from a script.
pub(crate) struct FakeRefresher {
    pub clock: FixedClock,
    pub groups: Mutex<Vec<String>>,
    pub fail: Mutex<Option<fn() -> AuthError>>,
    pub calls: AtomicU64,
    pub rotate: bool,
}

impl FakeRefresher {
    pub(crate) fn new(clock: FixedClock, groups: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            clock,
            groups: Mutex::new(groups.iter().map(|g| (*g).to_owned()).collect()),
            fail: Mutex::new(None),
            calls: AtomicU64::new(0),
            rotate: false,
        })
    }
}

#[async_trait]
impl SsoSessionRefresher for FakeRefresher {
    async fn refresh(&self, request: &SsoRefreshRequest<'_>) -> Result<SsoRefreshed, AuthError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let fail = *self.fail.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(make) = fail {
            return Err(make());
        }
        assert_ne!(request.carrier, "");
        let snapshot = GroupSnapshot {
            groups: self
                .groups
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            confirmed_at: self.clock.now(),
        };
        let mut refreshed = SsoRefreshed::new(snapshot);
        if self.rotate {
            refreshed = refreshed.with_carrier("rotated-carrier".to_owned());
        }
        Ok(refreshed)
    }
}
