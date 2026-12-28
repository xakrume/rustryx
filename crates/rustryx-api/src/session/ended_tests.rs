//! A session that is ended while a request renews it. Signing in with the provider again is a
//! network call, so there is time for a logout or a password change in the middle.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use http::StatusCode;
use rustryx_core::AuthError;
use rustryx_testkit::FixedClock;

use super::tests::{Rig, key, read, rig};
use super::*;
use crate::SESSION_COOKIE;
use crate::session_support::{Browser, EnvBuilder, FakeAuth, advance};

const MINUTE: Duration = Duration::from_mins(1);

/// How the session ends while the provider is asked.
#[derive(Clone, Copy)]
enum End {
    /// Sign out of every session, or a password change.
    Everywhere,
    /// The logout of this session.
    Here,
    /// The store goes away.
    StoreDown,
}

/// A provider that confirms the groups, and an account whose session ends meanwhile.
struct EndsMeanwhile {
    clock: FixedClock,
    auth: Arc<FakeAuth>,
    end: End,
}

fn set(flag: &Mutex<bool>, value: bool) {
    *flag.lock().unwrap_or_else(PoisonError::into_inner) = value;
}

#[async_trait]
impl SsoSessionRefresher for EndsMeanwhile {
    async fn refresh(
        &self,
        request: &SsoRefreshRequest<'_>,
    ) -> Result<crate::SsoRefreshed, AuthError> {
        self.clock.advance(Duration::from_millis(5));
        let now = self.clock.now();
        match self.end {
            End::Everywhere => self.auth.end_sessions_at(request.user_id, now),
            End::Here => self.auth.revoke_for_test("tid-1"),
            End::StoreDown => set(&self.auth.state_unavailable, true),
        }
        self.clock.advance(Duration::from_millis(5));
        Ok(crate::SsoRefreshed::new(GroupSnapshot {
            groups: vec!["/devs".to_owned()],
            confirmed_at: now,
        }))
    }
}

/// An SSO session that is due for a renewal, and the manager that renews it.
fn renewing(end: End) -> (Rig, CookieSession) {
    let clock = FixedClock::default();
    clock.advance(Duration::from_millis(300));
    let auth = FakeAuth::new(clock.clone());
    let user = UserId::generate();
    let refresher = EndsMeanwhile {
        clock: clock.clone(),
        auth: auth.clone(),
        end,
    };
    let manager = SessionManager::new(
        SessionSettings::default(),
        auth.clone(),
        Arc::new(clock.clone()),
        key(),
        Some(Arc::new(refresher)),
    );
    let groups = GroupSnapshot {
        groups: vec!["/devs".to_owned()],
        confirmed_at: clock.now(),
    };
    let first = manager
        .start(user, Some(groups), Some("carrier"))
        .expect("start");
    clock.advance(MINUTE * 3);
    let rig = Rig {
        clock,
        auth,
        manager,
        user,
    };
    let session = CookieSession {
        sso_carrier: Some("carrier".to_owned()),
        ..read(&rig, &first)
    };
    (rig, session)
}

#[tokio::test(start_paused = true)]
async fn must_not_renew_a_session_that_ended_while_the_provider_was_asked() {
    for end in [End::Everywhere, End::Here] {
        for strict in [true, false] {
            let (rig, session) = renewing(end);
            let error = rig.manager.renew(&session, strict).await.unwrap_err();
            assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(error.code(), "token_expired");
            assert_eq!(
                rig.manager.pending_revocations(),
                0,
                "no token replaced this one"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn must_not_renew_a_session_whose_state_cannot_be_read() {
    for strict in [true, false] {
        let (rig, session) = renewing(End::StoreDown);
        let error = rig.manager.renew(&session, strict).await.unwrap_err();
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error.code(), "store_unavailable");
        assert_eq!(rig.manager.pending_revocations(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn two_requests_that_renew_one_token_at_the_same_time_both_work() {
    let rig = rig();
    let first = rig.manager.start(rig.user, None, None).expect("start");
    let session = read(&rig, &first);
    rig.clock.advance(MINUTE * 20);
    let (one, two) = tokio::join!(
        rig.manager.renew(&session, false),
        rig.manager.renew(&session, true)
    );
    // And one that comes later, inside the grace of the replaced token.
    tokio::time::advance(Duration::from_secs(20)).await;
    let three = rig.manager.renew(&session, false).await;
    for renewed in [one, two, three] {
        let start = renewed.expect("renewed");
        let live = rig
            .auth
            .is_live(rig.user, &start.claims.tid, start.claims.issued_at)
            .await;
        assert!(live.expect("state"));
    }
}

#[tokio::test]
async fn the_refresh_endpoint_says_503_and_a_page_keeps_its_cookie_when_the_store_is_down() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    let cookie = browser.cookie(SESSION_COOKIE);
    advance(&env, MINUTE * 20);
    set(&env.auth.state_unavailable, true);

    let refresh = browser.post("/api/v1/auth/session/refresh", None).await;
    assert_eq!(refresh.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refresh.error_code(), "store_unavailable");
    let page = browser.get("/api/whoami").await;
    assert_eq!((page.status, page.text()), (StatusCode::OK, "alice".into()));
    assert_eq!(
        browser.cookie(SESSION_COOKIE),
        cookie,
        "nothing was reissued"
    );

    set(&env.auth.state_unavailable, false);
    let page = browser.get("/api/whoami").await;
    assert_eq!(page.status, StatusCode::OK);
    assert_ne!(browser.cookie(SESSION_COOKIE), cookie, "the next one is");
}
