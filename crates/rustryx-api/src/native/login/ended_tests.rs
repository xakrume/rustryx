//! A login while the sessions of its account are being ended: what was verified before the end
//! must not come out as a session after it.

use std::time::Duration;

use http::StatusCode;
use rustryx_core::audit::AuditKind;
use rustryx_core::ports::Clock;

use crate::RateLimitSettings;
use crate::session_support::{Browser, Env, EnvBuilder};
use crate::test_support::Reply;

const RIGHT: &str = "correct horse";

/// The failure limit of the client address is on; it allows ten failures.
async fn env() -> Env {
    let mut builder = EnvBuilder::new();
    builder.settings = Box::new(|settings| {
        settings.rate_limit = Some(RateLimitSettings {
            requests_per_second: 1000,
            burst: 1000,
        });
    });
    builder.build().await
}

/// Ends the sessions of alice `later` than now, after each password that is found correct.
fn end_sessions_during_a_login(env: &Env, later: Duration) {
    let alice = env.alice;
    let clock = env.clock.clone();
    env.auth.after_password(Some(Box::new(move |auth| {
        clock.advance(later);
        auth.end_sessions_at(alice, clock.now());
    })));
}

fn assert_no_cookies(reply: &Reply) {
    assert!(reply.headers.get_all("set-cookie").iter().next().is_none());
}

#[tokio::test(start_paused = true)]
async fn must_not_open_a_session_when_the_sessions_ended_during_the_login() {
    let env = env().await;
    end_sessions_during_a_login(&env, Duration::from_micros(1));
    let browser = Browser::new(&env);
    // More often than the address may fail: the password was right, so nothing is charged.
    for _ in 0..12 {
        let reply = browser.login("alice", RIGHT).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.text());
        assert_eq!(reply.error_code(), "invalid_credentials");
        assert_no_cookies(&reply);
    }
    let events = env.audit.events();
    assert_eq!(events.len(), 12);
    for event in &events {
        assert_eq!(event.kind, AuditKind::LoginFailure);
        assert_eq!(
            (event.action.as_str(), event.outcome.as_str()),
            ("auth.login", "failure")
        );
        assert_eq!(event.actor_name, "alice");
        assert_eq!(
            event.detail,
            serde_json::json!({"reason": "sessions_ended"})
        );
    }

    env.auth.after_password(None);
    let reply = browser.login("alice", RIGHT).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
}

/// The cut has whole microseconds, and so has the start of the login, rounded down. Equal is good,
/// as it is for a token: a login right after a sign-out is not refused for a coarse clock.
#[tokio::test(start_paused = true)]
async fn a_login_that_begins_in_the_microsecond_of_the_cut_works_and_one_before_it_does_not() {
    let env = env().await;
    env.clock.advance(Duration::from_nanos(1_789));
    let second = env.clock.now().replace_nanosecond(0).expect("in range");
    let browser = Browser::new(&env);
    for (cut, expected) in [(1, StatusCode::OK), (2, StatusCode::UNAUTHORIZED)] {
        let at = second + time::Duration::microseconds(cut);
        env.auth.end_sessions_at(env.alice, at);
        let reply = browser.login("alice", RIGHT).await;
        assert_eq!(reply.status, expected, "cut at {cut}: {}", reply.text());
    }
}

#[tokio::test(start_paused = true)]
async fn must_not_open_a_session_when_nobody_can_say_whether_they_ended() {
    let env = env().await;
    *env.auth.state_unavailable.lock().expect("lock") = true;
    let reply = Browser::new(&env).login("alice", RIGHT).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.error_code(), "store_unavailable");
    assert_no_cookies(&reply);
    let events = env.audit.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, AuditKind::LoginFailure);
}
