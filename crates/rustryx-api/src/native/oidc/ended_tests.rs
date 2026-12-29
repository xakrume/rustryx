//! A callback while the sessions of its account are being ended: a sign-in that began before the
//! end must not come out as a session after it.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use http::{Method, StatusCode};
use rustryx_core::audit::AuditKind;
use rustryx_core::error::AuthError;
use rustryx_core::identity::{AuthContext, Credentials, Principal};
use rustryx_core::ids::UserId;
use rustryx_core::ports::{Authenticator, Clock};
use rustryx_testkit::FixedClock;

use crate::session_support::{Browser, Env, EnvBuilder, FakeAuth, FakeOidc};
use crate::test_support::{Reply, StubAuth, call, get_request, request};

const CALLBACK: &str = "/api/v1/auth/oidc/callback?code=a&state=b";
const MICROSECOND: Duration = Duration::from_micros(1);

async fn env() -> Env {
    let mut builder = EnvBuilder::new();
    builder.oidc = true;
    builder.build().await
}

fn port(env: &Env) -> &FakeOidc {
    env.oidc.as_ref().expect("port")
}

/// Ends the sessions of the user a microsecond after the callback began, before its token is
/// signed: the chain accepts that token.
fn end_sessions_during_the_callback(env: &Env) {
    let (auth, clock, user) = (env.auth.clone(), env.clock.clone(), port(env).user_id);
    port(env).during_complete(Some(Box::new(move || {
        clock.advance(MICROSECOND);
        auth.end_sessions_at(user, clock.now());
    })));
}

/// The routes of `env` with another chain.
fn router_with(env: &Env, chain: Arc<dyn Authenticator>) -> Router {
    let state = env.state.clone().with_authenticator(chain);
    let (router, _) = crate::RouterBuilder::new(state)
        .module(Arc::new(crate::NativeAuthModule::new(env.deps_for_test())))
        .build_with_catalog();
    router
}

/// The flow cookie is cleared, and that is the only cookie of the answer.
fn assert_no_session(reply: &Reply) {
    let cookies: Vec<&str> = reply
        .headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(cookies.len(), 1, "{cookies:?}");
    assert!(cookies[0].starts_with("rustryx_oidc_flow=;") && cookies[0].contains("Max-Age=0"));
}

/// One row was written, for a failed sign-in with this detail.
fn assert_one_failure(env: &Env, detail: &serde_json::Value) {
    let events = env.audit.events();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.kind, AuditKind::LoginFailure);
    assert_eq!(
        (event.action.as_str(), event.outcome.as_str()),
        ("auth.oidc_login", "failure")
    );
    assert_eq!(event.actor_name, "unknown");
    assert_eq!(&event.detail, detail);
}

fn sessions_ended() -> serde_json::Value {
    serde_json::json!({"code": "oidc_callback_invalid", "reason": "sessions_ended"})
}

#[tokio::test]
async fn must_not_open_a_session_when_the_sessions_ended_during_the_callback() {
    let env = env().await;
    end_sessions_during_the_callback(&env);
    let browser = Browser::new(&env);
    let reply = browser.get(CALLBACK).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.text());
    assert_eq!(reply.error_code(), "oidc_callback_invalid");
    assert_no_session(&reply);
    assert_one_failure(&env, &sessions_ended());

    port(&env).during_complete(None);
    let reply = browser.get(CALLBACK).await;
    assert_eq!(reply.status, StatusCode::FOUND, "{}", reply.text());
    assert_eq!(browser.get("/api/whoami").await.text(), "sso-user");
}

#[tokio::test]
async fn a_browser_goes_back_to_the_login_page_when_the_sessions_ended_during_the_callback() {
    let env = env().await;
    end_sessions_during_the_callback(&env);
    let page = request(Method::GET, CALLBACK)
        .header("accept", "text/html,application/xhtml+xml,*/*;q=0.8")
        .header("x-request-id", "req-42")
        .body(Body::empty())
        .expect("request");
    let reply = call(&env.router, page).await;
    assert_eq!(reply.status, StatusCode::FOUND);
    assert_eq!(
        reply.header("location"),
        Some("/login?error=oidc_callback_invalid&request_id=req-42")
    );
    assert_no_session(&reply);
    assert_one_failure(&env, &sessions_ended());
}

/// The cut has whole microseconds, and so has the start of the callback, rounded down. Equal is
/// good, as it is for a token. The token is signed a microsecond after the start, so the chain
/// accepts it in both cases.
#[tokio::test]
async fn a_callback_that_begins_in_the_microsecond_of_the_cut_works_and_one_before_it_does_not() {
    for (cut, expected) in [(1, StatusCode::FOUND), (2, StatusCode::BAD_REQUEST)] {
        let env = env().await;
        let second = env.clock.now();
        env.clock.advance(Duration::from_nanos(1_789));
        let at = second + time::Duration::microseconds(cut);
        env.auth.end_sessions_at(port(&env).user_id, at);
        let clock = env.clock.clone();
        port(&env).during_complete(Some(Box::new(move || clock.advance(MICROSECOND))));
        let reply = Browser::new(&env).get(CALLBACK).await;
        assert_eq!(reply.status, expected, "cut at {cut}: {}", reply.text());
    }
}

#[tokio::test]
async fn must_not_open_a_session_when_nobody_can_say_whether_they_ended() {
    let env = env().await;
    *env.auth.state_unavailable.lock().expect("lock") = true;
    let reply = Browser::new(&env).get(CALLBACK).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.error_code(), "store_unavailable");
    assert_no_session(&reply);
    assert_one_failure(&env, &serde_json::json!({"code": "store_unavailable"}));
}

/// The chain of the harness, asked a moment after the sessions of the user were ended.
struct EndedBeforeTheChain {
    auth: Arc<FakeAuth>,
    clock: FixedClock,
    user: UserId,
}

#[async_trait]
impl Authenticator for EndedBeforeTheChain {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        context: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        self.clock.advance(MICROSECOND);
        self.auth.end_sessions_at(self.user, self.clock.now());
        self.auth.authenticate(credentials, context).await
    }
}

#[tokio::test]
async fn sessions_that_end_between_the_signature_and_the_chain_get_the_same_answer() {
    let env = env().await;
    let chain = EndedBeforeTheChain {
        auth: env.auth.clone(),
        clock: env.clock.clone(),
        user: port(&env).user_id,
    };
    let reply = call(&router_with(&env, Arc::new(chain)), get_request(CALLBACK)).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.text());
    assert_eq!(reply.error_code(), "oidc_callback_invalid");
    assert_no_session(&reply);
    assert_one_failure(&env, &sessions_ended());
}

/// The question about the sessions is answered no for a disabled account as well, so the chain
/// has to speak first.
#[tokio::test]
async fn an_account_the_chain_refuses_keeps_its_answer_when_its_sessions_ended_too() {
    let cases: [(fn() -> AuthError, StatusCode, &str); 2] = [
        (
            || AuthError::AccountDisabled,
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
        ),
        (
            || AuthError::GroupLookupFailed("no mapped group and no default role".into()),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
    ];
    for (refusal, status, code) in cases {
        let env = env().await;
        end_sessions_during_the_callback(&env);
        let router = router_with(&env, StubAuth::failing(refusal));
        let reply = call(&router, get_request(CALLBACK)).await;
        assert_eq!((reply.status, reply.error_code().as_str()), (status, code));
        assert_no_session(&reply);
        assert_one_failure(&env, &serde_json::json!({"code": code}));
    }
}
