//! The password change and the sign-out from every session over HTTP, with the fake chain.
//! `crates/rustryx-server/src/wiring/account_tests.rs` runs them with the real one.

use std::net::SocketAddr;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use http::{Method, StatusCode};
use rustryx_core::audit::{AuditEvent, AuditKind};
use rustryx_core::identity::UserSource;
use rustryx_core::ports::UserRepo;
use rustryx_core::secret::Secret;
use serde_json::{Value, json};

use crate::session_support::{
    Account, Browser, Env, EnvBuilder, Interference, ORIGIN, advance, fake_hash,
};
use crate::test_support::{Reply, call, capture_logs, request};
use crate::{CSRF_COOKIE, RateLimitSettings, SESSION_COOKIE};

const PASSWORD: &str = "/api/v1/me/password";
const EVERYWHERE: &str = "/api/v1/me/actions/sign-out-everywhere";
const CURRENT: &str = "correct horse";
const NEW: &str = "a brand new passphrase";

fn change(current: &str, new: &str) -> Value {
    json!({ "current_password": current, "new_password": new })
}

async fn put(browser: &Browser<'_>, body: Value) -> Reply {
    browser.send(Method::PUT, PASSWORD, Some(body), true).await
}

async fn status_of_session(browser: &Browser<'_>) -> StatusCode {
    browser.get("/api/v1/auth/csrf").await.status
}

async fn stored_hash(env: &Env) -> String {
    let user = UserRepo::get(env.store.as_ref(), env.alice).await;
    let hash = user.expect("store").expect("alice").password_hash;
    hash.expect("hash").expose().to_owned()
}

async fn assert_unchanged(env: &Env) {
    assert_eq!(stored_hash(env).await, fake_hash(CURRENT));
    let events = env.audit.events();
    assert!(events.iter().all(|e| e.action != "user.password_change"));
}

fn field(reply: &Reply) -> (String, String) {
    let first = &reply.json()["error"]["details"]["fields"][0];
    let text = |key: &str| first[key].as_str().unwrap_or_default().to_owned();
    (text("field"), text("code"))
}

fn sets_cookies(reply: &Reply) -> bool {
    reply.headers.contains_key("set-cookie")
}

fn last_event(env: &Env) -> AuditEvent {
    env.audit.events().last().expect("an event").clone()
}

// ---- the password change ----------------------------------------------------------------

#[tokio::test]
async fn a_password_change_ends_the_other_sessions_and_this_one_goes_on() {
    let env = EnvBuilder::new().build().await;
    advance(&env, Duration::from_millis(400));
    let (here, elsewhere) = (Browser::new(&env), Browser::new(&env));
    here.login_alice().await;
    elsewhere.login_alice().await;
    let before = here.cookie(SESSION_COOKIE).expect("session");
    let csrf_before = here.cookie(CSRF_COOKIE).expect("csrf");
    advance(&env, Duration::from_millis(100));

    let reply = put(&here, change(CURRENT, NEW)).await;

    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
    assert_eq!(reply.text(), "");
    assert_ne!(here.cookie(SESSION_COOKIE), Some(before));
    assert_ne!(here.cookie(CSRF_COOKIE), Some(csrf_before));
    assert_eq!(status_of_session(&here).await, StatusCode::OK);
    // The CSRF cookie of the answer belongs to the new token: the next unsafe request passes.
    let refreshed = here.post("/api/v1/auth/session/refresh", None).await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.text());
    assert_eq!(
        status_of_session(&elsewhere).await,
        StatusCode::UNAUTHORIZED
    );

    let old = Browser::new(&env).login("alice", CURRENT).await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
    let new = Browser::new(&env).login("alice", NEW).await;
    assert_eq!(new.status, StatusCode::OK);
}

#[tokio::test]
async fn the_new_session_keeps_the_absolute_end_of_the_old_one() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    let login = browser.login_alice().await.json();
    advance(&env, Duration::from_mins(10));
    assert_eq!(
        put(&browser, change(CURRENT, NEW)).await.status,
        StatusCode::NO_CONTENT
    );
    let session = browser.get("/api/v1/auth/session").await.json();
    assert_eq!(session["authenticated"], true);
    assert_eq!(session["absolute_expires_at"], login["absolute_expires_at"]);
}

#[tokio::test]
async fn a_password_change_is_recorded_without_a_secret() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    let reply = put(&browser, change(CURRENT, NEW)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);

    let event = last_event(&env);
    assert_eq!(event.kind, AuditKind::RbacChange);
    assert_eq!(event.action, "user.password_change");
    assert_eq!(event.outcome, "success");
    assert_eq!(event.actor_name, "alice");
    assert_eq!(event.actor_id, Some(env.alice));
    assert_eq!(event.target.as_deref(), Some("alice"));
    assert_eq!(event.request_id.as_deref(), reply.header("x-request-id"));
    let text = format!("{event:?}");
    assert!(!text.contains(NEW) && !text.contains(CURRENT), "{text}");
    assert!(!text.contains("hash-of-"), "{text}");
}

#[tokio::test]
async fn an_account_of_an_identity_provider_is_refused_before_a_password_is_looked_at() {
    let env = EnvBuilder::new().build().await;
    let ldap = rustryx_testkit::fixtures::user("lena", UserSource::Ldap);
    let ldap = UserRepo::create(env.store.as_ref(), &ldap)
        .await
        .expect("lena");
    let account = Account {
        user_id: ldap.id,
        password: "directory password".to_owned(),
        source: UserSource::Ldap,
        roles: Vec::new(),
    };
    env.auth.add("lena", account);
    let browser = Browser::new(&env);
    let login = browser.login("lena", "directory password").await;
    assert_eq!(login.status, StatusCode::OK);
    let asked = env.auth.authentications();

    // Not even an empty body or a bad new password is reported first.
    for body in [
        change("directory password", NEW),
        change("wrong", "short"),
        json!({}),
        json!([]),
    ] {
        let reply = put(&browser, body).await;
        assert_eq!(reply.status, StatusCode::CONFLICT, "{}", reply.text());
        assert_eq!(reply.error_code(), "external_identity");
    }
    assert_eq!(
        env.auth.authentications() - asked,
        4,
        "the session of each request, and no password"
    );
    assert_eq!(env.accounts.changes(), 0);
}

#[tokio::test]
async fn a_body_that_breaks_a_rule_is_400_and_changes_nothing() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    let asked = env.auth.authentications();
    let cases = [
        (change("", NEW), "/current_password", "required"),
        (
            json!({ "new_password": NEW }),
            "/current_password",
            "required",
        ),
        (
            json!({ "current_password": null, "new_password": NEW }),
            "/current_password",
            "required",
        ),
        (
            json!({ "current_password": CURRENT }),
            "/new_password",
            "required",
        ),
        (change(CURRENT, "short"), "/new_password", "too_short"),
        // The policy comes before the current password.
        (change("wrong", "short"), "/new_password", "too_short"),
    ];
    let count = cases.len() as u64;
    for (body, path, code) in cases {
        let reply = put(&browser, body.clone()).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.text());
        assert_eq!(reply.error_code(), "invalid_input", "{body}");
        assert_eq!(field(&reply), (path.to_owned(), code.to_owned()), "{body}");
        assert!(!sets_cookies(&reply));
    }
    assert_eq!(
        env.auth.authentications() - asked,
        count,
        "the session of each request, and no password"
    );
    assert_unchanged(&env).await;
    assert_eq!(status_of_session(&browser).await, StatusCode::OK);
}

#[tokio::test]
async fn a_body_that_is_not_the_document_is_refused_without_an_echo_of_it() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    for body in [
        json!({ "current_password": 123_456_789, "new_password": NEW }),
        json!({ "current_password": CURRENT, "new_password": NEW, "s3cret-key": 1 }),
        json!("s3cret-text"),
    ] {
        let reply = put(&browser, body).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.text());
        assert_eq!(reply.error_code(), "invalid_json");
        let text = reply.text();
        assert!(!text.contains("123456789"), "{text}");
        assert!(!text.contains("s3cret"), "{text}");
    }
    assert_unchanged(&env).await;
}

#[tokio::test]
async fn a_wrong_current_password_is_a_failed_login_and_changes_nothing() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    // A token is not a password, even the one of the same account.
    for wrong in ["not the password", "ryx_alice"] {
        let reply = put(&browser, change(wrong, NEW)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.text());
        assert_eq!(reply.error_code(), "invalid_credentials");
        assert!(!sets_cookies(&reply));
        let event = last_event(&env);
        assert_eq!(event.kind, AuditKind::LoginFailure);
        assert_eq!(event.action, "auth.login");
        assert_eq!(event.outcome, "failure");
        assert_eq!(event.actor_name, "alice");
        assert_eq!(event.actor_id, Some(env.alice));
        assert_eq!(event.request_id.as_deref(), reply.header("x-request-id"));
        assert!(!format!("{event:?}").contains(wrong));
    }
    assert_unchanged(&env).await;
    assert_eq!(env.accounts.changes(), 0);
    assert_eq!(status_of_session(&browser).await, StatusCode::OK);
}

/// The browser of `env`, but from an address, so that the limits of the address apply.
async fn put_from(browser: &Browser<'_>, current: &str) -> Reply {
    let cookie = |name: &str| browser.cookie(name).expect("cookie");
    let cookies = format!(
        "{SESSION_COOKIE}={}; {CSRF_COOKIE}={}",
        cookie(SESSION_COOKIE),
        cookie(CSRF_COOKIE)
    );
    let mut request = request(Method::PUT, PASSWORD)
        .header("origin", ORIGIN)
        .header("content-type", "application/json")
        .header("cookie", cookies)
        .header("x-csrf-token", cookie(CSRF_COOKIE))
        .body(Body::from(change(current, NEW).to_string()))
        .expect("request");
    let peer = SocketAddr::from(([203, 0, 113, 9], 4000));
    request.extensions_mut().insert(ConnectInfo(peer));
    call(&browser.env.router, request).await
}

#[tokio::test(start_paused = true)]
async fn wrong_current_passwords_spend_the_budget_of_the_address() {
    let mut builder = EnvBuilder::new();
    builder.settings = Box::new(|settings| {
        settings.rate_limit = Some(RateLimitSettings {
            requests_per_second: 1000,
            burst: 1000,
        });
    });
    let env = builder.build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    for _ in 0..10 {
        let reply = put_from(&browser, "guess").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    let recorded = env.audit.events().len();
    let refused = put_from(&browser, CURRENT).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.error_code(), "rate_limited");
    assert_eq!(env.audit.events().len(), recorded, "no attempt was made");
    assert_unchanged(&env).await;
}

#[tokio::test]
async fn a_rehash_between_the_read_and_the_write_does_not_fail_the_change() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    env.accounts.interfere(&[Interference::Rehash]);
    let reply = put(&browser, change(CURRENT, NEW)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
    assert_eq!(env.accounts.changes(), 2);
    assert_eq!(stored_hash(&env).await, fake_hash(NEW));
    assert_eq!(status_of_session(&browser).await, StatusCode::OK);
}

#[tokio::test]
async fn a_password_changed_by_someone_else_in_between_is_not_overwritten() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    let theirs = "changed by someone else";
    env.accounts.interfere(&[Interference::Password(theirs)]);
    let reply = put(&browser, change(CURRENT, NEW)).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.text());
    assert_eq!(reply.error_code(), "invalid_credentials");
    assert_eq!(stored_hash(&env).await, fake_hash(theirs));
}

#[tokio::test]
async fn a_change_that_loses_twice_is_answered_with_a_retry() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    let rehash = Interference::Rehash;
    env.accounts.interfere(&[rehash.clone(), rehash]);
    let reply = put(&browser, change(CURRENT, NEW)).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.error_code(), "store_unavailable");
    assert!(reply.header("retry-after").is_some());
    assert_eq!(env.accounts.changes(), 2);
    assert_ne!(stored_hash(&env).await, fake_hash(NEW));
    assert_eq!(status_of_session(&browser).await, StatusCode::OK);
}

#[tokio::test]
async fn a_change_the_store_does_not_take_is_503_and_changes_nothing() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    env.accounts.set_unavailable(true);
    let reply = put(&browser, change(CURRENT, NEW)).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.error_code(), "store_unavailable");
    let everywhere = browser.post(EVERYWHERE, None).await;
    assert_eq!(everywhere.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(everywhere.error_code(), "store_unavailable");
    assert!(!sets_cookies(&reply) && !sets_cookies(&everywhere));
    assert_unchanged(&env).await;

    env.accounts.set_unavailable(false);
    env.store.set_unavailable(true);
    let reply = put(&browser, change(CURRENT, NEW)).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.error_code(), "store_unavailable");
    env.store.set_unavailable(false);
    assert_unchanged(&env).await;
    assert_eq!(status_of_session(&browser).await, StatusCode::OK);
}

#[tokio::test]
async fn a_new_session_that_cannot_be_signed_does_not_undo_the_change() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    advance(&env, Duration::from_secs(1));
    *env.auth
        .fail_issue
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = true;
    let reply = put(&browser, change(CURRENT, NEW)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
    assert_eq!(stored_hash(&env).await, fake_hash(NEW));
    // The old cookie is dead, so the browser is told to forget it.
    assert_eq!(browser.cookie(SESSION_COOKIE), None);
}

/// A page can outlive the half of its idle time: the answer would then carry a second session.
#[tokio::test]
async fn the_transparent_reissue_does_not_touch_the_cookies_of_these_answers() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    advance(&env, Duration::from_mins(20));
    let reply = put(&browser, change(CURRENT, NEW)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let sessions = |reply: &Reply| {
        let all = reply.headers.get_all("set-cookie").iter();
        all.filter(|v| v.to_str().is_ok_and(|v| v.starts_with(SESSION_COOKIE)))
            .count()
    };
    assert_eq!(sessions(&reply), 1);
    assert_eq!(status_of_session(&browser).await, StatusCode::OK);

    advance(&env, Duration::from_mins(20));
    let reply = browser.post(EVERYWHERE, None).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert_eq!(sessions(&reply), 1);
    assert_eq!(browser.cookie(SESSION_COOKIE), None);
}

#[tokio::test]
async fn no_password_and_no_hash_reaches_a_log_line() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    let (logs, _guard) = capture_logs("trace");
    env.accounts.interfere(&[Interference::Rehash]);
    let wrong = put(&browser, change("a wrong guess", NEW)).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let short = put(&browser, change(CURRENT, "tiny one")).await;
    assert_eq!(short.status, StatusCode::BAD_REQUEST);
    let changed = put(&browser, change(CURRENT, NEW)).await;
    assert_eq!(changed.status, StatusCode::NO_CONTENT);
    let text = logs.text();
    assert_ne!(text, "");
    for secret in [CURRENT, NEW, "a wrong guess", "tiny one", "hash-of-"] {
        assert!(!text.contains(secret), "{secret} was logged");
    }
}

// ---- signing out everywhere -------------------------------------------------------------

#[tokio::test]
async fn signing_out_everywhere_ends_every_session_and_clears_the_cookies() {
    let env = EnvBuilder::new().build().await;
    advance(&env, Duration::from_millis(400));
    let (here, elsewhere) = (Browser::new(&env), Browser::new(&env));
    here.login_alice().await;
    elsewhere.login_alice().await;
    let copied = here.cookie(SESSION_COOKIE).expect("session");
    advance(&env, Duration::from_millis(100));

    let reply = here.post(EVERYWHERE, None).await;

    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
    assert_eq!(here.cookie(SESSION_COOKIE), None);
    assert_eq!(here.cookie(CSRF_COOKIE), None);
    here.set_cookie(SESSION_COOKIE, &copied);
    assert_eq!(status_of_session(&here).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        status_of_session(&elsewhere).await,
        StatusCode::UNAUTHORIZED
    );
    // A new sign-in in the same second works, with the same password.
    let again = Browser::new(&env);
    again.login_alice().await;
    assert_eq!(status_of_session(&again).await, StatusCode::OK);
}

#[tokio::test]
async fn signing_out_everywhere_is_open_to_every_source_and_recorded() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    let login = browser.login("sso-user", "unused").await;
    assert_eq!(login.status, StatusCode::OK);
    advance(&env, Duration::from_secs(1));
    let reply = browser.post(EVERYWHERE, None).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());

    let event = last_event(&env);
    assert_eq!(event.kind, AuditKind::TokenChange);
    assert_eq!(event.action, "session.revoke_all");
    assert_eq!(event.outcome, "success");
    assert_eq!(event.actor_name, "sso-user");
    assert!(event.actor_id.is_some());
    assert_eq!(event.target.as_deref(), Some("sso-user"));
    assert_eq!(event.request_id.as_deref(), reply.header("x-request-id"));
}

// ---- both -------------------------------------------------------------------------------

struct FailingAudit;

#[async_trait::async_trait]
impl rustryx_core::ports::AuditSink for FailingAudit {
    async fn record(&self, _: AuditEvent) -> Result<(), rustryx_core::StoreError> {
        Err(rustryx_core::StoreError::Unavailable("audit".into()))
    }
}

/// Section 13 of the conventions: the change stays, the answer is 503 and says so. The cookies
/// follow the stored change, or the browser would be left with a session that is over.
#[tokio::test]
async fn a_change_without_its_audit_record_is_503_and_stays() {
    let mut env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    let jar = browser
        .cookies
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    let mut deps = env.deps_for_test();
    deps.audit = Arc::new(FailingAudit);
    env.router = crate::RouterBuilder::new(env.state.clone())
        .module(Arc::new(crate::NativeAuthModule::new(deps)))
        .build();
    let browser = Browser::new(&env);
    for (name, value) in &jar {
        browser.set_cookie(name, value);
    }
    advance(&env, Duration::from_secs(1));

    let reply = put(&browser, change(CURRENT, NEW)).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.error_code(), "store_unavailable");
    assert!(reply.header("retry-after").is_some());
    let message = reply.json()["error"]["message"].to_string();
    assert!(message.contains("password was changed"), "{message}");
    assert_eq!(stored_hash(&env).await, fake_hash(NEW));
    assert_eq!(status_of_session(&browser).await, StatusCode::OK);

    advance(&env, Duration::from_secs(1));
    let reply = browser.post(EVERYWHERE, None).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.error_code(), "store_unavailable");
    let message = reply.json()["error"]["message"].to_string();
    assert!(message.contains("session was ended"), "{message}");
    assert_eq!(browser.cookie(SESSION_COOKIE), None);
}

#[tokio::test]
async fn must_not_serve_either_without_the_csrf_token() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    let body = Some(change(CURRENT, NEW));
    let change = browser.send(Method::PUT, PASSWORD, body, false).await;
    let everywhere = browser.send(Method::POST, EVERYWHERE, None, false).await;
    for reply in [change, everywhere] {
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(reply.error_code(), "csrf_rejected");
    }
    assert_unchanged(&env).await;
    assert_eq!(status_of_session(&browser).await, StatusCode::OK);
}

#[tokio::test]
async fn must_not_serve_an_api_token_or_an_anonymous_caller() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    for (method, uri) in [(Method::PUT, PASSWORD), (Method::POST, EVERYWHERE)] {
        for (authorization, status) in [
            (Some("Bearer ryx_alice"), StatusCode::FORBIDDEN),
            (None, StatusCode::UNAUTHORIZED),
        ] {
            let mut builder = request(method.clone(), uri)
                .header("origin", ORIGIN)
                .header("content-type", "application/json");
            if let Some(value) = authorization {
                builder = builder.header("authorization", value);
            }
            let body = Body::from(change(CURRENT, NEW).to_string());
            let reply = call(&env.router, builder.body(body).expect("request")).await;
            assert_eq!(reply.status, status, "{method} {uri} {authorization:?}");
        }
    }
    assert_unchanged(&env).await;
    assert_eq!(status_of_session(&browser).await, StatusCode::OK);
}

/// A script that holds the session token as a bearer has no cookies to replace.
#[tokio::test]
async fn a_caller_without_a_cookie_session_gets_no_session_cookie_for_a_new_password() {
    let env = EnvBuilder::new().build().await;
    let browser = Browser::new(&env);
    browser.login_alice().await;
    let token = Secret::new(browser.cookie(SESSION_COOKIE).expect("session"));
    let request = request(Method::PUT, PASSWORD)
        .header("authorization", format!("Bearer {}", token.expose()))
        .header("content-type", "application/json")
        .body(Body::from(change(CURRENT, NEW).to_string()))
        .expect("request");
    let reply = call(&env.router, request).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
    assert!(!sets_cookies(&reply));
    assert_eq!(stored_hash(&env).await, fake_hash(NEW));
}
