//! The identity wiring against in-memory ports: the real chain, token service and issuer, with
//! nothing mocked between them. What the PostgreSQL run in `tests/postgres_serve.rs` proves for
//! one login, this proves for the rules around it, quickly and without Docker.

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use futures::StreamExt;
use http::{Request, StatusCode};
use rustryx_api::{ApiSettings, AppState, RouterBuilder, SessionIssuer, SessionRequest};
use rustryx_config::AppConfig;
use rustryx_core::Secret;
use rustryx_core::error::AuthError;
use rustryx_core::identity::{
    AuthContext, Credentials, Principal, ROLE_NX_ADMIN, RoleOrigin, UserSource,
};
use rustryx_core::ports::{Authenticator, InvalidationBus, InvalidationEvent, UserRepo};
use rustryx_testkit::{MemInvalidationBus, MemStore, builtin_role_id, fixtures};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::catalog_search_tests::{Gate, module};
use super::identity::{self, Identity};
use super::sso::JwtSessionIssuer;
use super::store::Repos;

const PASSWORD: &str = "a-long-enough-password-1";

struct Fixture {
    store: MemStore,
    identity: Identity,
    issuer: JwtSessionIssuer,
    bus: MemInvalidationBus,
    user: rustryx_core::identity::User,
}

async fn fixture() -> Fixture {
    let store = MemStore::with_builtin_roles();
    let repos = Repos::from_mem(&store);
    let config = AppConfig::default();
    let identity = identity::build(&config, &repos, &identity::cookie_key(&config))
        .await
        .expect("the chain assembles over in-memory ports");
    let user = UserRepo::create(&store, &fixtures::user("alice", UserSource::Local))
        .await
        .expect("user");
    let hash = identity
        .passwords
        .hash(&Secret::new(PASSWORD))
        .await
        .expect("hash");
    UserRepo::set_password_hash(&store, user.id, hash.expose())
        .await
        .expect("password");
    let bus = MemInvalidationBus::new();
    let issuer = JwtSessionIssuer::new(
        Arc::clone(&identity.jwt),
        Arc::clone(&identity.service),
        Arc::new(bus.clone()),
    );
    Fixture {
        store,
        identity,
        issuer,
        bus,
        user,
    }
}

fn basic(password: &str) -> Credentials {
    Credentials::Basic {
        username: "alice".into(),
        password: Secret::new(password),
    }
}

#[tokio::test]
async fn a_local_account_signs_in_through_the_assembled_chain() {
    let f = fixture().await;
    let principal = f
        .identity
        .service
        .authenticate(&basic(PASSWORD), &AuthContext::new())
        .await
        .expect("no error")
        .expect("a principal");
    assert_eq!(principal.username, "alice");
}

#[tokio::test]
async fn must_not_sign_in_with_a_wrong_password() {
    let f = fixture().await;
    let outcome = f
        .identity
        .service
        .authenticate(&basic("not-the-password-123"), &AuthContext::new())
        .await;
    assert!(
        matches!(outcome, Err(AuthError::InvalidCredentials)),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn a_session_token_authenticates_until_the_issuer_revokes_it() {
    let f = fixture().await;
    let issued = f
        .issuer
        .issue(&SessionRequest::new(f.user.id, Duration::from_secs(3600)))
        .expect("a token");
    let bearer = Credentials::Bearer(issued.token.clone());
    for _ in 0..2 {
        let principal = f
            .identity
            .service
            .authenticate(&bearer, &AuthContext::new())
            .await
            .expect("no error")
            .expect("a principal");
        assert_eq!(principal.username, "alice");
    }
    f.issuer
        .revoke(f.user.id, &issued.tid, issued.expires_at)
        .await
        .expect("revoked");
    let after = f
        .identity
        .service
        .authenticate(&bearer, &AuthContext::new())
        .await;
    assert!(
        matches!(after, Err(AuthError::TokenRevoked)),
        "must not authenticate a revoked session from the principal cache: {after:?}"
    );
}

/// The renewal of a session asks this question while the chain still answers from its cache.
#[tokio::test]
async fn the_issuer_reads_from_the_store_whether_a_session_is_live() {
    let f = fixture().await;
    let request = SessionRequest::new(f.user.id, Duration::from_secs(3600));
    let issued = f.issuer.issue(&request).expect("a token");
    let bearer = Credentials::Bearer(issued.token.clone());
    let ask = || f.issuer.is_live(f.user.id, &issued.tid, issued.issued_at);
    assert!(login(&f, &bearer).await.expect("no error").is_some());
    assert!(ask().await.expect("state"));

    f.store.set_unavailable(true);
    assert!(ask().await.is_err(), "nothing is known without the store");
    f.store.set_unavailable(false);

    let after = issued.issued_at + time::Duration::microseconds(1);
    UserRepo::set_tokens_valid_after(&f.store, f.user.id, after)
        .await
        .expect("cut");
    assert!(login(&f, &bearer).await.expect("no error").is_some());
    assert!(!ask().await.expect("state"));
}

#[tokio::test]
async fn a_logout_is_announced_to_the_other_nodes_for_that_user() {
    let f = fixture().await;
    let mut events = f.bus.subscribe();
    let issued = f
        .issuer
        .issue(&SessionRequest::new(f.user.id, Duration::from_secs(3600)))
        .expect("a token");
    f.issuer
        .revoke(f.user.id, &issued.tid, issued.expires_at)
        .await
        .expect("revoked");
    let event = tokio::time::timeout(Duration::from_secs(5), events.next())
        .await
        .expect("an event")
        .expect("open stream");
    assert_eq!(event, InvalidationEvent::User(f.user.id.as_uuid()));
}

#[tokio::test]
async fn a_session_longer_than_eight_hours_is_not_signed() {
    let f = fixture().await;
    let refused = f
        .issuer
        .issue(&SessionRequest::new(f.user.id, Duration::from_hours(9)));
    assert!(
        refused.is_err(),
        "the token service enforces the absolute limit itself"
    );
}

/// The token routes behind the chain of `f`, whose account is an administrator.
async fn token_routes(f: &Fixture) -> axum::Router {
    let admin = builtin_role_id(ROLE_NX_ADMIN).expect("built-in role");
    UserRepo::replace_roles_for_origin(&f.store, f.user.id, RoleOrigin::Manual, &[admin])
        .await
        .expect("role");
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let service = Arc::clone(&f.identity.service);
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(service)
        .with_rbac(Arc::new(Gate));
    let module = module(&f.store, Arc::new(f.store.audit_sink()));
    RouterBuilder::new(state).module(Arc::new(module)).build()
}

async fn call(
    router: &axum::Router,
    method: &str,
    uri: &str,
    bearer: &Secret,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {}", bearer.expose()))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
        .expect("request");
    let response = router.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

async fn login(f: &Fixture, with: &Credentials) -> Result<Option<Principal>, AuthError> {
    let context = AuthContext::new();
    f.identity.service.authenticate(with, &context).await
}

/// The next request, not the next minute: the token was in use, so whatever the chain keeps of
/// it is warm. The list of all tokens is the route that shows it, because it refuses an anonymous
/// caller, and because it is open to an API token of an administrator.
#[tokio::test]
async fn an_api_token_is_refused_from_the_request_after_its_revocation() {
    let f = fixture().await;
    let router = token_routes(&f).await;
    let session = f
        .issuer
        .issue(&SessionRequest::new(f.user.id, Duration::from_secs(3600)))
        .expect("a session")
        .token;
    let mine = "/api/v1/me/tokens";
    let new = json!({ "name": "ci" });
    let (status, created) = call(&router, "POST", mine, &session, Some(new)).await;
    assert_eq!(status, StatusCode::CREATED);
    let token = Secret::new(created["secret"].as_str().expect("secret"));
    let as_password = basic(token.expose());

    let every = "/api/v1/api-tokens";
    for _ in 0..2 {
        assert_eq!(
            call(&router, "GET", every, &token, None).await.0,
            StatusCode::OK
        );
        let principal = login(&f, &as_password).await.expect("no error");
        assert_eq!(principal.expect("a principal").username, "alice");
    }

    let id = created["id"].as_str().expect("id");
    let revoke = format!("{mine}/{id}/actions/revoke");
    // A leaked token must not decide about the tokens of its owner.
    let (status, _) = call(&router, "POST", &revoke, &token, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, revoked) = call(&router, "POST", &revoke, &session, None).await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["state"], "revoked");

    let (status, refused) = call(&router, "GET", every, &token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{refused}");
    assert_eq!(refused["error"]["code"], "token_revoked");
    let outcome = login(&f, &as_password).await;
    assert!(
        matches!(outcome, Err(AuthError::TokenRevoked)),
        "must not authenticate a revoked token from a cache: {outcome:?}"
    );
    // The session that revoked it goes on.
    let (status, _) = call(&router, "GET", mine, &session, None).await;
    assert_eq!(status, StatusCode::OK);
}
