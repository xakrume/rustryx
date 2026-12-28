//! `npm login` from a client that still holds a token the node no longer accepts. The client sends
//! the old token along with the password, so a token that is expired, revoked or unknown must not
//! block the login, and must not open anything by itself either.
//!
//! The node is the one of `npm_login_tests`, with the state of the HTTP layer built by
//! `wiring::app_state` from the default configuration: the hook that names the login request is
//! the one a node installs, and the rate limit with its guard of failed credentials is on.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use async_trait::async_trait;
use http::{Method, StatusCode};
use rustryx_api::Lifecycle;
use rustryx_auth::tokens::{generate_token_secret, hash_token};
use rustryx_config::AppConfig;
use rustryx_core::audit::AuditEvent;
use rustryx_core::error::AuthError;
use rustryx_core::identity::{
    ApiToken, AuthContext, AuthFailure, AuthMethod, Credentials, Principal,
};
use rustryx_core::ids::ApiTokenId;
use rustryx_core::model::{RepoFormat, RepoType};
use rustryx_core::ports::{Authenticator, RepositoryRepo, TokenRepo};
use rustryx_observability::MetricsHandle;
use rustryx_testkit::fixtures::repository;
use time::{Duration, OffsetDateTime};

use super::npm_login_tests::{
    ALICE_PASSWORD, Node, Reply, StateOf, WRONG_PASSWORD, by_hand, login_document, node_of,
    with_action,
};
use crate::wiring::{Components, app_state};

/// A password the chain of these nodes refuses without hashing anything. The real chain spends a
/// whole password hash on a wrong password, and ten of them could outlast the refill of the
/// failure limit, which gives a token back every six seconds.
pub(super) const GUESS: &str = "a-guess-refused-unhashed";
/// `alice` with [`WRONG_PASSWORD`].
const ALICE_WRONG_BASIC: &str = "Basic YWxpY2U6bm90LXRoZS1wYXNzd29yZC0xMjM=";
/// Documents that carry no password the login could verify.
const NO_PASSWORD: [&str; 4] = [r#"{"name":"alice"}"#, r#"{"password":7}"#, "not json", ""];

/// What a test does to the chain of its node, and what it reads from it.
#[derive(Default)]
pub(super) struct Chain {
    /// While set, the chain cannot verify anything: a dependency of it is down.
    pub(super) down: AtomicBool,
    /// The passwords the chain was asked about, [`GUESS`] included.
    pub(super) passwords: AtomicUsize,
}

impl Chain {
    pub(super) fn passwords(&self) -> usize {
        self.passwords.load(Ordering::SeqCst)
    }
}

/// The chain of the node behind the switches of [`Chain`].
struct Switched {
    chain: Arc<dyn Authenticator>,
    switch: Arc<Chain>,
}

/// `chain` behind the switches of `switch`.
pub(super) fn switched(
    chain: Arc<dyn Authenticator>,
    switch: &Arc<Chain>,
) -> Arc<dyn Authenticator> {
    let switch = Arc::clone(switch);
    Arc::new(Switched { chain, switch })
}

#[async_trait]
impl Authenticator for Switched {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        context: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        self.authenticate_detailed(credentials, context)
            .await
            .map_err(|failure| failure.error)
    }

    async fn authenticate_detailed(
        &self,
        credentials: &Credentials,
        context: &AuthContext,
    ) -> Result<Option<Principal>, AuthFailure> {
        if self.switch.down.load(Ordering::SeqCst) {
            let error = AuthError::ProviderUnavailable("token store".to_owned());
            return Err(AuthFailure::new(None, error));
        }
        if let Credentials::Basic { password, .. } = credentials {
            self.switch.passwords.fetch_add(1, Ordering::SeqCst);
            if password.expose() == GUESS {
                let method = Some(AuthMethod::BasicLocal);
                return Err(AuthFailure::new(method, AuthError::InvalidCredentials));
            }
        }
        self.chain.authenticate_detailed(credentials, context).await
    }
}

/// The default configuration, served over plain HTTP as the test transport is.
pub(super) fn plain_http() -> AppConfig {
    let mut config = AppConfig::default();
    config.server.require_https = false;
    config
}

/// A node whose HTTP state is built the way a node builds it, and the switches of its chain.
/// `anonymous` opens the global anonymous gate.
pub(super) async fn node_with(mut config: AppConfig, anonymous: bool) -> (Node, Arc<Chain>) {
    config.auth.anonymous_enabled = anonymous;
    let switch = Arc::new(Chain::default());
    let of_the_node: StateOf = {
        let switch = Arc::clone(&switch);
        Box::new(move |chain, rbac| {
            let components = Components {
                authenticator: Some(switched(chain, &switch)),
                rbac: Some(rbac),
                ..Components::not_wired()
            };
            let metrics = MetricsHandle::new().expect("metrics");
            app_state(&config, &components, Lifecycle::new(), metrics)
        })
    };
    (node_of(of_the_node, by_hand, anonymous).await, switch)
}

async fn node() -> (Node, Arc<Chain>) {
    node_with(plain_http(), false).await
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

/// A token of the right shape that the node has never issued.
pub(super) fn unknown_token() -> String {
    generate_token_secret().expose().to_owned()
}

/// A token of `alice` that the node issued and that was signed out since.
async fn revoked_token(node: &Node) -> String {
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    let path = format!("packages/-/user/token/{token}");
    let out = node
        .send("DELETE", &path, Some(&bearer(&token)), Vec::new())
        .await;
    assert!(out.status.is_success(), "{}", out.text());
    token
}

/// A token of `alice` whose lifetime ended yesterday.
async fn expired_token(node: &Node) -> String {
    let secret = unknown_token();
    let now = OffsetDateTime::now_utc();
    let token = ApiToken {
        id: ApiTokenId::generate(),
        user_id: node.alice.id,
        name: "old".to_owned(),
        token_hash: hash_token(&secret),
        display_prefix: secret.chars().take(8).collect(),
        scopes: Vec::new(),
        expires_at: Some(now - Duration::days(1)),
        revoked_at: None,
        last_used_at: None,
        created_at: now - Duration::days(30),
    };
    TokenRepo::create(&node.store, &token).await.expect("token");
    secret
}

fn login_path_in(repository: &str, name: &str) -> String {
    format!("{repository}/-/user/org.couchdb.user:{name}")
}

async fn login_in(node: &Node, repository: &str, password: &str, token: &str) -> Reply {
    let body = login_document("alice", password);
    let path = login_path_in(repository, "alice");
    node.send("PUT", &path, Some(&bearer(token)), body).await
}

/// The rows the engine wrote about the login path of `repository`. A request that reaches the
/// engine and ends in 401 leaves one, so a count that does not grow says the engine never saw
/// the request.
fn seen_by_the_engine(rows: &[AuditEvent], repository: &str) -> usize {
    let target = format!("{repository}:");
    rows.iter()
        .filter_map(|row| row.target.as_deref())
        .filter(|name| name.starts_with(&target) && name.contains("org.couchdb.user"))
        .count()
}

/// The 401 of the middleware, in the envelope of the API.
fn assert_refused_by_the_middleware(reply: &Reply, what: &str) {
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{what}");
    let code = &reply.json()["error"]["code"];
    assert!(code.is_string(), "{what}: {}", reply.text());
}

/// Ten wrong tokens in the header: every failed credential check the address has.
pub(super) async fn spend_the_budget(node: &Node) {
    for guess in 0..10 {
        let header = format!("Bearer ryx_guess{guess}");
        let reply = node
            .send("GET", "packages/-/whoami", Some(&header), Vec::new())
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "guess {guess}");
    }
}

pub(super) fn assert_rate_limited(reply: &Reply) {
    assert_eq!(
        reply.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        reply.text()
    );
    assert_eq!(reply.json()["error"]["code"], "rate_limited");
    assert!(reply.headers.contains_key("retry-after"));
}

// ---- the hook ------------------------------------------------------------------------------

#[test]
fn only_the_login_of_an_npm_client_signs_in_with_its_body() {
    let signs_in = |method: Method, path: &str| {
        let request = http::Request::builder().method(method).uri(path);
        let (parts, ()) = request.body(()).expect("request").into_parts();
        (super::body_sign_in())(&parts)
    };
    let login = "/repository/packages/-/user/org.couchdb.user:alice";
    assert!(signs_in(Method::PUT, login));
    for path in [
        "/repository/all/-/user/org.couchdb.user:bob?write=true",
        "/repository/packages/-/user/org.couchdb.user%3Aalice",
    ] {
        assert!(signs_in(Method::PUT, path), "{path}");
    }
    for method in [Method::GET, Method::POST, Method::DELETE, Method::HEAD] {
        assert!(!signs_in(method.clone(), login), "{method}");
    }
    for path in [
        "/repository/packages/left-pad",
        "/repository/packages/-/user/token/ryx_abc",
        "/repository/packages/-/whoami",
        "/repository/packages/-/v1/login",
        "/repository/packages",
        "/repository/packages/",
        "/-/user/org.couchdb.user:alice",
        "/v2/packages/-/user/org.couchdb.user:alice",
        "/api/v1/auth/login",
    ] {
        assert!(!signs_in(Method::PUT, path), "{path}");
    }
}

// ---- a login that succeeds -------------------------------------------------------------------

#[tokio::test]
async fn a_token_that_is_no_longer_valid_does_not_block_the_login() {
    let (node, _) = node().await;
    let dead = [
        ("revoked", revoked_token(&node).await),
        ("expired", expired_token(&node).await),
        ("unknown", unknown_token()),
        (
            "not one of ours",
            "opaque-0123456789abcdefABCDEF".to_owned(),
        ),
    ];
    for (what, old) in &dead {
        assert_refused_by_the_middleware(&node.whoami(old).await, what);

        let reply = login_in(&node, "packages", ALICE_PASSWORD, old).await;
        assert_eq!(
            reply.status,
            StatusCode::CREATED,
            "{what}: {}",
            reply.text()
        );
        let token = reply.json()["token"].as_str().expect("token").to_owned();
        assert_ne!(&token, old, "{what}");
        assert_eq!(node.whoami(&token).await.json()["username"], "alice");
        // The old token is as dead as it was.
        assert_refused_by_the_middleware(&node.whoami(old).await, what);
    }
    let rows = node.rows().await;
    let created = with_action(&rows, "token.create");
    assert_eq!(created.len(), 1 + dead.len(), "{rows:?}");
    assert!(created.iter().all(|row| row.actor_name == "alice"));
}

/// The hint tells a user to sign in to a group, and a proxy is where a client may be pointed.
#[tokio::test]
async fn a_group_and_a_proxy_treat_a_dead_token_like_a_hosted_repository() {
    let (node, _) = node().await;
    let old = unknown_token();
    for repository in ["all", "mirror"] {
        let path = login_path_in(repository, "alice");
        let without = br#"{"name":"alice"}"#.to_vec();
        let refused = node.send("PUT", &path, Some(&bearer(&old)), without).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{repository}");

        let reply = login_in(&node, repository, ALICE_PASSWORD, &old).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text());
        let token = reply.json()["token"].as_str().expect("token").to_owned();
        assert_eq!(node.whoami(&token).await.json()["username"], "alice");
    }
}

// ---- a dead token opens nothing --------------------------------------------------------------

#[tokio::test]
async fn must_not_sign_in_with_a_dead_token_and_a_wrong_password() {
    let (node, _) = node().await;
    let plain = node.login("alice", WRONG_PASSWORD, None).await;
    let reply = login_in(&node, "packages", WRONG_PASSWORD, &unknown_token()).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.text());
    assert!(reply.headers.contains_key("www-authenticate"));
    assert_eq!(reply.json()["code"], "unauthenticated");
    assert_eq!(reply.body, plain.body, "the answer to a wrong password");
    assert!(node.tokens(&node.alice).await.is_empty());

    let rows = node.rows().await;
    let failures = with_action(&rows, "auth.login");
    assert_eq!(failures.len(), 2, "one for each attempt: {rows:?}");
    assert!(failures.iter().all(|row| row.outcome == "failure"));
}

/// The repository is closed. Without the header the request is an anonymous one that the engine
/// refuses, and the engine records that. With a dead token the request must not get that far:
/// the count of the engine's rows does not grow.
#[tokio::test]
async fn must_not_hand_a_dead_token_without_a_password_to_the_engine() {
    let (node, chain) = node().await;
    let path = login_path_in("packages", "alice");
    let mut challenge = None;
    for body in NO_PASSWORD {
        let anonymous = node.send("PUT", &path, None, body.into()).await;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED, "{body}");
        challenge = anonymous.headers.get("www-authenticate").cloned();
    }
    let reached = seen_by_the_engine(&node.rows().await, "packages");
    assert_eq!(reached, NO_PASSWORD.len(), "the anonymous requests");

    let old = bearer(&unknown_token());
    for body in NO_PASSWORD {
        let reply = node.send("PUT", &path, Some(&old), body.into()).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(reply.headers.contains_key("www-authenticate"), "{body}");
        assert_eq!(reply.headers.get("www-authenticate"), challenge.as_ref());
        assert_eq!(reply.json()["code"], "unauthenticated", "{body}");
    }
    let rows = node.rows().await;
    assert_eq!(seen_by_the_engine(&rows, "packages"), reached, "{rows:?}");
    assert_eq!(chain.passwords(), 0);
    assert!(node.tokens(&node.alice).await.is_empty());
}

/// Here the repository lets an anonymous caller read, so the engine would let the request of a
/// dead token through to the handler. The 401 must not depend on the handler refusing it.
#[tokio::test]
async fn must_not_serve_a_dead_token_as_an_anonymous_caller_where_anonymous_may_read() {
    let (node, chain) = node_with(plain_http(), true).await;
    let mut open = repository("open", RepoFormat::Npm, RepoType::Hosted);
    open.allow_anonymous = true;
    RepositoryRepo::create(&node.store, &open)
        .await
        .expect("repository");
    let read = node.send("GET", "open/left-pad", None, Vec::new()).await;
    assert_eq!(read.status, StatusCode::NOT_FOUND, "anonymous may read");

    // Without the header the handler answers, and the engine records its 401.
    let path = login_path_in("open", "alice");
    let anonymous = node.send("PUT", &path, None, NO_PASSWORD[0].into()).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(seen_by_the_engine(&node.rows().await, "open"), 1);

    let old = unknown_token();
    for body in NO_PASSWORD {
        let reply = node
            .send("PUT", &path, Some(&bearer(&old)), body.into())
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(reply.headers.contains_key("www-authenticate"), "{body}");
    }
    let rows = node.rows().await;
    assert_eq!(seen_by_the_engine(&rows, "open"), 1, "{rows:?}");
    assert_eq!(chain.passwords(), 0);

    // The password still signs in.
    let reply = login_in(&node, "open", ALICE_PASSWORD, &old).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text());
}

/// The same path in a raw repository is a file, and its body is content, not a login.
#[tokio::test]
async fn must_not_store_a_file_for_a_dead_token_in_another_format() {
    let (node, chain) = node().await;
    let token = node.token_of("alice", ALICE_PASSWORD).await;
    let asked = chain.passwords();
    let path = login_path_in("files", "alice");
    let body = login_document("alice", ALICE_PASSWORD);

    let anonymous = node.send("PUT", &path, None, body.clone()).await;
    let old = bearer(&unknown_token());
    let reply = node.send("PUT", &path, Some(&old), body).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.text());
    // What a request without a credential gets there, challenge included.
    assert_eq!(reply.status, anonymous.status);
    assert_eq!(
        reply.headers.get("www-authenticate"),
        anonymous.headers.get("www-authenticate")
    );
    assert_eq!(chain.passwords(), asked, "the body is not a password here");

    let read = node
        .send("GET", &path, Some(&bearer(&token)), Vec::new())
        .await;
    assert_eq!(read.status, StatusCode::NOT_FOUND, "nothing was stored");
}

#[tokio::test]
async fn must_not_ignore_a_dead_token_on_any_other_request() {
    let (node, _) = node().await;
    let dead = unknown_token();
    let old = bearer(&dead);
    let logout = format!("packages/-/user/token/{dead}");
    let login = login_path_in("packages", "alice");
    let document = || login_document("alice", ALICE_PASSWORD);
    let requests = [
        ("DELETE", logout.as_str(), Vec::new()),
        ("GET", "packages/left-pad", Vec::new()),
        ("GET", "packages/-/whoami", Vec::new()),
        // What the client asks first on a login. The answer makes it go on to the password.
        ("POST", "packages/-/v1/login", Vec::new()),
        ("GET", login.as_str(), Vec::new()),
        ("POST", login.as_str(), document()),
        ("DELETE", login.as_str(), document()),
        ("PUT", "packages/left-pad", document()),
    ];
    for (method, path, body) in requests {
        let reply = node.send(method, path, Some(&old), body).await;
        assert_refused_by_the_middleware(&reply, &format!("{method} {path}"));
    }
    let rows = node.rows().await;
    let reached = rows
        .iter()
        .filter_map(|row| row.target.as_deref())
        .any(|name| name.starts_with("packages:"));
    assert!(!reached, "no request got to the engine: {rows:?}");
    assert!(node.tokens(&node.alice).await.is_empty());
}

/// A password in the header that is wrong is a failed login, whatever the body says.
#[tokio::test]
async fn must_not_ignore_a_wrong_password_in_the_header_of_a_login() {
    let (node, chain) = node().await;
    let body = login_document("alice", ALICE_PASSWORD);
    let path = login_path_in("packages", "alice");
    let reply = node.send("PUT", &path, Some(ALICE_WRONG_BASIC), body).await;
    assert_refused_by_the_middleware(&reply, "wrong Basic");
    assert_eq!(reply.json()["error"]["code"], "invalid_credentials");
    assert_eq!(chain.passwords(), 1, "the body was never tried");
    assert!(node.tokens(&node.alice).await.is_empty());
}

/// "The token store did not answer" is not "the token is dead": the caller does not become
/// anonymous, and the password of the body is not tried in its place.
#[tokio::test]
async fn must_not_ignore_a_token_the_chain_could_not_check() {
    let (node, chain) = node().await;
    let old = unknown_token();
    chain.down.store(true, Ordering::SeqCst);
    let reply = login_in(&node, "packages", ALICE_PASSWORD, &old).await;
    assert_eq!(
        reply.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        reply.text()
    );
    assert_eq!(
        reply.json()["error"]["code"],
        "identity_provider_unavailable"
    );
    assert_eq!(chain.passwords(), 0);
    assert!(node.tokens(&node.alice).await.is_empty());

    chain.down.store(false, Ordering::SeqCst);
    let reply = login_in(&node, "packages", ALICE_PASSWORD, &old).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text());
}

// ---- the guard of failed credentials -----------------------------------------------------------

/// The login of a dead token ends in 201, and a 2xx is what makes the guard remember a header as
/// a good credential of its address. A dead token must not be remembered: once the address has
/// spent its failures, the guard refuses it like any other unknown credential.
#[tokio::test]
async fn must_not_remember_the_dead_token_of_a_login_as_a_good_credential() {
    let (node, _) = node().await;
    let old = unknown_token();
    let reply = login_in(&node, "packages", ALICE_PASSWORD, &old).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text());
    let token = reply.json()["token"].as_str().expect("token").to_owned();
    assert_eq!(node.whoami(&token).await.status, StatusCode::OK);

    spend_the_budget(&node).await;
    assert_rate_limited(&node.whoami(&old).await);
    // The token of the login verified in a header, so the guard knows it and lets it through.
    assert_eq!(node.whoami(&token).await.status, StatusCode::OK);
}

/// The hook cannot know that a repository exists. The answer is the 404 an anonymous request
/// gets, it tells nothing an anonymous request could not learn, and the token is not remembered.
/// It was a failed credential check all the same: the address has nine left, not ten.
#[tokio::test]
async fn a_dead_token_on_the_login_path_of_an_unknown_repository_is_not_found() {
    let (node, chain) = node().await;
    let old = unknown_token();
    let path = login_path_in("nowhere", "alice");
    let body = login_document("alice", ALICE_PASSWORD);
    let anonymous = node.send("PUT", &path, None, body.clone()).await;
    let reply = node.send("PUT", &path, Some(&bearer(&old)), body).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.text());
    assert_eq!(reply.json()["error"]["code"], "repository_not_found");
    assert_eq!(anonymous.status, reply.status);
    assert_eq!(chain.passwords(), 0);

    for guess in 0..9 {
        let reply = node.whoami(&format!("ryx_guess{guess}")).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "guess {guess}");
    }
    assert_rate_limited(&node.whoami("ryx_guess9").await);
    assert_rate_limited(&node.whoami(&old).await);
}
