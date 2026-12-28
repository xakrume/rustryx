//! Who judges a bearer on `/v2`: first the registry hook, and the chain only when the hook says
//! that the token is not one of the registry. The chain here refuses what it does not know, like
//! the one of a node, which never answers `Ok(None)`.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::routing::get;

use super::*;
use crate::test_support::{StubAuth, call, get_uri, principal, ready_state, request};
use crate::{RegistryBearerTokens, Requires, RouteModule, RouteSet, RouterBuilder};

/// Judges the tokens that begin with `reg_` and leaves the rest alone.
#[derive(Default)]
struct Registry {
    asked: Mutex<Vec<String>>,
}

impl Registry {
    fn asked(&self) -> usize {
        self.asked.lock().expect("lock").len()
    }
}

#[async_trait]
impl RegistryBearerTokens for Registry {
    async fn accept(&self, token: &str) -> Result<Option<Principal>, AuthError> {
        self.asked.lock().expect("lock").push(token.to_owned());
        match token {
            "reg_good" => Ok(Some(principal("puller", AuthMethod::ApiToken, "r"))),
            "reg_expired" => Err(AuthError::TokenExpired),
            "reg_revoked" => Err(AuthError::TokenRevoked),
            "reg_forged" => Err(AuthError::InvalidToken("forged")),
            "reg_outage" => Err(AuthError::ProviderUnavailable("store".into())),
            _ => Ok(None),
        }
    }

    fn is_signed(&self, _token: &str) -> bool {
        false
    }
}

/// Knows one API token, one session and one password.
fn chain() -> Arc<StubAuth> {
    StubAuth::new(|credentials, _| {
        let method = match credentials {
            Credentials::Bearer(token) if token.expose() == "ryx_good" => AuthMethod::ApiToken,
            Credentials::Bearer(token) if token.expose() == "a.session.jwt" => {
                AuthMethod::InternalJwt
            }
            Credentials::Bearer(token) if token.expose() == "an.oidc.jwt" => AuthMethod::OidcBearer,
            Credentials::Basic { .. } => AuthMethod::BasicLocal,
            _ => return Err(AuthError::InvalidToken("unsupported bearer token")),
        };
        Ok(Some(principal("alice", method, "r")))
    })
}

struct WhoAmI;

impl RouteModule for WhoAmI {
    fn name(&self) -> &'static str {
        "who-am-i"
    }

    fn mount_api(&self, routes: RouteSet) -> RouteSet {
        routes
            .route("/v2/", Requires::Public, get(caller))
            .route("/v2/token", Requires::Public, get(caller))
            .route("/v2x", Requires::Public, get(caller))
            .route("/api/v1/me", Requires::Public, get(caller))
    }
}

async fn caller(RequestPrincipal(principal): RequestPrincipal) -> String {
    principal.username
}

struct Node {
    router: axum::Router,
    registry: Arc<Registry>,
    chain: Arc<StubAuth>,
}

fn node() -> Node {
    node_of(chain())
}

fn node_of(chain: Arc<StubAuth>) -> Node {
    let registry = Arc::new(Registry::default());
    let state = ready_state()
        .with_authenticator(chain.clone())
        .with_registry_bearer(registry.clone());
    Node {
        router: RouterBuilder::new(state).module(Arc::new(WhoAmI)).build(),
        registry,
        chain,
    }
}

impl Node {
    async fn get(&self, uri: &str, authorization: &str) -> crate::test_support::Reply {
        let request = request(Method::GET, uri)
            .header(AUTHORIZATION, authorization)
            .body(axum::body::Body::empty())
            .expect("request");
        call(&self.router, request).await
    }

    /// The lines of `auth_attempts_total`.
    async fn attempts(&self) -> Vec<String> {
        let metrics = get_uri(&self.router, "/metrics").await.text();
        metrics
            .lines()
            .filter(|line| line.starts_with("auth_attempts_total{"))
            .map(str::to_owned)
            .collect()
    }
}

#[tokio::test]
async fn a_bearer_the_registry_accepts_never_reaches_the_chain() {
    let node = node();
    for uri in ["/v2/", "/v2/token"] {
        let reply = node.get(uri, "Bearer reg_good").await;
        assert_eq!(reply.status, StatusCode::OK, "{uri}: {}", reply.text());
        assert_eq!(reply.text(), "puller", "{uri}");
    }
    assert!(node.chain.seen().is_empty());
    assert_eq!(
        node.attempts().await,
        [r#"auth_attempts_total{method="token",result="ok"} 2"#]
    );
}

/// The chain of this test accepts every bearer: a refusal it is asked about would be a pass.
#[tokio::test]
async fn must_not_ask_the_chain_about_a_bearer_the_registry_refuses() {
    for (token, status, code, attempt) in [
        ("reg_expired", 401, "token_expired", "denied"),
        ("reg_revoked", 401, "token_revoked", "denied"),
        ("reg_forged", 401, "invalid_token", "denied"),
        ("reg_outage", 503, "identity_provider_unavailable", "error"),
    ] {
        let anyone = StubAuth::always(principal("root", AuthMethod::ApiToken, "r"));
        let node = node_of(anyone);
        let reply = node.get("/v2/", &format!("Bearer {token}")).await;
        assert_eq!(reply.status.as_u16(), status, "{token}");
        assert_eq!(reply.error_code(), code, "{token}");
        assert!(node.chain.seen().is_empty(), "{token}");
        let expected = format!(r#"auth_attempts_total{{method="unknown",result="{attempt}"}} 1"#);
        assert_eq!(node.attempts().await, [expected], "{token}");
    }
}

#[tokio::test]
async fn every_other_bearer_reaches_the_chain_on_v2_as_it_does_elsewhere() {
    for (token, label) in [
        ("ryx_good", "token"),
        ("a.session.jwt", "internal_jwt"),
        ("an.oidc.jwt", "oidc"),
    ] {
        let node = node();
        for uri in ["/v2/", "/api/v1/me"] {
            let reply = node.get(uri, &format!("Bearer {token}")).await;
            assert_eq!(reply.status, StatusCode::OK, "{token} {uri}");
            assert_eq!(reply.text(), "alice", "{token} {uri}");
        }
        assert_eq!(node.registry.asked(), 1, "{token}: on /v2 only");
        let seen = node.chain.seen();
        assert_eq!(seen.len(), 2, "{token}");
        for (credentials, _) in seen {
            assert!(
                matches!(&credentials, Credentials::Bearer(t) if t.expose() == token),
                "{token}"
            );
        }
        let expected = format!(r#"auth_attempts_total{{method="{label}",result="ok"}} 2"#);
        assert_eq!(node.attempts().await, [expected], "{token}");
    }
}

#[tokio::test]
async fn a_bearer_nobody_knows_is_refused_by_the_chain_and_counted_once() {
    let node = node();
    let reply = node.get("/v2/", "Bearer nobody").await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.error_code(), "invalid_token");
    assert_eq!((node.registry.asked(), node.chain.seen().len()), (1, 1));
    assert_eq!(
        node.attempts().await,
        [r#"auth_attempts_total{method="unknown",result="denied"} 1"#]
    );
}

#[tokio::test]
async fn must_not_offer_the_registry_a_password_or_a_bearer_of_another_path() {
    let node = node();
    let basic = format!("Basic {}", LENIENT_BASE64.encode("alice:pw"));
    assert_eq!(node.get("/v2/", &basic).await.status, StatusCode::OK);
    for uri in ["/api/v1/me", "/v2x"] {
        let reply = node.get(uri, "Bearer reg_good").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(reply.error_code(), "invalid_token", "{uri}");
    }
    assert_eq!(node.registry.asked(), 0);
}

/// A node without a chain accepts no credential at all, a registry token included.
#[tokio::test]
async fn must_not_accept_a_registry_bearer_while_no_authenticator_is_wired() {
    let registry = Arc::new(Registry::default());
    let state = ready_state().with_registry_bearer(registry.clone());
    let router = RouterBuilder::new(state).module(Arc::new(WhoAmI)).build();
    let request = request(Method::GET, "/v2/")
        .header(AUTHORIZATION, "Bearer reg_good")
        .body(axum::body::Body::empty())
        .expect("request");
    let reply = call(&router, request).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.error_code(), "authentication_unavailable");
    assert_eq!(registry.asked(), 0);
}

/// The hook leaves the bearer alone, so the exception for a request that signs in with its body
/// holds on `/v2` as everywhere. What the hook refuses stays refused.
#[tokio::test]
async fn a_dead_bearer_of_the_chain_is_ignored_on_a_v2_request_that_signs_in_with_its_body() {
    let state = ready_state()
        .with_authenticator(chain())
        .with_registry_bearer(Arc::new(Registry::default()))
        .with_body_sign_in(Arc::new(|_: &Parts| true));
    let parts = |token: &str| {
        let builder = request(Method::PUT, "/v2/token").header(AUTHORIZATION, token);
        builder.body(()).expect("request").into_parts().0
    };
    let Ok(ignored) = resolve(&state, &parts("Bearer ryx_dead")).await else {
        panic!("the dead bearer ended the request");
    };
    assert!(ignored.rejected_bearer && ignored.principal.is_anonymous());
    let Err(error) = resolve(&state, &parts("Bearer reg_expired")).await else {
        panic!("a refused registry bearer went on");
    };
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
}
