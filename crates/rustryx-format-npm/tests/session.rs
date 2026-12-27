//! The login and logout routes over HTTP, with a fake issuer: what the handler decides on its own.
//! The password in the body is not its business; `rustryx-server` tests that path.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::large_futures,
    reason = "tests: a panic is the failure signal and scenarios read best as straight-line code"
)]

mod support;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use rustryx_core::Secret;
use rustryx_format_core::FormatError;
use rustryx_format_npm::{NpmHandler, SessionCaller, TokenIssuer};
use rustryx_testserver::TestServer;
use rustryx_testserver::reqwest::{Method, Response};
use serde_json::{Value, json};
use support::{Fixture, fixture, fixture_with};

const ISSUED: &str = "issued-token";

/// Records what it was asked. Only [`ISSUED`] is a token it knows.
#[derive(Default)]
struct FakeIssuer {
    asked: Mutex<Vec<String>>,
}

impl FakeIssuer {
    fn note(&self, what: &str, caller: SessionCaller<'_>) {
        assert!(caller.client_ip.is_some(), "the address reaches the issuer");
        assert!(caller.request_id.is_some(), "so does the request id");
        let line = format!("{what} {}", caller.principal.username);
        self.asked.lock().unwrap().push(line);
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl TokenIssuer for FakeIssuer {
    async fn issue(&self, caller: SessionCaller<'_>) -> Result<Secret, FormatError> {
        self.note("issue", caller);
        Ok(Secret::new(ISSUED))
    }

    async fn revoke(&self, caller: SessionCaller<'_>, token: &str) -> Result<(), FormatError> {
        self.note("revoke", caller);
        if token == ISSUED {
            Ok(())
        } else {
            Err(FormatError::NotFound)
        }
    }
}

async fn with_issuer() -> (Fixture, Arc<FakeIssuer>) {
    let issuer = Arc::new(FakeIssuer::default());
    let handler = NpmHandler::new().with_token_issuer(Arc::clone(&issuer) as Arc<dyn TokenIssuer>);
    let fixture = fixture_with(TestServer::builder().register(Arc::new(handler))).await;
    (fixture, issuer)
}

async fn login(f: &Fixture, user: &str, authorization: &str, body: &Value) -> Response {
    let url = f.hosted(&format!("-/user/org.couchdb.user:{user}"));
    f.request(Method::PUT, &url, None)
        .header("authorization", authorization)
        .body(body.to_string())
        .send()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_with_a_password_gets_the_token_of_the_issuer() {
    let (f, issuer) = with_issuer().await;
    let body = json!({ "name": "alice", "password": "ignored here" });
    let response = login(&f, "alice", &f.alice.basic_header(), &body).await;
    assert_eq!(response.status(), 201);
    let answer: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(answer["token"], ISSUED);
    assert_eq!(answer["id"], "org.couchdb.user:alice");
    assert_eq!(issuer.asked(), ["issue alice"]);
    f.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn must_not_issue_a_token_to_a_token_or_for_another_user() {
    let (f, issuer) = with_issuer().await;
    let alice = json!({ "name": "alice" });
    let by_token = login(&f, "alice", &f.alice.bearer_header(), &alice).await;
    assert_eq!(by_token.status(), 403);
    let for_another = login(&f, "admin", &f.alice.basic_header(), &json!({})).await;
    assert_eq!(for_another.status(), 403);
    let named_another = json!({ "name": "admin" });
    let mismatch = login(&f, "alice", &f.alice.basic_header(), &named_another).await;
    assert_eq!(mismatch.status(), 400);
    assert_eq!(issuer.asked(), Vec::<String>::new());
    f.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_logout_passes_the_token_to_the_issuer_and_its_refusal_to_the_client() {
    let (f, issuer) = with_issuer().await;
    let own = f.hosted(&format!("-/user/token/{ISSUED}"));
    assert_eq!(f.delete(&own, Some(&f.alice)).await.status(), 200);
    let unknown = f.hosted("-/user/token/something-else");
    assert_eq!(f.delete(&unknown, Some(&f.alice)).await.status(), 404);
    assert_eq!(issuer.asked(), ["revoke alice", "revoke alice"]);
    f.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_handler_without_an_issuer_answers_501() {
    let f = fixture().await;
    let body = json!({ "name": "alice" });
    let response = login(&f, "alice", &f.alice.basic_header(), &body).await;
    assert_eq!(response.status(), 501);
    let logout = f.hosted("-/user/token/any");
    assert_eq!(f.delete(&logout, Some(&f.alice)).await.status(), 501);
    f.server.shutdown().await;
}

/// The client falls back to the password document on a 4xx and gives up on a 5xx.
#[tokio::test(flavor = "multi_thread")]
async fn the_web_login_is_not_found() {
    let (f, _issuer) = with_issuer().await;
    let url = f.hosted("-/v1/login");
    for user in [None, Some(&f.alice)] {
        let response = f
            .request(Method::POST, &url, user)
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 404);
    }
    f.server.shutdown().await;
}
