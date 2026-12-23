//! A request with an optional `If-Match`, sent as the administrator, for the handler tests.

use axum::Router;
use axum::body::{Body, to_bytes};
use http::{Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt;

pub(in crate::wiring) struct Answer {
    pub(in crate::wiring) status: StatusCode,
    pub(in crate::wiring) etag: Option<String>,
    pub(in crate::wiring) body: Value,
}

impl Answer {
    /// Status and error code, the pair a client acts on.
    pub(in crate::wiring) fn refusal(&self) -> (StatusCode, &str) {
        let code = self.body["error"]["code"].as_str().unwrap_or_default();
        (self.status, code)
    }
}

pub(in crate::wiring) async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    if_match: Option<&str>,
    body: Option<&Value>,
) -> Answer {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", "Basic YWRtaW46eA==")
        .header("content-type", "application/json");
    if let Some(tag) = if_match {
        request = request.header("if-match", tag);
    }
    let body = body.map_or_else(Body::empty, |value| Body::from(value.to_string()));
    let response = app
        .clone()
        .oneshot(request.body(body).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let etag = response
        .headers()
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    Answer {
        status,
        etag,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}
