//! A request with an optional `If-Match`, sent as the administrator, for the handler tests.

use std::net::SocketAddr;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use http::{Request, StatusCode};
use rustryx_api::REQUEST_ID_HEADER;
use serde_json::Value;
use tower::ServiceExt;

/// The address the requests of the handler tests come from.
pub(in crate::wiring) const PEER: &str = "192.0.2.7";

/// What the listener adds to a request it accepted from [`PEER`].
pub(in crate::wiring) fn peer() -> ConnectInfo<SocketAddr> {
    ConnectInfo(SocketAddr::from(([192, 0, 2, 7], 4000)))
}

pub(in crate::wiring) struct Answer {
    pub(in crate::wiring) status: StatusCode,
    pub(in crate::wiring) etag: Option<String>,
    /// `X-Request-Id` of the answer.
    pub(in crate::wiring) request_id: Option<String>,
    pub(in crate::wiring) retry_after: Option<String>,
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
        .extension(peer())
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
    let header = |name: &str| {
        let value = response.headers().get(name)?;
        value.to_str().ok().map(str::to_owned)
    };
    let etag = header("etag");
    let request_id = header(REQUEST_ID_HEADER.as_str());
    let retry_after = header("retry-after");
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    Answer {
        status,
        etag,
        request_id,
        retry_after,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}
