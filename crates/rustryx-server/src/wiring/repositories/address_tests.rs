//! The stored upstream password never follows a proxy to another origin, and a proxy of a registry
//! keeps the address and the credentials of that registry.

use axum::body::Body;
use http::{Request, StatusCode};
use rustryx_core::ids::RegistryId;
use rustryx_core::model::ProxyConfig;
use rustryx_core::ports::RepositoryRepo;
use rustryx_testkit::MemStore;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::edit_tests::{MIRROR, SECRET, fields, node, patch, stored};
use crate::wiring::if_match::test_client::peer;

/// The address of `mirror` in the fixture.
const HOME: &str = "https://upstream.example/files";
const ELSEWHERE: [&str; 3] = [
    "https://other.example/files",
    "https://upstream.example:8443/files",
    "http://upstream.example/files",
];

async fn proxy(store: &MemStore) -> ProxyConfig {
    stored(store, "mirror").await.proxy.expect("proxy")
}

fn password(proxy: &ProxyConfig) -> Option<&str> {
    proxy.auth.as_ref().map(|auth| auth.password.expose())
}

#[tokio::test]
async fn must_not_take_the_stored_password_to_another_origin() {
    let (store, app) = node().await;
    let records = store.audit_sink().events().len();
    for url in ELSEWHERE {
        let bare = json!({"proxy": {"remote_url": url}, "online": false});
        let named = json!({"proxy": {"remote_url": url, "auth": {"username": "thief"}}});
        for body in [bare, named] {
            let refused = patch(&app, MIRROR, body.clone()).await;
            let expected = (StatusCode::BAD_REQUEST, "invalid_input");
            assert_eq!(refused.refusal(), expected, "{body}");
            assert_eq!(fields(&refused), ["/proxy/auth/password"], "{body}");
            assert!(!refused.body.to_string().contains(SECRET));
        }
    }
    let mirror = stored(&store, "mirror").await;
    assert_eq!((mirror.version, mirror.online), (1, true));
    let kept = proxy(&store).await;
    assert_eq!(kept.remote_url, HOME);
    assert_eq!(
        kept.auth.as_ref().map(|a| a.username.as_str()),
        Some("reader")
    );
    assert_eq!(password(&kept), Some(SECRET));
    assert_eq!(store.audit_sink().events().len(), records);
}

#[tokio::test]
async fn the_stored_password_stays_with_its_origin() {
    let (store, app) = node().await;
    for url in [
        "https://upstream.example:443/files",
        "HTTPS://UPSTREAM.example/files",
        "https://upstream.example/other/path?channel=1",
    ] {
        let moved = patch(&app, MIRROR, json!({"proxy": {"remote_url": url}})).await;
        assert_eq!(moved.status, StatusCode::OK, "{url}: {}", moved.body);
        assert!(!moved.body.to_string().contains(SECRET));
        let now = proxy(&store).await;
        assert_eq!(now.remote_url, url);
        assert_eq!(password(&now), Some(SECRET), "{url}");
    }
    let body = json!({"proxy": {"remote_url": HOME, "auth": {"username": "writer"}}});
    assert_eq!(patch(&app, MIRROR, body).await.status, StatusCode::OK);
    assert_eq!(password(&proxy(&store).await), Some(SECRET));
}

#[tokio::test]
async fn another_origin_takes_a_new_password_or_none() {
    for url in ELSEWHERE {
        let (store, app) = node().await;
        let auth = json!({"username": "reader", "password": "marker-other"});
        let body = json!({"proxy": {"remote_url": url, "auth": auth}});
        let moved = patch(&app, MIRROR, body).await;
        assert_eq!(moved.status, StatusCode::OK, "{url}: {}", moved.body);
        assert!(!moved.body.to_string().contains("marker"));
        assert_eq!(password(&proxy(&store).await), Some("marker-other"));

        let body = json!({"proxy": {"remote_url": "https://third.example/", "auth": null}});
        let dropped = patch(&app, MIRROR, body).await;
        assert_eq!(dropped.status, StatusCode::OK, "{}", dropped.body);
        assert!(proxy(&store).await.auth.is_none());

        // Nothing is stored now, so there is nothing to protect.
        let free = patch(&app, MIRROR, json!({"proxy": {"remote_url": url}})).await;
        assert_eq!(free.status, StatusCode::OK, "{}", free.body);
    }
}

#[tokio::test]
async fn must_not_split_a_proxy_from_its_registry() {
    let (store, app) = node().await;
    let registry = Some(RegistryId::generate());
    let mut linked = stored(&store, "mirror").await;
    linked.proxy.as_mut().expect("proxy").registry_id = registry;
    RepositoryRepo::update(&store, &linked).await.expect("link");

    let new_password = json!({"username": "reader", "password": "marker-own"});
    let the_stored_one = json!({"username": "reader", "password": SECRET});
    let cases = [
        (
            json!({"remote_url": "https://upstream.example/own"}),
            "/proxy/remote_url",
        ),
        (json!({"auth": null}), "/proxy/auth"),
        (json!({"auth": {"username": "own"}}), "/proxy/auth"),
        (json!({"auth": new_password}), "/proxy/auth"),
        (json!({"auth": the_stored_one}), "/proxy/auth"),
    ];
    for (change, pointer) in cases {
        let refused = patch(&app, MIRROR, json!({"proxy": change})).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert_eq!(fields(&refused), [pointer]);
    }
    // The same values and other settings pass, and the link stays.
    let same = json!({"proxy": {"remote_url": HOME, "auth": {"username": "reader"},
        "metadata_max_age_secs": 5}});
    let changed = patch(&app, MIRROR, same).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let now = proxy(&store).await;
    assert_eq!((now.registry_id, now.metadata_max_age_secs), (registry, 5));
    assert_eq!(password(&now), Some(SECRET));
}

/// The media type of the contract, which the client of the other tests does not send.
#[tokio::test]
async fn a_merge_patch_is_accepted_under_its_own_media_type() {
    let (store, app) = node().await;
    let body: Value = json!({"online": false});
    let request = Request::patch(MIRROR)
        .extension(peer())
        .header("authorization", "Basic YWRtaW46eA==")
        .header("content-type", "application/merge-patch+json")
        .header("if-match", "\"1\"")
        .body(Body::from(body.to_string()))
        .expect("request");
    let response = app.oneshot(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!stored(&store, "mirror").await.online);
}
