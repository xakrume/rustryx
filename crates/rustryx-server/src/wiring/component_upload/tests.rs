//! The browser upload through the real engine, the real Maven handler and the node's own
//! authorizer, over the in-memory store.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use http::{Request, StatusCode};
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_core::error::{AuthError, BlobError};
use rustryx_core::identity::{
    AuthContext, Credentials, Principal, ROLE_NX_ADMIN, ROLE_NX_ANONYMOUS,
};
use rustryx_core::ids::BlobStoreId;
use rustryx_core::model::{RepoFormat, RepoType, WritePolicy};
use rustryx_core::ports::{AssetRepo, Authenticator, RbacChecker, RepositoryRepo, SystemClock};
use rustryx_format_core::FormatEngine;
use rustryx_format_core::context::{BlobStoreRegistry, Ports};
use rustryx_testkit::fixtures::{principal_with_roles, repository};
use rustryx_testkit::{MemAuditSink, MemBlobStore, MemStore};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::{ComponentUploadModule, UploadDeps};
use crate::wiring::authorizer::{AuthorizerStores, authorizer};
use crate::wiring::browse::BrowseModule;
use crate::wiring::client_setup::SetupHttp;
use crate::wiring::formats;

const BOUNDARY: &str = "XBOUNDARYX";
const MAX_FILE: u64 = 1024 * 1024;

struct Tokens(HashMap<&'static str, Principal>);

#[async_trait]
impl Authenticator for Tokens {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        _: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        Ok(match credentials {
            Credentials::Bearer(token) => self.0.get(token.expose()).cloned(),
            _ => None,
        })
    }
}

struct OneStore(Arc<dyn rustryx_core::ports::BlobStore>);

#[async_trait]
impl BlobStoreRegistry for OneStore {
    async fn store_by_id(
        &self,
        _: BlobStoreId,
    ) -> Result<Arc<dyn rustryx_core::ports::BlobStore>, BlobError> {
        Ok(Arc::clone(&self.0))
    }
}

struct Node {
    router: axum::Router,
    store: MemStore,
}

/// Maven hosted `releases` with `policy`, Maven proxy `central`, Raw hosted `files`. The
/// principal `admin` holds `nx-admin`; `reader` holds nothing.
async fn node(policy: WritePolicy) -> Node {
    node_with(policy, None).await
}

async fn node_with(policy: WritePolicy, quota_bytes: Option<u64>) -> Node {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let mut releases = repository("releases", RepoFormat::Maven2, RepoType::Hosted);
    releases.write_policy = policy;
    releases.quota_bytes = quota_bytes;
    for repo in [
        releases,
        repository("central", RepoFormat::Maven2, RepoType::Proxy),
        repository("files", RepoFormat::Raw, RepoType::Hosted),
    ] {
        RepositoryRepo::create(&store, &repo).await.expect("repo");
    }
    let rbac = Arc::new(authorizer(
        AuthorizerStores {
            roles: Arc::new(store.clone()),
            selectors: Arc::new(store.clone()),
            projects: Arc::new(store.clone()),
        },
        false,
    ));
    let checker = Arc::clone(&rbac) as Arc<dyn RbacChecker>;
    let ports = Ports::from_store(
        Arc::new(store.clone()),
        Arc::clone(&checker),
        Arc::new(MemAuditSink::new()),
        Arc::new(SystemClock),
        Arc::new(OneStore(Arc::new(MemBlobStore::new()))),
    );
    let engine = FormatEngine::builder(ports, formats::registry().expect("formats"))
        .build()
        .expect("engine");
    let upload = ComponentUploadModule::new(UploadDeps {
        engine: engine.clone(),
        repositories: Arc::new(store.clone()),
        assets: Arc::new(store.clone()),
        components: Arc::new(store.clone()),
        rbac: Arc::clone(&checker),
        base_url: None,
        require_https: false,
        max_file_bytes: MAX_FILE,
    });
    let browse = BrowseModule::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        checker,
        engine,
        SetupHttp {
            base_url: None,
            fallback_scheme: "http",
            anonymous_enabled: false,
        },
    );
    let tokens = Tokens(HashMap::from([
        ("admin", principal_with_roles(&[ROLE_NX_ADMIN])),
        ("reader", principal_with_roles(&[])),
        ("viewer", principal_with_roles(&[ROLE_NX_ANONYMOUS])),
    ]));
    // As in the node, the largest body of the route follows the blob limit the module is given.
    let mut settings = ApiSettings::default();
    settings.max_blob_bytes = MAX_FILE;
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(tokens));
    let router = RouterBuilder::new(state)
        .module(Arc::new(upload))
        .module(Arc::new(browse))
        .build();
    Node { router, store }
}

/// One part of a multipart body: name, file name, content type, bytes.
type Part<'a> = (&'a str, Option<&'a str>, &'a str, &'a [u8]);

fn multipart(parts: &[Part<'_>]) -> Vec<u8> {
    let mut body = Vec::new();
    for (name, file_name, content_type, bytes) in parts {
        body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        let disposition = match file_name {
            Some(file) => format!("form-data; name=\"{name}\"; filename=\"{file}\""),
            None => format!("form-data; name=\"{name}\""),
        };
        body.extend_from_slice(format!("Content-Disposition: {disposition}\r\n").as_bytes());
        body.extend_from_slice(format!("Content-Type: {content_type}\r\n\r\n").as_bytes());
        body.extend_from_slice(bytes);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    body
}

fn attributes(value: &Value) -> Vec<u8> {
    value.to_string().into_bytes()
}

fn lib() -> Value {
    json!({"fields": {"group_id": "com.example", "artifact_id": "lib", "version": "1.0"}})
}

struct Reply {
    status: StatusCode,
    headers: http::HeaderMap,
    body: Value,
}

async fn send(
    node: &Node,
    uri: &str,
    who: Option<&str>,
    content_type: &str,
    body: Vec<u8>,
) -> Reply {
    let mut request = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", content_type);
    if let Some(who) = who {
        request = request.header("authorization", format!("Bearer {who}"));
    }
    let response = node
        .router
        .clone()
        .oneshot(request.body(Body::from(body)).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    Reply {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

async fn upload(node: &Node, repository: &str, who: Option<&str>, parts: &[Part<'_>]) -> Reply {
    send(
        node,
        &format!("/api/v1/components?repository={repository}"),
        who,
        &format!("multipart/form-data; boundary={BOUNDARY}"),
        multipart(parts),
    )
    .await
}

async fn published(node: &Node, repository: &str, path: &str) -> bool {
    let repo = RepositoryRepo::get_by_name(
        &node.store,
        &rustryx_core::names::RepoName::parse(repository).expect("name"),
    )
    .await
    .expect("lookup")
    .expect("repository");
    AssetRepo::get_by_path(&node.store, repo.id, path)
        .await
        .expect("asset lookup")
        .is_some()
}

const JAR: &str = "com/example/lib/1.0/lib-1.0.jar";

#[tokio::test]
async fn an_administrator_publishes_a_jar_and_gets_the_component_back() {
    let node = node(WritePolicy::AllowOnce).await;
    let attributes = attributes(&lib());
    let reply = upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("attributes", None, "application/json", &attributes),
            (
                "file",
                Some("lib.jar"),
                "application/java-archive",
                b"PK-jar-bytes",
            ),
        ],
    )
    .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(reply.body["component"]["group_id"], "com.example");
    assert_eq!(reply.body["component"]["name"], "lib");
    assert_eq!(reply.body["component"]["version"], "1.0");
    assert_eq!(reply.body["component"]["repository"], "releases");
    assert_eq!(reply.body["component"]["asset_count"], 1);
    assert_eq!(reply.body["assets"][0]["path"], JAR);
    assert_eq!(reply.body["assets"][0]["size_bytes"], 12);
    assert!(
        reply.body["assets"][0]["download_url"]
            .as_str()
            .is_some_and(|url| url.ends_with(&format!("/repository/releases/{JAR}")))
    );
    assert_eq!(reply.body["replaced"], json!([]));
    let id = reply.body["component"]["id"].as_str().expect("id");
    assert_eq!(
        reply.headers.get("location").and_then(|v| v.to_str().ok()),
        Some(format!("/api/v1/components/{id}").as_str())
    );
    assert!(published(&node, "releases", JAR).await);
}

#[tokio::test]
async fn a_classifier_and_the_extension_of_the_file_name_make_a_second_file_of_the_component() {
    let node = node(WritePolicy::AllowOnce).await;
    let first = attributes(&lib());
    let ok = upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("attributes", None, "application/json", &first),
            ("file", Some("lib.jar"), "application/java-archive", b"jar"),
        ],
    )
    .await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", ok.body);
    let sources = attributes(&json!({
        "fields": {"group_id": "com.example", "artifact_id": "lib", "version": "1.0"},
        "assets": [{"fields": {"classifier": "sources"}, "sha256": null}]
    }));
    let second = upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("attributes", None, "application/json", &sources),
            (
                "file",
                Some("anything.jar"),
                "application/java-archive",
                b"src",
            ),
        ],
    )
    .await;
    assert_eq!(second.status, StatusCode::CREATED, "{}", second.body);
    assert_eq!(second.body["component"]["id"], ok.body["component"]["id"]);
    assert_eq!(second.body["component"]["asset_count"], 2);
    assert_eq!(
        second.body["assets"][0]["path"],
        "com/example/lib/1.0/lib-1.0-sources.jar"
    );
}

#[tokio::test]
async fn a_second_upload_of_the_same_file_is_a_write_policy_conflict() {
    let node = node(WritePolicy::AllowOnce).await;
    let attributes = attributes(&lib());
    let parts: [Part<'_>; 2] = [
        ("attributes", None, "application/json", &attributes),
        ("file", Some("lib.jar"), "application/java-archive", b"v1"),
    ];
    assert_eq!(
        upload(&node, "releases", Some("admin"), &parts)
            .await
            .status,
        StatusCode::CREATED
    );
    let again = upload(&node, "releases", Some("admin"), &parts).await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
    assert_eq!(again.body["error"]["code"], "write_policy_violation");
}

#[tokio::test]
async fn a_repository_that_allows_overwriting_reports_what_was_replaced() {
    let node = node(WritePolicy::Allow).await;
    let attributes = attributes(&lib());
    let first: [Part<'_>; 2] = [
        ("attributes", None, "application/json", &attributes),
        ("file", Some("lib.jar"), "application/java-archive", b"v1"),
    ];
    assert_eq!(
        upload(&node, "releases", Some("admin"), &first)
            .await
            .status,
        StatusCode::CREATED
    );
    let second: [Part<'_>; 2] = [
        ("attributes", None, "application/json", &attributes),
        (
            "file",
            Some("lib.jar"),
            "application/java-archive",
            b"version-two",
        ),
    ];
    let again = upload(&node, "releases", Some("admin"), &second).await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.body);
    assert_eq!(again.body["replaced"], json!([JAR]));
    assert_eq!(again.body["assets"][0]["size_bytes"], 11);
}

#[tokio::test]
async fn an_anonymous_caller_is_asked_to_sign_in_and_nothing_is_published() {
    let node = node(WritePolicy::AllowOnce).await;
    let attributes = attributes(&lib());
    let reply = upload(
        &node,
        "releases",
        None,
        &[
            ("attributes", None, "application/json", &attributes),
            ("file", Some("lib.jar"), "application/java-archive", b"x"),
        ],
    )
    .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.body);
    assert!(!published(&node, "releases", JAR).await);
}

#[tokio::test]
async fn an_account_that_may_not_see_the_repository_gets_404_and_publishes_nothing() {
    let node = node(WritePolicy::AllowOnce).await;
    let attributes = attributes(&lib());
    let reply = upload(
        &node,
        "releases",
        Some("reader"),
        &[
            ("attributes", None, "application/json", &attributes),
            ("file", Some("lib.jar"), "application/java-archive", b"x"),
        ],
    )
    .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.body);
    assert_eq!(reply.body["error"]["code"], "repository_not_found");
    assert!(!published(&node, "releases", JAR).await);
}

#[tokio::test]
async fn an_account_that_may_read_but_not_write_is_forbidden_and_publishes_nothing() {
    let node = node(WritePolicy::AllowOnce).await;
    let attributes = attributes(&lib());
    let reply = upload(
        &node,
        "releases",
        Some("viewer"),
        &[
            ("attributes", None, "application/json", &attributes),
            ("file", Some("lib.jar"), "application/java-archive", b"x"),
        ],
    )
    .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.body);
    assert!(!published(&node, "releases", JAR).await);
}

#[tokio::test]
async fn a_file_over_the_repository_quota_is_507_with_the_contract_code() {
    let node = node_with(WritePolicy::AllowOnce, Some(4)).await;
    let attributes = attributes(&lib());
    let reply = upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("attributes", None, "application/json", &attributes),
            (
                "file",
                Some("lib.jar"),
                "application/java-archive",
                b"far too big",
            ),
        ],
    )
    .await;
    assert_eq!(
        reply.status,
        StatusCode::INSUFFICIENT_STORAGE,
        "{}",
        reply.body
    );
    assert_eq!(reply.body["error"]["code"], "quota_exceeded");
    assert!(!published(&node, "releases", JAR).await);
}

#[tokio::test]
async fn an_unknown_repository_a_proxy_and_a_format_without_a_form_are_told_apart() {
    let node = node(WritePolicy::AllowOnce).await;
    let attributes = attributes(&lib());
    let parts: [Part<'_>; 2] = [
        ("attributes", None, "application/json", &attributes),
        ("file", Some("lib.jar"), "application/java-archive", b"x"),
    ];
    let unknown = upload(&node, "nope", Some("admin"), &parts).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.body["error"]["code"], "repository_not_found");

    let proxy = upload(&node, "central", Some("admin"), &parts).await;
    assert_eq!(proxy.status, StatusCode::CONFLICT, "{}", proxy.body);
    assert_eq!(proxy.body["error"]["code"], "repository_not_hosted");

    let raw = upload(&node, "files", Some("admin"), &parts).await;
    assert_eq!(raw.status, StatusCode::CONFLICT, "{}", raw.body);
    assert_eq!(raw.body["error"]["code"], "unsupported_for_format");
}

#[tokio::test]
async fn an_extension_a_maven_upload_does_not_take_is_a_bad_request() {
    let node = node(WritePolicy::AllowOnce).await;
    let attributes = attributes(&lib());
    let reply = upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("attributes", None, "application/json", &attributes),
            ("file", Some("lib.exe"), "application/octet-stream", b"x"),
        ],
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    assert_eq!(reply.body["error"]["code"], "invalid_input");
    assert!(
        reply.body["error"]["message"]
            .as_str()
            .is_some_and(|text| text.contains("exe"))
    );
}

#[tokio::test]
async fn the_attributes_come_first_and_say_what_they_may() {
    let node = node(WritePolicy::AllowOnce).await;
    let good = attributes(&lib());
    let file_first = upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("file", Some("lib.jar"), "application/java-archive", b"x"),
            ("attributes", None, "application/json", &good),
        ],
    )
    .await;
    assert_eq!(
        file_first.status,
        StatusCode::BAD_REQUEST,
        "{}",
        file_first.body
    );

    let not_json = upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("attributes", None, "application/json", b"{nope"),
            ("file", Some("lib.jar"), "application/java-archive", b"x"),
        ],
    )
    .await;
    assert_eq!(not_json.status, StatusCode::BAD_REQUEST);

    let stranger = attributes(&json!({"fields": {}, "surprise": true}));
    let unknown_key = upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("attributes", None, "application/json", &stranger),
            ("file", Some("lib.jar"), "application/java-archive", b"x"),
        ],
    )
    .await;
    assert_eq!(unknown_key.status, StatusCode::BAD_REQUEST);

    let missing = attributes(&json!({"fields": {"group_id": "com.example"}}));
    let no_artifact = upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("attributes", None, "application/json", &missing),
            ("file", Some("lib.jar"), "application/java-archive", b"x"),
        ],
    )
    .await;
    assert_eq!(no_artifact.status, StatusCode::BAD_REQUEST);
    assert!(
        no_artifact.body["error"]["message"]
            .as_str()
            .is_some_and(|text| text.contains("artifact_id"))
    );
    assert!(!published(&node, "releases", JAR).await);
}

#[tokio::test]
async fn a_declared_digest_is_refused_because_it_cannot_be_checked_yet() {
    let node = node(WritePolicy::AllowOnce).await;
    let declared = attributes(&json!({
        "fields": {"group_id": "com.example", "artifact_id": "lib", "version": "1.0"},
        "assets": [{"fields": {}, "sha256": "ab".repeat(32)}]
    }));
    let reply = upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("attributes", None, "application/json", &declared),
            ("file", Some("lib.jar"), "application/java-archive", b"x"),
        ],
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    assert!(
        reply.body["error"]["message"]
            .as_str()
            .is_some_and(|text| text.contains("sha256"))
    );
    assert!(!published(&node, "releases", JAR).await);
}

#[tokio::test]
async fn a_second_file_part_is_refused_and_the_message_names_what_was_published() {
    let node = node(WritePolicy::AllowOnce).await;
    let attributes = attributes(&lib());
    let reply = upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("attributes", None, "application/json", &attributes),
            ("file", Some("lib.jar"), "application/java-archive", b"one"),
            ("file", Some("lib.pom"), "application/xml", b"two"),
        ],
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    let message = reply.body["error"]["message"].as_str().expect("message");
    assert!(message.contains("one file"), "{message}");
    assert!(message.contains(JAR), "{message}");
}

#[tokio::test]
async fn a_body_that_is_not_multipart_is_unsupported_media() {
    let node = node(WritePolicy::AllowOnce).await;
    let reply = send(
        &node,
        "/api/v1/components?repository=releases",
        Some("admin"),
        "application/json",
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(
        reply.status,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "{}",
        reply.body
    );
}

#[tokio::test]
async fn a_missing_repository_parameter_is_a_bad_request() {
    let node = node(WritePolicy::AllowOnce).await;
    let reply = send(
        &node,
        "/api/v1/components",
        Some("admin"),
        &format!("multipart/form-data; boundary={BOUNDARY}"),
        multipart(&[]),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
}

#[tokio::test]
async fn a_file_over_the_limit_is_too_large_and_leaves_nothing_behind() {
    let node = node(WritePolicy::AllowOnce).await;
    let attributes = attributes(&lib());
    let big = vec![b'x'; usize::try_from(MAX_FILE).expect("fits") + 1];
    let reply = upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("attributes", None, "application/json", &attributes),
            ("file", Some("lib.jar"), "application/java-archive", &big),
        ],
    )
    .await;
    assert_eq!(
        reply.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        reply.body
    );
    assert!(!published(&node, "releases", JAR).await);
}

#[tokio::test]
async fn a_body_cut_off_in_the_file_leaves_nothing_behind() {
    let node = node(WritePolicy::AllowOnce).await;
    let attributes = attributes(&lib());
    let mut body = multipart(&[
        ("attributes", None, "application/json", &attributes),
        (
            "file",
            Some("lib.jar"),
            "application/java-archive",
            &[b'x'; 4096],
        ),
    ]);
    // The closing boundary and the end of the file are lost, as when the client goes away.
    body.truncate(body.len() - 2048);
    let reply = send(
        &node,
        "/api/v1/components?repository=releases",
        Some("admin"),
        &format!("multipart/form-data; boundary={BOUNDARY}"),
        body,
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    assert!(!published(&node, "releases", JAR).await);
}

#[tokio::test]
async fn listing_components_still_works_on_the_same_path() {
    let node = node(WritePolicy::AllowOnce).await;
    let attributes = attributes(&lib());
    upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("attributes", None, "application/json", &attributes),
            ("file", Some("lib.jar"), "application/java-archive", b"x"),
        ],
    )
    .await;
    let request = Request::builder()
        .uri("/api/v1/components?repository=releases")
        .header("authorization", "Bearer admin")
        .body(Body::empty())
        .expect("request");
    let response = node
        .router
        .clone()
        .oneshot(request)
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let list: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(list["items"][0]["name"], "lib");
}

#[test]
fn the_formats_that_claim_a_browser_upload_are_exactly_the_formats_with_a_form() {
    let registry = formats::registry().expect("formats");
    for format in RepoFormat::ALL {
        let has_form = registry
            .get(*format)
            .is_some_and(|handler| handler.upload_form().is_some());
        assert_eq!(
            crate::wiring::upload_schema::uploadable_in_ui(*format),
            has_form,
            "{format}: uploadable_in_ui and the handler's upload_form disagree"
        );
    }
}

#[tokio::test]
async fn a_file_of_exactly_the_advertised_limit_is_accepted() {
    let node = node(WritePolicy::AllowOnce).await;
    let attributes = attributes(&lib());
    let exact = vec![b'x'; usize::try_from(MAX_FILE).expect("fits")];
    let reply = upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("attributes", None, "application/json", &attributes),
            ("file", Some("lib.jar"), "application/java-archive", &exact),
        ],
    )
    .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(reply.body["assets"][0]["size_bytes"], MAX_FILE);
}

#[tokio::test]
async fn an_oversized_attributes_part_is_named_as_such() {
    let node = node(WritePolicy::AllowOnce).await;
    let padding = "a".repeat(70 * 1024);
    let huge = attributes(&json!({"fields": {"group_id": padding}}));
    let reply = upload(
        &node,
        "releases",
        Some("admin"),
        &[
            ("attributes", None, "application/json", &huge),
            ("file", Some("lib.jar"), "application/java-archive", b"x"),
        ],
    )
    .await;
    assert_eq!(
        reply.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        reply.body
    );
    assert!(
        reply.body["error"]["message"]
            .as_str()
            .is_some_and(|text| text.contains("attributes"))
    );
}

#[tokio::test]
async fn a_body_that_ends_raggedly_after_the_file_still_reports_the_published_file() {
    let node = node(WritePolicy::AllowOnce).await;
    let attributes = attributes(&lib());
    let mut body = multipart(&[
        ("attributes", None, "application/json", &attributes),
        ("file", Some("lib.jar"), "application/java-archive", b"jar"),
    ]);
    // Loses the final `--` and the line break after the closing boundary.
    body.truncate(body.len() - 4);
    let reply = send(
        &node,
        "/api/v1/components?repository=releases",
        Some("admin"),
        &format!("multipart/form-data; boundary={BOUNDARY}"),
        body,
    )
    .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert!(published(&node, "releases", JAR).await);
}

#[tokio::test]
async fn a_body_that_never_reaches_the_file_is_not_read_to_the_end() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let node = node(WritePolicy::AllowOnce).await;
    let pulled = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&pulled);
    // 64 chunks of 32 KiB of text with neither a boundary nor the end of the part headers.
    let chunks = futures::stream::iter((0..64).map(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        Ok::<_, std::io::Error>(axum::body::Bytes::from(vec![b'a'; 32 * 1024]))
    }));
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/components?repository=releases")
        .header("authorization", "Bearer reader")
        .header(
            "content-type",
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .body(Body::from_stream(chunks))
        .expect("request");
    let response = node
        .router
        .clone()
        .oneshot(request)
        .await
        .expect("response");
    // `reader` may not even see the repository; the same body from an administrator is the case.
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let pulled_admin = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&pulled_admin);
    let chunks = futures::stream::iter((0..64).map(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        Ok::<_, std::io::Error>(axum::body::Bytes::from(vec![b'a'; 32 * 1024]))
    }));
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/components?repository=releases")
        .header("authorization", "Bearer admin")
        .header(
            "content-type",
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .body(Body::from_stream(chunks))
        .expect("request");
    let response = node
        .router
        .clone()
        .oneshot(request)
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let read = pulled_admin.load(Ordering::SeqCst);
    assert!(read < 16, "the guard let {read} of 64 chunks through");
    assert_eq!(
        pulled.load(Ordering::SeqCst),
        0,
        "a hidden repository reads nothing"
    );
}
