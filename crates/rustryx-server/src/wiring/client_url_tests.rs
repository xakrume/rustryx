//! REG-12: the client URL is the address of the repository description and opens the same
//! content. One router carries the description routes (native repository API, compatibility
//! API, client setup) and the artifact routes, so one `Host` reaches all of them, with and
//! without `server.base_url`.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use http::StatusCode;
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_core::Secret;
use rustryx_core::error::{AuthError, BlobError};
use rustryx_core::identity::{AuthContext, Credentials, Principal, ROLE_NX_ADMIN};
use rustryx_core::ids::BlobStoreId;
use rustryx_core::model::{GroupConfig, RepoFormat, RepoType};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{Authenticator, BlobStore, RbacChecker, RepositoryRepo, SystemClock};
use rustryx_format_core::FormatEngine;
use rustryx_format_core::context::{BlobStoreRegistry, Ports};
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use rustryx_format_oci::{CatalogService, OciConfig};
use rustryx_testkit::fixtures::{principal_with_roles, repository};
use rustryx_testkit::{MemAuditSink, MemBlobStore, MemStore};
use serde_json::Value;
use tower::ServiceExt;
use url::Url;

use super::artifacts::ArtifactModule;
use super::authorizer::{AuthorizerStores, authorizer};
use super::{browse, client_setup, compat, formats, repositories};

/// `Bearer admin` signs in as an administrator.
struct Admin(HashMap<&'static str, Principal>);

#[async_trait]
impl Authenticator for Admin {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        _context: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        Ok(match credentials {
            Credentials::Bearer(token) => self.0.get(token.expose()).cloned(),
            _ => None,
        })
    }
}

struct OneStore(Arc<dyn BlobStore>);

#[async_trait]
impl BlobStoreRegistry for OneStore {
    async fn store_by_id(&self, _id: BlobStoreId) -> Result<Arc<dyn BlobStore>, BlobError> {
        Ok(Arc::clone(&self.0))
    }
}

const NPM_TARBALL_BASE64: &str = "bnBtLXRhcmJhbGwtYnl0ZXM=";
const NPM_SHASUM: &str = "e01d272cf3b5c416919afe2ba1ed27ff5cbc3918";
const NPM_INTEGRITY: &str = "sha512-jGsUmfmzuLUcXrXQ0J1eg9dkNy0D19ExjVirszLz9dKaIxy8+brZVgQlwsXTFrt80XBdijszXumyPuS1iOFxWg==";
const LAYER: &[u8] = b"layer-bytes";
const LAYER_DIGEST: &str =
    "sha256:d50fdce899b75695aa4d7bfb84396fbe2fdee1c92f0dd621d245156cad6f51c0";

/// Repositories `files` (raw hosted), `all-files` (raw group over `files`), `packages` (npm
/// hosted) and `images` (Docker hosted).
async fn node(base_url: Option<&str>) -> axum::Router {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    for (name, format, kind) in [
        ("files", RepoFormat::Raw, RepoType::Hosted),
        ("packages", RepoFormat::Npm, RepoType::Hosted),
        ("images", RepoFormat::Docker, RepoType::Hosted),
    ] {
        RepositoryRepo::create(&store, &repository(name, format, kind))
            .await
            .expect("repository");
    }
    let mut group = repository("all-files", RepoFormat::Raw, RepoType::Group);
    group.group = Some(GroupConfig {
        members: vec![RepoName::parse("files").expect("name")],
    });
    RepositoryRepo::create(&store, &group).await.expect("group");

    let base_url = base_url.map(|raw| Url::parse(raw).expect("base url"));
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
    let tokens = formats::token_service(
        Arc::new(store.clone()),
        Arc::clone(&checker),
        Arc::new(SystemClock),
        &Secret::new("test-cookie-key"),
    )
    .expect("token service");
    let catalog = CatalogService::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        rbac,
        OciConfig::default(),
    );
    let artifacts = ArtifactModule::new(
        engine.clone(),
        Arc::new(store.clone()),
        base_url.clone(),
        false,
        tokens,
        catalog,
    );
    let native = repositories::RepositoriesModule::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        Arc::clone(&checker),
        Arc::new(MemAuditSink::new()),
        Arc::new(SystemClock),
        repositories::RepoHttp {
            base_url: base_url.clone(),
            require_https: false,
            anonymous_enabled: false,
            upstream: UpstreamUrlPolicy::any_public(),
        },
    );
    let compat = compat::CompatModule::new(compat::CompatDeps {
        repositories: Arc::new(store.clone()),
        blob_stores: Arc::new(store.clone()),
        components: Arc::new(store.clone()),
        assets: Arc::new(store.clone()),
        rbac: Arc::clone(&checker),
        audit: Arc::new(store.audit_sink()),
        clock: Arc::new(SystemClock),
        base_url: base_url.clone(),
        require_https: false,
        upstream: UpstreamUrlPolicy::any_public(),
    });
    let browse = browse::BrowseModule::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        Arc::new(store),
        Arc::clone(&checker),
        engine,
        client_setup::SetupHttp {
            base_url,
            fallback_scheme: "http",
            anonymous_enabled: false,
        },
    );
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Admin(HashMap::from([(
            "admin",
            principal_with_roles(&[ROLE_NX_ADMIN]),
        )]))))
        .with_rbac(checker);
    RouterBuilder::new(state)
        .module(Arc::new(artifacts))
        .module(Arc::new(native))
        .module(Arc::new(compat))
        .module(Arc::new(browse))
        .build()
}

async fn send(
    router: &axum::Router,
    method: &str,
    uri: &str,
    host: &str,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", host)
        .header("authorization", "Bearer admin")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .expect("request");
    let response = router.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    (status, bytes.to_vec())
}

async fn json(router: &axum::Router, uri: &str, host: &str) -> Value {
    let (status, body) = send(router, "GET", uri, host, Vec::new()).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{uri}: {}",
        String::from_utf8_lossy(&body)
    );
    serde_json::from_slice(&body).expect("json")
}

/// The path of an absolute URL on this node, so the router can be asked for it.
fn path_of(url: &str) -> String {
    let parsed = Url::parse(url).expect("absolute url");
    parsed.path().to_owned()
}

/// The address every description gives for `name`. The native API and the client setup end
/// it with `/`; the compatibility API follows its Nexus shape without one. All three must name
/// the same address, and the client setup snippets must use it.
async fn described_url(router: &axum::Router, host: &str, name: &str) -> String {
    let native = json(router, &format!("/api/v1/repositories/{name}"), host).await;
    let native = native["url"].as_str().expect("native url").to_owned();
    let compat = json(
        router,
        &format!("/service/rest/v1/repositories/{name}"),
        host,
    )
    .await;
    let compat = compat["url"].as_str().expect("compat url").to_owned();
    let setup = json(
        router,
        &format!("/api/v1/client-setup?repository={name}"),
        host,
    )
    .await;
    let setup_url = format!(
        "{}/repository/{name}/",
        setup["base_url"].as_str().expect("setup base url")
    );
    assert!(native.ends_with('/'), "{native}");
    assert_eq!(native, setup_url, "native and client setup");
    assert_eq!(native.trim_end_matches('/'), compat, "native and compat");
    let snippets = setup["snippets"].as_array().expect("snippets");
    assert!(!snippets.is_empty(), "{name} has snippets");
    let authority = Url::parse(&native).expect("url").authority().to_owned();
    let origin = native.trim_end_matches(&format!("repository/{name}/")[..]);
    for snippet in snippets {
        // A group publishes to its first hosted member: a publish snippet names that one.
        let target = match (
            snippet["purpose"].as_str(),
            setup["publish_target"]["repository"].as_str(),
        ) {
            (Some("publish"), Some(target)) => target,
            _ => name,
        };
        let content = snippet["content"].as_str().expect("content");
        // A registry login names the host alone: the one the description gives.
        let login = snippet["purpose"] == "login" && content.contains(&format!(" {authority} "));
        assert!(
            login
                || content.contains(&format!("{origin}repository/{target}/"))
                || content.contains(&format!("{authority}/{target}")),
            "snippet {} of {name} uses the address of {target} under {origin}: {content}",
            snippet["id"]
        );
    }
    native
}

pub(super) fn npm_publish_body() -> Vec<u8> {
    format!(
        r#"{{"_id":"left-pad","name":"left-pad","dist-tags":{{"latest":"1.0.0"}},"versions":{{"1.0.0":{{"name":"left-pad","version":"1.0.0","_id":"left-pad@1.0.0","dist":{{"shasum":"{NPM_SHASUM}","integrity":"{NPM_INTEGRITY}","tarball":"http://elsewhere.invalid/left-pad/-/left-pad-1.0.0.tgz"}}}}}},"_attachments":{{"left-pad-1.0.0.tgz":{{"content_type":"application/octet-stream","data":"{NPM_TARBALL_BASE64}","length":17}}}}}}"#
    )
    .into_bytes()
}

/// Publishes to `files`, `packages` and `images`, then checks that each description URL opens
/// the published content, and that the URLs inside format documents start with it.
async fn assert_client_urls(base_url: Option<&str>, host: &str) {
    let router = node(base_url).await;
    let (status, _) = send(
        &router,
        "PUT",
        "/repository/files/a/b.txt",
        host,
        b"raw".to_vec(),
    )
    .await;
    assert!(status.is_success(), "raw publish: {status}");
    let (status, body) = send(
        &router,
        "PUT",
        "/repository/packages/left-pad",
        host,
        npm_publish_body(),
    )
    .await;
    assert!(
        status.is_success(),
        "npm publish: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let upload = format!("/v2/images/app/blobs/uploads/?digest={LAYER_DIGEST}");
    let (status, body) = send(&router, "POST", &upload, host, LAYER.to_vec()).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "blob push: {}",
        String::from_utf8_lossy(&body)
    );

    let files = described_url(&router, host, "files").await;
    let (status, body) = send(
        &router,
        "GET",
        &format!("{}a/b.txt", path_of(&files)),
        host,
        Vec::new(),
    )
    .await;
    assert_eq!(
        (status, body.as_slice()),
        (StatusCode::OK, &b"raw"[..]),
        "{files}"
    );

    let group = described_url(&router, host, "all-files").await;
    let (status, body) = send(
        &router,
        "GET",
        &format!("{}a/b.txt", path_of(&group)),
        host,
        Vec::new(),
    )
    .await;
    assert_eq!(
        (status, body.as_slice()),
        (StatusCode::OK, &b"raw"[..]),
        "{group}"
    );

    let packages = described_url(&router, host, "packages").await;
    let packument = json(&router, &format!("{}left-pad", path_of(&packages)), host).await;
    let tarball = packument["versions"]["1.0.0"]["dist"]["tarball"]
        .as_str()
        .expect("tarball");
    assert!(
        tarball.starts_with(&packages),
        "{tarball} starts with {packages}"
    );
    let (status, body) = send(&router, "GET", &path_of(tarball), host, Vec::new()).await;
    assert_eq!(
        (status, body.as_slice()),
        (StatusCode::OK, &b"npm-tarball-bytes"[..])
    );

    let images = described_url(&router, host, "images").await;
    let below = format!("{}v2/app/blobs/{LAYER_DIGEST}", path_of(&images));
    let (status, body) = send(&router, "GET", &below, host, Vec::new()).await;
    assert_eq!(
        (status, body.as_slice()),
        (StatusCode::OK, LAYER),
        "{below}"
    );
    let root = format!("/v2/images/app/blobs/{LAYER_DIGEST}");
    let (status, body) = send(&router, "GET", &root, host, Vec::new()).await;
    assert_eq!((status, body.as_slice()), (StatusCode::OK, LAYER), "{root}");
}

#[tokio::test]
async fn with_a_base_url_every_description_names_the_url_that_serves_the_content() {
    assert_client_urls(Some("https://repo.example.org/"), "internal:8081").await;
}

#[tokio::test]
async fn without_a_base_url_every_description_names_the_request_host() {
    assert_client_urls(None, "repo.example.org:8081").await;
}

/// The host a client sent is the one documents carry, normalised the same way everywhere:
/// lower case, no default port.
#[tokio::test]
async fn descriptions_and_documents_normalise_the_host_alike() {
    let router = node(None).await;
    let (status, _) = send(
        &router,
        "PUT",
        "/repository/packages/left-pad",
        "Repo.EXAMPLE.org:80",
        npm_publish_body(),
    )
    .await;
    assert!(status.is_success());
    let packages = described_url(&router, "Repo.EXAMPLE.org:80", "packages").await;
    assert_eq!(packages, "http://repo.example.org/repository/packages/");
    let packument = json(
        &router,
        "/repository/packages/left-pad",
        "Repo.EXAMPLE.org:80",
    )
    .await;
    let tarball = packument["versions"]["1.0.0"]["dist"]["tarball"]
        .as_str()
        .expect("tarball");
    assert!(
        tarball.starts_with(&packages),
        "{tarball} starts with {packages}"
    );
}

/// A `Host` that is not an authority is refused by every description, as by the artifact
/// routes, and never echoed into a URL or a snippet.
#[tokio::test]
async fn must_not_echo_an_invalid_host_into_a_description() {
    let router = node(None).await;
    let (status, _) = send(
        &router,
        "PUT",
        "/repository/files/a/b.txt",
        "repo.example.org",
        b"raw".to_vec(),
    )
    .await;
    assert!(status.is_success());
    for host in ["evil.example/x?", "user@evil.example"] {
        for uri in [
            "/repository/files/a/b.txt",
            "/api/v1/repositories/files",
            "/api/v1/repositories",
            "/service/rest/v1/repositories/files",
            "/service/rest/v1/repositories",
            "/api/v1/client-setup?repository=files",
        ] {
            let (status, body) = send(&router, "GET", uri, host, Vec::new()).await;
            assert_invalid_host(status, &body, &format!("{host} {uri}"));
        }
    }

    // The address is checked before anything is written.
    let stores = json(&router, "/api/v1/blob-stores", "repo.example.org").await;
    let store = stores["items"][0]["id"].as_str().expect("store id");
    let body = format!(
        r#"{{"name":"made-anyway","format":"raw","repo_type":"hosted","blob_store_id":"{store}"}}"#
    );
    let create = |host: &'static str| {
        send(
            &router,
            "POST",
            "/api/v1/repositories",
            host,
            body.clone().into_bytes(),
        )
    };
    let (status, refused) = create("user@evil.example").await;
    assert_invalid_host(status, &refused, "create");
    let (status, _) = send(
        &router,
        "GET",
        "/api/v1/repositories/made-anyway",
        "repo.example.org",
        Vec::new(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an invalid Host creates nothing"
    );
    let (status, created) = create("repo.example.org").await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the same body with a valid Host: {}",
        String::from_utf8_lossy(&created)
    );
}

#[track_caller]
fn assert_invalid_host(status: StatusCode, body: &[u8], what: &str) {
    let text = String::from_utf8_lossy(body);
    assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {text}");
    let error: Value = serde_json::from_slice(body).expect("json error");
    assert_eq!(error["error"]["code"], "invalid_host", "{what}: {text}");
    assert!(
        !text.contains("evil.example"),
        "{what} echoes the host: {text}"
    );
}
