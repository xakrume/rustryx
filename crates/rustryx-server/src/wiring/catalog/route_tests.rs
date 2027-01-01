//! What the routes of [`CatalogModule`] answer: the set of routes, who may call them and the
//! whole body of each. One file per area below, next to the area an issue changes.

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use http::{Method, Request, StatusCode};
use rustryx_api::{ApiSettings, AppState, Requires, RouteCatalog, RouterBuilder};
use rustryx_core::error::AuthError;
use rustryx_core::identity::{
    AuthContext, AuthMethod, Credentials, Principal, ROLE_NX_ADMIN, User, UserSource,
};
use rustryx_core::model::{NewComponent, RepoFormat, RepoType};
use rustryx_core::ports::{
    AuditSink, Authenticator, BlobStoreRepo, ComponentRepo, RepositoryRepo, SystemClock,
    SystemConfigRepo, UserRepo,
};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{principal_with_roles, repository, user};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tower::ServiceExt;

use crate::wiring::catalog::{CatalogDeps, CatalogModule};
use crate::wiring::catalog_search_tests::{deps, module};
use crate::wiring::store_health::doubles::{Behaviour, with_store};

mod anonymous_access;
mod content_selectors;
mod idp_mappings;
mod privileges;
mod roles;
mod routing_rules;
mod tokens;
mod users;

/// `Bearer admin` is an administrator, `Bearer reader` an account without a role, both with a
/// credential that is not interactive. `Bearer alice` has an interactive session, and so has
/// `Bearer ghost`, which has no stored account. `Bearer root` is the stored account `root` as an
/// administrator, once a test created it: the caller of a request about the own account.
struct Callers {
    alice: User,
    store: MemStore,
}

impl Callers {
    async fn root(&self) -> Option<Principal> {
        let stored = UserRepo::find_by_username(&self.store, "root").await;
        let root = stored.ok().flatten()?;
        let mut principal = principal_with_roles(&[ROLE_NX_ADMIN]);
        principal.username = root.username;
        principal.user_id = Some(root.id);
        Some(principal)
    }
}

#[async_trait]
impl Authenticator for Callers {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        _: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        let Credentials::Bearer(name) = credentials else {
            return Ok(None);
        };
        let session = |name: &str| Principal::new(name, UserSource::Local, AuthMethod::InternalJwt);
        Ok(match name.expose() {
            "admin" => Some(principal_with_roles(&[ROLE_NX_ADMIN])),
            "reader" => Some(principal_with_roles(&[])),
            "ghost" => Some(session("ghost")),
            "root" => self.root().await,
            "alice" => {
                let mut principal = session("alice");
                principal.user_id = Some(self.alice.id);
                Some(principal)
            }
            _ => None,
        })
    }
}

struct Node {
    router: axum::Router,
    catalog: RouteCatalog,
    store: MemStore,
    alice: User,
}

/// The built-in roles, the default blob store and the local account `alice`.
async fn node() -> Node {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let audit = Arc::new(store.audit_sink());
    node_over(store, audit).await
}

/// [`node`] over a store and an audit sink of the test.
async fn node_over(store: MemStore, audit: Arc<dyn AuditSink>) -> Node {
    node_of(store, audit, module).await
}

/// [`node_over`] with the module the test builds over the store.
async fn node_of(
    store: MemStore,
    audit: Arc<dyn AuditSink>,
    module_of: impl FnOnce(&MemStore, Arc<dyn AuditSink>) -> CatalogModule,
) -> Node {
    let alice = UserRepo::create(&store, &user("alice", UserSource::Local))
        .await
        .expect("account");
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    settings.anonymous_enabled = true;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Callers {
            alice: alice.clone(),
            store: store.clone(),
        }))
        .with_rbac(Arc::new(crate::wiring::catalog_search_tests::Gate));
    let module = module_of(&store, audit);
    let (router, catalog) = RouterBuilder::new(state)
        .module(Arc::new(module))
        .build_with_catalog();
    Node {
        router,
        catalog,
        store,
        alice,
    }
}

impl Node {
    async fn call(
        &self,
        method: Method,
        uri: &str,
        who: Option<&str>,
        body: Option<&Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(who) = who {
            request = request.header("authorization", format!("Bearer {who}"));
        }
        let body = body.map_or_else(Body::empty, |value| Body::from(value.to_string()));
        let response = self
            .router
            .clone()
            .oneshot(request.body(body).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, body)
    }

    /// The body of a GET that is answered with 200.
    async fn read(&self, uri: &str, who: &str) -> Value {
        let (status, body) = self.call(Method::GET, uri, Some(who), None).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        body
    }
}

fn stamp(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).expect("time")
}

/// The one item of a page with this name.
fn named<'a>(page: &'a Value, name: &str) -> &'a Value {
    let items = page["items"].as_array().expect("items");
    let mut found = items.iter().filter(|item| item["name"] == name);
    let item = found.next().expect("the item is listed");
    assert!(found.next().is_none(), "{name} is listed once");
    item
}

fn keys(value: &Value) -> Vec<&str> {
    let mut keys: Vec<_> = value
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

#[tokio::test]
async fn the_module_mounts_exactly_these_routes_in_this_order() {
    let mounted: Vec<_> = node()
        .await
        .catalog
        .api
        .into_iter()
        .map(|route| (route.path, route.requires))
        .collect();
    let expected = [
        ("/api/v1/content-selectors", Requires::Admin),
        ("/api/v1/content-selectors/language", Requires::Admin),
        ("/api/v1/content-selectors/validate", Requires::Admin),
        ("/api/v1/content-selectors/test", Requires::Admin),
        ("/api/v1/content-selectors/preview", Requires::Admin),
        ("/api/v1/content-selectors/{selector_id}", Requires::Admin),
        ("/api/v1/users", Requires::Admin),
        ("/api/v1/users/{user_id}", Requires::Admin),
        ("/api/v1/users/{user_id}/roles", Requires::Admin),
        (
            "/api/v1/users/{user_id}/actions/reset-password",
            Requires::Admin,
        ),
        ("/api/v1/users/{user_id}/actions/sign-out", Requires::Admin),
        ("/api/v1/roles", Requires::Admin),
        ("/api/v1/roles/{role_id}", Requires::Admin),
        (
            "/api/v1/roles/{role_id}/effective-privileges",
            Requires::Admin,
        ),
        ("/api/v1/privileges", Requires::Admin),
        ("/api/v1/privileges/{privilege_id}", Requires::Admin),
        ("/api/v1/system/info", Requires::Public),
        ("/api/v1/formats", Requires::Public),
        ("/api/v1/system/status", Requires::Admin),
        ("/api/v1/routing-rules", Requires::Admin),
        ("/api/v1/anonymous-access", Requires::Admin),
        ("/api/v1/auth/providers/details", Requires::Admin),
        ("/api/v1/idp-group-mappings", Requires::Admin),
        ("/api/v1/search/components", Requires::Public),
        ("/api/v1/me/tokens", Requires::Interactive),
        (
            "/api/v1/me/tokens/{token_id}/actions/revoke",
            Requires::Interactive,
        ),
        ("/api/v1/api-tokens", Requires::Admin),
        ("/api/v1/api-tokens/{token_id}", Requires::Admin),
        (
            "/api/v1/api-tokens/{token_id}/actions/revoke",
            Requires::Admin,
        ),
    ]
    .map(|(path, requires)| (path.to_owned(), requires));
    assert_eq!(mounted, expected);
}

/// `METHOD path` for every method a path of the module does not answer with 405.
async fn answered_methods(node: &Node) -> Vec<String> {
    let mut answered = Vec::new();
    for route in &node.catalog.api {
        for method in [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ] {
            let (status, _) = node
                .call(method.clone(), &route.path, Some("alice"), None)
                .await;
            if status != StatusCode::METHOD_NOT_ALLOWED {
                answered.push(format!("{method} {}", route.path));
            }
        }
    }
    answered
}

#[tokio::test]
async fn every_path_answers_exactly_these_methods() {
    assert_eq!(
        answered_methods(&node().await).await,
        [
            "GET /api/v1/content-selectors",
            "POST /api/v1/content-selectors",
            "GET /api/v1/content-selectors/language",
            "POST /api/v1/content-selectors/validate",
            "POST /api/v1/content-selectors/test",
            "POST /api/v1/content-selectors/preview",
            "GET /api/v1/content-selectors/{selector_id}",
            "PUT /api/v1/content-selectors/{selector_id}",
            "DELETE /api/v1/content-selectors/{selector_id}",
            "GET /api/v1/users",
            "POST /api/v1/users",
            "GET /api/v1/users/{user_id}",
            "PATCH /api/v1/users/{user_id}",
            "DELETE /api/v1/users/{user_id}",
            "PUT /api/v1/users/{user_id}/roles",
            "POST /api/v1/users/{user_id}/actions/reset-password",
            "POST /api/v1/users/{user_id}/actions/sign-out",
            "GET /api/v1/roles",
            "POST /api/v1/roles",
            "GET /api/v1/roles/{role_id}",
            "PUT /api/v1/roles/{role_id}",
            "DELETE /api/v1/roles/{role_id}",
            "GET /api/v1/roles/{role_id}/effective-privileges",
            "GET /api/v1/privileges",
            "POST /api/v1/privileges",
            "GET /api/v1/privileges/{privilege_id}",
            "PUT /api/v1/privileges/{privilege_id}",
            "DELETE /api/v1/privileges/{privilege_id}",
            "GET /api/v1/system/info",
            "GET /api/v1/formats",
            "GET /api/v1/system/status",
            "GET /api/v1/routing-rules",
            "GET /api/v1/anonymous-access",
            "GET /api/v1/auth/providers/details",
            "GET /api/v1/idp-group-mappings",
            "GET /api/v1/search/components",
            "GET /api/v1/me/tokens",
            "POST /api/v1/me/tokens",
            "POST /api/v1/me/tokens/{token_id}/actions/revoke",
            "GET /api/v1/api-tokens",
            "GET /api/v1/api-tokens/{token_id}",
            "POST /api/v1/api-tokens/{token_id}/actions/revoke",
        ]
    );
}

/// The status of a GET for an anonymous caller, an account without a role, an administrator
/// with a password and an account with an interactive session.
#[tokio::test]
async fn every_read_is_open_to_exactly_these_callers() {
    const PUBLIC: [u16; 4] = [200, 200, 200, 200];
    const ADMIN: [u16; 4] = [401, 403, 200, 403];
    let node = node().await;
    for (path, expected) in [
        ("/api/v1/system/info", PUBLIC),
        ("/api/v1/formats", PUBLIC),
        ("/api/v1/system/status", ADMIN),
        ("/api/v1/users", ADMIN),
        ("/api/v1/roles", ADMIN),
        ("/api/v1/privileges", ADMIN),
        ("/api/v1/content-selectors", ADMIN),
        ("/api/v1/content-selectors/language", ADMIN),
        ("/api/v1/routing-rules", ADMIN),
        ("/api/v1/anonymous-access", ADMIN),
        ("/api/v1/auth/providers/details", ADMIN),
        ("/api/v1/idp-group-mappings", ADMIN),
        ("/api/v1/search/components", PUBLIC),
        ("/api/v1/me/tokens", [401, 403, 403, 200]),
        ("/api/v1/api-tokens", ADMIN),
    ] {
        let mut answered = Vec::new();
        for who in [None, Some("reader"), Some("admin"), Some("alice")] {
            let (status, _) = node.call(Method::GET, path, who, None).await;
            answered.push(status.as_u16());
        }
        assert_eq!(answered, expected, "{path}");
    }
}

#[tokio::test]
async fn the_system_info_names_the_build_and_the_banner() {
    let node = node().await;
    let mut expected = json!({
        "name": "rustryx",
        "version": env!("CARGO_PKG_VERSION"),
        "license": "MIT",
        "build": crate::wiring::build_info::build(),
        "supply_chain": { "sbom_url": null, "signature_hint": null },
        "third_party_licenses_url": null,
        "banner": null,
        "banner_dismissible": false,
    });
    assert_eq!(node.read("/api/v1/system/info", "reader").await, expected);

    let banner = json!({ "text": " window ", "dismissible": true });
    SystemConfigRepo::put(&node.store, "system.banner", &banner, &[], None, None)
        .await
        .expect("banner");
    expected["banner"] = json!("window");
    expected["banner_dismissible"] = json!(true);
    assert_eq!(node.read("/api/v1/system/info", "reader").await, expected);
}

#[tokio::test]
async fn the_formats_are_listed_with_their_labels() {
    let node = node().await;
    let expected: Vec<_> = [
        ("maven2", "Maven 2", true),
        ("npm", "npm", false),
        ("pypi", "PyPI", false),
        ("docker", "Docker", false),
        ("oci", "OCI", false),
        ("helm", "Helm", false),
        ("raw", "Raw", false),
        ("pub", "Dart pub", false),
        ("rpm", "RPM (yum, dnf)", false),
        ("apt", "APT", false),
        ("apk", "APK (Alpine)", false),
    ]
    .into_iter()
    .map(|(format, label, uploadable)| {
        json!({
            "format": format,
            "label": label,
            "supports": { "hosted": true, "proxy": true, "group": true },
            "default_write_policy": "allow_once",
            "uploadable_in_ui": uploadable,
            "cleanup_criteria": [],
            "config_schema": {},
            "client_ids": [],
        })
    })
    .collect();
    assert_eq!(
        node.read("/api/v1/formats", "reader").await,
        json!({ "items": expected })
    );
}

/// The checks themselves are tested next to `node_status::document`. No database answers here.
#[tokio::test]
async fn the_system_status_is_the_document_of_this_node() {
    let status = node().await.read("/api/v1/system/status", "admin").await;
    assert_eq!(
        keys(&status),
        ["checks", "generated_at", "node", "readiness", "status"]
    );
    assert_eq!(status["node"], "test");
    assert_eq!(status["readiness"]["status"], "not_ready");
    assert_eq!(status["readiness"]["advisories"][0]["status"], "ok");
    assert_eq!(status["checks"].as_array().map(Vec::len), Some(8));
}

#[tokio::test]
async fn the_system_status_names_a_blob_store_that_does_not_answer() {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let audit = Arc::new(store.audit_sink());
    let id = BlobStoreRepo::list(&store).await.expect("stores")[0].id;
    let node = node_of(store, audit, |store, audit| {
        CatalogModule::new(CatalogDeps {
            store_health: with_store(id, Behaviour::Fails, Arc::new(SystemClock)),
            ..deps(store, audit)
        })
    })
    .await;

    let status = node.read("/api/v1/system/status", "admin").await;
    let checks = status["checks"].as_array().expect("checks");
    let health = checks
        .iter()
        .find(|check| check["id"] == "blob_store_health")
        .expect("health");
    assert_eq!(health["status"], "error");
    assert_eq!(status["status"], "error");
    assert_eq!(status["readiness"]["advisories"][0]["status"], "degraded");
    assert_eq!(status["readiness"]["checks"][0]["status"], "fail");
    assert!(
        !status.to_string().contains("backend-detail"),
        "the cause of a failure is for the log"
    );
}

#[tokio::test]
async fn the_provider_details_are_the_fixed_document() {
    assert_eq!(
        node()
            .await
            .read("/api/v1/auth/providers/details", "admin")
            .await,
        json!({
            "source": "file",
            "editable": false,
            "local": {
                "min_password_length": 12,
                "max_password_length": 1024,
                "lockout_threshold": 5,
                "max_lockout_secs": 1800,
            },
            "ldap": {
                "enabled": false,
                "url": null,
                "starttls": false,
                "admin_groups": [],
                "bind_password_set": false,
            },
            "oidc": {
                "enabled": false,
                "client_secret_set": false,
                "scopes": [],
                "groups_claim": "groups",
                "admin_groups": [],
                "discovery": {
                    "loaded": false,
                    "reachable": false,
                    "last_success_at": null,
                    "jwks_keys": 0,
                },
            },
        })
    );
}

#[tokio::test]
async fn a_component_hit_has_exactly_these_fields() {
    let node = node().await;
    let hosted = repository("raw-hosted", RepoFormat::Raw, RepoType::Hosted);
    RepositoryRepo::create(&node.store, &hosted)
        .await
        .expect("repository");
    let mut new = NewComponent::new(hosted.id, RepoFormat::Raw, "junit");
    new.group_id = Some("org.junit".to_owned());
    new.version = Some("5.0".to_owned());
    let component = ComponentRepo::find_or_create(&node.store, &new)
        .await
        .expect("component");

    let hit = json!({
        "id": component.id.to_string(),
        "repository_id": hosted.id.to_string(),
        "format": "raw",
        "group_id": "org.junit",
        "name": "junit",
        "version": "5.0",
        "created_at": stamp(component.created_at),
        "updated_at": stamp(component.updated_at),
        "repository": "raw-hosted",
        "asset_count": 0,
        "size_bytes": 0,
        "attributes_summary": {},
    });
    // `repository` is the fallback of `q`: both are the text that is searched for.
    for query in ["?q=junit", "?repository=junit"] {
        let page = node
            .read(&format!("/api/v1/search/components{query}"), "admin")
            .await;
        assert_eq!(page, json!({ "items": [hit], "next": null }), "{query}");
    }
}
