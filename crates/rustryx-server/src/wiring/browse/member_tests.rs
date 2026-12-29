//! A group and its members: the tree and the client setup name a member only to a caller who
//! may browse that member.

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use http::StatusCode;
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_core::error::AuthError;
use rustryx_core::identity::{Action, AuthContext, Credentials, Principal, ROLE_NX_ADMIN};
use rustryx_core::model::{NewAsset, RepoFormat, RepoType};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{
    AssetRepo, Authenticator, Decision, RbacChecker, RepositoryRepo, ResourceRef,
};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{blob_record, principal_with_roles, repository};
use serde_json::Value;
use tower::ServiceExt;

use super::BrowseModule;
use super::test_engine::engine;

const TREE: &str = "/api/v1/repositories/all-raw/tree";
const SETUP: &str = "/api/v1/client-setup?repository=all-raw";

const HIDDEN: [&str; 3] = ["shared/lib.bin", "secret/plan.bin", "hidden.bin"];
const OPEN: [&str; 2] = ["shared/lib.bin", "readme.bin"];

/// An anonymous caller and a signed-in one without any role.
const NO_ADMINISTRATOR: [Option<&str>; 2] = [None, Some("reader")];

/// A caller who is no administrator browses the named repositories only. Writing is allowed
/// everywhere, so a publish snippet is missing only when there is no target to publish to.
struct Browsing(&'static [&'static str]);

#[async_trait]
impl RbacChecker for Browsing {
    async fn check(
        &self,
        principal: &Principal,
        action: Action,
        resource: &ResourceRef,
    ) -> Result<Decision, AuthError> {
        let allowed = principal.has_role(ROLE_NX_ADMIN)
            || action == Action::Write
            || self.0.contains(&resource.repository.as_str());
        Ok(if allowed {
            Decision::Allow
        } else {
            Decision::Deny
        })
    }

    async fn is_admin(&self, principal: &Principal) -> Result<bool, AuthError> {
        Ok(principal.has_role(ROLE_NX_ADMIN))
    }

    async fn can_see_repository(
        &self,
        principal: &Principal,
        repository: &str,
        _: RepoFormat,
    ) -> Result<bool, AuthError> {
        Ok(principal.has_role(ROLE_NX_ADMIN) || self.0.contains(&repository))
    }
}

/// `Bearer admin` is an administrator, any other token a caller without a role.
struct Tokens;

#[async_trait]
impl Authenticator for Tokens {
    async fn authenticate(
        &self,
        credentials: &Credentials,
        _: &AuthContext,
    ) -> Result<Option<Principal>, AuthError> {
        let Credentials::Bearer(token) = credentials else {
            return Ok(None);
        };
        let roles: &[&str] = if token.expose() == "admin" {
            &[ROLE_NX_ADMIN]
        } else {
            &[]
        };
        Ok(Some(principal_with_roles(roles)))
    }
}

/// The group `all-raw` over the hosted `hidden-raw` with the files [`HIDDEN`] and `open-raw`
/// with the files [`OPEN`], in this order. All three are open to anonymous callers, so only
/// [`Browsing`] decides.
async fn store() -> MemStore {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    for (name, paths) in [("hidden-raw", &HIDDEN[..]), ("open-raw", &OPEN[..])] {
        let mut member = repository(name, RepoFormat::Raw, RepoType::Hosted);
        member.allow_anonymous = true;
        RepositoryRepo::create(&store, &member).await.expect(name);
        for path in paths {
            let key = format!("{name}-{path}");
            let asset = NewAsset::new(
                member.id,
                *path,
                "application/octet-stream",
                blob_record(&key, key.as_bytes()),
            );
            AssetRepo::publish(&store, &asset).await.expect("publish");
        }
    }
    let mut group = repository("all-raw", RepoFormat::Raw, RepoType::Group);
    group.allow_anonymous = true;
    group.group.as_mut().expect("group settings").members = ["hidden-raw", "open-raw"]
        .map(|name| RepoName::parse(name).expect("name"))
        .to_vec();
    RepositoryRepo::create(&store, &group).await.expect("group");
    store
}

/// The browse routes for callers who browse the `named` repositories.
async fn browsing(named: &'static [&'static str]) -> axum::Router {
    let store = store().await;
    let rbac: Arc<dyn RbacChecker> = Arc::new(Browsing(named));
    let engine = engine(&store, &rbac);
    let module = BrowseModule::new(
        Arc::new(store.clone()),
        Arc::new(store.clone()),
        Arc::new(store),
        Arc::clone(&rbac),
        engine,
        crate::wiring::client_setup::SetupHttp {
            base_url: None,
            fallback_scheme: "http",
            anonymous_enabled: false,
        },
    );
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Tokens))
        .with_rbac(rbac);
    RouterBuilder::new(state).module(Arc::new(module)).build()
}

/// The 200 answer to `who`, a token or `None` for an anonymous caller.
async fn read(router: &axum::Router, uri: &str, who: Option<&str>) -> Value {
    let mut request = http::Request::builder().uri(uri);
    if let Some(who) = who {
        request = request.header("authorization", format!("Bearer {who}"));
    }
    let request = request.body(Body::empty()).expect("request");
    let response = router.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    assert_eq!(status, StatusCode::OK, "{uri} for {who:?}: {body}");
    body
}

/// Path and `source_repository` of every entry of a folder.
async fn entries(
    router: &axum::Router,
    folder: &str,
    who: Option<&str>,
) -> Vec<(String, Option<String>)> {
    let page = read(router, &format!("{TREE}?path={folder}"), who).await;
    page["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|node| {
            let path = node["path"].as_str().expect("path").to_owned();
            (path, node["source_repository"].as_str().map(str::to_owned))
        })
        .collect()
}

fn entry(path: &str, source: Option<&str>) -> (String, Option<String>) {
    (path.to_owned(), source.map(str::to_owned))
}

#[tokio::test]
async fn must_not_show_in_a_group_tree_a_member_the_caller_may_not_browse() {
    let router = browsing(&["all-raw", "open-raw"]).await;
    for who in NO_ADMINISTRATOR {
        assert_eq!(
            entries(&router, "/", who).await,
            [
                entry("/shared/", None),
                entry("/readme.bin", Some("open-raw")),
            ],
            "{who:?}"
        );
        let hidden = entries(&router, "/secret/", who).await;
        assert!(hidden.is_empty(), "{who:?}: {hidden:?}");
        for folder in ["/", "/shared/", "/secret/"] {
            let page = read(&router, &format!("{TREE}?path={folder}"), who).await;
            assert!(
                !page.to_string().contains("hidden"),
                "{who:?} {folder}: {page}"
            );
        }
    }
}

#[tokio::test]
async fn must_not_show_anything_of_a_group_whose_members_are_all_hidden() {
    let router = browsing(&["all-raw"]).await;
    for who in NO_ADMINISTRATOR {
        let shown = entries(&router, "/", who).await;
        assert!(shown.is_empty(), "{who:?}: {shown:?}");
    }
}

#[tokio::test]
async fn an_administrator_sees_every_member_in_the_group_tree() {
    let router = browsing(&[]).await;
    assert_eq!(
        entries(&router, "/", Some("admin")).await,
        [
            entry("/secret/", None),
            entry("/shared/", None),
            entry("/hidden.bin", Some("hidden-raw")),
            entry("/readme.bin", Some("open-raw")),
        ]
    );
}

#[tokio::test]
async fn a_path_in_two_members_is_served_by_the_first_the_caller_may_browse() {
    let one = browsing(&["all-raw", "open-raw"]).await;
    let both = browsing(&["all-raw", "open-raw", "hidden-raw"]).await;
    let served_by = |source| [entry("/shared/lib.bin", Some(source))];
    for who in NO_ADMINISTRATOR {
        let shown = entries(&one, "/shared/", who).await;
        assert_eq!(shown, served_by("open-raw"), "{who:?}");
        let shown = entries(&both, "/shared/", who).await;
        assert_eq!(shown, served_by("hidden-raw"), "{who:?}");
    }
    let shown = entries(&one, "/shared/", Some("admin")).await;
    assert_eq!(shown, served_by("hidden-raw"));
}

/// The content of the publish snippets.
fn publish_snippets(setup: &Value) -> Vec<&str> {
    setup["snippets"]
        .as_array()
        .expect("snippets")
        .iter()
        .filter(|snippet| snippet["purpose"] == "publish")
        .map(|snippet| snippet["content"].as_str().expect("content"))
        .collect()
}

fn assert_publishes_to(setup: &Value, name: &str) {
    assert_eq!(setup["publish_target"]["repository"], name, "{setup}");
    let snippets = publish_snippets(setup);
    assert_eq!(snippets.len(), 1, "{setup}");
    assert!(
        snippets[0].contains(&format!("/repository/{name}/")),
        "{setup}"
    );
}

#[tokio::test]
async fn must_not_name_a_publish_target_the_caller_may_not_browse() {
    let router = browsing(&["all-raw"]).await;
    for who in NO_ADMINISTRATOR {
        let setup = read(&router, SETUP, who).await;
        assert_eq!(setup["publish_target"], Value::Null, "{who:?}");
        assert_eq!(publish_snippets(&setup), Vec::<&str>::new(), "{who:?}");
        let text = setup.to_string();
        for member in ["hidden-raw", "open-raw"] {
            assert!(!text.contains(member), "{who:?}: {text}");
        }
    }
}

#[tokio::test]
async fn the_publish_target_is_the_first_hosted_member_the_caller_may_browse() {
    let router = browsing(&["all-raw", "open-raw"]).await;
    for who in NO_ADMINISTRATOR {
        let setup = read(&router, SETUP, who).await;
        assert_publishes_to(&setup, "open-raw");
        assert!(!setup.to_string().contains("hidden-raw"), "{who:?}");
    }
    let setup = read(&router, SETUP, Some("admin")).await;
    assert_publishes_to(&setup, "hidden-raw");
}
