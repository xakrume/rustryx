//! The node of the search tests: the native and the compatible routes over one in-memory store
//! and the node's own authorizer.
//!
//! Two hosted raw repositories exist: `first`, and `second`, which is open to anonymous callers
//! as far as its own flag goes. Nobody but `admin` holds anything, except for what a test grants.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use http::StatusCode;
use rustryx_api::{ApiSettings, AppState, RouterBuilder};
use rustryx_core::error::AuthError;
use rustryx_core::identity::{
    Action, AuthContext, AuthMethod, ContentSelector, Credentials, Principal, Privilege,
    PrivilegeGrant, ROLE_NX_ADMIN, Role, RoleRef, UserSource,
};
use rustryx_core::ids::{ComponentId, ContentSelectorId, PrivilegeId, RoleId};
use rustryx_core::model::{NewAsset, NewComponent, RepoFormat, RepoType, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{
    AssetRepo, Authenticator, ComponentRepo, Decision, PrivilegeRepo, RbacChecker, RepositoryRepo,
    ResourceRef, RoleRepo, SelectorRepo, SystemClock, UserRepo,
};
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{blob_record, principal_with_roles, repository, user};
use serde_json::Value;
use time::OffsetDateTime;
use tower::ServiceExt;

use crate::wiring::authorizer::{AuthorizerStores, authorizer};
use crate::wiring::catalog::{CatalogDeps, CatalogModule};
use crate::wiring::catalog_search_tests::deps;
use crate::wiring::compat::{CompatDeps, CompatModule};
use crate::wiring::component_listing::ComponentBudget;

/// Everything except what lies below `/secret/`.
pub(super) const NOT_SECRET: &str = r#"!(path =~ "^/secret/.*")"#;
/// Only what lies below `/public/`.
pub(super) const PUBLIC: &str = r#"path =~ "^/public/.*""#;
/// Files of another format: both repositories are raw, so no file can match.
pub(super) const OTHER_FORMAT: &str = r#"format == "maven2""#;

/// What an account holds: to browse and read, unless the grant says otherwise.
#[derive(Clone, Copy)]
pub(super) enum Grant {
    /// The repository as a whole.
    Whole(&'static str),
    /// The files of the repository a selector matches.
    Part(&'static str, &'static str),
    /// The repository as a whole, to read and not to browse.
    ReadOnly(&'static str),
}

/// An account and its grants.
pub(super) type Account = (&'static str, &'static [Grant]);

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

/// Lets everybody browse everything and knows no administrator. It ignores the flag of the
/// repository, so a test sees whether the search applies it.
struct Everybody;

#[async_trait]
impl RbacChecker for Everybody {
    async fn check(
        &self,
        _: &Principal,
        _: Action,
        _: &ResourceRef,
    ) -> Result<Decision, AuthError> {
        Ok(Decision::Allow)
    }

    async fn can_see_repository(
        &self,
        _: &Principal,
        _: &str,
        _: RepoFormat,
    ) -> Result<bool, AuthError> {
        Ok(true)
    }

    async fn holds_some_of_repository(
        &self,
        _: &Principal,
        _: &Repository,
        _: Action,
    ) -> Result<bool, AuthError> {
        Ok(true)
    }
}

pub(super) struct Node {
    router: axum::Router,
    store: MemStore,
}

impl Node {
    /// Status and body of the answer to `who`: an account of the node, `admin`, or `None` for
    /// an anonymous caller.
    pub(super) async fn get(&self, uri: &str, who: Option<&str>) -> (StatusCode, Value) {
        let mut request = http::Request::builder().uri(uri);
        if let Some(who) = who {
            request = request.header("authorization", format!("Bearer {who}"));
        }
        let request = request.body(Body::empty()).expect("request");
        let response = self.router.clone().oneshot(request).await.expect("answer");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
            .await
            .expect("body");
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, body)
    }

    /// The body of a 200 answer.
    pub(super) async fn read(&self, uri: &str, who: &str) -> Value {
        let (status, body) = self.get(uri, Some(who)).await;
        assert_eq!(status, StatusCode::OK, "{uri} for {who}: {body}");
        body
    }

    async fn repository(&self, name: &str) -> Repository {
        RepositoryRepo::get_by_name(&self.store, &RepoName::parse(name).expect("name"))
            .await
            .expect("read")
            .expect("repository")
    }

    /// Publishes a file whose content is its path.
    async fn publish(&self, repository: &Repository, path: &str, component: ComponentId) {
        let key = format!("{}-{path}", repository.name);
        let mut asset = NewAsset::new(
            repository.id,
            path,
            "application/octet-stream",
            blob_record(&key, path.as_bytes()),
        );
        asset.component_id = Some(component);
        AssetRepo::publish(&self.store, &asset)
            .await
            .expect("publish");
    }

    /// A component with these files.
    pub(super) async fn component(
        &self,
        repository: &str,
        name: &str,
        files: &[&str],
    ) -> ComponentId {
        let repository = self.repository(repository).await;
        let new = NewComponent::new(repository.id, RepoFormat::Raw, name);
        let id = ComponentRepo::find_or_create(&self.store, &new)
            .await
            .expect("component")
            .id;
        for path in files {
            self.publish(&repository, path, id).await;
        }
        id
    }

    /// `count` components of `first` in the order of a listing, with one file each: below
    /// `lib/` where `visible` says so for the index, below `secret/` elsewhere. Returns the ids
    /// of the visible ones in that order.
    pub(super) async fn listed(
        &self,
        count: usize,
        visible: impl Fn(usize) -> bool,
    ) -> Vec<String> {
        let mut ids = Vec::new();
        for index in 0..count {
            ids.push(self.component("first", &format!("c{index:03}"), &[]).await);
        }
        // The listing is ordered by id.
        ids.sort_by_key(ToString::to_string);
        let first = self.repository("first").await;
        let mut shown = Vec::new();
        for (index, id) in ids.into_iter().enumerate() {
            let folder = if visible(index) { "lib" } else { "secret" };
            self.publish(&first, &format!("{folder}/{index:03}.bin"), id)
                .await;
            if visible(index) {
                shown.push(id.to_string());
            }
        }
        shown
    }
}

async fn grant(store: &MemStore, grant: Grant) -> PrivilegeId {
    let id = PrivilegeId::generate();
    let actions = match grant {
        Grant::ReadOnly(_) => vec![Action::Read],
        Grant::Whole(_) | Grant::Part(..) => vec![Action::Browse, Action::Read],
    };
    let grant = match grant {
        Grant::Whole(repository) | Grant::ReadOnly(repository) => PrivilegeGrant::RepositoryView {
            format: None,
            repository: repository.to_owned(),
        },
        Grant::Part(repository, expression) => {
            let selector = ContentSelector {
                id: ContentSelectorId::generate(),
                name: format!("selector-{id}"),
                description: String::new(),
                expression: expression.to_owned(),
                updated_at: OffsetDateTime::now_utc(),
            };
            SelectorRepo::create(store, &selector)
                .await
                .expect("selector");
            PrivilegeGrant::RepositoryContentSelector {
                repository: repository.to_owned(),
                selector_id: selector.id,
            }
        }
    };
    let privilege = Privilege {
        id,
        name: format!("privilege-{id}"),
        description: String::new(),
        builtin: false,
        grant,
        actions,
    };
    PrivilegeRepo::create(store, &privilege)
        .await
        .expect("privilege");
    id
}

/// A stored account with one role that holds `grants`.
async fn account(store: &MemStore, name: &str, grants: &[Grant]) -> Principal {
    let mut privilege_ids = Vec::new();
    for one in grants {
        privilege_ids.push(grant(store, *one).await);
    }
    let role = Role {
        id: RoleId::generate(),
        name: format!("role-{name}"),
        description: String::new(),
        builtin: false,
        privilege_ids,
        nested_role_ids: Vec::new(),
    };
    RoleRepo::create(store, &role).await.expect("role");
    let stored = UserRepo::create(store, &user(name, UserSource::Local))
        .await
        .expect("account");
    let mut principal = Principal::new(name, UserSource::Local, AuthMethod::BasicLocal);
    principal.user_id = Some(stored.id);
    principal.roles = vec![RoleRef {
        id: role.id,
        name: role.name,
    }];
    principal
}

/// The node with these accounts, next to `admin`.
pub(super) async fn node(accounts: &[Account]) -> Node {
    node_with(accounts, ComponentBudget::default()).await
}

/// [`node`] with another search budget.
pub(super) async fn node_with(accounts: &[Account], budget: ComponentBudget) -> Node {
    let store = store().await;
    let files = store.clone();
    granted(store, files, accounts, budget).await
}

/// [`node`] where every read of a file by a search fails.
pub(super) async fn node_without_files(accounts: &[Account]) -> Node {
    let files = MemStore::new();
    files.set_unavailable(true);
    let store = store().await;
    granted(store, files, accounts, ComponentBudget::default()).await
}

/// A node whose authorizer lets everybody browse everything.
pub(super) async fn node_open_to_everybody() -> Node {
    let store = store().await;
    let router = router(
        &store,
        store.clone(),
        Arc::new(Everybody),
        HashMap::new(),
        ComponentBudget::default(),
    );
    Node { router, store }
}

async fn store() -> MemStore {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    for (name, anonymous) in [("first", false), ("second", true)] {
        let mut hosted = repository(name, RepoFormat::Raw, RepoType::Hosted);
        hosted.allow_anonymous = anonymous;
        RepositoryRepo::create(&store, &hosted).await.expect(name);
    }
    store
}

async fn granted(
    store: MemStore,
    files: MemStore,
    accounts: &[Account],
    budget: ComponentBudget,
) -> Node {
    let mut tokens = HashMap::from([("admin", principal_with_roles(&[ROLE_NX_ADMIN]))]);
    for (name, grants) in accounts {
        tokens.insert(*name, account(&store, name, grants).await);
    }
    let shared = || Arc::new(store.clone());
    let rbac = authorizer(
        AuthorizerStores {
            roles: shared(),
            selectors: shared(),
            projects: shared(),
        },
        false,
    );
    let router = router(&store, files, Arc::new(rbac), tokens, budget);
    Node { router, store }
}

/// The two modules over `store`, except that they read files from `files`.
fn router(
    store: &MemStore,
    files: MemStore,
    rbac: Arc<dyn RbacChecker>,
    tokens: HashMap<&'static str, Principal>,
    budget: ComponentBudget,
) -> axum::Router {
    let shared = || Arc::new(store.clone());
    let native = CatalogModule::new(CatalogDeps {
        assets: Arc::new(files.clone()),
        rbac: Arc::clone(&rbac),
        ..deps(store, Arc::new(store.audit_sink()))
    })
    .with_search_budget(budget);
    let compat = CompatModule::new(CompatDeps {
        repositories: shared(),
        blob_stores: shared(),
        components: shared(),
        assets: Arc::new(files),
        rbac: Arc::clone(&rbac),
        audit: Arc::new(store.audit_sink()),
        clock: Arc::new(SystemClock),
        base_url: None,
        require_https: false,
        upstream: UpstreamUrlPolicy::any_public(),
    })
    .with_search_budget(budget);
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    settings.anonymous_enabled = true;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Tokens(tokens)))
        .with_rbac(rbac);
    RouterBuilder::new(state)
        .module(Arc::new(native))
        .module(Arc::new(compat))
        .build()
}
