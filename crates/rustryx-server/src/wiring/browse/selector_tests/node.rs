//! The node of the content selector tests: the browse routes over one in-memory store and the
//! node's own authorizer, which counts how often it is asked about a file.
//!
//! Three raw repositories exist: the hosted `first` and `second`, and the group `both` of the
//! two in this order. Nobody but `admin` holds anything, except for what a test grants.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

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
use rustryx_core::model::{Asset, NewAsset, NewComponent, RepoFormat, RepoType, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{
    AssetRepo, Authenticator, ComponentRepo, Decision, PrivilegeRepo, RbacChecker, RepositoryRepo,
    ResourceRef, RoleRepo, SelectorRepo, UserRepo,
};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{blob_record, principal_with_roles, repository, user};
use serde_json::Value;
use time::OffsetDateTime;
use tower::ServiceExt;

use super::super::test_engine::engine;
use super::super::{BrowseModule, Limits};
use crate::wiring::authorizer::{AuthorizerStores, authorizer};
use crate::wiring::client_setup::SetupHttp;

/// Everything except what lies below `/secret/`.
pub(super) const NOT_SECRET: &str = r#"!(path =~ "^/secret/.*")"#;
/// Only what lies below `/public/`.
pub(super) const PUBLIC: &str = r#"path =~ "^/public/.*""#;

/// What an account holds: to browse and read, unless the grant says otherwise.
#[derive(Clone, Copy)]
pub(super) enum Grant {
    /// The repository as a whole.
    Whole(&'static str),
    /// The files of the repository a selector matches.
    Part(&'static str, &'static str),
    /// The repository as a whole, to write to and not to browse or read.
    WriteOnly(&'static str),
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

/// The authorizer of the node, with the number of questions about a file.
struct Counting {
    inner: Arc<dyn RbacChecker>,
    files: Arc<AtomicUsize>,
}

#[async_trait]
impl RbacChecker for Counting {
    async fn check(
        &self,
        principal: &Principal,
        action: Action,
        resource: &ResourceRef,
    ) -> Result<Decision, AuthError> {
        if !resource.path.is_empty() {
            self.files.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.check(principal, action, resource).await
    }

    async fn can_see_repository(
        &self,
        principal: &Principal,
        repository: &str,
        format: RepoFormat,
    ) -> Result<bool, AuthError> {
        self.inner
            .can_see_repository(principal, repository, format)
            .await
    }

    async fn is_admin(&self, principal: &Principal) -> Result<bool, AuthError> {
        self.inner.is_admin(principal).await
    }

    async fn holds_some_of_repository(
        &self,
        principal: &Principal,
        repository: &Repository,
        action: Action,
    ) -> Result<bool, AuthError> {
        self.inner
            .holds_some_of_repository(principal, repository, action)
            .await
    }

    async fn holds_every_path_of_repository(
        &self,
        principal: &Principal,
        repository: &Repository,
        action: Action,
    ) -> Result<bool, AuthError> {
        self.inner
            .holds_every_path_of_repository(principal, repository, action)
            .await
    }

    async fn holds_whole_repository(
        &self,
        principal: &Principal,
        repository: &Repository,
        action: Action,
    ) -> Result<bool, AuthError> {
        self.inner
            .holds_whole_repository(principal, repository, action)
            .await
    }
}

pub(super) struct Node {
    router: axum::Router,
    store: MemStore,
    files_asked: Arc<AtomicUsize>,
}

impl Node {
    /// Status and body of the answer to `who`, an account of the node or `admin`.
    pub(super) async fn get(&self, uri: &str, who: &str) -> (StatusCode, Value) {
        let request = http::Request::builder()
            .uri(uri)
            .header("authorization", format!("Bearer {who}"))
            .body(Body::empty())
            .expect("request");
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
        let (status, body) = self.get(uri, who).await;
        assert_eq!(status, StatusCode::OK, "{uri} for {who}: {body}");
        body
    }

    /// The path of every entry of a folder.
    pub(super) async fn tree(&self, repository: &str, query: &str, who: &str) -> Vec<String> {
        let uri = format!("/api/v1/repositories/{repository}/tree?{query}");
        texts(&self.read(&uri, who).await["items"], "path")
    }

    /// How often the authorizer was asked about a file so far.
    pub(super) fn files_asked(&self) -> usize {
        self.files_asked.load(Ordering::Relaxed)
    }

    async fn repository(&self, name: &str) -> Repository {
        RepositoryRepo::get_by_name(&self.store, &RepoName::parse(name).expect("name"))
            .await
            .expect("read")
            .expect("repository")
    }

    /// Publishes a file whose content is its path.
    pub(super) async fn publish(
        &self,
        repository: &str,
        path: &str,
        component: Option<ComponentId>,
    ) -> Asset {
        let repository = self.repository(repository).await;
        let key = format!("{}-{path}", repository.name);
        let mut asset = NewAsset::new(
            repository.id,
            path,
            "application/octet-stream",
            blob_record(&key, path.as_bytes()),
        );
        asset.component_id = component;
        AssetRepo::publish(&self.store, &asset)
            .await
            .expect("publish")
            .asset
    }

    /// A component of `first` with these files.
    pub(super) async fn component(&self, name: &str, files: &[&str]) -> ComponentId {
        let repository = self.repository("first").await;
        let new = NewComponent::new(repository.id, RepoFormat::Raw, name);
        let id = ComponentRepo::find_or_create(&self.store, &new)
            .await
            .expect("component")
            .id;
        for path in files {
            self.publish("first", path, Some(id)).await;
        }
        id
    }
}

/// The text of `field` in every item.
pub(super) fn texts(items: &Value, field: &str) -> Vec<String> {
    items
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item[field].as_str().expect("text").to_owned())
        .collect()
}

async fn grant(store: &MemStore, grant: Grant) -> PrivilegeId {
    let id = PrivilegeId::generate();
    let actions = match grant {
        Grant::WriteOnly(_) => vec![Action::Write],
        Grant::Whole(_) | Grant::Part(..) => vec![Action::Browse, Action::Read],
    };
    let grant = match grant {
        Grant::Whole(repository) | Grant::WriteOnly(repository) => PrivilegeGrant::RepositoryView {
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

async fn repositories(store: &MemStore) {
    for name in ["first", "second"] {
        let hosted = repository(name, RepoFormat::Raw, RepoType::Hosted);
        RepositoryRepo::create(store, &hosted).await.expect(name);
    }
    let mut group = repository("both", RepoFormat::Raw, RepoType::Group);
    group.group.as_mut().expect("group settings").members = ["first", "second"]
        .map(|name| RepoName::parse(name).expect("name"))
        .to_vec();
    RepositoryRepo::create(store, &group).await.expect("group");
}

/// The node with these accounts, next to `admin`.
pub(super) async fn node(accounts: &[Account]) -> Node {
    node_with(accounts, Limits::default()).await
}

pub(super) async fn node_with(accounts: &[Account], limits: Limits) -> Node {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    repositories(&store).await;
    let mut tokens = HashMap::from([("admin", principal_with_roles(&[ROLE_NX_ADMIN]))]);
    for (name, grants) in accounts {
        tokens.insert(*name, account(&store, name, grants).await);
    }
    let files_asked = Arc::new(AtomicUsize::new(0));
    let shared = || Arc::new(store.clone());
    let rbac: Arc<dyn RbacChecker> = Arc::new(Counting {
        inner: Arc::new(authorizer(
            AuthorizerStores {
                roles: shared(),
                selectors: shared(),
                projects: shared(),
            },
            false,
        )),
        files: Arc::clone(&files_asked),
    });
    let http = SetupHttp {
        base_url: None,
        fallback_scheme: "http",
        anonymous_enabled: false,
    };
    let engine = engine(&store, &rbac);
    let checker = Arc::clone(&rbac);
    let module =
        BrowseModule::new(shared(), shared(), shared(), checker, engine, http).with_limits(limits);
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Tokens(tokens)))
        .with_rbac(rbac);
    let router = RouterBuilder::new(state).module(Arc::new(module)).build();
    Node {
        router,
        store,
        files_asked,
    }
}
