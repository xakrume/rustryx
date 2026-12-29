//! The node of the dashboard sight tests: the summary route over an in-memory store and the
//! node's own authorizer.
//!
//! Two repositories exist: `shown`, a raw hosted one that is online, and `hidden`, a maven2
//! proxy that is offline. The accounts of [`ACCOUNTS`] hold what is written there, of `shown`
//! only.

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
use rustryx_core::ids::{ContentSelectorId, PrivilegeId, RoleId};
use rustryx_core::model::{RepoFormat, RepoType, Repository};
use rustryx_core::ports::{
    Authenticator, PrivilegeRepo, RbacChecker, RepositoryRepo, RoleRepo, SelectorRepo, SystemClock,
    UserRepo,
};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{principal_with_roles, repository, user};
use serde_json::Value;
use time::OffsetDateTime;
use tower::ServiceExt;

use crate::wiring::authorizer::{AuthorizerStores, authorizer};
use crate::wiring::dashboard::{DashboardDeps, DashboardModule};
use crate::wiring::store_health::doubles::healthy;

/// Only what lies below `/public/`: the root of the repository does not match.
const PUBLIC: &str = r#"path =~ "^/public/.*""#;

/// What an account holds of `shown`.
#[derive(Clone, Copy)]
enum Grant {
    /// To browse and read all of it.
    Whole,
    /// To browse and read the files a selector matches.
    Part(&'static str),
    /// One action on all of it.
    Only(Action),
}

const ACCOUNTS: [(&str, Option<Grant>); 5] = [
    ("whole", Some(Grant::Whole)),
    ("public-only", Some(Grant::Part(PUBLIC))),
    ("reader", Some(Grant::Only(Action::Read))),
    ("writer", Some(Grant::Only(Action::Write))),
    ("nobody", None),
];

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

pub(super) struct Node {
    router: axum::Router,
}

impl Node {
    /// Status and body of the summary for `who`: an account of the node, `admin`, or `None`
    /// for an anonymous caller.
    pub(super) async fn summary(&self, who: Option<&str>) -> (StatusCode, Value) {
        let mut request = http::Request::builder().uri("/api/v1/dashboard/summary");
        if let Some(who) = who {
            request = request.header("authorization", format!("Bearer {who}"));
        }
        let request = request.body(Body::empty()).expect("request");
        let response = self.router.clone().oneshot(request).await.expect("answer");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, body)
    }
}

/// The node where `shown` is open to anonymous callers and `hidden` is not.
pub(super) async fn node() -> Node {
    node_of(&[shown(true), hidden()], true).await
}

/// [`node`] where neither repository is open to anonymous callers.
pub(super) async fn node_closed_to_anonymous() -> Node {
    node_of(&[shown(false), hidden()], true).await
}

/// [`node`] with the global anonymous switch off.
pub(super) async fn node_without_anonymous_access() -> Node {
    node_of(&[shown(true), hidden()], false).await
}

/// A node without repositories.
pub(super) async fn empty_node() -> Node {
    node_of(&[], true).await
}

fn shown(allow_anonymous: bool) -> Repository {
    let mut shown = repository("shown", RepoFormat::Raw, RepoType::Hosted);
    shown.allow_anonymous = allow_anonymous;
    shown
}

fn hidden() -> Repository {
    let mut hidden = repository("hidden", RepoFormat::Maven2, RepoType::Proxy);
    hidden.online = false;
    hidden.allow_anonymous = false;
    hidden
}

async fn node_of(repositories: &[Repository], anonymous_enabled: bool) -> Node {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    for repository in repositories {
        RepositoryRepo::create(&store, repository)
            .await
            .expect("repository");
    }
    let mut tokens = HashMap::from([("admin", principal_with_roles(&[ROLE_NX_ADMIN]))]);
    for (name, held) in ACCOUNTS {
        tokens.insert(name, account(&store, name, held).await);
    }
    Node {
        router: router(&store, tokens, anonymous_enabled),
    }
}

async fn grant(store: &MemStore, grant: Grant) -> PrivilegeId {
    let id = PrivilegeId::generate();
    let actions = match grant {
        Grant::Whole | Grant::Part(_) => vec![Action::Browse, Action::Read],
        Grant::Only(action) => vec![action],
    };
    let grant = match grant {
        Grant::Whole | Grant::Only(_) => PrivilegeGrant::RepositoryView {
            format: None,
            repository: "shown".to_owned(),
        },
        Grant::Part(expression) => {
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
                repository: "shown".to_owned(),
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

/// A stored account with one role that holds the grant.
async fn account(store: &MemStore, name: &str, held: Option<Grant>) -> Principal {
    let mut privilege_ids = Vec::new();
    if let Some(held) = held {
        privilege_ids.push(grant(store, held).await);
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

fn router(
    store: &MemStore,
    tokens: HashMap<&'static str, Principal>,
    anonymous_enabled: bool,
) -> axum::Router {
    let shared = || Arc::new(store.clone());
    let rbac: Arc<dyn RbacChecker> = Arc::new(authorizer(
        AuthorizerStores {
            roles: shared(),
            selectors: shared(),
            projects: shared(),
        },
        anonymous_enabled,
    ));
    let module = DashboardModule::new(DashboardDeps {
        repositories: shared(),
        blob_stores: shared(),
        blobs: shared(),
        store_health: healthy(Arc::new(SystemClock)),
        audit: shared(),
        task_runs: shared(),
        tokens: shared(),
        rbac: Arc::clone(&rbac),
        clock: Arc::new(SystemClock),
        base_url_configured: false,
    });
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    settings.anonymous_enabled = anonymous_enabled;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Tokens(tokens)))
        .with_rbac(rbac);
    RouterBuilder::new(state).module(Arc::new(module)).build()
}
