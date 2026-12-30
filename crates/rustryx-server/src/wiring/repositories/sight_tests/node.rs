//! The node of the sight tests: the repository, the project and the compatible routes over one
//! in-memory store and the node's own authorizer.
//!
//! Two hosted raw repositories exist: `first`, and `second`, which is open to anonymous
//! callers. `first` holds one component with the files `public/a.bin` and `secret/b.bin`. The
//! accounts of [`ACCOUNTS`] hold what is written there, of `first` only.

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
use rustryx_core::ids::{ContentSelectorId, PrivilegeId, ProjectId, ProjectMemberId, RoleId};
use rustryx_core::model::{NewAsset, NewComponent, RepoFormat, RepoType, Repository};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{
    AssetRepo, Authenticator, ComponentRepo, Decision, PrivilegeRepo, ProjectMemberRepo,
    ProjectRepo, RbacChecker, RepositoryRepo, ResourceRef, RoleRepo, SelectorRepo, SystemClock,
    UserRepo,
};
use rustryx_core::project::{ProjectMember, ProjectRole, ProjectSubject, ProjectVisibility};
use rustryx_format_core::proxy::ssrf::UpstreamUrlPolicy;
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::{blob_record, principal_with_roles, project, repository, user};
use serde_json::Value;
use time::OffsetDateTime;
use tower::ServiceExt;

use crate::wiring::authorizer::{AuthorizerStores, authorizer};
use crate::wiring::compat::{CompatDeps, CompatModule};
use crate::wiring::projects::{ProjectsDeps, ProjectsModule};
use crate::wiring::repositories::{RepoHttp, RepositoriesModule, RepositoryViews};

/// Only what lies below `/public/`: the root of the repository does not match.
const PUBLIC: &str = r#"path =~ "^/public/.*""#;
/// Everything except what lies below `/secret/`: the root matches.
const NOT_SECRET: &str = r#"!(path =~ "^/secret/.*")"#;

/// Files of another format: `first` is raw, so no file of it can match, whatever its path.
const OTHER_FORMAT: &str = r#"format == "maven2""#;

/// What an account holds of `first`.
#[derive(Clone, Copy)]
enum Grant {
    /// To browse and read all of it.
    Whole,
    /// To browse and read the files a selector matches.
    Part(&'static str),
    /// One action on all of it.
    Only(Action),
}

const ACCOUNTS: [(&str, Option<Grant>); 7] = [
    ("whole", Some(Grant::Whole)),
    ("public-only", Some(Grant::Part(PUBLIC))),
    ("not-secret", Some(Grant::Part(NOT_SECRET))),
    ("other-format", Some(Grant::Part(OTHER_FORMAT))),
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

/// Everybody may browse something in every repository, and nobody its root.
struct DirectoryOnly;

#[async_trait]
impl RbacChecker for DirectoryOnly {
    async fn check(
        &self,
        _: &Principal,
        _: Action,
        _: &ResourceRef,
    ) -> Result<Decision, AuthError> {
        Ok(Decision::Deny)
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
        action: Action,
    ) -> Result<bool, AuthError> {
        Ok(action == Action::Browse)
    }
}

pub(super) struct Node {
    router: axum::Router,
    store: MemStore,
    /// The stored accounts, to make one a member of a project.
    accounts: HashMap<&'static str, Principal>,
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
        let bytes = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, body)
    }

    /// Makes a public project that holds `first`.
    pub(super) async fn project_with_first(&self) -> ProjectId {
        self.project_of_first(ProjectVisibility::Public).await
    }

    /// Makes a private project that holds `first`, with these accounts as its guests.
    pub(super) async fn private_project_with_first(&self, guests: &[&str]) -> ProjectId {
        let id = self.project_of_first(ProjectVisibility::Private).await;
        for guest in guests {
            let account = self.accounts.get(guest).expect("a stored account");
            let row = ProjectMember::new(
                ProjectMemberId::generate(),
                id,
                ProjectSubject::User {
                    user_id: account.user_id.expect("a stored account"),
                },
                ProjectRole::Guest,
                OffsetDateTime::now_utc(),
            );
            ProjectMemberRepo::add(&self.store, &row)
                .await
                .expect("member");
        }
        id
    }

    async fn project_of_first(&self, visibility: ProjectVisibility) -> ProjectId {
        let mut made = project("shared");
        made.visibility = visibility;
        ProjectRepo::create(&self.store, &made, None)
            .await
            .expect("project");
        let name = RepoName::parse("first").expect("name");
        let first = RepositoryRepo::get_by_name(&self.store, &name)
            .await
            .expect("read")
            .expect("repository");
        ProjectRepo::attach_repository(&self.store, made.id, first.id)
            .await
            .expect("attach");
        made.id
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
            repository: "first".to_owned(),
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
                repository: "first".to_owned(),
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

/// `first` with its component, and `second`, which is empty.
async fn store() -> MemStore {
    let store = MemStore::with_builtin_roles().with_default_blob_store();
    let first = repository("first", RepoFormat::Raw, RepoType::Hosted);
    let mut second = repository("second", RepoFormat::Raw, RepoType::Hosted);
    second.allow_anonymous = true;
    for hosted in [&first, &second] {
        RepositoryRepo::create(&store, hosted)
            .await
            .expect("repository");
    }
    let new = NewComponent::new(first.id, RepoFormat::Raw, "bundle");
    let component = ComponentRepo::find_or_create(&store, &new)
        .await
        .expect("component");
    for path in ["public/a.bin", "secret/b.bin"] {
        let mut asset = NewAsset::new(
            first.id,
            path,
            "application/octet-stream",
            blob_record(path, path.as_bytes()),
        );
        asset.component_id = Some(component.id);
        AssetRepo::publish(&store, &asset).await.expect("publish");
    }
    store
}

/// The node with the accounts of [`ACCOUNTS`] next to `admin`.
pub(super) async fn node() -> Node {
    let store = store().await;
    let counted = store.clone();
    granted(store, counted).await
}

/// [`node`] where every read of a counter or of a scan result fails.
pub(super) async fn node_without_numbers() -> Node {
    let counted = MemStore::new();
    counted.set_unavailable(true);
    granted(store().await, counted).await
}

/// A node whose authorizer lets everybody browse a part of every repository, never its root.
/// It has no accounts, so its callers are anonymous.
pub(super) async fn node_of_directories() -> Node {
    let store = store().await;
    let counted = store.clone();
    let router = router(&store, &counted, Arc::new(DirectoryOnly), HashMap::new());
    Node {
        router,
        store,
        accounts: HashMap::new(),
    }
}

async fn granted(store: MemStore, counted: MemStore) -> Node {
    let mut tokens = HashMap::from([("admin", principal_with_roles(&[ROLE_NX_ADMIN]))]);
    let mut accounts = HashMap::new();
    for (name, held) in ACCOUNTS {
        let stored = account(&store, name, held).await;
        accounts.insert(name, stored.clone());
        tokens.insert(name, stored);
    }
    // The account `nobody` behind a token restricted to the other repository.
    if let Some(nobody) = accounts.get("nobody") {
        let mut scoped = nobody.clone();
        scoped.token_scopes = Some(vec!["repo:second:browse".to_owned()]);
        tokens.insert("scoped", scoped);
    }
    let shared = || Arc::new(store.clone());
    let rbac = authorizer(
        AuthorizerStores {
            roles: shared(),
            selectors: shared(),
            projects: shared(),
        },
        true,
    );
    let router = router(&store, &counted, Arc::new(rbac), tokens);
    Node {
        router,
        store,
        accounts,
    }
}

/// The three modules over `store`, except that the numbers are read from `counted`.
fn router(
    store: &MemStore,
    counted: &MemStore,
    rbac: Arc<dyn RbacChecker>,
    tokens: HashMap<&'static str, Principal>,
) -> axum::Router {
    let shared = || Arc::new(store.clone());
    let native = RepositoriesModule::new(
        shared(),
        shared(),
        Arc::clone(&rbac),
        Arc::new(store.audit_sink()),
        Arc::new(SystemClock),
        RepoHttp {
            base_url: None,
            require_https: false,
            anonymous_enabled: true,
            upstream: UpstreamUrlPolicy::any_public(),
        },
    )
    .with_components(Arc::new(counted.clone()))
    .with_scans(Arc::new(counted.clone()));
    let projects = projects(store, &rbac);
    let compat = compat(store, &rbac);
    let mut settings = ApiSettings::default();
    settings.require_https = false;
    settings.anonymous_enabled = true;
    let state = AppState::unwired()
        .with_settings(settings)
        .with_authenticator(Arc::new(Tokens(tokens)))
        .with_rbac(rbac);
    RouterBuilder::new(state)
        .module(Arc::new(native))
        .module(Arc::new(projects))
        .module(Arc::new(compat))
        .build()
}

fn projects(store: &MemStore, rbac: &Arc<dyn RbacChecker>) -> ProjectsModule {
    let shared = || Arc::new(store.clone());
    ProjectsModule::new(ProjectsDeps {
        projects: shared(),
        repositories: shared(),
        repository_views: RepositoryViews {
            blob_stores: shared(),
            rbac: Arc::clone(rbac),
            clock: Arc::new(SystemClock),
            base_url: None,
            fallback_scheme: "http",
            anonymous_enabled: true,
            upstreams: None,
        },
        quotas: shared(),
        rbac: Arc::clone(rbac),
        audit: Arc::new(store.audit_sink()),
        clock: Arc::new(SystemClock),
        anonymous_enabled: true,
    })
}

fn compat(store: &MemStore, rbac: &Arc<dyn RbacChecker>) -> CompatModule {
    let shared = || Arc::new(store.clone());
    CompatModule::new(CompatDeps {
        repositories: shared(),
        blob_stores: shared(),
        components: shared(),
        assets: shared(),
        rbac: Arc::clone(rbac),
        audit: Arc::new(store.audit_sink()),
        clock: Arc::new(SystemClock),
        base_url: None,
        require_https: false,
        upstream: UpstreamUrlPolicy::any_public(),
    })
}
