//! Project roles (design 3.e rule 6) and `check_project`: a role acts only inside its own
//! project, never across a project boundary, and the settings of a project are changed only
//! by that project's administrator. The rules are in `docs/rbac.md`, "Projects".

// Tests may unwrap and expect: a panic is the failure signal there.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::{anonymous_config, builtin_principal, external, principal, with_scopes};
use rustryx_core::error::{AuthError, StoreError};
use rustryx_core::identity::{
    Action, AppArea, AuthMethod, IdpProvider, Principal, ROLE_NX_ADMIN, UserSource,
};
use rustryx_core::ids::{ProjectId, UserId};
use rustryx_core::model::{ProjectRef, RepoFormat, RepoType, Repository};
use rustryx_core::ports::auth::{Decision, RbacChecker, ResourceRef};
use rustryx_core::ports::{InvalidationEvent, ProjectAccessRepo};
use rustryx_core::project::{ProjectName, ProjectPermission, ProjectRole, ProjectVisibility};
use rustryx_rbac::{Rbac, RbacConfig, RbacStores};
use rustryx_testkit::MemStore;
use rustryx_testkit::fixtures::repository;

const ALL: [Action; 4] = [Action::Browse, Action::Read, Action::Write, Action::Delete];

/// Memberships held in memory, with read counters and a switch that makes every load fail.
#[derive(Clone, Default)]
struct FakeAccess {
    direct: Arc<Mutex<HashMap<UserId, Vec<(ProjectId, ProjectRole)>>>>,
    groups: Arc<Mutex<Vec<(IdpProvider, String, ProjectId, ProjectRole)>>>,
    fail: Arc<AtomicBool>,
    direct_reads: Arc<AtomicUsize>,
    group_reads: Arc<AtomicUsize>,
    /// When set, a direct load reads its rows and then waits for this before returning: a
    /// load that is in flight while the store changes.
    gate: Arc<Mutex<Option<Arc<tokio::sync::Notify>>>>,
}

impl FakeAccess {
    fn grant_user(&self, user: UserId, project: ProjectId, role: ProjectRole) {
        self.direct
            .lock()
            .unwrap()
            .entry(user)
            .or_default()
            .push((project, role));
    }

    fn revoke_user(&self, user: UserId) {
        self.direct.lock().unwrap().remove(&user);
    }

    fn grant_group(
        &self,
        provider: IdpProvider,
        group: &str,
        project: ProjectId,
        role: ProjectRole,
    ) {
        self.groups
            .lock()
            .unwrap()
            .push((provider, group.to_owned(), project, role));
    }

    fn revoke_groups(&self) {
        self.groups.lock().unwrap().clear();
    }

    fn unavailable(&self) -> Result<(), StoreError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable(
                "membership table unavailable".into(),
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl ProjectAccessRepo for FakeAccess {
    async fn memberships_of_user(
        &self,
        user: UserId,
    ) -> Result<Vec<(ProjectId, ProjectRole)>, StoreError> {
        self.unavailable()?;
        let rows = self
            .direct
            .lock()
            .unwrap()
            .get(&user)
            .cloned()
            .unwrap_or_default();
        let gate = self.gate.lock().unwrap().clone();
        self.direct_reads.fetch_add(1, Ordering::SeqCst);
        if let Some(gate) = gate {
            gate.notified().await;
        }
        Ok(rows)
    }

    async fn group_mappings(
        &self,
        provider: IdpProvider,
        _limit: u32,
    ) -> Result<Vec<(String, ProjectId, ProjectRole)>, StoreError> {
        self.group_reads.fetch_add(1, Ordering::SeqCst);
        self.unavailable()?;
        Ok(self
            .groups
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, ..)| *p == provider)
            .map(|(_, group, project, role)| (group.clone(), *project, *role))
            .collect())
    }
}

struct World {
    access: FakeAccess,
    rbac: Rbac,
    alpha: ProjectRef,
    beta: ProjectRef,
}

fn project(name: &str, visibility: ProjectVisibility) -> ProjectRef {
    ProjectRef {
        id: ProjectId::generate(),
        name: ProjectName::parse(name).unwrap(),
        visibility,
    }
}

fn rbac_with(access: &FakeAccess, config: &RbacConfig) -> Rbac {
    let store = MemStore::with_builtin_roles();
    Rbac::from_stores(
        RbacStores {
            roles: Arc::new(store.clone()),
            selectors: Arc::new(store),
            projects: Some(Arc::new(access.clone())),
        },
        config,
    )
}

impl World {
    fn new() -> Self {
        Self::with_config(&anonymous_config())
    }

    fn with_config(config: &RbacConfig) -> Self {
        let access = FakeAccess::default();
        let rbac = rbac_with(&access, config);
        Self {
            access,
            rbac,
            alpha: project("alpha", ProjectVisibility::Private),
            beta: project("beta", ProjectVisibility::Private),
        }
    }

    /// A user without any global role, member of `project` with `role`.
    fn member(&self, project: &ProjectRef, role: ProjectRole) -> Principal {
        let user = principal(&[]);
        self.access
            .grant_user(user.user_id.unwrap(), project.id, role);
        user
    }

    async fn allowed(&self, who: &Principal, action: Action, resource: &ResourceRef) -> bool {
        self.rbac.check(who, action, resource).await.unwrap() == Decision::Allow
    }

    async fn project_allowed(
        &self,
        who: &Principal,
        project: &ProjectRef,
        permission: ProjectPermission,
    ) -> bool {
        self.rbac
            .check_project(who, project.id, permission)
            .await
            .unwrap()
            == Decision::Allow
    }
}

fn repo_in(name: &str, project: Option<&ProjectRef>) -> Repository {
    let mut repository = repository(name, RepoFormat::Raw, RepoType::Hosted);
    repository.project = project.cloned();
    repository
}

fn in_project(name: &str, project: Option<&ProjectRef>) -> ResourceRef {
    ResourceRef::for_repository(&repo_in(name, project), "a/b.txt")
}

#[tokio::test]
async fn a_project_role_grants_its_content_actions_in_its_own_project() {
    let world = World::new();
    let resource = in_project("alpha-raw", Some(&world.alpha));
    let expected = [
        (ProjectRole::LimitedGuest, [true, true, false, false]),
        (ProjectRole::Guest, [true, true, false, false]),
        (ProjectRole::Developer, [true, true, true, false]),
        (ProjectRole::Maintainer, [true, true, true, true]),
        (ProjectRole::ProjectAdmin, [true, true, true, true]),
    ];
    for (role, allowed) in expected {
        let user = world.member(&world.alpha, role);
        for (action, want) in ALL.into_iter().zip(allowed) {
            assert_eq!(
                world.allowed(&user, action, &resource).await,
                want,
                "{role:?} {action:?}"
            );
        }
    }
}

/// A role in the project is no content selector: what it allows, it allows on every path.
#[tokio::test]
async fn a_project_role_holds_every_path_of_a_repository_of_its_project() {
    let world = World::new();
    let inside = repo_in("alpha-raw", Some(&world.alpha));
    let guest = world.member(&world.alpha, ProjectRole::Guest);
    let every_path = async |who: &Principal, target: &Repository, action: Action| {
        world
            .rbac
            .holds_every_path_of_repository(who, target, action)
            .await
            .unwrap()
    };
    assert!(every_path(&guest, &inside, Action::Browse).await);
    assert!(!every_path(&guest, &inside, Action::Write).await);
    // Not what may be handed to a robot: that question leaves the project out.
    assert!(
        !world
            .rbac
            .holds_whole_repository(&guest, &inside, Action::Browse)
            .await
            .unwrap()
    );
    let other = repo_in("beta-raw", Some(&world.beta));
    let loose = repo_in("loose-raw", None);
    assert!(!every_path(&guest, &other, Action::Browse).await);
    assert!(!every_path(&guest, &loose, Action::Browse).await);
    // A token restricted to another repository narrows the role as it narrows `check`.
    let scoped = with_scopes(guest.clone(), &["repo:other:browse"]);
    assert!(!every_path(&scoped, &inside, Action::Browse).await);
    // A public project opens browse and read to a caller without any role in it.
    let public = project("open", ProjectVisibility::Public);
    let shown = repo_in("open-raw", Some(&public));
    let stranger = principal(&[]);
    assert!(every_path(&stranger, &shown, Action::Browse).await);
    assert!(!every_path(&stranger, &shown, Action::Write).await);
}

#[tokio::test]
async fn must_not_apply_project_role_outside_its_project() {
    let world = World::new();
    let admin_of_alpha = world.member(&world.alpha, ProjectRole::ProjectAdmin);
    let other = in_project("beta-raw", Some(&world.beta));
    for action in ALL {
        assert!(
            !world.allowed(&admin_of_alpha, action, &other).await,
            "{action:?} crossed into another project"
        );
    }
}

#[tokio::test]
async fn must_not_apply_project_role_to_a_repository_without_project() {
    let world = World::new();
    let admin_of_alpha = world.member(&world.alpha, ProjectRole::ProjectAdmin);
    let loose = in_project("loose-raw", None);
    for action in ALL {
        assert!(
            !world.allowed(&admin_of_alpha, action, &loose).await,
            "{action:?}"
        );
    }
}

#[tokio::test]
async fn must_not_grant_admin_through_a_project_role() {
    let world = World::new();
    let admin_of_alpha = world.member(&world.alpha, ProjectRole::ProjectAdmin);
    assert!(!world.rbac.is_admin(&admin_of_alpha).await.unwrap());
    for area in [AppArea::Settings, AppArea::System, AppArea::Users] {
        for action in ALL {
            assert_eq!(
                world
                    .rbac
                    .check_app(&admin_of_alpha, area, action)
                    .await
                    .unwrap(),
                Decision::Deny,
                "{area:?} {action:?}"
            );
        }
    }
}

#[tokio::test]
async fn project_settings_are_changed_only_by_the_admin_of_that_project() {
    let world = World::new();
    let admin_of_alpha = world.member(&world.alpha, ProjectRole::ProjectAdmin);
    let maintainer_of_alpha = world.member(&world.alpha, ProjectRole::Maintainer);
    for permission in [
        ProjectPermission::ManageSettings,
        ProjectPermission::ManageMembers,
        ProjectPermission::ManageRobots,
    ] {
        assert!(
            world
                .project_allowed(&admin_of_alpha, &world.alpha, permission)
                .await,
            "{permission:?} in its own project"
        );
        assert!(
            !world
                .project_allowed(&admin_of_alpha, &world.beta, permission)
                .await,
            "{permission:?} across the boundary"
        );
        assert!(
            !world
                .project_allowed(&maintainer_of_alpha, &world.alpha, permission)
                .await,
            "{permission:?} without the admin role"
        );
    }
}

#[tokio::test]
async fn check_project_follows_the_role_template_in_its_own_project_only() {
    let world = World::new();
    for role in ProjectRole::ALL {
        let user = world.member(&world.alpha, role);
        for permission in ProjectPermission::ALL {
            assert_eq!(
                world
                    .project_allowed(&user, &world.alpha, *permission)
                    .await,
                role.template().allows_project(*permission),
                "{role:?} {permission:?}"
            );
            assert!(
                !world.project_allowed(&user, &world.beta, *permission).await,
                "{role:?} {permission:?} in another project"
            );
        }
    }
}

#[tokio::test]
async fn nx_admin_holds_every_project_permission() {
    let world = World::new();
    let admin = builtin_principal(ROLE_NX_ADMIN);
    for permission in ProjectPermission::ALL {
        assert!(
            world
                .project_allowed(&admin, &world.beta, *permission)
                .await
        );
    }
}

#[tokio::test]
async fn must_not_let_public_visibility_grant_write() {
    let world = World::new();
    let public = project("open", ProjectVisibility::Public);
    let resource = in_project("open-raw", Some(&public));
    let stranger = principal(&[]);
    assert!(world.allowed(&stranger, Action::Browse, &resource).await);
    assert!(world.allowed(&stranger, Action::Read, &resource).await);
    assert!(!world.allowed(&stranger, Action::Write, &resource).await);
    assert!(!world.allowed(&stranger, Action::Delete, &resource).await);
}

#[tokio::test]
async fn must_not_let_public_visibility_leak_to_other_projects() {
    let world = World::new();
    let public = project("open", ProjectVisibility::Public);
    world
        .access
        .grant_user(UserId::generate(), public.id, ProjectRole::Guest);
    let stranger = principal(&[]);
    let private = in_project("beta-raw", Some(&world.beta));
    let loose = in_project("loose-raw", None);
    for action in ALL {
        assert!(
            !world.allowed(&stranger, action, &private).await,
            "{action:?}"
        );
        assert!(
            !world.allowed(&stranger, action, &loose).await,
            "{action:?}"
        );
    }
}

#[tokio::test]
async fn a_group_row_gives_its_role_to_a_principal_of_that_provider() {
    let world = World::new();
    world.access.grant_group(
        IdpProvider::Oidc,
        "/rustryx/alpha/devs",
        world.alpha.id,
        ProjectRole::Developer,
    );
    let resource = in_project("alpha-raw", Some(&world.alpha));
    let oidc = external(UserSource::Oidc, &[], &["/rustryx/alpha/devs"]);
    assert!(world.allowed(&oidc, Action::Write, &resource).await);
    assert!(!world.allowed(&oidc, Action::Delete, &resource).await);
    // The same string from LDAP is another subject: a group row belongs to its provider.
    let ldap = external(UserSource::Ldap, &[], &["/rustryx/alpha/devs"]);
    assert!(!world.allowed(&ldap, Action::Read, &resource).await);
}

#[tokio::test]
async fn must_not_match_project_group_by_prefix_case_or_whitespace() {
    let world = World::new();
    world.access.grant_group(
        IdpProvider::Oidc,
        "/rustryx/alpha/devs",
        world.alpha.id,
        ProjectRole::Developer,
    );
    let resource = in_project("alpha-raw", Some(&world.alpha));
    for group in [
        "/rustryx/alpha",
        "/rustryx/alpha/devs/sub",
        "/RUSTRYX/alpha/devs",
        " /rustryx/alpha/devs",
        "/rustryx/alpha/devs ",
        "rustryx/alpha/devs",
    ] {
        let user = external(UserSource::Oidc, &[], &[group]);
        assert!(
            !world.allowed(&user, Action::Read, &resource).await,
            "{group:?}"
        );
    }
}

#[tokio::test]
async fn must_not_give_a_local_account_the_role_of_a_group_row() {
    let world = World::new();
    world.access.grant_group(
        IdpProvider::Oidc,
        "devs",
        world.alpha.id,
        ProjectRole::Developer,
    );
    let mut local = principal(&[]);
    local.external_groups = vec!["devs".to_owned()];
    let resource = in_project("alpha-raw", Some(&world.alpha));
    assert!(!world.allowed(&local, Action::Read, &resource).await);
}

#[tokio::test]
async fn token_scopes_narrow_a_project_role() {
    let world = World::new();
    let developer = world.member(&world.alpha, ProjectRole::Developer);
    let token = with_scopes(developer, &["repo:alpha-raw:read"]);
    let resource = in_project("alpha-raw", Some(&world.alpha));
    assert!(world.allowed(&token, Action::Read, &resource).await);
    assert!(!world.allowed(&token, Action::Write, &resource).await);
    // A restricted token holds no project permission, even from a project admin role.
    let admin = with_scopes(
        world.member(&world.alpha, ProjectRole::ProjectAdmin),
        &["repo:*:*"],
    );
    assert!(
        !world
            .project_allowed(&admin, &world.alpha, ProjectPermission::ViewProject)
            .await
    );
}

#[tokio::test]
async fn must_not_give_a_robot_a_project_role() {
    let world = World::new();
    let user = world.member(&world.alpha, ProjectRole::ProjectAdmin);
    let resource = in_project("alpha-raw", Some(&world.alpha));
    for method in [AuthMethod::RobotToken, AuthMethod::ScanToken] {
        let mut robot = user.clone();
        robot.auth_method = method;
        robot.token_scopes = Some(vec!["*".to_owned()]);
        for action in ALL {
            assert!(
                !world.allowed(&robot, action, &resource).await,
                "{method:?} {action:?}"
            );
        }
        for permission in ProjectPermission::ALL {
            assert!(
                !world
                    .project_allowed(&robot, &world.alpha, *permission)
                    .await,
                "{method:?} {permission:?}"
            );
        }
    }
}

#[tokio::test]
async fn must_not_let_an_anonymous_caller_write_in_a_public_project() {
    let world = World::new();
    let public = project("open", ProjectVisibility::Public);
    let mut repository = repo_in("open-raw", Some(&public));
    repository.allow_anonymous = true;
    let resource = ResourceRef::for_repository(&repository, "a/b.txt");
    let anonymous = Principal::anonymous();
    assert!(world.allowed(&anonymous, Action::Read, &resource).await);
    assert!(!world.allowed(&anonymous, Action::Write, &resource).await);
    assert!(!world.allowed(&anonymous, Action::Delete, &resource).await);
    // A public project does not open a repository that did not opt in.
    let closed = in_project("open-closed", Some(&public));
    assert!(!world.allowed(&anonymous, Action::Read, &closed).await);
}

#[tokio::test]
async fn must_not_allow_when_membership_load_fails() {
    let world = World::new();
    let developer = world.member(&world.alpha, ProjectRole::Developer);
    let resource = in_project("alpha-raw", Some(&world.alpha));
    world.access.fail.store(true, Ordering::SeqCst);
    let content = world.rbac.check(&developer, Action::Read, &resource).await;
    assert!(
        matches!(content, Err(AuthError::Backend { .. })),
        "{content:?}"
    );
    let project = world
        .rbac
        .check_project(&developer, world.alpha.id, ProjectPermission::ViewProject)
        .await;
    assert!(
        matches!(project, Err(AuthError::Backend { .. })),
        "{project:?}"
    );
}

#[tokio::test]
async fn memberships_are_cached_and_dropped_by_their_invalidation_events() {
    let world = World::new();
    let developer = world.member(&world.alpha, ProjectRole::Developer);
    let resource = in_project("alpha-raw", Some(&world.alpha));
    assert!(world.allowed(&developer, Action::Write, &resource).await);
    assert!(world.allowed(&developer, Action::Write, &resource).await);
    assert_eq!(world.access.direct_reads.load(Ordering::SeqCst), 1);

    world.access.revoke_user(developer.user_id.unwrap());
    world.rbac.invalidate(&InvalidationEvent::User(
        developer.user_id.unwrap().as_uuid(),
    ));
    assert!(!world.allowed(&developer, Action::Write, &resource).await);

    world.access.grant_group(
        IdpProvider::Oidc,
        "devs",
        world.alpha.id,
        ProjectRole::Developer,
    );
    let oidc = external(UserSource::Oidc, &[], &["devs"]);
    assert!(world.allowed(&oidc, Action::Write, &resource).await);
    world.access.revoke_groups();
    world.rbac.invalidate(&InvalidationEvent::Projects);
    assert!(!world.allowed(&oidc, Action::Write, &resource).await);
}

#[tokio::test(start_paused = true)]
async fn must_not_serve_a_stale_membership_after_ttl() {
    let config = RbacConfig {
        decision_ttl: Duration::from_secs(60),
        ..anonymous_config()
    };
    let world = World::with_config(&config);
    let developer = world.member(&world.alpha, ProjectRole::Developer);
    let resource = in_project("alpha-raw", Some(&world.alpha));
    assert!(world.allowed(&developer, Action::Write, &resource).await);
    // Revoked in the store without an invalidation message (a node that missed it).
    world.access.revoke_user(developer.user_id.unwrap());
    tokio::time::advance(Duration::from_secs(61)).await;
    assert!(!world.allowed(&developer, Action::Write, &resource).await);
}

#[tokio::test]
async fn group_repository_members_are_filtered_by_their_own_project() {
    let world = World::new();
    let developer = world.member(&world.alpha, ProjectRole::Developer);
    let members = [
        repo_in("alpha-raw", Some(&world.alpha)),
        repo_in("beta-raw", Some(&world.beta)),
        repo_in("loose-raw", None),
    ];
    let visible = world
        .rbac
        .filter_visible_members(&developer, Action::Read, &members, "a/b.txt", None)
        .await
        .unwrap();
    let names: Vec<&str> = visible.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["alpha-raw"]);
}

#[tokio::test]
async fn an_authorizer_without_project_access_grants_no_project_role() {
    let store = MemStore::with_builtin_roles();
    let rbac = Rbac::new(
        Arc::new(store.clone()),
        Arc::new(store),
        &anonymous_config(),
    );
    let alpha = project("alpha", ProjectVisibility::Public);
    let resource = in_project("alpha-raw", Some(&alpha));
    let stranger = principal(&[]);
    assert_eq!(
        rbac.check(&stranger, Action::Read, &resource)
            .await
            .unwrap(),
        Decision::Deny
    );
}

#[tokio::test]
async fn must_not_cache_a_membership_loaded_before_its_revocation() {
    let world = World::new();
    let developer = world.member(&world.alpha, ProjectRole::Developer);
    let resource = in_project("alpha-raw", Some(&world.alpha));
    let gate = Arc::new(tokio::sync::Notify::new());
    *world.access.gate.lock().unwrap() = Some(Arc::clone(&gate));

    // A load reads the membership, then stalls while it is revoked and the event arrives.
    let in_flight = {
        let (rbac, who, resource) = (world.rbac.clone(), developer.clone(), resource.clone());
        tokio::spawn(async move { rbac.check(&who, Action::Write, &resource).await })
    };
    while world.access.direct_reads.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    world.access.revoke_user(developer.user_id.unwrap());
    world.rbac.invalidate(&InvalidationEvent::User(
        developer.user_id.unwrap().as_uuid(),
    ));
    *world.access.gate.lock().unwrap() = None;
    gate.notify_one();
    in_flight.await.unwrap().unwrap();

    // The stale load must not have been kept: the next request loads again and is refused.
    assert!(!world.allowed(&developer, Action::Write, &resource).await);
}

#[tokio::test]
async fn the_group_index_is_loaded_once_per_provider() {
    let world = World::new();
    world.access.grant_group(
        IdpProvider::Oidc,
        "devs",
        world.alpha.id,
        ProjectRole::Developer,
    );
    let resource = in_project("alpha-raw", Some(&world.alpha));
    let first = external(UserSource::Oidc, &[], &["devs"]);
    let second = external(UserSource::Oidc, &[], &["devs", "others"]);
    assert!(world.allowed(&first, Action::Write, &resource).await);
    assert!(world.allowed(&second, Action::Write, &resource).await);
    assert_eq!(world.access.group_reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn project_role_is_the_highest_role_from_direct_and_group_rows_of_that_project() {
    let world = World::new();
    let ada = world.member(&world.alpha, ProjectRole::Guest);
    world.access.grant_user(
        ada.user_id.unwrap(),
        world.beta.id,
        ProjectRole::ProjectAdmin,
    );
    let role = |who: Principal, project: ProjectId| {
        let rbac = world.rbac.clone();
        async move { rbac.project_role(&who, project).await.unwrap() }
    };
    assert_eq!(
        role(ada.clone(), world.alpha.id).await,
        Some(ProjectRole::Guest),
        "a role in another project does not count"
    );
    world.access.grant_group(
        IdpProvider::Oidc,
        "/alpha/maintainers",
        world.alpha.id,
        ProjectRole::Maintainer,
    );
    let mut oidc = external(UserSource::Oidc, &[], &["/alpha/maintainers"]);
    world.access.grant_user(
        oidc.user_id.unwrap(),
        world.alpha.id,
        ProjectRole::Developer,
    );
    assert_eq!(
        role(oidc.clone(), world.alpha.id).await,
        Some(ProjectRole::Maintainer),
        "the highest of the direct row and the group row"
    );
    oidc.external_groups.clear();
    world.rbac.invalidate(&InvalidationEvent::Projects);
    assert_eq!(
        role(oidc, world.alpha.id).await,
        Some(ProjectRole::Developer)
    );
    assert_eq!(role(principal(&[]), world.alpha.id).await, None);
}

#[tokio::test]
async fn must_not_report_a_project_role_for_anonymous_robots_or_restricted_tokens() {
    let world = World::new();
    let admin = world.member(&world.alpha, ProjectRole::ProjectAdmin);
    let mut robot = admin.clone();
    robot.auth_method = AuthMethod::RobotToken;
    robot.token_scopes = Some(vec!["*".to_owned()]);
    let restricted = with_scopes(admin, &["repo:*:*"]);
    for who in [Principal::anonymous(), robot, restricted] {
        assert_eq!(
            world.rbac.project_role(&who, world.alpha.id).await.unwrap(),
            None,
            "{:?}",
            who.auth_method
        );
    }
    // nx-admin rights are not a project role.
    let nx_admin = builtin_principal(ROLE_NX_ADMIN);
    assert_eq!(
        world
            .rbac
            .project_role(&nx_admin, world.alpha.id)
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn must_not_report_a_project_role_when_memberships_cannot_be_read() {
    let world = World::new();
    let ada = world.member(&world.alpha, ProjectRole::Guest);
    world.access.fail.store(true, Ordering::SeqCst);
    world
        .rbac
        .invalidate(&InvalidationEvent::User(ada.user_id.unwrap().as_uuid()));
    assert!(world.rbac.project_role(&ada, world.alpha.id).await.is_err());
}
