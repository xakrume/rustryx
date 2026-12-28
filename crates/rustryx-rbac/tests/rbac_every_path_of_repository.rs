//! `holds_every_path_of_repository`: whether an action is allowed on every path of a
//! repository, which is the decision of `check` with the content selectors left out. A caller
//! for whom it is true has no file hidden, so a listing may skip the check of every path and
//! show the numbers of the whole repository. The project side is in `rbac_projects.rs`; the
//! rules are in `docs/rbac.md`.

// Tests may unwrap and expect: a panic is the failure signal there.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{
    Env, builtin_principal, builtin_ref, open_repo, principal, repo, robot, selector_grant, view,
    with_scopes,
};
use rustryx_core::identity::{Action, AuthMethod, Principal, ROLE_NX_ADMIN, ROLE_NX_DEVELOPER};
use rustryx_core::model::{RepoFormat, Repository};
use rustryx_core::ports::auth::RbacChecker;

async fn holds(env: &Env, who: &Principal, target: &Repository, action: Action) -> bool {
    env.rbac
        .holds_every_path_of_repository(who, target, action)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_privilege_on_the_whole_repository_holds_every_path_for_its_actions() {
    let env = Env::new();
    let role = env
        .simple_role("browser", view("r", None), &[Action::Browse])
        .await;
    let user = principal(&[(role, "browser")]);
    let target = repo("r", RepoFormat::Raw);
    assert!(holds(&env, &user, &target, Action::Browse).await);
    assert!(!holds(&env, &user, &target, Action::Read).await);
    assert!(!holds(&env, &user, &repo("other", RepoFormat::Raw), Action::Browse).await);
    assert!(!holds(&env, &principal(&[]), &target, Action::Browse).await);
    let admin = builtin_principal(ROLE_NX_ADMIN);
    assert!(holds(&env, &admin, &target, Action::Delete).await);
}

/// However wide the expression: a selector is decided for a path, and this question has none.
#[tokio::test]
async fn must_not_hold_every_path_through_a_content_selector() {
    let env = Env::new();
    let everything = env.selector("everything", r#"path =~ ".*""#).await;
    let narrow = env
        .simple_role("narrow", selector_grant("r", everything), &[Action::Browse])
        .await;
    let user = principal(&[(narrow, "narrow")]);
    let target = repo("r", RepoFormat::Raw);
    assert!(!holds(&env, &user, &target, Action::Browse).await);
    // The selector does give something, which is the other question.
    assert!(
        env.rbac
            .holds_some_of_repository(&user, &target, Action::Browse)
            .await
            .unwrap()
    );
    // Next to a privilege on the whole repository the selector takes nothing away.
    let whole = env
        .simple_role("whole", view("r", None), &[Action::Browse])
        .await;
    let both = principal(&[(narrow, "narrow"), (whole, "whole")]);
    assert!(holds(&env, &both, &target, Action::Browse).await);
}

#[tokio::test]
async fn must_not_hold_every_path_beyond_the_token_scopes() {
    let env = Env::new();
    let developer = builtin_principal(ROLE_NX_DEVELOPER);
    let target = repo("a", RepoFormat::Maven2);
    assert!(holds(&env, &developer, &target, Action::Browse).await);
    let elsewhere = with_scopes(developer.clone(), &["repo:other:browse"]);
    assert!(!holds(&env, &elsewhere, &target, Action::Browse).await);
    let here = with_scopes(developer, &["repo:a:browse"]);
    assert!(holds(&env, &here, &target, Action::Browse).await);
    assert!(!holds(&env, &here, &target, Action::Read).await);
}

/// What the anonymous role holds may not be handed to a robot, so `holds_whole_repository`
/// refuses it. No file is hidden from the anonymous caller all the same.
#[tokio::test]
async fn an_anonymous_caller_holds_every_path_of_an_open_repository_only() {
    let env = Env::new();
    let anonymous = Principal::anonymous();
    let open = open_repo("public", RepoFormat::Raw);
    assert!(holds(&env, &anonymous, &open, Action::Browse).await);
    assert!(!holds(&env, &anonymous, &open, Action::Write).await);
    assert!(
        !env.rbac
            .holds_whole_repository(&anonymous, &open, Action::Browse)
            .await
            .unwrap()
    );
    let closed = repo("public", RepoFormat::Raw);
    assert!(!holds(&env, &anonymous, &closed, Action::Browse).await);
    env.rbac.anonymous_switch().set(false);
    assert!(!holds(&env, &anonymous, &open, Action::Browse).await);
}

/// A robot holds no role, so the decision of `check` gives it nothing, and neither does this.
#[tokio::test]
async fn must_not_hold_every_path_as_a_robot_that_carries_role_references() {
    let env = Env::new();
    let target = repo("a", RepoFormat::Maven2);
    for method in [AuthMethod::RobotToken, AuthMethod::ScanToken] {
        let robot = robot(
            method,
            &[builtin_ref(ROLE_NX_ADMIN), builtin_ref(ROLE_NX_DEVELOPER)],
            &["repo:a:browse"],
        );
        assert!(!holds(&env, &robot, &target, Action::Browse).await);
    }
}
